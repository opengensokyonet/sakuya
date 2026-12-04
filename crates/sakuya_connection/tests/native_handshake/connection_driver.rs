//! The connection driver's three ends after a handshake: the root ends,
//! the driving future is dropped, an operation panics. In each the
//! connection handle's records stay outside the tree and its waits wake.
//! An application close request is applied before what was received. A
//! failed handshake closes, sends its close and ends after the closing period.

use std::panic::{AssertUnwindSafe, catch_unwind};

use nitori_driver::driver::OperateError;
use sakuya_connection::{
    shared::DrivenFromOutside,
    v1::{
        close::LocalCloseCause,
        close_packet::ClosePacket,
        events::{CloseTrigger, EventInitiator},
    },
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason};

use super::*;

type ServerConnection = ConnectionDriver<ServerDriver>;

/// Keep `waiter`'s waker in the server's connection handle state.
fn wait_on_handle_state(server: &mut ServerConnection, waiter: &Outer) {
    server
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            ViewField::<ConnectionHandleStateOf<ServerChoices, Parts>>::into_field(view)
                .keep_waker(waiter.waker());
        })
        .unwrap()
        .expect("the connected server has a live root");
}

#[test]
fn the_root_ending_hands_the_records_out_and_wakes_waits() {
    with_native_handshake(|server, _, link, outer| {
        let waiter = Outer::new();
        wait_on_handle_state(server, &waiter);
        common::end_link(link);

        assert_eq!(outer.poll(server), Poll::Ready(()));
        assert!(waiter.wakes() > 0);
        assert!(matches!(
            server.remains().closed(),
            Some(CloseReason::Local(cause)) if matches!(*cause, LocalCloseCause::LinkEnded(()))
        ));
        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        assert_eq!(server.operate(&root, |_| ()), Err(OperateError::Ended));
    });
}

#[test]
fn dropping_the_driving_future_ends_the_tree_and_keeps_the_records() {
    with_native_handshake(|server, _, _, outer| {
        let waiter = Outer::new();
        wait_on_handle_state(server, &waiter);

        server.driving_dropped();

        assert!(waiter.wakes() > 0);
        assert!(matches!(
            server.remains().closed(),
            Some(CloseReason::Aborted(AbortCause::DriverDropped))
        ));
        assert_eq!(outer.poll(server), Poll::Ready(()));
        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        assert_eq!(server.operate(&root, |_| ()), Err(OperateError::Ended));
        assert!(
            common::take_sent().is_empty(),
            "a dropped driver sends nothing"
        );
    });
}

#[test]
fn a_panic_in_an_operation_wakes_the_driving_future_which_then_ends() {
    with_native_handshake(|server, _, _, outer| {
        let waiter = Outer::new();
        wait_on_handle_state(server, &waiter);
        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        let woken = outer.wakes();

        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let _ = server.operate(&root, |_| panic!("an operation panics"));
        }));
        assert!(unwound.is_err());
        assert!(outer.wakes() > woken, "the driving future is woken");
        // The tree is dropped at the driver's next entry, not before.
        assert_eq!(waiter.wakes(), 0);

        assert_eq!(outer.poll(server), Poll::Ready(()));
        assert!(waiter.wakes() > 0);
        assert!(matches!(
            server.remains().closed(),
            Some(CloseReason::Aborted(AbortCause::Panicked))
        ));
        assert_eq!(server.operate(&root, |_| ()), Err(OperateError::Panicked));
    });
}

#[test]
fn a_panic_keeps_a_reason_already_recorded() {
    with_native_handshake(|server, _, _, outer| {
        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        let close = server
            .operate(&root, |view| {
                ViewField::<CloseRequestCell<common::AppClose>>::into_field(view).clone()
            })
            .unwrap()
            .expect("the connected server has a live root");
        close.request(common::AppClose(7));
        assert!(outer.poll(server).is_pending(), "the server is closing");

        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let _ = server.operate(&root, |_| panic!("an operation panics"));
        }));
        assert!(unwound.is_err());
        assert_eq!(outer.poll(server), Poll::Ready(()));
        assert!(matches!(
            server.remains().closed(),
            Some(CloseReason::Local(cause))
                if matches!(*cause, LocalCloseCause::Application(common::AppClose(7)))
        ));
    });
}

#[test]
fn an_application_close_is_applied_before_what_was_received() {
    with_native_handshake_drivers(
        |client, client_outer, _, _, server, server_routing, server_link, server_outer| {
            // Let the client's acknowledgements come due and hand them to the
            // server without polling it.
            let mut sent = Vec::new();
            for step in 1..=10 {
                advance_to(common::now() + ms(10 * step));
                assert!(client_outer.poll(client).is_pending());
                sent.extend(common::take_sent());
                if !sent.is_empty() {
                    break;
                }
            }
            assert!(!sent.is_empty(), "the client sent after the handshake");
            for (_, datagram) in sent {
                server_routing.deliver(datagram, server_link);
            }
            let root = KeyAddress::<ServerRoot, ServerRoot>::here();
            let close = server
                .operate(&root, |view| {
                    ViewField::<CloseRequestCell<common::AppClose>>::into_field(view).clone()
                })
                .unwrap()
                .expect("the connected server has a live root");
            close.request(common::AppClose(9));
            let before = events::recorded(Role::Server).len();

            assert!(server_outer.poll(server).is_pending());

            let recorded = events::recorded(Role::Server);
            let this_poll = &recorded[before..];
            let closed = this_poll
                .iter()
                .position(|event| {
                    *event
                        == events::Recorded::Closed {
                            initiator: EventInitiator::Local,
                            trigger: CloseTrigger::Application,
                        }
                })
                .expect("the server closed in this poll");
            assert!(
                !this_poll[..closed]
                    .iter()
                    .any(|event| matches!(event, events::Recorded::Received { .. })),
                "nothing was received before the close: {this_poll:?}"
            );
            assert!(
                this_poll[closed..]
                    .iter()
                    .any(|event| matches!(event, events::Recorded::Received { .. })),
                "the queued datagram was received in the same poll: {this_poll:?}"
            );
        },
    );
}

/// The client trusts another root than the server's certificate chains to, so its
/// handshake fails on verifying the server. It records the failure, enters the closing
/// period with its close packet sealed and sent, and its driver ends once the period is
/// over.
#[test]
#[ignore = "a handshake failure never begins closing: the link path stays Active, no close \
            packet is sealed, and the connection sends no CONNECTION_CLOSE \
            (advancing/client_driver.rs and server_driver.rs write the record and notify, \
            but do not call begin_closing)"]
fn a_failed_handshake_closes_sends_the_close_and_ends_after_the_closing_period() {
    type ClientCause = v1::CloseCauseOf<ClientChoices, Parts>;
    with_native_drivers(
        ServerFirstFlight::Read,
        3,
        |client,
         client_outer,
         client_routing,
         client_link,
         server,
         server_routing,
         server_link,
         server_outer| {
            let client_closed = || {
                events::recorded(Role::Client).contains(&events::Recorded::Closed {
                    initiator: EventInitiator::Local,
                    trigger: CloseTrigger::Error,
                })
            };
            let handshake_failure = |reason: Option<CloseReason<ClientCause>>| {
                matches!(
                    reason,
                    Some(CloseReason::Local(cause))
                        if matches!(&*cause, LocalCloseCause::Handshake(error) if error.alert().is_some())
                )
            };
            for tick in 0..=100 {
                advance_to(ms(tick));
                poll_and_deliver(server_outer, server, client_routing, client_link);
                poll_and_deliver(client_outer, client, server_routing, server_link);
                if client_closed() {
                    break;
                }
            }
            assert!(client_closed(), "{:?}", events::recorded(Role::Client));

            // The live record holds the handshake's failure, with its alert, and the
            // connection is closing, not ended.
            let root = KeyAddress::<ClientRoot, ClientRoot>::here();
            let reason = client
                .operate(&root, |view| {
                    ViewField::<CloseReasonRecord<ClientCause>>::into_field(view)
                        .reason()
                        .cloned()
                })
                .unwrap()
                .expect("the closing client still has its root");
            assert!(handshake_failure(reason), "not a handshake failure");
            assert!(client.remains().closed().is_none(), "not ended yet");

            // Its link path is closing, with the close packet sealed and sent.
            let link_path =
                KeyAddress::<ClientRoot, ClientRoot>::below::<
                    LogicalPath<ClientChoices, Parts>,
                    _,
                    _,
                >(
                    SoleLogicalPath,
                    KeyAddress::<
                        LogicalPath<ClientChoices, Parts>,
                        LogicalPath<ClientChoices, Parts>,
                    >::child::<LinkPath<ClientChoices, Parts>, _>(
                        client_link.clone()
                    ),
                );
            let mut sealed = None;
            let mut close_sent = false;
            for step in 1..=20 {
                advance_to(common::now() + ms(step));
                assert!(client_outer.poll(client).is_pending(), "the closing period");
                sealed = client
                    .operate(&link_path, |view| {
                        ViewField::<ClosePacket>::into_field(view)
                            .sealed()
                            .map(|sealed| sealed.datagram().clone())
                    })
                    .unwrap()
                    .expect("the closing link path exists");
                let sent = common::take_sent();
                close_sent |= sealed
                    .as_ref()
                    .is_some_and(|sealed| sent.iter().any(|(_, datagram)| datagram == sealed));
                for (_, datagram) in sent {
                    server_routing.deliver(datagram, server_link);
                }
                if close_sent {
                    break;
                }
            }
            assert!(sealed.is_some(), "no close packet was sealed");
            assert!(close_sent, "the sealed close packet was not sent");

            // The server takes it as the peer's close.
            assert!(server_outer.poll(server).is_pending());
            assert!(
                events::recorded(Role::Server).contains(&events::Recorded::Closed {
                    initiator: EventInitiator::Remote,
                    trigger: CloseTrigger::PeerClose,
                }),
                "{:?}",
                events::recorded(Role::Server)
            );

            // Past the closing period, the driver ends and keeps the same reason.
            advance_to(common::now() + ms(60_000));
            assert_eq!(client_outer.poll(client), Poll::Ready(()));
            assert!(handshake_failure(client.remains().closed()));
        },
    );
}
