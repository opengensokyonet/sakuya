//! The connection driver's three ends after a handshake: the root ends,
//! the driving future is dropped, an operation panics. In each the
//! connection handle's records stay outside the tree and its waits wake.
//! An application close request is applied before what was received. A
//! failed handshake closes, sends its close and ends after the closing period.
//! A closing and a draining connection each end when their last link path's
//! period is over, not at the idle timeout.

use std::panic::{AssertUnwindSafe, catch_unwind};

use nitori_driver::driver::OperateError;
use sakuya_connection::v1::{
    close::LocalCloseCause,
    close_packet::ClosePacket,
    close_request::ApplicationCloseRequest,
    events::{CloseTrigger, EventInitiator},
};
use sakuya_stream_v1::{
    connection::{AbortCause, CloseReason},
    waker_registration::WakerRegistration,
};
use sakuya_test_support::connection_driver::application_close;

use super::*;

type ServerConnection = ConnectionDriver<ServerDriver>;

/// Register `waiter`'s waker with the server's connection handle state.
#[must_use = "dropping the registration withdraws it"]
fn wait_on_handle_state(server: &mut ServerConnection, waiter: &Outer) -> WakerRegistration {
    let mut task = Some(waiter.waker().clone());
    server
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            ViewField::<ConnectionHandleStateOf<ServerChoices, Parts>>::into_field(view)
                .register_waker(task.take().unwrap())
        })
        .unwrap()
        .expect("the connected server has a live root")
}

#[test]
fn the_root_ending_hands_the_records_out_and_wakes_waits() {
    with_native_handshake(|server, _, link, outer| {
        let waiter = Outer::new();
        let _waiting = wait_on_handle_state(server, &waiter);
        common::end_link(link);

        assert!(outer.poll(server).is_ready());
        assert!(waiter.wakes() > 0);
        assert!(matches!(
            ended::closed(server),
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
        let _waiting = wait_on_handle_state(server, &waiter);

        drop_driving(server);

        assert!(waiter.wakes() > 0);
        assert!(matches!(
            ended::closed(server),
            Some(CloseReason::Aborted(AbortCause::DriverDropped))
        ));
        assert!(outer.poll(server).is_ready());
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
        let _waiting = wait_on_handle_state(server, &waiter);
        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        let woken = outer.wakes();

        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let _ = server.operate(&root, |_| panic!("an operation panics"));
        }));
        assert!(unwound.is_err());
        assert!(outer.wakes() > woken, "the driving future is woken");
        // The tree is dropped at the driver's next entry, not before.
        assert_eq!(waiter.wakes(), 0);

        assert!(outer.poll(server).is_ready());
        assert!(waiter.wakes() > 0);
        assert!(matches!(
            ended::closed(server),
            Some(CloseReason::Aborted(AbortCause::Panicked))
        ));
        // The entry above dropped the tree; later entries still report the
        // panic.
        assert_eq!(server.operate(&root, |_| ()), Err(OperateError::Panicked));
    });
}

#[test]
fn a_panic_before_a_named_operation_wakes_the_driving_future_which_then_ends() {
    assert_named_operation_panic_ends(false);
}

#[test]
fn a_panic_after_a_named_operation_wakes_the_driving_future_which_then_ends() {
    assert_named_operation_panic_ends(true);
}

fn assert_named_operation_panic_ends(run_operation: bool) {
    with_native_handshake(|server, _, _, outer| {
        let waiter = Outer::new();
        let _waiting = wait_on_handle_state(server, &waiter);
        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        let woken = outer.wakes();

        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let _ = server.operate_named::<()>(|mut operations| {
                if run_operation {
                    let open = sakuya_connection::kind::Open::<ServerChoices, Parts>::at();
                    operations
                        .publish_peer_parameters(&open, |_| ())
                        .expect("the named operation succeeds")
                        .expect("the connected server is open");
                }
                panic!("the outer named-operation closure panics");
            });
        }));
        let panic = unwound.expect_err("the panic must unwind through operate_named");
        assert_eq!(
            panic.downcast_ref::<&str>().copied(),
            Some("the outer named-operation closure panics")
        );
        assert!(outer.wakes() > woken, "the driving future is woken");

        assert!(outer.poll(server).is_ready());
        assert!(waiter.wakes() > 0);
        assert!(matches!(
            ended::closed(server),
            Some(CloseReason::Aborted(AbortCause::Panicked))
        ));
        assert_eq!(
            server.lend::<_, nitori_driver::need::Ref<ApplicationCloseRequest>, _>(&root, |_| ()),
            Err(OperateError::Panicked)
        );
    });
}

#[test]
fn a_panic_keeps_a_reason_already_recorded() {
    with_native_handshake(|server, _, _, outer| {
        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        application_close::close(server, common::AppClose(7));
        assert!(outer.poll(server).is_pending(), "the server is closing");

        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let _ = server.operate(&root, |_| panic!("an operation panics"));
        }));
        assert!(unwound.is_err());
        assert!(outer.poll(server).is_ready());
        assert!(matches!(
            ended::closed(server),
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
            application_close::close(server, common::AppClose(9));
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
            // The client's datagrams are kept from the poll it closes in: the close
            // packet goes out in that poll.
            let mut sent_when_closed = Vec::new();
            for tick in 0..=100 {
                advance_to(ms(tick));
                poll_and_deliver(server_outer, server, client_routing, client_link);
                assert!(client_outer.poll(client).is_pending());
                let sent = common::take_sent();
                if client_closed() {
                    sent_when_closed = sent;
                    break;
                }
                for (_, datagram) in sent {
                    server_routing.deliver(datagram, server_link);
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
            assert!(ended::closed(client).is_none(), "not ended yet");

            // Its link path is closing, with the close packet sealed and sent.
            let link_path =
                LogicalPath::<ClientChoices, Parts>::below(
                    SoleLogicalPath,
                    KeyAddress::<
                        LogicalPath<ClientChoices, Parts>,
                        LogicalPath<ClientChoices, Parts>,
                    >::child::<LinkPath<ClientChoices, Parts>, _>(
                        client_link.clone()
                    ),
                );
            let (closing, sealed) = client
                .operate(&link_path, |view| {
                    let list_pat![expiry, close] = view.into_fields::<List![
                        sakuya_connection::role::driver::LinkPathExpiry<std::time::Duration>,
                        ClosePacket,
                    ]>();
                    (
                        expiry.is_closing(),
                        close.sealed().map(|sealed| sealed.datagram().clone()),
                    )
                })
                .unwrap()
                .expect("the closing link path exists");
            assert!(closing, "the link path is closing");
            let sealed = sealed.expect("no close packet was sealed");
            assert!(
                sent_when_closed
                    .iter()
                    .any(|(_, datagram)| *datagram == sealed),
                "the sealed close packet was not sent"
            );
            for (_, datagram) in sent_when_closed {
                server_routing.deliver(datagram, server_link);
            }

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
            assert!(client_outer.poll(client).is_ready());
            assert!(handshake_failure(ended::closed(client)));
        },
    );
}

/// The client closes after the handshake and the server drains on its close;
/// each driver ends at the instant its link path's period is over, long
/// before the idle timeout.
#[test]
fn closing_and_draining_end_with_the_last_link_path() {
    with_native_handshake_drivers(
        |client,
         client_outer,
         _,
         client_link,
         server,
         server_routing,
         server_link,
         server_outer| {
            application_close::close(client, common::AppClose(5));
            assert!(client_outer.poll(client).is_pending());
            for (_, datagram) in common::take_sent() {
                server_routing.deliver(datagram, server_link);
            }
            assert!(server_outer.poll(server).is_pending());

            let client_end = client
                .operate(
                    &LogicalPath::<ClientChoices, Parts>::below(
                        SoleLogicalPath,
                        KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(client_link.clone()),
                    ),
                    |view| {
                        let expiry = ViewField::<
                            sakuya_connection::role::driver::LinkPathExpiry<std::time::Duration>,
                        >::field(&view);
                        assert!(expiry.is_closing());
                        expiry
                            .end_time()
                            .expect("the closing link path has a deadline")
                    },
                )
                .unwrap()
                .expect("the closing client has its link path");
            let server_end = server
                .operate(
                    &LogicalPath::<ServerChoices, Parts>::below(
                        SoleLogicalPath,
                        KeyAddress::child::<LinkPath<ServerChoices, Parts>, _>(server_link.clone()),
                    ),
                    |view| {
                        let expiry = ViewField::<
                            sakuya_connection::role::driver::LinkPathExpiry<std::time::Duration>,
                        >::field(&view);
                        assert!(expiry.is_closing());
                        expiry
                            .end_time()
                            .expect("the draining link path has a deadline")
                    },
                )
                .unwrap()
                .expect("the draining server has its link path");
            assert!(
                server
                    .operate(
                        &KeyAddress::<ServerRoot, ServerRoot>::child::<
                            sakuya_connection::kind::BeforeDraining<ServerChoices, Parts>,
                            _,
                        >(()),
                        |_| (),
                    )
                    .unwrap()
                    .is_none(),
                "the server entered draining"
            );

            let (mut client_ended, mut server_ended) = (None, None);
            while client_ended.is_none() || server_ended.is_none() {
                assert!(
                    common::now() < ms(1_000),
                    "a driver did not end within a second"
                );
                advance_to(common::now() + ms(1));
                common::take_sent();
                if client_ended.is_none() && client_outer.poll(client).is_ready() {
                    client_ended = Some(common::now());
                }
                if server_ended.is_none() && server_outer.poll(server).is_ready() {
                    server_ended = Some(common::now());
                }
            }
            for (ended, end) in [(client_ended, client_end), (server_ended, server_end)] {
                let ended = ended.expect("both ended");
                assert!(
                    end <= ended && ended < end + ms(1),
                    "ended at {ended:?}, the period at {end:?}"
                );
            }
        },
    );
}
