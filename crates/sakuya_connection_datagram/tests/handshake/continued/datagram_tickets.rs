//! Follow a pending ticket across a real early-data decision and handoff.

use super::*;
use datagram::owner::SelectedDatagrams;
use kasen_handshake::client::engine::EarlyDataOutcome;
use sakuya_connection::{
    shared::SharedConnectionDriver,
    v1::continuation::{ContinueFrom, Start},
};
use sakuya_wire_v1::encryption_level::EncryptionLevel;

type Selected = SelectedDatagrams<LateChoices, Parts, OwnedDatagramQueuesFamily>;

struct ContinueQueues(EarlyDataOutcome);

impl ContinueFrom<LateChoices, Parts, Selected> for ContinueQueues {
    type Next = Selected;

    fn continue_from(
        self,
        previous: Option<Selected>,
        start: &mut Start<'_, LateChoices, Parts>,
    ) -> Selected {
        match self.0 {
            EarlyDataOutcome::Accepted => previous
                .expect("the client keeps the active queues on acceptance")
                .map::<OwnedDatagramQueuesFamily>(
                    |_| panic!("the client already sent a DATAGRAM"),
                    |queues| queues,
                    |_| panic!("an accepted layer is still open"),
                ),
            EarlyDataOutcome::Rejected => {
                assert!(previous.is_none());
                UseDatagrams::<OwnedDatagramQueuesFamily>::new(Default::default())
                    .continue_from(previous, start)
            }
            EarlyDataOutcome::NotOffered => panic!("the client offered early data"),
        }
    }
}

#[test]
fn accepted_ticket_survives_map_and_settles_through_a_shared_handle() {
    follow_ticket(EarlyDataOutcome::Accepted);
}

#[test]
fn rejected_ticket_keeps_its_result_after_the_replacement_is_shared() {
    follow_ticket(EarlyDataOutcome::Rejected);
}

fn follow_ticket(expected: EarlyDataOutcome) {
    let Resume {
        started,
        client_tls,
        server_tls,
        client_link,
        server_link,
        client_route,
        ..
    } = resume_pair();
    let mut tls: ClientHandshake<LateClient, _> =
        ClientHandshake::new(started.handshake, client_tls, MessageLimits::default());
    let transport = Rc::new(RefCell::new(started.driver));
    let observer = ConnectionHandle::new(transport.clone());
    let mut client = Running::new(SharedConnectionDriver::new(transport));
    let outer = Outer::new();
    let mut cx = Context::from_waker(outer.waker());
    let early = until("early writes", || poll_client!(client, tls, cx));
    assert_eq!(early.unwrap(), Selection::EarlyWrite);
    let streams = || UseStreams::<OwnedStreamSetFamily>::new(Default::default());
    let mut client = client
        .select(
            streams(),
            UseDatagrams::<OwnedDatagramQueuesFamily>::new(Default::default()),
        )
        .unwrap();
    let first = until("the Initial flight", || {
        assert!(poll_client!(client, tls, cx).is_pending());
        let packets = common::take_sent();
        if packets.is_empty() {
            Poll::Pending
        } else {
            Poll::Ready(packets)
        }
    });

    // No server has run yet. Writing this frame cannot produce its ACK.
    let ticket = client
        .with_datagram_access(|mut access| {
            access
                .send_with(
                    Bytes::from_static(b"early"),
                    &Urgency::default(),
                    &AnyActiveLinkPath,
                )
                .unwrap()
        })
        .unwrap();
    let mut packets = Vec::new();
    until("the early DATAGRAM on the wire", || {
        assert!(poll_client!(client, tls, cx).is_pending());
        packets.extend(common::take_sent());
        if client.with_datagram_access(|access| access.state(&ticket))
            == Some(Some(DatagramState::Sent))
        {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    });
    assert!(!packets.is_empty());
    assert!(events::recorded(Role::Client).iter().any(|event| matches!(
        event,
        events::Recorded::Sent {
            level: EncryptionLevel::ZeroRtt,
            whole: true,
            ..
        }
    )));
    let waiter = Outer::new();
    let mut wait = Context::from_waker(waiter.waker());
    assert_eq!(
        client.with_datagram_access(|mut access| access.poll_settled(&ticket, &mut wait)),
        Some(Some(Poll::Pending))
    );
    assert_eq!(waiter.wakes(), 0);

    let mut parameters = extension(Role::Server);
    if expected == EarlyDataOutcome::Rejected {
        // The original server ticket remembers a higher DATAGRAM limit.
        parameters.transport_parameters =
            list![Some(MaxDatagramFrameSize::new(VarInt::from_u32(1200)))];
    }
    let Peer {
        started,
        server_route,
    } = start_peer(first, &server_link, parameters);
    for (_, packet) in packets {
        server_route.deliver(packet, &server_link);
    }
    let mut server = driving::share(started, server_tls, |driver| Rc::new(RefCell::new(driver)));
    let handle = ConnectionHandle::new(server.connection);
    let server_outer = Outer::new();
    let mut poll_server = || {
        assert!(server_outer.poll(&mut server.driver).is_pending());
        deliver(&client_route, &client_link);
    };
    let established = until("the established layer", || {
        poll_server();
        let step = poll_client!(client, tls, cx);
        deliver(&server_route, &server_link);
        step
    });
    assert_eq!(established.unwrap(), Selection::Established);
    let Poll::Ready(Ok(facts)) = poll_now(observer.handshake_completed()) else {
        panic!("the handshake must have decided on early data");
    };
    assert_eq!(facts.early_data, expected);
    let client = client.select(streams(), ContinueQueues(expected)).unwrap();
    let mut shared = client
        .share_established(|slot| Rc::new(RefCell::new(slot)))
        .unwrap();
    let mut application = shared.handle.clone();
    let mut exchange = || {
        poll_server();
        assert!(outer.poll(&mut shared.driver).is_pending());
        shared
            .driver
            .with_driver(|driver| {
                assert!(tls.poll(driver, &mut cx).is_pending());
            })
            .unwrap();
        assert!(outer.poll(&mut shared.driver).is_pending());
        deliver(&server_route, &server_link);
    };
    let layer = until("server completion", || {
        exchange();
        poll_now(handle.established())
    })
    .unwrap();

    match expected {
        EarlyDataOutcome::Accepted => {
            let data: datagram::ServerReceivedDatagram = until("the early DATAGRAM", || {
                exchange();
                poll_now(layer.datagram_reader().recv())
            })
            .unwrap();
            assert!(data.received_zero_rtt());
            assert_eq!(data.into_bytes(), Bytes::from_static(b"early"));
            let settlement = until("the early DATAGRAM acknowledgment", || {
                exchange();
                application
                    .with_datagram_access(|mut access| {
                        access.poll_settled(&ticket, &mut wait).unwrap()
                    })
                    .unwrap()
            });
            assert_eq!(settlement, DatagramSettlement::Acknowledged);
            assert_eq!(
                shared
                    .handle
                    .with_datagram_access(|access| access.state(&ticket)),
                Some(Some(DatagramState::Acknowledged))
            );
            assert_eq!(
                application
                    .with_datagram_access(|mut access| access.withdraw(ticket))
                    .unwrap()
                    .unwrap(),
                WithdrawReport::Consumed
            );
        }
        EarlyDataOutcome::Rejected => {
            let settlement = until("the old layer's final result", || {
                exchange();
                ticket
                    .finished_settlement()
                    .map_or(Poll::Pending, Poll::Ready)
            });
            assert_eq!(settlement, DatagramSettlement::Lost);
            assert_eq!(ticket.finished_state(), Some(DatagramState::Lost));
            assert!(poll_now(layer.datagram_reader().recv()).is_pending());
            let ticket = application
                .with_datagram_access(|mut access| {
                    let fresh = access
                        .send_with(
                            Bytes::from_static(b"fresh"),
                            &Urgency::default(),
                            &AnyActiveLinkPath,
                        )
                        .unwrap();
                    assert_eq!(access.state(&ticket), None);
                    let old = access.withdraw(ticket).unwrap_err();
                    assert_eq!(access.state(&fresh), Some(DatagramState::Waiting));
                    assert_eq!(access.withdraw(fresh).unwrap(), WithdrawReport::Withdrawn);
                    old
                })
                .unwrap();
            assert_eq!(
                ticket.withdraw_finished().unwrap(),
                WithdrawReport::Consumed
            );
        }
        EarlyDataOutcome::NotOffered => unreachable!(),
    }
    assert!(waiter.wakes() > 0);
    drop(shared.driver);
    assert!(application.with_datagrams(|_, _| ()).is_none());
}
