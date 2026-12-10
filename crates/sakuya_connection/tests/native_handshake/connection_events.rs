use sakuya_connection::{
    shared::DrivenFromOutside,
    v1::events::{CloseTrigger, ConnectionState, EventInitiator, KeyChange},
};
use sakuya_wire_v1::header::VERSION;

use super::*;
use common::events::Recorded;

#[test]
fn first_poll_reports_start_before_any_packet_events() {
    with_native_drivers(
        ServerFirstFlight::Read,
        1,
        |_, _, _, _, server, _, _, outer| {
            assert!(events::recorded(Role::Server).is_empty());
            assert!(outer.poll(server).is_pending());

            let start = [
                Recorded::Started,
                Recorded::State(ConnectionState::Attempted),
                Recorded::Version(VERSION),
                Recorded::KeyUpdated(KeyChange {
                    level: EncryptionLevel::Initial,
                    sender: Role::Client,
                    key_phase: None,
                    trigger: None,
                }),
                Recorded::KeyUpdated(KeyChange {
                    level: EncryptionLevel::Initial,
                    sender: Role::Server,
                    key_phase: None,
                    trigger: None,
                }),
            ];
            let recorded = events::recorded(Role::Server);
            assert!(
                recorded.starts_with(&start),
                "start events must precede the preread and outgoing packets: {recorded:?}"
            );
            assert!(
                recorded[start.len()..]
                    .iter()
                    .any(|event| matches!(event, Recorded::Received { .. })),
                "the first poll reported the preread packet: {recorded:?}"
            );

            assert!(outer.poll(server).is_pending());
            assert_eq!(
                events::recorded(Role::Server)
                    .iter()
                    .filter(|event| **event == Recorded::Started)
                    .count(),
                1
            );
        },
    );
}

#[test]
fn dropping_before_first_poll_reports_no_connection_events() {
    with_native_drivers(
        ServerFirstFlight::Read,
        1,
        |_, _, _, _, server, _, _, outer| {
            assert!(events::recorded(Role::Server).is_empty());

            server.driving_dropped();

            assert!(events::recorded(Role::Server).is_empty());
            assert_eq!(outer.poll(server), Poll::Ready(()));
            assert!(events::recorded(Role::Server).is_empty());
        },
    );
}

#[test]
fn dropping_after_first_poll_reports_the_abort_once() {
    with_native_drivers(
        ServerFirstFlight::Read,
        1,
        |_, _, _, _, server, _, _, outer| {
            assert!(outer.poll(server).is_pending());
            let before_drop = events::recorded(Role::Server).len();

            server.driving_dropped();

            let recorded = events::recorded(Role::Server);
            assert_eq!(
                &recorded[before_drop..],
                &[
                    Recorded::Closed {
                        initiator: EventInitiator::Local,
                        trigger: CloseTrigger::Aborted,
                    },
                    Recorded::State(ConnectionState::Closed),
                ]
            );
            assert_eq!(outer.poll(server), Poll::Ready(()));
            assert_eq!(events::recorded(Role::Server), recorded);
        },
    );
}

#[test]
fn a_sealed_close_keeps_receiving_keys_and_draining_releases_both_halves() {
    use std::time::Duration;

    use v1::send_planning::{SendStrategyCore, SendStrategyOf};

    with_native_handshake_drivers(|client, co, _, _, server, sr, sl, so| {
        let close = client
            .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                ViewField::<CloseRequestCell<common::AppClose>>::into_field(view).clone()
            })
            .unwrap()
            .expect("the connected client has a live root");
        close.request(common::AppClose(5));
        poll_and_deliver(co, client, sr, sl);

        let (sends, receives) = client
            .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::into_field(view);
                (keys.send().is_some(), keys.receive().is_some())
            })
            .unwrap()
            .expect("the client remains in the closing period");
        assert_eq!((sends, receives), (false, true));

        assert!(so.poll(server).is_pending());
        let (sends, receives, has_strategy) = server
            .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
                let list_pat![keys, core] = view.into_fields::<List![
                    OneRttKeys<AwsLcBackend, Duration>,
                    SendStrategyCore<SendStrategyOf<ServerChoices, Parts>>,
                ]>();
                (
                    keys.send().is_some(),
                    keys.receive().is_some(),
                    core.strategy().is_some(),
                )
            })
            .unwrap()
            .expect("the server remains in the draining period");
        assert_eq!((sends, receives, has_strategy), (false, false, false));
        let recorded = events::recorded(Role::Server);
        for sender in [Role::Client, Role::Server] {
            assert!(recorded.iter().any(|event| matches!(event,
                Recorded::KeyDiscarded(key) if key.level == EncryptionLevel::OneRtt && key.sender == sender
            )));
        }
    });
}

#[test]
fn a_probe_timeout_reports_recovery_metrics_without_an_ack() {
    use std::time::Duration;

    use nitori_driver_timer::TimerTable;
    use sakuya_connection::kind::Recovery;
    use v1::pto::ProbeTimeout;

    with_native_drivers(
        ServerFirstFlight::Datagrams,
        1,
        |client, outer, _, link, _, _, _, _| {
            let recovery = KeyAddress::<ClientRoot, ClientRoot>::below::<
                LogicalPath<ClientChoices, Parts>,
                _,
                _,
            >(
                SoleLogicalPath,
                KeyAddress::below::<LinkPath<ClientChoices, Parts>, _, _>(
                    link.clone(),
                    KeyAddress::child::<Recovery<ClientChoices, Parts>, _>(()),
                ),
            );
            let deadline = client
                .operate(&recovery, |view| {
                    let waker = ViewField::<ProbeTimeout<Duration>>::waker(&view);
                    ViewField::<TimerTable<TestClock, ConnectionPriority>>::field(&view)
                        .get(&waker)
                        .expect("the first flight armed a PTO")
                })
                .unwrap()
                .expect("the client has a recovery layer");
            let before = events::recorded(Role::Client).len();
            // Leave the server unpolled, so no ACK can reach the client.
            advance_to(deadline);
            assert!(outer.poll(client).is_pending());
            assert!(
                events::recorded(Role::Client)[before..]
                    .iter()
                    .any(|event| matches!(event, Recorded::Metrics { .. }))
            );
        },
    );
}
