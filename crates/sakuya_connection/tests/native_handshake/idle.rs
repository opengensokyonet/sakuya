//! Negotiate the idle timeout over TLS and enforce RFC 9000 §10.1 on the driver.

use std::time::Duration;

use sakuya_connection::{
    clock::MonotonicClock,
    v1::events::{CloseTrigger, EventInitiator},
};
use sakuya_stream_v1::connection::CloseReason;

use super::*;

fn current_pto(role: Role) -> Duration {
    // The fixture has one recovery path. Its peer uses the 25 ms default
    // max_ack_delay. Use the reported RTT estimate and RFC 9002 §6.2.1.
    let metrics = events::last_recovery_metrics(role).expect("the handshake sampled an RTT");
    metrics.smoothed_rtt + (4 * metrics.rtt_variance).max(TestClock.timer_granularity()) + ms(25)
}

macro_rules! assert_negotiated_idle_timeout {
    ($driver:expr, $outer:expr, $choices:ty, $role:expr,
     $local:expr, $peer:expr, $floor_applies:expr) => {{
        let pto = current_pto($role);
        let floor = 3 * pto;
        let advertised = $local.min($peer);
        if $floor_applies {
            assert!($local.max($peer) < floor);
        } else {
            assert!(floor <= advertised);
        }
        let (earliest_deadline, retained) = $driver
            .operate(&sakuya_connection::kind::Open::<$choices, Parts>::at(), |view| {
                let idle_waker = ViewField::<IdleTimeout<Duration>>::waker(&view);
                let list_pat![idle, timers, handles] = view.into_fields::<List![
                    IdleTimeout<Duration>,
                    nitori_driver_timer::TimerTable<TestClock, ConnectionPriority>,
                    ConnectionHandleStateOf<$choices, Parts>,
                ]>();
                assert_eq!(idle.local(), Some($local));
                assert_eq!(idle.peer(), Some($peer));
                assert_eq!(idle.probe_timeout(), pto);
                let period = idle.timeout().expect("both ends advertised an idle timeout");
                if $floor_applies {
                    assert!(period >= floor);
                } else {
                    assert_eq!(period, advertised);
                }
                let deadline = idle.deadline(Duration::checked_add).expect("idle deadline after handshake traffic");
                // An armed timer may still stand at an earlier deadline; it
                // fires then and is rearmed.
                assert!(timers.get(&idle_waker).is_some_and(|at| at <= deadline));
                let restarted_at = deadline - period;
                let earliest_deadline = restarted_at + advertised.max(floor);
                assert!(earliest_deadline > common::now());
                (earliest_deadline, handles.retain_after_end())
            })
            .unwrap()
            .expect("the handshaken connection is live");

        // No packet is delivered after this point: the peer has become silent.
        advance_to(earliest_deadline - Duration::from_nanos(1));
        assert!($outer.poll($driver).is_pending(), "must not expire before the RFC deadline");
        // A timer left at an earlier deadline has fired by now without
        // expiring the connection, and was rearmed at the deadline.
        let (armed, deadline) = $driver
            .operate(&sakuya_connection::kind::Open::<$choices, Parts>::at(), |view| {
                let idle_waker = ViewField::<IdleTimeout<Duration>>::waker(&view);
                let list_pat![idle, timers] = view.into_fields::<List![
                    IdleTimeout<Duration>,
                    nitori_driver_timer::TimerTable<TestClock, ConnectionPriority>,
                ]>();
                (timers.get(&idle_waker), idle.deadline(Duration::checked_add))
            })
            .unwrap()
            .expect("the connection is still live");
        assert_eq!(deadline, Some(earliest_deadline));
        assert_eq!(armed, deadline);
        assert!(retained.closed().is_none());
        assert!(!events::recorded($role).contains(&events::Recorded::Closed {
            initiator: EventInitiator::Local,
            trigger: CloseTrigger::IdleTimeout,
        }));
        if !$floor_applies {
            common::take_sent();
            advance_to(earliest_deadline);
            assert!($outer.poll($driver).is_ready());
            assert!(matches!(retained.closed(), Some(CloseReason::IdleTimeout)));
            assert!(events::recorded($role).contains(&events::Recorded::Closed {
                initiator: EventInitiator::Local,
                trigger: CloseTrigger::IdleTimeout,
            }));
            assert!(common::take_sent().is_empty(), "idle expiry is silent");
        }
    }};
}

macro_rules! with_idle_handshake {
    ($timeouts:expr, |$client:ident, $co:ident, $server:ident, $so:ident| $body:block) => {
        with_native_drivers_with_idle_timeouts(
            ServerFirstFlight::Read,
            1,
            Some($timeouts),
            |$client, $co, cr, cl, $server, sr, sl, $so| {
                run_native_handshake($client, $co, cr, cl, $server, sr, sl, $so);
                // Drain handshake work at the same instant, without adding idle time.
                for _ in 0..8 {
                    poll_and_deliver($co, $client, sr, sl);
                    poll_and_deliver($so, $server, cr, cl);
                }
                $body
            },
        );
    };
}

#[test]
fn client_expires_at_the_shorter_peer_idle_timeout() {
    with_idle_handshake!([30_000, 1_000], |client, co, _server, _so| {
        assert_negotiated_idle_timeout!(
            client,
            co,
            ClientChoices,
            Role::Client,
            ms(30_000),
            ms(1_000),
            false
        );
    });
}

#[test]
fn server_expires_at_the_shorter_peer_idle_timeout() {
    with_idle_handshake!([1_000, 30_000], |_client, _co, server, so| {
        assert_negotiated_idle_timeout!(
            server,
            so,
            ServerChoices,
            Role::Server,
            ms(30_000),
            ms(1_000),
            false
        );
    });
}

#[test]
fn client_does_not_expire_before_three_ptos_when_both_idle_limits_are_smaller() {
    with_idle_handshake!([1, 2], |client, co, _server, _so| {
        assert_negotiated_idle_timeout!(
            client,
            co,
            ClientChoices,
            Role::Client,
            ms(1),
            ms(2),
            true
        );
    });
}

#[test]
fn server_does_not_expire_before_three_ptos_when_both_idle_limits_are_smaller() {
    with_idle_handshake!([1, 2], |_client, _co, server, so| {
        assert_negotiated_idle_timeout!(
            server,
            so,
            ServerChoices,
            Role::Server,
            ms(2),
            ms(1),
            true
        );
    });
}

/// What the server's idle timer stands at.
#[derive(Debug, PartialEq, Eq)]
struct IdleTimer {
    /// The instant its timer table entry is set for.
    armed: Option<Duration>,
    /// The instant the connection ends for having been idle.
    deadline: Option<Duration>,
    /// The timeout in effect.
    period: Duration,
}

fn idle_timer(server: &mut ConnectionDriver<ServerDriver>) -> IdleTimer {
    server
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |view| {
                let idle_waker = ViewField::<IdleTimeout<Duration>>::waker(&view);
                let list_pat![idle, timers] = view.into_fields::<List![
                    IdleTimeout<Duration>,
                    nitori_driver_timer::TimerTable<TestClock, ConnectionPriority>,
                ]>();
                IdleTimer {
                    armed: timers.get(&idle_waker),
                    deadline: idle.deadline(Duration::checked_add),
                    period: idle
                        .timeout()
                        .expect("both ends advertised an idle timeout"),
                }
            },
        )
        .unwrap()
        .expect("the connection is live")
}

macro_rules! retain_server {
    ($server:expr) => {
        $server
            .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
                ViewField::<ConnectionHandleStateOf<ServerChoices, Parts>>::into_field(view)
                    .retain_after_end()
            })
            .unwrap()
            .expect("the connection is live")
    };
}

fn assert_initial_idle_expiry(first_flight: ServerFirstFlight) {
    with_native_drivers_with_idle_timeouts(
        first_flight,
        1,
        Some([30_000, 30_000]),
        |_, _, _, _, server, _, _, outer| {
            let retained = retain_server!(server);
            let deadline = ms(30_000);
            common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
            common::watch_next_held_batch();
            assert!(outer.poll(server).is_pending());
            assert!(!common::take_held_batch().is_empty());
            assert_eq!(
                idle_timer(server),
                IdleTimer {
                    armed: Some(deadline),
                    deadline: Some(deadline),
                    period: ms(30_000),
                }
            );
            advance_to(deadline - Duration::from_nanos(1));
            assert!(outer.poll(server).is_pending());
            assert!(retained.closed().is_none());
            advance_to(deadline);
            assert!(outer.poll(server).is_ready());
            assert!(matches!(retained.closed(), Some(CloseReason::IdleTimeout)));
            assert!(common::take_sent().is_empty(), "idle expiry is silent");
        },
    );
}

#[test]
fn initial_idle_timeout_is_the_same_with_and_without_reading_the_first_flight() {
    assert_initial_idle_expiry(ServerFirstFlight::Datagrams);
    assert_initial_idle_expiry(ServerFirstFlight::Read);
}

#[test]
fn initial_idle_timeout_includes_the_wait_after_reading_the_client_hello() {
    assert_initial_idle_expiry(ServerFirstFlight::ReadThenWait(ms(5_000)));
}

#[test]
fn initial_idle_timeout_already_elapsed_when_the_server_starts() {
    with_native_drivers_with_idle_timeouts(
        ServerFirstFlight::ReadThenWait(ms(30_001)),
        1,
        Some([30_000, 30_000]),
        |_, _, _, _, server, _, _, outer| {
            let retained = retain_server!(server);
            assert_eq!(idle_timer(server).armed, Some(ms(30_000)));
            assert!(outer.poll(server).is_ready());
            assert!(matches!(retained.closed(), Some(CloseReason::IdleTimeout)));
            assert!(common::take_sent().is_empty(), "idle expiry is silent");
        },
    );
}

fn ping_payload() -> Vec<u8> {
    use sakuya_wire_v1::frame::ping::{PingFrame, codec::write_ping_frame};

    let mut payload = Vec::new();
    write_ping_frame(&mut payload, PingFrame);
    payload.resize(MIN_DATAGRAM_SIZE, 0);
    payload
}

/// Route `payload` over `link` as if it had arrived at `at`.
fn deliver_arrived_at(routing: &Routing, payload: Bytes, link: &TestLinkId, at: Duration) {
    use sakuya_link::{ArrivalFacts, ReceivedDatagram};

    routing.router.route(ReceivedDatagram::new(
        &payload[..],
        ArrivalFacts::new(TestLink(link.clone()), at, None),
    ));
}

#[test]
fn a_later_deadline_leaves_the_timer_early_and_the_connection_ends_at_the_new_deadline() {
    with_native_drivers_with_idle_timeouts(
        ServerFirstFlight::Read,
        1,
        Some([1_000, 1_000]),
        |client, co, cr, cl, server, sr, sl, so| {
            run_native_handshake(client, co, cr, cl, server, sr, sl, so);
            for _ in 0..8 {
                poll_and_deliver(co, client, sr, sl);
                poll_and_deliver(so, server, cr, cl);
            }
            let retained = retain_server!(server);
            let before = idle_timer(server);
            let old_deadline = before.armed.expect("the handshake armed the timer");
            assert_eq!(before.period, ms(1_000));
            let start = common::now();
            assert!(old_deadline > start + ms(300));

            // A packet well before the old deadline moves the deadline later;
            // the timer is not rearmed.
            advance_to(start + ms(300));
            sr.deliver(migration::seal(server, 100, &ping_payload()), sl);
            assert!(so.poll(server).is_pending());
            let new_deadline = start + ms(300) + before.period;
            assert!(old_deadline < new_deadline);
            assert_eq!(
                idle_timer(server),
                IdleTimer {
                    armed: Some(old_deadline),
                    deadline: Some(new_deadline),
                    period: before.period,
                },
                "the timer stays at the old deadline"
            );

            // At the old deadline the timer fires, finds the deadline later,
            // and is rearmed there without ending the connection.
            advance_to(old_deadline);
            assert!(so.poll(server).is_pending());
            assert!(retained.closed().is_none());
            assert_eq!(
                idle_timer(server),
                IdleTimer {
                    armed: Some(new_deadline),
                    deadline: Some(new_deadline),
                    period: before.period,
                },
                "the timer is rearmed at the new deadline"
            );

            // The connection ends silently at the new deadline, not before.
            advance_to(new_deadline - Duration::from_nanos(1));
            assert!(so.poll(server).is_pending());
            assert!(retained.closed().is_none());
            common::take_sent();
            advance_to(new_deadline);
            assert!(so.poll(server).is_ready());
            assert!(matches!(retained.closed(), Some(CloseReason::IdleTimeout)));
            assert!(
                events::recorded(Role::Server).contains(&events::Recorded::Closed {
                    initiator: EventInitiator::Local,
                    trigger: CloseTrigger::IdleTimeout,
                })
            );
            assert!(common::take_sent().is_empty(), "idle expiry is silent");
        },
    );
}

#[test]
fn an_ack_eliciting_send_before_the_restart_leaves_the_deadline_in_place() {
    use sakuya_connection::v1::migration::SwitchTiming;

    migration::with_migration_handshake_with_idle_timeouts(
        Some([1_000, 1_000]),
        |server, routing, original, outer, [candidate]| {
            common::set_migration(common::TestAdmission::Accept, SwitchTiming::AfterValidation);
            let retained = retain_server!(server);
            let before = idle_timer(server);
            let old_deadline = before.armed.expect("the handshake armed the timer");
            assert_eq!(before.period, ms(1_000));

            // A packet stamped later than the old deadline restarts the timer
            // far ahead of the clock; the armed timer is not rearmed.
            let restart = old_deadline + ms(500);
            deliver_arrived_at(
                routing,
                migration::seal(server, 100, &ping_payload()),
                original,
                restart,
            );
            assert!(outer.poll(server).is_pending());
            let far_deadline = restart + before.period;
            assert_eq!(
                idle_timer(server),
                IdleTimer {
                    armed: Some(old_deadline),
                    deadline: Some(far_deadline),
                    period: before.period,
                },
                "the timer stays at the old deadline"
            );

            // The old deadline fires and the timer is rearmed for the restart.
            advance_to(old_deadline);
            assert!(outer.poll(server).is_pending());
            assert_eq!(
                idle_timer(server),
                IdleTimer {
                    armed: Some(far_deadline),
                    deadline: Some(far_deadline),
                    period: before.period,
                },
            );

            // A packet from a new path, processed while the restart is still
            // ahead of the clock, leaves the restart as it is; the PATH_CHALLENGE
            // the server answers it with is stamped before the restart and does
            // not move the deadline back.
            let sent_at = old_deadline + ms(10);
            assert!(sent_at < restart);
            advance_to(sent_at);
            common::take_sent();
            routing.deliver(migration::seal(server, 101, &ping_payload()), &candidate);
            assert!(outer.poll(server).is_pending());
            assert!(
                !common::take_sent().is_empty(),
                "the server sent a PATH_CHALLENGE on the candidate"
            );
            let earlier_deadline = sent_at + before.period;
            assert!(earlier_deadline < far_deadline);
            assert_eq!(
                idle_timer(server),
                IdleTimer {
                    armed: Some(far_deadline),
                    deadline: Some(far_deadline),
                    period: before.period,
                },
                "the earlier send leaves the armed deadline in place"
            );

            // Because the earlier send was ignored, it also did not mark a send
            // since `restart`: when the candidate resends its PATH_CHALLENGE
            // after `restart`, that first send after `restart` moves the
            // deadline forward without ending the connection at `far_deadline`.
            advance_to(earlier_deadline);
            common::take_sent();
            assert!(outer.poll(server).is_pending());
            assert!(retained.closed().is_none());
            assert!(
                !common::take_sent().is_empty(),
                "the candidate resent PATH_CHALLENGE after the restart"
            );
            let resumed_deadline = earlier_deadline + before.period;
            assert_eq!(
                idle_timer(server),
                IdleTimer {
                    armed: Some(far_deadline),
                    deadline: Some(resumed_deadline),
                    period: before.period,
                },
                "the first send after the restart moves the deadline forward"
            );

            // At `far_deadline` the timer fires and rearms at `resumed_deadline`.
            advance_to(far_deadline);
            assert!(outer.poll(server).is_pending());
            assert!(retained.closed().is_none());
            assert_eq!(
                idle_timer(server),
                IdleTimer {
                    armed: Some(resumed_deadline),
                    deadline: Some(resumed_deadline),
                    period: before.period,
                },
            );

            // The connection ends silently at `resumed_deadline`.
            advance_to(resumed_deadline - Duration::from_nanos(1));
            assert!(outer.poll(server).is_pending());
            assert!(retained.closed().is_none());
            advance_to(resumed_deadline);
            assert!(outer.poll(server).is_ready());
            assert!(matches!(retained.closed(), Some(CloseReason::IdleTimeout)));
        },
    );
}

fn retry_packet(source: sakuya_wire_v1::connection_id::ConnectionId) -> Vec<u8> {
    use sakuya_packet_protection_v1::retry::compute_retry_integrity_tag;
    use sakuya_wire_v1::header::codec::write_retry_packet_without_tag;

    let mut wire = Vec::new();
    write_retry_packet_without_tag(&mut wire, 0, cid(&CLIENT_CID), source, b"retry-token");
    let tag = compute_retry_integrity_tag(&AwsLcBackend, &cid(&CLIENT_DCID), &wire).unwrap();
    wire.extend_from_slice(&tag);
    wire
}

fn client_idle(client: &mut ConnectionDriver<ClientDriver>) -> IdleTimeout<Duration> {
    client
        .operate(
            &sakuya_connection::kind::Open::<ClientChoices, Parts>::at(),
            |view| ViewField::<IdleTimeout<Duration>>::field(&view).clone(),
        )
        .unwrap()
        .expect("the client is open")
}

const RETRY_IDLE_MS: u32 = 30_000;

#[test]
fn the_native_client_restarts_idle_on_retry_and_the_next_initial() {
    with_native_drivers_with_idle_timeouts(
        ServerFirstFlight::Datagrams,
        1,
        Some([RETRY_IDLE_MS; 2]),
        |client, outer, routing, link, _, _, _, _| {
            // The fixture sent the first Initial without advancing the clock.
            let first_at = common::now();
            let period = ms(u64::from(RETRY_IDLE_MS));
            assert_eq!(
                client_idle(client).deadline(Duration::checked_add),
                Some(first_at + period)
            );

            let retry_at = ms(100);
            advance_to(retry_at);
            routing.deliver(retry_packet(cid(&SERVER_CID)).into(), link);
            common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
            common::watch_next_held_batch();
            advance_to(ms(105));
            assert!(outer.poll(client).is_pending());
            let retry = client_idle(client);
            assert_eq!(
                retry.deadline(Duration::checked_add),
                Some(retry_at + period)
            );
            // With initial variation RTT/2, the PTO is 3 RTTs plus the
            // default 25 ms max_ack_delay (RFC 9002 §6.2.1).
            assert_eq!(retry.probe_timeout(), 3 * (retry_at - first_at) + ms(25));
            assert!(
                common::take_held_batch()
                    .iter()
                    .any(|bytes| starts_with_initial(bytes))
            );
            assert!(common::take_sent().is_empty());

            advance_to(ms(110));
            common::release_held_send();
            assert!(outer.poll(client).is_pending());
            let (accepted_at, _) = common::take_sent()
                .into_iter()
                .find(|(_, bytes)| starts_with_initial(bytes))
                .expect("the link accepted the retried Initial");
            assert_eq!(accepted_at, common::now());
            let deadline = accepted_at + period;
            assert_eq!(
                client_idle(client).deadline(Duration::checked_add),
                Some(deadline)
            );

            advance_to(ms(120));
            routing.deliver(retry_packet(cid(&[0x42; 8])).into(), link);
            assert!(outer.poll(client).is_pending());
            assert_eq!(
                client_idle(client).deadline(Duration::checked_add),
                Some(deadline)
            );
            assert!(common::take_sent().is_empty());
        },
    );
}

#[test]
fn an_invalid_retry_leaves_the_initial_idle_deadline_in_place() {
    with_native_drivers_with_idle_timeouts(
        ServerFirstFlight::Datagrams,
        1,
        Some([RETRY_IDLE_MS; 2]),
        |client, outer, routing, link, _, _, _, _| {
            let deadline = common::now() + ms(u64::from(RETRY_IDLE_MS));
            assert_eq!(
                client_idle(client).deadline(Duration::checked_add),
                Some(deadline)
            );

            let mut invalid = retry_packet(cid(&SERVER_CID));
            *invalid.last_mut().unwrap() ^= 1;
            advance_to(ms(100));
            routing.deliver(invalid.into(), link);
            assert!(outer.poll(client).is_pending());
            assert_eq!(
                client_idle(client).deadline(Duration::checked_add),
                Some(deadline)
            );
            assert!(common::take_sent().is_empty());
        },
    );
}
