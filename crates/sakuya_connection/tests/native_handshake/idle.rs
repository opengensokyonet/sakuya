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
    ($driver:expr, $outer:expr, $root:ty, $choices:ty, $role:expr,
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
            .operate(&KeyAddress::<$root, $root>::here(), |view| {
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
                assert_eq!(timers.get(&idle_waker), Some(deadline));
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
        assert!(retained.closed().is_none());
        assert!(!events::recorded($role).contains(&events::Recorded::Closed {
            initiator: EventInitiator::Local,
            trigger: CloseTrigger::IdleTimeout,
        }));
        if !$floor_applies {
            common::take_sent();
            advance_to(earliest_deadline);
            assert_eq!($outer.poll($driver), Poll::Ready(()));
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
            ClientRoot,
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
            ServerRoot,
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
            ClientRoot,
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
            ServerRoot,
            ServerChoices,
            Role::Server,
            ms(2),
            ms(1),
            true
        );
    });
}
