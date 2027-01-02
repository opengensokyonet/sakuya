//! Connections with and without keep-alive past their idle timeout, which
//! the fixtures set to thirty seconds on both sides.
#![recursion_limit = "1024"]

#[path = "../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[path = "../../sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;
#[path = "idle_timeout/pair.rs"]
mod pair;
include!("../../sakuya_connection/tests/common/choices.rs");

use std::{cell::Cell, pin::pin, task::Poll, time::Duration};

use common::{Outer, TestLink, TestReceiver, ms};
use fixtures::{ClientConfiguration, ServerConfiguration, poll_now};
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    clock::{ConnectionChoices, MonotonicClock},
    prelude::*,
    v1::{self, close::LocalCloseCause, retry::ContinueOnRetry},
};
use sakuya_connection_keep_alive::{KeepAliveInterval, keep_alive};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::role::Role;

use pair::Pair;

// Count timers when they are created, even if a ready close prevents
// the next timer from ever being polled.
thread_local! {
    static TIMERS: Cell<usize> = const { Cell::new(0) };
}

/// Counts timers created on the shared test clock.
#[derive(Clone, Debug)]
pub struct TestClock;

impl MonotonicClock for TestClock {
    type Instant = Duration;
    type Sleep = common::TestSleep;

    fn now(&self) -> Duration {
        common::TestClock.now()
    }

    fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
        common::TestClock.checked_add(at, by)
    }

    fn sleep_until(&self, at: Duration) -> Self::Sleep {
        TIMERS.set(TIMERS.get() + 1);
        common::TestClock.sleep_until(at)
    }

    fn timer_granularity(&self) -> Duration {
        common::TestClock.timer_granularity()
    }
}

choices!(
    pub ClientChoices,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents
);
choices!(
    pub ServerChoices,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);

pub(crate) type ExtensionArgs = ();

fn connection_args<A>(base: A, (): ExtensionArgs) -> sakuya_wire::parts::List![A] {
    sakuya_wire::parts::list![base]
}

pub(crate) struct ClientHost;
sakuya_connection::composition!(impl for ClientHost: client ClientChoices, [v1::Part]);
pub(crate) struct ServerHost;
sakuya_connection::composition!(impl for ServerHost: server ServerChoices, [v1::Part]);

const IDLE_TIMEOUT_MS: u64 = 30_000;

fn both_timed_out(pair: &mut Pair) -> bool {
    let client = matches!(
        poll_now(pair.client.closed()),
        Poll::Ready(CloseReason::IdleTimeout)
    );
    let server = matches!(
        poll_now(pair.server.closed()),
        Poll::Ready(CloseReason::IdleTimeout)
    );
    client && server
}

fn packets_sent(role: Role) -> usize {
    common::events::sent_details(role).len()
}

#[test]
fn a_silent_connection_without_keep_alive_times_out() {
    let mut pair = Pair::new((), ());
    pair.run_for(ms(1_000));
    let sent = packets_sent(Role::Client);
    assert!(pair.run_until(ms(IDLE_TIMEOUT_MS + 2_000), both_timed_out));
    assert!(common::now() >= ms(IDLE_TIMEOUT_MS));
    assert_eq!(
        packets_sent(Role::Client),
        sent,
        "the idle connection sends nothing"
    );
}

/// Either side keeps the connection alive for both, for as long as it runs
/// `keep_alive`.
#[test]
fn a_silent_connection_with_keep_alive_outlives_its_idle_timeout() {
    let outer = Outer::new();
    for role in [Role::Client, Role::Server] {
        let mut pair = Pair::new((), ());
        {
            let interval = KeepAliveInterval::default();
            let (client, server) = (pair.client.clone(), pair.server.clone());
            let mut client = Box::pin(keep_alive(client, interval));
            let mut server = Box::pin(keep_alive(server, interval));
            let closed = pair.run_until(ms(4 * IDLE_TIMEOUT_MS), |_| match role {
                Role::Client => outer.poll(&mut client).is_ready(),
                Role::Server => outer.poll(&mut server).is_ready(),
            });
            assert!(!closed, "{role:?}");
        }
        assert!(poll_now(pair.client.closed()).is_pending(), "{role:?}");
        assert!(poll_now(pair.server.closed()).is_pending(), "{role:?}");

        // Without it, the idle timeout is back.
        let limit = common::now() + ms(IDLE_TIMEOUT_MS + 2_000);
        assert!(pair.run_until(limit, both_timed_out), "{role:?}");
    }
}

/// A PING for which no acknowledgment comes does not put the idle timeout
/// off for ever.
#[test]
fn keep_alive_ends_when_the_peer_is_gone() {
    let outer = Outer::new();
    let mut pair = Pair::new((), ());
    pair.run_for(ms(1_000));
    pair.loses = Box::new(|_, _, _| true);
    let mut keep_alive = Box::pin(keep_alive(
        pair.client.clone(),
        KeepAliveInterval::default(),
    ));
    let mut reason = None;
    let limit = common::now() + ms(2 * IDLE_TIMEOUT_MS);
    pair.run_until(limit, |_| {
        if let Poll::Ready(closed) = outer.poll(&mut keep_alive) {
            reason = Some(closed);
        }
        reason.is_some()
    });
    assert!(
        matches!(reason, Some(CloseReason::IdleTimeout)),
        "{reason:?}"
    );
}

#[test]
fn keep_alive_returns_the_reason_at_once_when_the_connection_closes() {
    let mut pair = Pair::new((), ());
    pair.run_for(ms(1_000));
    let mut keep_alive = pin!(keep_alive(
        pair.client.clone(),
        KeepAliveInterval::default(),
    ));
    let outer = Outer::new();
    assert!(outer.poll(&mut keep_alive).is_pending());

    let now = common::now();
    let before = outer.wakes();
    pair.client.close(common::AppClose(7));
    pair.exchange();
    assert_eq!(common::now(), now);
    assert!(outer.wakes() > before, "close did not wake keep_alive");
    let Poll::Ready(CloseReason::Local(cause)) = outer.poll(&mut keep_alive) else {
        panic!("keep_alive goes on after the close");
    };
    assert!(matches!(
        &*cause,
        LocalCloseCause::Application(common::AppClose(7))
    ));
}

#[test]
fn close_wins_when_the_interval_is_also_due() {
    let mut pair = Pair::new((), ());
    pair.run_for(ms(1_000));
    let outer = Outer::new();
    let interval = KeepAliveInterval::default();
    let mut task = pin!(keep_alive(pair.client.clone(), interval));
    let timers = TIMERS.get();
    assert!(outer.poll(&mut task).is_pending());
    assert_eq!(TIMERS.get(), timers + 1, "armed the first interval");
    let before = outer.wakes();
    common::advance_to(common::now() + interval.get());
    assert!(outer.wakes() > before, "the interval is due");
    pair.client.close(common::AppClose(9));
    // Only poll keep_alive. The driver cannot create timers here, and
    // taking the PING branch would arm another interval before returning.
    let timers = TIMERS.get();
    let Poll::Ready(CloseReason::Local(cause)) = outer.poll(&mut task) else {
        panic!("keep_alive did not return the close at the deadline");
    };
    assert_eq!(TIMERS.get(), timers, "rearmed keep-alive after close");
    assert!(matches!(
        &*cause,
        LocalCloseCause::Application(common::AppClose(9))
    ));
}

#[test]
fn a_v1_connection_lends_the_ping_capability() {
    use nitori_driver::need::Cap;
    use sakuya_connection::{
        share::SoleLogicalPath,
        v1::application_handles::{atomic_caps::PingPathCap, entry::ConnectionLoan},
    };
    type Ping = Cap<PingPathCap<ClientChoices, sakuya_wire::parts::List![v1::Part]>>;
    let mut pair = Pair::new((), ());
    pair.run_for(ms(1_000));
    let before = packets_sent(Role::Client);
    pair.client.lend_connection::<Ping, (), _>(|loan| {
        let ConnectionLoan::Live(mut paths) = loan else {
            panic!("the connection ended before the PING");
        };
        paths.ping(SoleLogicalPath);
    });
    pair.exchange();
    assert!(packets_sent(Role::Client) > before);
}
