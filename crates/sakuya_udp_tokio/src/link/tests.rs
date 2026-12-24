use core::{
    future::{Future, Ready, ready},
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::sync::{Arc, Mutex};

use nitori_clock::MonotonicClock;
use sakuya_link::{
    AcceptingLinkBinding, BindingId, ConnectingLinkBinding, EcnMarking, Link, OutgoingDatagram,
};

use super::{AfterFailure, Without, after_failure};
use crate::{
    InterfaceIndex, UdpBinding, UdpBindingConfig, UdpBindingRequest, UdpLink, UdpLinkDriver,
    demux::{Charge, LinkEntry, new_entry},
    gso::{
        GSO_INITIAL_RETRY_DELAY, GSO_MAX_RETRY_DELAY, GSO_MIN_SINGLE_SENDS_BEFORE_RETRY,
        LinkGsoState, gso_backoff_delay,
    },
    network::{InterfaceFacts, Interfaces, Mtu, Update},
    shared::lock,
    sys::{Failure, MAX_GSO_SEGMENTS},
};

#[derive(Clone)]
struct ManualClock {
    state: Arc<Mutex<ManualClockState>>,
}

struct ManualClockState {
    now: Duration,
    max_instant: Option<Duration>,
}

impl ManualClock {
    fn new(now: Duration) -> Self {
        Self {
            state: Arc::new(Mutex::new(ManualClockState {
                now,
                max_instant: None,
            })),
        }
    }

    fn with_max_instant(now: Duration, max_instant: Duration) -> Self {
        Self {
            state: Arc::new(Mutex::new(ManualClockState {
                now,
                max_instant: Some(max_instant),
            })),
        }
    }

    fn advance(&self, by: Duration) {
        let mut state = lock(&self.state);
        state.now += by;
    }
}

impl MonotonicClock for ManualClock {
    type Instant = Duration;
    type Sleep = Ready<()>;

    fn now(&self) -> Self::Instant {
        lock(&self.state).now
    }

    fn checked_add(&self, at: Self::Instant, by: Duration) -> Option<Self::Instant> {
        let sum = at.checked_add(by)?;
        let max_instant = lock(&self.state).max_instant;
        if max_instant.is_some_and(|max| sum > max) {
            None
        } else {
            Some(sum)
        }
    }

    fn sleep_until(&self, _at: Self::Instant) -> Self::Sleep {
        ready(())
    }

    fn timer_granularity(&self) -> Duration {
        Duration::from_millis(1)
    }
}

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
        .block_on(test);
}

fn bind(clock: ManualClock) -> UdpBinding<ManualClock> {
    UdpLinkDriver::new(clock)
        .expect("the interfaces are read")
        .bind(
            &UdpBindingRequest::address(Ipv4Addr::LOCALHOST.into(), 0),
            UdpBindingConfig::default(),
        )
        .expect("a loopback socket binds")
}

fn test_entry(port: u16) -> Arc<LinkEntry<Duration>> {
    let binding = BindingId::new();
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 4000));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let index = InterfaceIndex::new(1).unwrap();
    let mut interfaces = Interfaces::default();
    interfaces.apply(Update::Interface(
        index,
        InterfaceFacts {
            name: "lo".to_owned(),
            mtu: Mtu::of_both(65_536),
            loopback: true,
            running: true,
            times_connected: None,
        },
    ));
    let attachment = interfaces.attach(index, local.ip()).unwrap();
    new_entry::<ManualClock>(local, peer, &binding, attachment, Charge::Taken)
}

fn gso_state(entry: &LinkEntry<Duration>) -> LinkGsoState<Duration> {
    *lock(&entry.gso)
}

fn record_single_sends(entry: &LinkEntry<Duration>, count: u32) {
    for _ in 0..count {
        entry.record_single_send();
    }
}

fn datagram(payload: &'static [u8]) -> OutgoingDatagram<'static> {
    OutgoingDatagram {
        payload,
        ecn: EcnMarking::NotEct,
    }
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn a_failed_send_leaves_out_only_what_it_had_and_the_failure_can_come_from() {
    use AfterFailure::{EndBinding, GiveUp, TryAgain, TryWithout};

    let refused = GiveUp { too_large: false };
    let too_large = GiveUp { too_large: true };
    let (no_gso, no_ecn) = (TryWithout(Without::Gso), TryWithout(Without::Ecn));
    // After a plain send, a marked one, a GSO batch, and a marked batch.
    let expected = [
        (Failure::Interrupted, [TryAgain; 4]),
        #[cfg(target_os = "linux")]
        (Failure::Segmentation, [refused, refused, no_gso, no_gso]),
        (Failure::SendOption, [refused, no_ecn, no_gso, no_gso]),
        (Failure::TooLarge, [too_large, too_large, no_gso, no_gso]),
        #[cfg(not(target_os = "linux"))]
        (Failure::AddressGone, [refused; 4]),
        (Failure::Passing, [refused; 4]),
        (Failure::Fatal, [EndBinding; 4]),
    ];
    for (failure, expected) in expected {
        let sends = [(false, false), (false, true), (true, false), (true, true)];
        for ((segmented, marked), expected) in sends.into_iter().zip(expected) {
            assert_eq!(
                after_failure(failure, segmented, marked),
                expected,
                "{failure:?}, segmented: {segmented}, marked: {marked}"
            );
        }
    }
}

#[test]
fn link_gso_fallback_is_isolated_per_link() {
    run(async {
        let clock = ManualClock::new(Duration::from_secs(10));
        let server_a = bind(clock.clone());
        let server_b = bind(clock.clone());
        let client = bind(clock.clone());

        let link_a: UdpLink<ManualClock> = client.connect(server_a.local_address()).await.unwrap();
        let link_b: UdpLink<ManualClock> = client.connect(server_b.local_address()).await.unwrap();

        link_a.entry().record_gso_fallback(&clock, clock.now());

        assert_eq!(
            gso_state(link_a.entry()),
            LinkGsoState::Paused {
                retry_after: Some(Duration::from_secs(40)),
                single_sends_since_failure: 0,
                backoff_level: 0,
            }
        );
        assert_eq!(gso_state(link_b.entry()), LinkGsoState::Enabled);

        let batch = [datagram(b"alpha"), datagram(b"bravo")];

        // Link A is paused and sends one datagram at a time.
        let accepted_a = link_a.send(&batch).await.unwrap();
        assert_eq!(accepted_a.count.get(), 1);

        // Link B stays enabled and sends the whole GSO batch in one send, where
        // the system has GSO.
        let accepted_b = link_b.send(&batch).await.unwrap();
        assert_eq!(accepted_b.count.get(), batch.len().min(MAX_GSO_SEGMENTS));
        for rest in &batch[accepted_b.count.get()..] {
            link_b.send(&[*rest]).await.unwrap();
        }
        assert_eq!(gso_state(link_b.entry()), LinkGsoState::Enabled);

        let accepted_link_b = server_b.accept().await.unwrap();
        assert_eq!(
            &accepted_link_b.recv().await.unwrap().payload()[..],
            b"alpha"
        );
        assert_eq!(
            &accepted_link_b.recv().await.unwrap().payload()[..],
            b"bravo"
        );
    });
}

#[test]
fn gso_probe_requires_both_cooldown_and_minimum_single_sends() {
    let clock = ManualClock::new(Duration::from_secs(100));
    let entry_time_short = test_entry(5001);
    entry_time_short.record_gso_fallback(&clock, clock.now());
    record_single_sends(&entry_time_short, GSO_MIN_SINGLE_SENDS_BEFORE_RETRY);

    // 64 single sends reached, but only 29.999 s elapsed: must not probe.
    clock.advance(GSO_INITIAL_RETRY_DELAY - Duration::from_millis(1));
    let (use_gso, guard) = entry_time_short.begin_gso_attempt(&clock, true);
    assert!(!use_gso);
    assert!(guard.is_none());
    assert!(matches!(
        gso_state(&entry_time_short),
        LinkGsoState::Paused {
            single_sends_since_failure: 64,
            backoff_level: 0,
            ..
        }
    ));

    // Once the remaining 1 ms passes, probing starts.
    clock.advance(Duration::from_millis(1));
    let (use_gso, guard) = entry_time_short.begin_gso_attempt(&clock, true);
    assert!(use_gso);
    let guard = guard.expect("probe guard is acquired once cooldown expires");
    assert!(matches!(
        gso_state(&entry_time_short),
        LinkGsoState::Probing { .. }
    ));
    guard.confirm_enabled();

    // Cooldown expired, but only 63 single sends: must not probe.
    let entry_sends_short = test_entry(5002);
    entry_sends_short.record_gso_fallback(&clock, clock.now());
    record_single_sends(&entry_sends_short, GSO_MIN_SINGLE_SENDS_BEFORE_RETRY - 1);
    clock.advance(GSO_INITIAL_RETRY_DELAY * 2);
    let (use_gso, guard) = entry_sends_short.begin_gso_attempt(&clock, true);
    assert!(!use_gso);
    assert!(guard.is_none());
    assert!(matches!(
        gso_state(&entry_sends_short),
        LinkGsoState::Paused {
            single_sends_since_failure: 63,
            ..
        }
    ));

    // The 64th single send unlocks probing.
    entry_sends_short.record_single_send();
    let (use_gso, guard) = entry_sends_short.begin_gso_attempt(&clock, true);
    assert!(use_gso);
    assert!(guard.is_some());
}

#[test]
fn single_datagrams_preserve_probe_eligibility_and_concurrent_sends_do_not_double_probe() {
    run(async {
        let clock = ManualClock::new(Duration::from_secs(10));
        let server = bind(clock.clone());
        let client = bind(clock.clone());
        let link = client.connect(server.local_address()).await.unwrap();

        link.entry().record_gso_fallback(&clock, clock.now());
        record_single_sends(link.entry(), GSO_MIN_SINGLE_SENDS_BEFORE_RETRY);
        clock.advance(GSO_INITIAL_RETRY_DELAY);

        // Sending a single-datagram batch does not consume the probe opportunity.
        let single_accepted = link.send(&[datagram(b"single")]).await.unwrap();
        assert_eq!(single_accepted.count.get(), 1);
        assert_eq!(
            gso_state(link.entry()),
            LinkGsoState::Paused {
                retry_after: Some(Duration::from_secs(40)),
                single_sends_since_failure: GSO_MIN_SINGLE_SENDS_BEFORE_RETRY + 1,
                backoff_level: 0,
            }
        );

        // Non-GSO attempt via the state machine also preserves Paused.
        let (use_gso, none_guard) = link.entry().begin_gso_attempt(&clock, false);
        assert!(!use_gso);
        assert!(none_guard.is_none());
        assert!(matches!(
            gso_state(link.entry()),
            LinkGsoState::Paused { .. }
        ));

        // Multi-datagram eligible batch enters Probing.
        let (use_gso, probe_guard) = link.entry().begin_gso_attempt(&clock, true);
        assert!(use_gso);
        let probe_guard = probe_guard.expect("multi-datagram attempt owns the probe");
        assert!(matches!(
            gso_state(link.entry()),
            LinkGsoState::Probing { .. }
        ));

        // While the probe is in flight, concurrent sends fall back to non-GSO
        // and do not start another probe.
        let (concurrent_use_gso, concurrent_guard) = link.entry().begin_gso_attempt(&clock, true);
        assert!(!concurrent_use_gso);
        assert!(concurrent_guard.is_none());

        let batch = [datagram(b"first"), datagram(b"second")];
        let concurrent_accepted = link.send(&batch).await.unwrap();
        assert_eq!(concurrent_accepted.count.get(), 1);
        assert!(matches!(
            gso_state(link.entry()),
            LinkGsoState::Probing { .. }
        ));

        probe_guard.confirm_enabled();
        assert_eq!(gso_state(link.entry()), LinkGsoState::Enabled);
    });
}

#[test]
fn probe_success_resets_backoff_to_initial_delay() {
    let clock = ManualClock::new(Duration::from_secs(0));
    let entry = test_entry(5003);

    entry.record_gso_fallback(&clock, clock.now());
    record_single_sends(&entry, GSO_MIN_SINGLE_SENDS_BEFORE_RETRY);
    clock.advance(GSO_INITIAL_RETRY_DELAY);
    let (_, guard) = entry.begin_gso_attempt(&clock, true);
    guard.unwrap().record_failure(&clock, clock.now());

    assert!(matches!(
        gso_state(&entry),
        LinkGsoState::Paused {
            backoff_level: 1,
            ..
        }
    ));

    record_single_sends(&entry, GSO_MIN_SINGLE_SENDS_BEFORE_RETRY);
    clock.advance(Duration::from_secs(60));
    let (use_gso, guard) = entry.begin_gso_attempt(&clock, true);
    assert!(use_gso);
    guard.unwrap().confirm_enabled();
    assert_eq!(gso_state(&entry), LinkGsoState::Enabled);

    // A later GSO failure starts from backoff_level 0 (30 s) again.
    let failure_at = clock.now();
    entry.record_gso_fallback(&clock, failure_at);
    assert_eq!(
        gso_state(&entry),
        LinkGsoState::Paused {
            retry_after: Some(failure_at + GSO_INITIAL_RETRY_DELAY),
            single_sends_since_failure: 0,
            backoff_level: 0,
        }
    );
}

#[test]
fn repeated_probe_failures_back_off_exponentially_up_to_cap_and_handle_overflow() {
    let clock = ManualClock::new(Duration::from_secs(0));
    let entry = test_entry(5004);

    let expected_delays = [
        Duration::from_secs(30),
        Duration::from_secs(60),
        Duration::from_secs(120),
        Duration::from_secs(240),
        Duration::from_secs(480),
        Duration::from_secs(600),
        Duration::from_secs(600),
    ];

    entry.record_gso_fallback(&clock, clock.now());
    assert_eq!(
        gso_state(&entry),
        LinkGsoState::Paused {
            retry_after: Some(expected_delays[0]),
            single_sends_since_failure: 0,
            backoff_level: 0,
        }
    );

    for (index, &next_delay) in expected_delays.iter().enumerate().skip(1) {
        let prev_delay = expected_delays[index - 1];
        assert_eq!(gso_backoff_delay((index - 1) as u8), prev_delay);

        record_single_sends(&entry, GSO_MIN_SINGLE_SENDS_BEFORE_RETRY);
        clock.advance(prev_delay);

        let (use_gso, guard) = entry.begin_gso_attempt(&clock, true);
        assert!(use_gso, "step {index} should probe");
        let now = clock.now();
        guard.unwrap().record_failure(&clock, now);

        assert_eq!(
            gso_state(&entry),
            LinkGsoState::Paused {
                retry_after: Some(now + next_delay),
                single_sends_since_failure: 0,
                backoff_level: index as u8,
            }
        );
    }

    assert_eq!(gso_backoff_delay(u8::MAX), GSO_MAX_RETRY_DELAY);

    // Clock overflow boundary: `checked_add` returning `None` keeps Paused
    // with `retry_after: None` and never panics or probes.
    let overflow_clock =
        ManualClock::with_max_instant(Duration::from_secs(100), Duration::from_secs(110));
    let overflow_entry = test_entry(5005);
    overflow_entry.record_gso_fallback(&overflow_clock, overflow_clock.now());
    assert_eq!(
        gso_state(&overflow_entry),
        LinkGsoState::Paused {
            retry_after: None,
            single_sends_since_failure: 0,
            backoff_level: 0,
        }
    );
    record_single_sends(&overflow_entry, GSO_MIN_SINGLE_SENDS_BEFORE_RETRY);
    overflow_clock.advance(GSO_MAX_RETRY_DELAY);
    let (use_gso, guard) = overflow_entry.begin_gso_attempt(&overflow_clock, true);
    assert!(!use_gso);
    assert!(guard.is_none());
}

#[test]
fn dropped_probing_future_restores_paused_and_allows_subsequent_probe() {
    let clock = ManualClock::new(Duration::from_secs(5));
    let entry = test_entry(5006);

    entry.record_gso_fallback(&clock, clock.now());
    record_single_sends(&entry, GSO_MIN_SINGLE_SENDS_BEFORE_RETRY);
    clock.advance(GSO_INITIAL_RETRY_DELAY);

    let expected_paused = LinkGsoState::Paused {
        retry_after: Some(Duration::from_secs(35)),
        single_sends_since_failure: GSO_MIN_SINGLE_SENDS_BEFORE_RETRY,
        backoff_level: 0,
    };

    {
        let entry_clone = Arc::clone(&entry);
        let clock_clone = clock.clone();
        let mut probing_fut = core::pin::pin!(async move {
            let (use_gso, guard) = entry_clone.begin_gso_attempt(&clock_clone, true);
            assert!(use_gso);
            let _guard = guard.expect("probe guard is held across await");
            core::future::pending::<()>().await;
        });

        assert!(poll_once(probing_fut.as_mut()).is_pending());
        assert_eq!(
            gso_state(&entry),
            LinkGsoState::Probing {
                backoff_level: 0,
                retry_after: Some(Duration::from_secs(35)),
                single_sends_since_failure: GSO_MIN_SINGLE_SENDS_BEFORE_RETRY,
            }
        );
        // Dropping the pending future triggers `GsoProbeGuard::drop`.
    }

    assert_eq!(gso_state(&entry), expected_paused);

    // A subsequent attempt can enter `Probing` again and settle to `Enabled`.
    let (use_gso, guard) = entry.begin_gso_attempt(&clock, true);
    assert!(use_gso);
    guard.unwrap().confirm_enabled();
    assert_eq!(gso_state(&entry), LinkGsoState::Enabled);
}

// Other systems send to port 0 as to any other.
#[cfg(target_os = "linux")]
#[test]
fn non_gso_refusal_during_probe_restores_paused_without_escalating_backoff() {
    run(async {
        let clock = ManualClock::new(Duration::from_secs(10));
        let client = bind(clock.clone());
        let nowhere = client
            .connect(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();

        nowhere.entry().record_gso_fallback(&clock, clock.now());
        record_single_sends(nowhere.entry(), GSO_MIN_SINGLE_SENDS_BEFORE_RETRY);
        clock.advance(GSO_INITIAL_RETRY_DELAY);

        let expected_paused = LinkGsoState::Paused {
            retry_after: Some(Duration::from_secs(40)),
            single_sends_since_failure: GSO_MIN_SINGLE_SENDS_BEFORE_RETRY,
            backoff_level: 0,
        };

        // Sending to port 0 refuses both GSO and the fallback single send with
        // EINVAL -> Refused, so `GsoProbeGuard` must restore `Paused` unchanged.
        let batch = [datagram(b"aa"), datagram(b"bb")];
        let result = nowhere.send(&batch).await;
        assert!(matches!(
            result,
            Err(crate::SendDatagramError::Refused { .. })
        ));
        assert_eq!(gso_state(nowhere.entry()), expected_paused);
    });
}

#[test]
fn non_probing_gso_success_does_not_overwrite_concurrent_pause() {
    use core::sync::atomic::Ordering;

    let clock = ManualClock::new(Duration::from_secs(10));
    let entry = test_entry(5007);

    // An in-flight non-probing GSO send begins while GSO is Enabled.
    let (use_gso, mut probe_guard) = entry.begin_gso_attempt(&clock, true);
    assert!(use_gso);
    assert!(probe_guard.is_none());
    assert!(!entry.gso_paused.load(Ordering::Acquire));

    // Concurrently, another send falls back and pauses GSO.
    let paused_at = clock.now();
    entry.record_gso_fallback(&clock, paused_at);
    assert!(entry.gso_paused.load(Ordering::Acquire));
    let expected_paused = LinkGsoState::Paused {
        retry_after: Some(paused_at + GSO_INITIAL_RETRY_DELAY),
        single_sends_since_failure: 0,
        backoff_level: 0,
    };
    assert_eq!(gso_state(&entry), expected_paused);

    // When the non-probing GSO send finishes successfully, it must not restore
    // `Enabled` over `Paused`.
    super::settle_send_gso_outcome(
        &entry,
        &clock,
        clock.now(),
        super::Without::Nothing,
        true,
        &mut probe_guard,
    );
    assert_eq!(gso_state(&entry), expected_paused);
    assert!(entry.gso_paused.load(Ordering::Acquire));

    // Only a probe completion transitions back to `Enabled` and clears the fast-path flag.
    record_single_sends(&entry, GSO_MIN_SINGLE_SENDS_BEFORE_RETRY);
    clock.advance(GSO_INITIAL_RETRY_DELAY);
    let (use_gso, guard) = entry.begin_gso_attempt(&clock, true);
    assert!(use_gso);
    let mut probe_guard = Some(guard.expect("probe guard acquired"));
    super::settle_send_gso_outcome(
        &entry,
        &clock,
        clock.now(),
        super::Without::Nothing,
        true,
        &mut probe_guard,
    );
    assert_eq!(gso_state(&entry), LinkGsoState::Enabled);
    assert!(!entry.gso_paused.load(Ordering::Acquire));
}

#[test]
fn a_link_whose_mark_was_refused_leaves_the_others_to_mark() {
    run(async {
        let clock = ManualClock::new(Duration::from_secs(10));
        let binding = bind(clock.clone());
        let to = |port| binding.connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        let (refused, other) = (to(4001).await.unwrap(), to(4002).await.unwrap());

        // A send of the first went through only without the mark.
        super::settle_send_gso_outcome(
            refused.entry(),
            &clock,
            clock.now(),
            Without::Ecn,
            false,
            &mut None,
        );
        assert!(!refused.may_mark_ecn());
        assert!(other.may_mark_ecn());
        assert!(to(4003).await.unwrap().may_mark_ecn());
    });
}
