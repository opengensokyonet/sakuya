use super::{
    PacedCongestionController, Pacer, PacingInput, TokenBucketPacer, TokenBucketPacerConfig,
    TokenBucketPacerConfigError,
};
use crate::{
    congestion::{CongestionController, InitialWindow, new_reno::NewReno, new_reno::NewRenoConfig},
    ratio::Ratio,
};
use core::{num::NonZeroUsize, time::Duration};

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

fn micros(value: u64) -> Duration {
    Duration::from_micros(value)
}

/// Window 12000, smoothed RTT 40 ms: 1.25 × 12000 / 40 ms = 375 bytes/ms.
fn input() -> PacingInput {
    PacingInput {
        window: 12000,
        smoothed_rtt: ms(40),
        max_datagram_size: 1200,
    }
}

fn pacer() -> TokenBucketPacer<Duration> {
    TokenBucketPacer::new(TokenBucketPacerConfig::recommended(ms(1)))
}

#[test]
fn the_first_refill_fills_the_bucket() {
    let mut pacer = pacer();
    pacer.refill(ms(0), input());
    // The rate gives 750 bytes in 2 ms; the burst is at least the initial
    // window.
    assert_eq!(pacer.allowance(), 12000);
    assert_eq!(pacer.next_release(), None);
}

#[test]
fn an_empty_bucket_releases_when_a_datagram_is_earned() {
    let mut pacer = pacer();
    pacer.refill(ms(0), input());
    pacer.on_charged(12000);
    assert_eq!(pacer.allowance(), 0);
    // 1200 bytes at 375 bytes/ms: 3.2 ms.
    assert_eq!(pacer.next_release(), Some(micros(3200)));
    pacer.refill(ms(1), input());
    assert_eq!(pacer.allowance(), 375);
    // 825 more bytes from 1 ms: 2.2 ms.
    assert_eq!(pacer.next_release(), Some(micros(3200)));
    pacer.refill(micros(3200), input());
    assert_eq!(pacer.allowance(), 1200);
    assert_eq!(pacer.next_release(), None);
}

#[test]
fn a_fraction_of_a_byte_is_carried_over() {
    let mut pacer = pacer();
    pacer.refill(ms(0), input());
    pacer.on_charged(12000);
    // 0.375 bytes in 1 µs: none yet.
    pacer.refill(micros(1), input());
    assert_eq!(pacer.allowance(), 0);
    // 1.125 bytes in 3 µs since the last refill that earned.
    pacer.refill(micros(3), input());
    assert_eq!(pacer.allowance(), 1);
}

#[test]
fn an_earlier_instant_earns_nothing() {
    let mut pacer = pacer();
    pacer.refill(ms(10), input());
    pacer.on_charged(12000);
    pacer.refill(ms(5), input());
    assert_eq!(pacer.allowance(), 0);
    pacer.refill(ms(11), input());
    assert_eq!(pacer.allowance(), 375);
}

#[test]
fn overcharging_empties_the_bucket() {
    let mut pacer = pacer();
    pacer.refill(ms(0), input());
    pacer.on_charged(13200);
    assert_eq!(pacer.allowance(), 0);
}

#[test]
fn the_burst_follows_the_rate_up_to_the_limit() {
    let mut pacer = pacer();
    // Smoothed RTT 0.1 ms: 15000 bytes per 0.1 ms, 300000 in 2 ms.
    let fast = PacingInput {
        smoothed_rtt: micros(100),
        ..input()
    };
    pacer.refill(ms(0), fast);
    assert_eq!(pacer.allowance(), 300_000);
    // Smoothed RTT 0.01 ms: 3 MB in 2 ms, limited to 256 datagrams.
    let faster = PacingInput {
        smoothed_rtt: micros(10),
        ..input()
    };
    let mut pacer = self::pacer();
    pacer.refill(ms(0), faster);
    assert_eq!(pacer.allowance(), 256 * 1200);
}

#[test]
fn the_burst_holds_a_datagram_without_an_initial_window() {
    let config = TokenBucketPacerConfig::new(
        ms(1),
        InitialWindow::new(0, 0),
        NonZeroUsize::new(256).unwrap(),
        Ratio::literal(5, 4),
    )
    .unwrap();
    let mut pacer = TokenBucketPacer::new(config);
    // 1.25 × 2400 / 333 ms: 18 bytes in 2 ms.
    let slow = PacingInput {
        window: 2400,
        smoothed_rtt: ms(333),
        ..input()
    };
    pacer.refill(ms(0), slow);
    assert_eq!(pacer.allowance(), 1200);
    pacer.on_charged(1200);
    let release = pacer.next_release().expect("an empty bucket holds back");
    assert_eq!(release, micros(133_200));
    pacer.refill(release, slow);
    assert_eq!(pacer.allowance(), 1200);
    assert_eq!(pacer.next_release(), None);
}

#[test]
fn a_zero_rtt_earns_nothing_at_the_same_instant() {
    let mut pacer = pacer();
    let instant = PacingInput {
        smoothed_rtt: Duration::ZERO,
        ..input()
    };
    pacer.refill(ms(0), instant);
    assert_eq!(pacer.allowance(), 307_200);
    pacer.on_charged(1_000_000);
    assert!(!pacer.refill(ms(0), instant));
    assert_eq!(pacer.allowance(), 0);
    assert_eq!(pacer.next_release(), Some(Duration::from_nanos(1)));
    pacer.refill(ms(1), instant);
    assert_eq!(pacer.allowance(), 307_200);
    assert_eq!(pacer.next_release(), None);
}

#[test]
fn a_zero_rtt_keeps_the_burst_limit() {
    let config = TokenBucketPacerConfig::new(
        ms(1),
        InitialWindow::RECOMMENDED,
        NonZeroUsize::new(10).unwrap(),
        Ratio::literal(5, 4),
    )
    .unwrap();
    let mut pacer = TokenBucketPacer::new(config);
    let instant = PacingInput {
        window: 24_000,
        smoothed_rtt: Duration::ZERO,
        ..input()
    };
    for _ in 0..10 {
        pacer.refill(ms(5), instant);
        assert!(pacer.allowance() >= 1200);
        pacer.on_charged(1200);
    }
    pacer.refill(ms(5), instant);
    assert_eq!(pacer.allowance(), 0);
    assert_eq!(pacer.next_release(), Some(ms(5) + Duration::from_nanos(1)));
    pacer.refill(ms(5) + Duration::from_nanos(1), instant);
    assert_eq!(pacer.allowance(), 12_000);
}

#[test]
fn the_configuration_is_checked() {
    let burst = NonZeroUsize::new(256).unwrap();
    assert_eq!(
        TokenBucketPacerConfig::new(
            ms(1),
            InitialWindow::RECOMMENDED,
            burst,
            Ratio::literal(3, 4)
        ),
        Err(TokenBucketPacerConfigError::GainBelowOne {
            gain: Ratio::literal(3, 4)
        })
    );
    let small = NonZeroUsize::new(9).unwrap();
    assert_eq!(
        TokenBucketPacerConfig::new(
            ms(1),
            InitialWindow::RECOMMENDED,
            small,
            Ratio::literal(5, 4)
        ),
        Err(TokenBucketPacerConfigError::MaxBurstBelowInitialWindow {
            max_burst_datagrams: small,
            initial_window_datagrams: 10,
        })
    );
    assert_eq!(
        TokenBucketPacerConfig::new(
            ms(1),
            InitialWindow::RECOMMENDED,
            burst,
            Ratio::literal(5, 4)
        ),
        Ok(TokenBucketPacerConfig::recommended(ms(1)))
    );
}

#[test]
fn a_paced_controller_answers_for_both() {
    let mut paced = PacedCongestionController::new(
        NewReno::<Duration>::new(NewRenoConfig::RECOMMENDED, 1200),
        pacer(),
    );
    assert_eq!(CongestionController::<Duration>::window(&paced), 12000);
    paced.refill(ms(0), input());
    paced.on_charged(1200);
    assert_eq!(Pacer::<Duration>::allowance(&paced), 10800);
}

#[test]
fn a_refill_reports_whether_the_bucket_changed() {
    let mut pacer = pacer();
    assert!(pacer.refill(ms(0), input()), "the first refill fills it");
    assert!(
        !pacer.refill(ms(5), input()),
        "full, and nothing to wait for"
    );
    pacer.on_charged(12000);
    assert!(pacer.refill(ms(6), input()), "375 bytes earned");
    assert!(
        !pacer.refill(ms(6), input()),
        "no time passed: the same allowance and release"
    );
    assert!(
        !pacer.refill(ms(1), input()),
        "an earlier instant earns nothing"
    );
}

/// The burst limit follows each part of the input, also when it alone changes
/// between two refills.
#[test]
fn the_burst_limit_follows_each_part_of_the_input() {
    // 1.25 × 120000 bytes per 1 ms: 300000 in 2 ms.
    let fast = PacingInput {
        window: 120_000,
        smoothed_rtt: ms(1),
        max_datagram_size: 1200,
    };
    let half_the_window = PacingInput {
        window: 60_000,
        ..fast
    };
    let twice_the_rtt = PacingInput {
        smoothed_rtt: ms(2),
        ..fast
    };
    // limited to 256 datagrams
    let smaller_datagrams = PacingInput {
        max_datagram_size: 1000,
        ..fast
    };
    for (changed, limit) in [
        (half_the_window, 150_000),
        (twice_the_rtt, 150_000),
        (smaller_datagrams, 256_000),
    ] {
        let mut pacer = pacer();
        pacer.refill(ms(0), fast);
        assert_eq!(pacer.allowance(), 300_000);
        // no time passes: only the limit takes tokens away
        pacer.refill(ms(0), changed);
        assert_eq!(pacer.allowance(), limit, "{changed:?}");
        pacer.refill(ms(100), fast);
        assert_eq!(pacer.allowance(), 300_000, "back from {changed:?}");
    }
}
