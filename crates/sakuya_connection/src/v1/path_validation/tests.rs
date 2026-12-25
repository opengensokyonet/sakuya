use core::time::Duration;

use super::{PathValidation, PathValidationConclusion, Progress};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A validation with a challenge due, as a candidate starts.
fn due() -> PathValidation<Duration> {
    let mut validation = PathValidation::default();
    let _ = validation.challenge_due();
    validation
}

/// The probe timeout of the link path.
const PROBE_TIMEOUT: Duration = Duration::from_millis(100);

/// Write a challenge with `data` into a datagram sealed with `len` bytes
/// and accepted at `at`, timed with `resend_after` and `abandon_after`.
fn send(
    validation: &mut PathValidation<Duration>,
    data: u8,
    len: usize,
    at: Duration,
    resend_after: Duration,
    abandon_after: Duration,
) {
    validation.written([data; 8]);
    validation.datagram_sealed(len);
    validation.timed_with(
        at,
        resend_after,
        abandon_after,
        PROBE_TIMEOUT,
        Duration::checked_add,
    );
    validation.accepted(at, Duration::checked_add);
}

/// Whether `validation` gives up at `now`.
fn expired(validation: &mut PathValidation<Duration>, now: Duration) -> bool {
    validation.expired(now, Duration::checked_add)
}

#[test]
fn a_response_over_the_link_path_validates_address_and_mtu_with_its_rtt() {
    let mut validation = due();
    assert!(validation.is_due());
    send(&mut validation, 1, 1200, ms(10), ms(100), ms(3000));
    assert!(!validation.is_due());
    assert_eq!(validation.untimed_attempt(), None);
    assert_eq!(validation.deadline(), Some(ms(110)));
    assert_eq!(
        validation.responded([1; 8], true, ms(40)),
        Some(PathValidationConclusion::Validated {
            initial_rtt: Some(ms(30)),
            supports_minimum: true,
        })
    );
    assert_eq!(
        validation.take_conclusion(),
        Some(PathValidationConclusion::Validated {
            initial_rtt: Some(ms(30)),
            supports_minimum: true,
        })
    );
    // done: nothing is due or awaited
    assert!(!validation.is_validating());
    assert_eq!(validation.deadline(), None);
}

#[test]
fn a_response_over_another_link_path_validates_without_an_rtt() {
    let mut validation = due();
    send(&mut validation, 1, 1200, ms(10), ms(100), ms(3000));
    assert_eq!(
        validation.responded([1; 8], false, ms(40)),
        Some(PathValidationConclusion::Validated {
            initial_rtt: None,
            supports_minimum: true,
        })
    );
}

#[test]
fn a_response_that_echoes_no_challenge_concludes_nothing() {
    let mut validation = due();
    send(&mut validation, 1, 1200, ms(10), ms(100), ms(3000));
    assert_eq!(validation.responded([2; 8], true, ms(40)), None);
    assert_eq!(validation.take_conclusion(), None);
    assert!(validation.is_validating());
}

#[test]
fn a_challenge_not_expanded_validates_the_address_only_and_a_second_validation_follows() {
    let mut validation = due();
    // held to 180 bytes by the anti-amplification limit
    send(&mut validation, 1, 180, ms(10), ms(100), ms(3000));
    assert_eq!(
        validation.responded([1; 8], true, ms(40)),
        Some(PathValidationConclusion::Validated {
            initial_rtt: Some(ms(30)),
            supports_minimum: false,
        })
    );
    assert_eq!(validation.progress, Progress::Address);
    // the second one starts at once, with an instant to give up of its own
    assert!(validation.is_due());
    assert_eq!(validation.abandon_at(), None);
    send(&mut validation, 2, 1200, ms(50), ms(100), ms(3000));
    assert_eq!(validation.untimed_attempt(), None);
    assert_eq!(validation.abandon_at(), Some(ms(3050)));
    // the second validation concludes that the path carries 1200 bytes,
    // after the address, in order
    assert_eq!(
        validation.responded([2; 8], true, ms(80)),
        Some(PathValidationConclusion::MinimumSupported)
    );
    assert_eq!(
        validation.take_conclusion(),
        Some(PathValidationConclusion::Validated {
            initial_rtt: Some(ms(30)),
            supports_minimum: false,
        })
    );
    assert_eq!(
        validation.take_conclusion(),
        Some(PathValidationConclusion::MinimumSupported)
    );
    assert_eq!(validation.take_conclusion(), None);
    assert!(!validation.is_validating());
}

#[test]
fn the_second_validation_that_gives_up_says_the_path_cannot_carry_1200_bytes() {
    let mut validation = due();
    send(&mut validation, 1, 180, ms(10), ms(100), ms(3000));
    let _ = validation.responded([1; 8], true, ms(40));
    let _ = validation.take_conclusion();
    send(&mut validation, 2, 1200, ms(50), ms(100), ms(3000));
    assert!(!expired(&mut validation, ms(150)));
    assert!(validation.is_due());
    assert!(expired(&mut validation, ms(3050)));
    assert_eq!(
        validation.take_conclusion(),
        Some(PathValidationConclusion::MinimumUnsupported)
    );
}

#[test]
fn the_second_validation_goes_on_after_each_period_that_saw_1200_bytes_acknowledged() {
    let mut validation = due();
    send(&mut validation, 1, 180, ms(10), ms(100), ms(3000));
    // before the second validation, which this says nothing of
    validation.packet_acknowledged(1200);
    let _ = validation.responded([1; 8], true, ms(40));
    let _ = validation.take_conclusion();
    send(&mut validation, 2, 1200, ms(50), ms(4000), ms(3000));
    validation.packet_acknowledged(1199);
    validation.packet_acknowledged(1200);
    validation.packet_acknowledged(40);

    // the timer may be late
    assert!(!expired(&mut validation, ms(3060)));
    assert_eq!(validation.take_conclusion(), None);
    assert!(validation.is_due());
    assert_eq!(validation.deadline(), Some(ms(6060)));
    // the next challenge is timed as the first of a validation
    validation.written([3; 8]);
    assert_eq!(validation.untimed_attempt(), Some(1));
    validation.datagram_sealed(1200);
    validation.timed_with(
        ms(3060),
        ms(4000),
        ms(9000),
        PROBE_TIMEOUT,
        Duration::checked_add,
    );
    assert_eq!(validation.abandon_at(), Some(ms(6060)));

    let mut answered = validation.clone();
    assert_eq!(
        answered.responded([2; 8], true, ms(3100)),
        Some(PathValidationConclusion::MinimumSupported)
    );
    // smaller packets say nothing of 1200 bytes
    validation.packet_acknowledged(1199);
    assert!(expired(&mut validation, ms(6060)));
    assert_eq!(
        validation.take_conclusion(),
        Some(PathValidationConclusion::MinimumUnsupported)
    );
}

#[test]
fn a_validation_that_goes_on_challenges_no_sooner_than_the_probe_timeout_after_the_last_challenge()
{
    let mut validation = due();
    send(&mut validation, 1, 180, ms(10), ms(100), ms(3000));
    let _ = validation.responded([1; 8], true, ms(40));
    let _ = validation.take_conclusion();
    send(&mut validation, 2, 1200, ms(50), ms(2900), ms(3000));
    assert!(!expired(&mut validation, ms(2950)));
    send(&mut validation, 3, 1200, ms(2980), ms(5800), ms(9000));
    validation.packet_acknowledged(1200);

    assert!(!expired(&mut validation, ms(3050)));
    assert!(validation.is_validating());
    assert!(!validation.is_due());
    assert_eq!(validation.abandon_at(), Some(ms(6050)));
    assert_eq!(validation.resend_at(), Some(ms(3080)));
    assert!(!expired(&mut validation, ms(3080)));
    assert!(validation.is_due());
    validation.written([4; 8]);
    assert_eq!(validation.untimed_attempt(), Some(1));
}

#[test]
fn a_validation_that_goes_on_counts_the_probe_timeout_from_when_the_challenge_was_accepted() {
    let mut validation = due();
    send(&mut validation, 1, 180, ms(10), ms(100), ms(3000));
    let _ = validation.responded([1; 8], true, ms(40));
    send(&mut validation, 2, 1200, ms(50), ms(2900), ms(3000));
    validation.packet_acknowledged(1200);
    validation.written([3; 8]);
    validation.datagram_sealed(1200);
    validation.timed_with(
        ms(2980),
        ms(5800),
        ms(9000),
        PROBE_TIMEOUT,
        Duration::checked_add,
    );

    let mut accepted_before = validation.clone();
    accepted_before.accepted(ms(3000), Duration::checked_add);
    assert!(!expired(&mut accepted_before, ms(3050)));
    assert_eq!(accepted_before.resend_at(), Some(ms(3100)));

    // the link took none by then, however long ago it was to
    let mut late = validation.clone();
    assert!(!expired(&mut late, ms(3500)));
    assert!(!late.is_due());
    assert_eq!(late.resend_at(), Some(ms(3600)));

    assert!(!expired(&mut validation, ms(3050)));
    validation.accepted(ms(3060), Duration::checked_add);
    assert_eq!(validation.resend_at(), Some(ms(3160)));
}

#[test]
fn a_challenge_still_due_when_the_validation_goes_on_stays_due() {
    let mut validation = due();
    send(&mut validation, 1, 180, ms(10), ms(100), ms(3000));
    let _ = validation.responded([1; 8], true, ms(40));
    let _ = validation.take_conclusion();
    send(&mut validation, 2, 1200, ms(3000), ms(100), ms(50));
    let _ = validation.challenge_due();
    validation.packet_acknowledged(1200);
    assert!(!expired(&mut validation, ms(3050)));
    assert!(validation.is_due());
    assert_eq!(validation.resend_at(), None);
    assert_eq!(validation.abandon_at(), Some(ms(3100)));
}

#[test]
fn an_acknowledgment_during_a_validation_does_not_prolong_the_next_one() {
    let mut validation = due();
    send(&mut validation, 1, 180, ms(10), ms(100), ms(3000));
    let _ = validation.responded([1; 8], true, ms(40));
    send(&mut validation, 2, 1200, ms(50), ms(100), ms(3000));
    validation.packet_acknowledged(1200);
    let _ = validation.responded([2; 8], true, ms(80));
    while validation.take_conclusion().is_some() {}

    let _ = validation.challenge_due();
    send(&mut validation, 3, 1200, ms(100), ms(4000), ms(3000));
    assert!(expired(&mut validation, ms(3100)));
    assert_eq!(
        validation.take_conclusion(),
        Some(PathValidationConclusion::Failed)
    );
}

#[test]
fn an_acknowledgment_does_not_keep_the_validation_of_the_address_from_giving_up() {
    let mut validation = due();
    send(&mut validation, 1, 1200, ms(0), ms(4000), ms(3000));
    validation.packet_acknowledged(1200);
    assert!(expired(&mut validation, ms(3000)));
    assert_eq!(
        validation.take_conclusion(),
        Some(PathValidationConclusion::Failed)
    );
}

#[test]
fn the_next_challenge_comes_due_and_the_validation_gives_up_at_the_first_ones_instant() {
    let mut validation = due();
    send(&mut validation, 1, 1200, ms(0), ms(1000), ms(3000));
    assert!(!expired(&mut validation, ms(999)));
    assert!(!validation.is_due());
    assert!(!expired(&mut validation, ms(1000)));
    assert!(validation.is_due());
    assert_eq!(validation.resend_at(), None);
    send(&mut validation, 2, 1200, ms(1000), ms(2000), ms(9000));
    assert_eq!(validation.untimed_attempt(), None);
    // the instant to give up stays the first challenge's
    assert_eq!(validation.abandon_at(), Some(ms(3000)));
    assert_eq!(validation.deadline(), Some(ms(3000)));
    assert!(expired(&mut validation, ms(3000)));
    assert_eq!(
        validation.take_conclusion(),
        Some(PathValidationConclusion::Failed)
    );
    assert!(!validation.is_validating());
}

#[test]
fn a_late_response_to_an_earlier_challenge_still_validates() {
    let mut validation = due();
    send(&mut validation, 1, 1200, ms(0), ms(1000), ms(3000));
    let _ = expired(&mut validation, ms(1000));
    send(&mut validation, 2, 1200, ms(1000), ms(2000), ms(3000));
    assert!(matches!(
        validation.responded([1; 8], true, ms(1100)),
        Some(PathValidationConclusion::Validated {
            initial_rtt: Some(rtt),
            supports_minimum: true,
        }) if rtt == ms(1100)
    ));
}

#[test]
fn four_challenges_are_kept_and_a_fifth_forgets_the_oldest() {
    let mut validation = due();
    for data in 1..=5 {
        let _ = validation.challenge_due();
        send(&mut validation, data, 1200, ms(0), ms(1000), ms(9000));
    }
    assert_eq!(validation.responded([1; 8], true, ms(10)), None);
    assert!(validation.responded([2; 8], true, ms(10)).is_some());
}

#[test]
fn the_timing_counts_from_the_datagram_accepted() {
    let mut validation = due();
    validation.written([1; 8]);
    validation.datagram_sealed(1200);
    // timed when written, accepted later
    validation.timed_with(
        ms(0),
        ms(1000),
        ms(3000),
        PROBE_TIMEOUT,
        Duration::checked_add,
    );
    assert_eq!(validation.resend_at(), Some(ms(1000)));
    validation.accepted(ms(50), Duration::checked_add);
    assert_eq!(validation.resend_at(), Some(ms(1050)));
    assert_eq!(validation.abandon_at(), Some(ms(3000)));
    // the RTT counts from the acceptance
    assert_eq!(
        validation.responded([1; 8], true, ms(80)),
        Some(PathValidationConclusion::Validated {
            initial_rtt: Some(ms(30)),
            supports_minimum: true,
        })
    );
}

#[test]
fn a_challenge_not_accepted_yet_validates_without_an_rtt() {
    let mut validation = due();
    validation.written([1; 8]);
    validation.datagram_sealed(1200);
    validation.timed_with(
        ms(0),
        ms(1000),
        ms(3000),
        PROBE_TIMEOUT,
        Duration::checked_add,
    );
    assert_eq!(
        validation.responded([1; 8], true, ms(80)),
        Some(PathValidationConclusion::Validated {
            initial_rtt: None,
            supports_minimum: true,
        })
    );
}

#[test]
fn a_challenge_due_while_validating_sends_another_and_starts_nothing_new() {
    let mut validation = due();
    send(&mut validation, 1, 1200, ms(0), ms(1000), ms(3000));
    let _ = validation.challenge_due();
    assert!(validation.is_due());
    assert_eq!(validation.abandon_at(), Some(ms(3000)));
    // a finished validation starts anew
    let _ = validation.responded([1; 8], true, ms(10));
    assert!(!validation.is_validating());
    let _ = validation.challenge_due();
    assert_eq!(validation.abandon_at(), None);
    assert!(validation.is_due());
}

#[test]
fn a_dropped_validation_concludes_nothing() {
    let mut validation = due();
    send(&mut validation, 1, 1200, ms(0), ms(1000), ms(3000));
    validation.dropped();
    assert!(!validation.is_validating());
    assert_eq!(validation.deadline(), None);
    assert_eq!(validation.take_conclusion(), None);
}

#[test]
fn the_timing_counts_from_a_datagram_accepted_later_than_now() {
    let mut validation = due();
    validation.written([1; 8]);
    validation.datagram_sealed(1200);
    // the link accepted it after the instant the timing is taken at
    validation.accepted(ms(60), Duration::checked_add);
    validation.timed_with(
        ms(50),
        ms(1000),
        ms(3000),
        PROBE_TIMEOUT,
        Duration::checked_add,
    );
    assert_eq!(validation.resend_at(), Some(ms(1060)));
    assert_eq!(validation.abandon_at(), Some(ms(3060)));
}
