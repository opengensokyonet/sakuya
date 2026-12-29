use super::*;
use sakuya_recovery_v1::{
    loss::PacketThreshold,
    loss_detection::{InFlightCharge, LossDetectionState},
    packet_number_space::PacketNumberSpaces,
    rtt::RttEstimate,
};
use sakuya_wire_v1::packet_number::PacketNumber;

#[test]
fn a_loss_time_in_any_space_disarms_the_probe_timeout() {
    let mut spaces = PacketNumberSpaces {
        initial: Some(LossDetectionState::<Duration, (), ()>::new()),
        handshake: None,
        application_data: LossDetectionState::new(),
    };
    let now = Duration::from_millis(5);
    let first = PacketNumber::new(0).unwrap();
    let second = PacketNumber::new(1).unwrap();
    let initial = spaces.initial.as_mut().unwrap();
    initial.accept(first, Duration::ZERO, true, false, None);
    initial.accept(second, now, true, false, None);
    let timeout = ProbeTimeout::new();
    let rtt = RttEstimate::initial(Duration::from_millis(10));
    let earliest = |spaces: &_| {
        timeout.earliest_with(
            spaces,
            &rtt,
            Duration::from_millis(1),
            DEFAULT_MAX_ACK_DELAY,
            HandshakeConfirmation::NotConfirmed,
            PacketNumberSpaceKind::Initial,
            Duration::checked_add,
        )
    };
    assert_eq!(
        earliest(&spaces),
        Some((Duration::from_millis(35), PacketNumberSpaceKind::Initial))
    );

    let initial = spaces.initial.as_mut().unwrap();
    initial.take_acknowledged(&(second..=second)).for_each(drop);
    let delay = Duration::from_millis(10);
    let lost = initial.detect_lost(now, second, delay, PacketThreshold::RECOMMENDED);
    assert_eq!(lost.packets().len(), 0);
    drop(lost);
    assert_eq!(initial.loss_time(), Some(delay));
    assert_eq!(earliest(&spaces), None);
}

type Spaces = PacketNumberSpaces<LossDetectionState<Duration, (), ()>>;

/// One ack-eliciting packet outstanding in the Initial space, sent at
/// 10 ms.
fn one_initial_packet() -> Spaces {
    let mut spaces = Spaces {
        initial: Some(LossDetectionState::new()),
        handshake: Some(LossDetectionState::new()),
        application_data: LossDetectionState::new(),
    };
    let charge = InFlightCharge {
        bytes: 1200,
        app_limited: false,
        path_challenge_past_window: false,
        sent_state: (),
    };
    spaces.initial.as_mut().unwrap().accept(
        PacketNumber::new(0).unwrap(),
        Duration::from_millis(10),
        true,
        false,
        Some(charge),
    );
    spaces
}

fn earliest_initial_timeout(
    pto: &ProbeTimeout<Duration>,
) -> Option<(Duration, PacketNumberSpaceKind)> {
    pto.earliest_with(
        &one_initial_packet(),
        &RttEstimate::initial(Duration::from_millis(333)),
        Duration::from_millis(1),
        Duration::from_millis(25),
        HandshakeConfirmation::NotConfirmed,
        PacketNumberSpaceKind::Initial,
        Duration::checked_add,
    )
}

#[test]
fn counts_from_the_last_ack_eliciting_packet() {
    assert_eq!(
        earliest_initial_timeout(&ProbeTimeout::new()),
        Some((Duration::from_millis(1009), PacketNumberSpaceKind::Initial))
    );
}

#[test]
fn the_probe_timeout_still_has_a_deadline_after_32_expiries() {
    let mut pto = ProbeTimeout::new();
    let sent_at = Duration::from_millis(10);
    for _ in 0..32 {
        pto.expired(sent_at);
    }
    let timeout = Duration::new(4_290_672_328, 704_000_000);
    assert_eq!(
        earliest_initial_timeout(&pto),
        Some((sent_at + timeout, PacketNumberSpaceKind::Initial))
    );
}

#[test]
fn a_timeout_past_the_last_representable_instant_gives_no_deadline() {
    let mut pto = ProbeTimeout::new();
    // A base of 999 ms still fits after 64 doublings.
    for _ in 0..65 {
        pto.expired(Duration::from_millis(10));
    }
    assert_eq!(earliest_initial_timeout(&pto), None);
}
