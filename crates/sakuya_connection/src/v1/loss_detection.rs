//! The loss detection state of a link path's recovery layer, one for each
//! packet number space, and what a batch of losses does to the link path.
//!
//! The state of a space is [`LossDetectionState`]: the packets the link
//! accepted, by their consecutive sequence numbers on this link path. Its
//! deadline is the time threshold's: the earliest loss time among the
//! spaces. When it comes, each space whose loss time came is looked at
//! again, and the packets it declares lost are one batch.
//!
//! A batch leaves the bytes in flight. Its packets that count for
//! congestion go to the lent controller as one congestion event, are
//! tested for persistent congestion, and are kept to recognize a late
//! acknowledgment; the others leave without a signal. Every packet of the
//! batch, including one with only ACK frames, then goes back to the send
//! journals of the logical path, which keep its record as declared lost
//! for as long. Each summary of its frames goes back to its frame source as
//! lost, except from a packet that was not ack-eliciting.
pub(super) mod driver;
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub use driver::RecoveryLossDetection;
pub(super) mod timer;

use core::{ops::Add, ops::Sub, time::Duration};

use sakuya_recovery_v1::{
    congestion::{CongestionContext, CongestionController, InFlightPacket, RemovedPacket},
    loss::{LossThresholds, PacketThreshold},
    loss_detection::{LossDetectionState, LostBatch, Outstanding},
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceState, PacketNumberSpaces},
    persistent_congestion::{
        LostPacket, establishes_persistent_congestion, persistent_congestion_duration,
    },
    pto::{ProbeCount, probe_timeout},
    rtt::RttEstimate,
};
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{clock::InstantOf, send_strategy::DatagramLimits};

use super::{
    recovery::{LinkPathCongestionState, LossStateOf, SentStateOf},
    spaces::DEFAULT_MAX_ACK_DELAY,
};

/// The loss detection states of a link path, one for each packet number
/// space, of the types the recovery factory of the choices `T` gives.
pub type LossDetectionOf<T, L> =
    PacketNumberSpaces<LossDetectionState<InstantOf<T>, SentStateOf<T, L>, LossStateOf<T, L>>>;

/// The facts of a link path that a batch of losses is handled with.
#[derive(Clone, Copy, Debug)]
pub(super) struct LossFacts<I> {
    /// The instant of this poll.
    pub(super) now: I,
    /// The link path's RTT estimate.
    pub(super) rtt: RttEstimate,
    /// The thresholds of loss detection.
    pub(super) thresholds: LossThresholds,
    /// The peer's `max_ack_delay`, `None` while it is not known.
    pub(super) peer_max_ack_delay: Option<Duration>,
    /// The size limits in effect when loss detection runs.
    pub(super) limits: DatagramLimits,
    /// Whether an ACK frame that declares the batch gave the link path a new
    /// RTT sample; never at an expiry.
    pub(super) rtt_sampled: bool,
}

/// What a batch of losses on a link path declared lost in one space.
#[derive(Debug)]
pub(super) struct DeclaredBatch<I> {
    /// The packet numbers, oldest first.
    pub(super) numbers: Vec<PacketNumber>,
    /// Until when the packets are kept as declared lost: three probe
    /// timeouts of the space, without backoff, from the instant they were
    /// declared lost.
    pub(super) retain_until: I,
    /// Whether the batch establishes persistent congestion, which the
    /// caller tells the RTT estimate of.
    pub(super) persistent: bool,
}

/// Handle the batch `lost` of the space `space`, just declared lost on this
/// link path: its packets leave the bytes in flight; those that count for
/// congestion are one congestion event of `access`, and are kept as
/// declared lost for three probe timeouts of the space without backoff.
/// Returns the numbers of the batch's packets, for the send journals, with
/// until when they are kept, and whether the batch establishes persistent
/// congestion.
///
/// Handshake packets and Application Data sent before handshake confirmation
/// may have reached the peer before its keys were available. Ignore their
/// loss for congestion only below every packet number acknowledged in the
/// space, or before any was acknowledged (RFC 9002 §7.4).
/// Path MTU probes anywhere in the batch also leave without a signal
/// (RFC 9000 §14.4); their sizes go to the probing policy.
pub(super) fn declare_lost<I, S, Ls, A>(
    space: PacketNumberSpaceKind,
    mut lost: LostBatch<'_, I, S, Ls>,
    numbers: Option<&PacketNumberSpaceState>,
    state: &mut LinkPathCongestionState<I>,
    access: &mut A,
    facts: &LossFacts<I>,
    mut probe_lost: impl FnMut(usize),
) -> DeclaredBatch<I>
where
    I: Ord + Copy + Add<Duration, Output = I> + Sub<Output = Duration>,
    Ls: Clone,
    A: CongestionController<I, SentState = S, LossState = Ls>,
{
    let peer_has_keys_since = state.peer_has_keys_since();
    let ignored = |p: &Outstanding<I, S>| {
        let may_lack_keys = match space {
            PacketNumberSpaceKind::Initial => false,
            PacketNumberSpaceKind::Handshake => true,
            PacketNumberSpaceKind::ApplicationData => {
                peer_has_keys_since.is_none_or(|at| p.sent_at < at)
            }
        };
        p.pmtu_probe
            || (may_lack_keys && numbers.is_none_or(|n| n.loss_may_ignore_congestion(p.number)))
    };
    let granularity = facts.thresholds.granularity();
    let pto = probe_timeout(
        &facts.rtt,
        granularity,
        space,
        facts.peer_max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY),
        0,
    );
    let retain_until = facts.now + crate::clock::retention_for_three_ptos(pto);
    let persistent = establishes_persistent_congestion(
        lost.packets().map(|p| LostPacket {
            seq: p.seq,
            sent_at: p.sent_at,
            ack_eliciting: p.ack_eliciting && p.in_flight.is_some() && !ignored(p),
        }),
        persistent_congestion_duration(&facts.rtt, granularity, facts.peer_max_ack_delay),
        state.first_rtt_sample_at(),
    );
    let mut numbers = Vec::with_capacity(lost.len());
    let mut removed = Vec::new();
    let mut counted = Vec::new();
    while let Some(packet) = lost.next() {
        numbers.push(packet.number);
        let without_signal = ignored(&packet);
        let Some(charge) = packet.in_flight else {
            continue;
        };
        state.remove_charge(&charge);
        if packet.pmtu_probe {
            state.pmtu_probe_settled(charge.bytes);
            probe_lost(charge.bytes);
        }
        if without_signal {
            removed.push(RemovedPacket {
                bytes: charge.bytes,
                sent_state: charge.sent_state,
            });
        } else {
            lost.keep(packet.number, packet.sent_at, charge.bytes);
            counted.push(InFlightPacket {
                bytes: charge.bytes,
                sent_at: packet.sent_at,
                app_limited: charge.app_limited,
                sent_state: charge.sent_state,
            });
        }
    }
    let context = CongestionContext {
        now: facts.now,
        bytes_in_flight: state.bytes_in_flight(),
        rtt: facts.rtt,
        rtt_sampled: facts.rtt_sampled,
        max_datagram_size: facts.limits.max_udp_payload(),
    };
    if !removed.is_empty() {
        access.on_removed(removed.into_iter(), &context);
    }
    if counted.is_empty() {
        return DeclaredBatch {
            numbers,
            retain_until,
            persistent,
        };
    }
    let loss = access.on_lost(counted.into_iter(), &context);
    if persistent {
        access.on_persistent_congestion(&context);
    }
    if access.wants_recovery_send() {
        state.grant_probe_permits(ProbeCount::One);
    }
    lost.finish(loss, retain_until);
    DeclaredBatch {
        numbers,
        retain_until,
        persistent,
    }
}

/// Later than the send of the packet by the least there is.
const SHORTEST_DELAY: Duration = Duration::from_nanos(1);

/// Let the loss timer look again at what was sent before `largest_acked`, at
/// once if a packet reached the packet threshold, else at the loss time.
/// Nothing is declared lost here: the timer hands that back too.
pub(super) fn arm_loss_time<I, S, Ls>(
    detection: &mut LossDetectionState<I, S, Ls>,
    largest_acked: PacketNumber,
    delay: Duration,
    packet_threshold: PacketThreshold,
) where
    I: Ord + Copy + Add<Duration, Output = I>,
{
    let Some(first) = detection.outstanding().map(|p| p.sent_at).min() else {
        return;
    };
    let reached = detection.largest_acked_seq().is_some_and(|acked| {
        detection
            .outstanding()
            .take_while(|p| p.number < largest_acked)
            .any(|p| acked >= p.seq.saturating_add(packet_threshold.get()))
    });
    let delay = if reached {
        SHORTEST_DELAY
    } else {
        delay.max(SHORTEST_DELAY)
    };
    // With no packet due yet and a threshold none reaches, detection only
    // sets the loss time.
    let unreachable = PacketThreshold::new(u64::MAX).expect("it is at least 3");
    let lost = detection.detect_lost(first, largest_acked, delay, unreachable);
    debug_assert_eq!(lost.len(), 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_recovery_v1::{
        congestion::{CongestionContext, CongestionController, SealedPacket, SpuriouslyLostPacket},
        loss_detection::InFlightCharge,
    };

    #[derive(Default)]
    struct SpyController {
        lost: usize,
        removed: usize,
        persistent_congestion_calls: usize,
    }

    impl CongestionController<Duration> for SpyController {
        type SentState = ();
        type LossState = ();

        fn window(&self) -> usize {
            usize::MAX
        }

        fn on_packet_sealed(&mut self, _: &SealedPacket<Duration>) {}

        fn on_ce(&mut self, _: u64, _: Duration, _: &CongestionContext<Duration>) {}

        fn on_spurious_loss(
            &mut self,
            (): (),
            _: impl Iterator<Item = SpuriouslyLostPacket<Duration>>,
            _: &CongestionContext<Duration>,
        ) {
        }

        fn on_lost(
            &mut self,
            packets: impl Iterator<Item = InFlightPacket<Duration, ()>>,
            _: &CongestionContext<Duration>,
        ) {
            self.lost += packets.count();
        }

        fn on_persistent_congestion(&mut self, _: &CongestionContext<Duration>) {
            self.persistent_congestion_calls += 1;
        }

        fn wants_recovery_send(&mut self) -> bool {
            false
        }

        fn on_acked(
            &mut self,
            _: impl Iterator<Item = InFlightPacket<Duration, ()>>,
            _: &CongestionContext<Duration>,
        ) {
        }

        fn on_removed(
            &mut self,
            packets: impl Iterator<Item = RemovedPacket<()>>,
            _: &CongestionContext<Duration>,
        ) {
            self.removed += packets.count();
        }

        fn on_max_datagram_size_changed(
            &mut self,
            _: usize,
            _: bool,
            _: &CongestionContext<Duration>,
        ) {
        }
    }

    fn ms(v: u64) -> Duration {
        Duration::from_millis(v)
    }

    fn pn(v: u64) -> PacketNumber {
        PacketNumber::new(v).unwrap()
    }

    fn test_facts(now: Duration) -> LossFacts<Duration> {
        LossFacts {
            now,
            rtt: RttEstimate {
                latest: ms(50),
                min: ms(50),
                smoothed: ms(50),
                variation: ms(10),
            },
            thresholds: LossThresholds::recommended(ms(1)).unwrap(),
            peer_max_ack_delay: Some(ms(25)),
            limits: DatagramLimits {
                link_ceiling: None,
                peer_max_udp_payload: 1200,
                pmtu_conclusion: 1200,
                anti_amplification_credit: None,
                congestion_window_left: 12000,
                path_challenge_window_left: 12000,
                nothing_in_flight: true,
                pacing_allowance: 12000,
                pacing_release_pending: false,
                probe_permits: 0,
                probe_timeout_backoff: 0,
            },
            rtt_sampled: false,
        }
    }

    #[test]
    fn an_empty_loss_batch_has_a_future_retention_deadline_at_maximum_granularity() {
        use sakuya_recovery_v1::loss::{PacketThreshold, RECOMMENDED_TIME_THRESHOLD};

        let mut facts = test_facts(ms(2000));
        facts.thresholds = LossThresholds::new(
            PacketThreshold::RECOMMENDED,
            RECOMMENDED_TIME_THRESHOLD,
            Duration::MAX,
            ms(1),
        )
        .unwrap();
        let mut detection = LossDetectionState::new();
        let batch = declare_lost(
            PacketNumberSpaceKind::Initial,
            detection.take_all(),
            None,
            &mut LinkPathCongestionState::new(),
            &mut SpyController::default(),
            &facts,
            |_| {},
        );
        assert!(batch.numbers.is_empty());
        assert!(batch.retain_until > facts.now);
    }

    #[test]
    fn confirmation_limits_which_early_losses_can_bound_persistent_congestion() {
        use PacketNumberSpaceKind::{ApplicationData, Handshake};
        use sakuya_recovery_v1::loss::loss_delay;

        // Both packets precede the first ACK range. Their 350 ms span
        // exceeds the persistent congestion duration of (50 + 40 + 25) * 3 ms.
        for (space, confirmed_at, counted, persistent) in [
            (ApplicationData, ms(900), 2, true),
            (ApplicationData, ms(1000), 2, true),
            (ApplicationData, ms(1001), 1, false),
            (ApplicationData, ms(1351), 0, false),
            (Handshake, ms(1000), 0, false),
        ] {
            let mut state = LinkPathCongestionState::new();
            state.rtt_sampled(ms(100));
            state.handshake_confirmed(confirmed_at);
            let mut detection = LossDetectionState::new();
            for (number, sent_at) in [(0, ms(1000)), (1, ms(1350))] {
                state.add_in_flight(1200);
                detection.accept(
                    pn(number),
                    sent_at,
                    true,
                    false,
                    Some(InFlightCharge {
                        bytes: 1200,
                        app_limited: false,
                        path_challenge_past_window: false,
                        sent_state: (),
                    }),
                );
            }
            let mut numbers = PacketNumberSpaceState::new();
            numbers.on_ack(pn(2), pn(2));
            let facts = test_facts(ms(2000));
            let lost = detection.detect_lost(
                facts.now,
                pn(2),
                loss_delay(&facts.rtt, &facts.thresholds),
                facts.thresholds.packet_threshold(),
            );
            let mut controller = SpyController::default();
            let batch = declare_lost(
                space,
                lost,
                Some(&numbers),
                &mut state,
                &mut controller,
                &facts,
                |_| {},
            );
            assert_eq!(batch.numbers, [pn(0), pn(1)]);
            assert_eq!(batch.persistent, persistent, "{space:?} {confirmed_at:?}");
            assert_eq!(
                controller.persistent_congestion_calls,
                usize::from(persistent)
            );
            assert_eq!(controller.lost, counted);
            assert_eq!(controller.removed, 2 - counted);
            assert_eq!(state.bytes_in_flight(), 0);
        }
    }

    #[test]
    fn declare_lost_bridges_pure_acks_and_pmtu_probes_for_persistent_congestion() {
        let mut detection = LossDetectionState::new();
        let mut state = LinkPathCongestionState::new();
        state.rtt_sampled(ms(100));

        // Even packets are ack-eliciting in-flight; odd packets alternate
        // between pure ACK (in_flight: None) and PMTU probe (pmtu_probe: true).
        // Total span across ack-eliciting packets is 400 ms > 345 ms.
        for i in 0..9u64 {
            let sent_at = ms(1000 + i * 50);
            if i % 2 == 0 {
                state.add_in_flight(1200);
                detection.accept(
                    pn(i),
                    sent_at,
                    true,
                    false,
                    Some(InFlightCharge {
                        bytes: 1200,
                        app_limited: false,
                        path_challenge_past_window: false,
                        sent_state: (),
                    }),
                );
            } else if i % 4 == 1 {
                detection.accept(pn(i), sent_at, false, false, None);
            } else {
                state.add_in_flight(1400);
                detection.accept(
                    pn(i),
                    sent_at,
                    true,
                    true,
                    Some(InFlightCharge {
                        bytes: 1400,
                        app_limited: false,
                        path_challenge_past_window: false,
                        sent_state: (),
                    }),
                );
            }
        }

        let mut controller = SpyController::default();
        let mut probed = Vec::new();
        let batch = declare_lost(
            PacketNumberSpaceKind::Initial,
            detection.take_all(),
            None,
            &mut state,
            &mut controller,
            &test_facts(ms(2000)),
            |size| probed.push(size),
        );

        assert!(batch.persistent);
        assert_eq!(controller.persistent_congestion_calls, 1);
        assert_eq!(probed, vec![1400, 1400]);
    }

    #[test]
    fn declare_lost_does_not_use_pmtu_probe_as_persistent_congestion_endpoint() {
        let mut detection = LossDetectionState::new();
        let mut state = LinkPathCongestionState::new();
        state.rtt_sampled(ms(100));

        // First packet is an ack-eliciting data packet at 1000 ms; second is a
        // PMTU probe at 1500 ms (span 500 ms > 345 ms), which must not serve as
        // an endpoint.
        state.add_in_flight(1200);
        detection.accept(
            pn(0),
            ms(1000),
            true,
            false,
            Some(InFlightCharge {
                bytes: 1200,
                app_limited: false,
                path_challenge_past_window: false,
                sent_state: (),
            }),
        );
        state.add_in_flight(1400);
        detection.accept(
            pn(1),
            ms(1500),
            true,
            true,
            Some(InFlightCharge {
                bytes: 1400,
                app_limited: false,
                path_challenge_past_window: false,
                sent_state: (),
            }),
        );

        let mut controller = SpyController::default();
        let batch = declare_lost(
            PacketNumberSpaceKind::Initial,
            detection.take_all(),
            None,
            &mut state,
            &mut controller,
            &test_facts(ms(2000)),
            |_| {},
        );

        assert!(!batch.persistent);
        assert_eq!(controller.persistent_congestion_calls, 0);
    }

    #[test]
    fn the_loss_time_is_armed_at_once_only_past_the_packet_threshold() {
        for (acknowledged, armed) in [(2, ms(1000) + ms(45)), (3, ms(1000) + SHORTEST_DELAY)] {
            let mut detection = LossDetectionState::<Duration, (), ()>::new();
            for number in 0..=acknowledged {
                detection.accept(pn(number), ms(1000 + number), true, false, None);
            }
            drop(detection.take_acknowledged(&(pn(acknowledged)..=pn(acknowledged))));
            arm_loss_time(
                &mut detection,
                pn(acknowledged),
                ms(45),
                PacketThreshold::RECOMMENDED,
            );
            assert_eq!(detection.loss_time(), Some(armed));
            assert_eq!(detection.outstanding().len() as u64, acknowledged);
        }
    }
}
