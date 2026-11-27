//! Take and settle a link path's congestion signals for one ACK.

use core::{
    ops::{Add, RangeInclusive, Sub},
    time::Duration,
};

use sakuya_link::{EcnMarking, Link};
use sakuya_recovery_v1::{
    congestion::{CongestionContext, CongestionController, SpuriouslyLostPacket},
    ecn::EcnPolicy,
    loss::loss_delay,
    loss_detection::{LossDetectionState, Outstanding},
    pacing::Pacer,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceState},
    pmtu::{PmtuPolicy, PmtuProbeFailure},
};
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::v1::{
    ecn::{EcnAck, EcnAckCounts, LinkPathEcnState},
    loss_detection::{DeclaredBatch, LossFacts, declare_lost},
    recovery::{LinkPathCongestionState, refill},
};

use super::{acked_in_flight, in_flight_packet};

pub(super) struct RecoveryAck<I, S, Ls> {
    acked: Vec<Outstanding<I, S>>,
    spurious: Vec<(Ls, Vec<SpuriouslyLostPacket<I>>)>,
    newly_ect0: u64,
    newly_ect1: u64,
}

/// Conditions shared by the recoveries of the acknowledging logical path.
pub(super) struct AckCongestionFacts<I> {
    pub(super) space: PacketNumberSpaceKind,
    pub(super) largest: PacketNumber,
    pub(super) largest_sent_at: Option<I>,
    pub(super) any_newly: bool,
    pub(super) numbers: Option<PacketNumberSpaceState>,
    pub(super) report_metrics: bool,
}

pub(super) struct RecoveryAckState<'a, I, S, Ls, M> {
    pub(super) state: &'a mut LinkPathCongestionState<I>,
    pub(super) detection: &'a mut LossDetectionState<I, S, Ls>,
    pub(super) pmtu: &'a mut M,
    pub(super) ecn: &'a mut LinkPathEcnState<I>,
}

impl<I, S, Ls> RecoveryAck<I, S, Ls>
where
    I: Ord + Copy + Add<Duration, Output = I> + Sub<Output = Duration>,
    Ls: Clone,
{
    pub(super) fn take(
        detection: &mut LossDetectionState<I, S, Ls>,
        at: I,
        ranges: &[RangeInclusive<PacketNumber>],
        marked: &[(PacketNumber, EcnMarking)],
    ) -> Self {
        detection.discard_expired(at);
        let mut acked = Vec::new();
        for range in ranges {
            acked.extend(detection.take_acknowledged(range));
        }
        let (mut newly_ect0, mut newly_ect1) = (0, 0);
        for packet in &acked {
            let Ok(index) = marked.binary_search_by_key(&packet.number, |(number, _)| *number)
            else {
                continue;
            };
            match marked[index].1 {
                EcnMarking::Ect0 => newly_ect0 += 1,
                EcnMarking::Ect1 => newly_ect1 += 1,
                EcnMarking::NotEct => {}
            }
        }
        Self {
            acked,
            spurious: detection.take_spuriously_lost_batches(ranges),
            newly_ect0,
            newly_ect1,
        }
    }

    pub(super) fn newly_acked(&self) -> bool {
        !self.acked.is_empty()
    }

    pub(super) fn newly_marked(&self) -> u64 {
        self.newly_ect0 + self.newly_ect1
    }

    pub(super) fn settle<L: Link<Instant = I>>(
        self,
        RecoveryAckState {
            state,
            detection,
            pmtu,
            ecn,
        }: RecoveryAckState<'_, I, S, Ls, impl PmtuPolicy<L>>,
        access: &mut (
                 impl CongestionController<I, SentState = S, LossState = Ls> + Pacer<I> + EcnPolicy<I>
             ),
        facts: &LossFacts<I>,
        ack: &AckCongestionFacts<I>,
        ecn_counts: Option<EcnAckCounts>,
    ) -> (Option<DeclaredBatch<I>>, Option<usize>, bool) {
        let at = facts.now;
        let max_datagram_size = facts.limits.max_udp_payload();
        let context = |bytes_in_flight| CongestionContext {
            now: at,
            bytes_in_flight,
            rtt: facts.rtt,
            rtt_sampled: facts.rtt_sampled,
            max_datagram_size,
        };
        if !self.spurious.is_empty() {
            let context = context(state.bytes_in_flight());
            for (loss, packets) in self.spurious {
                access.on_spurious_loss(loss, packets.into_iter(), &context);
            }
        }
        // Apply the ECN counts before detecting losses (Appendix A.7).
        if let Some(counts) = ecn_counts {
            let ecn_ack = EcnAck {
                counts,
                newly_ect0: self.newly_ect0,
                newly_ect1: self.newly_ect1,
            };
            let context = context(state.bytes_in_flight());
            ecn.on_ack(&ecn_ack, access, ack.largest_sent_at, &context);
        }
        let mut pmtu_changed = false;
        // A new ACK detects losses on every link path, including siblings.
        let batch = ack.any_newly.then(|| {
            let largest_acked = ack
                .numbers
                .as_ref()
                .and_then(PacketNumberSpaceState::largest_acked)
                .unwrap_or(ack.largest);
            let lost = detection.detect_lost(
                at,
                largest_acked,
                loss_delay(&facts.rtt, &facts.thresholds),
                facts.thresholds.packet_threshold(),
            );
            declare_lost(
                ack.space,
                lost,
                ack.numbers.as_ref(),
                state,
                access,
                facts,
                |size| pmtu_changed |= pmtu.on_probe_failed(size, PmtuProbeFailure::Lost, at),
            )
        });
        if acked_in_flight(&self.acked, state) {
            let context = context(state.bytes_in_flight());
            access.on_acked(
                self.acked.into_iter().filter_map(in_flight_packet),
                &context,
            );
        }
        let _refilled = refill(access, at, &facts.rtt, max_datagram_size);
        let window = ack.report_metrics.then(|| access.window());
        (batch, window, pmtu_changed)
    }
}
