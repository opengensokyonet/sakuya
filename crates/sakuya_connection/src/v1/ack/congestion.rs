//! Take and settle a link path's congestion signals for one ACK.

use core::{
    ops::{Add, RangeInclusive, Sub},
    time::Duration,
};
use std::collections::BTreeMap;

use sakuya_link::{EcnMarking, Link};
use sakuya_recovery_v1::{
    congestion::{CongestionContext, CongestionController, SpuriouslyLostPacket},
    ecn::EcnPolicy,
    loss::loss_delay,
    loss_detection::{LossDetectionState, Outstanding},
    pacing::Pacer,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceState},
    pmtu::{PmtuPolicy, PmtuProbeFailure},
    pto::ProbeCount,
};
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::v1::{
    ecn::{EcnAck, EcnAckCounts, LinkPathEcnState},
    loss_detection::{DeclaredBatch, LossFacts, declare_lost},
    recovery::{LinkPathCongestionState, refill},
};

use super::{acked_in_flight, in_flight_packet};

pub(super) struct RecoveryAck<'a, I, S, Ls> {
    acked: Vec<Outstanding<I, S>>,
    spurious: Vec<(Ls, Vec<SpuriouslyLostPacket<I>>)>,
    /// The numbers of the packets of `spurious` and when each was sent,
    /// collected only when the ACK takes marked packets declared lost out of
    /// the send journals.
    lost_here: BTreeMap<PacketNumber, I>,
    /// The marking of each packet the ACK takes out of the send journals
    /// that was sent marked, in the order of the packet numbers.
    marked: &'a [(PacketNumber, EcnMarking)],
}

/// What the ECN counts of an ACK frame are to one recovery.
pub(super) enum EcnCountsHere<I> {
    /// Nothing: another link path takes them, or no frame did yet.
    Elsewhere,
    /// Its link path marks for the space, and validates them.
    Validate(EcnAckCounts),
    /// Its link path was left and marks no more, but the CE count increased
    /// as marked packets it had declared lost were acknowledged.
    LateCe(LateCe<I>),
}

/// The CE marks that packets a recovery had declared lost can have met.
#[derive(Clone, Copy)]
pub(super) struct LateCe<I> {
    pub(super) marks: u64,
    /// When the last of the packets was sent.
    pub(super) last_sent_at: I,
}

/// Conditions shared by the recoveries of the acknowledging logical path.
pub(super) struct AckCongestionFacts<I> {
    pub(super) space: PacketNumberSpaceKind,
    pub(super) largest: PacketNumber,
    pub(super) largest_sent_at: I,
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

impl<'a, I, S, Ls> RecoveryAck<'a, I, S, Ls>
where
    I: Ord + Copy + Add<Duration, Output = I> + Sub<Output = Duration>,
    Ls: Clone,
{
    pub(super) fn take(
        detection: &mut LossDetectionState<I, S, Ls>,
        at: I,
        ranges: &[RangeInclusive<PacketNumber>],
        marked: &'a [(PacketNumber, EcnMarking)],
        late_marked: bool,
    ) -> Self {
        detection.discard_expired(at);
        let mut acked = Vec::new();
        for range in ranges {
            acked.extend(detection.take_acknowledged(range));
        }
        let lost_here = if late_marked {
            detection
                .declared_lost()
                .filter(|packet| ranges.iter().any(|range| range.contains(&packet.number)))
                .map(|packet| (packet.number, packet.sent_at))
                .collect()
        } else {
            BTreeMap::new()
        };
        Self {
            acked,
            lost_here,
            spurious: detection.take_spuriously_lost_batches(ranges),
            marked,
        }
    }

    /// How many of the packets newly acknowledged at this recovery were sent
    /// with ECT(0) and with ECT(1), of those after `after` if it is given.
    fn newly_ect(&self, after: Option<PacketNumber>) -> (u64, u64) {
        let (mut ect0, mut ect1) = (0, 0);
        for packet in &self.acked {
            if after.is_some_and(|after| packet.number <= after) {
                continue;
            }
            let Ok(index) = self
                .marked
                .binary_search_by_key(&packet.number, |(number, _)| *number)
            else {
                continue;
            };
            match self.marked[index].1 {
                EcnMarking::Ect0 => ect0 += 1,
                EcnMarking::Ect1 => ect1 += 1,
                EcnMarking::NotEct => {}
            }
        }
        (ect0, ect1)
    }

    /// The packets that were outstanding at this recovery until the ACK.
    pub(super) fn acked_numbers(&self) -> impl Iterator<Item = PacketNumber> {
        self.acked.iter().map(|packet| packet.number)
    }

    /// Whether `number` was outstanding at this recovery until the ACK.
    pub(super) fn newly_acknowledges(&self, number: PacketNumber) -> bool {
        self.acked
            .iter()
            .rev()
            .any(|packet| packet.number == number)
    }

    /// Whether `number` was declared lost at this recovery, whichever link
    /// path sent it, and is acknowledged now.
    pub(super) fn lost_here(&self, number: PacketNumber) -> bool {
        self.lost_here.contains_key(&number)
    }

    /// The CE marks among an increase of the count by `increase` that packets
    /// declared lost at this recovery can have met, of the marked ones
    /// `late_marked` acknowledged now.
    pub(super) fn late_ce(
        &self,
        increase: u64,
        late_marked: impl Iterator<Item = PacketNumber>,
    ) -> Option<LateCe<I>> {
        let (count, last_sent_at) = late_marked
            .filter_map(|number| self.lost_here.get(&number))
            .fold((0u64, None), |(count, last), sent_at| {
                (count + 1, last.max(Some(*sent_at)))
            });
        let marks = increase.min(count);
        last_sent_at
            .filter(|_| marks > 0)
            .map(|last_sent_at| LateCe {
                marks,
                last_sent_at,
            })
    }

    pub(super) fn newly_acked(&self) -> bool {
        !self.acked.is_empty()
    }

    pub(super) fn newly_marked(&self) -> u64 {
        let (ect0, ect1) = self.newly_ect(None);
        ect0 + ect1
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
        ecn_counts: EcnCountsHere<I>,
    ) -> (Option<DeclaredBatch<I>>, usize, bool) {
        let at = facts.now;
        let max_datagram_size = facts.limits.max_udp_payload();
        let context = |bytes_in_flight| CongestionContext {
            now: at,
            bytes_in_flight,
            rtt: facts.rtt,
            rtt_sampled: facts.rtt_sampled,
            max_datagram_size,
        };
        let newly_ect = self.newly_ect(ecn.accepted_after_ack(ack.space));
        let newly_marked = self.newly_marked();
        // A CE mark on packets counted as lost calls for the smaller window
        // that their loss brought: it is not undone.
        if let EcnCountsHere::LateCe(late) = &ecn_counts {
            let context = context(state.bytes_in_flight());
            access.on_ce(late.marks, late.last_sent_at, &context);
            if access.wants_recovery_send() {
                state.grant_probe_permits(ProbeCount::One);
            }
        }
        if !self.spurious.is_empty() {
            let context = context(state.bytes_in_flight());
            for (loss, packets) in self.spurious {
                access.on_spurious_loss(loss, packets.into_iter(), &context);
            }
        }
        // Apply the ECN counts before detecting losses (Appendix A.7).
        if let EcnCountsHere::Validate(counts) = ecn_counts {
            let (newly_ect0, newly_ect1) = newly_ect;
            let ecn_ack = EcnAck {
                counts,
                newly_ect0,
                newly_ect1,
                newly_marked,
                late_elsewhere: ecn.late_elsewhere(ack.space),
            };
            let context = context(state.bytes_in_flight());
            ecn.on_ack(&ecn_ack, access, ack.largest_sent_at, &context);
            if access.wants_recovery_send() {
                state.grant_probe_permits(ProbeCount::One);
            }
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
        (batch, access.window(), pmtu_changed)
    }
}
