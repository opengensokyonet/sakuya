//! What a validated ACK settles in the logical path's journals.

use core::ops::RangeInclusive;

use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceState,
    send_journals::{SendJournals, SentPacketRecord, SentPacketState},
};
use sakuya_wire_v1::{frame::ack::AckFrame, packet_number::PacketNumber};

use crate::v1::ecn::{EcnAckCounts, ack_counts, ce_since_base};

use super::reported_counts;

pub(super) struct AcknowledgedPackets<I, S, P> {
    pub(super) acknowledged: Vec<SentPacketRecord<I, S, P>>,
    pub(super) any_newly: bool,
    pub(super) eliciting: bool,
    pub(super) largest_sent: Option<(P, I)>,
    pub(super) largest_sent_at: I,
    pub(super) newly_marked: Vec<(PacketNumber, EcnMarking)>,
    /// Whether any marked packet was acknowledged after it had been declared
    /// lost.
    pub(super) late_marked: bool,
    /// By how much the CE count increased over its base, if that is known,
    /// looked at only when there is such a packet.
    pub(super) late_ce: Option<u64>,
    pub(super) ecn_counts: Option<EcnAckCounts>,
    pub(super) numbers: Option<PacketNumberSpaceState>,
}

impl<I, S, P: PartialEq> AcknowledgedPackets<I, S, P> {
    /// The marked packets acknowledged after they had been declared lost.
    fn late_marked(&self) -> impl Iterator<Item = &SentPacketRecord<I, S, P>> {
        self.acknowledged.iter().filter(|record| {
            matches!(record.state, SentPacketState::Lost { .. }) && record.ecn != EcnMarking::NotEct
        })
    }

    /// Their numbers.
    pub(super) fn late_marked_numbers(&self) -> impl Iterator<Item = PacketNumber> {
        self.late_marked().map(|record| record.number)
    }

    /// The numbers of those that were sent over another link path than
    /// `link_path`.
    pub(super) fn late_marked_elsewhere(
        &self,
        link_path: &P,
    ) -> impl Iterator<Item = PacketNumber> {
        self.late_marked()
            .filter(|record| record.link_path != *link_path)
            .map(|record| record.number)
    }
}

impl<I: Copy, S, P: Clone> AcknowledgedPackets<I, S, P> {
    pub(super) fn take(
        journals: &mut impl SendJournals<S, I, P>,
        numbers: Option<&mut PacketNumberSpaceState>,
        frame: &AckFrame,
        ranges: &[RangeInclusive<PacketNumber>],
        at: I,
    ) -> Self {
        let largest = frame.largest_acknowledged().get();
        journals.discard_expired(at);
        let mut acknowledged = Vec::new();
        for range in ranges {
            acknowledged.extend(journals.take_acknowledged(range));
        }
        let newly = |state: &SentPacketState<I>| matches!(state, SentPacketState::Sent(_));
        let any_newly = acknowledged.iter().any(|record| newly(&record.state));
        let eliciting = acknowledged
            .iter()
            .any(|record| newly(&record.state) && record.ack_eliciting);
        // The RTT sample uses the largest packet only if newly acknowledged.
        let largest_sent = acknowledged.iter().find_map(|record| match record.state {
            SentPacketState::Sent(sent_at) if record.number == largest => {
                Some((record.link_path.clone(), sent_at))
            }
            _ => None,
        });
        // An ECN congestion event can use the send time of a late ACK. Of a
        // packet without one, as the link has not reported the send, its
        // result is unknown, or the record is gone, only that it went out
        // before the ACK came is known.
        let largest_sent_at = acknowledged
            .iter()
            .find(|record| record.number == largest)
            .and_then(|record| match record.state {
                SentPacketState::Sent(sent_at) => Some(sent_at),
                SentPacketState::Lost { sent_at, .. } => sent_at,
                SentPacketState::Sealed => None,
            })
            .unwrap_or(at);
        let mut newly_marked: Vec<_> = acknowledged
            .iter()
            .filter(|record| newly(&record.state) && record.ecn != EcnMarking::NotEct)
            .map(|record| (record.number, record.ecn))
            .collect();
        newly_marked.sort_unstable_by_key(|(number, _)| *number);
        let late_marked = acknowledged.iter().any(|record| {
            matches!(record.state, SentPacketState::Lost { .. }) && record.ecn != EcnMarking::NotEct
        });
        let smallest = ranges.last().map_or(largest, |range| *range.start());
        let mut ecn_counts = None;
        let mut late_ce = None;
        let numbers = numbers.map(|numbers| {
            let counts = frame.ecn_counts().map(reported_counts);
            // without a newly acknowledged packet, see Appendix A.7
            if any_newly {
                ecn_counts = ack_counts(numbers, largest, counts);
            }
            if late_marked {
                late_ce = ce_since_base(numbers, counts);
            }
            numbers.on_ack(smallest, largest);
            *numbers
        });
        Self {
            acknowledged,
            any_newly,
            eliciting,
            largest_sent,
            largest_sent_at,
            newly_marked,
            late_marked,
            late_ce,
            ecn_counts,
            numbers,
        }
    }
}
