//! The packet spaces' send journals at a logical path.

use core::ops::RangeInclusive;

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, Ref, View},
};

use sakuya_recovery_v1::{
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces},
    send_journals::{SendJournals, SentPacketRecord},
};
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::{InstantOf, LinkIdOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind::{self, PathEntryKey},
    part::DriverPart,
    protocol::{InitialKeysOf, ProtocolList, VersionOf},
    share::{InitialLogicalPathKey, LogicalPathKeys},
    v1::{
        Choices, DriverConnectionArgs, Part,
        ack::driver::DeliveredPacket,
        keys::{HandshakeKeys, InitialKeySlot},
        recovery::driver::RecoveryLayerId,
        state_choices::StateMakerChoices,
    },
};

use super::{SendJournalsOf, driver::live_spaces};

struct EarlyRange<I> {
    first: PacketNumber,
    last: PacketNumber,
    at: I,
}

pub(in crate::v1) struct EarlyDelivery<I, Record> {
    pub(in crate::v1) space: PacketNumberSpaceKind,
    pub(in crate::v1) at: I,
    pub(in crate::v1) layer: Option<RecoveryLayerId>,
    pub(in crate::v1) record: Record,
}

/// ACK ranges seen while a link may have sent packets still sealed in
/// the journals. Validation bounds every range by the last number already
/// allocated, so it cannot cover a packet sealed after the ACK.
pub(in crate::v1) struct EarlyAcks<I, Id, Record> {
    held_by: Vec<Id>,
    ranges: [Vec<EarlyRange<I>>; PacketNumberSpaceKind::ALL.len()],
    pub(in crate::v1) delivered: Vec<EarlyDelivery<I, Record>>,
}

impl<I, Id, Record> EarlyAcks<I, Id, Record> {
    fn new() -> Self {
        Self {
            held_by: Vec::new(),
            ranges: Default::default(),
            delivered: Vec::new(),
        }
    }

    pub(in crate::v1) fn clear_space(&mut self, space: PacketNumberSpaceKind) {
        self.ranges[space as usize].clear();
    }

    pub(in crate::v1) fn hold(&mut self, link: &Id)
    where
        Id: Clone + Eq,
    {
        if !self.held_by.contains(link) {
            self.held_by.push(link.clone());
        }
    }

    pub(in crate::v1) fn release(&mut self, link: &Id)
    where
        Id: Eq,
    {
        self.held_by.retain(|held| held != link);
        if self.held_by.is_empty() {
            for ranges in &mut self.ranges {
                ranges.clear();
            }
        }
    }

    pub(in crate::v1) fn remember(
        &mut self,
        space: PacketNumberSpaceKind,
        ranges: &[RangeInclusive<PacketNumber>],
        at: I,
    ) where
        I: Copy + Ord,
    {
        if self.held_by.is_empty() {
            return;
        }
        const LIMIT: usize = 32;
        let kept = &mut self.ranges[space as usize];
        for range in ranges {
            let mut merged = EarlyRange {
                first: *range.start(),
                last: *range.end(),
                at,
            };
            // Packet numbers use at most 62 bits. Keep the earliest arrival
            // so repeated ACKs cannot refresh the active path's progress.
            let start = kept.partition_point(|r| r.last.get() + 1 < merged.first.get());
            let mut end = start;
            while let Some(r) = kept.get(end)
                && r.first.get() <= merged.last.get() + 1
            {
                merged.first = merged.first.min(r.first);
                merged.last = merged.last.max(r.last);
                merged.at = merged.at.min(r.at);
                end += 1;
            }
            kept.splice(start..end, [merged]);
            // Evicted packets fall back to ordinary loss detection and later ACKs.
            if kept.len() > LIMIT {
                kept.remove(0);
            }
        }
    }

    pub(in crate::v1) fn ack_at(
        &self,
        space: PacketNumberSpaceKind,
        number: PacketNumber,
    ) -> Option<I>
    where
        I: Copy,
    {
        let ranges = &self.ranges[space as usize];
        // Refusals have no packet-number state in their loan. Check the
        // highest retained endpoint before searching the ranges.
        if ranges.last().is_none_or(|r| number > r.last) {
            return None;
        }
        let i = ranges.partition_point(|r| r.last < number);
        ranges.get(i).filter(|r| r.first <= number).map(|r| r.at)
    }
}

impl<I: Copy, Id, S, Link> EarlyAcks<I, Id, SentPacketRecord<I, S, Link>> {
    /// The sealed token has just been returned. Take the record before any
    /// loss processing can see the acceptance or the uncertain send result.
    pub(in crate::v1) fn settle(
        &mut self,
        journal: &mut impl SendJournals<S, I, Link>,
        space: PacketNumberSpaceKind,
        number: PacketNumber,
        at: I,
        layer: Option<RecoveryLayerId>,
    ) {
        let record = journal
            .take_acknowledged(&(number..=number))
            .next()
            .expect("a packet just handed back is still in its journal");
        self.delivered.push(EarlyDelivery {
            space,
            at,
            layer,
            record,
        });
    }
}

pub(in crate::v1) type HandoverJournals<J, I, Id, S, Link> =
    PathSendJournals<PacketNumberSpaces<J>, I, Id, SentPacketRecord<I, S, Link>>;

/// The driver's logical-path send journals.
pub struct PathSendJournals<J, I, Id, Record> {
    pub(in crate::v1) spaces: J,
    pub(in crate::v1) early: EarlyAcks<I, Id, Record>,
    retried: bool,
}

impl<J, I, Id, Record> PathSendJournals<J, I, Id, Record> {
    pub(in crate::v1) fn new(spaces: J) -> Self {
        Self {
            spaces,
            early: EarlyAcks::new(),
            retried: false,
        }
    }

    /// Whether Retry removed this path's original send records. A client
    /// processes at most one Retry per attempt (RFC 9000 §17.2.5.2).
    pub fn was_retried(&self) -> bool {
        self.retried
    }

    pub(in crate::v1) fn mark_retried(&mut self) {
        self.early = EarlyAcks::new();
        self.retried = true;
    }
}

#[cfg(feature = "test-util")]
impl<J, I, Id, Record> PathSendJournals<J, I, Id, Record> {
    /// Borrow the journals for constructing a test flight.
    pub fn journals_mut(&mut self) -> &mut J {
        &mut self.spaces
    }
}

/// The send journals selected for the protocol and host choices.
#[doc(hidden)]
pub type PathSendJournalsOf<T, P> =
    PathSendJournals<SendJournalsOf<T, P>, InstantOf<T>, LinkIdOf<T>, DeliveredPacket<T, P>>;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathSendJournals;
}

impl<J, I, Id, Record> Numbered for PathSendJournals<J, I, Id, Record> {
    type Number = <number::PathSendJournals as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathSendJournalsOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys
        + crate::start::PartStarts<T, P>
        + ProtocolList
        + FeedbackSummariesOf
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    FeedbackSummaryOf<T, P>: 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<PathEntryKey<P>>,
        Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
        Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>
    ];

    fn build<I: Pos>(
        _: &mut crate::start::InitialPathStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![key, initial, handshake]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        Self::new(live_spaces(
            key.0 == P::initial_key(),
            &initial.0,
            handshake,
            |_| Default::default(),
        ))
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathSendJournalsOf<T, P>
where
    T: Choices,
    P: crate::start::PartStarts<T, P>
        + LogicalPathKeys
        + ProtocolList
        + FeedbackSummariesOf
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    FeedbackSummaryOf<T, P>: 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use PacketNumberSpaceKind::{ApplicationData, Initial};

    fn pn(n: u64) -> PacketNumber {
        PacketNumber::new(n).unwrap()
    }

    #[test]
    fn adjacent_and_overlapping_ack_ranges_keep_the_first_arrival() {
        let mut path = EarlyAcks::<u64, u8, ()>::new();
        path.hold(&1);
        path.remember(Initial, &[pn(9)..=pn(11), pn(1)..=pn(3)], 10);
        path.remember(Initial, &[pn(3)..=pn(5)], 11);
        assert_eq!(path.ack_at(Initial, pn(6)), None);
        path.remember(Initial, &[pn(6)..=pn(8)], 12);
        assert_eq!(path.ranges[Initial as usize].len(), 1);
        assert_eq!(path.ack_at(Initial, pn(6)), Some(10));
        assert_eq!(path.ack_at(Initial, pn(11)), Some(10));
        assert_eq!(path.ack_at(Initial, pn(12)), None);
        assert_eq!(path.ack_at(ApplicationData, pn(6)), None);
    }

    #[test]
    fn only_the_highest_thirty_two_disjoint_ranges_survive_per_space() {
        let mut path = EarlyAcks::<u64, u8, ()>::new();
        path.hold(&1);
        for n in (0..=66).rev().step_by(2) {
            path.remember(Initial, &[pn(n)..=pn(n)], n);
        }
        assert_eq!(path.ack_at(Initial, pn(2)), None);
        assert_eq!(path.ack_at(Initial, pn(4)), Some(4));
        path.remember(Initial, &[pn(68)..=pn(68)], 68);
        assert_eq!(path.ack_at(Initial, pn(4)), None);
        assert_eq!(path.ack_at(Initial, pn(6)), Some(6));
        assert_eq!(path.ack_at(Initial, pn(68)), Some(68));
    }

    #[test]
    fn early_acks_end_with_their_space_the_last_handover_or_retry() {
        let mut path = EarlyAcks::<u64, u8, ()>::new();
        let range = [pn(0)..=pn(1)];
        path.remember(Initial, &range, 1);
        assert_eq!(path.ack_at(Initial, pn(0)), None);
        path.hold(&1);
        path.hold(&1);
        path.hold(&2);
        path.remember(Initial, &range, 2);
        path.remember(ApplicationData, &range, 3);
        path.release(&2);
        path.clear_space(Initial);
        assert_eq!(path.ack_at(Initial, pn(1)), None);
        assert_eq!(path.ack_at(ApplicationData, pn(1)), Some(3));
        path.release(&1);
        assert_eq!(path.ack_at(ApplicationData, pn(1)), None);
        path.hold(&1);
        path.remember(Initial, &range, 4);
        let mut journals = PathSendJournals {
            spaces: (),
            early: path,
            retried: false,
        };
        journals.mark_retried();
        assert_eq!(journals.early.ack_at(Initial, pn(1)), None);
    }
}
