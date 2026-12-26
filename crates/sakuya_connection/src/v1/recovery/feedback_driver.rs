//! Update the send journals and return the contents of lost packets.

mod declared;
mod early_return;
pub use declared::AdditionalRetainedFeedback;
#[doc(hidden)]
pub use declared::assert_empty_retained_feedback_part;
#[nitori_driver::reexport_declarations(Capability)]
pub use declared::{CombinedRetainedFeedback, NoAdditionalFeedback, ReturnLostFramesInPlace};
#[nitori_driver::reexport_declarations(Reaction)]
pub use declared::{
    FillProbeDatagrams, ReturnEndingLinkPackets, ReturnEndingRecoveryPackets,
    ReturnPathContentsInPlace, ReturnTimedPacketLosses,
};
#[nitori_driver::reexport_declarations(Reaction)]
pub use early_return::ReturnEndedSendSideContents;
pub use early_return::ReturnPathContents;
pub(in crate::v1) use early_return::hand_back_all_unacknowledged;

use core::time::Duration;

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part, PartList},
    id::Numbered,
    need::{AtTarget, ExactlyOne, Pos, View},
    react::ReactionPoint,
};
use nitori_hetero::list::List0;
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces},
    pto::probe_timeout,
    rtt::RttEstimate,
    send_journals::{SendJournals, SentPacketRecord, SentPacketState},
};

use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind,
    share::LogicalPathKeys,
    v1::{
        Choices,
        component_events::{PacketsLost, ProbePingsChanged},
        pto::driver::RecoveryThresholds,
        send::PendingProbePings,
        spaces::{DEFAULT_MAX_ACK_DELAY, send_journals_driver::PathSendJournalsOf},
    },
};

use super::timeout_driver::RecoveryPeerLimits;

/// Whether the frames of `record`, whose packet is lost, go back to their
/// sources: not twice, and not those of a packet the link sent that is not
/// ack-eliciting. All it carried that could be owed again is ACK frames, and
/// a second packet with only those would answer the same ack-eliciting packets
/// (RFC 9000 §13.2.1, MUST NOT). Their ranges go into the next ACK frame. A
/// packet the link may never have sent is no first answer.
pub(in crate::v1) fn hands_back_content<I, S, Path>(record: &SentPacketRecord<I, S, Path>) -> bool {
    let sent = match record.state {
        SentPacketState::Sealed => false,
        SentPacketState::Sent(_) => true,
        SentPacketState::Lost { ref sent_at, .. } => sent_at.is_some(),
    };
    !record.content_handed_back && (record.ack_eliciting || !sent)
}

/// The summaries of a lost packet, kept in its send journal for a late ACK.
pub struct LostPacketContents<'a, I, S> {
    /// When the loss was declared.
    pub at: I,
    /// The packet's number space.
    pub space: PacketNumberSpaceKind,
    /// The frame summaries still kept in the packet's record.
    pub summaries: &'a [S],
}

impl<I: Copy, S> Clone for LostPacketContents<'_, I, S> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<I: Copy, S> Copy for LostPacketContents<'_, I, S> {}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PacketsLost;
    #[derive(nitori_driver::id::Numbered)]
    pub struct PendingProbePings;
    #[derive(nitori_driver::id::Numbered)]
    pub struct ProbePingsChanged;
}

impl Numbered for PacketsLost {
    type Number = <number::PacketsLost as Numbered>::Number;
}
impl ReactionPoint for PacketsLost {
    type Payload<'a> = ();
}

/// Reports loss while the packet's journal record still owns its summaries.
pub trait PacketLossReport<T: Choices, P: FeedbackSummariesOf> {
    /// Returns this packet's frame summaries to their sources in frame order.
    fn report(&mut self, contents: LostPacketContents<'_, InstantOf<T>, FeedbackSummaryOf<T, P>>);
}

impl<T, P, F> PacketLossReport<T, P> for F
where
    T: Choices,
    P: FeedbackSummariesOf,
    F: for<'a> FnMut(LostPacketContents<'a, InstantOf<T>, FeedbackSummaryOf<T, P>>),
{
    fn report(&mut self, contents: LostPacketContents<'_, InstantOf<T>, FeedbackSummaryOf<T, P>>) {
        self(contents);
    }
}

/// Calls a consumer while the retained packet and its feedback sources are lent together.
#[doc(hidden)]
pub trait PacketLossLoans<T: Choices, P: LogicalPathKeys + FeedbackSummariesOf>
where
    FeedbackSummaryOf<T, P>: 'static,
{
    /// The reporter for the sources lent with the retained packet.
    type Report<'a>: PacketLossReport<T, P>;

    /// Borrow the send journals and reporter only for this consumer.
    fn with_loss_records<R>(
        &mut self,
        consume: impl for<'a> FnOnce(&'a mut PathSendJournalsOf<T, P>, Self::Report<'a>) -> R,
    ) -> R;
}

/// How long the record of a packet declared lost is kept for a late
/// acknowledgment: three probe timeouts of its space without backoff,
/// capped at 100 years.
pub(in crate::v1) fn lost_record_retention(
    estimate: &RttEstimate,
    thresholds: &RecoveryThresholds,
    peer: RecoveryPeerLimits,
    space: PacketNumberSpaceKind,
) -> Duration {
    let pto = probe_timeout(
        estimate,
        thresholds.0.granularity(),
        space,
        peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY),
        0,
    );
    crate::clock::retention_for_three_ptos(pto)
}

/// Declare sent packets lost because the recovery layer that watched them is
/// gone: no other one would. Each comes with until when its record is kept for
/// a late acknowledgment. Their content goes back to its frame sources as
/// [`hands_back_content`] says; a packet settled before is passed over.
pub(in crate::v1) fn return_unwatched_records<I: Copy, S, Path, J: SendJournals<S, I, Path>>(
    spaces: &mut PacketNumberSpaces<J>,
    packets: impl IntoIterator<Item = (PacketNumberSpaceKind, PacketNumber, I)>,
    at: I,
    mut report: impl FnMut(LostPacketContents<'_, I, S>),
) {
    for (space, number, retain_until) in packets {
        let record = spaces
            .get_mut(space)
            .and_then(|journal| journal.declare_lost(number, retain_until));
        if let Some(record) = record.filter(|record| hands_back_content(record)) {
            report(LostPacketContents {
                at,
                space,
                summaries: &record.summaries,
            });
        }
    }
}

fn return_ending_records<I: Copy, S, Path, E>(
    records: Vec<SentPacketRecord<I, S, Path>>,
    at: I,
    space: PacketNumberSpaceKind,
    mut report: impl FnMut(LostPacketContents<'_, I, S>) -> Result<(), E>,
) -> Result<Vec<PacketNumber>, E> {
    let mut marked = Vec::new();
    for record in records {
        if record.ecn != EcnMarking::NotEct && matches!(record.state, SentPacketState::Sent(_)) {
            marked.push(record.number);
        }
        if hands_back_content(&record) {
            report(LostPacketContents {
                at,
                space,
                summaries: &record.summaries,
            })?;
        }
    }
    marked.sort_unstable();
    Ok(marked)
}

impl Numbered for PendingProbePings {
    type Number = <number::PendingProbePings as Numbered>::Number;
}

impl AtTarget for PendingProbePings {
    type Count = ExactlyOne;
}

impl Numbered for ProbePingsChanged {
    type Number = <number::ProbePingsChanged as Numbered>::Number;
}

impl ReactionPoint for ProbePingsChanged {
    type Payload<'a> = ();
    type Timing = nitori_driver::react::Deferred;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, O> Build<O, L, kind::LinkPath<T, P>> for PendingProbePings
where
    T: ConnectionChoices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    O: Part<L>,
{
    fn build<I: Pos>(
        _: &mut kind::LinkPathBuildStartOf<T, P>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::default()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, O> Component<O, L, kind::LinkPath<T, P>> for PendingProbePings
where
    T: ConnectionChoices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    O: Part<L>,
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_recovery_v1::send_journals::{DequeSendJournals, PacketSendAttempt};

    /// What goes back of ACK-only packets of a link path that ends: the first
    /// was sent, the second waits with the link.
    #[test]
    fn a_sent_packet_with_only_ack_frames_hands_nothing_back() {
        let mut journals = DequeSendJournals::<u64, u8, u8>::new();
        for summary in [0, 1] {
            let mut attempt = journals.start_attempt(1);
            attempt.record_frame(summary, false, false);
            let packet = attempt.seal(40, false, EcnMarking::NotEct).unwrap();
            if summary == 0 {
                journals.sent(packet, 1);
            }
        }
        let mut returned = Vec::new();
        let records = journals.take_link_path(&1).collect();
        let Ok(_) = return_ending_records(records, 5, PacketNumberSpaceKind::Initial, |lost| {
            returned.extend_from_slice(lost.summaries);
            Ok::<(), !>(())
        });
        assert_eq!(returned, [1]);
    }

    #[test]
    fn the_maximum_initial_rtt_still_allows_a_future_retention_deadline() {
        let thresholds = RecoveryThresholds(
            sakuya_recovery_v1::loss::LossThresholds::recommended(Duration::from_millis(1))
                .unwrap(),
        );
        let retention = lost_record_retention(
            &RttEstimate::initial(Duration::MAX),
            &thresholds,
            RecoveryPeerLimits::default(),
            PacketNumberSpaceKind::Initial,
        );
        let now = Duration::from_secs(2);
        assert!(now + retention > now);
    }

    #[test]
    fn ending_records_release_the_journal_before_returning_non_clone_summaries() {
        struct Summary(u8);
        let mut journals = DequeSendJournals::<u64, Summary, u8>::new();
        let space = PacketNumberSpaceKind::ApplicationData;
        for (link, summary) in [(1, 0), (1, 1), (2, 2), (1, 3)] {
            let mut attempt = journals.start_attempt(link);
            attempt.record_frame(Summary(summary), true, true);
            let packet = attempt.seal(1200, false, EcnMarking::Ect0).unwrap();
            journals.sent(packet, 1);
        }
        assert_eq!(
            journals
                .hand_back_oldest_ack_eliciting_content()
                .unwrap()
                .number,
            PacketNumber::ZERO
        );
        let records = journals.take_link_path(&1).collect();
        let mut returned = Vec::new();
        let Ok(marked) = return_ending_records(records, 5, space, |lost| {
            assert_eq!(lost.at, 5);
            assert_eq!(lost.space, space);
            returned.push(lost.summaries[0].0);
            if returned.len() == 1 {
                let number = PacketNumber::new(2).unwrap();
                assert_eq!(
                    journals
                        .take_acknowledged(&(number..=number))
                        .next()
                        .unwrap()
                        .summaries[0]
                        .0,
                    2
                );
            }
            Ok::<(), !>(())
        });
        assert_eq!(returned, [1, 3]);
        assert_eq!(
            marked.iter().map(|pn| pn.get()).collect::<Vec<_>>(),
            [0, 1, 3]
        );
    }
}
