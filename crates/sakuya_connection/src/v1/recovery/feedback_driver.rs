//! Update the send journals and return the contents of lost packets.

mod declared;
pub use declared::AdditionalRetainedFeedback;
#[doc(hidden)]
pub use declared::assert_empty_retained_feedback_part;
#[nitori_driver::reexport_declarations(Capability)]
pub use declared::{CombinedRetainedFeedback, NoAdditionalFeedback, ReturnLostFramesInPlace};
#[nitori_driver::reexport_declarations(Reaction)]
pub use declared::{FillProbeDatagrams, ReturnEndingLinkPackets, ReturnTimedPacketLosses};

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, View},
    react::ReactionPoint,
};
use nitori_hetero::list::List0;
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    send_journals::{SentPacketRecord, SentPacketState},
};

use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::{PacketsLost, ProbePingsChanged},
        send::PendingProbePings,
        spaces::send_journals_driver::PathSendJournalsOf,
    },
};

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
        if !record.content_handed_back {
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

impl Numbered for ProbePingsChanged {
    type Number = <number::ProbePingsChanged as Numbered>::Number;
}

impl ReactionPoint for ProbePingsChanged {
    type Payload<'a> = ();
    type Timing = nitori_driver::react::Deferred;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
    for PendingProbePings
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut kind::LinkPathBuildStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::default()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
    for PendingProbePings
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_recovery_v1::send_journals::{DequeSendJournals, PacketSendAttempt, SendJournals};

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
