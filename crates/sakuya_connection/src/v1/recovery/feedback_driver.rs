//! Update the send journals and return the contents of lost packets.

use core::marker::PhantomData;

mod declared;
pub use declared::{
    __nitori_Capability_ReturnLostFramesInPlace, __nitori_Reaction_FillProbeDatagrams,
    __nitori_Reaction_ReturnEndingLinkPackets, __nitori_Reaction_ReturnTimedPacketLosses,
    FillProbeDatagrams, ReturnEndingLinkPackets, ReturnLostFramesInPlace, ReturnTimedPacketLosses,
};

use nitori_driver::{
    capability::BranchParts,
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Need, Pos, View},
    react::{NodeEnding, Reaction, ReactionPoint},
};
use nitori_hetero::list::List0;
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    factory::LendCongestion,
    packet_number_space::PacketNumberSpaceKind,
    pmtu::PmtuPolicy,
    send_journals::{SendJournals, SentPacketRecord, SentPacketState},
};

use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::{InstantOf, LinkIdOf},
    feedback::{FeedbackRunOf, FeedbackSummariesOf, FeedbackSummaryOf, SummaryFeedback},
    kind,
    part::DriverPart,
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::{PacketsLost, ProbePingsChanged},
        ecn::LinkPathEcnState,
        feedback::driver::EarlyFrameFeedback,
        loss_detection::driver::RecoveryLossDetection,
        send::PendingProbePings,
        spaces::send_journals_driver::PathSendJournalsOf,
        zero_rtt_rejection::driver::EarlyPacketContentsLost,
    },
};

use super::{
    CongestionPartOf, OthersOf, PmtuOf, RecoveryFactoryOf,
    pmtu_driver::RecoveryPmtu,
    projection::{RecoveryNeeds, RecoveryProjection, RecoveryView},
    timeout_driver::{ProbePlan, ProbeRequested, TimedLosses, TimedPacketsLost},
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

/// The short static feedback loan selected by a composition.
#[doc(hidden)]
pub trait FeedbackPlans<F, T: Choices, P: FeedbackSummariesOf> {
    /// The business-facing view for a single feedback batch.
    type Needs: Need;

    /// The branches in protocol-part order.
    type Branches: BranchParts<Parts = P>;

    /// Dispatch one summary by its protocol-part position.
    fn dispatch<I: Pos>(
        loan: &mut View<'_, Self::Needs, I>,
        feedback: FeedbackRunOf<'_, FeedbackSummaryOf<T, P>>,
        arg: (InstantOf<T>, PacketNumberSpaceKind),
    );
}

type FeedbackComposition<T, P, Q> = fn() -> (T, P, Q);

/// Return rejected early-data frames only to the sources that survive.
pub struct ReturnEarlyFrameLosses<T, P, Q>(PhantomData<FeedbackComposition<T, P, Q>>);

impl<T, P, Q> Reaction<EarlyPacketContentsLost<T, P>> for ReturnEarlyFrameLosses<T, P, Q>
where
    T: Choices,
    P: FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    Q: FeedbackPlans<EarlyFrameFeedback, T, P> + 'static,
{
    type Needs = <Q as FeedbackPlans<EarlyFrameFeedback, T, P>>::Needs;

    fn run<I: Pos>(
        mut feedback: View<'_, Self::Needs, I>,
        LostPacketContents {
            at,
            space,
            summaries,
        }: LostPacketContents<'_, InstantOf<T>, FeedbackSummaryOf<T, P>>,
    ) {
        for summary in summaries {
            <Q as FeedbackPlans<EarlyFrameFeedback, T, P>>::dispatch::<I>(
                &mut feedback,
                SummaryFeedback::Lost(summary).into_run(),
                (at, space),
            );
        }
    }
}

/// Reports frame losses while retaining the packet summaries for a late ACK.
pub struct ReturnTimedLosses<T, P, Q>(PhantomData<FeedbackComposition<T, P, Q>>);

/// Returns the ending link path's outstanding packet contents and releases their ECN credit.
pub struct ReturnEndingLink<T, P, Q>(PhantomData<FeedbackComposition<T, P, Q>>);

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

/// Identifies the ending link path and the time used to report all its packet losses.
pub struct EndingRecords<T: Choices, P: LogicalPathKeys> {
    /// The logical path whose journals contain the packets.
    pub path: PathKey<P>,
    /// The link on which the ending path sent its packets.
    pub over: LinkIdOf<T>,
    /// The time at which the link path ends.
    pub at: InstantOf<T>,
}

/// The separate loans used to return contents and release ECN credit when a link path ends.
pub trait EndingLinkPhases<T: Choices, P: LogicalPathKeys + FeedbackSummariesOf + 'static>
where
    FeedbackSummaryOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    /// Reads the ending path's keys and the time to attach to its loss reports.
    fn ending(&mut self) -> Option<EndingRecords<T, P>>;
    /// Lets the callback remove the ending link's packets from the logical path's journals.
    fn journals<R>(
        &mut self,
        use_journals: impl FnOnce(&mut PathSendJournalsOf<T, P>) -> R,
    ) -> Option<R>;
    /// Reports a removed packet after releasing the journal. The live path must lend the report plan.
    fn report(
        &mut self,
        contents: LostPacketContents<'_, InstantOf<T>, FeedbackSummaryOf<T, P>>,
    ) -> Option<()>;
    /// Visits each live recovery on this logical path to release ECN credit for the removed packets.
    fn ecn_owners(
        &mut self,
        each: impl FnMut(&RecoveryLossDetection<T, P>, &mut LinkPathEcnState<InstantOf<T>>),
    );
}

impl<T, P, Q> Reaction<NodeEnding<kind::LinkPath<T, P>>> for ReturnEndingLink<T, P, Q>
where
    Q: RecoveryProjection<kind::LinkPath<T, P>, Self>,
    for<'a> RecoveryView<'a, Q, kind::LinkPath<T, P>, Self>: EndingLinkPhases<T, P>,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = RecoveryNeeds<Q, kind::LinkPath<T, P>, Self>;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, _: ()) {
        // NodeEnding runs before the selected link path is removed. Its
        // logical parent stays live until every ending reaction returns.
        let EndingRecords { path, over, at } =
            needs.ending().expect("the ending link path lends its keys");
        let identifier = P::link_path_identifier(&path, &over);
        let mut marked = Vec::new();
        for space in PacketNumberSpaceKind::ALL {
            let records = needs
                .journals(|path| {
                    path.0
                        .get_mut(space)
                        .map(|journals| journals.take_link_path(&identifier).collect::<Vec<_>>())
                })
                .expect("the ending link path's logical parent lends its journals");
            let Some(records) = records else {
                continue;
            };
            let numbers =
                return_ending_records(records, at, space, |lost| needs.report(lost).ok_or(()))
                    .expect("the ending link path lends its packet loss report");
            if !numbers.is_empty() {
                marked.push((space, numbers));
            }
        }
        if marked.is_empty() {
            return;
        }
        // A moved recovery layer can still have ECN credit for these packets.
        needs.ecn_owners(|detections, ecn| {
            for (space, numbers) in &marked {
                if let Some(detection) = detections.0.get(*space) {
                    let kept = detection
                        .outstanding()
                        .filter(|packet| numbers.binary_search(&packet.number).is_ok())
                        .count();
                    ecn.on_link_path_ended(*space, u64::try_from(kept).unwrap_or(u64::MAX));
                }
            }
        });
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

/// The journal, ECN and PMTU operations used when a timer declares packets lost.
pub trait TimedLossPhases<T: Choices, P: LogicalPathKeys + FeedbackSummariesOf>:
    PacketLossLoans<T, P>
where
    FeedbackSummaryOf<T, P>: 'static,
{
    /// Borrows the path's ECN state to account for newly lost marked packets.
    fn with_ecn<R>(&mut self, apply: impl FnOnce(&mut LinkPathEcnState<InstantOf<T>>) -> R) -> R;
    /// Borrows the recovery's PMTU policy to report losses of ordinary packets.
    fn with_pmtu<R>(
        &mut self,
        apply: impl FnOnce(&mut RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>) -> R,
    ) -> R;
    /// Refreshes the PMTU deadline when the policy reports a change from ordinary packet losses.
    fn pmtu_deadline(&mut self);
    /// Reports the PMTU conclusion after its deadline has been updated.
    fn pmtu_concluded(&mut self);
    /// Notifies observers after packet contents and MTU feedback have been processed.
    fn packets_lost(&mut self);
}

impl<T, P, Q> Reaction<TimedPacketsLost<InstantOf<T>>> for ReturnTimedLosses<T, P, Q>
where
    Q: RecoveryProjection<kind::Recovery<T, P>, Self>,
    for<'a> RecoveryView<'a, Q, kind::Recovery<T, P>, Self>: TimedLossPhases<T, P>,
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
{
    type Needs = RecoveryNeeds<Q, kind::Recovery<T, P>, Self>;

    fn run<I: Pos>(
        mut needs: View<'_, Self::Needs, I>,
        TimedLosses { at, batches }: TimedLosses<'_, InstantOf<T>>,
    ) {
        let mut lost_sizes = Vec::new();
        for (space, batch) in batches {
            if !needs.with_loss_records(|journals, _| {
                let Some(journals) = journals.0.get_mut(*space) else {
                    return false;
                };
                journals.discard_expired(at);
                true
            }) {
                continue;
            }
            let mut marked = 0;
            for &number in &batch.numbers {
                needs.with_loss_records(|journals, mut report| {
                    let Some(record) = journals
                        .0
                        .get_mut(*space)
                        .and_then(|space| space.declare_lost(number, batch.retain_until))
                    else {
                        return;
                    };
                    marked += u64::from(record.ecn != EcnMarking::NotEct);
                    if !record.pmtu_probe {
                        lost_sizes.push(record.bytes);
                    }
                    if !record.content_handed_back {
                        report.report(LostPacketContents {
                            at,
                            space: *space,
                            summaries: &record.summaries,
                        });
                    }
                });
            }
            needs.with_ecn(|ecn| ecn.on_lost(*space, marked));
        }
        let pmtu_changed = !lost_sizes.is_empty()
            && needs.with_pmtu(|pmtu| {
                pmtu.policy
                    .on_packets(core::iter::empty(), lost_sizes.into_iter(), at)
            });
        if pmtu_changed {
            needs.pmtu_deadline();
            needs.pmtu_concluded();
        }
        needs.packets_lost();
    }
}

impl Numbered for PendingProbePings {
    type Number = <number::PendingProbePings as Numbered>::Number;
}

impl Numbered for ProbePingsChanged {
    type Number = <number::ProbePingsChanged as Numbered>::Number;
}

impl ReactionPoint for ProbePingsChanged {
    type Payload<'a> = ();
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

/// Returns outstanding frame contents for probe datagrams and requests their PINGs.
pub struct PrepareProbeDatagrams<T, P, Q>(PhantomData<FeedbackComposition<T, P, Q>>);

/// The loans used to return probe contents and schedule probe PINGs.
pub trait ProbeDatagramPhases<T: Choices, P: LogicalPathKeys + FeedbackSummariesOf>:
    PacketLossLoans<T, P>
where
    FeedbackSummaryOf<T, P>: 'static,
{
    /// Queues PINGs for probe datagrams and notifies their link path.
    fn queue_probe_pings(&mut self, queue: impl FnOnce(&mut PendingProbePings));
}

impl<T, P, Q> Reaction<ProbeRequested<InstantOf<T>>> for PrepareProbeDatagrams<T, P, Q>
where
    Q: RecoveryProjection<kind::Recovery<T, P>, Self>,
    for<'a> RecoveryView<'a, Q, kind::Recovery<T, P>, Self>: ProbeDatagramPhases<T, P>,
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
{
    type Needs = RecoveryNeeds<Q, kind::Recovery<T, P>, Self>;

    fn run<I: Pos>(
        mut needs: View<'_, Self::Needs, I>,
        ProbePlan {
            at,
            spaces,
            datagrams,
        }: ProbePlan<InstantOf<T>>,
    ) {
        for space in spaces.iter() {
            for _ in 0..datagrams.get() {
                if !needs.with_loss_records(|journals, mut report| {
                    let Some(record) = journals
                        .0
                        .get_mut(space)
                        .and_then(SendJournals::hand_back_oldest_ack_eliciting_content)
                    else {
                        return false;
                    };
                    report.report(LostPacketContents {
                        at,
                        space,
                        summaries: &record.summaries,
                    });
                    true
                }) {
                    break;
                }
            }
        }
        needs.queue_probe_pings(|pings| {
            let _ = pings.probe(spaces.iter(), datagrams);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_recovery_v1::send_journals::{DequeSendJournals, PacketSendAttempt};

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
