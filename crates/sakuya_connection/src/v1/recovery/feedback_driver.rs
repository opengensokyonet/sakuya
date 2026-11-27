//! Update the send journals and return the contents of lost packets.

use core::marker::PhantomData;

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    capability::{Contributed, ContributionNeeds, DispatchSum},
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{At, Cap, Clock, Mut, OneAtATime, OwnKey, Plus, Pos, Ref, Under, View},
    react::{NodeEnding, Reaction, ReactionPoint},
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    factory::LendCongestion,
    packet_number_space::PacketNumberSpaceKind,
    pmtu::PmtuPolicy,
    send_journals::{SendJournals, SentPacketState},
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    feedback::{
        FeedbackRunOf, FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, SummaryFeedback,
    },
    kind,
    part::DriverPart,
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::{PacketsLost, PmtuConcluded, ProbePingsChanged},
        ecn::LinkPathEcnState,
        feedback::driver::EarlyFrameFeedback,
        loss_detection::driver::RecoveryLossDetection,
        send::PendingProbePings,
        spaces::{driver::PacketNumbers, send_journals_driver::PathSendJournalsOf},
        zero_rtt_rejection::driver::EarlyPacketContentsLost,
    },
};

use super::{
    CongestionPartOf, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    driver::RecoveryRtt,
    pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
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

/// A recovery layer settled a packet as lost and is returning its summaries.
pub struct PacketContentsLost<T, P>(PhantomData<fn() -> (T, P)>);

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PacketsLost;
    #[derive(nitori_driver::id::Numbered)]
    pub struct PacketContentsLost;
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

impl<T, P> Numbered for PacketContentsLost<T, P> {
    type Number = <number::PacketContentsLost as Numbered>::Number;
}
impl<T, P> ReactionPoint for PacketContentsLost<T, P>
where
    T: Choices,
    P: FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
{
    type Payload<'a> = LostPacketContents<'a, InstantOf<T>, FeedbackSummaryOf<T, P>>;
}

/// Return the frames of a lost packet to the contributors that supplied them.
#[allow(clippy::type_complexity)]
pub struct ReturnFrameLosses<T, P, Q>(PhantomData<fn() -> (T, P, Q)>);

impl<T, P, Q> Reaction<PacketContentsLost<T, P>> for ReturnFrameLosses<T, P, Q>
where
    T: Choices,
    P: FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    Q: ContributionNeeds<FrameFeedback> + 'static,
    Q: for<'s> DispatchSum<
            FrameFeedback,
            FeedbackRunOf<'s, FeedbackSummaryOf<T, P>>,
            (InstantOf<T>, PacketNumberSpaceKind),
            (),
        >,
{
    type Needs = HList![Contributed<FrameFeedback, Q>];

    fn run<I: Pos>(
        hlist_pat![mut feedback]: View<'_, Self::Needs, I>,
        LostPacketContents {
            at,
            space,
            summaries,
        }: LostPacketContents<'_, InstantOf<T>, FeedbackSummaryOf<T, P>>,
    ) {
        for summary in summaries {
            feedback.dispatch_sum(SummaryFeedback::Lost(summary).into_run(), (at, space));
        }
    }
}

/// Return rejected early-data frames only to the sources that survive.
#[allow(clippy::type_complexity)]
pub struct ReturnEarlyFrameLosses<T, P, Q>(PhantomData<fn() -> (T, P, Q)>);

impl<T, P, Q> Reaction<EarlyPacketContentsLost<T, P>> for ReturnEarlyFrameLosses<T, P, Q>
where
    T: Choices,
    P: FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    Q: for<'s> DispatchSum<
            EarlyFrameFeedback,
            FeedbackRunOf<'s, FeedbackSummaryOf<T, P>>,
            (InstantOf<T>, PacketNumberSpaceKind),
            (),
        >,
{
    type Needs = HList![Contributed<EarlyFrameFeedback, Q>];

    fn run<I: Pos>(
        hlist_pat![mut feedback]: View<'_, Self::Needs, I>,
        LostPacketContents {
            at,
            space,
            summaries,
        }: LostPacketContents<'_, InstantOf<T>, FeedbackSummaryOf<T, P>>,
    ) {
        for summary in summaries {
            feedback.dispatch_sum(SummaryFeedback::Lost(summary).into_run(), (at, space));
        }
    }
}

pub struct ReturnTimedLosses<T, P>(PhantomData<fn() -> (T, P)>);

pub struct ReturnEndingLink<T, P>(PhantomData<fn() -> (T, P)>);

type EndingLink<T, P> = HList![
    At<PacketNumbers, OwnKey<PathKey<P>>>, OwnKey<LinkIdOf<T>>,
    Mut<PathSendJournalsOf<T, P>>, Clock<<T as ConnectionChoices>::Clock>, Cap<PacketContentsLost<T, P>>,
];
type EcnOwners<T, P> = Under<
    PacketNumbers,
    OneAtATime<
        At<
            RecoveryRtt<RttOf<T, P>>,
            HList![
                Ref<RecoveryLossDetection<T, P>>,
                Mut<LinkPathEcnState<InstantOf<T>>>
            ],
        >,
    >,
>;

impl<T, P> Reaction<NodeEnding<kind::LinkPath<T, P>>> for ReturnEndingLink<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = Plus<HList![EndingLink<T, P>, EcnOwners<T, P>]>;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, _: ()) {
        let marked = {
            let hlist_pat![path, over, journals, clock, mut report] =
                needs.take::<EndingLink<T, P>, _>();
            let identifier = P::link_path_identifier(&path, &over);
            let at = clock.now();
            let mut marked = Vec::new();
            for (space, journals) in journals.0.iter_mut() {
                let mut numbers = Vec::new();
                for record in journals.take_link_path(&identifier) {
                    if record.ecn != EcnMarking::NotEct
                        && matches!(record.state, SentPacketState::Sent(_))
                    {
                        numbers.push(record.number);
                    }
                    if !record.content_handed_back {
                        report.fire(LostPacketContents {
                            at,
                            space,
                            summaries: &record.summaries,
                        });
                    }
                }
                if !numbers.is_empty() {
                    numbers.sort_unstable();
                    marked.push((space, numbers));
                }
            }
            marked
        };
        if marked.is_empty() {
            return;
        }
        // A moved recovery layer can still have ECN credit for these packets.
        needs
            .take::<EcnOwners<T, P>, _>()
            .for_each_mut(|_, hlist_pat![detections, ecn]| {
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

type Transfer<T, P> = HList![
    Mut<PathSendJournalsOf<T, P>>,
    Mut<LinkPathEcnState<InstantOf<T>>>,
    Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
    Cap<PacketContentsLost<T, P>>,
];

impl<T, P> Reaction<TimedPacketsLost<InstantOf<T>>> for ReturnTimedLosses<T, P>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
{
    type Needs = Plus<
        HList![
            Transfer<T, P>,
            Cap<PmtuDeadlineChanged>,
            Cap<PmtuConcluded>,
            Cap<PacketsLost>,
        ],
    >;

    fn run<I: Pos>(
        mut needs: View<'_, Self::Needs, I>,
        TimedLosses { at, batches }: TimedLosses<'_, InstantOf<T>>,
    ) {
        let pmtu_changed = {
            let hlist_pat![journals, ecn, pmtu, mut return_content] =
                needs.take::<Transfer<T, P>, _>();
            let mut lost_sizes = Vec::new();
            for (space, batch) in batches {
                let Some(journals) = journals.0.get_mut(*space) else {
                    continue;
                };
                journals.discard_expired(at);
                let mut marked = 0;
                for &number in &batch.numbers {
                    let Some(record) = journals.declare_lost(number, batch.retain_until) else {
                        continue;
                    };
                    marked += u64::from(record.ecn != EcnMarking::NotEct);
                    if !record.pmtu_probe {
                        lost_sizes.push(record.bytes);
                    }
                    if !record.content_handed_back {
                        return_content.fire(LostPacketContents {
                            at,
                            space: *space,
                            summaries: &record.summaries,
                        });
                    }
                }
                ecn.on_lost(*space, marked);
            }
            !lost_sizes.is_empty()
                && pmtu
                    .policy
                    .on_packets(core::iter::empty(), lost_sizes.into_iter(), at)
        };
        if pmtu_changed {
            needs.take::<Cap<PmtuDeadlineChanged>, _>().fire(());
            needs.take::<Cap<PmtuConcluded>, _>().fire(());
        }
        needs.take::<Cap<PacketsLost>, _>().fire(());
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

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>> for PendingProbePings
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut kind::LinkPathStart<T::Link, InstantOf<T>>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        Self::default()
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>> for PendingProbePings
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

pub struct PrepareProbeDatagrams<T, P>(PhantomData<fn() -> (T, P)>);

type ProbeData<T, P> = HList![Mut<PathSendJournalsOf<T, P>>, Cap<PacketContentsLost<T, P>>,];

impl<T, P> Reaction<ProbeRequested<InstantOf<T>>> for PrepareProbeDatagrams<T, P>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
{
    type Needs = Plus<HList![ProbeData<T, P>, Mut<PendingProbePings>, Cap<ProbePingsChanged>]>;

    fn run<I: Pos>(
        mut needs: View<'_, Self::Needs, I>,
        ProbePlan {
            at,
            spaces,
            datagrams,
        }: ProbePlan<InstantOf<T>>,
    ) {
        {
            let hlist_pat![journals, mut return_content] = needs.take::<ProbeData<T, P>, _>();
            for space in spaces.iter() {
                let Some(journals) = journals.0.get_mut(space) else {
                    continue;
                };
                for _ in 0..datagrams.get() {
                    let Some(record) = journals.hand_back_oldest_ack_eliciting_content() else {
                        break;
                    };
                    return_content.fire(LostPacketContents {
                        at,
                        space,
                        summaries: &record.summaries,
                    });
                }
            }
        }
        let _ = needs
            .take::<Mut<PendingProbePings>, _>()
            .probe(spaces.iter(), datagrams);
        needs.take::<Cap<ProbePingsChanged>, _>().fire(());
    }
}
