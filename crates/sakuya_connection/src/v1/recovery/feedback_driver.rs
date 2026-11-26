//! Update the send journals and return the contents of lost packets.

use core::marker::PhantomData;

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    capability::{Contributed, DispatchSum, PieceList, PiecesOf},
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Cap, Mut, Plus, Pos, View},
    react::{Reaction, ReactionPoint},
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind, pmtu::PmtuPolicy, send_journals::SendJournals,
};

use crate::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    kind,
    part::{DriverPart, ProtocolContributions},
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::{PacketsLost, PmtuConcluded, ProbePingsChanged},
        ecn::LinkPathEcnState,
        send::PendingProbePings,
        spaces::send_journals_driver::PathSendJournalsOf,
    },
};

use super::{
    PmtuOf,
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
    Q: PieceList<FrameFeedback> + 'static,
    for<'t, 's> PiecesOf<'t, Q, FrameFeedback>: ProtocolContributions<
            P,
            Protocol: DispatchSum<
                FrameFeedback,
                SummaryFeedback<'s, FeedbackSummaryOf<T, P>>,
                (InstantOf<T>, PacketNumberSpaceKind),
                (),
            >,
        >,
{
    type Needs = HList![Contributed<FrameFeedback, Q>];

    fn run<I: Pos>(
        hlist_pat![feedback]: View<'_, Self::Needs, I>,
        LostPacketContents {
            at,
            space,
            summaries,
        }: LostPacketContents<'_, InstantOf<T>, FeedbackSummaryOf<T, P>>,
    ) {
        let mut feedback = <_ as ProtocolContributions<P>>::into_protocol(feedback);
        for summary in summaries {
            feedback.dispatch_sum(SummaryFeedback::Lost(summary), (at, space));
        }
    }
}

pub struct ReturnTimedLosses<T, P>(PhantomData<fn() -> (T, P)>);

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

type ProbeData<T, P> = HList![
    Mut<PathSendJournalsOf<T, P>>,
    Cap<PacketContentsLost<T, P>>,
    Mut<PendingProbePings>,
];

impl<T, P> Reaction<ProbeRequested<InstantOf<T>>> for PrepareProbeDatagrams<T, P>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
{
    type Needs = Plus<HList![ProbeData<T, P>, Cap<ProbePingsChanged>]>;

    fn run<I: Pos>(
        mut needs: View<'_, Self::Needs, I>,
        ProbePlan {
            at,
            spaces,
            datagrams,
        }: ProbePlan<InstantOf<T>>,
    ) {
        {
            let hlist_pat![journals, mut return_content, pings] =
                needs.take::<ProbeData<T, P>, _>();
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
            let _ = pings.probe(spaces.iter(), datagrams);
        }
        needs.take::<Cap<ProbePingsChanged>, _>().fire(());
    }
}
