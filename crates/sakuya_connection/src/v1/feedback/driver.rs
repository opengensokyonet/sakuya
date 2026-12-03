//! Return v1 frame summaries to their sources in the driver.

use core::marker::PhantomData;

use nitori_driver::{
    call::{ClockOf, Composition, PriorityOf},
    capability::{Capability, Contribute, DispatchRun},
    driver::{ScopedNeed, ScopedOperation},
    need::{
        At, Cap, ComponentWaker, Fire, Members, Mut, Pos, SequentialNeeds, Under, View, WakerOf,
    },
    nitori_hetero::{List, list_pat},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;
use nitori_hetero::sum::{Sum6, Sum7};
use sakuya_recovery_v1::{
    ack_obligation::{AckDue, AckObligation},
    packet_number_space::PacketNumberSpaceKind,
};
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    feedback::{FrameFeedback, SummaryFeedback},
    frame_source::FrameSource,
    kind::{ConnectionPriority, LogicalPath},
    share::LogicalPathKeys,
    v1::{
        Choices, CloseCauseOf, SendParametersOf, Side, StreamSetFamilyOf,
        common_choices::V1Choices,
        component_events::{AckPendingChanged, SendIntentsChanged},
        confirmation::HandshakeConfirmation,
        connection_ids::ConnectionIdsOf,
        crypto::send::CryptoSender,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        spaces::{ack_driver::PathAckObligationsOf, receive_journals_driver::PathReceiveJournals},
        state_choices::{CryptoSendBufferOf, StateSide},
        streams::{
            StreamSet, StreamsOf,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::{StreamIntent, StreamSetFrameSummary},
        },
    },
};

use super::{AckSummary, CryptoSummary, FeedbackSummary, HandshakeDoneSummary};
use crate::{
    connection_id::local::NewConnectionIdSummary,
    v1::{new_token::NewTokenSummary, send::RetireConnectionIdSummary},
};

/// The frame feedback for the v1 part.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub struct ReturnV1FrameFeedback<T, P, Q>(PhantomData<fn() -> (T, P, Q)>);

/// The regular feedback phases of a logical path in its composition.
#[doc(hidden)]
pub struct V1FeedbackPlan<T, P>(PhantomData<fn() -> (T, P)>);

/// The early feedback phases, with only the sources that survive rejection.
#[doc(hidden)]
pub struct V1EarlyFeedbackPlan<T, P>(PhantomData<fn() -> (T, P)>);

/// The frame sources and reactions shared by regular and early feedback.
#[doc(hidden)]
pub trait SurvivingFeedback<T: Choices> {
    fn surviving_feedback(
        &mut self,
        feedback: SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        space: PacketNumberSpaceKind,
    );
}

/// Feedback to the established stream set when the layer is still present.
#[doc(hidden)]
pub trait RegularFeedback<T: Choices>: SurvivingFeedback<T> {
    fn stream_feedback(&mut self, feedback: SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>);
}

type RegularNeeds<T, P, Q> = ScopedNeed<Q, LogicalPath<T, P>, V1FeedbackPlan<T, P>>;
type EarlyNeeds<T, P, Q> = ScopedNeed<Q, LogicalPath<T, P>, V1EarlyFeedbackPlan<T, P>>;

impl<T, P, Q> Contribute<FrameFeedback> for ReturnV1FrameFeedback<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    Q: Composition,
    V1FeedbackPlan<T, P>: ScopedOperation<Q, LogicalPath<T, P>>,
{
    type Needs = RegularNeeds<T, P, Q>;
}

impl<T, P, Q>
    DispatchRun<
        FrameFeedback,
        SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        (InstantOf<T>, PacketNumberSpaceKind),
        (),
    > for ReturnV1FrameFeedback<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    Q: Composition,
    V1FeedbackPlan<T, P>:
        for<'a> ScopedOperation<Q, LogicalPath<T, P>, View<'a>: RegularFeedback<T>>,
{
    fn dispatch_run<I: Pos>(
        mut needs: View<'_, <Self as Contribute<FrameFeedback>>::Needs, I>,
        feedback: SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        (_, space): (InstantOf<T>, PacketNumberSpaceKind),
    ) {
        if is_stream_feedback(&feedback) {
            needs.stream_feedback(feedback);
        } else {
            needs.surviving_feedback(feedback, space);
        }
    }
}

/// Feedback for frames sent in early data that the peer rejected.
///
/// A contribution only lends the sources that survive the early layer.
/// A part with no such sources leaves this family empty.
#[derive(nitori_driver::id::Numbered)]
pub struct EarlyFrameFeedback;

impl<S, A> DispatchRun<EarlyFrameFeedback, SummaryFeedback<'_, S>, A, ()> for () {
    fn dispatch_run<I: Pos>(_: View<'_, List0, I>, _: SummaryFeedback<'_, S>, _: A) {}
}

/// Return rejected early-data frames to the v1 sources that remain live.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub struct ReturnV1EarlyFrameFeedback<T, P, Q>(PhantomData<fn() -> (T, P, Q)>);

impl<T, P, Q> Contribute<EarlyFrameFeedback> for ReturnV1EarlyFrameFeedback<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    Q: Composition,
    V1EarlyFeedbackPlan<T, P>: ScopedOperation<Q, LogicalPath<T, P>>,
{
    type Needs = EarlyNeeds<T, P, Q>;
}

impl<T, P, Q>
    DispatchRun<
        EarlyFrameFeedback,
        SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        (InstantOf<T>, PacketNumberSpaceKind),
        (),
    > for ReturnV1EarlyFrameFeedback<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    Q: Composition,
    V1EarlyFeedbackPlan<T, P>:
        for<'a> ScopedOperation<Q, LogicalPath<T, P>, View<'a>: SurvivingFeedback<T>>,
{
    fn dispatch_run<I: Pos>(
        mut needs: View<'_, <Self as Contribute<EarlyFrameFeedback>>::Needs, I>,
        feedback: SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        (_, space): (InstantOf<T>, PacketNumberSpaceKind),
    ) {
        if let SummaryFeedback::Lost(_) = feedback {
            needs.surviving_feedback(feedback, space);
        }
    }
}

/// Regular v1 frame feedback with independent loans for the stream set and
/// the surviving sources.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub struct ReturnFrameFeedback<T, P, Q, Own, Tokens>(PhantomData<fn() -> (T, P, Q, Own, Tokens)>);

#[nitori_driver::export_needs(export)]
impl<T, P, Q, Own, Tokens> Contribute<FrameFeedback> for ReturnFrameFeedback<T, P, Q, Own, Tokens>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
    Own: 'static,
    Tokens: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    type Needs = SequentialNeeds<
        List![
            Cap<ReturnSurvivingFeedback<T, Q, Own, Tokens>>,
            List![
                Under<HandshakeConfirmation, Mut<DriverStreamSetOf<T, P>>>,
                Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
            ],
            At<HandshakeConfirmation, Fire<SendIntentsChanged>>,
        ],
    >;
}

impl<T, P, Q, Own, Tokens>
    DispatchRun<
        FrameFeedback,
        SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        (InstantOf<T>, PacketNumberSpaceKind),
        (),
    > for ReturnFrameFeedback<T, P, Q, Own, Tokens>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
    Own: 'static,
    Tokens: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
{
    fn dispatch_run<I: Pos>(
        needs: View<'_, Self::Needs, I>,
        feedback: SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        (_, space): (InstantOf<T>, PacketNumberSpaceKind),
    ) {
        if !is_stream_feedback(&feedback) {
            needs.next(|mut surviving| surviving.surviving_feedback(feedback, space));
            return;
        }
        let (changed, steps) = needs.skip().next(|list_pat![mut sets, publisher]| {
            sets.iter_mut().next().is_some_and(|(_, set)| {
                return_stream_feedback_fields::<T, P>(set, publisher, feedback)
            })
        });
        if changed {
            steps.next(|mut firing| firing.fire(()));
        }
    }
}

/// Rejected early-data feedback to surviving v1 frame sources.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub struct ReturnEarlyFrameFeedback<T, Q, Own, Tokens>(PhantomData<fn() -> (T, Q, Own, Tokens)>);

#[nitori_driver::export_needs(export)]
impl<T, Q, Own, Tokens> Contribute<EarlyFrameFeedback>
    for ReturnEarlyFrameFeedback<T, Q, Own, Tokens>
where
    T: Choices<Clock: 'static>,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
    Own: 'static,
    Tokens: 'static,
{
    type Needs = Cap<ReturnSurvivingFeedback<T, Q, Own, Tokens>>;
}

impl<T, Q, Own, Tokens>
    DispatchRun<
        EarlyFrameFeedback,
        SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        (InstantOf<T>, PacketNumberSpaceKind),
        (),
    > for ReturnEarlyFrameFeedback<T, Q, Own, Tokens>
where
    T: Choices<Clock: 'static>,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
    Own: 'static,
    Tokens: 'static,
{
    fn dispatch_run<I: Pos>(
        mut needs: View<'_, Self::Needs, I>,
        feedback: SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        (_, space): (InstantOf<T>, PacketNumberSpaceKind),
    ) {
        if let SummaryFeedback::Lost(_) = feedback {
            needs.surviving_feedback(feedback, space);
        }
    }
}

/// Feedback that needs only the packet number space and the surviving sources.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub struct ReturnSurvivingFeedback<T, Q, Own, Tokens>(PhantomData<fn() -> (T, Q, Own, Tokens)>);

#[nitori_driver::export_needs(export)]
impl<T, Q, Own, Tokens> Capability for ReturnSurvivingFeedback<T, Q, Own, Tokens>
where
    T: Choices<Clock: 'static>,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
    Own: 'static,
    Tokens: 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<PathReceiveJournals<InstantOf<T>>>,
                Mut<ConnectionIdsOf<T>>,
                Mut<Own>,
                Mut<CryptoSender<CryptoSendBufferOf<T>>>,
                Mut<Tokens>,
            ],
            List![
                Mut<PathAckObligationsOf<T>>,
                Mut<TimerTable<ClockOf<Q>, PriorityOf<Q>>>,
                WakerOf<PathAckObligationsOf<T>>,
            ],
            Fire<AckPendingChanged>,
            At<HandshakeConfirmation, Fire<SendIntentsChanged>>,
        ],
    >;

    type Object<'a, I: Pos> = impl SurvivingFeedback<T>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        SurvivingFeedbackLoan::<T, Q, Own, Tokens, I> { steps }
    }
}

struct SurvivingFeedbackLoan<'a, T, Q, Own, Tokens, I: Pos>
where
    T: Choices<Clock: 'static>,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
    Own: 'static,
    Tokens: 'static,
{
    steps: View<'a, <ReturnSurvivingFeedback<T, Q, Own, Tokens> as Capability>::Needs, I>,
}

impl<T, Q, Own, Tokens, I: Pos> SurvivingFeedback<T>
    for SurvivingFeedbackLoan<'_, T, Q, Own, Tokens, I>
where
    T: Choices<Clock: 'static>,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
    Own: 'static,
    Tokens: 'static,
{
    fn surviving_feedback(
        &mut self,
        feedback: SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        space: PacketNumberSpaceKind,
    ) {
        let (action, steps) = self.steps.reborrow().next(
            |list_pat![journals, connection_ids, side, crypto, tokens]| {
                V1FeedbackFields::<T> {
                    journals,
                    connection_ids,
                    side,
                    crypto,
                    tokens,
                }
                .return_feedback(feedback, space)
            },
        );
        match action {
            FeedbackAction::None => {}
            FeedbackAction::RestoreAck(before) => {
                let (changed, steps) = steps.next(|list_pat![obligations, timers, waker]| {
                    restore_ack_fields::<T>(obligations, timers, waker, space, before)
                });
                if changed {
                    steps.next(|mut firing| firing.fire(()));
                }
            }
            FeedbackAction::SendIntentsChanged => {
                steps.skip().skip().next(|mut firing| firing.fire(()));
            }
        }
    }
}

/// Continuation after the current frame's source has released its short borrow.
#[doc(hidden)]
pub enum FeedbackAction<I> {
    /// There is no further work.
    None,
    /// Restore the ACK obligation and notify its sending reaction.
    RestoreAck(AckDue<I>),
    /// Notify the sending reaction after changing a source.
    SendIntentsChanged,
}

/// The surviving native v1 frame sources, lent together from root and logical path.
#[doc(hidden)]
pub struct V1FeedbackFields<'a, T: Choices> {
    pub journals: &'a mut PathReceiveJournals<InstantOf<T>>,
    pub connection_ids: &'a mut ConnectionIdsOf<T>,
    pub side: &'a mut <<T as V1Choices>::Side as Side>::Own,
    pub crypto: &'a mut CryptoSender<CryptoSendBufferOf<T>>,
    pub tokens: &'a mut <<T as V1Choices>::Side as StateSide>::NewTokens,
}

impl<T: Choices<Clock: 'static>> V1FeedbackFields<'_, T> {
    /// Return feedback to a surviving frame source before notifying reactions.
    pub fn return_feedback(
        &mut self,
        feedback: SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        space: PacketNumberSpaceKind,
    ) -> FeedbackAction<InstantOf<T>> {
        let (summary, lost) = match feedback {
            SummaryFeedback::Delivered(summary) => (summary, false),
            SummaryFeedback::Lost(summary) => (*summary, true),
        };
        match source_summary(summary) {
            SourceSummary::Ack(ack) => {
                if lost {
                    return FeedbackAction::RestoreAck(ack.before);
                }
                if let Some(journal) = self.journals.0.get_mut(space) {
                    journal.acknowledged_up_to(ack.largest);
                }
                return FeedbackAction::None;
            }
            SourceSummary::RetireId(summary) => {
                settle(self.connection_ids.destination_mut(), space, summary, lost);
            }
            SourceSummary::HandshakeDone(summary) => settle(self.side, space, summary, lost),
            SourceSummary::Crypto(summary) => settle(self.crypto, space, summary, lost),
            SourceSummary::NewId(summary) => {
                settle(
                    self.connection_ids.local_strategy_mut(),
                    space,
                    summary,
                    lost,
                );
            }
            SourceSummary::NewToken(summary) => settle(self.tokens, space, summary, lost),
            SourceSummary::Ignore | SourceSummary::Streams(_) => return FeedbackAction::None,
        }
        FeedbackAction::SendIntentsChanged
    }
}

/// Restore a lost ACK and refresh its timer, then indicate whether to notify the planner.
#[doc(hidden)]
pub fn restore_ack_fields<T: Choices<Clock: 'static>>(
    obligations: &mut PathAckObligationsOf<T>,
    timers: &mut TimerTable<T::Clock, ConnectionPriority>,
    waker: ComponentWaker,
    space: PacketNumberSpaceKind,
    before: AckDue<InstantOf<T>>,
) -> bool {
    let Some(ack) = obligations.spaces.get_mut(space) else {
        return false;
    };
    ack.ack_lost(before);
    obligations.update_timer::<T::Clock>(::nitori_driver::nitori_hetero::list![timers, waker]);
    true
}

/// Whether this summary uses the established stream set.
#[doc(hidden)]
pub fn is_stream_feedback<I: Copy>(feedback: &SummaryFeedback<'_, FeedbackSummary<I>>) -> bool {
    let summary = match feedback {
        SummaryFeedback::Delivered(summary) => *summary,
        SummaryFeedback::Lost(summary) => **summary,
    };
    matches!(source_summary(summary), SourceSummary::Streams(_))
}

/// Return a summary to an established stream set if it belongs to that source.
/// Reports whether the publisher changed, so the reaction can run after this loan.
#[doc(hidden)]
pub fn return_stream_feedback_fields<T, P>(
    set: &mut DriverStreamSetOf<T, P>,
    publish: &mut SendStrategyPublisher<PublisherOf<T, P>>,
    feedback: SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
) -> bool
where
    T: Choices,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
{
    let (summary, lost) = match feedback {
        SummaryFeedback::Delivered(summary) => (summary, false),
        SummaryFeedback::Lost(summary) => (*summary, true),
    };
    let SourceSummary::Streams(summary) = source_summary(summary) else {
        return false;
    };
    settle_stream::<T, P>(set, publish, summary, lost)
}

fn settle_stream<T, P>(
    set: &mut DriverStreamSetOf<T, P>,
    publish: &mut SendStrategyPublisher<PublisherOf<T, P>>,
    summary: StreamSetFrameSummary,
    lost: bool,
) -> bool
where
    T: Choices,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
{
    let set = set.streams_mut();
    if lost {
        set.on_frame_lost::<P::Intent, _>(publish.publisher_mut(), summary);
    } else {
        set.on_frame_delivered::<P::Intent, _>(publish.publisher_mut(), summary);
    }
    publish.take_changed().is_some()
}

enum SourceSummary<I> {
    Ack(AckSummary<I>),
    RetireId(RetireConnectionIdSummary),
    HandshakeDone(HandshakeDoneSummary),
    Crypto(CryptoSummary),
    Streams(StreamSetFrameSummary),
    NewId(NewConnectionIdSummary),
    NewToken(NewTokenSummary),
    Ignore,
}

fn source_summary<I>(summary: FeedbackSummary<I>) -> SourceSummary<I> {
    use SourceSummary::{Ack, Crypto, HandshakeDone, Ignore, NewId, NewToken, RetireId, Streams};
    use StreamSetFrameSummary::*;
    match summary {
        Sum6::V0(_) => Ignore, // PADDING
        Sum6::V1(summary) => Ack(summary),
        Sum6::V2(_) => Ignore, // PTO PING
        Sum6::V3(summary) => RetireId(summary),
        Sum6::V4(summary) => HandshakeDone(summary),
        Sum6::V5(summary) => Crypto(summary),
        Sum6::Next(Sum7::V0(summary)) => Streams(Stream(summary)),
        Sum6::Next(Sum7::V1(summary)) => Streams(ResetStream(summary)),
        Sum6::Next(Sum7::V2(summary)) => Streams(StopSending(summary)),
        Sum6::Next(Sum7::V3(summary)) => Streams(MaxData(summary)),
        Sum6::Next(Sum7::V4(summary)) => Streams(MaxStreamData(summary)),
        Sum6::Next(Sum7::V5(summary)) => Streams(MaxStreams(summary)),
        Sum6::Next(Sum7::V6(summary)) => Streams(DataBlocked(summary)),
        Sum6::Next(Sum7::Next(Sum7::V0(summary))) => Streams(StreamDataBlocked(summary)),
        Sum6::Next(Sum7::Next(Sum7::V1(summary))) => Streams(StreamsBlocked(summary)),
        Sum6::Next(Sum7::Next(Sum7::V2(summary))) => NewId(summary),
        Sum6::Next(Sum7::Next(Sum7::V3(_))) => Ignore, // PATH_RESPONSE
        Sum6::Next(Sum7::Next(Sum7::V4(_))) => Ignore, // PMTU PING
        Sum6::Next(Sum7::Next(Sum7::V5(_))) => Ignore, // PATH_CHALLENGE
        Sum6::Next(Sum7::Next(Sum7::V6(summary))) => NewToken(summary),
        Sum6::Next(Sum7::Next(Sum7::Next(never))) => match never {},
    }
}

fn settle<F: FrameSource>(
    source: &mut F,
    space: PacketNumberSpaceKind,
    summary: F::Summary,
    lost: bool,
) {
    if lost {
        source.lost(space, &summary);
    } else {
        source.delivered(space, summary);
    }
}

/// The lost ACK's obligation and timer before publishing the path notice.
#[doc(hidden)]
pub struct V1AckFeedbackFields<'a, T: Choices<Clock: 'static>> {
    pub obligations: &'a mut PathAckObligationsOf<T>,
    pub timers: &'a mut TimerTable<T::Clock, ConnectionPriority>,
    pub waker: ComponentWaker,
}

/// The established stream set and the publisher it updates.
#[doc(hidden)]
pub struct V1StreamFeedbackFields<'a, T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    pub set: &'a mut DriverStreamSetOf<T, P>,
    pub publisher: &'a mut SendStrategyPublisher<PublisherOf<T, P>>,
}

/// Bind each feedback source and run the matching continuation after releasing it.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_feedback_operations {
    ($q:ty, $choices:ty, $parts:ty, $send_intents:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            V1SurvivingFeedbackFields on Path: [List![
                Mut<PathReceiveJournals<InstantOf<Choices>>>,
                Mut<ConnectionIdsOf<Choices>>,
                Mut<<SideChoice as Side>::Own>,
                Mut<CryptoSender<CryptoSendBufferOf<Choices>>>,
                Mut<<SideChoice as StateSide>::NewTokens>,
            ]];
            V1RestoreAckFeedback on Path: [List![
                Mut<PathAckObligationsOf<Choices>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<PathAckObligationsOf<Choices>>,
            ]];
            V1EstablishedFeedback on Path: [List![
                Under<HandshakeConfirmation, Mut<DriverStreamSetOf<Choices, Protocol>>>,
                Mut<SendStrategyPublisher<PublisherOf<Choices, Protocol>>>,
            ]];
        }
        $crate::__v1_bind_feedback_operations!(
            @surviving $q, $choices, $parts, $send_intents; V1FeedbackPlan, V1FrameFeedbackBatch, V1FrameFeedbackLoan
        );
        $crate::__v1_bind_feedback_operations!(
            @surviving $q, $choices, $parts, $send_intents; V1EarlyFeedbackPlan, V1EarlyFeedbackBatch, V1EarlyFeedbackLoan
        );

        impl $crate::v1::feedback::RegularFeedback<$choices> for V1FrameFeedbackLoan<'_> {
            fn stream_feedback(
                &mut self,
                feedback: $crate::feedback::SummaryFeedback<'_, $crate::v1::feedback::FeedbackSummary<
                    $crate::clock::InstantOf<$choices>,
                >>,
            ) {
                use ::nitori_driver::{driver::{ScopedOperation, expect_live_plan}, nitori_hetero::list_pat};
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let changed = <V1EstablishedFeedback as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &self.path, self.context,
                    |list_pat![mut streams, publisher]| {
                        streams.iter_mut().next().is_some_and(|set| {
                            $crate::v1::feedback::return_stream_feedback_fields::<$choices, $parts>(
                                set, publisher, feedback,
                            )
                        })
                    },
                );
                if expect_live_plan::<Path, V1EstablishedFeedback, _>(changed, "frame feedback") {
                    $crate::__v1_bind_feedback_operations!(@intents self; $q, $choices, $parts, $send_intents);
                }
            }
        }
    };
    (@intents $this:ident; $q:ty, $choices:ty, $parts:ty, $send_intents:ty) => {{
        type Root = $crate::kind::Connection<$choices, $parts>;
        // The feedback batch still parks the root between contribution loans.
        // Its scoped adapter lends that root to the declared send-intent Fire.
        <$send_intents as ::nitori_driver::driver::ScopedOperation<$q, Root>>::lend(
            $this.root.reborrow(), &::nitori_driver::structure::KeyAddress::here(), $this.context,
            |mut firing| firing.fire(()),
        ).expect("the connection has its send intent reactions");
    }};
    (@surviving $q:ty, $choices:ty, $parts:ty, $send_intents:ty; $plan:ident, $batch:ident, $loan:ident) => {
        $crate::__v1_bind_frame_dispatch!($q, $choices, $parts; $batch, $loan);

        impl $crate::v1::feedback::SurvivingFeedback<$choices> for $loan<'_> {
            fn surviving_feedback(
                &mut self,
                feedback: $crate::feedback::SummaryFeedback<'_, $crate::v1::feedback::FeedbackSummary<
                    $crate::clock::InstantOf<$choices>,
                >>,
                space: ::sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
            ) {
                use ::nitori_driver::{driver::{ScopedOperation, expect_live_plan}, nitori_hetero::list_pat};
                use $crate::v1::feedback::{FeedbackAction, V1FeedbackFields};
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let action = <V1SurvivingFeedbackFields as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &self.path, self.context,
                    |list_pat![journals, connection_ids, side, crypto, tokens]| {
                        V1FeedbackFields::<$choices> { journals, connection_ids, side, crypto, tokens }
                            .return_feedback(feedback, space)
                    },
                );
                match expect_live_plan::<Path, V1SurvivingFeedbackFields, _>(action, "frame feedback") {
                    FeedbackAction::None => {}
                    FeedbackAction::RestoreAck(before) => {
                        let changed = <V1RestoreAckFeedback as ScopedOperation<$q, Path>>::lend(
                            self.root.reborrow(), &self.path, self.context,
                            |list_pat![obligations, timers, waker]| {
                                $crate::v1::feedback::restore_ack_fields::<$choices>(
                                    obligations, timers, waker, space, before,
                                )
                            },
                        );
                        if expect_live_plan::<Path, V1RestoreAckFeedback, _>(changed, "frame feedback") {
                            <FireAckPendingChanged as ScopedOperation<$q, Path>>::lend(
                                self.root.reborrow(), &self.path, self.context, |mut firing| firing.fire(()),
                            ).expect("the logical path has its ACK pending reactions");
                        }
                    }
                    FeedbackAction::SendIntentsChanged => {
                        $crate::__v1_bind_feedback_operations!(@intents self; $q, $choices, $parts, $send_intents);
                    }
                }
            }
        }

        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for $crate::v1::feedback::$plan<$choices, $parts>
        {
            type View<'a> = $loan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::LogicalPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                <$batch as ::nitori_driver::driver::ScopedOperation<
                    $q, $crate::kind::LogicalPath<$choices, $parts>,
                >>::lend(root, at, context, f)
            }
        }
    };
}

/// Lend and run the registered core feedback contribution for a v1 summary.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_core_feedback_branch {
    ($q:ty, $choices:ty, $parts:ty; $family:ty, $expected:ty, $sources:ty, $plan:ident, $loan:ident, $branch:ident) => {
        $crate::__v1_bind_frame_dispatch!($q, $choices, $parts; $plan, $loan);

        #[doc(hidden)]
        pub struct $branch;

        impl ::nitori_driver::capability::BranchOwner for $branch {
            type Part = $crate::v1::Part;
        }

        impl ::nitori_driver::capability::DispatchBranch<
            $loan<'_>,
            $crate::feedback::SummaryFeedback<'_, $crate::v1::feedback::FeedbackSummary<
                $crate::clock::InstantOf<$choices>,
            >>,
            ($crate::clock::InstantOf<$choices>, ::sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind),
            (),
        > for $branch {
            fn run(
                loan: &mut $loan<'_>,
                item: $crate::feedback::SummaryFeedback<'_, $crate::v1::feedback::FeedbackSummary<
                    $crate::clock::InstantOf<$choices>,
                >>,
                arg: ($crate::clock::InstantOf<$choices>, ::sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind),
            ) {
                use ::nitori_driver::{
                    capability::ContributionOf,
                    driver::{ScopedOperation, ShortContribution, expect_live_plan},
                };
                type Owner = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
                type Source = ContributionOf<Owner, $family, $q>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let _: ::core::marker::PhantomData<$expected> =
                    ::core::marker::PhantomData::<Source>;
                let returned = <$sources as ScopedOperation<$q, Path>>::lend(
                    loan.root.reborrow(), &loan.path, loan.context,
                    |fields| ShortContribution::<$family, Source>::HANDLE.dispatch(fields, item, arg),
                );
                expect_live_plan::<Path, $sources, _>(returned, "frame feedback");
            }
        }
    };
}

/// Registers the canonical v1-only feedback program for recovery and sending.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_single_feedback_dispatch {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_single_feedback_dispatch!($q, $choices, $parts; extra []);
    };
    ($q:ty, $choices:ty, $parts:ty; extra [$($extra:ty),* $(,)?]) => {
        $crate::__v1_bind_single_feedback_dispatch!(
            @family $q, $choices, $parts, $crate::feedback::FrameFeedback,
            $crate::v1::feedback::ReturnV1FrameFeedback<$choices, $parts, $q>,
            $crate::v1::feedback::V1FeedbackPlan<$choices, $parts>, V1FeedbackDispatch, V1FeedbackDispatchLoan, V1FeedbackBranch; [$($extra),*]
        );
        $crate::__v1_bind_single_feedback_dispatch!(
            @family $q, $choices, $parts, $crate::v1::feedback::EarlyFrameFeedback,
            $crate::v1::feedback::ReturnV1EarlyFrameFeedback<$choices, $parts, $q>,
            $crate::v1::feedback::V1EarlyFeedbackPlan<$choices, $parts>, V1EarlyFeedbackDispatch, V1EarlyFeedbackDispatchLoan, V1EarlyFeedbackBranch; [$($extra),*]
        );
    };
    (@family $q:ty, $choices:ty, $parts:ty, $family:ty, $expected:ty, $sources:ty, $plan:ident, $loan:ident, $branch:ident; [$($extra:ty),*]) => {
        $crate::__v1_bind_core_feedback_branch!(
            $q, $choices, $parts; $family, $expected, $sources, $plan, $loan, $branch
        );

        impl $crate::v1::recovery::FeedbackPlans<$family, $choices, $parts> for $q {
            type Needs = ::nitori_driver::driver::ScopedNeed<
                $q, $crate::kind::LogicalPath<$choices, $parts>, $plan,
            >;
            type Branches = ::nitori_driver::nitori_hetero::List![$branch $(, $extra)*];

            fn dispatch<I: ::nitori_driver::need::Pos>(
                loan: &mut ::nitori_driver::need::View<'_, Self::Needs, I>,
                feedback: $crate::feedback::FeedbackRunOf<'_, $crate::feedback::FeedbackSummaryOf<$choices, $parts>>,
                arg: ($crate::clock::InstantOf<$choices>, ::sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind),
            ) {
                use ::nitori_driver::capability::DispatchByPart;
                Self::Branches::dispatch(loan, feedback, arg);
            }
        }
    };
}
