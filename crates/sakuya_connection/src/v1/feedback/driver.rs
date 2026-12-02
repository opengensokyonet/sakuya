//! Return v1 frame summaries to their sources in the driver.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    capability::{Contribute, DispatchRun},
    driver::{ScopedNeed, ScopedOperation},
    need::{ComponentWaker, Pos, View},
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

impl<T, P, Q> Contribute<EarlyFrameFeedback> for ReturnV1FrameFeedback<T, P, Q>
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
    > for ReturnV1FrameFeedback<T, P, Q>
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

/// Declares the v1 frame sources and the independently lent notifications.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_feedback_operations {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty, $ack:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [V1SurvivingFeedbackFields] [$crate::v1::feedback::V1FeedbackFields<'a, $choices>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                    |root, at, context| {
                        use ::nitori_driver::driver::OperationView;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        let view = <$q as OperationView<Path>>::view(root, at, context)?;
                        Some($crate::v1::feedback::V1FeedbackFields {
                            journals: view.receive_journals,
                            connection_ids: view.connection_ids,
                            side: view.parent.side_state,
                            crypto: view.parent.crypto_sender,
                            tokens: view.parent.new_tokens,
                        })
                    }
                }
                scoped [V1RestoreAckFeedback] [$crate::v1::feedback::V1AckFeedbackFields<'a, $choices>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                    |root, at, context| {
                        use ::nitori_driver::driver::OperationView;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        let view = <$q as OperationView<Path>>::view(root, at, context)?;
                        Some($crate::v1::feedback::V1AckFeedbackFields {
                            obligations: view.ack_obligations,
                            timers: view.parent.timers,
                            waker: view.wakers.ack_obligations,
                        })
                    }
                }
                scoped [V1EstablishedFeedback] [
                    Option<$crate::v1::feedback::V1StreamFeedbackFields<'a, $choices, $parts>>
                ] on [$crate::kind::LogicalPath<$choices, $parts>] {
                    |root, _at, _context| {
                        let root = root.into_parts();
                        use ::nitori_driver::nitori_hetero::list_pat;
                        let list_pat![layers, _, _] = root.children.into_mut();
                        Some(layers.as_mut().map(|layer| $crate::v1::feedback::V1StreamFeedbackFields {
                            set: &mut layer.data.stream_set,
                            publisher: &mut root.data.send_strategy_publisher,
                        }))
                    }
                }
                scoped [V1FrameFeedbackBatch] [V1FrameFeedbackLoan<'a>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                    phases {
                        sources => [V1SurvivingFeedbackFields],
                        restore_ack => [V1RestoreAckFeedback],
                        ack_changed => [$ack],
                        intents_changed => [V1FeedbackSendIntents],
                        streams => [V1EstablishedFeedback],
                    }
                }
                scoped [V1EarlyFeedbackBatch] [V1EarlyFeedbackLoan<'a>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                    phases {
                        sources => [V1SurvivingFeedbackFields],
                        restore_ack => [V1RestoreAckFeedback],
                        ack_changed => [$ack],
                        intents_changed => [V1FeedbackSendIntents],
                    }
                }
            ]
        }
    };
}

/// Binds v1 feedback to the composition's scoped logical-path and root notices.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_feedback_operations {
    ($q:ty, $choices:ty, $parts:ty, $send_intents:ty) => {
        struct V1FeedbackSendIntents;

        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for V1FeedbackSendIntents
        {
            type View<'a> = <$send_intents as ::nitori_driver::driver::ScopedOperation<
                $q, $crate::kind::Connection<$choices, $parts>,
            >>::View<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                _: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::LogicalPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{driver::ScopedOperation, structure::KeyAddress};
                type Root = $crate::kind::Connection<$choices, $parts>;
                <$send_intents as ScopedOperation<$q, Root>>::lend(root, &KeyAddress::here(), context, f)
            }
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for V1FeedbackSendIntents
        {
            const DEPTH: usize = 1 + <$send_intents as ::nitori_driver::driver::PlanDepth<
                $q, $crate::kind::Connection<$choices, $parts>,
            >>::DEPTH;
        }

        $crate::__v1_bind_feedback_operations!(
            @surviving $q, $choices, $parts, V1FeedbackPlan, V1FrameFeedbackBatch, V1FrameFeedbackLoan
        );
        $crate::__v1_bind_feedback_operations!(
            @surviving $q, $choices, $parts, V1EarlyFeedbackPlan, V1EarlyFeedbackBatch, V1EarlyFeedbackLoan
        );

        impl $crate::v1::feedback::RegularFeedback<$choices> for V1FrameFeedbackLoan<'_> {
            fn stream_feedback(
                &mut self,
                feedback: $crate::feedback::SummaryFeedback<'_, $crate::v1::feedback::FeedbackSummary<
                    $crate::clock::InstantOf<$choices>,
                >>,
            ) {
                // The logical path remains live while dispatching feedback.
                // Its connection may legitimately lack an established layer.
                let changed = self.streams(|fields| {
                    fields.is_some_and(|fields| {
                        $crate::v1::feedback::return_stream_feedback_fields::<$choices, $parts>(
                            fields.set, fields.publisher, feedback,
                        )
                    })
                }).expect("the live logical path lends stream feedback");
                if changed {
                    self.intents_changed(|mut firing| firing.fire(())).flatten()
                        .expect("the connection has its send intent reactions");
                }
            }
        }
    };
    (@surviving $q:ty, $choices:ty, $parts:ty, $plan:ident, $batch:ident, $loan:ident) => {
        impl $crate::v1::feedback::SurvivingFeedback<$choices> for $loan<'_> {
            fn surviving_feedback(
                &mut self,
                feedback: $crate::feedback::SummaryFeedback<'_, $crate::v1::feedback::FeedbackSummary<
                    $crate::clock::InstantOf<$choices>,
                >>,
                space: ::sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
            ) {
                use $crate::v1::feedback::FeedbackAction;
                // This feedback retains its live logical path for the whole batch.
                let action = self.sources(|mut sources| sources.return_feedback(feedback, space))
                    .expect("the logical path has its surviving frame sources");
                match action {
                    FeedbackAction::None => {}
                    FeedbackAction::RestoreAck(before) => {
                        let changed = self.restore_ack(|fields| {
                            $crate::v1::feedback::restore_ack_fields::<$choices>(
                                fields.obligations, fields.timers, fields.waker, space, before,
                            )
                        }).expect("the logical path has its ACK obligations");
                        if changed {
                            self.ack_changed(|mut firing| firing.fire(())).flatten()
                                .expect("the logical path has its ACK pending reactions");
                        }
                    }
                    FeedbackAction::SendIntentsChanged => {
                        self.intents_changed(|mut firing| firing.fire(())).flatten()
                            .expect("the connection has its send intent reactions");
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

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for $crate::v1::feedback::$plan<$choices, $parts>
        {
            const DEPTH: usize = <$batch as ::nitori_driver::driver::PlanDepth<
                $q, $crate::kind::LogicalPath<$choices, $parts>,
            >>::DEPTH;
        }
    };
}

/// Declares dispatch through the single v1 slot, for regular and early feedback.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_single_feedback_dispatch {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [V1FeedbackDispatch] [V1FeedbackDispatchLoan<'a>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                    phases { v1 => [V1FrameFeedbackBatch] }
                }
                scoped [V1EarlyFeedbackDispatch] [V1EarlyFeedbackDispatchLoan<'a>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                    phases { v1 => [V1EarlyFeedbackBatch] }
                }
            ]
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
            V1FeedbackDispatch, V1FeedbackDispatchLoan, V1FeedbackBranch; [$($extra),*]
        );
        $crate::__v1_bind_single_feedback_dispatch!(
            @family $q, $choices, $parts, $crate::v1::feedback::EarlyFrameFeedback,
            V1EarlyFeedbackDispatch, V1EarlyFeedbackDispatchLoan, V1EarlyFeedbackBranch; [$($extra),*]
        );
    };
    (@family $q:ty, $choices:ty, $parts:ty, $family:ty, $plan:ty, $loan:ident, $branch:ident; [$($extra:ty),*]) => {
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
                type Owner = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
                type Source = ::nitori_driver::capability::ContributionOf<Owner, $family, $q>;
                // The feedback dispatcher runs while its logical path is still borrowed.
                loan.v1(|fields| {
                    ::nitori_driver::driver::ShortContribution::<$family, Source>::HANDLE
                        .dispatch(fields, item, arg)
                }).expect("the logical path has its v1 feedback loan");
            }
        }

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
