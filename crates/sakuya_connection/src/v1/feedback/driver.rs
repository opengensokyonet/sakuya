//! Return v1 frame summaries to their sources in the driver.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    capability::{Capability, Contribute, DispatchRun},
    need::{
        At, Cap, ComponentWaker, Defer, Fire, Members, Mut, Pos, SequentialNeeds, Under, View,
        WakerOf,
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
    clock::{ConnectionChoices, InstantOf},
    error::ConnectionErrorsOf,
    feedback::{FrameFeedback, SummaryFeedback},
    frame_source::FrameSource,
    kind::ConnectionPriority,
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

/// The frame sources and reactions shared by regular and early feedback.
#[doc(hidden)]
pub trait SurvivingFeedback<T: Choices> {
    fn surviving_feedback(
        &mut self,
        feedback: SummaryFeedback<'_, FeedbackSummary<InstantOf<T>>>,
        space: PacketNumberSpaceKind,
    );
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

/// Regular v1 frame feedback with independent loans for the stream set and
/// the surviving sources.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker carries the connection, layout and frame source types"
)]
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
#[allow(
    clippy::type_complexity,
    reason = "the marker carries the connection, layout and surviving source types"
)]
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
#[allow(
    clippy::type_complexity,
    reason = "the marker carries the connection, layout and surviving source types"
)]
pub struct ReturnSurvivingFeedback<T, Q, Own, Tokens>(PhantomData<fn() -> (T, Q, Own, Tokens)>);

macro_rules! surviving_feedback_branches {
    ($($method:ident => [$($needs:tt)+];)+) => {
        #[nitori_driver::export_needs(export)]
        impl<T, Q, Own, Tokens> Capability for ReturnSurvivingFeedback<T, Q, Own, Tokens>
        where
            T: Choices<Clock: 'static>,
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
            T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
            Own: 'static,
            Tokens: 'static,
        {
            type Needs = SequentialNeeds<List![$($($needs)+),+]>;

            type Object<'a, I: Pos> = impl SurvivingFeedback<T>;

            fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
                SurvivingFeedbackLoan::<T, Q, Own, Tokens, I> { steps }
            }
        }

        crate::__v1_receive_branches! {
            @access [impl<
                T: Choices<Clock: 'static, Side: Side<Own = Own> + StateSide<NewTokens = Tokens>>,
                Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
                Own: 'static,
                Tokens: 'static,
                I: Pos,
            > SurvivingFeedbackLoan<'_, T, Q, Own, Tokens, I>]
                [<I as Pos>::Inner] [];
            $($method => [$($needs)+];)+
        }
    };
}

surviving_feedback_branches! {
    sources => [List![
        Mut<PathReceiveJournals<InstantOf<T>>>,
        Mut<ConnectionIdsOf<T>>,
        Mut<Own>,
        Mut<CryptoSender<CryptoSendBufferOf<T>>>,
        Mut<Tokens>,
    ]];
    restore_ack => [List![
        Mut<PathAckObligationsOf<T>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<PathAckObligationsOf<T>>,
    ]];
    ack_pending_changed => [Defer<AckPendingChanged>];
    send_intents_changed => [At<HandshakeConfirmation, Fire<SendIntentsChanged>>];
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
        let action = self.sources(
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
                let changed = self.restore_ack(|list_pat![obligations, timers, waker]| {
                    restore_ack_fields::<T>(obligations, timers, waker, space, before)
                });
                if changed {
                    self.ack_pending_changed(|firing| firing.defer());
                }
            }
            FeedbackAction::SendIntentsChanged => {
                self.send_intents_changed(|mut firing| firing.fire(()));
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
