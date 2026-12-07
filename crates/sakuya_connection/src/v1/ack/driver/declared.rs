//! The composition-specific ACK stages at a logical path.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    capability::Capability,
    need::{Cap, EachChild, EmptyPos, Mut, Pos, Ref, View},
};
use nitori_hetero::{List, list_pat, sum::Alternative};
use sakuya_recovery_v1::{factory::LendCongestion, packet_number_space::PacketNumberSpaceKind};
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::{
    frame::ack::AckFrame,
    parameters::ParametersOf,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, integer::AckDelayExponent,
    },
};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    dispatch::DispatchFacts,
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, SummaryFeedback},
    kind::ConnectionPriority,
    part::position::{ParameterPosition, PartPosition},
    role::LinkPathRole,
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices, CloseCauseOf, EventsOf, Part, SendParametersOf, Side, StreamSetFamilyOf,
        ack::{
            AckError,
            recovery_driver::{ApplyAckSizes, SettleAckRecovery, SettleAckSizes},
        },
        confirmation::HandshakeConfirmation,
        dispatch::frames_driver::ReceiveAck,
        driver_declarations::DispatchFeedbackCapability,
        feedback::FeedbackSummary,
        key_phase::KeyPhaseNumbers,
        keys::OneRttKeys,
        parameters::PeerTransportParameters,
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf, RttOf,
            driver::RecoveryRtt,
            feedback_driver::{
                AdditionalRetainedFeedback, PacketLossLoans, ReturnLostFramesInPlace,
            },
            timeout_driver::RecoveryPeerLimits,
        },
        send::SendTypes,
        send_planning::{
            ComponentPublishing, DriverLinkPathPlannerOf, HostSendStrategyTypes, PublisherOf,
            StrategyPublisherFor,
        },
        spaces::{driver::PacketNumbers, send_journals_driver::PathSendJournalsOf},
        state_choices::{StateMakerChoices, StateSide},
        streams::{
            StreamSet, StreamsOf,
            native_set::{AckDelayExponentOffset, StreamSetPositions},
            send::StreamIntent,
        },
        zero_rtt_rejection::ZeroRttRejection,
    },
};

use super::{
    AckDelayExponentIndex, AckPeer, AckPhases, AckRecords, DeliveredPacket, ValidateAckNeeds,
    receive_ack,
};

/// Reborrows validation, peer, recovery, delivery feedback and loss stages for one ACK frame.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker names the components and choices of the declared loan"
)]
pub struct V1AckCapability<T, P, Q, Own, Tokens, Retained, Feedback, S, Ls>(
    PhantomData<fn() -> (T, P, Q, Own, Tokens, Retained, Feedback, S, Ls)>,
);

/// The lent short-loan state for handling one ACK frame.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the loan retains the ACK phase sequence"
)]
pub struct DeclaredAck<'t, I: Pos, T, P, Q, Own, Tokens, Retained, Feedback, S, Ls>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + FeedbackSummariesOf
        + ParametersOf<TransportParameterSpace>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + PartPosition<Part>
        + 'static,
    <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
        Alternative<FeedbackSummary<InstantOf<T>>, <P as PartPosition<Part>>::Index>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    Q: Composition<Clock = <T as ConnectionChoices>::Clock, Priority = ConnectionPriority>,
    T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
    Own: 'static,
    Tokens: 'static,
    Retained: AdditionalRetainedFeedback<T, P>,
    Feedback: DispatchFeedbackCapability<T, P>,
    S: 'static,
    Ls: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
    DriverLinkPathPlannerOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    steps: View<
        't,
        <V1AckCapability<T, P, Q, Own, Tokens, Retained, Feedback, S, Ls> as Capability>::Needs,
        I,
    >,
}

crate::v1::input::driver::__v1_branch_tree! {
    cap [V1AckCapability<T, P, Q, Own, Tokens, Retained, Feedback, S, Ls>]
        [T, P, Q, Own, Tokens, Retained, Feedback, S, Ls];
    loan [pub(self)] DeclaredAck [T, P, Q, Own, Tokens, Retained, Feedback, S, Ls];
    where [
        T: Choices<Clock: 'static>,
        P: LogicalPathKeys
            + FeedbackSummariesOf
            + ParametersOf<TransportParameterSpace>
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions
            + PartPosition<Part>
            + 'static,
        <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
            Alternative<FeedbackSummary<InstantOf<T>>, <P as PartPosition<Part>>::Index>,
        FeedbackSummaryOf<T, P>: 'static,
        EventsOf<T, P>: 'static,
        Q: Composition<Clock = <T as ConnectionChoices>::Clock, Priority = ConnectionPriority>,
        T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
        Own: 'static,
        Tokens: 'static,
        Retained: AdditionalRetainedFeedback<T, P>,
        Feedback: DispatchFeedbackCapability<T, P>,
        S: 'static,
        Ls: 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        PublisherOf<T, P>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
        StreamsOf<T, P>: StreamSet<
                CloseCauseOf<T, P>,
                SendTypes<T, P>,
                StreamResetsOfParts<P>,
                SendParameters = SendParametersOf<T>,
            > + 'static,
        DriverLinkPathPlannerOf<T, P>: 'static,
        RecoveryFactoryOf<T, P>:
            LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
    ];
    branches {
        validation => [List![
            Ref<PathSendJournalsOf<T, P>>, Ref<ZeroRttRejection>, Ref<KeyPhaseNumbers>,
            Mut<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
        ]];
        records => [List![Mut<PathSendJournalsOf<T, P>>, Mut<PacketNumbers>]];
        peer => [List![
            Ref<HandshakeConfirmation>, Ref<RecoveryPeerLimits>, Ref<PacketNumbers>,
            Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
        ]];
        recovery => [EachChild<PacketNumbers, LinkPathRole<InstantOf<T>>,
            EachChild<LinkPathRole<InstantOf<T>>, RecoveryRtt<RttOf<T, P>>,
                Cap<SettleAckRecovery<T, P>>,
            >,
        >];
        delivered => [Cap<Feedback>];
        losses => [List![
            Mut<PathSendJournalsOf<T, P>>,
            Cap<ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Retained>>,
        ]];
        sizes => [Cap<SettleAckSizes<T, P>>];
    }
}

type AckTail<P> = <P as Pos>::Tail;
type AckInner<P> = <P as Pos>::Inner;
type AckHead<P> = <P as Pos>::Head;
type AckRecoveryPosition<I> =
    AckInner<AckInner<AckInner<<<AckInner<I> as Pos>::Branch0 as Pos>::Branch3>>>;
type AckLossPosition<I> =
    AckInner<AckHead<AckTail<<<AckInner<I> as Pos>::Branch1 as Pos>::Branch1>>>;

impl<T, P, Q, Own, Tokens, Retained, Feedback, S, Ls> ReceiveAck<T, P>
    for V1AckCapability<T, P, Q, Own, Tokens, Retained, Feedback, S, Ls>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + FeedbackSummariesOf
        + ParametersOf<TransportParameterSpace>
        + ParameterPosition<Part, AckDelayExponentOffset>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + PartPosition<Part>
        + 'static,
    <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
        Alternative<FeedbackSummary<InstantOf<T>>, <P as PartPosition<Part>>::Index>,
    TransportParameterSlots<P>:
        Lookup<Option<AckDelayExponent>, AckDelayExponentIndex<P>> + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    Q: Composition<Clock = <T as ConnectionChoices>::Clock, Priority = ConnectionPriority>,
    T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
    Own: 'static,
    Tokens: 'static,
    Retained: AdditionalRetainedFeedback<T, P>,
    Feedback: DispatchFeedbackCapability<T, P>,
    S: 'static,
    Ls: Clone + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
    DriverLinkPathPlannerOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    fn receive<I: Pos>(
        mut loan: Self::Object<'_, I>,
        frame: &AckFrame,
        facts: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
    ) -> Result<(), AckError> {
        receive_ack::<T, P, Q, S, Ls, AckDelayExponentIndex<P>>(&mut loan, frame, facts)
    }
}

impl<I: Pos, T, P, Q, Own, Tokens, Retained, Feedback, S, Ls> PacketLossLoans<T, P>
    for DeclaredAck<'_, I, T, P, Q, Own, Tokens, Retained, Feedback, S, Ls>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + FeedbackSummariesOf
        + ParametersOf<TransportParameterSpace>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + PartPosition<Part>
        + 'static,
    <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
        Alternative<FeedbackSummary<InstantOf<T>>, <P as PartPosition<Part>>::Index>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    Q: Composition<Clock = <T as ConnectionChoices>::Clock, Priority = ConnectionPriority>,
    T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
    Own: 'static,
    Tokens: 'static,
    Retained: AdditionalRetainedFeedback<T, P>,
    Feedback: DispatchFeedbackCapability<T, P>,
    S: 'static,
    Ls: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
    DriverLinkPathPlannerOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Report<'a> =
        <ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Retained> as Capability>::Object<
            'a,
            AckLossPosition<I>,
        >;

    fn with_loss_records<R>(
        &mut self,
        consume: impl for<'a> FnOnce(&'a mut PathSendJournalsOf<T, P>, Self::Report<'a>) -> R,
    ) -> R {
        self.losses(|list_pat![journals, feedback]| consume(journals, feedback))
    }
}

impl<I: Pos, T, P, Q, Own, Tokens, Retained, Feedback, S, Ls> AckPhases<T, P, Q>
    for DeclaredAck<'_, I, T, P, Q, Own, Tokens, Retained, Feedback, S, Ls>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + FeedbackSummariesOf
        + ParametersOf<TransportParameterSpace>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + PartPosition<Part>
        + 'static,
    <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
        Alternative<FeedbackSummary<InstantOf<T>>, <P as PartPosition<Part>>::Index>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    Q: Composition<Clock = <T as ConnectionChoices>::Clock, Priority = ConnectionPriority>,
    T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
    Own: 'static,
    Tokens: 'static,
    Retained: AdditionalRetainedFeedback<T, P>,
    Feedback: DispatchFeedbackCapability<T, P>,
    S: 'static,
    Ls: 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
    DriverLinkPathPlannerOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Recovery<'a> = <SettleAckRecovery<T, P> as Capability>::Object<'a, AckRecoveryPosition<I>>;

    fn with_validation<R>(
        &mut self,
        consume: impl for<'a> FnOnce(View<'a, ValidateAckNeeds<T, P>, EmptyPos>) -> R,
    ) -> R {
        self.validation(consume)
    }

    fn with_records<R>(
        &mut self,
        consume: impl for<'a> FnOnce(View<'a, AckRecords<T, P>, EmptyPos>) -> R,
    ) -> R {
        self.records(consume)
    }

    fn with_peer<R>(
        &mut self,
        consume: impl for<'a> FnOnce(View<'a, AckPeer<P>, EmptyPos>) -> R,
    ) -> R {
        self.peer(consume)
    }

    fn recoveries(&mut self, mut visit: impl for<'a> FnMut(Self::Recovery<'a>)) {
        self.recovery(|mut links| {
            links.for_each_mut(|_, mut recoveries| {
                recoveries.for_each_mut(|_, recovery| visit(recovery))
            })
        });
    }

    fn report_delivered(
        &mut self,
        packets: Vec<DeliveredPacket<T, P>>,
        at: InstantOf<T>,
        space: PacketNumberSpaceKind,
    ) {
        for record in packets {
            for summary in record.summaries {
                self.delivered(|mut feedback| {
                    Feedback::dispatch_feedback(
                        &mut feedback,
                        SummaryFeedback::Delivered(summary).into_run(),
                        (at, space),
                    );
                });
            }
        }
    }

    fn settle_lost_sizes(
        &mut self,
        identifier: &LinkPathIdentifierOf<T, P>,
        space: PacketNumberSpaceKind,
        marked: u64,
        acked: Vec<usize>,
        lost: Vec<usize>,
        at: InstantOf<T>,
    ) {
        self.sizes(|sizes| sizes.apply(identifier, space, marked, acked, lost, at));
    }
}
