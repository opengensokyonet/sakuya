//! The composition-specific ACK stages at a logical path.

use core::marker::PhantomData;

use crate::protocol::{OneRttKeyOf, ProtocolList, StreamResetsOf, StreamResetsOfParts, VersionOf};
use nitori_driver::{
    call::Composition,
    capability::Capability,
    need::{At, Cap, EachChild, EmptyPos, Fire, Members, Mut, OwnKey, Pos, Ref, Under, View},
};
use nitori_hetero::{
    List, list_pat,
    sum::{self, Alternative},
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    factory::LendCongestion,
    loss::loss_delay,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceState},
    pmtu::PmtuPolicy,
    rtt::RttEstimator as _,
    send_journals::SentPacketState,
};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::{
    frame::ack::AckFrame,
    parameters::ParametersOf,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, integer::AckDelayExponent,
    },
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    dispatch::DispatchFacts,
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, SummaryFeedback},
    kind::{ConnectionPriority, PathEntryKey},
    part::{BasePartIndex, BaseTransportParameterPosition},
    role::{ActiveLinkPath, derive_link_path_role, driver::LinkPathExpiry},
    send_strategy::{
        AnyActiveLinkPath, LinkPathRoleKind, SendStrategyTypes,
        congestion_window::{AnswerCongestionWindow, LinkPathCongestionWindow},
    },
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices, CloseCauseOf, EventsOf, SendParametersOf, Side, StreamSetFamilyOf,
        ack::{
            AckError,
            recovery_driver::{
                AckRecoveryPhases, ApplyAckSizes, SettleAckRecovery, SettleAckSizes,
            },
            stream_data::{DeliveredFrame, JoinStreamData},
        },
        close_request::DatagramAcceptance,
        component_events::SendIntentsChanged,
        confirmation::{HandshakeConfirmation, HandshakePhase},
        dispatch::frames_driver::ReceiveAck,
        driver_declarations::DispatchFeedbackCapability,
        feedback::{
            FeedbackSummary, delivered_frame, is_stream_set_summary, return_stream_feedback_fields,
        },
        key_phase::KeyPhaseNumbers,
        keys::{OneRttKeys, OneRttProtection},
        loss_detection::arm_loss_time,
        migration::rules::LinkPathMigrationOf,
        parameters::PeerTransportParameters,
        path_validation::PathValidationOf,
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf, RttOf,
            congestion_driver::{WindowMember, congestion_windows},
            driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
            feedback_driver::{
                AdditionalRetainedFeedback, PacketLossLoans, ReturnLostFramesInPlace,
            },
            timeout_driver::RecoveryPeerLimits,
        },
        send::{PendingProbePings, SendTypes},
        send_planning::{
            ComponentPublishing, DriverLinkPathPlannerOf, HostSendStrategyTypes, PublisherOf,
            SendStrategyCore, SendStrategyOf, SendStrategyPublisher, StrategyPublisherFor,
        },
        sending::accepted::accept_acknowledged,
        spaces::{driver::PacketNumbers, send_journals_driver::PathSendJournalsOf},
        state_choices::{StateMakerChoices, StateSide},
        streams::{
            PlacementOf, StreamsOf,
            control::Control,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
        zero_rtt_rejection::ZeroRttRejection,
    },
};

use super::{
    AckDelayExponentIndex, AckPeer, AckPhases, AckRecords, DeliveredPacket, ValidateAckNeeds,
    ack_resets_backoff, receive_ack,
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
    P: ProtocolList
        + LogicalPathKeys
        + FeedbackSummariesOf
        + ParametersOf<TransportParameterSpace>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, crate::share::PathKey<P>>,
    <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
        Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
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
    StreamsOf<T, P>: Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            PlacementOf<T>,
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
        P: ProtocolList
            + LogicalPathKeys
            + FeedbackSummariesOf
            + ParametersOf<TransportParameterSpace>
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions
            + 'static,
        VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
        OneRttKeyOf<T::Crypto, P>:
            OneRttProtection<T::Crypto, VersionOf<P>, crate::share::PathKey<P>>,
        <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
            Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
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
        StreamsOf<T, P>: Control<
                CloseCauseOf<T, P>,
                SendTypes<T, P>,
                StreamResetsOfParts<P>,
                PlacementOf<T>,
                SendParameters = SendParametersOf<T>,
            > + 'static,
        DriverLinkPathPlannerOf<T, P>: 'static,
        RecoveryFactoryOf<T, P>:
            LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
    ];
    branches {
        validation => [List![
            Ref<PathSendJournalsOf<T, P>>, Ref<ZeroRttRejection>, Ref<KeyPhaseNumbers>,
            Mut<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>, OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>>>,
        ]];
        records => [List![Mut<PathSendJournalsOf<T, P>>, Mut<PacketNumbers>]];
        peer => [List![
            Cap<HandshakePhase>, Ref<RecoveryPeerLimits>,
            Under<DatagramAcceptance, Ref<PeerTransportParameters<TransportParameterSlots<P>>>>,
        ]];
        recovery => [EachChild<PacketNumbers, PendingProbePings,
            EachChild<PendingProbePings, RecoveryRtt<RttOf<T, P>>,
                Cap<SettleAckRecovery<T, P>>,
            >,
        >];
        delivered => [Cap<Feedback>];
        losses => [List![
            Mut<PathSendJournalsOf<T, P>>,
            Cap<ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Retained>>,
        ]];
        sizes => [Cap<SettleAckSizes<T, P>>];
        streams => [Under<DatagramAcceptance, Mut<DriverStreamSetOf<T, P>>>];
        roles => [List![
            At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
            Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
            Under<PacketNumbers, List![
                OwnKey<LinkIdOf<T>>, Mut<LinkPathMigrationOf<T>>,
            ]>,
        ]];
        windows => [List![
            Under<DatagramAcceptance, Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>>,
            Under<DatagramAcceptance, List![
                At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
                At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
                Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
                Ref<RecoveryRtt<RttOf<T, P>>>,
            ]>,
        ]];
        window_answer => [List![
            Under<DatagramAcceptance, List![
                At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
                OwnKey<LinkIdOf<T>>,
                Ref<LinkPathExpiry<InstantOf<T>>>,
            ]>,
            Under<DatagramAcceptance, List![
                At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
                Ref<ActiveLinkPath<LinkIdOf<T>>>,
            ]>,
            Under<DatagramAcceptance, Ref<SendStrategyCore<SendStrategyOf<T, P>>>>,
        ]];
        delivered_streams => [List![
            Under<DatagramAcceptance, Mut<DriverStreamSetOf<T, P>>>,
            Under<DatagramAcceptance, Mut<SendStrategyPublisher<PublisherOf<T, P>>>>,
        ]];
        stream_intents_changed => [At<DatagramAcceptance, Fire<SendIntentsChanged>>];
        path_validations => [List![
            At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
            Under<PacketNumbers, List![
                At<PendingProbePings, OwnKey<LinkIdOf<T>>>, Mut<PathValidationOf<T>>,
            ]>,
        ]];
    }
}

/// The version 1 part of `summary`, if the stream set wrote its frame.
fn stream_set_summary<T, P>(
    summary: &FeedbackSummaryOf<T, P>,
) -> Option<&FeedbackSummary<InstantOf<T>>>
where
    T: Choices,
    P: FeedbackSummariesOf<
        FeedbackSummaries<InstantOf<T>>: Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
    >,
{
    Alternative::<_, BasePartIndex>::get(summary).filter(|summary| is_stream_set_summary(summary))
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
    P: ProtocolList
        + LogicalPathKeys
        + FeedbackSummariesOf
        + ParametersOf<TransportParameterSpace>
        + BaseTransportParameterPosition<AckDelayExponent>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, crate::share::PathKey<P>>,
    <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
        Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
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
    SendTypes<T, P>:
        HostSendStrategyTypes + SendStrategyTypes<LinkPathIdentifier = LinkPathIdentifierOf<T, P>>,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            PlacementOf<T>,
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
    fn deliver_early<I: Pos>(mut loan: Self::Object<'_, I>) {
        // A receipt can outlive the open node and its recovery factory.
        let confirmed = loan.with_peer(|list_pat![confirmation, _, _]| {
            *confirmation == HandshakeConfirmation::Confirmed
        });
        let (deliveries, resets_backoff, acknowledged) =
            loan.with_records(|list_pat![journals, numbers]| {
                let deliveries = core::mem::take(&mut journals.early.delivered);
                let mut acknowledged = Vec::new();
                for delivery in &deliveries {
                    if let Some(largest) = numbers
                        .0
                        .get(delivery.space)
                        .and_then(PacketNumberSpaceState::largest_acked)
                        && !acknowledged.contains(&(delivery.space, largest))
                    {
                        acknowledged.push((delivery.space, largest));
                    }
                }
                (
                    deliveries,
                    ack_resets_backoff::<T>(confirmed == Some(true), numbers),
                    acknowledged,
                )
            });
        for delivery in deliveries {
            let at = delivery.at;
            let record = delivery.record;
            let packets = core::slice::from_ref(&record);
            // Even a token returned as an uncertain send (Lost in the
            // journal) was still sealed when the peer acknowledged it.
            let _ = loan.record_new_acks_on_active_link(packets, |_| true, at);
            loan.tell_path_validations(packets);
            if confirmed.is_some()
                && let Some(layer) = delivery.layer
            {
                loan.recoveries(|mut recovery| {
                    let changed = recovery.with_settle(|fields| {
                        if fields.congestion.current.1 != layer {
                            return None;
                        }
                        if record.ecn != EcnMarking::NotEct {
                            fields.ecn.on_acknowledged_before_accepted();
                        }
                        // Settling the acceptance did this for a packet the
                        // link took. This one it gave up, but the packet went
                        // out no later than the ACK arrived.
                        if matches!(record.state, SentPacketState::Lost { .. })
                            && let Some(detection) = fields.detection.0.get_mut(delivery.space)
                        {
                            accept_acknowledged(detection, record.number, at, record.ack_eliciting);
                        }
                        Some(if record.pmtu_probe {
                            fields.state.pmtu_probe_settled(record.bytes);
                            fields.pmtu.policy.on_probe_acked(record.bytes, at)
                        } else {
                            fields.pmtu.policy.on_packets(
                                core::iter::once(record.bytes),
                                core::iter::empty(),
                                at,
                            )
                        })
                    });
                    let Some(pmtu_changed) = changed else {
                        return;
                    };
                    recovery.with_conclude(|list_pat![_, state, _, pto]| {
                        // The permits of a timeout after the ACK are for its
                        // probes, which nothing answered yet.
                        if pto.expired_at().is_none_or(|expired| expired <= at) {
                            state.clear_probe_permits();
                            if resets_backoff {
                                pto.reset_backoff();
                            }
                        }
                    });
                    if pmtu_changed {
                        recovery.pmtu_deadline_changed();
                        recovery.pmtu_concluded();
                    }
                });
            }
            loan.report_delivered(vec![record], at, delivery.space);
        }
        if confirmed.is_none() || acknowledged.is_empty() {
            return;
        }
        // The ACK declared nothing lost that these packets now show to be, on
        // any link path of the space.
        loan.recoveries(|mut recovery| {
            let (delay, threshold) = recovery.with_sample(|fields| {
                let thresholds = &fields.thresholds.0;
                (
                    loss_delay(&fields.rtt.0.estimate(), thresholds),
                    thresholds.packet_threshold(),
                )
            });
            recovery.with_settle(|fields| {
                for (space, largest) in &acknowledged {
                    if let Some(detection) = fields.detection.0.get_mut(*space) {
                        arm_loss_time(detection, *largest, delay, threshold);
                    }
                }
            });
            recovery.recovery_changed();
        });
    }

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
    P: ProtocolList
        + LogicalPathKeys
        + FeedbackSummariesOf
        + ParametersOf<TransportParameterSpace>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, crate::share::PathKey<P>>,
    <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
        Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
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
    StreamsOf<T, P>: Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            PlacementOf<T>,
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
    P: ProtocolList
        + LogicalPathKeys
        + FeedbackSummariesOf
        + ParametersOf<TransportParameterSpace>
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, crate::share::PathKey<P>>,
    <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
        Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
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
    SendTypes<T, P>:
        HostSendStrategyTypes + SendStrategyTypes<LinkPathIdentifier = LinkPathIdentifierOf<T, P>>,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            PlacementOf<T>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
    DriverLinkPathPlannerOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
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
    ) -> Option<R> {
        self.peer(|list_pat![confirmation, peer, parameters]| {
            let (_, parameters) = parameters.iter().next()?;
            Some(consume(nitori_hetero::list![
                &confirmation,
                peer,
                *parameters
            ]))
        })
    }

    fn recoveries(&mut self, mut visit: impl for<'a> FnMut(Self::Recovery<'a>)) {
        self.recovery(|mut links| {
            links.for_each_mut(|_, mut recoveries| {
                recoveries.for_each_mut(|_, recovery| visit(recovery))
            })
        });
    }

    fn record_new_acks_on_active_link(
        &mut self,
        packets: &[DeliveredPacket<T, P>],
        is_new: impl Fn(&DeliveredPacket<T, P>) -> bool,
        at: InstantOf<T>,
    ) -> Option<LinkPathIdentifierOf<T, P>> {
        if packets.is_empty() {
            return None;
        }
        self.roles(|list_pat![path, sides, mut links]| {
            let (_, active) = sides.iter().next()?;
            let (_, list_pat![key, migration]) = links
                .iter_mut()
                .find(|(_, list_pat![key, _])| active.is_active(key))?;
            // Recovery can move to another link after the packet was sent.
            let identifier = P::link_path_identifier(&path, key);
            if packets
                .iter()
                .any(|record| is_new(record) && record.link_path == identifier)
            {
                migration.record_new_ack(at);
            }
            Some(identifier)
        })
    }

    fn tell_path_validations(&mut self, packets: &[DeliveredPacket<T, P>]) {
        self.path_validations(|list_pat![path, mut validations]| {
            for (_, list_pat![link, validation]) in validations.iter_mut() {
                let identifier = P::link_path_identifier(&path, link);
                for record in packets.iter().filter(|r| r.link_path == identifier) {
                    validation.packet_acknowledged(record.bytes);
                }
            }
        });
    }

    fn report_delivered(
        &mut self,
        packets: Vec<DeliveredPacket<T, P>>,
        at: InstantOf<T>,
        space: PacketNumberSpaceKind,
    ) {
        let mut summaries = JoinStreamData::new(
            packets.into_iter().flat_map(|record| record.summaries),
            // An extension may follow the streams, so its frames keep their
            // place among the data.
            |summary| {
                Alternative::<_, BasePartIndex>::get(summary)
                    .map_or(DeliveredFrame::InOrder, delivered_frame)
            },
            |data| Alternative::<_, BasePartIndex>::inject(sum::inject(data)),
        )
        .peekable();
        while summaries.peek().is_some() {
            if let Some(summary) =
                summaries.next_if(|summary| stream_set_summary::<T, P>(summary).is_none())
            {
                self.delivered(|mut feedback| {
                    Feedback::dispatch_feedback(
                        &mut feedback,
                        SummaryFeedback::Delivered(summary).into_run(),
                        (at, space),
                    );
                });
                continue;
            }
            // Consecutive frames of the stream set share one loan of it. The
            // planners hear of its changes after the loan, before a frame of
            // another source is returned.
            let changed = self.delivered_streams(|list_pat![mut sets, mut publishers]| {
                let mut target = sets.iter_mut().next().zip(publishers.iter_mut().next());
                let mut changed = false;
                while let Some(summary) = summaries
                    .peek()
                    .and_then(stream_set_summary::<T, P>)
                    .copied()
                {
                    summaries.next();
                    if let Some(((_, set), (_, publisher))) = &mut target {
                        changed |= return_stream_feedback_fields::<T, P>(
                            set,
                            publisher,
                            SummaryFeedback::Delivered(summary),
                        );
                    }
                }
                changed
            });
            if changed {
                self.stream_intents_changed(|mut firing| firing.fire(()));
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

    fn stream_congestion_window(&mut self) -> Option<usize> {
        let windows = self.windows(|list_pat![mut factories, mut recoveries]| {
            let (_, factory) = factories.iter_mut().next()?;
            let mut members = recoveries
                .iter_mut()
                .map(
                    |(_, list_pat![path, link, part, rtt])| WindowMember::<T, P> {
                        path,
                        link,
                        part: &mut **part,
                        rtt: &**rtt,
                    },
                )
                .collect::<Vec<_>>();
            let windows = congestion_windows::<T, P>(factory, &mut members);
            Some(
                members
                    .iter()
                    .zip(windows)
                    .map(|(member, window)| (member.path.clone(), member.link.clone(), window))
                    .collect::<Vec<_>>(),
            )
        })?;
        self.window_answer(|list_pat![expiries, sides, cores]| {
            let (_, core) = cores.iter().next()?;
            // Few link paths are settling: look them up among those alone.
            let settling = expiries
                .iter()
                .filter(|(_, list_pat![_, _, expiry])| expiry.is_settling())
                .map(|(_, list_pat![path, link, _])| (path, link))
                .collect::<Vec<_>>();
            let link_paths = windows.into_iter().map(|(path, link, window)| {
                let is_settling = settling.iter().any(|&(p, l)| *p == path && *l == link);
                let side = sides.iter().find(|(_, list_pat![p, _])| *p == path);
                // A link path whose logical path has no sending side does
                // not send application data, as the room of a datagram is
                // read.
                let role = side.map_or(LinkPathRoleKind::Candidate, |(_, list_pat![_, active])| {
                    derive_link_path_role(&link, active.link(), true, true, is_settling, true, true)
                });
                LinkPathCongestionWindow {
                    link_path: P::link_path_identifier(&path, &link),
                    role,
                    congestion_window: window,
                }
            });
            core.strategy()
                .congestion_window(&AnyActiveLinkPath.into(), link_paths)
        })
    }

    fn update_congestion_window(&mut self, window: usize) {
        self.streams(|mut layers| {
            if let Some((_, set)) = layers.iter_mut().next() {
                set.update_congestion_window(window);
            }
        });
    }
}
