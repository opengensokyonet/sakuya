//! Version 1's shares in the connection's driver.

use nitori_driver::{
    capability::Contribution,
    component::{ArgsOf, Component, Constructors, Group, One, PartList},
    need::{Pos, View},
    react::{NodeEnding, NodeStarted, ReactsTo},
    structure::Share,
};
use nitori_hetero::List;

use sakuya_recovery_v1::factory::LendCongestion;
use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    dispatch::FrameReceivers,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback},
    frame_source::driver::FrameWriters,
    kind,
    part::{ConnectionPart, DriverComposition, DriverPart, position::PartPosition},
    role::{
        LinkPathRole, LinkPathRoleChanged,
        driver::{LinkPathExpiry, UpdateLinkPathExpiry},
    },
    send_strategy::{SendIntentsOf, SendStrategyTypes},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    start::{ConnectionStartOf, PartStarts},
};

use super::{
    Choices, CloseCauseOf, DriverConnectionArgs, EventsOf, ImmediateClosePolicyOf, Part,
    SendParametersOf, SendTypes, Side, StreamSetConfigOf, StreamSetFamilyOf,
    advancing::{
        ConnectionExporter,
        cancel_driver::{CancelHandshake, HandshakeCancellation},
        exporter_driver::ReleaseExporter,
    },
    aead_usage::AeadUsage,
    amplification::{AntiAmplification, AntiAmplificationFactor, driver::RefreshCreditPto},
    application_handles::connection::{
        ConnectionHandleStateOf, ExporterOf, driver::UpdateHandleCloseReason,
        established_driver::EstablishedLifecycle,
    },
    close::{CloseReasonRecord, TransportClose},
    close_packet::{ClosePacket, ConnectionImmediateClosePolicy},
    close_request::{CloseRequestCell, DatagramAcceptance},
    common_choices::{ApplicationErrorOf, ResumedParametersPolicyOf},
    component_events::{
        AckPendingChanged, AmplificationCreditChanged, ClosePacketChanged, CloseReasonWritten,
        CongestionChanged, CryptoOutputChanged, DestinationConnectionIdsChanged,
        HandshakeConfirmed, HandshakeDonePendingChanged, KeysDiscarded, KeysInstalled,
        LinkCeilingChanged, LocalConnectionIdsChanged, NewTokenPendingChanged,
        PathChallengePendingChanged, PathResponsePendingChanged, PathValidationConcluded,
        PeerTransportParametersKnown, PmtuConcluded, ProbePingsChanged, SendIntentsChanged,
        ZeroRttRejected,
        level::{Handshake, Initial, OneRtt, ZeroRtt},
    },
    confirmation::HandshakeConfirmation,
    connection_ids::{
        ConnectionIdsOf, ConnectionResetTokenRegistry, DestinationConnectionIdConfig,
        DestinationConnectionIdConfigOf, FirstLocalConnectionId, InitialDestinationConnectionIds,
        LinkPathResetTokenRegistrar, LocalConnectionIdIssuer, LocalConnectionIdUsedByPeer,
        PeerHandshakeConnectionId, ResetTokenRegistrarOf,
        driver::ConfigurePreferredAddress,
        reset_token_driver::{AddLinkPathToConnectionIds, PathResetSignal},
        timer::{ConnectionIdDeadlinesChanged, ConnectionIdTimer, RefreshConnectionIdTimer},
    },
    crypto::{CryptoReceiver, send::CryptoSender},
    dispatch::frames_driver::ReceiveV1Frames,
    ecn::LinkPathEcnState,
    events::{ConnectionEventSink, driver::ReportCloseReason},
    feedback::driver::{EarlyFrameFeedback, ReturnV1EarlyFrameFeedback, ReturnV1FrameFeedback},
    first_flight::FirstFlightStart,
    idle::{
        IdleTimeout,
        driver::{IdleDeadlineChanged, RefreshIdleTimeout},
    },
    input::{
        InitialPathReceiver, LogicalPathInput, LogicalPathReceivingLimits,
        driver::{WakeHeldInputs, WakeValidation},
    },
    key_phase::KeyPhaseNumbers,
    keys::{
        HandshakeKeys, InitialKeys, OneRttKeys, PacketProtectionBackend,
        driver::DiscardHandshake,
        timer::{OneRttGenerationChanged, UpdateKeyRetirement},
    },
    link::{FirstLinkStart, LinkClone, LinkFacts},
    link_ceiling::driver::{CeilingPlans, WatchLinkCeiling},
    link_end::driver::WatchLinkEnd,
    loss_detection::{
        driver::RecoveryLossDetection,
        timer::{LossTimeChanged, LossTimer, RefreshLossTimer},
    },
    migration::{
        driver::NoteLinkPathStarted,
        rules::{ConnectionMigrationOf, LinkPathMigrationOf},
    },
    parameters::{
        LocalParameterResumers, LocalParameterWriters, LocalTransportParameters,
        LocalTransportParametersArgs, PartResumedParametersPolicy, PartSlots,
        PeerTransportParameters, ResumePartParameters, WritePartParameters,
    },
    path_response::PendingPathResponse,
    path_validation::{
        PathValidationOf,
        driver::{UpdateValidationTiming, ValidationTimingChanged},
    },
    pmtu_probe::PendingPmtuProbe,
    preferred_address::driver::{
        AwaitPreferredAddressValidation, LearnPreferredAddressId, PreferredAddressMigration,
        WakePreferredAddressMigration,
    },
    pto::{
        ProbeTimeout,
        driver::{
            ProbeTimeoutExpired, ProbeTimeoutInputsChanged, RecoveryThresholds,
            RefreshProbeTimeout, StartProbeTimeout,
        },
    },
    recovery::{
        BuildRecovery, CongestionPartOf, LinkPathCongestionState, LossStateOf, OthersOf,
        RecoveryFactoryOf, SentStateOf,
        driver::ConnectionRecoveryFactory,
        feedback_driver::{
            PrepareProbeDatagrams, ReturnEarlyFrameLosses, ReturnEndingLink, ReturnTimedLosses,
        },
        pacing_driver::{CongestionDeadlineChanged, CongestionTimer, RefreshCongestionTimer},
        pmtu_driver::{PmtuDeadlineChanged, StartPmtuTimer},
        retirement_driver::{
            RemoveRejectedEarlyData, RemoveRejectedRecoveryPackets, RemoveRetiredRecoverySpace,
            RetireRecoverySpace,
        },
        timeout_driver::{
            LossTimeExpired, ProbeRequested, RecoverAfterLossExpiry, RecoverAfterProbeExpiry,
            RecoveryPeerLimits, RefreshTimersFromPeer, TimedPacketsLost,
        },
    },
    send::{
        PendingProbePings, SendIntents,
        pending_driver::{DriverContents, GatherDriverContent},
        writer_driver::WriteV1Frames,
    },
    send_planning::{
        BuildSendStrategy, ComponentPublishing, HostSendStrategyTypes, LinkPathSendPlannerOf,
        PublisherOf, SendStrategyOf,
        core_driver::{
            RefreshSendStrategy, SendKeysChanged, StartSendStrategy, WakeLinkEntryPlanners,
            WakeLinkPlanner, WakeLinkPlanners,
        },
        link_path_driver::{DriverLinkPathPlannerOf, ObserveDescendantContents, UpdatePlannerRole},
    },
    sending::LinkPathSendingLimits,
    space_retirement::PacketNumberSpaceRetirement,
    spaces::{
        ack_driver::{PathAckObligationsOf, StartAckTimer},
        driver::PacketNumbers,
        receive_journals_driver::{AckRangeLimit, PathReceiveJournals},
        retirement_driver::{
            RemovePathSpace, RetireDiscardedHandshakeSpace, RetireDiscardedInitialSpace,
            RetirePathSpace,
        },
        send_journals_driver::PathSendJournalsOf,
    },
    state_choices::{CryptoReceiveBufferOf, CryptoSendBufferOf, OwnZeroRttKeysOf, StateSide},
    streams::{
        StreamSetConfig,
        native_set::{DriverStreamSetOf, RefreshStreamSetFromPeer, StreamSetPositions},
        send::StreamIntent,
    },
    zero_rtt_rejection::{
        ZeroRttRejection,
        driver::{
            EarlyPacketContentsLost, RejectConnectionEarlyData, RejectEarlyPackets,
            RejectPathEarlyData,
        },
    },
};

mod ack_plan;
mod calls;
#[doc(hidden)]
mod component_declarations;
mod components;
mod construction;
mod credit;
#[doc(hidden)]
pub mod declarations;
mod early_data;
mod lifecycle;
mod path_construction;
mod path_loans;
mod peer;
mod reactions;
mod recovery_reactions;
mod retirement;
pub(super) mod view;
use calls::V1Calls;

impl<T, P, L> ConnectionPart<T, P, L> for Part
where
    T: Choices<Clock: 'static>,
    L: DriverComposition<Composition: 'static, Plans: CeilingPlans<T::Link>>,
    P: V1Calls<T>
        + LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + FeedbackSummariesOf
        + StreamResetsOf
        + StreamSetPositions
        + PartPosition<Part, Index: 'static>
        + SendIntentsOf<SendIntents: sakuya_wire::parts::Alternative<SendIntents, P::Index>>
        + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    ConnectionErrorOf<P>: TransportClose,
    EventsOf<T, P>: 'static,
    SendTypes<T, P>: HostSendStrategyTypes
        + SendStrategyTypes<
            LinkPathIdentifier = LinkPathIdentifierOf<T, P>,
            CloseCause = CloseCauseOf<T, P>,
        >,
    <SendTypes<T, P> as SendStrategyTypes>::SendIntents: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    SendStrategyOf<T, P>: 'static,
    PublisherOf<T, P>: 'static,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Args = DriverConnectionArgs<T, P>;
    type Contributions = List![
        Contribution<LocalParameterWriters, WritePartParameters<Part>>,
        Contribution<LocalParameterResumers, ResumePartParameters<Part, ResumedParametersPolicyOf<T>>>,
        Contribution<DriverContents, GatherDriverContent<T, P, P::Index>>,
        Contribution<FrameWriters, WriteV1Frames<T, P>>,
        Contribution<FrameFeedback, ReturnV1FrameFeedback<T, P, L::Composition>>,
        Contribution<EarlyFrameFeedback, ReturnV1EarlyFrameFeedback<T, P, L::Composition>>,
        Contribution<FrameReceivers, ReceiveV1Frames<T, P, L::Composition>>,
    ];
    type Shares = List![
        Share<
            kind::Connection<T, P>,
            Constructors<
                List![
                    One<HandshakeConfirmation>,
                    One<HandshakeCancellation>,
                    One<AntiAmplificationFactor>,
                    One<LocalTransportParameters<Part>>,
                    One<PeerTransportParameters<TransportParameterSlots<P>>>,
                    One<PartResumedParametersPolicy<Part, ResumedParametersPolicyOf<T>>>,
                    One<InitialKeys<T::Crypto>>,
                    One<HandshakeKeys<T::Crypto>>,
                    One<OwnZeroRttKeysOf<T>>,
                    One<OneRttKeys<T::Crypto, InstantOf<T>>>,
                    One<PacketProtectionBackend<T::Crypto>>,
                    One<AeadUsage>,
                    One<CryptoReceiver<CryptoReceiveBufferOf<T>>>,
                    One<CryptoSender<CryptoSendBufferOf<T>>>,
                    One<InitialPathReceiver<T::Receiver>>,
                    One<FirstFlightStart<T>>,
                    One<LogicalPathReceivingLimits>,
                    One<FirstLinkStart>,
                    One<FirstLocalConnectionId>,
                    One<LocalConnectionIdIssuer<T::ConnectionIdIssuer>>,
                    One<DestinationConnectionIdConfig<DestinationConnectionIdConfigOf<T>>>,
                    One<ConnectionResetTokenRegistry<T::ResetTokenRegistry>>,
                    One<InitialDestinationConnectionIds>,
                    One<PeerHandshakeConnectionId>,
                    One<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
                    One<RecoveryThresholds>,
                    One<RecoveryPeerLimits>,
                    One<AckRangeLimit>,
                    One<CloseReasonRecord<CloseCauseOf<T, P>>>,
                    One<ConnectionHandleStateOf<T, P>>,
                    One<ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<T>>>,
                    One<CloseRequestCell<ApplicationErrorOf<T>>>,
                    One<DatagramAcceptance>,
                    One<LinkPathSendingLimits>,
                    One<IdleTimeout<InstantOf<T>>>,
                    One<<T::Side as Side>::Own>,
                    One<<T::Side as StateSide>::NewTokens>,
                    One<ConnectionExporter<ExporterOf<T>>>,
                    Group<BuildSendStrategy<T, P>>,
                    One<StreamSetConfig<StreamSetConfigOf<T>>>,
                    One<ConnectionEventSink<EventsOf<T, P>>>,
                ],
            >,
            P::Handshake,
            List![
                ReactsTo<NodeStarted<kind::Connection<T, P>>, ConfigurePreferredAddress<T, P>>,
                ReactsTo<NodeEnding<kind::LinkPath<T, P>>, ReturnEndingLink<T, P, L::Composition>>,
                ReactsTo<NodeEnding<kind::LinkPath<T, P>>, kind::ReleaseLinkEntry<T, P>>,
                ReactsTo<IdleDeadlineChanged, RefreshIdleTimeout<T>>,
                ReactsTo<OneRttGenerationChanged, UpdateKeyRetirement<T, P, L::Composition>>,
                ReactsTo<CloseReasonWritten, UpdateHandleCloseReason<T, P>>,
                ReactsTo<CloseReasonWritten, CancelHandshake>,
                ReactsTo<CloseReasonWritten, ReleaseExporter<ExporterOf<T>>>,
                ReactsTo<CloseReasonWritten, ReportCloseReason<T, P>>,
                ReactsTo<ZeroRttRejected, RejectConnectionEarlyData<T, P, L::Composition>>,
                ReactsTo<CryptoOutputChanged, ObserveDescendantContents<T, P, L::Composition>>,
                ReactsTo<HandshakeDonePendingChanged, WakeLinkPlanners<T, P, HandshakeDonePendingChanged, HandshakeConfirmation>>,
                ReactsTo<NewTokenPendingChanged, WakeLinkPlanners<T, P, NewTokenPendingChanged, HandshakeConfirmation>>,
                ReactsTo<NodeStarted<kind::Connection<T, P>>, StartSendStrategy<T, P>>,
                ReactsTo<SendKeysChanged, RefreshSendStrategy<T, P, SendKeysChanged>>,
                ReactsTo<HandshakeConfirmed, DiscardHandshake<T, P, L::Composition>>,
                ReactsTo<HandshakeConfirmed, RefreshSendStrategy<T, P, HandshakeConfirmed>>,
                ReactsTo<HandshakeConfirmed, WakePreferredAddressMigration<T, HandshakeConfirmed>>,
                ReactsTo<CloseReasonWritten, WakePreferredAddressMigration<T, CloseReasonWritten>>,
                ReactsTo<KeysDiscarded<Initial>, RetireDiscardedInitialSpace<T, P>>,
                ReactsTo<KeysDiscarded<Handshake>, RetireDiscardedHandshakeSpace<T, P>>,
                ReactsTo<KeysInstalled<Initial>, WakeHeldInputs<T, KeysInstalled<Initial>>>,
                ReactsTo<KeysInstalled<Handshake>, WakeHeldInputs<T, KeysInstalled<Handshake>>>,
                ReactsTo<KeysInstalled<ZeroRtt>, WakeHeldInputs<T, KeysInstalled<ZeroRtt>>>,
                ReactsTo<KeysInstalled<OneRtt>, WakeHeldInputs<T, KeysInstalled<OneRtt>>>,
                ReactsTo<KeysDiscarded<Initial>, WakeHeldInputs<T, KeysDiscarded<Initial>>>,
                ReactsTo<KeysDiscarded<Handshake>, WakeHeldInputs<T, KeysDiscarded<Handshake>>>,
                ReactsTo<KeysDiscarded<ZeroRtt>, WakeHeldInputs<T, KeysDiscarded<ZeroRtt>>>,
                ReactsTo<PeerTransportParametersKnown, LearnPreferredAddressId<T, P, L::Composition>>,
                ReactsTo<PeerTransportParametersKnown, RefreshTimersFromPeer<T, P>>,
                ReactsTo<PeerTransportParametersKnown, RefreshStreamSetFromPeer<T, P, L::Composition>>,
                ReactsTo<SendIntentsChanged, WakeLinkPlanners<T, P, SendIntentsChanged, HandshakeConfirmation>>,
                ReactsTo<CloseReasonWritten, RefreshSendStrategy<T, P, CloseReasonWritten>>,
            ],
        >,
        Share<
            kind::LinkEntry<T, P>,
            List![LinkClone<T::Link>, LinkFacts, AntiAmplification],
            List![WatchLinkCeiling<T::Link, <L::Plans as CeilingPlans<T::Link>>::Mode>, WatchLinkEnd<T, P>],
            List![
                ReactsTo<AmplificationCreditChanged, RefreshCreditPto<T, P, L::Composition>>,
                ReactsTo<AmplificationCreditChanged, WakeLinkEntryPlanners<T, P>>,
                ReactsTo<LinkCeilingChanged, WakeLinkEntryPlanners<T, P>>,
            ],
        >,
        Share<kind::Established<T, P>, List![EstablishedLifecycle, DriverStreamSetOf<T, P>]>,
        Share<
            kind::LogicalPath<T, P>,
            List![
                LogicalPathInput<T::Link, T::Receiver>,
                ConnectionIdsOf<T>,
                KeyPhaseNumbers,
                PacketNumbers,
                PathReceiveJournals<InstantOf<T>>,
                PathAckObligationsOf<T>,
                ConnectionIdTimer<InstantOf<T>>,
                ConnectionMigrationOf<T>,
                PathSendJournalsOf<T, P>,
                PathResetSignal,
                PacketNumberSpaceRetirement,
                ZeroRttRejection,
                PreferredAddressMigration<LinkIdOf<T>>,
            ],
            P::Receive,
            List![
                ReactsTo<NodeStarted<kind::LogicalPath<T, P>>, StartAckTimer<T>>,
                ReactsTo<AckPendingChanged, WakeLinkPlanners<T, P, AckPendingChanged, PacketNumbers>>,
                ReactsTo<DestinationConnectionIdsChanged, WakeLinkPlanners<T, P, DestinationConnectionIdsChanged, PacketNumbers>>,
                ReactsTo<LocalConnectionIdsChanged, WakeLinkPlanners<T, P, LocalConnectionIdsChanged, PacketNumbers>>,
                ReactsTo<EarlyPacketContentsLost<T, P>, ReturnEarlyFrameLosses<T, P, L::Composition>>,
                ReactsTo<NodeStarted<kind::LogicalPath<T, P>>, RefreshConnectionIdTimer<T, NodeStarted<kind::LogicalPath<T, P>>, L::Composition>>,
                ReactsTo<ConnectionIdDeadlinesChanged, RefreshConnectionIdTimer<T, ConnectionIdDeadlinesChanged, L::Composition>>,
                ReactsTo<RetirePathSpace, RemovePathSpace<T, P, L::Composition>>,
                ReactsTo<RejectPathEarlyData, RejectEarlyPackets<T, P, L::Composition>>,
            ],
        >,
        Share<
            kind::LinkPath<T, P>,
            List![
                LinkPathRole<InstantOf<T>>,
                LinkPathExpiry<InstantOf<T>>,
                PendingProbePings,
                PendingPathResponse,
                PendingPmtuProbe,
                LocalConnectionIdUsedByPeer,
                LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>,
                PathValidationOf<T>,
                LinkPathMigrationOf<T>,
                ClosePacket,
                DriverLinkPathPlannerOf<T, P>,
            ],
            P::Send,
            List![
                ReactsTo<NodeStarted<kind::LinkPath<T, P>>, UpdateLinkPathExpiry<T, NodeStarted<kind::LinkPath<T, P>>, L::Composition>>,
                ReactsTo<LinkPathRoleChanged, UpdateLinkPathExpiry<T, LinkPathRoleChanged, L::Composition>>,
                ReactsTo<LinkPathRoleChanged, UpdatePlannerRole<T, P, L::Composition>>,
                ReactsTo<ClosePacketChanged, WakeLinkPlanner<T, P>>,
                ReactsTo<ProbePingsChanged, WakeLinkPlanner<T, P>>,
                ReactsTo<PathChallengePendingChanged, WakeLinkPlanner<T, P>>,
                ReactsTo<PathResponsePendingChanged, WakeLinkPlanner<T, P>>,
                ReactsTo<NodeStarted<kind::LinkPath<T, P>>, AddLinkPathToConnectionIds<T, P>>,
                ReactsTo<NodeStarted<kind::LinkPath<T, P>>, NoteLinkPathStarted<T, P>>,
                ReactsTo<NodeStarted<kind::LinkPath<T, P>>, AwaitPreferredAddressValidation<T, P>>,
                ReactsTo<ValidationTimingChanged, UpdateValidationTiming<T, P, L::Composition>>,
                ReactsTo<PathValidationConcluded, WakeValidation<T>>,
            ],
        >,
        Share<
            kind::Recovery<T, P>,
            Constructors<
                List![
                    Group<BuildRecovery<T, P>>,
                    One<LinkPathCongestionState<InstantOf<T>>>,
                    One<LinkPathEcnState<InstantOf<T>>>,
                    One<RecoveryLossDetection<T, P>>,
                    One<ProbeTimeout<InstantOf<T>>>,
                    One<CongestionTimer<InstantOf<T>>>,
                    One<LossTimer<InstantOf<T>>>,
                ],
            >,
            List![],
            List![
                ReactsTo<NodeStarted<kind::Recovery<T, P>>, StartProbeTimeout<T, P>>,
                ReactsTo<NodeStarted<kind::Recovery<T, P>>, StartPmtuTimer<T, P, NodeStarted<kind::Recovery<T, P>>>>,
                ReactsTo<NodeStarted<kind::Recovery<T, P>>, RefreshCongestionTimer<T, P, NodeStarted<kind::Recovery<T, P>>, L::Composition>>,
                ReactsTo<CongestionDeadlineChanged, RefreshCongestionTimer<T, P, CongestionDeadlineChanged, L::Composition>>,
                ReactsTo<CongestionChanged, WakeLinkPlanner<T, P>>,
                ReactsTo<PmtuDeadlineChanged, StartPmtuTimer<T, P, PmtuDeadlineChanged>>,
                ReactsTo<PmtuConcluded, WakeLinkPlanner<T, P>>,
                ReactsTo<LossTimeChanged, RefreshLossTimer<T, P, L::Composition>>,
                ReactsTo<LossTimeExpired<InstantOf<T>>, RecoverAfterLossExpiry<T, P, SentStateOf<T, P>, LossStateOf<T, P>, L::Composition>>,
                ReactsTo<TimedPacketsLost<InstantOf<T>>, ReturnTimedLosses<T, P, L::Composition>>,
                ReactsTo<ProbeTimeoutExpired<InstantOf<T>>, RecoverAfterProbeExpiry<T, P, SentStateOf<T, P>, LossStateOf<T, P>, L::Composition>>,
                ReactsTo<ProbeRequested<InstantOf<T>>, PrepareProbeDatagrams<T, P, L::Composition>>,
                ReactsTo<ProbeTimeoutInputsChanged, RefreshProbeTimeout<T, P, L::Composition, <T as ConnectionChoices>::Link>>,
                ReactsTo<RetireRecoverySpace, RemoveRetiredRecoverySpace<T, P, SentStateOf<T, P>, LossStateOf<T, P>, <T as ConnectionChoices>::Link>>,
                ReactsTo<RemoveRejectedEarlyData, RemoveRejectedRecoveryPackets<T, P, SentStateOf<T, P>, LossStateOf<T, P>, <T as ConnectionChoices>::Link>>,
            ],
        >,
    ];
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for AntiAmplificationFactor
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        own.common.anti_amplification
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for AntiAmplificationFactor
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for LinkPathSendingLimits
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self {
            max_datagrams_per_send: own.max_datagrams_per_send,
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for LinkPathSendingLimits
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T: Choices, P: LogicalPathKeys> LocalTransportParametersArgs<Part>
    for DriverConnectionArgs<T, P>
{
    type ResumedParametersPolicy = ResumedParametersPolicyOf<T>;

    fn configured(&self) -> PartSlots<Part> {
        self.common.transport_parameters
    }

    fn resumed_parameters_policy(&self) -> Self::ResumedParametersPolicy {
        self.common.resumed_parameters_policy.clone()
    }
}
