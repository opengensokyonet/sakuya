//! Declarations for a native v1 driver composition.
//!
//! Spell the root kind as `kind::Connection<T, P>` in the composition and its
//! requests. The declaration macro uses that spelling to match exported needs.

mod contribution;
mod dispatch;
mod native_calls;
mod native_layout;
pub use contribution::{__nitori_Capability_Contributed, Contributed};
pub use dispatch::{DispatchFeedbackCapability, DispatchFrameCapability};

use crate::v1::SendTypes;
pub use crate::v1::{
    keys::timer::PreviousKeyDiscarded,
    operations::SendIntentsUnfulfilled,
    spaces::{ack_driver::PathAckObligationsOf, send_journals_driver::PathSendJournalsOf},
};
pub use nitori_driver::{
    capability::Contribution,
    component::{ArgsOf, Component, Group, One, PartList},
    need::{Pos, View},
    react::{NodeEnding, NodeStarted},
};
pub use nitori_hetero::List;

use sakuya_recovery_v1::factory::LendCongestion;
use sakuya_stream_sets::resets::StreamResetsOf;
pub use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

pub use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    dispatch::FrameReceivers,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback},
    frame_source::driver::FrameWriters,
    part::{DriverComposition, DriverPart, position::PartPosition},
    role::{
        LinkPathRole, LinkPathRoleChanged,
        driver::{LinkPathExpiry, UpdateLinkPathExpiry},
    },
    send_strategy::{SendIntentsOf, SendStrategyTypes},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    start::{ConnectionStartOf, PartStarts},
};

pub use crate::v1::{
    Choices, CloseCauseOf, DriverConnectionArgs, EventsOf, ImmediateClosePolicyOf, Part,
    SendParametersOf, Side, StreamSetConfigOf, StreamSetFamilyOf,
    advancing::{
        ConnectionExporter,
        cancel_driver::{CancelHandshake, HandshakeCancellation},
        exporter_driver::ReleaseExporter,
    },
    aead_usage::AeadUsage,
    amplification::{AntiAmplification, AntiAmplificationFactor},
    application_handles::connection::{
        ConnectionHandleStateOf, ExporterOf, driver::UpdateHandleCloseReason,
        established_driver::EstablishedLifecycle,
    },
    close::{CloseReasonRecord, EndWithLastLinkPath, TransportClose},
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
        SharedSendInputsChanged, ZeroRttRejected,
        level::{Handshake, Initial, OneRtt, ZeroRtt},
    },
    confirmation::HandshakeConfirmation,
    connection_ids::{
        ConnectionIdsOf, ConnectionResetTokenRegistry, DestinationConnectionIdConfig,
        DestinationConnectionIdConfigOf, FirstLocalConnectionId, InitialDestinationConnectionIds,
        LinkPathResetTokenRegistrar, LocalConnectionIdIssuer, LocalConnectionIdUsedByPeer,
        PeerHandshakeConnectionId, ResetTokenRegistrarOf,
        driver::ConfigurePreferredAddress,
        local_driver::{RefreshLocalConnectionIds, StartLocalConnectionIds},
        reset_token_driver::{AddLinkPathToConnectionIds, PathResetSignal},
        timer::{ConnectionIdDeadlinesChanged, ConnectionIdTimer, RefreshConnectionIdTimer},
    },
    crypto::{CryptoReceiver, send::CryptoSender},
    ecn::LinkPathEcnState,
    events::{
        ConnectionEventSink,
        driver::{ReportCloseReason, ReportPreviousKeyDiscarded, ScheduleConnectionStart},
    },
    feedback::driver::EarlyFrameFeedback,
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
        timer::{OneRttGenerationChanged, UpdateKeyRetirement},
    },
    link::{FirstLinkStart, LinkClone, LinkFacts},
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
        AwaitPreferredAddressValidation, PreferredAddressMigration, WakePreferredAddressMigration,
    },
    pto::{
        ProbeTimeout,
        driver::{
            ProbeTimeoutExpired, ProbeTimeoutInputsChanged, RecoveryThresholds, RefreshProbeTimeout,
        },
    },
    recovery::{
        BuildRecovery, CongestionPartOf, LinkPathCongestionState, LossStateOf, OthersOf,
        RecoveryFactoryOf, SentStateOf,
        driver::ConnectionRecoveryFactory,
        pacing_driver::{CongestionDeadlineChanged, CongestionTimer, RefreshCongestionTimer},
        pmtu_driver::{PmtuDeadlineChanged, StartPmtuTimer},
        retirement_driver::{
            RemoveRejectedEarlyData, RemoveRejectedRecoveryPackets, RemoveRetiredRecoverySpace,
            RetireRecoverySpace,
        },
        timeout_driver::{
            LossTimeExpired, ProbeRequested, RecoveryPeerLimits, RefreshTimersFromPeer,
            TimedPacketsLost,
        },
    },
    send::{
        PendingProbePings, SendIntents,
        pending_driver::{DriverContents, GatherDriverContent},
        writer_driver::{__nitori_Contribute_FormalWriteV1Frames, FormalWriteV1Frames},
    },
    send_planning::{
        BuildSendStrategy, ComponentPublishing, HostSendStrategyTypes, LinkPathSendPlannerOf,
        PublisherOf, SendStrategyOf,
        core_driver::{
            RefreshSendStrategy, SendKeysChanged, StartSendStrategy, WakeLinkEntryPlanners,
            WakeLinkPlanner, WakeLinkPlanners, WakeOtherLinkPlanners,
        },
        link_path_driver::{DriverLinkPathPlannerOf, UpdatePlannerRole},
    },
    sending::LinkPathSendingLimits,
    space_retirement::PacketNumberSpaceRetirement,
    spaces::{
        ack_driver::StartAckTimer,
        driver::PacketNumbers,
        receive_journals_driver::{AckRangeLimit, PathReceiveJournals},
        retirement_driver::{
            RemovePathSpace, RetireDiscardedHandshakeSpace, RetireDiscardedInitialSpace,
            RetirePathSpace,
        },
    },
    state_choices::{CryptoReceiveBufferOf, CryptoSendBufferOf, StateSide},
    streams::{
        StreamSetConfig,
        native_set::{DriverStreamSetOf, RefreshStreamSetFromPeer, StreamSetPositions},
        send::StreamIntent,
    },
    zero_rtt_rejection::{
        ZeroRttRejection,
        driver::{EarlyPacketContentsLost, RejectPathEarlyData},
    },
};

pub use super::calls::{DisableActiveMigrationIndex, HandshakeCall};
pub use super::component_declarations::*;
pub use crate::v1::operations::{
    __nitori_Reaction_RefreshConnectionIdTimer, __nitori_Reaction_UpdateLinkPathExpiry,
    __nitori_Reaction_WakeHeldInputs, __nitori_Reaction_WakePreferredAddressMigration,
    __nitori_Reaction_WakeValidation,
};
pub use crate::v1::parameters::__nitori_Contribute_ResumePartParameters;
pub use crate::v1::parameters::__nitori_Contribute_WritePartParameters;
pub use crate::{
    kind::{
        self, __nitori_HandleRequest_Connection, __nitori_HandleRequest_LinkPath,
        __nitori_HandleRequest_LogicalPath, ConnectionPriority,
    },
    v1::{
        MakerChoices,
        connection_ids::driver::__nitori_Reaction_ConfigurePreferredAddress,
        handshake_done::{ClientOnlyState, HandshakeDoneSource},
        keys::{ZeroRttReceiving, ZeroRttSending},
        new_token::{NewTokenSource, NoNewTokens},
        operations::{
            __nitori_CallKind_PreferredAddressMigrationWithNeeds,
            __nitori_CallKind_WatchLinkCeilingWithNeeds, __nitori_CallKind_WatchLinkEndWithNeeds,
            __nitori_Reaction_WakeLinkEntryPlanners, PreferredAddressMigrationWithNeeds,
            WatchLinkCeilingWithNeeds, WatchLinkEndWithNeeds,
        },
        recovery::{
            PmtuOf, RttOf,
            driver::{RecoveryCongestion, RecoveryRtt},
            pmtu_driver::RecoveryPmtu,
        },
        send_planning::{SendStrategyCore, SendStrategyPublisher},
        state_choices::StateMakerChoices,
    },
};
pub use nitori_driver::{
    call::{CallKind, ClockOf, RootOf},
    need::{Clock, OwnAddress, OwnKey, Under, WakerOf},
};

pub use nitori_driver::{
    capability::PartNeeds,
    need::{At, Cap, Defer, EachChild, Fire, Mut, Ref, Requests, SequentialNeeds},
    request::NodeRequest,
    structure::KeyAddress,
};
pub use nitori_hetero::list::List0;

pub use crate::v1::{
    advancing::{
        __nitori_Capability_HandshakeBatch, HandshakeBatch,
        cancel_driver::__nitori_Reaction_CancelHandshake,
        exporter_driver::__nitori_Reaction_ReleaseExporter,
    },
    amplification::driver::{
        __nitori_Reaction_RefreshCreditPtoWithNeeds, RefreshCreditPtoWithNeeds,
    },
    application_handles::connection::driver::__nitori_Reaction_UpdateHandleCloseReason,
    close::__nitori_Reaction_EndWithLastLinkPath,
    component_events::LocalTransportParametersSent,
    connection_ids::{
        local_driver::{
            __nitori_Reaction_RefreshLocalConnectionIds, __nitori_Reaction_StartLocalConnectionIds,
        },
        reset_token_driver::__nitori_Reaction_AddLinkPathToConnectionIds,
    },
    events::driver::{
        __nitori_Reaction_ReportCloseReason, __nitori_Reaction_ReportPreviousKeyDiscarded,
        __nitori_Reaction_ScheduleConnectionStart,
    },
    feedback::driver::{
        __nitori_Capability_ReturnSurvivingFeedback, __nitori_Contribute_ReturnEarlyFrameFeedback,
        __nitori_Contribute_ReturnFrameFeedback, ReturnEarlyFrameFeedback, ReturnFrameFeedback,
        ReturnSurvivingFeedback,
    },
    idle::driver::{
        __nitori_Reaction_RefreshIdleInputs, __nitori_Reaction_RefreshIdleInputsOnRecoveryEnd,
        __nitori_Reaction_RefreshIdleTimeout, RefreshIdleInputs, RefreshIdleInputsOnRecoveryEnd,
    },
    keys::timer::__nitori_Reaction_UpdateKeyRetirement,
    keys::{
        closing_driver::{
            __nitori_Reaction_ReconcileClosingKeys, __nitori_Reaction_ReconcileKeysOnLinkEnd,
            ReconcileClosingKeys, ReconcileKeysOnLinkEnd,
        },
        driver::{__nitori_Reaction_DiscardHandshakeWithNeeds, DiscardHandshakeWithNeeds},
    },
    loss_detection::timer::__nitori_Reaction_RefreshLossTimer,
    migration::driver::__nitori_Reaction_NoteLinkPathStarted,
    path_validation::driver::__nitori_Reaction_UpdateValidationTiming,
    preferred_address::driver::{
        __nitori_Reaction_AwaitPreferredAddressValidation,
        __nitori_Reaction_LearnPeerIdsOnPathStart,
        __nitori_Reaction_LearnPreferredAddressIdWithNeeds, LearnPeerIdsOnPathStart,
        LearnPreferredAddressIdWithNeeds,
    },
    pto::driver::{
        __nitori_Reaction_RefreshProbeTimeout,
        __nitori_Reaction_RefreshProbeTimeoutAfterRoleChange,
        __nitori_Reaction_StartProbeTimeoutWithNeeds, RefreshProbeTimeoutAfterRoleChange,
        StartProbeTimeoutWithNeeds,
    },
    recovery::{
        feedback_driver::{
            __nitori_Capability_NoAdditionalFeedback, __nitori_Capability_ReturnLostFramesInPlace,
            __nitori_Reaction_FillProbeDatagrams, __nitori_Reaction_ReturnEndingLinkPackets,
            __nitori_Reaction_ReturnTimedPacketLosses, AdditionalRetainedFeedback,
            FillProbeDatagrams, NoAdditionalFeedback, ReturnEndingLinkPackets,
            ReturnLostFramesInPlace, ReturnTimedPacketLosses,
        },
        pacing_driver::__nitori_Reaction_RefreshCongestionTimer,
        pmtu_driver::__nitori_Reaction_StartPmtuTimer,
        retirement_driver::{
            __nitori_Reaction_RemoveRejectedRecoveryPackets,
            __nitori_Reaction_RemoveRetiredRecoverySpace,
        },
        timeout_driver::{
            __nitori_Reaction_HandleLossExpiry, __nitori_Reaction_HandleProbeExpiry,
            __nitori_Reaction_RefreshTimersFromPeer, HandleLossExpiry, HandleProbeExpiry,
        },
    },
    send::pending_driver::{
        __nitori_Contribute_GatherDriverContentWithNeeds, GatherDriverContentWithNeeds,
    },
    send_planning::{
        core_driver::{
            __nitori_Reaction_RefreshSendStrategyWithNeeds,
            __nitori_Reaction_StartSendStrategyWithNeeds, __nitori_Reaction_WakeLinkPlanner,
            __nitori_Reaction_WakeLinkPlanners, __nitori_Reaction_WakeOtherLinkPlanners,
            RefreshSendStrategyWithNeeds, StartSendStrategyWithNeeds,
        },
        link_path_driver::{
            __nitori_Reaction_NotifySendIntents,
            __nitori_Reaction_ObserveDescendantContentsWithNeeds,
            __nitori_Reaction_UpdatePlannerRole, NotifySendIntents,
            ObserveDescendantContentsWithNeeds,
        },
        unfulfilled_driver::{
            __nitori_Contribute_ReturnV1EndedIntent, __nitori_Reaction_ReturnUnfulfilledIntents,
            EndedIntentFeedback, ReturnEndedIntents, ReturnUnfulfilledIntents, ReturnV1EndedIntent,
        },
    },
    spaces::{
        ack_driver::__nitori_Reaction_StartAckTimer,
        retirement_driver::{
            __nitori_Reaction_RemovePathSpace, __nitori_Reaction_RetireDiscardedHandshakeSpace,
            __nitori_Reaction_RetireDiscardedInitialSpace,
        },
    },
    streams::native_set::__nitori_Reaction_RefreshStreamSetFromPeer,
    zero_rtt_rejection::driver::{
        __nitori_Reaction_RejectEarlyDataOnPaths, __nitori_Reaction_RejectEarlyPacketRecords,
        __nitori_Reaction_ReturnEarlyPacketFrames, EarlyPacketFeedback, RejectEarlyDataOnPaths,
        RejectEarlyPacketRecords, ReturnEarlyPacketFrames,
    },
};

#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the layout ties the side components, calls and contributions to their owner"
)]
pub struct FormalLayout<Q, Own, Tokens, EarlyKeys, H, R, S, Ack, Gather, Mode, Extra, Feedback>(
    core::marker::PhantomData<
        fn() -> (
            Q,
            Own,
            Tokens,
            EarlyKeys,
            H,
            R,
            S,
            Ack,
            Gather,
            Mode,
            Extra,
            Feedback,
        ),
    >,
);

/// The fixture drives handshake, receive and send through its own calls or scoped loans.
#[doc(hidden)]
#[cfg(feature = "test-util")]
pub struct ManualCalls;

/// Run the handshake while the fixture supplies and sends packets explicitly.
#[doc(hidden)]
#[cfg(feature = "test-util")]
pub struct ManualPathCalls;

// The calls are named once and reused by each formal layout's part declaration.
macro_rules! with_declared_v1_calls {
    ($declare:ident [$mode:ty] $(handshake $handshake:ident)? $(paths [$receiver:ident, $sender:ident])?) => {
        $declare! {
            mode [$mode];
            calls [
                $(kind::Connection<T, P>: [$handshake],)?
                $(
                    kind::LogicalPath<T, P>: [
                        ReceiveLogicalPathWithNeeds<T, P, <P as PartPosition<Part>>::Index, <P as PartPosition<Part>>::Index, $receiver>,
                        PreferredAddressMigrationWithNeeds<T, P, Own>,
                    ],
                    kind::LinkPath<T, P>: [
                        SendLinkPathWithNeeds<T, P, SentStateOf<T, P>, <P as PartPosition<Part>>::Index, $sender>
                    ],
                )?
                kind::LinkEntry<T, P>: [
                    WatchLinkCeilingWithNeeds<<T as ConnectionChoices>::Link>,
                    WatchLinkEndWithNeeds<T, P>,
                ],
            ];
        }
    };
}

macro_rules! declare_v1_part {
    (mode [$mode:ty]; calls [$($calls:tt)*];) => {
nitori_driver::part! { pub
    impl<L, T, P, Q: 'static, Extra: 'static, Own: 'static, Tokens: 'static, EarlyKeys: 'static,
        H: 'static, R: 'static, S: 'static, Ack: 'static, Gather: 'static, EarlyFeedback: 'static, IntentFeedback: 'static>
        nitori_driver::component::Part<L>
        for DriverPart<Part, T, P, FormalLayout<Q, Own, Tokens, EarlyKeys, H, R, S, Ack, Gather, $mode, Extra, (EarlyFeedback, IntentFeedback)>>
    where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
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
        Contribution<DriverContents, GatherDriverContentWithNeeds<T, P, <P as PartPosition<Part>>::Index, Own, Tokens>>,
        Contribution<FrameWriters, FormalWriteV1Frames<T, P, Own, Tokens>>,
        Contribution<FrameFeedback, ReturnFrameFeedback<T, P, Q, Own, Tokens>>,
        Contribution<EndedIntentFeedback, ReturnV1EndedIntent<T, P>>,
        Contribution<EarlyFrameFeedback, ReturnEarlyFrameFeedback<T, Q, Own, Tokens>>,
        Contribution<FrameReceivers, ReceiveFrames<T, P, Own, Ack>>,
    ];
    components [
        kind::LinkEntry<T, P>: [
            LinkClone<<T as ConnectionChoices>::Link>,
            LinkFacts,
            AntiAmplification,
        ],
        kind::Established<T, P>: [
            EstablishedLifecycle,
            DriverStreamSetOf<T, P>,
        ],
        kind::LogicalPath<T, P>: [
            LogicalPathInput<<T as ConnectionChoices>::Link, <T as MakerChoices>::Receiver>,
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
        kind::LinkPath<T, P>: [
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
    ];
    constructors [
        kind::Connection<T, P>: [
            One<HandshakeConfirmation>,
            One<HandshakeCancellation>,
            One<AntiAmplificationFactor>,
            One<LocalTransportParameters<Part>>,
            One<PeerTransportParameters<TransportParameterSlots<P>>>,
            One<PartResumedParametersPolicy<Part, ResumedParametersPolicyOf<T>>>,
            One<InitialKeys<<T as StateMakerChoices>::Crypto>>,
            One<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
            One<EarlyKeys>,
            One<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
            One<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
            One<AeadUsage>,
            One<CryptoReceiver<CryptoReceiveBufferOf<T>>>,
            One<CryptoSender<CryptoSendBufferOf<T>>>,
            One<InitialPathReceiver<<T as MakerChoices>::Receiver>>,
            One<FirstFlightStart<T>>,
            One<LogicalPathReceivingLimits>,
            One<FirstLinkStart>,
            One<FirstLocalConnectionId>,
            One<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
            One<DestinationConnectionIdConfig<DestinationConnectionIdConfigOf<T>>>,
            One<ConnectionResetTokenRegistry<<T as StateMakerChoices>::ResetTokenRegistry>>,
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
            One<Own>,
            One<Tokens>,
            One<ConnectionExporter<ExporterOf<T>>>,
            Group<BuildSendStrategy<T, P>> => [SendStrategyCore<SendStrategyOf<T, P>>, SendStrategyPublisher<PublisherOf<T, P>>],
            One<StreamSetConfig<StreamSetConfigOf<T>>>,
            One<ConnectionEventSink<EventsOf<T, P>>>,

        ],
        kind::Recovery<T, P>: [
            Group<BuildRecovery<T, P>> => [RecoveryRtt<RttOf<T, P>>, RecoveryCongestion<CongestionPartOf<T, P>>, RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>],
            One<LinkPathCongestionState<InstantOf<T>>>,
            One<LinkPathEcnState<InstantOf<T>>>,
            One<RecoveryLossDetection<T, P>>,
            One<ProbeTimeout<InstantOf<T>>>,
            One<CongestionTimer<InstantOf<T>>>,
            One<LossTimer<InstantOf<T>>>,

        ],
    ];
    calls [$($calls)*];
    reactions [
        kind::Connection<T, P>: [
            NodeStarted<kind::Connection<T, P>> => ScheduleConnectionStart<T, P>,
            NodeStarted<kind::Connection<T, P>> => ConfigurePreferredAddress<T, P>,
            NodeEnding<kind::LinkPath<T, P>> => ReturnEndingLinkPackets<T, P, Q, Own, Tokens, Extra>,
            NodeEnding<kind::LinkPath<T, P>> => kind::ReleaseLinkEntry<T, P>,
            NodeEnding<kind::LinkPath<T, P>> => EndWithLastLinkPath<T, P>,
            IdleDeadlineChanged => RefreshIdleTimeout<T>,
            LocalTransportParametersSent => RefreshIdleInputs<T, P, LocalTransportParametersSent>,
            PeerTransportParametersKnown => RefreshIdleInputs<T, P, PeerTransportParametersKnown>,
            NodeStarted<kind::Recovery<T, P>> => RefreshIdleInputs<T, P, NodeStarted<kind::Recovery<T, P>>>,
            NodeEnding<kind::Recovery<T, P>> => RefreshIdleInputsOnRecoveryEnd<T, P>,
            ProbeTimeoutInputsChanged => RefreshIdleInputs<T, P, ProbeTimeoutInputsChanged>,
            OneRttGenerationChanged => UpdateKeyRetirement<T, P, Q>,
            PreviousKeyDiscarded<InstantOf<T>> => ReportPreviousKeyDiscarded<T, P>,
            CloseReasonWritten => UpdateHandleCloseReason<T, P>,
            CloseReasonWritten => CancelHandshake,
            CloseReasonWritten => ReleaseExporter<ExporterOf<T>>,
            CloseReasonWritten => ReportCloseReason<T, P>,
            CloseReasonWritten => ReconcileClosingKeys<T, P, CloseReasonWritten, EarlyKeys>,
            LinkPathRoleChanged => ReconcileClosingKeys<T, P, LinkPathRoleChanged, EarlyKeys>,
            ClosePacketChanged => ReconcileClosingKeys<T, P, ClosePacketChanged, EarlyKeys>,
            NodeEnding<kind::LinkPath<T, P>> => ReconcileKeysOnLinkEnd<T, P, EarlyKeys>,
            ZeroRttRejected => RejectEarlyDataOnPaths,
            ZeroRttRejected => RefreshLocalConnectionIds<T, P, ZeroRttRejected>,
            CryptoOutputChanged => ObserveDescendantContentsWithNeeds<T, P, Q, Gather>,
            HandshakeDonePendingChanged => WakeLinkPlanners<T, P, HandshakeDonePendingChanged, HandshakeConfirmation>,
            NewTokenPendingChanged => WakeLinkPlanners<T, P, NewTokenPendingChanged, HandshakeConfirmation>,
            NodeStarted<kind::Connection<T, P>> => StartSendStrategyWithNeeds<T, P, EarlyKeys>,
            SendKeysChanged => RefreshSendStrategyWithNeeds<T, P, SendKeysChanged, EarlyKeys>,
            HandshakeConfirmed => DiscardHandshakeWithNeeds<T, P>,
            HandshakeConfirmed => RefreshLocalConnectionIds<T, P, HandshakeConfirmed>,
            HandshakeConfirmed => RefreshSendStrategyWithNeeds<T, P, HandshakeConfirmed, EarlyKeys>,
            HandshakeConfirmed => WakeLinkPlanners<T, P, HandshakeConfirmed, HandshakeConfirmation>,
            HandshakeConfirmed => WakePreferredAddressMigration<T, HandshakeConfirmed>,
            CloseReasonWritten => WakePreferredAddressMigration<T, CloseReasonWritten>,
            KeysDiscarded<Initial> => RetireDiscardedInitialSpace<T, P>,
            KeysDiscarded<Handshake> => RetireDiscardedHandshakeSpace<T, P>,
            KeysInstalled<Initial> => WakeHeldInputs<T, KeysInstalled<Initial>>,
            KeysInstalled<Handshake> => WakeHeldInputs<T, KeysInstalled<Handshake>>,
            KeysInstalled<ZeroRtt> => WakeHeldInputs<T, KeysInstalled<ZeroRtt>>,
            KeysInstalled<OneRtt> => WakeHeldInputs<T, KeysInstalled<OneRtt>>,
            KeysDiscarded<Initial> => WakeHeldInputs<T, KeysDiscarded<Initial>>,
            KeysDiscarded<Handshake> => WakeHeldInputs<T, KeysDiscarded<Handshake>>,
            KeysDiscarded<ZeroRtt> => WakeHeldInputs<T, KeysDiscarded<ZeroRtt>>,
            KeysDiscarded<OneRtt> => WakeHeldInputs<T, KeysDiscarded<OneRtt>>,
            PeerTransportParametersKnown => LearnPreferredAddressIdWithNeeds<T, P>,
            PeerTransportParametersKnown => RefreshLocalConnectionIds<T, P, PeerTransportParametersKnown>,
            PeerTransportParametersKnown => RefreshTimersFromPeer<T, P>,
            PeerTransportParametersKnown => WakeLinkPlanners<T, P, PeerTransportParametersKnown, HandshakeConfirmation>,
            PeerTransportParametersKnown => RefreshStreamSetFromPeer<T, P, Q>,
            SendIntentsChanged => NotifySendIntents<T, P>,
            CloseReasonWritten => RefreshSendStrategyWithNeeds<T, P, CloseReasonWritten, EarlyKeys>,
        ],
        kind::LinkEntry<T, P>: [
            AmplificationCreditChanged => RefreshCreditPtoWithNeeds<T, P>,
            AmplificationCreditChanged => WakeLinkEntryPlanners<T, P>,
            LinkCeilingChanged => WakeLinkEntryPlanners<T, P>,
        ],
        kind::LogicalPath<T, P>: [
            NodeStarted<kind::LogicalPath<T, P>> => StartAckTimer<T>,
            NodeStarted<kind::LogicalPath<T, P>> => StartLocalConnectionIds<T, P>,
            NodeStarted<kind::LogicalPath<T, P>> => LearnPeerIdsOnPathStart<T, P>,
            LinkPathRoleChanged => RefreshProbeTimeoutAfterRoleChange<T>,
            AckPendingChanged => WakeLinkPlanners<T, P, AckPendingChanged, PacketNumbers>,
            DestinationConnectionIdsChanged => WakeLinkPlanners<T, P, DestinationConnectionIdsChanged, PacketNumbers>,
            LocalConnectionIdsChanged => WakeLinkPlanners<T, P, LocalConnectionIdsChanged, PacketNumbers>,
            EarlyPacketContentsLost<T, P> => ReturnEarlyPacketFrames<T, P, EarlyFeedback>,
            NodeStarted<kind::LogicalPath<T, P>> => RefreshConnectionIdTimer<T, NodeStarted<kind::LogicalPath<T, P>>, Q>,
            ConnectionIdDeadlinesChanged => RefreshConnectionIdTimer<T, ConnectionIdDeadlinesChanged, Q>,
            RetirePathSpace => RemovePathSpace<T, P, Q>,
            RejectPathEarlyData => RejectEarlyPacketRecords<T, P>,
        ],
        kind::LinkPath<T, P>: [
            NodeStarted<kind::LinkPath<T, P>> => UpdateLinkPathExpiry<T, NodeStarted<kind::LinkPath<T, P>>, Q>,
            LinkPathRoleChanged => UpdateLinkPathExpiry<T, LinkPathRoleChanged, Q>,
            LinkPathRoleChanged => UpdatePlannerRole<T, P, Q>,
            SendIntentsUnfulfilled<T, P> => ReturnUnfulfilledIntents<T, P, IntentFeedback>,
            NodeStarted<kind::Recovery<T, P>> => WakeLinkPlanner<T, P>,
            NodeEnding<kind::Recovery<T, P>> => WakeLinkPlanner<T, P>,
            ClosePacketChanged => WakeLinkPlanner<T, P>,
            ProbePingsChanged => WakeLinkPlanner<T, P>,
            SharedSendInputsChanged => WakeOtherLinkPlanners<T, P>,
            PathChallengePendingChanged => WakeLinkPlanner<T, P>,
            PathResponsePendingChanged => WakeLinkPlanner<T, P>,
            NodeStarted<kind::LinkPath<T, P>> => AddLinkPathToConnectionIds<T, P>,
            NodeStarted<kind::LinkPath<T, P>> => NoteLinkPathStarted<T, P>,
            NodeStarted<kind::LinkPath<T, P>> => AwaitPreferredAddressValidation<T, P>,
            ValidationTimingChanged => UpdateValidationTiming<T, P, Q>,
            PathValidationConcluded => WakeValidation<T>,
        ],
        kind::Recovery<T, P>: [
            NodeStarted<kind::Recovery<T, P>> => StartProbeTimeoutWithNeeds<T, P, Q, <T as ConnectionChoices>::Link>,
            NodeStarted<kind::Recovery<T, P>> => StartPmtuTimer<T, P, NodeStarted<kind::Recovery<T, P>>>,
            NodeStarted<kind::Recovery<T, P>> => RefreshCongestionTimer<T, P, NodeStarted<kind::Recovery<T, P>>, Q>,
            CongestionDeadlineChanged => RefreshCongestionTimer<T, P, CongestionDeadlineChanged, Q>,
            CongestionChanged => WakeLinkPlanner<T, P>,
            PmtuDeadlineChanged => StartPmtuTimer<T, P, PmtuDeadlineChanged>,
            PmtuConcluded => WakeLinkPlanner<T, P>,
            LossTimeChanged => RefreshLossTimer<T, P, Q>,
            LossTimeExpired<InstantOf<T>> => HandleLossExpiry<T, P, SentStateOf<T, P>, LossStateOf<T, P>>,
            TimedPacketsLost<InstantOf<T>> => ReturnTimedPacketLosses<T, P, Q, Own, Tokens, Extra>,
            ProbeTimeoutExpired<InstantOf<T>> => HandleProbeExpiry<T, P, SentStateOf<T, P>, LossStateOf<T, P>>,
            ProbeRequested<InstantOf<T>> => FillProbeDatagrams<T, P, Q, Own, Tokens, Extra>,
            ProbeTimeoutInputsChanged => RefreshProbeTimeout<T, P, Q, <T as ConnectionChoices>::Link>,
            RetireRecoverySpace => RemoveRetiredRecoverySpace<T, P, SentStateOf<T, P>, LossStateOf<T, P>, <T as ConnectionChoices>::Link>,
            RemoveRejectedEarlyData => RemoveRejectedRecoveryPackets<T, P, SentStateOf<T, P>, LossStateOf<T, P>, <T as ConnectionChoices>::Link>,
        ],
    ];
    }
}
    };
}

with_declared_v1_calls!(declare_v1_part [()] handshake H paths [R, S]);

/// The v1 part with a root handshake and a fixture-controlled path schedule.
#[doc(hidden)]
#[cfg(feature = "test-util")]
pub mod manual_path_calls {
    use super::*;

    pub use super::DriverPart;

    with_declared_v1_calls!(declare_v1_part [ManualPathCalls] handshake H);
}

/// The watch fixtures drive the handshake, receive and send through their own calls or loans.
#[doc(hidden)]
#[cfg(feature = "test-util")]
pub mod manual_calls {
    use super::*;

    // Keep the two part callbacks in separate modules. Each resolves the same
    // DriverPart type head for a different layout parameter.
    pub use super::DriverPart;

    with_declared_v1_calls!(declare_v1_part[ManualCalls]);
}

pub use nitori_driver_timer::TimerTable;

pub use crate::v1::component_events::{PacketsLost, RetryReceived};
pub use crate::v1::{
    close::roles_driver::{__nitori_Capability_CloseConnection, CloseConnection},
    dispatch::frames_driver::{
        __nitori_Capability_ReceiveCryptoFrame, __nitori_Capability_ReceiveValidationFrame,
        __nitori_Contribute_ReceiveFrames, ReceiveCryptoFrame, ReceiveFrames,
        ReceiveValidationFrame,
    },
    input::driver::{
        __nitori_CallKind_ReceiveLogicalPathWithNeeds, __nitori_Capability_ReceiveEarlyRetirement,
        __nitori_Capability_ReceiveRetryRecovery, __nitori_Capability_V1ReceiveCapability,
        __nitori_Capability_V1ReceiveMigration, DeclaredMigration, DeclaredReceive,
        ReceiveEarlyRetirement, ReceiveLogicalPathWithNeeds, ReceiveRetryRecovery,
        V1ReceiveCapability, V1ReceiveMigration,
    },
    sending::send_path::{
        __nitori_CallKind_SendLinkPathWithNeeds, __nitori_Capability_V1SendPathCapability,
        DeclaredSendPathLoan, SendExtraWriter, SendLinkPathWithNeeds, V1DriverContentLoan,
        V1FrameWriteLoan, V1SendPathCapability,
    },
};
pub use nitori_hetero::position::In;

pub use crate::v1::ack::driver::{
    __nitori_Capability_V1AckCapability, DeclaredAck, V1AckCapability,
};
pub use crate::v1::ack::recovery_driver::{
    __nitori_Capability_SettleAckRecovery, __nitori_Capability_SettleAckSizes, SettleAckRecovery,
    SettleAckSizes,
};
