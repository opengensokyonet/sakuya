//! Declarations for a native v1 driver composition.
//!
//! Spell the root kind as `kind::Connection<T, P>` in the composition and its
//! requests. The declaration macro uses that spelling to match exported needs.

mod contribution;
mod dispatch;
mod native_calls;
mod native_layout;
#[nitori_driver::reexport_declarations(Capability)]
pub use contribution::Contributed;
pub use dispatch::{DispatchFeedbackCapability, DispatchFrameCapability, DispatchParts};

use crate::v1::SendTypes;
pub use crate::v1::{keys::timer::PreviousKeyDiscarded, operations::SendIntentsUnfulfilled};
pub use nitori_driver::{
    capability::Contribution,
    component::{ArgsOf, Component, Group, One, PartList},
    need::{Pos, View},
    react::{NodeEnding, NodeStarted},
};
pub use nitori_hetero::List;

pub use crate::protocol::{
    InitialKeysOf, OneRttKeyOf, PacketVersionSpec, ProtocolList, StreamResetsOf, VersionOf,
    VersionRecognizerOf,
};
pub use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::factory::LendCongestion;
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
    part::{DriverComposition, DriverPart, position::BasePartIndex},
    role::{ActiveLinkPathChanged, LinkPathExpiryChanged},
    send_strategy::{SendIntentsOf, SendStrategyTypes},
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    start::{ConnectionStartOf, PartStarts},
};

pub use crate::v1::{
    BaseConnectionStart, Choices, CloseCauseOf, DriverConnectionArgs, EventsOf,
    ImmediateClosePolicyOf, Part, SendParametersOf, Side, StreamSetConfigOf, StreamSetFamilyOf,
    ack::driver::EarlyAcksReady,
    application_handles::connection::ExporterOf,
    close::TransportClose,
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
    connection_ids::{
        ConnectionIdFactoryOf, LocalConnectionIdRegistrationOf, ResetTokenRegistrarOf,
        timer::ConnectionIdDeadlinesChanged,
    },
    feedback::driver::EarlyFrameFeedback,
    idle::driver::IdleDeadlineChanged,
    keys::{InitialKeyStore, OneRttProtection, timer::OneRttGenerationChanged},
    loss_detection::timer::LossTimeChanged,
    parameters::{LocalParameterResumers, LocalParameterWriters, PartSlots},
    path_validation::driver::{
        AdditionalPathValidationFailed, ValidationOutcomeReached, ValidationTimingChanged,
    },
    pto::driver::{ProbeTimeoutExpired, ProbeTimeoutInputsChanged},
    recovery::{
        CongestionPartOf, LossStateOf, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf, SentStateOf,
        feedback_driver::ReturnPathContents,
        pacing_driver::CongestionDeadlineChanged,
        pmtu_driver::PmtuDeadlineChanged,
        retirement_driver::{RemoveRejectedEarlyData, RetireRecoverySpace},
        timeout_driver::{LossTimeExpired, ProbeRequested, TimedPacketsLost},
    },
    send::{SendIntents, pending_driver::DriverContents},
    send_planning::{
        ComponentPublishing, HostSendStrategyTypes, LinkPathSendPlannerOf, PublisherOf,
        SendStrategyOf,
        core_driver::{RefreshSendStrategy, SendKeysChanged, StartSendStrategy},
    },
    spaces::retirement_driver::RetirePathSpace,
    state_choices::{CryptoReceiveBufferOf, CryptoSendBufferOf, StateSide},
    streams::{native_set::StreamSetPositions, send::StreamIntent},
    zero_rtt_rejection::driver::{EarlyPacketContentsLost, RejectPathEarlyData},
};

/// The disable_active_migration slot within version 1’s transport parameters.
#[doc(hidden)]
pub type DisableActiveMigrationIndex = sakuya_wire_v1::parameters::ParameterLocalIndexOf<
    Part,
    sakuya_wire_v1::transport_parameters::TransportParameterSpace,
    sakuya_wire_v1::transport_parameters::disable_active_migration::DisableActiveMigration,
>;
pub use super::component_declarations::*;
pub use crate::kind::{self, ConnectionPriority};
#[nitori_driver::reexport_declarations(HandleRequest)]
pub use crate::kind::{Connection, LinkPath, LogicalPath};
#[nitori_driver::reexport_declarations(Capability)]
pub use crate::v1::confirmation::{HandshakeConfirmation, HandshakePhase};
#[nitori_driver::reexport_declarations(Reaction)]
pub use crate::v1::connection_ids::driver::ConfigurePreferredAddress;
#[nitori_driver::reexport_declarations(Reaction)]
pub use crate::v1::operations::WakeLinkEntryPlanners;
#[nitori_driver::reexport_declarations(Reaction)]
pub use crate::v1::operations::{
    NotifyMigrationObservers, RefreshConnectionIdTimer, UpdateLinkPathExpiry, WakeHeldInputs,
    WakeValidation,
};
#[nitori_driver::reexport_declarations(CallKind)]
pub use crate::v1::operations::{WatchLinkCeilingWithNeeds, WatchLinkEndWithNeeds};
#[nitori_driver::reexport_declarations(Contribute)]
pub use crate::v1::parameters::{
    ResumePartParameters, WriteBasePartParameters, WritePartParameters,
};
pub use crate::v1::{MakerChoices, state_choices::StateMakerChoices};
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

pub use crate::v1::send::pending_driver::GatherDriverContent;
#[nitori_driver::reexport_declarations(Contribute)]
pub use crate::v1::send::writer_driver::FormalWriteV1Frames;
pub use crate::v1::send::writer_driver::{
    BaseFrameWriterBranch, ExtensionFrameWriterBranch, ExtensionWriterLoan,
};

#[nitori_driver::reexport_declarations(Capability)]
pub use crate::v1::advancing::HandshakeBatch;

#[nitori_driver::reexport_declarations(Capability)]
pub use crate::v1::path_availability::driver::AskNoViablePathAfterAbandon;

#[nitori_driver::reexport_declarations(Capability)]
pub use crate::v1::feedback::driver::ReturnSurvivingFeedback;
#[nitori_driver::reexport_declarations(Contribute)]
pub use crate::v1::feedback::driver::{ReturnEarlyFrameFeedback, ReturnFrameFeedback};

#[nitori_driver::reexport_declarations(Capability)]
pub use crate::v1::recovery::feedback_driver::{
    CombinedRetainedFeedback, NoAdditionalFeedback, ReturnLostFramesInPlace,
};

#[nitori_driver::reexport_declarations(Contribute)]
pub use crate::v1::send::pending_driver::GatherDriverContentWithNeeds;

#[nitori_driver::reexport_declarations(Contribute)]
pub use crate::v1::send_planning::unfulfilled_driver::ReturnV1EndedIntent;

#[nitori_driver::reexport_declarations(Reaction)]
pub use crate::v1::{
    ack::driver::ReportEarlyAcks,
    advancing::{cancel_driver::CancelHandshake, exporter_driver::ReleaseExporter},
    amplification::driver::{AddPendingPrepayment, RefreshCreditPtoWithNeeds},
    application_handles::connection::driver::UpdateHandleCloseReason,
    close::EndWithLastLinkPath,
    close_request::driver::KeepApplicationCloseWaker,
    connection_ids::{
        driver::CancelPendingPeerIds,
        initial_destination_driver::{RevokeInitialDestination, RevokeInitialDestinationWithPath},
        local_driver::{RefreshLocalConnectionIds, StartLocalConnectionIds},
        reset_token_driver::AddLinkPathToConnectionIds,
    },
    events::driver::{ReportCloseReason, ReportPreviousKeyDiscarded, ScheduleConnectionStart},
    idle::driver::{RefreshIdleInputs, RefreshIdleInputsOnRecoveryEnd, RefreshIdleTimeout},
    keys::{
        closing_driver::{
            ReconcileClosingKeys, ReconcileKeysOnLinkEnd, ReconcileKeysOnSendSideEnd,
        },
        driver::DiscardHandshakeWithNeeds,
        timer::UpdateKeyRetirement,
    },
    loss_detection::timer::RefreshLossTimer,
    migration::driver::NoteLinkPathStarted,
    path_availability::driver::RestorePathAvailability,
    path_validation::driver::{StartPathValidation, UpdateValidationTiming},
    preferred_address::driver::{
        ClosePreferredAddressProbe, EndPreferredAddressLink, EndPreferredAddressSending,
        LearnPeerIdsOnPathStart, LearnPreferredAddressIdWithNeeds, NotePreferredAddressEpoch,
        NotePreferredAddressSwitch, NotePreferredAddressValidation,
    },
    pto::driver::{
        ConfirmProbeTimeout, RefreshProbeTimeout, RefreshProbeTimeoutAfterRoleChange,
        StartProbeTimeoutWithNeeds,
    },
    recovery::{
        feedback_driver::{
            FillProbeDatagrams, ReturnEndedSendSideContents, ReturnEndingLinkPackets,
            ReturnEndingRecoveryPackets, ReturnPathContentsInPlace, ReturnTimedPacketLosses,
        },
        held_charges_driver::ReleaseEndingLinkCharges,
        pacing_driver::RefreshCongestionTimer,
        pmtu_driver::StartPmtuTimer,
        retirement_driver::{RemoveRejectedRecoveryPackets, RemoveRetiredRecoverySpace},
        timeout_driver::{HandleLossExpiry, HandleProbeExpiry, RefreshTimersFromPeer},
    },
    retention::{EndRetainedWithLastLinkPath, StartRetention},
    send_planning::{
        core_driver::{
            NotifyDatagramRoom, RefreshSendStrategyWithNeeds, StartSendStrategyWithNeeds,
            WakeLinkPlanner, WakeLinkPlanners, WakeOtherLinkPlanners,
        },
        link_path_driver::{
            NotifySendIntents, ObserveDescendantContentsWithNeeds, UpdatePlannerRole,
            UpdatePlannersOnBeforeDrainingEnd, UpdatePlannersOnOpenEnd,
            UpdatePlannersOnSendSideEnd,
        },
        unfulfilled_driver::ReturnUnfulfilledIntents,
    },
    spaces::{
        ack_driver::StartAckTimer,
        retirement_driver::{
            RemovePathSpace, RetireDiscardedHandshakeSpace, RetireDiscardedInitialSpace,
        },
    },
    streams::native_set::RefreshStreamSetFromPeer,
    zero_rtt_rejection::driver::{
        RejectEarlyDataOnPaths, RejectEarlyPacketRecords, ReturnEarlyPacketFrames,
    },
};

#[doc(hidden)]
pub use crate::v1::recovery::feedback_driver::assert_empty_retained_feedback_part;
pub use crate::v1::{
    component_events::LocalTransportParametersSent,
    recovery::feedback_driver::AdditionalRetainedFeedback,
    send_planning::unfulfilled_driver::{EndedIntentFeedback, ReturnEndedIntents},
    zero_rtt_rejection::driver::EarlyPacketFeedback,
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

/// The fixture supplies and sends packets explicitly.
#[doc(hidden)]
#[cfg(feature = "test-util")]
pub struct ManualPathCalls;

// The calls are named once and reused by each formal layout's part declaration.
macro_rules! with_declared_v1_calls {
    ($declare:ident [$mode:ty] $(handshake $handshake:ident)? $(paths [$receiver:ident, $sender:ident])?) => {
        $declare! {
            mode [$mode];
            calls [
                $(kind::Open<T, P>: [$handshake],)?
                $(
                    kind::LogicalPath<T, P>: [
                        ReceiveLogicalPathWithNeeds<T, P, BasePartIndex, BasePartIndex, $receiver>,
                    ],
                    kind::LinkPath<T, P>: [
                        SendLinkPathWithNeeds<T, P, SentStateOf<T, P>, BasePartIndex, $sender>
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
    P: ProtocolList
        + LogicalPathKeys
        + BaseConnectionStart<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + FeedbackSummariesOf
        + StreamResetsOf
        + StreamSetPositions
        + SendIntentsOf<SendIntents: sakuya_wire::parts::Alternative<SendIntents, BasePartIndex>>
        + 'static,
    VersionOf<P>: VersionProtection<<T as StateMakerChoices>::Crypto>,
    OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>:
        OneRttProtection<<T as StateMakerChoices>::Crypto, VersionOf<P>, PathKey<P>>,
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
        Contribution<LocalParameterWriters, WriteBasePartParameters>,
        Contribution<LocalParameterResumers, ResumePartParameters<Part, ResumedParametersPolicyOf<T>>>,
        Contribution<DriverContents, GatherDriverContentWithNeeds<T, P, BasePartIndex, Own, Tokens>>,
        Contribution<FrameWriters, FormalWriteV1Frames<T, P, Own, Tokens>>,
        Contribution<FrameFeedback, ReturnFrameFeedback<T, P, Q, Own, Tokens>>,
        Contribution<EndedIntentFeedback, ReturnV1EndedIntent<T, P>>,
        Contribution<EarlyFrameFeedback, ReturnEarlyFrameFeedback<T, P, Q, Own, Tokens>>,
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
        kind::PathEntry<T, P>: [PathEntryKey<P>],
        kind::SendSide<T, P>: [
            PathDestinationConnectionIdsOf<T>,
            ConnectionIdTimer<InstantOf<T>>,
            ConnectionMigrationOf<T>,
            ActiveLinkPath<LinkIdOf<T>>,
        ],
        kind::LogicalPath<T, P>: [
            LogicalPathInput<<T as ConnectionChoices>::Link, <T as MakerChoices>::Receiver, VersionOf<P>>,
            PathLocalConnectionIdsOf<T>,
            KeyPhaseNumbers,
            PacketNumbers,
            PathReceiveJournals<InstantOf<T>>,
            PathAckObligationsOf<T>,
            PathSendJournalsOf<T, P>,
            PathResetSignal<<T as StateMakerChoices>::ResetTokenRegistry>,
            PacketNumberSpaceRetirement,
            ZeroRttRejection,
        ],
        kind::Retention<T, P>: [RetentionDeadline<InstantOf<T>>],
        kind::LinkPath<T, P>: [
            LinkPathExpiry<InstantOf<T>>,
            PendingProbePings,
            PendingPathResponse,
            PendingPmtuProbe,
            LocalConnectionIdUsedByPeer,
            LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>,
            LinkPathMigrationOf<T>,
            PendingPrepayment,
            ClosePacket,
            DriverLinkPathPlannerOf<T, P>,
        ],
        kind::PathValidation<T, P>: [
            PathValidationOf<T>,
        ],
    ];
    constructors [
        kind::Connection<T, P>: [
            One<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
            One<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
            One<EarlyKeys>,
            One<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>, OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>>>,
            One<AeadUsage>,One<QuicBitState<P>>,
            One<InitialDestinationRegistration<LocalConnectionIdRegistrationOf<T>>>,
            One<LocalHandshakeConnectionId>,
            One<PeerHandshakeConnectionId>,
            One<RecoveryThresholds>,
            One<RecoveryPeerLimits>,
            One<CloseReasonRecord<CloseCauseOf<T, P>>>,
            One<ConnectionHandleStateOf<T, P>>,
            One<ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<T>>>,
            One<ApplicationCloseRequest>,
            One<DatagramAcceptance>,
            One<MigrationObservers<T, P>>,
            One<Own>,
            One<Tokens>,
            One<ConnectionEventSink<EventsOf<T, P>>>,

        ],
        kind::BeforeDraining<T, P>: [
            Group<BuildSendStrategy<T, P>> => [SendStrategyCore<SendStrategyOf<T, P>>, SendStrategyPublisher<PublisherOf<T, P>>],
            One<LinkPathSendingLimits>,
        ],
        kind::Open<T, P>: [
            One<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
            One<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
            One<LocalTransportParameters<Part>>,
            One<PeerTransportParameters<TransportParameterSlots<P>>>,
            One<AntiAmplificationFactor>,
            One<PathReceiveSettings>,
            One<ConnectionResetTokenRegistry<<T as StateMakerChoices>::ResetTokenRegistry>>,
            One<ConnectionIdFactoryStateOf<T, P>>,
            One<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
            One<LogicalPathAdmissions<P>>,
            One<HandshakeCancellation>,
            One<AckRangeLimit>,
            One<IdleTimeout<InstantOf<T>>>,
            One<PathAvailabilityOf<T, P>>,
            One<ConnectionExporter<ExporterOf<T>>>,
            One<CryptoSender<CryptoSendBufferOf<T>>>,
            One<CryptoReceiver<CryptoReceiveBufferOf<T>>>,
            One<StreamSetConfig<StreamSetConfigOf<T>>>,
        ],
        kind::Handshake<T, P>: [
            One<FirstLocalConnectionId>,
            One<InitialDestinationConnectionIds>,
            One<HandshakeNotice>,
            One<PartResumedParametersPolicy<Part, ResumedParametersPolicyOf<T>>>,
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
            NodeStarted<kind::Connection<T, P>> => KeepApplicationCloseWaker<T, P>,
            NodeEnding<kind::Recovery<T, P>> => ReturnEndingRecoveryPackets<T, P, Q, Own, Tokens, Extra>,
            NodeEnding<kind::LinkPath<T, P>> => ReturnEndingLinkPackets<T, P, Q, Own, Tokens, Extra>,
            NodeEnding<kind::LinkPath<T, P>> => ReleaseEndingLinkCharges<T, P, SentStateOf<T, P>>,
            NodeEnding<kind::LinkPath<T, P>> => kind::ReleaseLinkEntry<T, P>,
            NodeEnding<kind::LinkPath<T, P>> => EndWithLastLinkPath<T, P>,
            NodeEnding<kind::LinkPath<T, P>> => EndRetainedWithLastLinkPath<T, P>,
            NodeEnding<kind::LinkPath<T, P>> => WakeLinkPlanners<T, P, NodeEnding<kind::LinkPath<T, P>>, DatagramAcceptance>,
            ActiveLinkPathChanged => WakeLinkPlanners<T, P, ActiveLinkPathChanged, DatagramAcceptance>,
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
            CloseReasonWritten => CancelPendingPeerIds<T, P>,
            CloseReasonWritten => ReleaseExporter<ExporterOf<T>>,
            CloseReasonWritten => ReportCloseReason<T, P>,
            CloseReasonWritten => ReconcileClosingKeys<T, P, CloseReasonWritten, EarlyKeys>,
            NodeEnding<kind::Open<T, P>> => ReconcileClosingKeys<T, P, NodeEnding<kind::Open<T, P>>, EarlyKeys>,
            NodeEnding<kind::BeforeDraining<T, P>> => ReconcileClosingKeys<T, P, NodeEnding<kind::BeforeDraining<T, P>>, EarlyKeys>,
            NodeEnding<kind::Open<T, P>> => UpdatePlannersOnOpenEnd<T, P>,
            NodeEnding<kind::BeforeDraining<T, P>> => UpdatePlannersOnBeforeDrainingEnd<T, P>,
            ClosePacketChanged => ReconcileClosingKeys<T, P, ClosePacketChanged, EarlyKeys>,
            NodeEnding<kind::LinkPath<T, P>> => ReconcileKeysOnLinkEnd<T, P, EarlyKeys>,
            NodeEnding<kind::SendSide<T, P>> => ReconcileKeysOnSendSideEnd<T, P, EarlyKeys>,
            NodeEnding<kind::SendSide<T, P>> => UpdatePlannersOnSendSideEnd<T, P>,
            NodeEnding<kind::SendSide<T, P>> => ReturnEndedSendSideContents<T, P>,
            ZeroRttRejected => RejectEarlyDataOnPaths<P>,
            ZeroRttRejected => RefreshLocalConnectionIds<T, P, ZeroRttRejected>,
            CryptoOutputChanged => ObserveDescendantContentsWithNeeds<T, P, Q, Gather>,
            HandshakeDonePendingChanged => WakeLinkPlanners<T, P, HandshakeDonePendingChanged, DatagramAcceptance>,
            NewTokenPendingChanged => WakeLinkPlanners<T, P, NewTokenPendingChanged, DatagramAcceptance>,
            SendKeysChanged => RefreshSendStrategyWithNeeds<T, P, SendKeysChanged, EarlyKeys>,
            HandshakeConfirmed => DiscardHandshakeWithNeeds<T, P>,
            HandshakeConfirmed => ConfirmProbeTimeout<T, P>,
            HandshakeConfirmed => RefreshLocalConnectionIds<T, P, HandshakeConfirmed>,
            HandshakeConfirmed => RefreshSendStrategyWithNeeds<T, P, HandshakeConfirmed, EarlyKeys>,
            HandshakeConfirmed => WakeLinkPlanners<T, P, HandshakeConfirmed, DatagramAcceptance>,
            HandshakeConfirmed => NotifyMigrationObservers<T, P>,
            CloseReasonWritten => ClosePreferredAddressProbe<T, P>,
            NodeEnding<kind::LinkPath<T, P>> => EndPreferredAddressLink<T, P>,
            NodeEnding<kind::SendSide<T, P>> => EndPreferredAddressSending<T, P>,
            KeysDiscarded<Initial> => RetireDiscardedInitialSpace<T, P>,
            KeysDiscarded<Handshake> => RetireDiscardedHandshakeSpace<T, P>,
            KeysDiscarded<Initial> => RevokeInitialDestination<T, P, KeysDiscarded<Initial>, EarlyKeys>,
            KeysDiscarded<ZeroRtt> => RevokeInitialDestination<T, P, KeysDiscarded<ZeroRtt>, EarlyKeys>,
            NodeEnding<kind::LogicalPath<T, P>> => RevokeInitialDestinationWithPath<T, P>,
            KeysInstalled<Initial> => WakeHeldInputs<T, KeysInstalled<Initial>, P>,
            KeysInstalled<Handshake> => WakeHeldInputs<T, KeysInstalled<Handshake>, P>,
            KeysInstalled<ZeroRtt> => WakeHeldInputs<T, KeysInstalled<ZeroRtt>, P>,
            KeysInstalled<OneRtt> => WakeHeldInputs<T, KeysInstalled<OneRtt>, P>,
            KeysDiscarded<Initial> => WakeHeldInputs<T, KeysDiscarded<Initial>, P>,
            KeysDiscarded<Handshake> => WakeHeldInputs<T, KeysDiscarded<Handshake>, P>,
            KeysDiscarded<ZeroRtt> => WakeHeldInputs<T, KeysDiscarded<ZeroRtt>, P>,
            KeysDiscarded<OneRtt> => WakeHeldInputs<T, KeysDiscarded<OneRtt>, P>,
            PeerTransportParametersKnown => LearnPreferredAddressIdWithNeeds<T, P>,
            PeerTransportParametersKnown => RefreshLocalConnectionIds<T, P, PeerTransportParametersKnown>,
            PeerTransportParametersKnown => RefreshTimersFromPeer<T, P>,
            PeerTransportParametersKnown => NotifyDatagramRoom<T, P>,
            PeerTransportParametersKnown => WakeLinkPlanners<T, P, PeerTransportParametersKnown, DatagramAcceptance>,
            PeerTransportParametersKnown => RefreshStreamSetFromPeer<T, P, Q>,
            SendIntentsChanged => NotifySendIntents<T, P>,
            CloseReasonWritten => RefreshSendStrategyWithNeeds<T, P, CloseReasonWritten, EarlyKeys>,
        ],
        kind::BeforeDraining<T, P>: [
            NodeStarted<kind::BeforeDraining<T, P>> => StartSendStrategyWithNeeds<T, P, EarlyKeys>,
            SendIntentsUnfulfilled<T, P> => ReturnUnfulfilledIntents<T, P, IntentFeedback>,
        ],
        kind::Handshake<T, P>: [
            NodeStarted<kind::Handshake<T, P>> => ConfigurePreferredAddress<T, P>,
        ],
        kind::LinkEntry<T, P>: [
            AmplificationCreditChanged => RefreshCreditPtoWithNeeds<T, P>,
            AmplificationCreditChanged => WakeLinkEntryPlanners<T, P>,
            LinkCeilingChanged => NotifyDatagramRoom<T, P>,
            LinkCeilingChanged => WakeLinkEntryPlanners<T, P>,
        ],
        kind::PathEntry<T, P>: [
            ConnectionIdDeadlinesChanged => RefreshConnectionIdTimer<T, P, ConnectionIdDeadlinesChanged, Q>,
            DestinationConnectionIdsChanged => NotifyDatagramRoom<T, P>,
            DestinationConnectionIdsChanged => WakeLinkPlanners<T, P, DestinationConnectionIdsChanged, PathEntryKey<P>>,
        ],
        kind::SendSide<T, P>: [
            NodeStarted<kind::SendSide<T, P>> => RefreshConnectionIdTimer<T, P, NodeStarted<kind::SendSide<T, P>>, Q>,
        ],
        kind::LogicalPath<T, P>: [
            NodeStarted<kind::LogicalPath<T, P>> => StartAckTimer<T>,
            NodeStarted<kind::LogicalPath<T, P>> => StartLocalConnectionIds<T, P>,
            NodeStarted<kind::LogicalPath<T, P>> => LearnPeerIdsOnPathStart<T, P>,
            ActiveLinkPathChanged => RefreshProbeTimeoutAfterRoleChange<T>,
            AckPendingChanged => WakeLinkPlanners<T, P, AckPendingChanged, PacketNumbers>,
            LocalConnectionIdsChanged => WakeLinkPlanners<T, P, LocalConnectionIdsChanged, PacketNumbers>,
            EarlyAcksReady => ReportEarlyAcks<T, P, Ack>,
            EarlyPacketContentsLost<T, P> => ReturnEarlyPacketFrames<T, P, EarlyFeedback>,
            ReturnPathContents => ReturnPathContentsInPlace<T, P, Q, Own, Tokens, Extra>,
            RetirePathSpace => RemovePathSpace<T, P, Q>,
            RejectPathEarlyData => RejectEarlyPacketRecords<T, P>,
        ],
        kind::Retention<T, P>: [
            NodeStarted<kind::Retention<T, P>> => StartRetention<T, P, Q>,
        ],
        kind::LinkPath<T, P>: [
            NodeStarted<kind::LinkPath<T, P>> => UpdateLinkPathExpiry<T, NodeStarted<kind::LinkPath<T, P>>, Q>,
            LinkPathExpiryChanged => UpdateLinkPathExpiry<T, LinkPathExpiryChanged, Q>,
            ActiveLinkPathChanged => UpdatePlannerRole<T, P, Q>,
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
            NodeStarted<kind::LinkPath<T, P>> => NotePreferredAddressEpoch<T, P>,
            ActiveLinkPathChanged => NotePreferredAddressSwitch<T, P>,
            ValidationOutcomeReached => NotePreferredAddressValidation<T, P>,
            NodeStarted<kind::LinkPath<T, P>> => AddPendingPrepayment<T, P>,
            NodeStarted<kind::LinkPath<T, P>> => RestorePathAvailability<T, P, NodeStarted<kind::LinkPath<T, P>>>,
            NodeStarted<kind::LinkPath<T, P>> => StartPathValidation<T, P>,
            NodeStarted<kind::PathValidation<T, P>> => WakeLinkPlanner<T, P>,
            ActiveLinkPathChanged => RestorePathAvailability<T, P, ActiveLinkPathChanged>,
            ValidationTimingChanged => UpdateValidationTiming<T, P, Q>,
            PathValidationConcluded => WakeValidation<T, P>,
        ],
        kind::Recovery<T, P>: [
            NodeStarted<kind::Recovery<T, P>> => StartProbeTimeoutWithNeeds<T, P, Q, <T as ConnectionChoices>::Link>,
            NodeStarted<kind::Recovery<T, P>> => StartPmtuTimer<T, P, NodeStarted<kind::Recovery<T, P>>>,
            NodeStarted<kind::Recovery<T, P>> => RefreshCongestionTimer<T, P, NodeStarted<kind::Recovery<T, P>>, Q>,
            CongestionDeadlineChanged => RefreshCongestionTimer<T, P, CongestionDeadlineChanged, Q>,
            CongestionChanged => WakeLinkPlanner<T, P>,
            PmtuDeadlineChanged => StartPmtuTimer<T, P, PmtuDeadlineChanged>,
            PmtuConcluded => NotifyDatagramRoom<T, P>,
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

with_declared_v1_calls!(declare_v1_part [()] paths [R, S]);

/// Servers receive and send on each path without initiating preferred address migration.
#[doc(hidden)]
pub mod server_calls {
    use super::*;

    pub use super::DriverPart;

    pub struct ServerCalls;

    with_declared_v1_calls!(declare_v1_part [ServerCalls] paths [R, S]);
}

/// The v1 part with fixture-controlled paths.
#[doc(hidden)]
#[cfg(feature = "test-util")]
pub mod manual_path_calls {
    use super::*;

    pub use super::DriverPart;

    with_declared_v1_calls!(declare_v1_part[ManualPathCalls]);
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
#[nitori_driver::reexport_declarations(Contribute)]
pub use crate::v1::dispatch::frames_driver::ReceiveFrames;
pub use crate::v1::{
    ack::driver::DeclaredAck,
    dispatch::frames_driver::ReceiveAck,
    input::driver::{DeclaredMigration, DeclaredReceive},
    sending::send_path::{
        DeclaredSendPathLoan, SendExtraWriter, V1DriverContentLoan, V1FrameWriteLoan,
    },
};
#[nitori_driver::reexport_declarations(Capability)]
pub use crate::v1::{
    ack::{
        driver::V1AckCapability,
        recovery_driver::{SettleAckRecovery, SettleAckSizes},
    },
    close::roles_driver::CloseFromAnyNode,
    dispatch::frames_driver::{ReceiveCryptoFrame, ReceiveValidationFrame},
    input::driver::{
        ReceiveEarlyRetirement, ReceiveRetryRecovery, V1ReceiveCapability, V1ReceiveMigration,
    },
    sending::send_path::V1SendPathCapability,
};
#[nitori_driver::reexport_declarations(CallKind)]
pub use crate::v1::{
    input::driver::ReceiveLogicalPathWithNeeds, sending::send_path::SendLinkPathWithNeeds,
};
pub use nitori_hetero::position::In;
