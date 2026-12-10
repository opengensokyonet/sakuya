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
    role::LinkPathRoleChanged,
    send_strategy::{SendIntentsOf, SendStrategyTypes},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    start::{ConnectionStartOf, PartStarts},
};

pub use crate::v1::{
    Choices, CloseCauseOf, DriverConnectionArgs, EventsOf, ImmediateClosePolicyOf, Part,
    SendParametersOf, Side, StreamSetConfigOf, StreamSetFamilyOf,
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
        DestinationConnectionIdConfigOf, ResetTokenRegistrarOf, timer::ConnectionIdDeadlinesChanged,
    },
    feedback::driver::EarlyFrameFeedback,
    idle::driver::IdleDeadlineChanged,
    keys::timer::OneRttGenerationChanged,
    loss_detection::timer::LossTimeChanged,
    parameters::{LocalParameterResumers, LocalParameterWriters, PartSlots},
    path_validation::driver::ValidationTimingChanged,
    pto::driver::{ProbeTimeoutExpired, ProbeTimeoutInputsChanged},
    recovery::{
        CongestionPartOf, LossStateOf, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf, SentStateOf,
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

pub use super::calls::{DisableActiveMigrationIndex, HandshakeCall};
pub use super::component_declarations::*;
pub use crate::kind::{self, ConnectionPriority};
#[nitori_driver::reexport_declarations(HandleRequest)]
pub use crate::kind::{Connection, LinkPath, LogicalPath};
#[nitori_driver::reexport_declarations(Reaction)]
pub use crate::v1::connection_ids::driver::ConfigurePreferredAddress;
#[nitori_driver::reexport_declarations(Reaction)]
pub use crate::v1::operations::WakeLinkEntryPlanners;
#[nitori_driver::reexport_declarations(CallKind)]
pub use crate::v1::operations::{
    PreferredAddressMigrationWithNeeds, WatchLinkCeilingWithNeeds, WatchLinkEndWithNeeds,
};
#[nitori_driver::reexport_declarations(Reaction)]
pub use crate::v1::operations::{
    RefreshConnectionIdTimer, UpdateLinkPathExpiry, WakeHeldInputs, WakePreferredAddressMigration,
    WakeValidation,
};
#[nitori_driver::reexport_declarations(Contribute)]
pub use crate::v1::parameters::{ResumePartParameters, WritePartParameters};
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
pub use crate::v1::send::writer_driver::{ExtensionFrameWriterBranch, ExtensionWriterLoan};

#[nitori_driver::reexport_declarations(Capability)]
pub use crate::v1::advancing::HandshakeBatch;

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
    advancing::{cancel_driver::CancelHandshake, exporter_driver::ReleaseExporter},
    amplification::driver::RefreshCreditPtoWithNeeds,
    application_handles::connection::driver::UpdateHandleCloseReason,
    close::EndWithLastLinkPath,
    connection_ids::{
        local_driver::{RefreshLocalConnectionIds, StartLocalConnectionIds},
        reset_token_driver::AddLinkPathToConnectionIds,
    },
    events::driver::{ReportCloseReason, ReportPreviousKeyDiscarded, ScheduleConnectionStart},
    idle::driver::{RefreshIdleInputs, RefreshIdleInputsOnRecoveryEnd, RefreshIdleTimeout},
    keys::{
        closing_driver::{ReconcileClosingKeys, ReconcileKeysOnLinkEnd},
        driver::DiscardHandshakeWithNeeds,
        timer::UpdateKeyRetirement,
    },
    loss_detection::timer::RefreshLossTimer,
    migration::driver::NoteLinkPathStarted,
    path_validation::driver::UpdateValidationTiming,
    preferred_address::driver::{
        AwaitPreferredAddressValidation, LearnPeerIdsOnPathStart, LearnPreferredAddressIdWithNeeds,
    },
    pto::driver::{
        RefreshProbeTimeout, RefreshProbeTimeoutAfterRoleChange, StartProbeTimeoutWithNeeds,
    },
    recovery::{
        feedback_driver::{FillProbeDatagrams, ReturnEndingLinkPackets, ReturnTimedPacketLosses},
        pacing_driver::RefreshCongestionTimer,
        pmtu_driver::StartPmtuTimer,
        retirement_driver::{RemoveRejectedRecoveryPackets, RemoveRetiredRecoverySpace},
        timeout_driver::{HandleLossExpiry, HandleProbeExpiry, RefreshTimersFromPeer},
    },
    send_planning::{
        core_driver::{
            RefreshSendStrategyWithNeeds, StartSendStrategyWithNeeds, WakeLinkPlanner,
            WakeLinkPlanners, WakeOtherLinkPlanners,
        },
        link_path_driver::{
            NotifySendIntents, ObserveDescendantContentsWithNeeds, UpdatePlannerRole,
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
    close::roles_driver::CloseConnection,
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
