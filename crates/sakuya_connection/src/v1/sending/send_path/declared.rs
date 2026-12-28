//! Declare and consume the independently borrowed phases of the native link sender.

use crate::kind::PathEntryKey;
use crate::v1::connection_ids::PathLocalConnectionIdsOf;
use core::marker::PhantomData;

use crate::protocol::{InitialKeysOf, OneRttKeyOf, ProtocolList, StreamResetsOf, VersionOf};
use nitori_driver::{
    call::Composition,
    capability::Capability,
    need::{
        At, Cap, Clock, Defer, EachChild, Fire, Mut, OwnAddress, OwnKey, Pos, Ref, SequentialNeeds,
        Under, View, WakerOf,
    },
    nitori_hetero::{List, sum::Alternative},
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::factory::LendCongestion;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    frame_source::driver::FrameWritePlans,
    kind::{self, ConnectionPriority},
    part::BasePartIndex,
    role::{ActiveLinkPath, driver::LinkPathExpiry},
    send_strategy::SendStrategyTypes,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, ImmediateClosePolicyOf, SendParametersOf, Side,
        StreamSetFamilyOf,
        ack::driver::EarlyAcksReady,
        advancing::cancel_driver::HandshakeCancellation,
        aead_usage::AeadUsage,
        amplification::AntiAmplification,
        application_handles::connection::ConnectionHandleStateOf,
        close::CloseReasonRecord,
        close::roles_driver::CloseFromAnyNode,
        close_packet::{ClosePacket, ConnectionImmediateClosePolicy},
        close_request::DatagramAcceptance,
        component_events::{
            AmplificationCreditChanged, ClosePacketChanged, CongestionChanged, CryptoOutputChanged,
            DestinationConnectionIdsChanged, HandshakeDonePendingChanged, KeysDiscarded,
            LocalConnectionIdsChanged, NewTokenPendingChanged, PathChallengePendingChanged,
            PathResponsePendingChanged, PmtuConcluded, SendIntentsChanged, SharedSendInputsChanged,
            level::Initial,
        },
        confirmation::HandshakePhase,
        connection_ids::{
            LinkPathResetTokenRegistrar, LocalHandshakeConnectionId,
            PathDestinationConnectionIdsOf, ResetTokenRegistrarOf,
            timer::ConnectionIdDeadlinesChanged,
        },
        crypto::send::CryptoSender,
        ecn::LinkPathEcnState,
        events::ConnectionEventSink,
        feedback::FeedbackSummary,
        idle::{IdleTimeout, driver::IdleDeadlineChanged},
        key_phase::KeyPhaseNumbers,
        keys::{
            HandshakeKeys, InitialKeySlot, OneRttKeys, OneRttProtection, PacketProtectionBackend,
            timer::OneRttGenerationChanged,
        },
        link::{LinkClone, LinkFacts},
        loss_detection::driver::RecoveryLossDetection,
        migration::rules::ConnectionMigrationOf,
        path_availability::driver::PathAvailabilityOf,
        path_response::PendingPathResponse,
        path_validation::{PathValidationOf, driver::ValidationTimingChanged},
        pmtu_probe::PendingPmtuProbe,
        pto::{
            ProbeTimeout,
            driver::{ProbeTimeoutInputsChanged, RecoveryThresholds},
        },
        recovery::{
            CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
            driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
            feedback_driver::{AdditionalRetainedFeedback, ReturnLostFramesInPlace},
            pacing_driver::CongestionDeadlineChanged,
            pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
            timeout_driver::RecoveryPeerLimits,
        },
        send::{
            PendingProbePings, SendTypes, V1FrameWriterLoan,
            pending_driver::{DriverContentPlans, GatherV1Content},
        },
        send_planning::{
            ComponentPublishing, DriverLinkPathPlannerOf, HostSendStrategyTypes, PublisherOf,
            SendStrategyCore, SendStrategyOf, SendStrategyPublisher, StrategyPublisherFor,
            core_driver::SendKeysChanged,
        },
        sending::LinkPathSendingLimits,
        spaces::{
            ack_driver::PathAckObligationsOf, driver::PacketNumbers,
            receive_journals_driver::PathReceiveJournals, send_journals_driver::PathSendJournalsOf,
        },
        state_choices::{CryptoSendBufferOf, StateMakerChoices, StateSide},
        streams::{
            StreamsOf,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
        zero_rtt_rejection::ZeroRttRejection,
    },
};

mod closing;
mod extra_writer;
mod link_sender;
mod paths;
mod phases;

pub use crate::v1::send::writer_driver::BaseFrameWriterBranch;
pub use extra_writer::{ExtraMembers, ExtractSendExtraWriter, SendExtraWriter};

/// Bridges a composition's `DriverContentPlans::Loan<'_>` from v1's concrete gather view.
#[doc(hidden)]
pub trait V1DriverContentLoan<T: Choices, P: LogicalPathKeys + 'static>:
    DriverContentPlans<<SendTypes<T, P> as SendStrategyTypes>::SendIntents>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    fn into_content_loan<'a>(contents: GatherV1Content<'a, T, P>) -> Self::Loan<'a>;
}

/// Bridges a composition's `FrameWritePlans::Loan<'_>` from v1's frame writer loan.
#[doc(hidden)]
pub trait V1FrameWriteLoan<T: Choices, P, Extra: SendExtraWriter>: FrameWritePlans<P>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static
        + crate::v1::streams::control::Control<
            crate::v1::CloseCauseOf<T, P>,
            SendTypes<T, P>,
            crate::protocol::StreamResetsOfParts<P>,
            crate::v1::streams::PlacementOf<T>,
            SendParameters = SendParametersOf<T>,
        >,
{
    fn into_write_loan<'a>(writer: V1FrameWriterLoan<'a, T, P, Extra::Loan<'a>>) -> Self::Loan<'a>;

    fn clear_writer_repeats(loan: &mut Self::Loan<'_>);
}

/// Reborrows every phase of a v1 link path's send batch.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker names the components and choices of the declared loan"
)]
pub struct V1SendPathCapability<T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>(
    PhantomData<fn() -> (T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls)>,
);

/// The lent short-loan state for one v1 link path's sending batch.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the loan retains the complete send-path phase sequence"
)]
pub struct DeclaredSendPathLoan<'t, I: Pos, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>
where
    T: Choices<Clock: 'static>,
    T::Side: Side<Own = Own>
        + StateSide<
            NewTokens = Tokens,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
        >,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FeedbackSummariesOf
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
        Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    Q: Composition<Clock = <T as ConnectionChoices>::Clock, Priority = ConnectionPriority>,
    Own: 'static,
    Tokens: 'static,
    Early: 'static,
    Retained: AdditionalRetainedFeedback<T, P>,
    Extra: SendExtraWriter,
    S: 'static,
    Ls: Clone + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    DriverLinkPathPlannerOf<T, P>: 'static,
    PublisherOf<T, P>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, P>: 'static + crate::v1::streams::control::Control<
    crate::v1::CloseCauseOf<T,P>,SendTypes<T,P>,crate::protocol::StreamResetsOfParts<P>,
    crate::v1::streams::PlacementOf<T>,SendParameters=SendParametersOf<T>>,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    steps: View<
        't,
        <V1SendPathCapability<T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls> as Capability>::Needs,
        I,
    >,
}

crate::v1::input::driver::__v1_branch_tree! {
    cap [V1SendPathCapability<T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>]
        [T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls];
    loan [pub(self)] DeclaredSendPathLoan [T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls];
    where [
        T: Choices<Clock: 'static>,
        T::Side: Side<Own = Own>
            + StateSide<
                NewTokens = Tokens,
                OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
            >,
        P: ProtocolList
            + LogicalPathKeys
            + PartStarts<T, P>
            + FeedbackSummariesOf
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions
            + 'static,
        VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
        OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
        <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
            Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
        FeedbackSummaryOf<T, P>: 'static,
        EventsOf<T, P>: 'static,
        Q: Composition<Clock = <T as ConnectionChoices>::Clock, Priority = ConnectionPriority>,
        Own: 'static,
        Tokens: 'static,
        Early: 'static,
        Retained: AdditionalRetainedFeedback<T, P>,
        Extra: SendExtraWriter,
        S: 'static,
        Ls: Clone + 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        SendStrategyOf<T, P>: 'static,
        DriverLinkPathPlannerOf<T, P>: 'static,
        PublisherOf<T, P>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
        StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, P>: 'static + crate::v1::streams::control::Control<
    crate::v1::CloseCauseOf<T,P>,SendTypes<T,P>,crate::protocol::StreamResetsOfParts<P>,
    crate::v1::streams::PlacementOf<T>,SendParameters=SendParametersOf<T>>,
        RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
                InstantOf<T>,
                OthersOf<'a, T, P>,
                Part = CongestionPartOf<T, P>,
                SentState = S,
                LossState = Ls,
            >,
    ];
    branches {
        handover_fields => [SequentialNeeds<List![
            Ref<PathSendJournalsOf<T, P>>,
            List![
                Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
                Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
                Under<DatagramAcceptance, Ref<LinkClone<<T as ConnectionChoices>::Link>>>,
                Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
                OwnKey<LinkIdOf<T>>,
            ],
            List![
                Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
                Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
                Ref<Early>,
                Ref<
                    OneRttKeys<
                        <T as StateMakerChoices>::Crypto,
                        InstantOf<T>,
                        VersionOf<P>,
                        OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
                    >,
                >,
            ],
            Clock<<T as ConnectionChoices>::Clock>,
            Mut<DatagramAcceptance>,
        ]>];
        read_limits => [Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>];
        read_state => [List![
            Ref<PathSendJournalsOf<T, P>>,
            OwnKey<LinkIdOf<T>>,
            Ref<LinkPathExpiry<InstantOf<T>>>,
            Under<PendingProbePings, Ref<RecoveryRtt<RttOf<T, P>>>>,
            Under<DatagramAcceptance, List![
                Ref<HandshakeCancellation>,
                Ref<PathAvailabilityOf<T, P>>,
            ]>,
            Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
            Clock<<T as ConnectionChoices>::Clock>,
            // Whether the path still has its send side, and its active link.
            Under<PathEntryKey<P>, List![
                Ref<PathDestinationConnectionIdsOf<T>>,
                Ref<ActiveLinkPath<LinkIdOf<T>>>,
            ]>,
        ]];
        close => [Cap<CloseFromAnyNode<T, P>>];
        seal_facts => [List![
            Under<KeyPhaseNumbers, Ref<ClosePacket>>,
            Under<DatagramAcceptance, List![
                Ref<LinkClone<<T as ConnectionChoices>::Link>>, Ref<LinkFacts>, Ref<AntiAmplification>,
            ]>,
            Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
            Under<PathEntryKey<P>, List![
                Ref<PathDestinationConnectionIdsOf<T>>,
                Ref<ActiveLinkPath<LinkIdOf<T>>>,
            ]>,
            Ref<RecoveryPeerLimits>,
            OwnKey<LinkIdOf<T>>,
            Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
            Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
            Ref<LinkPathExpiry<InstantOf<T>>>,
            Under<PendingProbePings, Ref<RecoveryRtt<RttOf<T, P>>>>,
        ]];
        seal_keys => [List![
            At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
            Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
            Ref<Early>,
            Ref<
                OneRttKeys<
                    <T as StateMakerChoices>::Crypto,
                    InstantOf<T>,
                    VersionOf<P>,
                    OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
                >,
            >,
            Ref<PathSendJournalsOf<T, P>>, Ref<PacketNumbers>, Cap<HandshakePhase>,
            Ref<Own>, Ref<LocalHandshakeConnectionId>, Ref<ConnectionHandleStateOf<T, P>>,
            Mut<ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<T>>>, Mut<AeadUsage>,Mut<QuicBitState<P>>,
        ]];
        reports => [Mut<ConnectionEventSink<EventsOf<T, P>>>];
        seal_store => [List![
            Mut<ClosePacket>, Under<PathEntryKey<P>, Mut<PathDestinationConnectionIdsOf<T>>>,
            Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>>,
        ]];
        close_packet_changed => [Fire<ClosePacketChanged>];
        close_copies_fields => [List![
            Under<DatagramAcceptance, List![Mut<SendStrategyCore<SendStrategyOf<T, P>>>, Mut<SendStrategyPublisher<PublisherOf<T, P>>>]>,
            Mut<DriverLinkPathPlannerOf<T, P>>,
            Ref<ClosePacket>, OwnKey<LinkIdOf<T>>,
            Under<DatagramAcceptance, List![Ref<LinkFacts>, Mut<AntiAmplification>]>,
        ]];
        prepare_key => [SequentialNeeds<List![
            List![
                Mut<
                    OneRttKeys<
                        <T as StateMakerChoices>::Crypto,
                        InstantOf<T>,
                        VersionOf<P>,
                        OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
                    >,
                >,
                Mut<AeadUsage>, Mut<KeyPhaseNumbers>, Ref<PathSendJournalsOf<T, P>>,
                Cap<HandshakePhase>, Ref<RecoveryThresholds>, Ref<RecoveryPeerLimits>,
                Under<DatagramAcceptance, Ref<RecoveryRtt<RttOf<T, P>>>>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Fire<OneRttGenerationChanged>,
        ]>];
        read_datagram_facts => [List![
            OwnKey<LinkIdOf<T>>, Ref<RecoveryPeerLimits>,
            Cap<HandshakePhase>,
            Under<DatagramAcceptance, List![
                Ref<LinkClone<<T as ConnectionChoices>::Link>>, Ref<LinkFacts>, Ref<AntiAmplification>,
            ]>,
        ]];
        read_viability => [SequentialNeeds<List![
            List![
                // The link paths, with their validations and recovery layers,
                // and the send sides: the routes part below the path entries
                // once, as the walk allows.
                Under<DatagramAcceptance, List![
                    Ref<LinkPathExpiry<InstantOf<T>>>,
                    Under<PendingProbePings, Ref<PathValidationOf<T>>>,
                    Under<PendingProbePings, List![
                        Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>, Ref<RecoveryRtt<RttOf<T, P>>>,
                    ]>,
                ]>,
                Under<DatagramAcceptance, List![
                    Ref<ConnectionMigrationOf<T>>,
                    Ref<ActiveLinkPath<LinkIdOf<T>>>,
                ]>,
                Under<DatagramAcceptance, Ref<LinkClone<<T as ConnectionChoices>::Link>>>,
                Ref<PathEntryKey<P>>, OwnKey<LinkIdOf<T>>,
                Ref<RecoveryThresholds>, Ref<RecoveryPeerLimits>,
                Clock<<T as ConnectionChoices>::Clock>,
                Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
            ],
            List![
                Under<DatagramAcceptance, List![
                    Mut<PathAvailabilityOf<T, P>>, WakerOf<PathAvailabilityOf<T, P>>,
                ]>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
        ]>];
        read_overheads => [List![
            Under<PathEntryKey<P>, List![
                Ref<PathDestinationConnectionIdsOf<T>>, Ref<ActiveLinkPath<LinkIdOf<T>>>,
            ]>,
            Ref<PacketNumbers>, Ref<PathSendJournalsOf<T, P>>,
            Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
            Ref<Early>,
            Ref<
                OneRttKeys<
                    <T as StateMakerChoices>::Crypto,
                    InstantOf<T>,
                    VersionOf<P>,
                    OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
                >,
            >,
            Ref<Own>, Ref<LocalHandshakeConnectionId>, OwnKey<LinkIdOf<T>>,
        ]];
        planner => [Mut<DriverLinkPathPlannerOf<T, P>>];
        publisher => [Under<DatagramAcceptance, Mut<SendStrategyPublisher<PublisherOf<T, P>>>>];
        pending_pmtu => [Mut<PendingPmtuProbe>];
        fill_fields => [List![
            OwnAddress<KeyAddress<kind::Connection<T, P>, kind::LinkPath<T, P>>>,
            OwnKey<LinkIdOf<T>>,
            Under<DatagramAcceptance, List![Mut<SendStrategyCore<SendStrategyOf<T, P>>>, Mut<SendStrategyPublisher<PublisherOf<T, P>>>]>,
            List![
                Under<DatagramAcceptance, Mut<DriverStreamSetOf<T, P>>>,
                List![
                    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                    Clock<<T as ConnectionChoices>::Clock>,
                ],
                Under<DatagramAcceptance, List![Mut<CryptoSender<CryptoSendBufferOf<T>>>, Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>]>,
                Mut<Own>,
                Mut<Tokens>,
            ],
            // The v1 loan already holds the publisher shared by both writers.
            Extra,
            Mut<PacketNumbers>,
            Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
            Ref<Early>,
            Ref<
                OneRttKeys<
                    <T as StateMakerChoices>::Crypto,
                    InstantOf<T>,
                    VersionOf<P>,
                    OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
                >,
            >,
            Mut<PathSendJournalsOf<T, P>>, List![Mut<AeadUsage>,Mut<QuicBitState<P>>],
            Under<DatagramAcceptance, Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>>,
            Mut<ConnectionEventSink<EventsOf<T, P>>>,
            Under<DatagramAcceptance, List![
                Ref<LinkClone<<T as ConnectionChoices>::Link>>, Ref<LinkFacts>, Mut<AntiAmplification>,
            ]>,
            Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
            // What reporting a datagram and measuring the next one under the loan need.
            Cap<HandshakePhase>,
            At<PacketNumbers, Defer<ConnectionIdDeadlinesChanged>>,
            At<PendingProbePings, Defer<SharedSendInputsChanged>>,
            // The send sides by path key. A path entry anchor is ruled out
            // beside the root anchors whose routes pass through the entry.
            Under<DatagramAcceptance, List![
                Mut<PathDestinationConnectionIdsOf<T>>,
                Mut<ActiveLinkPath<LinkIdOf<T>>>,
            ]>,
            // Every logical path with its link paths and their recoveries,
            // the filled one's among them, so that a frame for another path
            // writes into that path's columns. A column taken here cannot
            // also be a row of the loan's own route, and the rows of the
            // link path below a logical-path member must be taken through
            // a nested `Under`.
            Under<DatagramAcceptance, List![
                Mut<PathLocalConnectionIdsOf<T>>,
                Mut<PathReceiveJournals<InstantOf<T>>>,
                Mut<PathAckObligationsOf<T>>,
                Mut<KeyPhaseNumbers>,
                WakerOf<PathAckObligationsOf<T>>,
                Under<PathLocalConnectionIdsOf<T>, List![
                    Mut<DriverLinkPathPlannerOf<T, P>>,
                    Ref<LinkPathExpiry<InstantOf<T>>>,
                    Mut<PendingPathResponse>,
                    Mut<PendingProbePings>,
                    Mut<PendingPmtuProbe>,
                    Ref<ClosePacket>,
                    Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>>,
                    Under<PendingProbePings, List![
                        Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
                        Ref<RecoveryRtt<RttOf<T, P>>>,
                        Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
                        Mut<LinkPathCongestionState<InstantOf<T>>>,
                        Mut<LinkPathEcnState<InstantOf<T>>>,
                        Ref<ProbeTimeout<InstantOf<T>>>,
                    ]>,
                ]>,
            ]>,
            Ref<LocalHandshakeConnectionId>,
        ]];
        initial_discard => [List![
            Mut<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
            Under<DatagramAcceptance, Mut<CryptoSender<CryptoSendBufferOf<T>>>>,
            Mut<ConnectionEventSink<EventsOf<T, P>>>,
        ]];
        recovery_fields => [List![
            Under<DatagramAcceptance, Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>>,
            Under<DatagramAcceptance, List![
                Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
                Ref<RecoveryRtt<RttOf<T, P>>>,
                Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
                Mut<LinkPathCongestionState<InstantOf<T>>>, Mut<LinkPathEcnState<InstantOf<T>>>,
                Ref<ProbeTimeout<InstantOf<T>>>,
            ]>,
        ]];
        accept_columns => [List![
            Ref<ZeroRttRejection>, Ref<RecoveryPeerLimits>, Mut<PathSendJournalsOf<T, P>>,
            // The recovery layer the datagrams were sealed under can be on
            // another link path by now.
            Under<DatagramAcceptance, List![
                Ref<RecoveryCongestion<CongestionPartOf<T, P>>>,
                Mut<RecoveryLossDetection<T, P>>, Mut<LinkPathEcnState<InstantOf<T>>>,
            ]>,
            Mut<DatagramAcceptance>, Ref<PacketNumbers>,
            Under<DatagramAcceptance, Mut<IdleTimeout<InstantOf<T>>>>,
            Mut<ConnectionEventSink<EventsOf<T, P>>>,
            OwnKey<LinkIdOf<T>>,
        ]];
        unsent_fields => [List![
            Ref<ZeroRttRejection>, Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
            Mut<PathSendJournalsOf<T, P>>,
            Cap<ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Retained>>,
        ]];
        amplification_notice => [At<LinkClone<<T as ConnectionChoices>::Link>, Fire<AmplificationCreditChanged>>];
        destination_connection_ids_changed => [At<PacketNumbers, Defer<DestinationConnectionIdsChanged>>];
        local_connection_ids_changed => [At<PacketNumbers, Fire<LocalConnectionIdsChanged>>];
        handshake_done_pending_changed => [At<DatagramAcceptance, Fire<HandshakeDonePendingChanged>>];
        new_token_pending_changed => [At<DatagramAcceptance, Fire<NewTokenPendingChanged>>];
        notify_send_intents => [At<DatagramAcceptance, Fire<SendIntentsChanged>>];
        initial_keys_discarded => [At<DatagramAcceptance, Fire<KeysDiscarded<Initial>>>];
        crypto_notice => [At<DatagramAcceptance, Fire<CryptoOutputChanged>>];
        send_keys_changed => [At<DatagramAcceptance, Fire<SendKeysChanged>>];
        pmtu_deadline_notice => [At<RecoveryRtt<RttOf<T, P>>, Fire<PmtuDeadlineChanged>>];
        pmtu_concluded => [At<RecoveryRtt<RttOf<T, P>>, Fire<PmtuConcluded>>];
        congestion_deadline_notice => [At<RecoveryRtt<RttOf<T, P>>, Defer<CongestionDeadlineChanged>>];
        congestion_changed => [At<RecoveryRtt<RttOf<T, P>>, Defer<CongestionChanged>>];
        own_recovery => [Under<PendingProbePings, Ref<RecoveryCongestion<CongestionPartOf<T, P>>>>];
        probe_timeout_notice => [At<RecoveryRtt<RttOf<T, P>>, Defer<ProbeTimeoutInputsChanged>>];
        idle_deadline_changed => [Defer<IdleDeadlineChanged>];
        validation_timing_changed => [Fire<ValidationTimingChanged>];
        path_response_pending_changed => [Fire<PathResponsePendingChanged>];
        path_challenge_pending_changed => [Fire<PathChallengePendingChanged>];
        validation_due => [Under<PendingProbePings, Ref<PathValidationOf<T>>>];
        validation_mut => [Under<PendingProbePings, Mut<PathValidationOf<T>>>];
        // Whether the connection is open, and whether the logical path still
        // has its send side.
        ended_send_side => [List![
            Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
            Under<PathEntryKey<P>, Ref<PathDestinationConnectionIdsOf<T>>>,
        ]];
        validation_accepted => [List![
            Under<PendingProbePings, Mut<PathValidationOf<T>>>, Clock<<T as ConnectionChoices>::Clock>,
        ]];
        // The recovery layers of the logical path.
        layers_congestion_notices => [EachChild<PacketNumbers, PendingProbePings,
            EachChild<PendingProbePings, RecoveryRtt<RttOf<T, P>>, List![
                Defer<CongestionDeadlineChanged>, Defer<CongestionChanged>,
            ]>>];
        layers_pmtu_notices => [EachChild<PacketNumbers, PendingProbePings,
            EachChild<PendingProbePings, RecoveryRtt<RttOf<T, P>>, SequentialNeeds<List![
                Fire<PmtuDeadlineChanged>, Fire<PmtuConcluded>,
            ]>>>];
        layers_probe_timeout_notices => [EachChild<PacketNumbers, PendingProbePings,
            EachChild<PendingProbePings, RecoveryRtt<RttOf<T, P>>, Defer<ProbeTimeoutInputsChanged>>>];
        // The positions below count the branches before this one.
        shared_send_inputs_changed => [At<PendingProbePings, Defer<SharedSendInputsChanged>>];
        handover_status => [List![Mut<PathSendJournalsOf<T, P>>, OwnKey<LinkIdOf<T>>]];
        early_ack_notice => [At<PacketNumbers, Fire<EarlyAcksReady>>];
    }
}

type Inner<P> = <P as Pos>::Inner;
type Head<P> = <P as Pos>::Head;
type Tail<P> = <P as Pos>::Tail;
type Tail2<P> = Tail<Tail<P>>;
type Tail3<P> = Tail<Tail2<P>>;
type Tail5<P> = Tail2<Tail3<P>>;
type B0<P> = <P as Pos>::Branch0;
type B1<P> = <P as Pos>::Branch1;
type B2<P> = <P as Pos>::Branch2;
type B3<P> = <P as Pos>::Branch3;

pub(super) type FillPos<I> = B1<B0<B1<Inner<I>>>>;
pub(super) type FillExtraPos<I> = Head<Tail<Tail3<FillPos<I>>>>;
pub(super) type HandoverEntriesPos<I> = Head<Tail2<Head<Tail<Inner<B0<B0<B0<Inner<I>>>>>>>>>;
pub(super) type SealLinksPos<I> = Head<B0<B1<B0<Inner<I>>>>>;
pub(super) type SealEntriesPos<I> = Head<Tail<B0<B1<B0<Inner<I>>>>>>;
pub(super) type CloseCopiesEntriesPos<I> = Head<Tail<Tail3<B1<B2<B0<Inner<I>>>>>>>;
pub(super) type DatagramFactsEntriesPos<I> = Head<Tail3<B3<B2<B0<Inner<I>>>>>>;
pub(super) type ViableLinksPos<I> = Head<Head<Inner<B0<B3<B0<Inner<I>>>>>>>;
pub(super) type ViableValidationPos<I> = Head<Tail<Inner<ViableLinksPos<I>>>>;
pub(super) type ViableRecoveryPos<I> = Head<Tail2<Inner<ViableLinksPos<I>>>>;
pub(super) type ViableSendSidesPos<I> = Head<Tail<Head<Inner<B0<B3<B0<Inner<I>>>>>>>>;
pub(super) type ViableEntriesPos<I> = Head<Tail2<Head<Inner<B0<B3<B0<Inner<I>>>>>>>>;
pub(super) type FillAddressPos<I> = Head<FillPos<I>>;
pub(super) type FillStreamsPos<I> = Head<Head<Tail3<FillPos<I>>>>;
pub(super) type FillEntriesPos<I> = Head<Tail<Tail3<Tail5<Tail5<FillPos<I>>>>>>;
pub(super) type FillSendSidesPos<I> = Head<Tail5<Tail5<Tail5<Tail5<FillPos<I>>>>>>;
pub(super) type FillPathsPos<I> = Head<Tail<Tail5<Tail5<Tail5<Tail5<FillPos<I>>>>>>>;
pub(super) type FillLinkPathsPos<I> = Head<Tail5<Inner<FillPathsPos<I>>>>;
pub(super) type FillRecoveryPos<I> = Head<Tail2<Tail5<Inner<FillLinkPathsPos<I>>>>>;
pub(super) type RecoveryMembersPos<I> = Head<Tail<B3<B0<B1<Inner<I>>>>>>;
pub(super) type AcceptRecoveryPos<I> = Head<Tail3<B0<B1<B1<Inner<I>>>>>>;
pub(super) type AcceptValidationPos<I> = Head<B0<B3<B2<Inner<I>>>>>;
pub(super) type OwnRecoveryPos<I> = B3<B0<B2<Inner<I>>>>;
pub(super) type ValidationDuePos<I> = B1<B2<B2<Inner<I>>>>;
pub(super) type ValidationMutPos<I> = B2<B2<B2<Inner<I>>>>;

macro_rules! with_send_path_pos {
    (
        for [$i:ident, $t:ident, $p:ident, $extra:ident];
        impl [$($params:tt)*] [$($header:tt)*]
        where [$($bounds:tt)*]
        $body:tt
    ) => {
        impl<$($params)*> $($header)*
        where
            $($bounds)*
            $i: ::nitori_driver::need::Pos,
            $extra: $crate::v1::sending::send_path::declared::ExtractSendExtraWriter<
                $crate::v1::sending::send_path::declared::FillExtraPos<$i>,
            >,
            // 0. handover_fields: link entries
            $crate::v1::sending::send_path::declared::HandoverEntriesPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Keyed<$crate::clock::LinkIdOf<$t>>>,
            // 4. seal_facts: links & entries
            $crate::v1::sending::send_path::declared::SealLinksPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Keyed<$crate::clock::LinkIdOf<$t>>>,
            $crate::v1::sending::send_path::declared::SealEntriesPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Keyed<$crate::clock::LinkIdOf<$t>>>,
            // 9. close_copies_fields: entries
            $crate::v1::sending::send_path::declared::CloseCopiesEntriesPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Keyed<$crate::clock::LinkIdOf<$t>>>,
            // 11. read_datagram_facts: entries
            $crate::v1::sending::send_path::declared::DatagramFactsEntriesPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Keyed<$crate::clock::LinkIdOf<$t>>>,
            // 12. read_viability: link paths with their recoveries, send sides, entries
            $crate::v1::sending::send_path::declared::ViableLinksPos<$i>: ::nitori_driver::need::Pos<
                Shape = ::nitori_driver::need::Keyed<
                    ::nitori_hetero::List![$crate::share::PathKey<$p>, $crate::clock::LinkIdOf<$t>],
                >,
            >,
            $crate::v1::sending::send_path::declared::ViableValidationPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
            $crate::v1::sending::send_path::declared::ViableRecoveryPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
            $crate::v1::sending::send_path::declared::ViableSendSidesPos<$i>: ::nitori_driver::need::Pos<
                Shape = ::nitori_driver::need::Keyed<$crate::share::PathKey<$p>>,
            >,
            $crate::v1::sending::send_path::declared::ViableEntriesPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Keyed<$crate::clock::LinkIdOf<$t>>>,
            // 17. fill_fields: address, v1 streams, link entries, send sides, and the
            // paths: logical paths, their link paths, each link path's recovery
            $crate::v1::sending::send_path::declared::FillAddressPos<$i>: ::nitori_driver::need::Pos<
                Address = ::nitori_driver::structure::KeyAddress<
                    $crate::kind::Connection<$t, $p>,
                    $crate::kind::LinkPath<$t, $p>,
                >,
            >,
            $crate::v1::sending::send_path::declared::FillStreamsPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
            $crate::v1::sending::send_path::declared::FillEntriesPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Keyed<$crate::clock::LinkIdOf<$t>>>,
            $crate::v1::sending::send_path::declared::FillSendSidesPos<$i>: ::nitori_driver::need::Pos<
                Shape = ::nitori_driver::need::Keyed<$crate::share::PathKey<$p>>,
            >,
            $crate::v1::sending::send_path::declared::FillPathsPos<$i>: ::nitori_driver::need::Pos<
                Shape = ::nitori_driver::need::Keyed<$crate::share::PathKey<$p>>,
            >,
            $crate::v1::sending::send_path::declared::FillLinkPathsPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Keyed<$crate::clock::LinkIdOf<$t>>>,
            $crate::v1::sending::send_path::declared::FillRecoveryPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
            // 19. recovery_fields: recovery members
            $crate::v1::sending::send_path::declared::RecoveryMembersPos<$i>: ::nitori_driver::need::Pos<
                Shape = ::nitori_driver::need::Keyed<
                    ::nitori_hetero::List![$crate::share::PathKey<$p>, $crate::clock::LinkIdOf<$t>],
                >,
            >,
            // 20. accept_columns: recovery members
            $crate::v1::sending::send_path::declared::AcceptRecoveryPos<$i>: ::nitori_driver::need::Pos<
                Shape = ::nitori_driver::need::Keyed<
                    ::nitori_hetero::List![$crate::share::PathKey<$p>, $crate::clock::LinkIdOf<$t>],
                >,
            >,
            // 35. own_recovery
            $crate::v1::sending::send_path::declared::OwnRecoveryPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
            // 41-42. validation_due & validation_mut
            $crate::v1::sending::send_path::declared::ValidationDuePos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
            $crate::v1::sending::send_path::declared::ValidationMutPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
            // 44. validation_accepted
            $crate::v1::sending::send_path::declared::AcceptValidationPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
        $body
    };
}
pub(super) use with_send_path_pos;

use crate::protocol::QuicBitState;
