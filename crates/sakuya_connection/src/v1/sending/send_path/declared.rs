//! Declare and consume the independently borrowed phases of the native link sender.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    capability::Capability,
    need::{
        At, Cap, Clock, Fire, Mut, Need, Optional, OwnAddress, OwnKey, Pos, Ref, SequentialNeeds,
        Under, View, WakerOf,
    },
    nitori_hetero::{List, list::List0, list_pat, sum::Alternative},
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::factory::LendCongestion;
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    frame_source::driver::FrameWritePlans,
    kind::{self, ConnectionPriority},
    part::position::PartPosition,
    role::LinkPathRole,
    send_strategy::SendStrategyTypes,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, ImmediateClosePolicyOf, Part, SendParametersOf, Side,
        StreamSetFamilyOf,
        aead_usage::AeadUsage,
        amplification::AntiAmplification,
        application_handles::connection::ConnectionHandleStateOf,
        close::CloseReasonRecord,
        close::roles_driver::CloseConnection,
        close_packet::{ClosePacket, ConnectionImmediateClosePolicy},
        close_request::DatagramAcceptance,
        component_events::{
            AckPendingChanged, AmplificationCreditChanged, ClosePacketChanged, CongestionChanged,
            CryptoOutputChanged, DestinationConnectionIdsChanged, HandshakeDonePendingChanged,
            KeysDiscarded, LocalConnectionIdsChanged, NewTokenPendingChanged,
            PathChallengePendingChanged, PathResponsePendingChanged, PmtuConcluded,
            ProbePingsChanged, SendIntentsChanged, level::Initial,
        },
        confirmation::HandshakeConfirmation,
        connection_ids::{
            ConnectionIdsOf, InitialDestinationConnectionIds, LinkPathResetTokenRegistrar,
            ResetTokenRegistrarOf, timer::ConnectionIdDeadlinesChanged,
        },
        crypto::send::CryptoSender,
        ecn::LinkPathEcnState,
        events::ConnectionEventSink,
        feedback::FeedbackSummary,
        idle::{IdleTimeout, driver::IdleDeadlineChanged},
        key_phase::KeyPhaseNumbers,
        keys::{
            HandshakeKeys, InitialKeys, OneRttKeys, PacketProtectionBackend,
            timer::OneRttGenerationChanged,
        },
        link::{LinkClone, LinkFacts},
        loss_detection::driver::RecoveryLossDetection,
        path_response::PendingPathResponse,
        path_validation::{PathValidationOf, driver::ValidationTimingChanged},
        pmtu_probe::PendingPmtuProbe,
        pto::driver::{ProbeTimeoutInputsChanged, RecoveryThresholds},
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
            StreamSet, StreamsOf,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
        zero_rtt_rejection::ZeroRttRejection,
    },
};

mod closing;
mod link_sender;
mod phases;

/// Optional extension writer columns lent as slot 5 of [`DeclaredSendPathLoan`]'s fill phase.
#[doc(hidden)]
pub trait SendExtraWriter: Need {
    type Loan<'a>;

    fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s>;
}

impl SendExtraWriter for List0 {
    type Loan<'a> = ();

    fn reborrow_loan<'s>(_: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {}
}

impl<Q: 'static> SendExtraWriter for List![Under<HandshakeConfirmation, Mut<Q>>] {
    type Loan<'a> = Option<&'a mut Q>;

    fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
        loan.as_deref_mut()
    }
}

/// Extracts [`SendExtraWriter::Loan`] from slot 5's view once its `Under` shape is fixed.
#[doc(hidden)]
pub trait ExtractSendExtraWriter<P: Pos>: SendExtraWriter {
    fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a>;
}

impl<P: Pos> ExtractSendExtraWriter<P> for List0 {
    fn extract_extra<'a>(_: View<'a, Self, P>) -> Self::Loan<'a> {}
}

impl<Q: 'static, P: Pos> ExtractSendExtraWriter<P> for List![Under<HandshakeConfirmation, Mut<Q>>]
where
    P::Head: Pos<Shape = Optional>,
{
    fn extract_extra<'a>(list_pat![queues]: View<'a, Self, P>) -> Self::Loan<'a> {
        queues
    }
}

/// Bridges a composition's `DriverContentPlans::Loan<'_>` from v1's concrete gather view.
#[doc(hidden)]
pub trait V1DriverContentLoan<T: Choices, P>:
    DriverContentPlans<<SendTypes<T, P> as SendStrategyTypes>::SendIntents>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    fn into_content_loan<'a>(contents: GatherV1Content<'a, T>) -> Self::Loan<'a>;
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
    StreamsOf<T, P>: 'static,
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
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
        >,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + FeedbackSummariesOf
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
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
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
                OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
            >,
        P: LogicalPathKeys
            + PartStarts<T, P>
            + FeedbackSummariesOf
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
        StreamsOf<T, P>: StreamSet<
                CloseCauseOf<T, P>,
                SendTypes<T, P>,
                StreamResetsOfParts<P>,
                SendParameters = SendParametersOf<T>,
            > + 'static,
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
            Ref<InitialDestinationConnectionIds>,
            List![
                Ref<LinkPathRole<InstantOf<T>>>, OwnKey<LinkIdOf<T>>,
                Under<HandshakeConfirmation, Ref<LinkClone<<T as ConnectionChoices>::Link>>>,
            ],
            List![
                Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
                Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
                Ref<Early>,
                Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
            ],
            Clock<<T as ConnectionChoices>::Clock>,
            Mut<DatagramAcceptance>,
        ]>];
        read_limits => [Ref<LinkPathSendingLimits>];
        read_state => [List![
            Ref<InitialDestinationConnectionIds>, Ref<LinkPathRole<InstantOf<T>>>,
            Clock<<T as ConnectionChoices>::Clock>,
        ]];
        close => [Cap<CloseConnection<T, P>>];
        seal_facts => [List![
            Under<KeyPhaseNumbers, List![Ref<ClosePacket>, Ref<LinkPathRole<InstantOf<T>>>]>,
            Under<HandshakeConfirmation, List![
                Ref<LinkClone<<T as ConnectionChoices>::Link>>, Ref<LinkFacts>, Ref<AntiAmplification>,
            ]>,
            Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
            Ref<ConnectionIdsOf<T>>, Ref<RecoveryPeerLimits>, OwnKey<LinkIdOf<T>>,
        ]];
        seal_keys => [List![
            Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
            Ref<Early>,
            Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
            Ref<PathSendJournalsOf<T, P>>, Ref<PacketNumbers>, Ref<HandshakeConfirmation>,
            Ref<Own>, Ref<ConnectionHandleStateOf<T, P>>,
            Mut<ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<T>>>, Mut<AeadUsage>,
        ]];
        reports => [Mut<ConnectionEventSink<EventsOf<T, P>>>];
        seal_store => [List![
            Mut<ClosePacket>, Mut<ConnectionIdsOf<T>>,
            Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>>,
        ]];
        close_packet_changed => [Fire<ClosePacketChanged>];
        close_copies_fields => [List![
            Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
            Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
            Mut<DriverLinkPathPlannerOf<T, P>>,
            Ref<ClosePacket>, OwnKey<LinkIdOf<T>>,
            Under<HandshakeConfirmation, List![Ref<LinkFacts>, Mut<AntiAmplification>]>,
        ]];
        prepare_key => [SequentialNeeds<List![
            List![
                Mut<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
                Mut<AeadUsage>, Mut<KeyPhaseNumbers>, Ref<PathSendJournalsOf<T, P>>,
                Ref<HandshakeConfirmation>, Ref<RecoveryThresholds>, Ref<RecoveryPeerLimits>,
                Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Fire<OneRttGenerationChanged>,
        ]>];
        read_datagram_facts => [List![
            OwnKey<LinkIdOf<T>>, Ref<RecoveryPeerLimits>,
            Ref<LinkPathRole<InstantOf<T>>>, Ref<HandshakeConfirmation>,
            Under<HandshakeConfirmation, List![
                Ref<LinkClone<<T as ConnectionChoices>::Link>>, Ref<LinkFacts>, Ref<AntiAmplification>,
            ]>,
        ]];
        read_viability => [List![
            Under<HandshakeConfirmation, Ref<LinkPathRole<InstantOf<T>>>>,
            Under<HandshakeConfirmation, Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>>,
            Under<HandshakeConfirmation, Ref<LinkClone<<T as ConnectionChoices>::Link>>>,
        ]];
        read_overheads => [List![
            Ref<ConnectionIdsOf<T>>, Ref<PacketNumbers>, Ref<PathSendJournalsOf<T, P>>,
            Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
            Ref<Early>, Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
            Ref<Own>, OwnKey<LinkIdOf<T>>,
        ]];
        planner => [Mut<DriverLinkPathPlannerOf<T, P>>];
        publisher => [Mut<SendStrategyPublisher<PublisherOf<T, P>>>];
        pending_pmtu => [Mut<PendingPmtuProbe>];
        fill_fields => [List![
            OwnAddress<KeyAddress<kind::Connection<T, P>, kind::LinkPath<T, P>>>,
            OwnKey<LinkIdOf<T>>,
            Mut<DriverLinkPathPlannerOf<T, P>>,
            Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
            List![
                Under<HandshakeConfirmation, Mut<DriverStreamSetOf<T, P>>>,
                Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
                List![
                    Mut<PathReceiveJournals<InstantOf<T>>>,
                    Mut<PathAckObligationsOf<T>>,
                    Mut<KeyPhaseNumbers>,
                    List![
                        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                        WakerOf<PathAckObligationsOf<T>>,
                    ],
                    Clock<<T as ConnectionChoices>::Clock>,
                ],
                Mut<CryptoSender<CryptoSendBufferOf<T>>>,
                Ref<LinkPathRole<InstantOf<T>>>,
                Mut<PendingPathResponse>,
                Mut<PendingProbePings>,
                Mut<PendingPmtuProbe>,
                Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
                Mut<PathValidationOf<T>>,
                Mut<ConnectionIdsOf<T>>,
                Mut<Own>,
                Mut<Tokens>,
            ],
            // The v1 loan already holds the publisher shared by both writers.
            Extra,
            Ref<ClosePacket>, Ref<PacketNumbers>,
            Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
            Ref<Early>, Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
            Mut<PathSendJournalsOf<T, P>>, Mut<AeadUsage>,
            Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
            Under<HandshakeConfirmation, List![
                Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
                Ref<RecoveryRtt<RttOf<T, P>>>,
                Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
                Mut<LinkPathCongestionState<InstantOf<T>>>, Mut<LinkPathEcnState<InstantOf<T>>>,
            ]>,
            Mut<ConnectionEventSink<EventsOf<T, P>>>,
            Under<HandshakeConfirmation, List![Ref<LinkFacts>, Mut<AntiAmplification>]>,
            Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
        ]];
        datagram_identity => [List![
            Mut<ConnectionIdsOf<T>>, Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>>,
        ]];
        probe_pings => [Mut<PendingProbePings>];
        validation => [Mut<PathValidationOf<T>>];
        initial_discard => [List![
            Mut<InitialKeys<<T as StateMakerChoices>::Crypto>>, Mut<CryptoSender<CryptoSendBufferOf<T>>>,
            Mut<ConnectionEventSink<EventsOf<T, P>>>,
        ]];
        recovery_fields => [List![
            Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
            Under<HandshakeConfirmation, List![
                Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
                Ref<RecoveryRtt<RttOf<T, P>>>,
                Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
                Mut<LinkPathCongestionState<InstantOf<T>>>, Mut<LinkPathEcnState<InstantOf<T>>>,
            ]>,
        ]];
        accept_columns => [List![
            Ref<ZeroRttRejection>, Ref<RecoveryPeerLimits>, Mut<PathSendJournalsOf<T, P>>,
            Under<LinkPathRole<InstantOf<T>>, List![
                Mut<RecoveryLossDetection<T, P>>, Mut<LinkPathEcnState<InstantOf<T>>>,
            ]>,
            Mut<DatagramAcceptance>, Mut<PacketNumbers>, Mut<PathValidationOf<T>>,
            Mut<IdleTimeout<InstantOf<T>>>, Clock<<T as ConnectionChoices>::Clock>,
        ]];
        unsent_fields => [List![
            Ref<ZeroRttRejection>, Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
            Under<LinkPathRole<InstantOf<T>>, Ref<RecoveryRtt<RttOf<T, P>>>>,
            Mut<PathSendJournalsOf<T, P>>,
            Cap<ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Retained>>,
        ]];
        amplification_notice => [At<LinkClone<<T as ConnectionChoices>::Link>, Fire<AmplificationCreditChanged>>];
        destination_connection_ids_changed => [At<PacketNumbers, Fire<DestinationConnectionIdsChanged>>];
        local_connection_ids_changed => [At<PacketNumbers, Fire<LocalConnectionIdsChanged>>];
        cid_deadline_notice => [At<PacketNumbers, Fire<ConnectionIdDeadlinesChanged>>];
        ack_pending_changed => [At<PacketNumbers, Fire<AckPendingChanged>>];
        handshake_done_pending_changed => [At<HandshakeConfirmation, Fire<HandshakeDonePendingChanged>>];
        new_token_pending_changed => [At<HandshakeConfirmation, Fire<NewTokenPendingChanged>>];
        notify_send_intents => [At<HandshakeConfirmation, Fire<SendIntentsChanged>>];
        initial_keys_discarded => [At<HandshakeConfirmation, Fire<KeysDiscarded<Initial>>>];
        crypto_notice => [At<HandshakeConfirmation, Fire<CryptoOutputChanged>>];
        send_keys_changed => [At<HandshakeConfirmation, Fire<SendKeysChanged>>];
        pmtu_deadline_notice => [At<RecoveryRtt<RttOf<T, P>>, Fire<PmtuDeadlineChanged>>];
        pmtu_concluded => [At<RecoveryRtt<RttOf<T, P>>, Fire<PmtuConcluded>>];
        congestion_deadline_notice => [At<RecoveryRtt<RttOf<T, P>>, Fire<CongestionDeadlineChanged>>];
        congestion_changed => [At<RecoveryRtt<RttOf<T, P>>, Fire<CongestionChanged>>];
        has_recovery => [Under<LinkPathRole<InstantOf<T>>, Ref<RecoveryRtt<RttOf<T, P>>>>];
        probe_timeout_notice => [At<RecoveryRtt<RttOf<T, P>>, Fire<ProbeTimeoutInputsChanged>>];
        idle_deadline_changed => [Fire<IdleDeadlineChanged>];
        validation_timing_changed => [Fire<ValidationTimingChanged>];
        probe_pings_changed => [Fire<ProbePingsChanged>];
        path_response_pending_changed => [Fire<PathResponsePendingChanged>];
        path_challenge_pending_changed => [Fire<PathChallengePendingChanged>];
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
pub(super) type FillExtraPos<I> = Head<Tail5<FillPos<I>>>;
pub(super) type HandoverEntriesPos<I> = Head<Tail2<Head<Tail<Inner<B0<B0<B0<Inner<I>>>>>>>>>;
pub(super) type SealLinksPos<I> = Head<B0<B1<B0<Inner<I>>>>>;
pub(super) type SealEntriesPos<I> = Head<Tail<B0<B1<B0<Inner<I>>>>>>;
pub(super) type CloseCopiesEntriesPos<I> = Head<Tail5<B1<B2<B0<Inner<I>>>>>>;
pub(super) type DatagramFactsEntriesPos<I> = Head<Tail<Tail3<B3<B2<B0<Inner<I>>>>>>>;
pub(super) type ViableLinksPos<I> = Head<B0<B3<B0<Inner<I>>>>>;
pub(super) type ViableRecoveriesPos<I> = Head<Tail<B0<B3<B0<Inner<I>>>>>>;
pub(super) type ViableEntriesPos<I> = Head<Tail2<B0<B3<B0<Inner<I>>>>>>;
pub(super) type FillAddressPos<I> = Head<FillPos<I>>;
pub(super) type FillStreamsPos<I> = Head<Head<Tail<Tail3<FillPos<I>>>>>;
pub(super) type FillMembersPos<I> = Head<Tail5<Tail5<Tail5<FillPos<I>>>>>;
pub(super) type FillEntriesPos<I> = Head<Tail2<Tail5<Tail5<Tail5<FillPos<I>>>>>>;
pub(super) type RecoveryMembersPos<I> = Head<Tail<B2<B1<B1<Inner<I>>>>>>;
pub(super) type AcceptRecoveryPos<I> = Head<Tail3<B3<B1<B1<Inner<I>>>>>>;
pub(super) type UnsentRttPos<I> = Head<Tail3<B0<B2<B1<Inner<I>>>>>>;
pub(super) type HasRecoveryPos<I> = B0<B2<B2<Inner<I>>>>;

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
            // 12. read_viability: links, recoveries, entries
            $crate::v1::sending::send_path::declared::ViableLinksPos<$i>: ::nitori_driver::need::Pos<
                Shape = ::nitori_driver::need::Keyed<
                    ::nitori_hetero::List![$crate::share::PathKey<$p>, $crate::clock::LinkIdOf<$t>],
                >,
            >,
            $crate::v1::sending::send_path::declared::ViableRecoveriesPos<$i>: ::nitori_driver::need::Pos<
                Shape = ::nitori_driver::need::Keyed<
                    ::nitori_hetero::List![$crate::share::PathKey<$p>, $crate::clock::LinkIdOf<$t>],
                >,
            >,
            $crate::v1::sending::send_path::declared::ViableEntriesPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Keyed<$crate::clock::LinkIdOf<$t>>>,
            // 17. fill_fields: address, v1 streams, recovery members, link entries
            $crate::v1::sending::send_path::declared::FillAddressPos<$i>: ::nitori_driver::need::Pos<
                Address = ::nitori_driver::structure::KeyAddress<
                    $crate::kind::Connection<$t, $p>,
                    $crate::kind::LinkPath<$t, $p>,
                >,
            >,
            $crate::v1::sending::send_path::declared::FillStreamsPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
            $crate::v1::sending::send_path::declared::FillMembersPos<$i>: ::nitori_driver::need::Pos<
                Shape = ::nitori_driver::need::Keyed<
                    ::nitori_hetero::List![$crate::share::PathKey<$p>, $crate::clock::LinkIdOf<$t>],
                >,
            >,
            $crate::v1::sending::send_path::declared::FillEntriesPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Keyed<$crate::clock::LinkIdOf<$t>>>,
            // 22. recovery_fields: recovery members
            $crate::v1::sending::send_path::declared::RecoveryMembersPos<$i>: ::nitori_driver::need::Pos<
                Shape = ::nitori_driver::need::Keyed<
                    ::nitori_hetero::List![$crate::share::PathKey<$p>, $crate::clock::LinkIdOf<$t>],
                >,
            >,
            // 23. accept_columns: link recovery
            $crate::v1::sending::send_path::declared::AcceptRecoveryPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
            // 24. unsent_fields: link rtt
            $crate::v1::sending::send_path::declared::UnsentRttPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
            // 40. has_recovery
            $crate::v1::sending::send_path::declared::HasRecoveryPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
        $body
    };
}
pub(super) use with_send_path_pos;
