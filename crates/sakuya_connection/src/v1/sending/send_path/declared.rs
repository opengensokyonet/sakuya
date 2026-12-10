//! Declare and consume the independently borrowed phases of the native link sender.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    capability::Capability,
    need::{
        At, AtTarget, Cap, Clock, Defer, ExactlyOne, Fire, FromPart, MemberNeed, Mut, Need,
        Optional, OwnAddress, OwnKey, Pos, Ref, SequentialNeeds, Shape, Single, SingleView, Under,
        View, WakerOf,
    },
    nitori_hetero::{
        List, for_list_shapes,
        list::{List0, List7},
        sum::Alternative,
    },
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
            AmplificationCreditChanged, ClosePacketChanged, CongestionChanged, CryptoOutputChanged,
            DestinationConnectionIdsChanged, HandshakeDonePendingChanged, KeysDiscarded,
            LocalConnectionIdsChanged, NewTokenPendingChanged, PathChallengePendingChanged,
            PathResponsePendingChanged, PmtuConcluded, SendIntentsChanged, SharedSendInputsChanged,
            level::Initial,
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

/// Extracts [`SendExtraWriter::Loan`] from slot 5's view once its `Under` shape is fixed.
#[doc(hidden)]
pub trait ExtractSendExtraWriter<P: Pos>: SendExtraWriter {
    fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a>;
}

/// Maps `Under`'s member view shape (`Optional` or `Single`) into an optional extension loan.
#[doc(hidden)]
pub trait ExtractUnderShape<V>: Shape {
    fn extract_under<'a>(out: Self::Out<'a, V>) -> Option<V>;
}

impl<V> ExtractUnderShape<V> for Optional {
    fn extract_under<'a>(out: Option<V>) -> Option<V> {
        out
    }
}

impl<V> ExtractUnderShape<V> for Single {
    fn extract_under<'a>(out: SingleView<V>) -> Option<V> {
        Some(out.into_inner())
    }
}

impl<Q: 'static> SendExtraWriter for Mut<Q> {
    type Loan<'a> = &'a mut Q;

    fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
        &mut **loan
    }
}

impl<Q: 'static, P: Pos> ExtractSendExtraWriter<P> for Mut<Q> {
    fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
        view
    }
}

impl<Q: 'static> SendExtraWriter for Ref<Q> {
    type Loan<'a> = &'a Q;

    fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
        *loan
    }
}

impl<Q: 'static, P: Pos> ExtractSendExtraWriter<P> for Ref<Q> {
    fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
        view
    }
}

impl<B: AtTarget<Count = ExactlyOne> + 'static, T: SendExtraWriter> SendExtraWriter for At<B, T> {
    type Loan<'a> = T::Loan<'a>;

    fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
        T::reborrow_loan(loan)
    }
}

impl<B: AtTarget<Count = ExactlyOne> + 'static, T: ExtractSendExtraWriter<P::Inner>, P: Pos>
    ExtractSendExtraWriter<P> for At<B, T>
{
    fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
        T::extract_extra(view)
    }
}

impl<Part: 'static, N: SendExtraWriter> SendExtraWriter for FromPart<Part, N> {
    type Loan<'a> = N::Loan<'a>;

    fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
        N::reborrow_loan(loan)
    }
}

impl<Part: 'static, N: ExtractSendExtraWriter<P>, P: Pos> ExtractSendExtraWriter<P>
    for FromPart<Part, N>
{
    fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
        N::extract_extra(view)
    }
}

/// Extracts `Option<Self::Loan<'a>>` from an `Under<Anchor, Self>` member collection.
#[doc(hidden)]
pub trait UnderMemberExtra<P: Pos>: MemberNeed + SendExtraWriter {
    fn extract_under_member<'a>(collected: Self::Collected<'a, P>) -> Option<Self::Loan<'a>>;
}

impl<Q: 'static, P: Pos> UnderMemberExtra<P> for Mut<Q>
where
    P::Shape: for<'a> ExtractUnderShape<&'a mut Q>,
{
    fn extract_under_member<'a>(collected: Self::Collected<'a, P>) -> Option<Self::Loan<'a>> {
        <P::Shape as ExtractUnderShape<_>>::extract_under(collected)
    }
}

impl<Q: 'static, P: Pos> UnderMemberExtra<P> for Ref<Q>
where
    P::Shape: for<'a> ExtractUnderShape<&'a Q>,
{
    fn extract_under_member<'a>(collected: Self::Collected<'a, P>) -> Option<Self::Loan<'a>> {
        <P::Shape as ExtractUnderShape<_>>::extract_under(collected)
    }
}

impl<B, T, P> UnderMemberExtra<P> for At<B, T>
where
    B: AtTarget<Count = ExactlyOne> + 'static,
    T: ExtractSendExtraWriter<<P::Inner as Pos>::Inner>,
    P: Pos,
    P::Shape: for<'a> ExtractUnderShape<View<'a, T, <P::Inner as Pos>::Inner>>,
{
    fn extract_under_member<'a>(collected: Self::Collected<'a, P>) -> Option<Self::Loan<'a>> {
        <P::Shape as ExtractUnderShape<_>>::extract_under(collected).map(T::extract_extra)
    }
}

impl<Part, N, P> UnderMemberExtra<P> for FromPart<Part, N>
where
    Part: 'static,
    N: MemberNeed + ExtractSendExtraWriter<P::Inner>,
    P: Pos,
    P::Shape: for<'a> ExtractUnderShape<View<'a, N, P::Inner>>,
{
    fn extract_under_member<'a>(collected: Self::Collected<'a, P>) -> Option<Self::Loan<'a>> {
        <P::Shape as ExtractUnderShape<_>>::extract_under(collected).map(N::extract_extra)
    }
}

impl<Anchor, T, P> UnderMemberExtra<P> for Under<Anchor, T>
where
    Anchor: 'static,
    T: UnderMemberExtra<P::Inner>,
    P: Pos,
    P::Shape: for<'a> ExtractUnderShape<View<'a, Under<Anchor, T>, P::Inner>>,
{
    fn extract_under_member<'a>(collected: Self::Collected<'a, P>) -> Option<Self::Loan<'a>> {
        <P::Shape as ExtractUnderShape<_>>::extract_under(collected).map(T::extract_under_member)
    }
}

impl<Anchor: 'static, T: MemberNeed + SendExtraWriter> SendExtraWriter for Under<Anchor, T> {
    type Loan<'a> = Option<T::Loan<'a>>;

    fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
        loan.as_mut().map(T::reborrow_loan)
    }
}

impl<Anchor: 'static, T: UnderMemberExtra<P>, P: Pos> ExtractSendExtraWriter<P>
    for Under<Anchor, T>
{
    fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
        T::extract_under_member(view)
    }
}

macro_rules! send_extra_list {
    (empty $empty:path) => {
        impl SendExtraWriter for $empty {
            type Loan<'a> = $empty;

            fn reborrow_loan<'s>(_: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
                $empty
            }
        }

        impl<P: Pos> ExtractSendExtraWriter<P> for $empty {
            fn extract_extra<'a>(_: View<'a, Self, P>) -> Self::Loan<'a> {
                $empty
            }
        }
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $(($ty:ident $val:ident))+) => {
        send_extra_list!(@depth
            [$krate::list::$shape] $tail [$(($ty $val))+]
            tail [List0] [] [] [List0]
            reborrow [List0]
            tail_mode [empty]
        );
        send_extra_list!(@depth
            [$krate::list::$shape] $tail [$(($ty $val))+]
            tail [List7<T0, T1, T2, T3, T4, T5, T6, List0>]
            [T0, T1, T2, T3, T4, T5, T6]
            [
                T0: SendExtraWriter, T1: SendExtraWriter, T2: SendExtraWriter,
                T3: SendExtraWriter, T4: SendExtraWriter, T5: SendExtraWriter,
                T6: SendExtraWriter,
            ]
            [List7<T0::Loan<'a>, T1::Loan<'a>, T2::Loan<'a>, T3::Loan<'a>, T4::Loan<'a>, T5::Loan<'a>, T6::Loan<'a>, List0>]
            reborrow [<List7<T0, T1, T2, T3, T4, T5, T6, List0> as SendExtraWriter>::reborrow_loan($tail)]
            tail_mode [list7 (T0 t0) (T1 t1) (T2 t2) (T3 t3) (T4 t4) (T5 t5) (T6 t6)]
        );
    };
    (
        @depth [$($shape:tt)+] $tail:ident [$(($ty:ident $val:ident))+]
        tail [$tail_ty:ty]
        [$($tail_params:ident),*]
        [$($tail_bounds:tt)*]
        [$loan_a:ty]
        reborrow [$reborrow_tail:expr]
        tail_mode $tail_mode:tt
    ) => {
        impl<$($ty: SendExtraWriter,)+ $($tail_params,)*> SendExtraWriter
            for $($shape)+<$($ty,)+ $tail_ty>
        where
            $($tail_bounds)*
        {
            type Loan<'a> = $($shape)+<$($ty::Loan<'a>,)+ $loan_a>;

            fn reborrow_loan<'s>(loan: &'s mut Self::Loan<'_>) -> Self::Loan<'s> {
                let $($shape)+($($val,)+ $tail) = loan;
                let _ = $tail;
                $($shape)+($($ty::reborrow_loan($val),)+ $reborrow_tail)
            }
        }

        send_extra_list!(
            @extract [$($shape)+] $tail [P] [] [] [$(($ty $val))+] [$(($ty $val))+]
            $tail_mode
        );
    };
    (
        @extract [$($shape:tt)+] $tail:ident [$pos:ty]
        [$($bounds:tt)*] [$($exprs:expr),*]
        [($head_ty:ident $head_val:ident) $($rest:tt)*] $items:tt
        $tail_mode:tt
    ) => {
        send_extra_list!(
            @extract [$($shape)+] $tail [<$pos as Pos>::Tail]
            [$($bounds)* $head_ty: ExtractSendExtraWriter<<$pos as Pos>::Head>,]
            [$($exprs,)* $head_ty::extract_extra($head_val)]
            [$($rest)*] $items
            $tail_mode
        );
    };
    (
        @extract [$($shape:tt)+] $tail:ident [$tail_pos:ty]
        [$($bounds:tt)*] [$($exprs:expr),*] [] [$(($ty:ident $val:ident))+]
        [empty]
    ) => {
        impl<P: Pos, $($ty: SendExtraWriter,)+> ExtractSendExtraWriter<P>
            for $($shape)+<$($ty,)+ List0>
        where
            $($bounds)*
        {
            fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
                let $($shape)+($($val,)+ $tail) = view;
                let _ = $tail;
                $($shape)+($($exprs,)* List0)
            }
        }
    };
    (
        @extract [$($shape:tt)+] $tail:ident [$tail_pos:ty]
        [$($bounds:tt)*] [$($exprs:expr),*] [] [$(($ty:ident $val:ident))+]
        [list7 $(($t_ty:ident $t_val:ident))+]
    ) => {
        send_extra_list!(
            @extract_tail [$($shape)+] $tail [$tail_pos]
            [$($bounds)*] [$($exprs),*] [$(($ty $val))+]
            [$(($t_ty $t_val))+] [$(($t_ty $t_val))+] [] []
        );
    };
    (
        @extract_tail [$($shape:tt)+] $tail:ident [$pos:ty]
        [$($bounds:tt)*] [$($exprs:expr),*] $items:tt
        [($t_head:ident $t_val:ident) $($t_rest:tt)*] $t_all:tt
        [$($t_bounds:tt)*] [$($t_exprs:expr),*]
    ) => {
        send_extra_list!(
            @extract_tail [$($shape)+] $tail [<$pos as Pos>::Tail]
            [$($bounds)*] [$($exprs),*] $items
            [$($t_rest)*] $t_all
            [$($t_bounds)* $t_head: ExtractSendExtraWriter<<$pos as Pos>::Head>,]
            [$($t_exprs,)* $t_head::extract_extra($t_val)]
        );
    };
    (
        @extract_tail [$($shape:tt)+] $tail:ident [$end_pos:ty]
        [$($bounds:tt)*] [$($exprs:expr),*] [$(($ty:ident $val:ident))+]
        [] [$(($t_ty:ident $t_val:ident))+]
        [$($t_bounds:tt)*] [$($t_exprs:expr),*]
    ) => {
        impl<P: Pos, $($ty: SendExtraWriter,)+ $($t_ty: SendExtraWriter,)+> ExtractSendExtraWriter<P>
            for $($shape)+<$($ty,)+ List7<$($t_ty,)+ List0>>
        where
            $($bounds)*
            $($t_bounds)*
        {
            fn extract_extra<'a>(view: View<'a, Self, P>) -> Self::Loan<'a> {
                let $($shape)+($($val,)+ List7($($t_val,)+ _)) = view;
                $($shape)+($($exprs,)* List7($($t_exprs,)* List0))
            }
        }
    };
}

for_list_shapes!(send_extra_list);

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
            Under<HandshakeConfirmation, List![
                Ref<LinkClone<<T as ConnectionChoices>::Link>>, Ref<LinkFacts>, Mut<AntiAmplification>,
            ]>,
            Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
            // What reporting a datagram and measuring the next one under the loan need.
            Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>>, Ref<HandshakeConfirmation>,
            At<PacketNumbers, Defer<ConnectionIdDeadlinesChanged>>,
            At<LinkPathRole<InstantOf<T>>, Defer<SharedSendInputsChanged>>,
        ]];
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
        destination_connection_ids_changed => [At<PacketNumbers, Defer<DestinationConnectionIdsChanged>>];
        local_connection_ids_changed => [At<PacketNumbers, Fire<LocalConnectionIdsChanged>>];
        handshake_done_pending_changed => [At<HandshakeConfirmation, Fire<HandshakeDonePendingChanged>>];
        new_token_pending_changed => [At<HandshakeConfirmation, Fire<NewTokenPendingChanged>>];
        notify_send_intents => [At<HandshakeConfirmation, Fire<SendIntentsChanged>>];
        initial_keys_discarded => [At<HandshakeConfirmation, Fire<KeysDiscarded<Initial>>>];
        crypto_notice => [At<HandshakeConfirmation, Fire<CryptoOutputChanged>>];
        send_keys_changed => [At<HandshakeConfirmation, Fire<SendKeysChanged>>];
        pmtu_deadline_notice => [At<RecoveryRtt<RttOf<T, P>>, Fire<PmtuDeadlineChanged>>];
        pmtu_concluded => [At<RecoveryRtt<RttOf<T, P>>, Fire<PmtuConcluded>>];
        congestion_deadline_notice => [At<RecoveryRtt<RttOf<T, P>>, Defer<CongestionDeadlineChanged>>];
        congestion_changed => [At<RecoveryRtt<RttOf<T, P>>, Defer<CongestionChanged>>];
        has_recovery => [Under<LinkPathRole<InstantOf<T>>, Ref<RecoveryRtt<RttOf<T, P>>>>];
        probe_timeout_notice => [At<RecoveryRtt<RttOf<T, P>>, Defer<ProbeTimeoutInputsChanged>>];
        idle_deadline_changed => [Defer<IdleDeadlineChanged>];
        validation_timing_changed => [Fire<ValidationTimingChanged>];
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
pub(super) type RecoveryMembersPos<I> = Head<Tail<B3<B0<B1<Inner<I>>>>>>;
pub(super) type AcceptRecoveryPos<I> = Head<Tail3<B0<B1<B1<Inner<I>>>>>>;
pub(super) type UnsentRttPos<I> = Head<Tail3<B1<B1<B1<Inner<I>>>>>>;
pub(super) type HasRecoveryPos<I> = B3<B0<B2<Inner<I>>>>;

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
            // 19. recovery_fields: recovery members
            $crate::v1::sending::send_path::declared::RecoveryMembersPos<$i>: ::nitori_driver::need::Pos<
                Shape = ::nitori_driver::need::Keyed<
                    ::nitori_hetero::List![$crate::share::PathKey<$p>, $crate::clock::LinkIdOf<$t>],
                >,
            >,
            // 20. accept_columns: link recovery
            $crate::v1::sending::send_path::declared::AcceptRecoveryPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
            // 21. unsent_fields: link rtt
            $crate::v1::sending::send_path::declared::UnsentRttPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
            // 35. has_recovery
            $crate::v1::sending::send_path::declared::HasRecoveryPos<$i>:
                ::nitori_driver::need::Pos<Shape = ::nitori_driver::need::Optional>,
        $body
    };
}
pub(super) use with_send_path_pos;

#[cfg(test)]
mod tests {
    use core::marker::PhantomData;

    use nitori_driver::need::{
        At, EmptyPos, FromPart, Mut, Optional, Ref, Single, SingleView, TreePosition, Under,
    };
    use nitori_hetero::{
        List,
        list::{At as ListAt, list},
        position::{In, Next},
    };

    use super::{ExtractSendExtraWriter, SendExtraWriter};

    #[derive(nitori_driver::id::Numbered)]
    struct TestAnchor;

    #[derive(nitori_driver::id::Numbered)]
    struct TestPart;

    #[test]
    fn single_extra_writer_needs_extract_and_reborrow() {
        let mut a = 1u8;
        let b = 2u16;
        let mut c = 3u32;
        let mut d = 4u64;
        let mut e = 5i16;
        let mut f = 6i32;

        type Extra = List![
            Mut<u8>,
            Ref<u16>,
            Under<TestAnchor, Mut<u32>>,
            Under<TestAnchor, Mut<u64>>,
            At<TestAnchor, Mut<i16>>,
            FromPart<TestPart, Mut<i32>>,
        ];
        type P = List![
            EmptyPos,
            EmptyPos,
            TreePosition<Optional, EmptyPos>,
            TreePosition<Single, EmptyPos>,
            EmptyPos,
            EmptyPos,
        ];

        let mut loan = <Extra as ExtractSendExtraWriter<P>>::extract_extra(list![
            &mut a,
            &b,
            Some(&mut c),
            SingleView::new(&mut d),
            &mut e,
            &mut f,
        ]);

        {
            let mut reborrowed = <Extra as SendExtraWriter>::reborrow_loan(&mut loan);
            **ListAt::<In<0>>::at_mut(&mut reborrowed) += 10;
            assert_eq!(**ListAt::<In<1>>::at(&reborrowed), 2);
            *ListAt::<In<2>>::at_mut(&mut reborrowed)
                .as_deref_mut()
                .unwrap() += 20;
            *ListAt::<In<3>>::at_mut(&mut reborrowed)
                .as_deref_mut()
                .unwrap() += 30;
            **ListAt::<In<4>>::at_mut(&mut reborrowed) += 40;
            **ListAt::<In<5>>::at_mut(&mut reborrowed) += 50;
        }

        assert_eq!((a, b, c, d, e, f), (11, 2, 23, 34, 45, 56));
    }

    #[test]
    fn extra_writer_list_crosses_seven_item_segment_boundary() {
        let mut values = [0u8, 1, 2, 3, 4, 5, 6, 7, 8];
        let [v0, v1, v2, v3, v4, v5, v6, v7, v8] = values.each_mut();

        type Extra = List![
            Mut<u8>,
            Mut<u8>,
            Mut<u8>,
            Mut<u8>,
            Mut<u8>,
            Mut<u8>,
            Mut<u8>,
            Under<TestAnchor, Mut<u8>>,
            Mut<u8>,
        ];
        struct TailPos<const N: usize>(PhantomData<[(); N]>);
        type P = List![
            EmptyPos,
            EmptyPos,
            EmptyPos,
            EmptyPos,
            EmptyPos,
            EmptyPos,
            EmptyPos,
            TreePosition<Optional, EmptyPos>,
            EmptyPos,
        ];
        let _ = PhantomData::<TailPos<0>>;

        let mut loan = <Extra as ExtractSendExtraWriter<P>>::extract_extra(list![
            v0,
            v1,
            v2,
            v3,
            v4,
            v5,
            v6,
            Some(v7),
            v8,
        ]);

        {
            let mut reborrowed = <Extra as SendExtraWriter>::reborrow_loan(&mut loan);
            **ListAt::<In<0>>::at_mut(&mut reborrowed) += 100;
            *ListAt::<Next<In<5>>>::at_mut(&mut reborrowed)
                .as_deref_mut()
                .unwrap() += 100;
            **ListAt::<Next<In<6>>>::at_mut(&mut reborrowed) += 100;
        }

        assert_eq!(values, [100, 1, 2, 3, 4, 5, 6, 107, 108]);
    }
}
