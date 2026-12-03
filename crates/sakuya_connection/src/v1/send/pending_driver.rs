//! Gather the protocol frames that the components have ready to send.

use core::marker::PhantomData;

use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{
    call::{Composition, PartsOf},
    capability::{
        BranchOwner, BranchParts, Capability, Contribute, DispatchBranch, EachByPart, EachRun,
    },
    component::{PartList, PartSequenceOf},
    driver::ShortContribution,
    id::Numbered,
    need::{EmptyPos, Pos, Ref, View},
};
use nitori_hetero::{
    list::{List, list_pat},
    sum,
};
use sakuya_recovery_v1::{
    ack_obligation::{AckDue, AckObligation},
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces},
    receive_journals::ReceiveJournals,
};
use sakuya_wire::parts::Alternative;

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, local::LocalConnectionIdStrategy},
    send_strategy::{CloseResendFacts, DriverContent, SendIntentsOf},
    v1::{
        AckObligationsOf, Choices, CryptoSendBufferOf, LocalConnectionIdRegistrationOf, Side,
        close_packet::ClosePacket,
        common_choices::V1Choices,
        connection_ids::ConnectionIdsOf,
        crypto::send::CryptoSender,
        path_response::{PathResponseIntent, PendingPathResponse},
        path_validation::{PathChallengeIntent, PathValidationOf},
        pmtu_probe::{PendingPmtuProbe, PmtuProbeIntent},
        spaces::{ack_driver::PathAckObligationsOf, receive_journals_driver::PathReceiveJournals},
        state_choices::StateSide,
    },
};

use super::{
    AckIntent, CryptoIntent, HandshakeDoneIntent, PendingProbePings, ProbePingIntent, SendIntents,
    shortest_ack_frame,
};

const CRYPTO_LEVELS: [CryptoLevel; 3] = [
    CryptoLevel::Initial,
    CryptoLevel::Handshake,
    CryptoLevel::OneRtt,
];

/// Protocol parts that provide unsent contents directly to the planner.
#[derive(Numbered)]
pub struct DriverContents;

/// The version 1 contribution to the ready contents of a link path.
#[allow(clippy::type_complexity)]
pub struct GatherDriverContent<T, P, I>(PhantomData<fn() -> (T, P, I)>);

/// Find version 1's intents in the composition's intent sum.
pub const fn infer_driver_content<T, P, I>() -> GatherDriverContent<T, P, I>
where
    P: SendIntentsOf<SendIntents: Alternative<SendIntents, I>>,
{
    GatherDriverContent(PhantomData)
}

pub(super) struct PendingFrames<'t, T: Choices> {
    pub(super) obligations: &'t AckObligationsOf<T>,
    pub(super) journals: &'t PacketNumberSpaces<ReceiveJournals<InstantOf<T>>>,
    pub(super) crypto: &'t CryptoSender<CryptoSendBufferOf<T>>,
    pub(super) side: &'t <T::Side as Side>::Own,
    pub(super) new_tokens: &'t <T::Side as StateSide>::NewTokens,
    pub(super) ids: &'t ConnectionIdsOf<T>,
    pub(super) probe_pings: &'t PendingProbePings,
    pub(super) path_response: &'t PendingPathResponse,
    pub(super) pmtu_probe: &'t PendingPmtuProbe,
    pub(super) validation: &'t PathValidationOf<T>,
    pub(super) close: &'t ClosePacket,
}

impl<T: Choices> PendingFrames<'_, T> {
    pub(super) fn gather<J>(&self, out: &mut DriverContent<J>, inject: impl Fn(SendIntents) -> J) {
        for space in PacketNumberSpaceKind::ALL {
            let Some(obligation) = self.obligations.get(space) else {
                continue;
            };
            let make = if obligation.due() == AckDue::Now {
                AckIntent::new
            } else if obligation.wants_piggyback() {
                AckIntent::piggyback
            } else {
                continue;
            };
            if let Some(shortest) = self.journals.get(space).and_then(shortest_ack_frame) {
                out.intents.push(inject(sum::inject(make(space, shortest))));
            }
        }
        for space in self.probe_pings.spaces() {
            out.intents
                .push(inject(sum::inject(ProbePingIntent::new(space))));
        }
        for retirement in DestinationConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            crate::v1::connection_ids::ResetTokenRegistrarOf<T>,
        >::waiting_retirements(self.ids.destination())
        {
            out.intents.push(inject(sum::inject(retirement)));
        }
        if <T::Side as Side>::handshake_done_waiting(self.side) {
            out.intents.push(inject(sum::inject(HandshakeDoneIntent)));
        }
        if let Some(tokens) = <T::Side as StateSide>::new_token_waiting(self.new_tokens) {
            out.intents.push(inject(sum::inject(tokens)));
        }
        for level in CRYPTO_LEVELS {
            if let Some(first_unsent) = self.crypto.first_unsent(level) {
                out.intents
                    .push(inject(sum::inject(CryptoIntent::new(level, first_unsent))));
            }
        }
        for disclosure in LocalConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            LocalConnectionIdRegistrationOf<T>,
        >::waiting_disclosures(self.ids.local_strategy())
        {
            out.intents.push(inject(sum::inject(disclosure)));
        }
        if let Some(data) = self.path_response.data() {
            out.intents
                .push(inject(sum::inject(PathResponseIntent::new(data))));
        }
        if let Some(size) = self.pmtu_probe.size() {
            out.intents
                .push(inject(sum::inject(PmtuProbeIntent::new(size))));
        }
        if self.validation.is_due() {
            out.intents.push(inject(sum::inject(PathChallengeIntent)));
        }
        if let Some(sealed) = self.close.sealed() {
            out.close = Some(CloseResendFacts {
                datagrams_received: sealed.datagrams_received(),
            });
        }
    }
}

type Needs<T> = List![
    Ref<PathAckObligationsOf<T>>,
    Ref<PathReceiveJournals<InstantOf<T>>>,
    Ref<CryptoSender<CryptoSendBufferOf<T>>>,
    Ref<<<T as V1Choices>::Side as Side>::Own>,
    Ref<<<T as V1Choices>::Side as StateSide>::NewTokens>,
    Ref<ConnectionIdsOf<T>>,
    Ref<PendingProbePings>,
    Ref<PendingPathResponse>,
    Ref<PendingPmtuProbe>,
    Ref<PathValidationOf<T>>,
    Ref<ClosePacket>,
];

impl<T: Choices, P, I> Contribute<DriverContents> for GatherDriverContent<T, P, I> {
    type Needs = Needs<T>;
}

impl<T: Choices, P, I> EachRun<DriverContents, DriverContent<P::SendIntents>>
    for GatherDriverContent<T, P, I>
where
    P: SendIntentsOf<SendIntents: Alternative<SendIntents, I>>,
{
    fn each_run<J: Pos>(
        list_pat![
            obligations,
            journals,
            crypto,
            side,
            new_tokens,
            ids,
            probe_pings,
            path_response,
            pmtu_probe,
            validation,
            close
        ]: View<'_, Self::Needs, J>,
        out: &mut DriverContent<P::SendIntents>,
    ) {
        PendingFrames::<T> {
            obligations: &obligations.spaces,
            journals: &journals.0,
            crypto,
            side,
            new_tokens,
            ids,
            probe_pings,
            path_response,
            pmtu_probe,
            validation,
            close,
        }
        .gather(out, P::SendIntents::inject);
    }
}

/// The v1 pending-content contribution with the registered side components.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub struct GatherDriverContentWithNeeds<T, P, I, Own, Tokens>(
    PhantomData<fn() -> (T, P, I, Own, Tokens)>,
);

#[nitori_driver::export_needs(export)]
impl<T: Choices, P, I, Own: 'static, Tokens: 'static> Contribute<DriverContents>
    for GatherDriverContentWithNeeds<T, P, I, Own, Tokens>
{
    type Needs = List![
        Ref<PathAckObligationsOf<T>>,
        Ref<PathReceiveJournals<InstantOf<T>>>,
        Ref<CryptoSender<CryptoSendBufferOf<T>>>,
        Ref<Own>,
        Ref<Tokens>,
        Ref<ConnectionIdsOf<T>>,
        Ref<PendingProbePings>,
        Ref<PendingPathResponse>,
        Ref<PendingPmtuProbe>,
        Ref<PathValidationOf<T>>,
        Ref<ClosePacket>,
    ];
}

impl<T, P, I, Own, Tokens> EachRun<DriverContents, DriverContent<P::SendIntents>>
    for GatherDriverContentWithNeeds<T, P, I, Own, Tokens>
where
    T: Choices,
    <T as V1Choices>::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
    Own: 'static,
    Tokens: 'static,
    P: SendIntentsOf<SendIntents: Alternative<SendIntents, I>>,
{
    fn each_run<J: Pos>(
        fields: View<'_, <Self as Contribute<DriverContents>>::Needs, J>,
        out: &mut DriverContent<P::SendIntents>,
    ) {
        GatherDriverContent::<T, P, I>::each_run::<J>(fields, out);
    }
}

/// Fields read by version 1's pending-content contribution.
#[doc(hidden)]
pub type GatherV1Content<'a, T> = View<'a, Needs<T>, EmptyPos>;

impl<T, P, I> BranchOwner for GatherDriverContent<T, P, I> {
    type Part = crate::part::DriverPart<crate::v1::Part, T, P>;
}

impl<T, P, I> DispatchBranch<GatherV1Content<'_, T>, (), &mut DriverContent<P::SendIntents>, ()>
    for GatherDriverContent<T, P, I>
where
    T: Choices,
    P: SendIntentsOf<SendIntents: Alternative<SendIntents, I>>,
{
    fn run(loan: &mut GatherV1Content<'_, T>, (): (), content: &mut DriverContent<P::SendIntents>) {
        ShortContribution::<DriverContents, Self>::HANDLE.each(*loan, content);
    }
}

/// Pending-content loans and branch order declared by a native composition.
#[doc(hidden)]
pub trait DriverContentPlans<J>: Composition {
    type Loan<'a>;
    type Branches: BranchParts<Parts = PartSequenceOf<PartsOf<Self>>>
        + for<'a> EachByPart<Self::Loan<'a>, DriverContent<J>>;
}

/// The pending-content loans of all the driver parts, taken in part order.
#[doc(hidden)]
pub trait GatherDriverContents<J>: Capability {
    /// Gather the contents exposed by the composition's ordered loans.
    fn gather<I: Pos>(loan: Self::Object<'_, I>, content: &mut DriverContent<J>);
}

/// Check that the short loans follow the complete composition's part sequence.
#[doc(hidden)]
pub fn check_driver_content_parts<Q, Parts>()
where
    Q: Composition,
    PartsOf<Q>: PartList<PartsOf<Q>, Sequence = Parts>,
{
}

/// Declare one pending-content loan for each driver part, including empty slots.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_gather_driver_contents {
    (for [$q:ident, $protocol:ident]; parts [$([$($owner:tt)+]),+ $(,)?];) => {
        use $crate::v1::send::pending_driver::{DriverContents, GatherDriverContents};

        type DriverContentIntents = <$protocol as $crate::send_strategy::SendIntentsOf>::SendIntents;

        #[doc(hidden)]
        pub struct GatherAllDriverContents;

        #[::nitori_driver::export_needs]
        impl ::nitori_driver::capability::Capability for GatherAllDriverContents {
            type Needs = SequentialNeeds<List![
                $(Cap<Contributed<PartNeeds<DriverContents, $q, $($owner)+>>>),+
            ]>;
            type Object<'a, I: Pos> = impl FnOnce(
                &mut $crate::send_strategy::DriverContent<DriverContentIntents>,
            );

            fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
                move |content| {
                    $(
                        let (_, steps) = steps.next(|part| part.each::<
                            DriverContents,
                            ::nitori_driver::capability::ContributionOf<$($owner)+, DriverContents, $q>,
                            _,
                        >(content));
                    )+
                    let _ = steps;
                }
            }
        }

        impl GatherDriverContents<DriverContentIntents> for GatherAllDriverContents {
            fn gather<I: Pos>(
                loan: <Self as ::nitori_driver::capability::Capability>::Object<'_, I>,
                content: &mut $crate::send_strategy::DriverContent<DriverContentIntents>,
            ) {
                loan(content);
            }
        }

        const _: fn() = $crate::v1::send::pending_driver::check_driver_content_parts::<
            $q, List![$($($owner)+),+],
        >;
    };
}
