//! Gather the protocol frames that the components have ready to send.

use crate::v1::connection_ids::PathLocalConnectionIdsOf;
use core::marker::PhantomData;

use kasen_handshake::crypto_stream::CryptoLevel;
use nitori_driver::{
    call::{Composition, PartsOf},
    capability::{BranchParts, Capability, Contribute, EachByPart, EachRun},
    component::{PartList, PartSequenceOf},
    id::Numbered,
    need::{EmptyPos, Members, Optional, Pos, Ref, TreePosition, Under, View},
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
    connection_id::{
        DestinationConnectionIdStrategy,
        local::{LocalConnectionIdStrategy, NewConnectionIdIntent},
    },
    kind::PathEntryKey,
    send_strategy::{CloseResendFacts, DriverContent, SendIntentsOf},
    share::LogicalPathKeys,
    v1::{
        AckObligationsOf, Choices, CryptoSendBufferOf, LocalConnectionIdRegistrationOf, Side,
        close_packet::ClosePacket,
        close_request::DatagramAcceptance,
        common_choices::V1Choices,
        connection_ids::PathDestinationConnectionIdsOf,
        crypto::send::CryptoSender,
        path_response::{PathResponseIntent, PendingPathResponse},
        path_validation::{PathChallengeIntent, PathValidation, PathValidationOf},
        pmtu_probe::{PendingPmtuProbe, PmtuProbeIntent},
        spaces::{ack_driver::PathAckObligationsOf, receive_journals_driver::PathReceiveJournals},
        state_choices::StateSide,
    },
};

use super::{
    AckIntent, CryptoIntent, HandshakeDoneIntent, PendingProbePings, RetireConnectionIdIntent,
    SendIntents, shortest_ack_frame,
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

pub(super) struct PendingFrames<'t, T: Choices> {
    pub(super) obligations: &'t AckObligationsOf<T>,
    pub(super) journals: &'t PacketNumberSpaces<ReceiveJournals<InstantOf<T>>>,
    pub(super) crypto: Option<&'t CryptoSender<CryptoSendBufferOf<T>>>,
    pub(super) side: &'t <T::Side as Side>::Own,
    pub(super) new_tokens: &'t <T::Side as StateSide>::NewTokens,
    /// Absent once the path is abandoned: nothing is left to retire.
    pub(super) ids: Option<&'t PathDestinationConnectionIdsOf<T>>,
    pub(super) local_ids: &'t PathLocalConnectionIdsOf<T>,
    pub(super) probe_pings: &'t PendingProbePings,
    pub(super) path_response: &'t PendingPathResponse,
    pub(super) pmtu_probe: &'t PendingPmtuProbe,
    pub(super) validation: Option<&'t PathValidationOf<T>>,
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
        for ping in self.probe_pings.intents() {
            out.intents.push(inject(sum::inject(ping)));
        }
        for retirement in self.ids.into_iter().flat_map(|ids| {
            DestinationConnectionIdStrategy::<
                LinkIdOf<T>,
                InstantOf<T>,
                crate::v1::connection_ids::ResetTokenRegistrarOf<T>,
            >::waiting_retirements(ids.destination())
        }) {
            out.intents.push(inject(sum::inject(retirement)));
        }
        if <T::Side as Side>::handshake_done_waiting(self.side) {
            out.intents.push(inject(sum::inject(HandshakeDoneIntent)));
        }
        if let Some(tokens) = <T::Side as StateSide>::new_token_waiting(self.new_tokens) {
            out.intents.push(inject(sum::inject(tokens)));
        }
        if let Some(crypto) = self.crypto {
            for level in CRYPTO_LEVELS {
                if let Some(first_unsent) = crypto.first_unsent(level) {
                    out.intents
                        .push(inject(sum::inject(CryptoIntent::new(level, first_unsent))));
                }
            }
        }
        for disclosure in LocalConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            LocalConnectionIdRegistrationOf<T>,
        >::waiting_disclosures(self.local_ids.local_strategy())
        {
            out.intents.push(inject(sum::inject(disclosure)));
        }
        for data in self.path_response.data() {
            out.intents
                .push(inject(sum::inject(PathResponseIntent::new(data))));
        }
        if let Some(size) = self.pmtu_probe.size() {
            out.intents
                .push(inject(sum::inject(PmtuProbeIntent::new(size))));
        }
        if self.validation.is_some_and(PathValidation::is_due) {
            out.intents.push(inject(sum::inject(PathChallengeIntent)));
        }
        if let Some(sealed) = self.close.sealed() {
            out.close = Some(CloseResendFacts {
                datagrams_received: sealed.datagrams_received(),
            });
        }
    }
}

type Needs<T, P> = List![
    Ref<PathAckObligationsOf<T>>,
    Ref<PathReceiveJournals<InstantOf<T>>>,
    Under<DatagramAcceptance, Ref<CryptoSender<CryptoSendBufferOf<T>>>>,
    Ref<<<T as V1Choices>::Side as Side>::Own>,
    Ref<<<T as V1Choices>::Side as StateSide>::NewTokens>,
    // The send side is a sibling of the logical path.
    Under<PathEntryKey<P>, Ref<PathDestinationConnectionIdsOf<T>>>,
    Ref<PathLocalConnectionIdsOf<T>>,
    Ref<PendingProbePings>,
    Ref<PendingPathResponse>,
    Ref<PendingPmtuProbe>,
    Under<PendingProbePings, Ref<PathValidationOf<T>>>,
    Ref<ClosePacket>,
];

impl<T: Choices, P: LogicalPathKeys + 'static, I> Contribute<DriverContents>
    for GatherDriverContent<T, P, I>
{
    type Needs = Needs<T, P>;
}

impl<T: Choices, P, I> EachRun<DriverContents, DriverContent<P::SendIntents>>
    for GatherDriverContent<T, P, I>
where
    P: LogicalPathKeys + SendIntentsOf<SendIntents: Alternative<SendIntents, I>> + 'static,
{
    fn each_run<J: Pos>(
        list_pat![
            obligations,
            journals,
            crypto,
            side,
            new_tokens,
            sides,
            local_ids,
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
            crypto: crypto.iter().next().map(|(_, sender)| *sender),
            side,
            new_tokens,
            ids: sides.iter().next().map(|(_, ids)| *ids),
            local_ids,
            probe_pings,
            path_response,
            pmtu_probe,
            validation: validation.iter().next().map(|(_, v)| *v),
            close,
        }
        .gather(out, P::SendIntents::inject);
    }
}

/// The v1 pending-content contribution with the registered side components.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker retains the types and slot of the pending content contribution"
)]
pub struct GatherDriverContentWithNeeds<T, P, I, Own, Tokens>(
    PhantomData<fn() -> (T, P, I, Own, Tokens)>,
);

#[nitori_driver::export_needs(export)]
impl<T: Choices, P: LogicalPathKeys + 'static, I, Own: 'static, Tokens: 'static>
    Contribute<DriverContents> for GatherDriverContentWithNeeds<T, P, I, Own, Tokens>
{
    type Needs = List![
        Ref<PathAckObligationsOf<T>>,
        Ref<PathReceiveJournals<InstantOf<T>>>,
        Under<DatagramAcceptance, Ref<CryptoSender<CryptoSendBufferOf<T>>>>,
        Ref<Own>,
        Ref<Tokens>,
        Under<PathEntryKey<P>, Ref<PathDestinationConnectionIdsOf<T>>>,
        Ref<PathLocalConnectionIdsOf<T>>,
        Ref<PendingProbePings>,
        Ref<PendingPathResponse>,
        Ref<PendingPmtuProbe>,
        Under<PendingProbePings, Ref<PathValidationOf<T>>>,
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
    P: LogicalPathKeys + SendIntentsOf<SendIntents: Alternative<SendIntents, I>> + 'static,
{
    fn each_run<J: Pos>(
        fields: View<'_, <Self as Contribute<DriverContents>>::Needs, J>,
        out: &mut DriverContent<P::SendIntents>,
    ) {
        GatherDriverContent::<T, P, I>::each_run::<J>(fields, out);
    }
}

/// Where a sender lends the fields of version 1's pending-content
/// contribution from its own loan. The CRYPTO sender and the send side's
/// connection IDs each belong to a node that can end before the path.
#[doc(hidden)]
pub type GatherV1Position = List![
    EmptyPos,
    EmptyPos,
    TreePosition<Optional, EmptyPos>,
    EmptyPos,
    EmptyPos,
    TreePosition<Optional, EmptyPos>,
    EmptyPos,
    EmptyPos,
    EmptyPos,
    EmptyPos,
    TreePosition<Optional, EmptyPos>,
];

/// Fields read by version 1's pending-content contribution.
#[doc(hidden)]
pub type GatherV1Content<'a, T, P> = View<'a, Needs<T, P>, GatherV1Position>;

/// Read driver-owned intents from the writer fields already borrowed for
/// this datagram, and from the paths the fill loan holds (`paths`, a
/// [`GatherPaths`](super::GatherPaths)). An extension gathers after version
/// 1, and may take over the frames version 1 gathered for the filled path
/// ([`withdraw_application_ack_and_id_intents`]). An extension that only
/// publishes from application threads has no driver contents to gather
/// here.
#[doc(hidden)]
pub trait GatherWriterContent<Slot, Paths, J> {
    fn gather_writer_content(slot: &Slot, paths: &Paths, out: &mut DriverContent<J>);
}

impl<Slot, Paths, J> GatherWriterContent<Slot, Paths, J> for () {
    fn gather_writer_content(_: &Slot, _: &Paths, _: &mut DriverContent<J>) {}
}

/// Keep the base and the writer slots in composition order when a sender
/// re-reads its pending contents for the next datagram in a batch. The
/// writer slots also read the paths the fill loan holds (`paths`).
#[doc(hidden)]
pub trait GatherWithWriters<Slots, Paths, J> {
    fn gather_with_writers(
        slots: &Slots,
        paths: &Paths,
        out: &mut DriverContent<J>,
        base: impl FnOnce(&mut DriverContent<J>),
    );
}

/// Withdraw from `out` the intents version 1 gathered for the filled path's
/// application data ACK, NEW_CONNECTION_ID and RETIRE_CONNECTION_ID frames,
/// for an extension that writes those frames in its own form instead, such
/// as multipath's PATH_ACK and PATH_*_CONNECTION_ID frames (RFC 10069 §2.3,
/// §3.2). The Initial and Handshake ACK frames stay.
///
/// Only a writer that gathers after version 1 finds them: a composition
/// gathers version 1 before the extensions it lists after it, and every
/// extension of a host composition is listed after it. Before version 1,
/// `out` holds none of its intents yet, and nothing is withdrawn.
#[doc(hidden)]
pub fn withdraw_application_ack_and_id_intents<J, I>(out: &mut DriverContent<J>)
where
    J: Alternative<SendIntents, I>,
{
    // Each arm names the intent's type, so that a reordered `SendIntents`
    // fails to compile here instead of withdrawing another intent.
    out.intents.retain(|intent| {
        !J::get(intent).is_some_and(|intent| match intent {
            sum::Sum4::V0(AckIntent { space, .. }) => {
                *space == PacketNumberSpaceKind::ApplicationData
            }
            sum::Sum4::V2(RetireConnectionIdIntent { .. }) => true,
            sum::Sum4::Next(sum::Sum7::V2(NewConnectionIdIntent { .. })) => true,
            _ => false,
        })
    });
}

/// Pending-content loans and branch order declared by a native composition.
#[doc(hidden)]
pub trait DriverContentPlans<J>: Composition {
    type Loan<'a>;
    type Branches: BranchParts<Parts = PartSequenceOf<PartsOf<Self>>>
        + for<'a> EachByPart<Self::Loan<'a>, DriverContent<J>>;
}

mod coverage {
    use super::DriverContents;
    use crate::v1::driver_declarations::Contributed;
    use nitori_driver::{
        capability::{Capability, CompositionContributions, Contribute, ContributionsOf},
        need::{BranchList, Cap, SequentialNeeds},
    };
    use nitori_hetero::list::{FullList, List, List0, NonEmpty, for_list_shapes};

    trait ContentLoans: List {
        type Needs: List;
    }

    impl ContentLoans for List0 {
        type Needs = List0;
    }

    macro_rules! content_loans {
        (empty $empty:path) => {};
        (segment $root:ident::list::$shape:ident; $rest:ident $tail:ident;
            $(($item:ident $value:ident))+
        ) => {
            impl<$($item,)+ $rest: FullList> ContentLoans
                for $root::list::$shape<$($item,)+ $rest>
            where
                Self: NonEmpty<Head: Contribute<DriverContents>, Tail: ContentLoans>,
            {
                type Needs = <<<Self as NonEmpty>::Tail as ContentLoans>::Needs as List>::Prepended<
                    Cap<Contributed<<<Self as NonEmpty>::Head as Contribute<DriverContents>>::Needs>>,
                >;
            }
        };
    }

    for_list_shapes!(content_loans);

    // Seal coverage to the exact loans derived from the registered contribution list.
    pub trait Complete<Q> {}

    impl<Q, G> Complete<Q> for G
    where
        Q: CompositionContributions<DriverContents>,
        ContributionsOf<Q, DriverContents>: ContentLoans<Needs: BranchList>,
        G: Capability<
            Needs = SequentialNeeds<<ContributionsOf<Q, DriverContents> as ContentLoans>::Needs>,
        >,
    {
    }
}

/// The pending-content loans of all the driver parts, taken in part order.
#[doc(hidden)]
pub trait GatherDriverContents<J, Q>: Capability + coverage::Complete<Q> {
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
/// The family name matches the registration. The macro imports it from the
/// path supplied after `from`.
#[doc(hidden)]
#[macro_export]
#[allow_internal_unstable(impl_trait_in_assoc_type)]
macro_rules! __v1_gather_driver_contents {
    (for [$q:ty, $protocol:ident]; family [$family:ident from $family_path:path]; parts [$([$($owner:tt)+]),+ $(,)?];) => {
        $crate::__v1_gather_driver_contents! {
            @gen [[] [] [] []];
            for [$q, $protocol]; family [$family from $family_path]; parts [$([$($owner)+]),+];
        }
    };
    (
        @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        for [$q:ty, $protocol:ident]; family [$family:ident from $family_path:path]; parts [$([$($owner:tt)+]),+ $(,)?];
    ) => {
        use $family_path as $family;

        $crate::__v1_gather_driver_contents! { @marker [[$($g_decl_trail)*]] [$q] }

        #[$crate::composition::__private::nitori_driver::export_needs]
        impl<$($g_decl_trail)*> $crate::composition::__private::nitori_driver::capability::Capability for GatherAllDriverContents $($g_args)* {
            type Needs = $crate::composition::__private::nitori_driver::need::SequentialNeeds<$crate::composition::__private::nitori_driver::nitori_hetero::List![
                $($crate::composition::__private::nitori_driver::need::Cap<$crate::v1::driver_declarations::Contributed<
                    $crate::composition::__private::nitori_driver::capability::PartNeeds<$family, $q, $($owner)+>,
                >>),+
            ]>;
            type Object<'a, I: $crate::composition::__private::nitori_driver::need::Pos> = impl FnOnce(
                &mut $crate::send_strategy::DriverContent<<$protocol as $crate::send_strategy::SendIntentsOf>::SendIntents>,
            );

            fn assemble<'a, I: $crate::composition::__private::nitori_driver::need::Pos>(steps: $crate::composition::__private::nitori_driver::need::View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
                move |content| {
                    $(
                        let (_, steps) = steps.next(|part| part.each::<
                            $family,
                            $crate::composition::__private::nitori_driver::capability::ContributionOf<$($owner)+, $family, $q>,
                            _,
                        >(content));
                    )+
                    let _ = steps;
                }
            }
        }

        impl<$($g_decl_trail)*> $crate::v1::send::pending_driver::GatherDriverContents<
            <$protocol as $crate::send_strategy::SendIntentsOf>::SendIntents, $q,
        > for GatherAllDriverContents $($g_args)* {
            fn gather<I: $crate::composition::__private::nitori_driver::need::Pos>(
                loan: <Self as $crate::composition::__private::nitori_driver::capability::Capability>::Object<'_, I>,
                content: &mut $crate::send_strategy::DriverContent<<$protocol as $crate::send_strategy::SendIntentsOf>::SendIntents>,
            ) {
                loan(content);
            }
        }

        const _: () = {
            #[allow(dead_code)]
            fn __check_driver_content_parts<$($g_decl_trail)*>() {
                $crate::v1::send::pending_driver::check_driver_content_parts::<
                    $q, $crate::composition::__private::nitori_driver::nitori_hetero::List![$($($owner)+),+],
                >();
            }
        };
    };
    (@marker [[]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct GatherAllDriverContents<Scope = $q>(::core::marker::PhantomData<fn() -> Scope>);
    };
    (@marker [[$($g_decl_trail:tt)+]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct GatherAllDriverContents<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> $q>);
    };
}
