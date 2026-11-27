//! Gather the protocol frames that the components have ready to send.

use core::marker::PhantomData;

use frunk_core::{HList, coproduct::CoprodInjector, hlist_pat};
use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{
    capability::{Contribute, EachRun},
    id::Numbered,
    need::{Pos, Ref, View},
};
use sakuya_recovery_v1::{
    ack_obligation::{AckDue, AckObligation},
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces},
    receive_journals::ReceiveJournals,
};
use sakuya_wire::parts::Coproduct;

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, local::LocalConnectionIdStrategy},
    send_strategy::{CloseResendFacts, DriverContent, SendIntentsOf},
    v1::{
        AckObligationsOf, Choices, CryptoSendBufferOf, LocalConnectionIdRegistrationOf, Side,
        close_packet::ClosePacket,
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
    P: SendIntentsOf<SendIntents: CoprodInjector<SendIntents, I>>,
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
                out.intents
                    .push(inject(Coproduct::inject(make(space, shortest))));
            }
        }
        for space in self.probe_pings.spaces() {
            out.intents
                .push(inject(Coproduct::inject(ProbePingIntent::new(space))));
        }
        for retirement in DestinationConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            crate::v1::connection_ids::ResetTokenRegistrarOf<T>,
        >::waiting_retirements(self.ids.destination())
        {
            out.intents.push(inject(Coproduct::inject(retirement)));
        }
        if <T::Side as Side>::handshake_done_waiting(self.side) {
            out.intents
                .push(inject(Coproduct::inject(HandshakeDoneIntent)));
        }
        if let Some(tokens) = <T::Side as StateSide>::new_token_waiting(self.new_tokens) {
            out.intents.push(inject(Coproduct::inject(tokens)));
        }
        for level in CRYPTO_LEVELS {
            if let Some(first_unsent) = self.crypto.first_unsent(level) {
                out.intents.push(inject(Coproduct::inject(CryptoIntent::new(
                    level,
                    first_unsent,
                ))));
            }
        }
        for disclosure in LocalConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            LocalConnectionIdRegistrationOf<T>,
        >::waiting_disclosures(self.ids.local_strategy())
        {
            out.intents.push(inject(Coproduct::inject(disclosure)));
        }
        if let Some(data) = self.path_response.data() {
            out.intents
                .push(inject(Coproduct::inject(PathResponseIntent::new(data))));
        }
        if let Some(size) = self.pmtu_probe.size() {
            out.intents
                .push(inject(Coproduct::inject(PmtuProbeIntent::new(size))));
        }
        if self.validation.is_due() {
            out.intents
                .push(inject(Coproduct::inject(PathChallengeIntent)));
        }
        if let Some(sealed) = self.close.sealed() {
            out.close = Some(CloseResendFacts {
                datagrams_received: sealed.datagrams_received(),
            });
        }
    }
}

/// The current contents of version 1's state, read from the link path.
pub struct DriverContentPiece<'t, T: Choices, P, I> {
    frames: PendingFrames<'t, T>,
    position: PhantomData<fn() -> (P, I)>,
}

type V1<T> = <T as crate::v1::common_choices::V1Choices>::Side;
type Needs<T> = HList![
    Ref<PathAckObligationsOf<T>>,
    Ref<PathReceiveJournals<InstantOf<T>>>,
    Ref<CryptoSender<CryptoSendBufferOf<T>>>,
    Ref<<V1<T> as Side>::Own>,
    Ref<<V1<T> as StateSide>::NewTokens>,
    Ref<ConnectionIdsOf<T>>,
    Ref<PendingProbePings>,
    Ref<PendingPathResponse>,
    Ref<PendingPmtuProbe>,
    Ref<PathValidationOf<T>>,
    Ref<ClosePacket>,
];

impl<T: Choices, P, I> Contribute<DriverContents> for GatherDriverContent<T, P, I> {
    type Needs = Needs<T>;
    type Piece<'t> = DriverContentPiece<'t, T, P, I>;

    fn assemble<'t, J: Pos>(
        hlist_pat![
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
        ]: View<'t, Self::Needs, J>,
    ) -> Self::Piece<'t> {
        DriverContentPiece {
            frames: PendingFrames {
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
            },
            position: PhantomData,
        }
    }
}

impl<T: Choices, P, I> EachRun<DriverContents, DriverContent<P::SendIntents>>
    for DriverContentPiece<'_, T, P, I>
where
    P: SendIntentsOf<SendIntents: CoprodInjector<SendIntents, I>>,
{
    fn each_run(&mut self, out: &mut DriverContent<P::SendIntents>) {
        self.frames.gather(out, P::SendIntents::inject);
    }
}
