//! Seal a link path's close packet through the native driver.

use core::marker::PhantomData;
use std::sync::Arc;

use bytes::Bytes;
use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    id::Numbered,
    need::{At, Cap, Members, Mut, OwnKey, Plus, PlusView, Pos, Ref, Under},
    react::ReactionPoint,
};
use sakuya_link::Link;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceState, send_journals::SendJournals,
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, datagram::DatagramConnectionId},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    feedback::FeedbackSummariesOf,
    role::LinkPathRole,
    share::LogicalPathKeys,
    v1::{
        Choices, CloseCauseOf, EventsOf, ImmediateClosePolicyOf, OwnZeroRttKeysOf, Side,
        aead_usage::AeadUsage,
        amplification::AntiAmplification,
        application_handles::connection::ConnectionHandleStateOf,
        close::{CloseReasonRecord, ImmediateClosePolicy, LocalCloseCause, TransportClose},
        common_choices::{CommonSide, V1Choices},
        component_events::{ClosePacketChanged, DestinationConnectionIdsChanged},
        confirmation::HandshakeConfirmation,
        connection_ids::{ConnectionIdsOf, LinkPathResetTokenRegistrar, ResetTokenRegistrarOf},
        events::{ConnectionEventSink, ConnectionEvents, PacketEvents, PlainPacket},
        keys::{HandshakeKeys, InitialKeys, OneRttKeys},
        link::{LinkClone, LinkFacts},
        recovery::{datagram_limits, timeout_driver::RecoveryPeerLimits},
        spaces::{driver::PacketNumbers, send_journals_driver::PathSendJournalsOf},
        state_choices::{StateMakerChoices, StateSide},
    },
};

use super::{
    CloseKeys, ClosePacket, ClosePacketShape, ConnectionImmediateClosePolicy, SealedCopies,
    close_at_level, space_index, write_close_datagram,
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ClosePacketChanged;
}

impl Numbered for ClosePacketChanged {
    type Number = <number::ClosePacketChanged as Numbered>::Number;
}
impl ReactionPoint for ClosePacketChanged {
    type Payload<'a> = ();
}

type Entry<T> = HList![
    OwnKey<LinkIdOf<T>>,
    Ref<LinkClone<<T as ConnectionChoices>::Link>>,
    Ref<LinkFacts>,
    Ref<AntiAmplification>,
];
type LinkFactsNeeds<T, P> = HList![
    Ref<ClosePacket>, Ref<LinkPathRole<InstantOf<T>>>, Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    OwnKey<LinkIdOf<T>>, Ref<ConnectionIdsOf<T>>, Ref<RecoveryPeerLimits>,
    At<PacketNumbers, Under<PacketNumbers, Ref<ClosePacket>>>,
    At<HandshakeConfirmation, Under<HandshakeConfirmation, Entry<T>>>,
];
type SealState<T, P> = HList![
    Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<OwnZeroRttKeysOf<T>>,
    Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
    Ref<PathSendJournalsOf<T, P>>,
    Ref<PacketNumbers>,
    Ref<HandshakeConfirmation>,
    Ref<<<T as V1Choices>::Side as Side>::Own>,
    Ref<ConnectionHandleStateOf<T, P>>,
    Mut<ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<T>>>,
    Mut<AeadUsage>,
];
type Report<T, P> = Mut<ConnectionEventSink<EventsOf<T, P>>>;
type Store<T> = HList![
    Mut<ClosePacket>,
    Mut<ConnectionIdsOf<T>>,
    Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>>
];
type Seal<T, P> = HList![
    LinkFactsNeeds<T, P>, Report<T, P>, SealState<T, P>, Store<T>,
    Cap<DestinationConnectionIdsChanged>, Cap<ClosePacketChanged>,
];

/// The successive driver borrows used to seal a closing link path's datagram.
pub type SealCloseNeeds<T, P> = Plus<Seal<T, P>>;

/// Give a closing link path its one protected close datagram. At this point
/// the other link paths' close packet numbers also count as taken.
pub fn seal_close<T, P, I: Pos>(
    mut needs: PlusView<'_, Seal<T, P>, I>,
    now: InstantOf<T>,
) -> Option<()>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
    ConnectionErrorOf<P>: TransportClose,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    ImmediateClosePolicyOf<T>: ImmediateClosePolicy<CloseCauseOf<T, P>>,
{
    let (cause, close, link, offered, taken, mut shape) = {
        let hlist_pat![packet, role, record, link, ids, peer, packets, entries] =
            needs.take::<LinkFactsNeeds<T, P>, _>();
        if packet.is_sealed() || !matches!(role, LinkPathRole::Closing(_)) {
            return None;
        }
        let CloseReason::Local(cause) = record.reason()? else {
            return None;
        };
        let close = LocalCloseCause::immediate_close(&**cause)?;
        let offered = DestinationConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            ResetTokenRegistrarOf<T>,
        >::offer(ids.destination(), &link)
        .next()?;
        let (_, hlist_pat![_, entry, facts, amplification]) = entries
            .iter()
            .find(|(_, hlist_pat![id, _, _, _])| id == &link)?;
        let max_len = datagram_limits(
            entry.0.max_datagram_size().ok(),
            peer.max_udp_payload,
            None,
            None,
        )
        .max_udp_payload();
        let budget = amplification
            .credit(facts.validation)
            .map_or(max_len, |credit| {
                usize::try_from(credit).unwrap_or(usize::MAX).min(max_len)
            });
        let mut taken: [Option<PacketNumber>; 3] = [None; 3];
        for sealed in packets.iter().filter_map(|(_, packet)| packet.sealed()) {
            for (slot, number) in taken.iter_mut().zip(sealed.packet_numbers) {
                *slot = (*slot).max(number);
            }
        }
        let shape = ClosePacketShape {
            dcid: offered.id,
            scid: ids.local(),
            initial_token: Bytes::new(),
            role: <T::Side as CommonSide>::ROLE,
            max_len,
            budget,
        };
        (Arc::clone(cause), close, link, offered, taken, shape)
    };
    let mut copies = SealedCopies::<EventsOf<T, P>, InstantOf<T>> {
        record: <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED
            && needs.take::<Report<T, P>, _>().active().is_some(),
        packets: Vec::new(),
        events: PhantomData,
    };
    let sealed = {
        let hlist_pat![
            initial, handshake, early, one_rtt, journals, numbers, confirmed, own, handle, policy,
            usage
        ] = needs.take::<SealState<T, P>, _>();
        shape.initial_token = <T::Side as Side>::initial_token(own);
        let confirmed = *confirmed == HandshakeConfirmation::Confirmed;
        let keys = CloseKeys {
            initial: initial.send().filter(|_| !confirmed),
            early: <T::Side as StateSide>::zero_rtt_send_keys(early)
                .filter(|_| handle.early_taken()),
            handshake: handshake.send().filter(|_| !confirmed),
            one_rtt: one_rtt.send(),
        };
        let levels = keys.levels(
            |space| {
                let next = journals.0.get(space)?.next_packet_number();
                let past_taken = taken[space_index(space)].and_then(|number| number.checked_add(1));
                let largest = numbers
                    .0
                    .get(space)
                    .and_then(PacketNumberSpaceState::largest_acked);
                Some((next.max(past_taken.unwrap_or(next)), largest))
            },
            |level| {
                close_at_level(
                    policy.policy_mut().adjust(&cause, level, close.clone()),
                    level,
                )
            },
        );
        write_close_datagram(levels, shape, usage, &mut copies)?
    };
    if copies.record
        && let Some(events) = needs.take::<Report<T, P>, _>().active()
    {
        for packet in &copies.packets {
            events.packet_sent(
                now,
                &PlainPacket {
                    level: packet.level,
                    number: packet.number,
                    bytes: &packet.bytes,
                    header_len: packet.header_len,
                    wire_len: packet.wire_len,
                    pmtu_probe: false,
                },
            );
        }
    }
    let ids_changed = {
        let hlist_pat![packet, ids, registrar] = needs.take::<Store<T>, _>();
        let chosen = DatagramConnectionId::<_, _, _, InstantOf<T>>::choose_first(
            ids.destination(),
            &link,
            |each| each.sequence == offered.sequence,
        );
        let changed = chosen.is_some_and(|chosen| {
            chosen.used(
                ids.destination_mut(),
                registrar.registrar_mut(),
                &link,
                sealed.datagram.len(),
            )
        });
        *packet = ClosePacket::Sealed(sealed);
        changed
    };
    if ids_changed {
        needs
            .take::<Cap<DestinationConnectionIdsChanged>, _>()
            .fire(());
    }
    needs.take::<Cap<ClosePacketChanged>, _>().fire(());
    Some(())
}
