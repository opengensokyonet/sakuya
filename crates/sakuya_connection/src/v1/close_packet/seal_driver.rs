//! Seal a link path's close packet through the native driver.

use crate::kind::PathEntryKey;
use core::marker::PhantomData;
use std::sync::Arc;

use bytes::Bytes;

use nitori_driver::need::{Cap, EmptyPos, Mut, Ref, View};
use sakuya_link::Link;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceState, send_journals::SendJournals,
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, datagram::DatagramConnectionId},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    feedback::FeedbackSummariesOf,
    protocol::{InitialKeysOf, OneRttKeyOf, ProtocolList, VersionOf},
    send_strategy::LinkPathRoleKind,
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices, CloseCauseOf, EventsOf, ImmediateClosePolicyOf, OwnZeroRttKeysOf, Side,
        aead_usage::AeadUsage,
        amplification::AntiAmplification,
        application_handles::connection::ConnectionHandleStateOf,
        close::{CloseReasonRecord, ImmediateClosePolicy, LocalCloseCause, TransportClose},
        common_choices::{CommonSide, V1Choices},
        confirmation::{HandshakeConfirmation, HandshakePhase},
        connection_ids::{
            LinkPathResetTokenRegistrar, LocalHandshakeConnectionId,
            PathDestinationConnectionIdsOf, ResetTokenRegistrarOf,
        },
        events::{ConnectionEventSink, ConnectionEvents, PacketEvents},
        keys::{HandshakeKeys, InitialKeySlot, OneRttKeys, OneRttProtection},
        link::{LinkClone, LinkFacts},
        recovery::{datagram_limits, timeout_driver::RecoveryPeerLimits},
        spaces::{driver::PacketNumbers, send_journals_driver::PathSendJournalsOf},
        state_choices::{StateMakerChoices, StateSide},
    },
};

use super::{
    CloseKeys, ClosePacket, ClosePacketShape, ConnectionImmediateClosePolicy, SealedCopies,
    close_at_level, space_index, write_close_datagram_for,
};

/// The current path, its connection IDs and its matched link entry.
/// An abandoned path has no send side, and so no connection IDs.
#[doc(hidden)]
pub struct CloseSealFacts<'a, T: Choices, P: ConnectionErrorsOf> {
    pub packet: &'a ClosePacket,
    pub role: LinkPathRoleKind,
    pub record: &'a CloseReasonRecord<CloseCauseOf<T, P>>,
    pub link: LinkIdOf<T>,
    pub ids: Option<&'a PathDestinationConnectionIdsOf<T>>,
    pub peer: &'a RecoveryPeerLimits,
    pub packets: Vec<&'a ClosePacket>,
    pub entry: &'a LinkClone<T::Link>,
    pub facts: &'a LinkFacts,
    pub amplification: &'a AntiAmplification,
}

/// The key, journal and policy fields used to seal one close packet.
#[doc(hidden)]
pub type CloseSealState<T, P> = ::nitori_driver::nitori_hetero::List![
    nitori_driver::need::At<PathEntryKey<P>, nitori_driver::need::OwnKey<PathKey<P>>>,
    Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
    Ref<OwnZeroRttKeysOf<T, P>>,
    Ref<
        OneRttKeys<
            <T as StateMakerChoices>::Crypto,
            InstantOf<T>,
            VersionOf<P>,
            OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
        >,
    >,
    Ref<PathSendJournalsOf<T, P>>,
    Ref<PacketNumbers>,
    Cap<HandshakePhase>,
    Ref<<<T as V1Choices>::Side as Side>::Own>,
    Ref<LocalHandshakeConnectionId>,
    Ref<ConnectionHandleStateOf<T, P>>,
    Mut<ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<T>>>,
    Mut<AeadUsage>,
    Mut<crate::protocol::QuicBitState<P>>,
];
/// Where a sealed close packet is kept, with the connection IDs it used.
#[doc(hidden)]
pub struct CloseSealStore<'a, T: Choices> {
    pub packet: &'a mut ClosePacket,
    /// Absent once the path is abandoned.
    pub ids: Option<&'a mut PathDestinationConnectionIdsOf<T>>,
    pub registrar: &'a mut LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>,
}
/// Short loans and notifications used while preparing a closing path.
#[doc(hidden)]
pub trait SealClosePhases<T, P>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: 'static,
{
    fn close_facts<R>(&mut self, f: impl FnOnce(CloseSealFacts<'_, T, P>) -> R) -> Option<R>;
    fn close_keys<R>(
        &mut self,
        f: impl FnOnce(View<'_, CloseSealState<T, P>, EmptyPos>) -> R,
    ) -> Option<R>;
    fn close_events<R>(
        &mut self,
        f: impl FnOnce(&mut ConnectionEventSink<EventsOf<T, P>>) -> R,
    ) -> Option<R>;
    fn close_store<R>(&mut self, f: impl FnOnce(CloseSealStore<'_, T>) -> R) -> Option<R>;
    fn close_destination_changed(&mut self);
    fn close_packet_changed(&mut self);
}

/// Give a closing link path its one protected close datagram. At this point
/// the other link paths' close packet numbers also count as taken.
pub fn seal_close<T, P>(needs: &mut impl SealClosePhases<T, P>, _now: InstantOf<T>) -> Option<()>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    ConnectionErrorOf<P>: TransportClose,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    ImmediateClosePolicyOf<T>: ImmediateClosePolicy<CloseCauseOf<T, P>>,
{
    let (cause, close, link, offered, taken, mut shape) = needs
        .close_facts(|facts| {
            let CloseSealFacts {
                packet,
                role,
                record,
                link,
                ids,
                peer,
                packets,
                entry,
                facts,
                amplification,
            } = facts;
            if packet.is_sealed() || !matches!(role, LinkPathRoleKind::Closing) {
                return None;
            }
            let CloseReason::Local(cause) = record.reason()? else {
                return None;
            };
            let close = LocalCloseCause::immediate_close(&**cause)?;
            // An abandoned path sends nothing more, not even a close packet.
            let ids = ids?;
            let offered = DestinationConnectionIdStrategy::<
                LinkIdOf<T>,
                InstantOf<T>,
                ResetTokenRegistrarOf<T>,
            >::offer(ids.destination(), &link)
            .next()?;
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
            for sealed in packets.into_iter().filter_map(ClosePacket::sealed) {
                for (slot, number) in taken.iter_mut().zip(sealed.packet_numbers) {
                    *slot = (*slot).max(number);
                }
            }
            let shape = ClosePacketShape {
                dcid: offered.id,
                scid: ConnectionId::EMPTY,
                initial_token: Bytes::new(),
                role: <T::Side as CommonSide>::ROLE,
                max_len,
                budget,
            };
            Some((Arc::clone(cause), close, link, offered, taken, shape))
        })
        .expect("the closing link must lend its packet facts")?;
    // The facts, keys and events all come from the same live path batch.
    let mut copies = SealedCopies::<EventsOf<T, P>, InstantOf<T>> {
        record: <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED
            && needs
                .close_events(|events| events.active().is_some())
                .expect("the closing link must lend its event sink"),
        packets: Vec::new(),
        events: PhantomData,
    };
    let mut sealed = needs
        .close_keys(|state| {
            let ::nitori_driver::nitori_hetero::list_pat![
                path_key, initial, handshake, early, one_rtt, journals, numbers, confirmed, own,
                local, handle, policy, usage, quic_bit
            ] = state;
            shape.scid = local.get();
            shape.initial_token = <T::Side as Side>::initial_token(own);
            // After the open node ends, its phase no longer tells us which
            // levels can carry a close. Confirmation discarded Handshake
            // keys. When closing itself discards them, it also disables
            // Initial sending, so neither case permits a long-header close.
            let long_header = confirmed != HandshakeConfirmation::Confirmed
                && !matches!(handshake, HandshakeKeys::Discarded);
            let keys = CloseKeys {
                initial: initial.send_keys().filter(|_| long_header),
                early: <T::Side as StateSide>::zero_rtt_send_keys(early)
                    .filter(|_| handle.early_taken()),
                handshake: handshake.send().filter(|_| long_header),
                one_rtt: one_rtt.send(),
            };
            let levels = keys.levels(
                |space| {
                    let next = journals.spaces.get(space)?.next_packet_number();
                    let past_taken =
                        taken[space_index(space)].and_then(|number| number.checked_add(1));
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
            write_close_datagram_for::<_, _, VersionOf<P>, OneRttKeyOf<T::Crypto, P>, PathKey<P>>(
                levels,
                shape,
                path_key,
                usage,
                &mut copies,
                &mut quic_bit.0,
            )
        })
        .expect("the closing link must lend its packet keys")?;
    if copies.record {
        sealed.plain_packets = copies.packets;
    }
    let ids_changed = needs
        .close_store(
            |CloseSealStore {
                 packet,
                 ids,
                 registrar,
             }| {
                // The facts above lent the same send side in this batch.
                let changed = ids.is_some_and(|ids| {
                    let chosen = DatagramConnectionId::<_, _, _, InstantOf<T>>::choose_first(
                        ids.destination(),
                        &link,
                        |each| each.sequence == offered.sequence,
                    );
                    chosen.is_some_and(|chosen| {
                        chosen.used(
                            ids.destination_mut(),
                            registrar.registrar_mut(),
                            &link,
                            sealed.datagram.len(),
                        )
                    })
                });
                *packet = ClosePacket::Sealed(sealed);
                changed
            },
        )
        .expect("the closing link must lend its packet store");
    if ids_changed {
        needs.close_destination_changed();
    }
    needs.close_packet_changed();
    Some(())
}
