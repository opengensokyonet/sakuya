//! Seal a link path's close packet through the native driver.

use core::marker::PhantomData;
use std::sync::Arc;

use bytes::Bytes;

use nitori_driver::need::{EmptyPos, Mut, Ref, View};
use sakuya_link::Link;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceState, send_journals::SendJournals,
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::{InstantOf, LinkIdOf},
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

/// The current path, its connection IDs and its matched link entry.
#[doc(hidden)]
pub struct CloseSealFacts<'a, T: Choices, P: ConnectionErrorsOf> {
    pub packet: &'a ClosePacket,
    pub role: &'a LinkPathRole<InstantOf<T>>,
    pub record: &'a CloseReasonRecord<CloseCauseOf<T, P>>,
    pub link: LinkIdOf<T>,
    pub ids: &'a ConnectionIdsOf<T>,
    pub peer: &'a RecoveryPeerLimits,
    pub packets: Vec<&'a ClosePacket>,
    pub entry: &'a LinkClone<T::Link>,
    pub facts: &'a LinkFacts,
    pub amplification: &'a AntiAmplification,
}

/// The key, journal and policy fields used to seal one close packet.
#[doc(hidden)]
pub type CloseSealState<T, P> = ::nitori_driver::nitori_hetero::List![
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
pub type CloseSealStore<T> = ::nitori_driver::nitori_hetero::List![
    Mut<ClosePacket>,
    Mut<ConnectionIdsOf<T>>,
    Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>>
];
/// Short loans and notifications used while preparing a closing path.
#[doc(hidden)]
pub trait SealClosePhases<T, P>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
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
    fn close_store<R>(
        &mut self,
        f: impl FnOnce(View<'_, CloseSealStore<T>, EmptyPos>) -> R,
    ) -> Option<R>;
    fn close_destination_changed(&mut self);
    fn close_packet_changed(&mut self);
}

/// Give a closing link path its one protected close datagram. At this point
/// the other link paths' close packet numbers also count as taken.
pub fn seal_close<T, P>(needs: &mut impl SealClosePhases<T, P>, now: InstantOf<T>) -> Option<()>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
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
                scid: ids.local(),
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
    let sealed = needs
        .close_keys(|state| {
            let ::nitori_driver::nitori_hetero::list_pat![
                initial, handshake, early, one_rtt, journals, numbers, confirmed, own, handle,
                policy, usage
            ] = state;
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
            write_close_datagram(levels, shape, usage, &mut copies)
        })
        .expect("the closing link must lend its packet keys")?;
    if copies.record {
        needs
            .close_events(|sink| {
                if let Some(events) = sink.active() {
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
            })
            .expect("the closing link must lend its event sink");
    }
    let ids_changed = needs
        .close_store(|state| {
            let ::nitori_driver::nitori_hetero::list_pat![packet, ids, registrar] = state;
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
        })
        .expect("the closing link must lend its packet store");
    if ids_changed {
        needs.close_destination_changed();
    }
    needs.close_packet_changed();
    Some(())
}
