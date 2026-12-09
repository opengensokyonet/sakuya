//! Open a received packet with the state lent from its logical path.

use nitori_driver::need::{Mut, Pos, Ref, View};

use crate::{
    clock::{InstantOf, LinkIdOf},
    role::LinkPathRole,
    v1::{
        Choices, OwnZeroRttKeysOf,
        aead_usage::{AeadLimitReachedError, AeadUsage},
        common_choices::CommonSide,
        connection_ids::{ConnectionIdsOf, PeerHandshakeConnectionId, ResetTokenRegistrarOf},
        key_phase::KeyPhaseNumbers,
        keys::{HandshakeKeys, InitialKeys, OneRttKeys},
        spaces::receive_journals_driver::PathReceiveJournals,
        state_choices::StateMakerChoices,
    },
};

use super::{
    DropReason, LevelReceiveKeys, OpenedPacket, Opening, PacketOutcome, ReceivedPacket,
    check_packet_route, fails_authentication, open_with_keys, packet_number_offset,
    select_receive_keys, space_of,
};

/// The keys, journals, and packet protection state of the receiving path.
pub type OpenPacketNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
    Ref<OwnZeroRttKeysOf<T>>,
    Ref<PathReceiveJournals<InstantOf<T>>>,
    Ref<KeyPhaseNumbers>,
    Ref<PeerHandshakeConnectionId>,
    Mut<AeadUsage>,
];

/// Check that a packet belongs to the path and open it, or hold it while
/// its receive keys are being installed.
pub fn open_packet<T, P, I>(
    ::nitori_driver::nitori_hetero::list_pat![
        initial, handshake, one_rtt, zero_rtt, journals, phases, peer, usage
    ]: View<'_, OpenPacketNeeds<T>, I>,
    received: ReceivedPacket<P, T::Link>,
    path: Option<LinkPathRole<InstantOf<T>>>,
) -> Result<Opening<P, T::Link>, AeadLimitReachedError>
where
    T: Choices,
    P: AsMut<[u8]> + AsRef<[u8]>,
    I: Pos,
{
    let closing =
        match check_packet_route(received.packet(), path, <T::Side as CommonSide>::ROLE, peer) {
            Ok(closing) => closing,
            Err(reason) => return Ok(Opening::Done(PacketOutcome::Dropped(reason))),
        };
    let level = received.packet().level();
    let keys =
        match select_receive_keys::<T>(level, || initial, || handshake, || one_rtt, || zero_rtt) {
            LevelReceiveKeys::Ready(keys) => keys,
            LevelReceiveKeys::NotYet if !closing => {
                // the keys may be long in coming: the packet waits in an
                // allocation of its own size, not in the buffer of the
                // datagram it was cut from
                return Ok(Opening::Done(PacketOutcome::Held(received.copied())));
            }
            LevelReceiveKeys::NotYet | LevelReceiveKeys::Gone => {
                return Ok(Opening::Done(PacketOutcome::Dropped(
                    DropReason::NoReceiveKeys { level },
                )));
            }
        };
    let Some(journals) = journals.0.get(space_of(level)) else {
        return Ok(Opening::Done(PacketOutcome::Dropped(
            DropReason::NoReceiveKeys { level },
        )));
    };
    let Some(offset) = packet_number_offset(received.packet()) else {
        return Ok(Opening::Done(PacketOutcome::Dropped(
            DropReason::NotProtected,
        )));
    };
    let largest = journals.largest().map(|(number, _)| number);
    let (packet, arrival) = received.into_parts();
    match open_with_keys(packet, arrival, keys, offset, largest, || phases) {
        Ok(opened) => Ok(Opening::Opened(opened)),
        Err((reason, aead)) => {
            if fails_authentication(&reason) {
                usage.authentication_failed(aead)?;
            }
            Ok(Opening::Done(PacketOutcome::Dropped(reason)))
        }
    }
}

/// The peer's handshake CID and the logical path's destination strategy.
pub type NotePeerConnectionId<T> =
    ::nitori_driver::nitori_hetero::List![Mut<PeerHandshakeConnectionId>, Mut<ConnectionIdsOf<T>>];

/// Use the Source Connection ID of the first Initial packet that opens
/// as the peer's handshake connection ID. Returns whether the destination ID changed.
pub fn note_peer_connection_id<T: Choices, I: Pos>(
    ::nitori_driver::nitori_hetero::list_pat![peer, ids]: View<'_, NotePeerConnectionId<T>, I>,
    packet: &OpenedPacket<impl Sized, T::Link>,
) -> bool {
    let Some(source) = packet.initial_scid else {
        return false;
    };
    if peer.get().is_some() {
        return false;
    }
    peer.opened(source);
    ids.handshake_connection_id::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>(source)
        .is_some()
}
