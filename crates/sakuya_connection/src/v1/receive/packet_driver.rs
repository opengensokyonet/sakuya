//! Open a received packet with the state lent from its logical path.

use nitori_driver::need::{Mut, Pos, Ref, View};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire_v1::protected_packet::ProtectedPacket;

use crate::{
    clock::{InstantOf, LinkIdOf},
    protocol::{InitialKeysOf, OneRttKeyOf, ProtocolList, VersionOf},
    send_strategy::LinkPathRoleKind,
    share::{LogicalPathKeys, PathKey, SoleLogicalPath},
    v1::{
        Choices, OwnZeroRttKeysOf, Part,
        aead_usage::{AeadLimitReachedError, AeadUsage},
        common_choices::CommonSide,
        connection_ids::{
            PathDestinationConnectionIdsOf, PeerHandshakeConnectionId, ResetTokenRegistrarOf,
        },
        key_phase::KeyPhaseNumbers,
        keys::{HandshakeKeys, InitialKeySlot, OneRttKeys, OneRttProtection},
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
pub type OpenPacketNeeds<T, P = ::nitori_driver::nitori_hetero::List![Part]> = ::nitori_driver::nitori_hetero::List![
    Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
    Ref<
        OneRttKeys<
            <T as StateMakerChoices>::Crypto,
            InstantOf<T>,
            VersionOf<P>,
            OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
        >,
    >,
    Ref<OwnZeroRttKeysOf<T, P>>,
    Ref<PathReceiveJournals<InstantOf<T>>>,
    Ref<KeyPhaseNumbers>,
    Ref<PeerHandshakeConnectionId>,
    Mut<AeadUsage>,
];

/// Check that a packet belongs to the path and open it, or hold it while
/// its receive keys are being installed, for the single-path protocol.
pub fn open_packet<T, Pay, I>(
    needs: View<'_, OpenPacketNeeds<T>, I>,
    received: ReceivedPacket<Pay, T::Link>,
    path_role: Option<LinkPathRoleKind>,
) -> Result<Opening<Pay, T::Link>, AeadLimitReachedError>
where
    T: Choices,
    Pay: AsMut<[u8]> + AsRef<[u8]>,
    I: Pos,
{
    open_packet_for::<T, ::nitori_driver::nitori_hetero::List![Part], Pay, I>(
        needs,
        &SoleLogicalPath,
        received,
        path_role,
        false,
    )
}

/// Check that a packet belongs to `path` and open it, or hold it while
/// its receive keys are being installed. `follows_peer` is whether this
/// client takes a packet over a link `path` has no link path on, from a new
/// address of the peer.
pub fn open_packet_for<T, P, Pay, I>(
    ::nitori_driver::nitori_hetero::list_pat![
        initial, handshake, one_rtt, zero_rtt, journals, phases, peer, usage
    ]: View<'_, OpenPacketNeeds<T, P>, I>,
    path: &PathKey<P>,
    received: ReceivedPacket<Pay, T::Link, VersionOf<P>>,
    path_role: Option<LinkPathRoleKind>,
    follows_peer: bool,
) -> Result<Opening<Pay, T::Link, VersionOf<P>>, AeadLimitReachedError>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    Pay: AsMut<[u8]> + AsRef<[u8]>,
    I: Pos,
{
    let level = received.packet().level();
    let long_header_version = match received.packet() {
        ProtectedPacket::Initial(long, _)
        | ProtectedPacket::ZeroRtt(long, _)
        | ProtectedPacket::Handshake(long, _) => Some(long.version_tag()),
        ProtectedPacket::OneRtt(..) => None,
    };
    let keys = select_receive_keys::<T, P>(
        level,
        long_header_version,
        || &initial.0,
        || handshake,
        || one_rtt,
        || zero_rtt,
    );
    // A server can still read delayed 0-RTT packets after confirmation.
    // Only skip the source ID check for levels whose keys are gone.
    let source = if matches!(handshake, HandshakeKeys::Discarded)
        && matches!(keys, LevelReceiveKeys::Gone)
    {
        None
    } else {
        peer.get()
    };
    let closing = match check_packet_route(
        received.packet(),
        path_role,
        <T::Side as CommonSide>::ROLE,
        follows_peer,
        source,
        received.of_other_source && peer.get().is_none(),
    ) {
        Ok(closing) => closing,
        Err(reason) => return Ok(Opening::Done(PacketOutcome::Dropped(reason))),
    };
    if usage.integrity_limit_exceeded() {
        return Ok(Opening::Done(PacketOutcome::Dropped(
            DropReason::NoReceiveKeys { level },
        )));
    }
    let keys = match keys {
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
    match open_with_keys(packet, arrival, path, keys, offset, largest, || phases) {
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
pub type NotePeerConnectionId<T> = ::nitori_driver::nitori_hetero::List![
    Mut<PeerHandshakeConnectionId>,
    Mut<PathDestinationConnectionIdsOf<T>>
];

/// Use the Source Connection ID of the first Initial packet that opens
/// as the peer's handshake connection ID. Returns whether the destination ID changed.
pub fn note_peer_connection_id<T: Choices, I: Pos, V>(
    ::nitori_driver::nitori_hetero::list_pat![peer, ids]: View<'_, NotePeerConnectionId<T>, I>,
    packet: &OpenedPacket<impl Sized, T::Link, V>,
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
