use bytes::Bytes;
use sakuya_connection::v1::keys::DirectionKeys;
use sakuya_packet_protection_ring::RingBackend;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{header::VERSION, packet_number::PacketNumber};

/// Seal a padded long-header packet with a four-byte packet number.
pub(super) fn protected_long(
    first: u8,
    dcid: &[u8],
    scid: &[u8],
    keys: &DirectionKeys<RingBackend>,
    number: u32,
    payload: &[u8],
    datagram_size: usize,
) -> Bytes {
    const TAG_LEN: usize = 16;
    let mut packet = vec![first];
    packet.extend_from_slice(&VERSION.to_be_bytes());
    packet.push(dcid.len().try_into().unwrap());
    packet.extend_from_slice(dcid);
    packet.push(scid.len().try_into().unwrap());
    packet.extend_from_slice(scid);
    if first & 0xf0 == 0xc0 {
        packet.push(0); // empty Initial token
    }
    let len = u16::try_from(datagram_size - packet.len() - size_of::<u16>()).unwrap();
    packet.extend_from_slice(&(0x4000 | len).to_be_bytes());
    let pn_offset = packet.len();
    packet.extend_from_slice(&number.to_be_bytes());
    packet.extend_from_slice(payload);
    packet.resize(datagram_size - TAG_LEN, 0);
    packet.extend_from_slice(&[0; TAG_LEN]);
    keys.packet
        .seal(
            PacketNumber::from_var_int(VarInt::from_u32(number)),
            &mut packet,
            pn_offset + size_of::<u32>(),
        )
        .unwrap();
    keys.header.apply(&mut packet, pn_offset).unwrap();
    Bytes::from(packet)
}
