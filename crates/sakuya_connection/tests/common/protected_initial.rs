//! A protected Initial with fixed connection IDs, PING and padding.

use bytes::BytesMut;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::v1::{keys::DirectionKeys, receive::ReceivedPacket};
use sakuya_link::{ArrivalFacts, MIN_DATAGRAM_SIZE};
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_wire_v1::{
    connection_id::ConnectionIdLength,
    header::VERSION,
    packet_number::PacketNumber,
    protected_packet::{Packet, into_packets},
    role::Role,
};

use crate::{
    common::{TestLink, ms},
    fixtures::{CLIENT_CID, CLIENT_DCID, SERVER_CID, cid},
};

/// Generate an Initial containing a PING and padding. The connection
/// IDs and packet protection are independent of the CRYPTO relay.
pub(crate) fn initial_packet(
    link: &TestLink,
    sender: Role,
    corrupt_tag: bool,
) -> ReceivedPacket<BytesMut, TestLink> {
    const PACKET_NUMBER_LEN: usize = 4;
    const TAG_LEN: usize = 16;
    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let (dcid, scid, secret) = match sender {
        Role::Client => (&CLIENT_DCID, &CLIENT_CID, &secrets.client),
        Role::Server => (&CLIENT_CID, &SERVER_CID, &secrets.server),
    };
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, secret);
    let mut packet = vec![0xc3];
    packet.extend_from_slice(&VERSION.to_be_bytes());
    packet.push(dcid.len().try_into().unwrap());
    packet.extend_from_slice(dcid);
    packet.push(scid.len().try_into().unwrap());
    packet.extend_from_slice(scid);
    packet.push(0); // no token
    let length = u16::try_from(MIN_DATAGRAM_SIZE - packet.len() - size_of::<u16>()).unwrap();
    packet.extend_from_slice(&(0x4000 | length).to_be_bytes());
    let packet_number_at = packet.len();
    packet.extend_from_slice(&[0; PACKET_NUMBER_LEN]);
    packet.push(0x01); // PING
    packet.resize(MIN_DATAGRAM_SIZE, 0);
    keys.packet
        .seal(
            PacketNumber::ZERO,
            &mut packet,
            packet_number_at + PACKET_NUMBER_LEN,
        )
        .unwrap();
    keys.header.apply(&mut packet, packet_number_at).unwrap();
    if corrupt_tag {
        *packet.last_mut().expect("a tag") ^= 1;
    }

    let short_dcid_len = ConnectionIdLength::new(dcid.len()).unwrap();
    let Some(Ok(Packet::Protected(protected))) =
        into_packets(BytesMut::from(packet.as_slice()), short_dcid_len).next()
    else {
        panic!("the fixture made a protected Initial");
    };
    assert!(usize::from(length) > PACKET_NUMBER_LEN + TAG_LEN);
    ReceivedPacket::new(protected, ArrivalFacts::new(link.clone(), ms(0), None))
}
