use bytes::{BufMut, Bytes};
use kasen_handshake::schedule::TrafficSecret;
#[cfg(feature = "test-util")]
use nitori_crypto::HashAlgorithm;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::v1::keys::DirectionKeys;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    frame::crypto::{CryptoFrame, codec::write_crypto_frame},
    header::{LongPacketHeader, codec::write_long_packet_header},
    packet_number::{PacketNumber, PacketNumberLength},
};

use crate::fixtures::{CLIENT_CID, CLIENT_DCID, cid};

const NUMBER_LEN: PacketNumberLength = PacketNumberLength::Four;
const TAG_LEN: usize = 16;

pub(super) struct PacketKeys {
    pub(super) client_initial: DirectionKeys<AwsLcBackend>,
    #[cfg(feature = "test-util")]
    pub(super) server_initial: DirectionKeys<AwsLcBackend>,
    #[cfg(feature = "test-util")]
    pub(super) client_handshake: DirectionKeys<AwsLcBackend>,
    #[cfg(feature = "test-util")]
    pub(super) server_handshake: DirectionKeys<AwsLcBackend>,
}

impl PacketKeys {
    pub(super) fn new() -> Self {
        let initial = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
        #[cfg(feature = "test-util")]
        let client_handshake = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
        #[cfg(feature = "test-util")]
        let server_handshake = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
        let derive =
            |secret: &TrafficSecret| DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, secret);
        Self {
            client_initial: derive(&initial.client),
            #[cfg(feature = "test-util")]
            server_initial: derive(&initial.server),
            #[cfg(feature = "test-util")]
            client_handshake: derive(&client_handshake),
            #[cfg(feature = "test-util")]
            server_handshake: derive(&server_handshake),
        }
    }
}

fn length(payload_len: usize) -> VarIntField<VarInt> {
    let size = NUMBER_LEN.get() + payload_len + TAG_LEN;
    VarIntField::new(VarInt::try_from(size).unwrap(), VarIntWidth::Two).unwrap()
}

pub(super) fn initial(
    source: ConnectionId,
    number: u32,
    payload: &[u8],
    padding: usize,
    keys: &DirectionKeys<AwsLcBackend>,
) -> Bytes {
    protect(
        initial_header(source, payload.len() + padding),
        number,
        payload,
        padding,
        keys,
    )
}

fn initial_header(source: ConnectionId, payload_len: usize) -> LongPacketHeader {
    LongPacketHeader::initial(
        cid(&CLIENT_DCID),
        source,
        VarIntWidth::One,
        Bytes::new(),
        NUMBER_LEN,
        length(payload_len),
    )
    .unwrap()
}

pub(super) fn padded_initial(
    number: u32,
    payload: &[u8],
    keys: &DirectionKeys<AwsLcBackend>,
) -> Bytes {
    let source = cid(&CLIENT_CID);
    let number_at = initial_header(source, payload.len()).packet_number_offset();
    let size = number_at + NUMBER_LEN.get() + payload.len() + TAG_LEN;
    initial(source, number, payload, MIN_DATAGRAM_SIZE - size, keys)
}

pub(super) fn zero_rtt(payload: &[u8], keys: &DirectionKeys<AwsLcBackend>) -> Bytes {
    zero_rtt_from(cid(&CLIENT_CID), payload, keys)
}

pub(super) fn zero_rtt_from(
    source: ConnectionId,
    payload: &[u8],
    keys: &DirectionKeys<AwsLcBackend>,
) -> Bytes {
    let header =
        LongPacketHeader::zero_rtt(cid(&CLIENT_DCID), source, NUMBER_LEN, length(payload.len()));
    protect(header, 0, payload, 0, keys)
}

#[cfg(feature = "test-util")]
pub(super) fn handshake(number: u32, payload: &[u8], keys: &DirectionKeys<AwsLcBackend>) -> Bytes {
    let header = LongPacketHeader::handshake(
        cid(&CLIENT_DCID),
        cid(&CLIENT_CID),
        NUMBER_LEN,
        length(payload.len()),
    );
    protect(header, number, payload, 0, keys)
}

fn protect(
    header: LongPacketHeader,
    number: u32,
    payload: &[u8],
    padding: usize,
    keys: &DirectionKeys<AwsLcBackend>,
) -> Bytes {
    let number_at = header.packet_number_offset();
    let mut wire = Vec::new();
    write_long_packet_header(&mut wire, header);
    wire.put_u32(number);
    let payload_at = wire.len();
    wire.extend_from_slice(payload);
    wire.resize(wire.len() + padding + TAG_LEN, 0);
    keys.packet()
        .seal(
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut wire,
            payload_at,
        )
        .unwrap();
    keys.header().apply(&mut wire, number_at).unwrap();
    Bytes::from(wire)
}

pub(super) fn crypto(offset: usize, data: &[u8]) -> Vec<u8> {
    let offset = VarIntField::shortest(VarInt::try_from(offset).unwrap());
    let mut payload = Vec::new();
    write_crypto_frame(
        &mut payload,
        CryptoFrame::new(
            offset,
            if data.len() < 64 {
                VarIntWidth::One
            } else {
                VarIntWidth::Two
            },
            data,
        )
        .unwrap(),
    );
    payload
}

/// A ClientHello of TLS 1.3 with an empty legacy_session_id, offering
/// TLS_AES_128_GCM_SHA256 and carrying two unknown extensions.
pub(super) fn client_hello() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x5a; 32]);
    body.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend_from_slice(&[0x00, 0x0f, 0xfa, 0xfa, 0x00, 0x00]);
    // supported_versions with TLS 1.3 alone.
    body.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    body.extend_from_slice(&[0x1a, 0x1a, 0x00, 0x00]);
    let len = u8::try_from(body.len()).unwrap();
    [&[0x01, 0x00, 0x00, len][..], &body].concat()
}

#[cfg(feature = "test-util")]
pub(super) fn mixed_flight(hello: &[u8], set: bool, keys: &DirectionKeys<AwsLcBackend>) -> Bytes {
    let payload = crypto(0, hello);
    let header = |padding| {
        LongPacketHeader::initial(
            cid(&CLIENT_DCID),
            cid(&CLIENT_CID),
            VarIntWidth::One,
            Bytes::from_static(b"token"),
            NUMBER_LEN,
            length(payload.len() + padding),
        )
        .unwrap()
        .with_fixed_bit(set)
    };
    let padding = MIN_DATAGRAM_SIZE.saturating_sub(
        header(0).packet_number_offset() + NUMBER_LEN.get() + payload.len() + TAG_LEN,
    );
    let initial = protect(header(padding), 0, &payload, padding, keys);
    let early =
        LongPacketHeader::zero_rtt(cid(&CLIENT_DCID), cid(&CLIENT_CID), NUMBER_LEN, length(1))
            .with_fixed_bit(false);
    let zero = protect(early, 0, &[1], 0, keys);
    Bytes::from([initial.as_ref(), zero.as_ref()].concat())
}

pub(super) fn clear_ping(number: u32, keys: &DirectionKeys<AwsLcBackend>) -> Bytes {
    clear_initial(number, &[1], keys)
}

pub(super) fn clear_initial(
    number: u32,
    payload: &[u8],
    keys: &DirectionKeys<AwsLcBackend>,
) -> Bytes {
    let header = initial_header(cid(&CLIENT_CID), payload.len());
    let padding = MIN_DATAGRAM_SIZE
        - header.packet_number_offset()
        - NUMBER_LEN.get()
        - payload.len()
        - TAG_LEN;
    protect(
        initial_header(cid(&CLIENT_CID), payload.len() + padding).with_fixed_bit(false),
        number,
        payload,
        padding,
        keys,
    )
}

pub(super) fn clear_early(keys: &DirectionKeys<AwsLcBackend>) -> Bytes {
    let header =
        LongPacketHeader::zero_rtt(cid(&CLIENT_DCID), cid(&CLIENT_CID), NUMBER_LEN, length(1))
            .with_fixed_bit(false);
    protect(header, 0, &[1], 0, keys)
}
