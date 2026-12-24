use std::time::Duration;

use bytes::Bytes;
use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::HashAlgorithm;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::{
    prelude::*,
    send_strategy::SendStrategy,
    share::SoleLogicalPath,
    v1::{
        amplification::AddressValidation::Validated,
        close::CloseReasonRecord,
        keys::{
            DirectionKeys, HandshakeKeys, KeyGeneration, LevelKeys, OneRttKeys, OneRttProtection,
        },
        send_planning::{SendStrategyCore, SendStrategyOf},
    },
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_test_support::connection_driver::ServerChoices;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel, header::VERSION, packet_number::PacketNumber, role::Role,
};

use crate::{
    common::{self, advance_to, ms},
    fixtures::{Parts, Server, ServerCause, ServerPath, ServerRoot},
    handshake::{CLIENT_CID, CLIENT_DCID, SERVER_CID, cid, poll_now},
};

pub(super) const PING: &[u8] = &[0x01];

pub(super) fn secret(byte: u8) -> TrafficSecret {
    TrafficSecret::new(HashAlgorithm::Sha256, &[byte; 32]).unwrap()
}

pub(super) fn server() -> Server {
    let mut server = Server::new(Validated, &[]);
    advance_to(ms(4));
    server
        .routing
        .deliver(client_initial(0, PING), &server.link);
    assert!(server.poll().is_pending());
    common::take_sent();
    common::take_sent_markings();
    server
}

pub(super) fn install_one_rtt(server: &Server) {
    let sending = KeyAddress::<ServerRoot, ServerRoot>::child::<
        sakuya_connection::kind::BeforeDraining<ServerChoices, Parts>,
        _,
    >(());
    server
        .connection
        .borrow_mut()
        .operate(&sending, |mut view| {
            let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field_mut(&mut view);
            let _ = keys.install(AwsLcBackend, INITIAL_AEAD, secret(0x5e), secret(0xc1));
        })
        .unwrap()
        .unwrap();
    offer_level(server, EncryptionLevel::OneRtt);
    common::report_link_ceiling_changed(&server.link);
}

/// Tell the send strategy that it can seal packets of `level`, which the TLS
/// output normally does.
pub(super) fn offer_level(server: &Server, level: EncryptionLevel) {
    let sending = KeyAddress::<ServerRoot, ServerRoot>::child::<
        sakuya_connection::kind::BeforeDraining<ServerChoices, Parts>,
        _,
    >(());
    server
        .connection
        .borrow_mut()
        .operate(&sending, |view| {
            let _ =
                ViewField::<SendStrategyCore<SendStrategyOf<ServerChoices, Parts>>>::into_field(
                    view,
                )
                .strategy_mut()
                .send_keys_available(level);
        })
        .unwrap()
        .unwrap();
}

pub(super) fn install_handshake(server: &Server) {
    server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            let keys = ViewField::<HandshakeKeys<AwsLcBackend>>::into_field(view);
            let _ = keys.install(LevelKeys {
                send: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret(0x5e)),
                receive: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret(0xc1)),
            });
        })
        .unwrap()
        .unwrap();
}

pub(super) fn path() -> KeyAddress<ServerRoot, ServerPath> {
    ServerPath::at(SoleLogicalPath)
}

pub(super) fn client_one_rtt(generation: u64, number: u32, content: &[u8]) -> Bytes {
    let protection = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret(0xc1));
    let mut keys = KeyGeneration::first(&AwsLcBackend, INITIAL_AEAD, secret(0xc1));
    for _ in 0..generation {
        keys = keys.next(&AwsLcBackend);
    }
    let mut wire = vec![0x43 | (((generation % 2) as u8) << 2)];
    wire.extend_from_slice(&SERVER_CID);
    let offset = write_payload(&mut wire, number, content, 0);
    keys.packet()
        .seal(
            &SoleLogicalPath,
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut wire,
            offset + 4,
        )
        .unwrap();
    protection.header().apply(&mut wire, offset).unwrap();
    Bytes::from(wire)
}

pub(super) fn client_initial(number: u32, content: &[u8]) -> Bytes {
    let initial = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &initial.client);
    client_long(0xc3, &CLIENT_DCID, number, content, &keys)
}

pub(super) fn client_handshake(number: u32, content: &[u8]) -> Bytes {
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret(0xc1));
    client_long(0xe3, &SERVER_CID, number, content, &keys)
}

fn client_long(
    first: u8,
    dcid: &[u8; 8],
    number: u32,
    content: &[u8],
    keys: &DirectionKeys<AwsLcBackend>,
) -> Bytes {
    let mut wire = vec![first];
    wire.extend_from_slice(&VERSION.to_be_bytes());
    wire.push(8);
    wire.extend_from_slice(dcid);
    wire.push(8);
    wire.extend_from_slice(&CLIENT_CID);
    if first == 0xc3 {
        wire.push(0); // empty Initial token
    }
    let len = u16::try_from(MIN_DATAGRAM_SIZE - wire.len() - 2).unwrap();
    wire.extend_from_slice(&(0x4000 | len).to_be_bytes());
    let offset = write_payload(&mut wire, number, content, MIN_DATAGRAM_SIZE);
    keys.packet()
        .seal(
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut wire,
            offset + 4,
        )
        .unwrap();
    keys.header().apply(&mut wire, offset).unwrap();
    Bytes::from(wire)
}

fn write_payload(wire: &mut Vec<u8>, number: u32, content: &[u8], size: usize) -> usize {
    let offset = wire.len();
    wire.extend_from_slice(&number.to_be_bytes());
    wire.extend_from_slice(content);
    wire.resize(size.max(wire.len() + 16), 0);
    offset
}

pub(super) fn receive(server: &mut Server, generation: u64, number: u32, payload: &[u8]) {
    server
        .routing
        .deliver(client_one_rtt(generation, number, payload), &server.link);
    assert!(server.poll().is_pending());
}

pub(super) fn reason(server: &Server) -> sakuya_stream_v1::connection::CloseReason<ServerCause> {
    let std::task::Poll::Ready(reason) = poll_now(server.handle.closed()) else {
        panic!("the connection did not report a close");
    };
    reason
}

pub(super) fn live(server: &Server) -> bool {
    server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            !ViewField::<CloseReasonRecord<ServerCause>>::into_field(view).is_written()
        })
        .unwrap()
        .unwrap_or(false)
}

pub(super) fn events() -> Vec<common::events::Recorded> {
    common::events::recorded(Role::Server)
}

pub(super) struct SentOneRtt {
    pub at: Duration,
    pub size: usize,
    pub dcid: sakuya_wire_v1::connection_id::ConnectionId,
    pub number: PacketNumber,
    pub frames: Vec<sakuya_wire_v1::frame::Frame<Bytes>>,
}

pub(super) fn take_one_rtt(generation: u64) -> Vec<SentOneRtt> {
    use sakuya_var_int::codec::read_var_int;
    use sakuya_wire_v1::{
        frame::{FrameTypeValue, codec::read_fields},
        protected_packet::{Packet, ProtectedPacket, into_packets},
    };
    let protection = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret(0x5e));
    let mut keys = KeyGeneration::first(&AwsLcBackend, INITIAL_AEAD, secret(0x5e));
    for _ in 0..generation {
        keys = keys.next(&AwsLcBackend);
    }
    let mut sent = Vec::new();
    for (at, datagram) in common::take_sent() {
        let size = datagram.len();
        for packet in into_packets(datagram, cid(&CLIENT_CID).length()) {
            let Packet::Protected(ProtectedPacket::OneRtt(header, bytes)) = packet.unwrap() else {
                continue;
            };
            let dcid = *header.dcid();
            let offset = 1 + dcid.len();
            let mut wire = bytes.to_vec();
            let truncated = protection.header().remove(&mut wire, offset).unwrap();
            let number = truncated.decode(None);
            let mut payload = Bytes::copy_from_slice(
                keys.packet()
                    .open(
                        &SoleLogicalPath,
                        number,
                        &mut wire,
                        offset + truncated.encoded_len().get(),
                    )
                    .unwrap(),
            );
            let mut frames = Vec::new();
            while !payload.is_empty() {
                let kind = FrameTypeValue::of(read_var_int(&mut payload).unwrap()).unwrap();
                frames.push(read_fields(&mut payload, kind).unwrap());
            }
            sent.push(SentOneRtt {
                at,
                size,
                dcid,
                number,
                frames,
            });
        }
    }
    common::take_sent_markings();
    sent
}
