//! In-memory compatible negotiation with an explicit QUIC Bit policy.
#![recursion_limit = "1024"]
mod common;
use common::{
    CLIENT_DCID, ClientChoices, Endpoint, Routing, SERVER_CID, ServerChoices, cid,
    client_base_args, client_configuration, link, reset_test_env, server_base_args,
    server_configuration, tls_clock,
};
use sakuya_connection::{connection_driver::ConnectionComposition, share::SoleLogicalPath};
use sakuya_connection_grease_quic_bit as grease;
use sakuya_connection_v2::{
    CompatibleV1V2ClientArgs, CompatibleV1V2Part, CompatibleV1V2ServerArgs,
};
use sakuya_connection_version_negotiation::{FullyDeployedVersions, VnConnectionArgs};
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer};
use sakuya_wire::parts::List;
use sakuya_wire_v1::{
    connection_id::ConnectionIdLength,
    header::{LongHeaderVersion, QuicBitReception},
    protected_packet::into_packets_with,
};
/// Selects a cleared QUIC bit when greasing is permitted.
#[derive(Default)]
pub struct Clear;
impl grease::QuicBitPolicy for Clear {
    fn select_quic_bit<K: sakuya_connection::layer::LogicalPathKey>(
        &mut self,
        _: &grease::QuicBitContext<'_, K>,
        _: &impl nitori_crypto::Random,
    ) -> Result<bool, nitori_crypto::RandomError> {
        Ok(false)
    }
}
impl grease::GreaseQuicBitChoices for ClientChoices {
    type QuicBitPolicy = Clear;
}
impl grease::GreaseQuicBitChoices for ServerChoices {
    type QuicBitPolicy = Clear;
}
struct ClientDriver;
struct ServerDriver;
type ClientParts = List![CompatibleV1V2Part, grease::Part<ClientChoices>];
type ServerParts = List![CompatibleV1V2Part, grease::Part<ServerChoices>];
sakuya_connection::composition!(impl for ClientDriver: client ClientChoices, [CompatibleV1V2Part, grease::Part<ClientChoices>]);
sakuya_connection::composition!(impl for ServerDriver: server ServerChoices, [CompatibleV1V2Part, grease::Part<ServerChoices>]);

#[test]
fn clearing_survives_both_compatible_version_changes() {
    negotiate(false);
}

#[test]
fn non_advertising_server_rejects_nonempty_grease_parameter() {
    negotiate(true);
}

fn negotiate(malformed: bool) {
    for (original, chosen) in [(V1OrV2::V1, V1OrV2::V2), (V1OrV2::V2, V1OrV2::V1)] {
        reset_test_env();
        let clock = tls_clock();
        let mut client_link = link();
        let mut server_link = link();
        client_link.local = u8::MAX;
        server_link.local = u8::MAX;
        let (client_routing, client_receiver) =
            Routing::with_clear_quic_bit(&[cid(&common::CLIENT_CID)], true);
        let (server_routing, server_receiver) =
            Routing::with_clear_quic_bit(&[cid(&CLIENT_DCID), cid(&SERVER_CID)], true);

        let c_base = client_base_args::<ClientChoices, ClientParts, V1OrV2>(
            client_receiver,
            &client_routing,
        );
        let client_args = CompatibleV1V2ClientArgs::new(original, vec![original, chosen]).unwrap();
        let mut config = grease::GreaseQuicBitConnectionArgs::default();
        config.advertise = !malformed;
        let client_driver = <ClientDriver as ConnectionComposition>::connection(
            common::test_common::TestClock,
            nitori_hetero::list![
                VnConnectionArgs::client(c_base, client_args),
                config.clone(),
            ],
            SoleLogicalPath,
            common::test_common::TestLink(client_link.clone()),
        );
        let mut client = Endpoint::new(
            client_driver,
            client_configuration(&clock),
            client_routing,
            client_link,
        );
        let mut first_flight = client.poll_outbound();
        if malformed {
            first_flight[0] = invalid_parameter(original, &first_flight[0]);
        }
        assert!(!first_flight.is_empty());

        let s_base = server_base_args::<ServerChoices, ServerParts, V1OrV2>(
            first_flight.clone(),
            server_receiver,
            &server_routing,
            &server_link,
            cid(&CLIENT_DCID),
            None,
        );
        let server_args = CompatibleV1V2ServerArgs::new(vec![chosen, original]).unwrap();
        let server_driver = <ServerDriver as ConnectionComposition>::connection(
            common::test_common::TestClock,
            nitori_hetero::list![
                VnConnectionArgs::server(
                    s_base,
                    original,
                    server_args,
                    FullyDeployedVersions::new(vec![
                        sakuya_wire_v2::VERSION,
                        sakuya_wire_v1::header::VERSION
                    ])
                    .unwrap()
                ),
                config,
            ],
            SoleLogicalPath,
            common::test_common::TestLink(server_link.clone()),
        );
        let mut server = Endpoint::new(
            server_driver,
            server_configuration(&clock),
            server_routing,
            server_link,
        );

        let mut c2s = first_flight;
        let mut s2c = Vec::new();
        if malformed {
            for _ in 0..100 {
                common::step_pair(&mut client, &mut server, &mut c2s, &mut s2c);
                if let Some(reason) = close_reason_of!(server, ServerChoices, ServerParts) {
                    common::assert_transport_close(&reason,sakuya_wire_v1::transport_error::TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
                    let sakuya_stream_v1::connection::CloseReason::Local(cause) = reason else {
                        unreachable!()
                    };
                    let sakuya_connection::v1::close::LocalCloseCause::Handshake(
                        kasen_handshake::handshake::HandshakeError::Transport { source: error },
                    ) = cause.as_ref()
                    else {
                        panic!("expected parameter failure, got {cause:?}")
                    };
                    let grease = sakuya_wire::parts::get::<grease::ConnectionError, _, _>(&error.0)
                        .expect("non-empty grease_quic_bit");
                    assert_eq!(grease.source.length(), 1);
                    assert_eq!(grease.source.unread().get(), 1);
                    break;
                }
            }
            assert!(close_reason_of!(server, ServerChoices, ServerParts).is_some());
            continue;
        }
        complete_pair_with!(
            &mut client,
            &mut server,
            &mut c2s,
            &mut s2c,
            ClientChoices,
            ServerChoices,
            ClientParts,
            ServerParts
        );

        assert_ne!(c2s[0][0] & 0x40, 0);
        for direction in [&c2s, &s2c] {
            let mut clear_chosen = false;
            for payload in direction {
                let packets = into_packets_with(
                    payload.as_ref(),
                    ConnectionIdLength::new(8).unwrap(),
                    V1OrV2Recognizer,
                )
                .with_quic_bit_reception(QuicBitReception::Either);
                for packet in packets {
                    let packet = packet.unwrap();
                    let bytes = *packet.bytes();
                    if bytes[0] & 0xc0 == 0x80 && bytes[1..5] == chosen.version().to_be_bytes() {
                        clear_chosen = true;
                    }
                }
            }
            assert!(
                clear_chosen,
                "no cleared long header for negotiated version {chosen:?}"
            );
        }
    }
}

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::v1::keys::DirectionKeys;
use sakuya_packet_protection_v1::{initial::INITIAL_AEAD, version::VersionProtection as _};
use sakuya_wire_v1::{
    header::TypeFields,
    protected_packet::{Packet, ProtectedPacket},
};

// Grow the ClientHello into the Initial padding, preserving every TLV.
fn invalid_parameter(version: V1OrV2, datagram: &[u8]) -> Bytes {
    let secrets = version
        .initial_secrets(&AwsLcBackend, &cid(&CLIENT_DCID))
        .unwrap();
    let keys = DirectionKeys::derive_for(version, &AwsLcBackend, INITIAL_AEAD, &secrets.client);
    let Packet::Protected(ProtectedPacket::Initial(long, bytes)) = into_packets_with(
        datagram,
        ConnectionIdLength::new(8).unwrap(),
        V1OrV2Recognizer,
    )
    .next()
    .unwrap()
    .unwrap() else {
        panic!("client Initial")
    };
    let TypeFields::Initial { protected, .. } = long.fields() else {
        unreachable!()
    };
    let offset = protected.start;
    let mut wire = datagram.to_vec();
    let packet = &mut wire[..bytes.len()];
    let pn = keys.header().remove(packet, offset).unwrap();
    let header_len = offset + pn.encoded_len().get();
    let number = pn.decode(None);
    let payload = keys.packet().open(number, packet, header_len).unwrap();
    let source = [&[0x0f, 8][..], &common::CLIENT_CID].concat();
    let get = |i| u16::from_be_bytes([payload[i], payload[i + 1]]);
    // CRYPTO at offset zero with a two-byte length, then TLS ClientHello.
    let frame = payload.windows(2).position(|w| w == [6, 0]).unwrap();
    assert_eq!(get(frame + 2) >> 14, 1);
    let hello = frame + 4;
    assert_eq!(&payload[hello..hello + 2], &[1, 0]);
    let end = hello + 4 + usize::from(get(hello + 2));
    assert_eq!(end - hello, usize::from(get(frame + 2) & 0x3fff));
    let suites = hello + 39 + usize::from(payload[hello + 38]);
    let compression = suites + 2 + usize::from(get(suites));
    let extensions = compression + 1 + usize::from(payload[compression]);
    assert_eq!(extensions + 2 + usize::from(get(extensions)), end);
    let mut tp = extensions + 2;
    while get(tp) != 0x39 {
        tp += 4 + usize::from(get(tp + 2));
        assert!(tp < end);
    }
    let insert = tp + 4 + usize::from(get(tp + 2));
    assert!(
        payload[tp + 4..insert]
            .windows(source.len())
            .any(|w| w == source)
    );
    let flag = [0x6a, 0xb2, 1, 0];
    assert_eq!(&payload[end..end + 4], &[0; 4]);
    payload.copy_within(insert..end, insert + 4);
    payload[insert..insert + 4].copy_from_slice(&flag);
    for i in [frame + 2, hello + 2, extensions, tp + 2] {
        let longer = u16::from_be_bytes([payload[i], payload[i + 1]]) + 4;
        payload[i..i + 2].copy_from_slice(&longer.to_be_bytes());
    }
    keys.packet().seal(number, packet, header_len).unwrap();
    keys.header().apply(packet, offset).unwrap();
    Bytes::from(wire)
}

#[test]
fn quic_bit_tampering_fails_long_and_short_authentication_in_both_versions() {
    use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
    use sakuya_wire_v1::{
        header::{
            LongPacketHeader, ShortPacketHeader,
            codec::{write_long_packet_header, write_short_packet_header},
        },
        packet_number::{PacketNumber, PacketNumberLength},
    };
    for version in [V1OrV2::V1, V1OrV2::V2] {
        let secret = kasen_handshake::schedule::TrafficSecret::new(
            nitori_crypto::HashAlgorithm::Sha256,
            &[7; 32],
        )
        .unwrap();
        let keys = DirectionKeys::derive_for(version, &AwsLcBackend, INITIAL_AEAD, &secret);
        for short in [false, true] {
            for set in [false, true] {
                let mut wire = Vec::new();
                let dcid = cid(&CLIENT_DCID);
                if short {
                    write_short_packet_header(
                        &mut wire,
                        ShortPacketHeader::new(
                            false,
                            sakuya_wire_v1::header::KeyPhase::Zero,
                            PacketNumberLength::One,
                            dcid,
                        )
                        .with_fixed_bit(set),
                    );
                } else {
                    let header = LongPacketHeader::initial_for(
                        version,
                        dcid,
                        cid(&common::CLIENT_CID),
                        VarIntWidth::One,
                        Bytes::new(),
                        PacketNumberLength::One,
                        VarIntField::shortest(VarInt::from_u32(21)),
                    )
                    .unwrap();
                    write_long_packet_header(&mut wire, header.with_fixed_bit(set));
                }
                let offset = wire.len();
                wire.extend([1, 1, 0, 0, 0]);
                wire.extend([0; 16]);
                keys.packet()
                    .seal(PacketNumber::new(1).unwrap(), &mut wire, offset + 1)
                    .unwrap();
                keys.header().apply(&mut wire, offset).unwrap();
                for flip in [false, true] {
                    let mut copy = wire.clone();
                    if flip {
                        copy[0] ^= 0x40;
                    }
                    let number = keys.header().remove(&mut copy, offset).unwrap();
                    assert_eq!(
                        keys.packet()
                            .open(number.decode(None), &mut copy, offset + 1)
                            .is_ok(),
                        !flip
                    );
                }
            }
        }
    }
}
