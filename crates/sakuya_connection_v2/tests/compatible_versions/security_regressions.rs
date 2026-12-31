use std::task::Poll;

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::structure::KeyAddress;
use sakuya_connection::{
    connection_driver::ConnectionComposition,
    kind,
    protocol::InitialKeysOf,
    share::SoleLogicalPath,
    v1::{
        crypto::CryptoReceiveCapacities,
        first_flight::{FirstFlightReadParts, FirstFlightReadState, PacketLayout},
        input::HeldInput,
        keys::{DirectionKeys, InitialKeySlot, InitialKeyStore as _},
    },
};
use sakuya_connection_handshake::first_flight::read_first_flight_for;
use sakuya_connection_v2::{CompatibleV1V2ClientArgs, CompatibleV1V2ServerArgs};
use sakuya_connection_version_negotiation::{FullyDeployedVersions, VnConnectionArgs};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::{initial::INITIAL_AEAD, version::VersionProtection as _};
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer};
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, ConnectionIdLength},
    header::{LongPacketHeader, codec::write_long_packet_header},
    packet_number::{PacketNumber, PacketNumberLength},
    protected_packet::{Packet, ProtectedPacket, into_packets_with},
    role::Role,
};

use crate::common::{
    self, CLIENT_CID, CLIENT_DCID, ClientChoices, Endpoint, Routing, SERVER_CID, ServerChoices,
    build_sealed_initial_with_frames, cid, client_base_args, client_configuration, link, poll_now,
    reset_test_env, server_base_args, server_configuration, tls_clock,
};
use crate::{
    CompatibleClientHost, CompatibleProtocol, CompatibleServerHost, close_reason_of,
    complete_pair_with,
};

fn build_forged_v2_header_v1_keys_initial(
    dcid: ConnectionId,
    scid: ConnectionId,
    pn: u64,
    crypto_offset_zero_payload: &[u8],
    min_total_len: usize,
) -> Vec<u8> {
    let secrets = V1OrV2::V1.initial_secrets(&AwsLcBackend, &dcid).unwrap();
    let keys = DirectionKeys::derive_for(V1OrV2::V1, &AwsLcBackend, INITIAL_AEAD, &secrets.client);

    // Encode a CRYPTO frame at offset 0 followed by PADDING frames.
    let mut frames = Vec::new();
    frames.push(0x06); // CRYPTO
    frames.push(0x00); // offset = 0
    assert!(crypto_offset_zero_payload.len() < 64);
    frames.push(crypto_offset_zero_payload.len() as u8);
    frames.extend_from_slice(crypto_offset_zero_payload);

    let header_probe = LongPacketHeader::initial_for(
        V1OrV2::V2,
        dcid,
        scid,
        VarIntWidth::One,
        Bytes::new(),
        PacketNumberLength::One,
        VarIntField::new(VarInt::ZERO, VarIntWidth::Two).unwrap(),
    )
    .unwrap();
    let overhead = header_probe.packet_number_offset() + 1 + 16;
    let target_frame_len = min_total_len
        .saturating_sub(overhead)
        .max(frames.len())
        .max(4);
    frames.resize(target_frame_len, 0x00);

    let payload_len = VarIntField::new(
        VarInt::from_u32((1 + frames.len() + 16) as u32),
        VarIntWidth::Two,
    )
    .unwrap();
    let header = LongPacketHeader::initial_for(
        V1OrV2::V2,
        dcid,
        scid,
        VarIntWidth::One,
        Bytes::new(),
        PacketNumberLength::One,
        payload_len,
    )
    .unwrap();
    let mut wire = Vec::new();
    write_long_packet_header(&mut wire, header);
    let pn_offset = wire.len();
    wire.push(pn as u8);
    wire.extend_from_slice(&frames);
    wire.extend_from_slice(&[0x00; 16]);
    keys.packet()
        .seal(PacketNumber::new(pn).unwrap(), &mut wire, pn_offset + 1)
        .unwrap();
    keys.header().apply(&mut wire, pn_offset).unwrap();
    wire
}

fn build_dummy_zero_rtt_packet(version: V1OrV2, dcid: ConnectionId, scid: ConnectionId) -> Vec<u8> {
    let payload_len = VarIntField::new(VarInt::from_u32(21), VarIntWidth::One).unwrap();
    let header =
        LongPacketHeader::zero_rtt_for(version, dcid, scid, PacketNumberLength::One, payload_len);
    let mut wire = Vec::new();
    write_long_packet_header(&mut wire, header);
    wire.push(0x00); // pn
    wire.extend_from_slice(&[0xaa; 20]);
    wire
}

#[test]
fn first_flight_discards_v2_initial_sealed_with_v1_keys() {
    reset_test_env();
    let clock = tls_clock();
    let dcid = cid(&CLIENT_DCID);
    let scid = cid(&CLIENT_CID);
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[scid]);
    let (server_routing, mut server_receiver) = Routing::new(&[dcid]);

    let capacities =
        CryptoReceiveCapacities::server(MessageLimits::default(), false, 16 * 1024 + 4, 4096)
            .unwrap();
    let mut state = FirstFlightReadState::<ServerChoices, V1OrV2>::new_for(
        V1OrV2::V1,
        &AwsLcBackend,
        &dcid,
        &capacities,
        MaxAckRanges::DEFAULT,
        16,
        64 << 10,
    );
    state.keep_layout();

    // 1) Standalone forged datagram: V2 long header + V1 Initial keys -> rejected in `of_attempt`.
    let forged = build_forged_v2_header_v1_keys_initial(
        dcid,
        scid,
        0,
        &[0xde, 0xad, 0xbe, 0xef],
        MIN_DATAGRAM_SIZE,
    );
    server_routing.deliver(Bytes::from(forged), &server_link);
    let poll = poll_now(read_first_flight_for::<
        ServerChoices,
        CompatibleProtocol,
        _,
        _,
        V1OrV2,
        V1OrV2Recognizer,
    >(
        &mut state,
        V1OrV2Recognizer,
        Vec::new(),
        &mut server_receiver,
        MessageLimits::default(),
    ));
    assert!(matches!(poll, Poll::Pending));
    assert_eq!(state.received_bytes(), 0);
    assert!(state.first_client_hello().is_none());
    assert!(state.layout().unwrap().datagrams().is_empty());

    // 2) Coalesced datagram: V1 0-RTT first packet passes `of_attempt`, followed by forged V2
    //    Initial sealed with V1 keys -> `receive_initial` discards the V2 Initial without
    //    polluting CRYPTO offset 0 or packet numbers.
    let mut coalesced = build_dummy_zero_rtt_packet(V1OrV2::V1, dcid, scid);
    let forged_tail = build_forged_v2_header_v1_keys_initial(
        dcid,
        scid,
        0,
        &[0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa],
        MIN_DATAGRAM_SIZE.saturating_sub(coalesced.len()),
    );
    coalesced.extend_from_slice(&forged_tail);
    assert!(coalesced.len() >= MIN_DATAGRAM_SIZE);
    server_routing.deliver(Bytes::from(coalesced), &server_link);

    // Follow with a genuine V1 ClientHello from a CompatibleV1V2 client.
    let c_base = client_base_args::<ClientChoices, CompatibleProtocol, V1OrV2>(
        client_receiver,
        &client_routing,
    );
    let c_args = CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let client_driver = <CompatibleClientHost as ConnectionComposition>::connection(
        common::test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::client(c_base, c_args)],
        SoleLogicalPath,
        common::test_common::TestLink(client_link.clone()),
    );
    let mut client = Endpoint::new(
        client_driver,
        client_configuration(&clock),
        client_routing,
        client_link,
    );
    let first_flight = client.poll_outbound();
    assert!(!first_flight.is_empty());
    for d in first_flight {
        server_routing.deliver(d, &server_link);
    }

    let poll = poll_now(read_first_flight_for::<
        ServerChoices,
        CompatibleProtocol,
        _,
        _,
        V1OrV2,
        V1OrV2Recognizer,
    >(
        &mut state,
        V1OrV2Recognizer,
        Vec::new(),
        &mut server_receiver,
        MessageLimits::default(),
    ));
    assert!(matches!(poll, Poll::Ready(Ok(()))));
    assert!(state.first_client_hello().is_some());
}

#[test]
fn client_locks_negotiated_initial_keys_after_server_hello_against_forged_v2_initial() {
    reset_test_env();
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

    let c_base = client_base_args::<ClientChoices, CompatibleProtocol, V1OrV2>(
        client_receiver,
        &client_routing,
    );
    let c_args = CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let client_driver = <CompatibleClientHost as ConnectionComposition>::connection(
        common::test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::client(c_base, c_args)],
        SoleLogicalPath,
        common::test_common::TestLink(client_link.clone()),
    );
    let mut client = Endpoint::new(
        client_driver,
        client_configuration(&clock),
        client_routing,
        client_link,
    );
    let first_flight = client.poll_outbound();
    assert!(!first_flight.is_empty());

    let s_base = server_base_args::<ServerChoices, CompatibleProtocol, V1OrV2>(
        first_flight.clone(),
        server_receiver,
        &server_routing,
        &server_link,
        cid(&CLIENT_DCID),
        None,
    );
    let s_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V1]).unwrap();
    let server_driver = <CompatibleServerHost as ConnectionComposition>::connection(
        common::test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::server(
            s_base,
            V1OrV2::V1,
            s_args,
            FullyDeployedVersions::new(vec![sakuya_wire_v1::header::VERSION]).unwrap()
        )],
        SoleLogicalPath,
        common::test_common::TestLink(server_link.clone()),
    );
    let mut server = Endpoint::new(
        server_driver,
        server_configuration(&clock),
        server_routing,
        server_link,
    );

    // The first Initial can acknowledge the client before the external
    // handshake has produced any CRYPTO. Deliver each such ACK, then the
    // first Initial carrying CRYPTO. Hold back all Handshake packets.
    let mut s2c = server.poll_outbound().into_iter();
    let sent = common::test_common::events::sent_details(Role::Server);
    let short_len = ConnectionIdLength::new(8).unwrap();
    let mut flight = s2c.next().expect("server first flight");
    let mut recorded = sent.into_iter();
    loop {
        let (level, _, _, payload) = recorded.next().expect("recorded server CRYPTO");
        assert_eq!(
            level,
            sakuya_wire_v1::encryption_level::EncryptionLevel::Initial
        );
        let packet = into_packets_with(&flight[..], short_len, V1OrV2Recognizer)
            .next()
            .expect("server Initial")
            .expect("valid server packet");
        let Packet::Protected(ProtectedPacket::Initial(long, bytes)) = packet else {
            panic!("expected an Initial before the first server CRYPTO");
        };
        assert_eq!(long.version_tag(), V1OrV2::V1);
        let length = bytes.len();
        client.deliver(flight.split_to(length));
        let _ = client.poll_outbound();
        if super::handshake_versions::initial_has_crypto(&payload) {
            break;
        }
        assert_eq!(
            super::handshake_versions::client_initial_versions(&mut client),
            [V1OrV2::V1, V1OrV2::V2]
        );
        if flight.is_empty() {
            flight = s2c.next().expect("missing server CRYPTO");
        }
    }
    let handshake_tail = flight;

    let root = KeyAddress::<
        kind::Connection<ClientChoices, CompatibleProtocol>,
        kind::Connection<ClientChoices, CompatibleProtocol>,
    >::here();
    let check_client_keys = |client: &mut Endpoint<CompatibleClientHost>| {
        client
            .driver
            .operate(&root, |view| {
                let nitori_driver::nitori_hetero::list_pat![slot] = view
                    .into_fields::<nitori_driver::nitori_hetero::List![
                        InitialKeySlot<InitialKeysOf<AwsLcBackend, CompatibleProtocol>>,
                    ]>();
                (
                    slot.active_version(),
                    slot.keys().receive_keys_for(V1OrV2::V2).is_some(),
                )
            })
            .unwrap()
            .expect("client root exists")
    };
    let (active, has_v2) = check_client_keys(&mut client);
    assert_eq!(active, V1OrV2::V1);
    assert!(
        !has_v2,
        "candidate V2 Initial keys must be released immediately after ServerHello"
    );

    // Inject a forged V2 Initial packet before EncryptedExtensions arrives.
    let forged_v2 = build_sealed_initial_with_frames(
        V1OrV2::V2,
        cid(&CLIENT_DCID),
        cid(&SERVER_CID),
        0,
        Role::Server,
        &[0x01],
    );
    client.deliver(forged_v2);
    let _ = client.poll_outbound();

    let (active_after, has_v2_after) = check_client_keys(&mut client);
    assert_eq!(active_after, V1OrV2::V1);
    assert!(!has_v2_after);
    assert!(close_reason_of!(client, ClientChoices, CompatibleProtocol).is_none());

    // Deliver EncryptedExtensions + Finished and finish the V1 handshake normally.
    if !handshake_tail.is_empty() {
        client.deliver(handshake_tail);
    }
    for d in s2c {
        client.deliver(d);
    }
    let mut c2s = first_flight;
    let mut s2c_log = Vec::new();
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c_log,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
    assert_eq!(
        check_client_keys(&mut client).0,
        V1OrV2::V1,
        "client completed handshake on V1"
    );
}

#[test]
fn first_flight_discards_coalesced_zero_rtt_of_another_version() {
    reset_test_env();
    let clock = tls_clock();
    let dcid = cid(&CLIENT_DCID);
    let scid = cid(&CLIENT_CID);
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[scid]);
    let (server_routing, mut server_receiver) = Routing::new(&[dcid]);

    let c_base = client_base_args::<ClientChoices, CompatibleProtocol, V1OrV2>(
        client_receiver,
        &client_routing,
    );
    let c_args = CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let client_driver = <CompatibleClientHost as ConnectionComposition>::connection(
        common::test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::client(c_base, c_args)],
        SoleLogicalPath,
        common::test_common::TestLink(client_link.clone()),
    );
    let mut client = Endpoint::new(
        client_driver,
        client_configuration(&clock),
        client_routing,
        client_link,
    );
    let first_flight = client.poll_outbound();
    assert_eq!(first_flight.len(), 1);

    // Coalesce a V2 0-RTT packet ahead of a matching V1 0-RTT packet in the
    // V1 attempt's datagram. Allow only one held input so a wrongly held V2
    // packet would also crowd out the legitimate V1 0-RTT packet.
    let v2_zero_rtt = build_dummy_zero_rtt_packet(V1OrV2::V2, dcid, scid);
    let v1_zero_rtt = build_dummy_zero_rtt_packet(V1OrV2::V1, dcid, scid);
    let mut coalesced = first_flight[0].to_vec();
    coalesced.extend_from_slice(&v2_zero_rtt);
    coalesced.extend_from_slice(&v1_zero_rtt);
    server_routing.deliver(Bytes::from(coalesced), &server_link);

    let capacities =
        CryptoReceiveCapacities::server(MessageLimits::default(), false, 16 * 1024 + 4, 4096)
            .unwrap();
    let mut state = FirstFlightReadState::<ServerChoices, V1OrV2>::new_for(
        V1OrV2::V1,
        &AwsLcBackend,
        &dcid,
        &capacities,
        MaxAckRanges::DEFAULT,
        1,
        64 << 10,
    );
    state.keep_layout();

    let poll = poll_now(read_first_flight_for::<
        ServerChoices,
        CompatibleProtocol,
        _,
        _,
        V1OrV2,
        V1OrV2Recognizer,
    >(
        &mut state,
        V1OrV2Recognizer,
        Vec::new(),
        &mut server_receiver,
        MessageLimits::default(),
    ));
    assert!(matches!(poll, Poll::Ready(Ok(()))));

    let FirstFlightReadParts {
        first_client_hello: hello,
        held,
        layout,
    } = state.into_parts();
    assert!(hello.is_some());
    assert_eq!(held.len(), 1, "only the V1 0-RTT packet should be held");
    let HeldInput::Packet(held_packet) = &held[0] else {
        panic!("expected a held packet, got {:?}", held[0]);
    };
    let ProtectedPacket::ZeroRtt(long, _) = held_packet.packet() else {
        panic!("expected a held 0-RTT packet");
    };
    assert_eq!(
        long.version_tag(),
        V1OrV2::V1,
        "held 0-RTT packet must match the attempt version"
    );
    let layout = layout.expect("layout kept");
    let [datagram] = layout.datagrams() else {
        panic!("expected one datagram in layout");
    };
    assert!(
        matches!(
            datagram.packets(),
            [PacketLayout::Initial(_), PacketLayout::ZeroRtt(0)]
        ),
        "unexpected packets in layout: {:?}",
        datagram.packets()
    );
}
