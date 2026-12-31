//! Link handover preserves Initial packets sealed before the first Handshake send.

use kasen_handshake::crypto_stream::CryptoLevel;
use sakuya_connection::v1::{
    advancing::cancel_driver::HandshakeCancellation, handshake_done::ClientOnlyStart,
    keys::OneRttKeys, retry::ContinueOnRetry,
};
use sakuya_test_support::connection_driver::{ClientChoices, ClientDriver};
use sakuya_var_int::VarInt;

use super::*;

type ClientRoot = Connection<ClientChoices, Parts>;

const CLIENT_CRYPTO: &[u8] = b"the initial flight";

fn traffic_secret(byte: u8) -> TrafficSecret {
    TrafficSecret::new(HashAlgorithm::Sha256, &[byte; 32]).unwrap()
}

fn level_keys(byte: u8) -> DirectionKeys<AwsLcBackend> {
    DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &traffic_secret(byte))
}

fn inbound_one_rtt(number: u32) -> Bytes {
    let keys = level_keys(0x5e);
    let mut datagram = vec![0x43];
    datagram.extend_from_slice(&CLIENT_CID);
    let number_at = datagram.len();
    datagram.extend_from_slice(&number.to_be_bytes());
    let payload_at = datagram.len();
    datagram.extend_from_slice(PING);
    datagram.extend_from_slice(&[0; 16]);
    keys.packet()
        .seal(
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut datagram,
            payload_at,
        )
        .unwrap();
    keys.header().apply(&mut datagram, number_at).unwrap();
    Bytes::from(datagram)
}

fn open_client_initial(datagram: &Bytes, keys: &DirectionKeys<AwsLcBackend>) -> (u8, usize) {
    let mut packets = into_packets(BytesMut::from(datagram.as_ref()), cid(&SERVER_CID).length());
    let Some(Ok(Packet::Protected(ProtectedPacket::Initial(header, mut packet)))) = packets.next()
    else {
        panic!("the client sent a protected Initial");
    };
    assert_eq!(*header.dcid(), cid(&SERVER_CID));
    let TypeFields::Initial { protected, .. } = header.fields() else {
        panic!("the header is Initial");
    };
    let len = packet.len();
    let truncated = keys.header().remove(&mut packet, protected.start).unwrap();
    let payload = keys
        .packet()
        .open(
            truncated.decode(None),
            &mut packet,
            protected.start + truncated.encoded_len().get(),
        )
        .unwrap();
    (payload[0], len)
}

#[test]
fn a_client_sends_the_initial_packets_it_sealed_before_its_first_handshake_packet() {
    common::reset_links();
    advance_to(ms(5));
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (start, inputs) = args::<ClientChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let sakuya_connection::v1::handshake::Started {
        connection,
        handshake: _handshake,
    } = sakuya_connection::connection_driver::Connection::<ClientDriver>::start(
        TestClock,
        list![start],
        list![inputs, (), ()],
        SoleLogicalPath,
        TestLink(link.clone()),
    );
    let mut client =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let sending = KeyAddress::<ClientRoot, ClientRoot>::child::<
        sakuya_connection::kind::BeforeDraining<ClientChoices, Parts>,
        _,
    >(());
    let open = sakuya_connection::kind::Open::<ClientChoices, Parts>::at();
    client
        .operate(&open, |mut view| {
            ViewField::<HandshakeCancellation>::field_mut(&mut view).cancel();
        })
        .unwrap()
        .unwrap();
    client
        .operate(&open, |mut view| {
            let crypto =
                ViewField::<CryptoSender<v1::CryptoSendBufferOf<ClientChoices>>>::field_mut(
                    &mut view,
                );
            let _ = crypto.write(Bytes::from_static(CLIENT_CRYPTO)).unwrap();
        })
        .unwrap()
        .unwrap();

    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let server_keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.server);
    let client_keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client);
    let inbound_initial = |number, payload: &[u8]| {
        protected_long(
            0xc3,
            &CLIENT_CID,
            &SERVER_CID,
            &server_keys,
            number,
            payload,
            MIN_DATAGRAM_SIZE,
        )
    };
    let outer = Outer::new();
    advance_to(ms(6));
    routing.deliver(inbound_initial(0, &[0]), &link);
    assert!(outer.poll(&mut client).is_pending());
    assert_eq!(common::take_sent().len(), 1, "the accepted Initial flight");
    assert_eq!(common::take_batch_sizes(), [1]);
    client
        .operate(&open, |mut view| {
            ViewField::<CryptoSender<v1::CryptoSendBufferOf<ClientChoices>>>::field_mut(&mut view)
                .acknowledged(CryptoLevel::Initial, VarInt::ZERO, CLIENT_CRYPTO.len());
            let _ = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field_mut(&mut view).install(
                AwsLcBackend,
                INITIAL_AEAD,
                traffic_secret(0xc1),
                traffic_secret(0x5e),
            );
            let core =
                ViewField::<SendStrategyCore<SendStrategyOf<ClientChoices, Parts>>>::field_mut(
                    &mut view,
                );
            let _ = core
                .strategy_mut()
                .send_keys_available(EncryptionLevel::OneRtt);
        })
        .unwrap()
        .unwrap();

    advance_to(ms(1004));
    routing.deliver(inbound_one_rtt(0), &link);
    assert!(outer.poll(&mut client).is_pending());
    assert!(common::take_sent().is_empty());

    common::plan_sends([common::SendOutcome::Hold(1)]);
    advance_to(ms(1005));
    routing.deliver(inbound_one_rtt(1), &link);
    assert!(outer.poll(&mut client).is_pending());
    assert_eq!(common::take_batch_sizes(), [3]);
    assert!(common::take_sent().is_empty());

    advance_to(ms(1049));
    client
        .operate(&sending, |mut view| {
            let _ =
                ViewField::<HandshakeKeys<AwsLcBackend>>::field_mut(&mut view).install(LevelKeys {
                    receive: level_keys(0x5e),
                    send: level_keys(0xc1),
                });
            let core =
                ViewField::<SendStrategyCore<SendStrategyOf<ClientChoices, Parts>>>::field_mut(
                    &mut view,
                );
            let _ = core
                .strategy_mut()
                .send_keys_available(EncryptionLevel::Handshake);
        })
        .unwrap()
        .unwrap();
    advance_to(ms(1050));
    routing.deliver(
        protected_long(
            0xe3,
            &CLIENT_CID,
            &SERVER_CID,
            &level_keys(0x5e),
            0,
            PING,
            80,
        ),
        &link,
    );
    assert!(outer.poll(&mut client).is_pending());
    advance_to(ms(1051));
    routing.deliver(inbound_initial(1, PING), &link);
    assert!(outer.poll(&mut client).is_pending());
    assert!(common::take_sent().is_empty());

    let recovery = LogicalPath::<ClientChoices, Parts>::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkPath<ClientChoices, Parts>, _, _>(
            link.clone(),
            KeyAddress::child::<Recovery<ClientChoices, Parts>, _>(()),
        ),
    );
    let in_flight =
        |client: &mut sakuya_connection::connection_driver::ExclusiveDriver<ClientDriver>| {
            client
                .operate(&recovery, |view| {
                    ViewField::<LinkPathCongestionState<Duration>>::field(&view).bytes_in_flight()
                })
                .unwrap()
                .unwrap()
        };
    assert_eq!(in_flight(&mut client), 3 * MIN_DATAGRAM_SIZE);

    // Accept the short ACK. The next fill adds the first Handshake packet
    // while both Initial probes are back in the batch.
    advance_to(ms(1060));
    common::watch_next_held_batch();
    common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
    common::release_held_send();
    assert!(outer.poll(&mut client).is_pending());
    assert_eq!(common::take_batch_sizes(), [3]);
    let held = common::take_held_batch();
    let [_, _, coalesced] = held.as_slice() else {
        panic!("expected two probes and the coalesced ACKs");
    };
    // Only the Handshake ACK carries the padding to the datagram floor.
    let (_, initial_len) = open_client_initial(coalesced, &client_keys);
    let handshake_len = coalesced.len() - initial_len;
    assert_eq!(in_flight(&mut client), handshake_len);

    common::release_held_send();
    assert!(outer.poll(&mut client).is_pending());
    assert_eq!(in_flight(&mut client), handshake_len);
    assert!(common::take_given_up().is_empty());
    let sent = common::take_sent();
    let [(_, ack), (_, first), (_, second), (_, coalesced)] = sent.as_slice() else {
        panic!("expected the short ACK, two Initial probes and the coalesced ACKs, {sent:?}");
    };
    assert_eq!(ack[0] & 0x80, 0);
    for probe in [first, second] {
        assert_eq!(probe.len(), MIN_DATAGRAM_SIZE);
        assert_eq!(open_client_initial(probe, &client_keys).0, 0x01);
    }
    assert_eq!(coalesced.len(), MIN_DATAGRAM_SIZE);
    let (frame_type, end_of_initial) = open_client_initial(coalesced, &client_keys);
    assert_eq!(frame_type, 0x02);
    assert_eq!(coalesced[end_of_initial] & 0xf0, 0xe0);

    for at in [1061, 2060, 4060, 8000] {
        advance_to(ms(at));
        assert!(outer.poll(&mut client).is_pending());
    }
    assert!(
        common::take_sent()
            .iter()
            .all(|(_, datagram)| datagram[0] & 0xf0 != 0xc0)
    );
}

#[test]
fn a_client_drops_received_zero_rtt_packets_without_holding_or_decrypting() {
    common::reset_links();
    events::reset();
    advance_to(ms(5));
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (start, inputs) = args::<ClientChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let sakuya_connection::v1::handshake::Started {
        connection,
        handshake: _handshake,
    } = sakuya_connection::connection_driver::Connection::<ClientDriver>::start(
        TestClock,
        list![start],
        list![inputs, (), ()],
        SoleLogicalPath,
        TestLink(link.clone()),
    );
    let mut client =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let open = sakuya_connection::kind::Open::<ClientChoices, Parts>::at();
    client
        .operate(&open, |mut view| {
            ViewField::<HandshakeCancellation>::field_mut(&mut view).cancel();
        })
        .unwrap()
        .unwrap();

    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let server_keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.server);
    let zero_rtt = protected_long(0xd3, &CLIENT_CID, &SERVER_CID, &server_keys, 0, PING, 80);

    let outer = Outer::new();
    advance_to(ms(6));
    routing.deliver(zero_rtt, &link);
    assert!(outer.poll(&mut client).is_pending());

    let recorded = events::recorded(Role::Client);
    assert!(
        recorded.contains(&events::Recorded::Dropped {
            level: Some(EncryptionLevel::ZeroRtt),
            reason: "NoReceiveKeys".into(),
        }),
        "expected ZeroRtt NoReceiveKeys drop, got {recorded:?}"
    );
    assert!(
        !recorded
            .iter()
            .any(|event| matches!(event, events::Recorded::Received { .. })),
        "0-RTT packet must not be decrypted or processed by a client: {recorded:?}"
    );

    // The connection stays open and continues processing valid server Initial packets.
    let inbound_initial = protected_long(
        0xc3,
        &CLIENT_CID,
        &SERVER_CID,
        &server_keys,
        0,
        &[0],
        MIN_DATAGRAM_SIZE,
    );
    advance_to(ms(7));
    routing.deliver(inbound_initial, &link);
    assert!(outer.poll(&mut client).is_pending());
    assert!(events::recorded(Role::Client).iter().any(|event| matches!(
        event,
        events::Recorded::Received {
            level: EncryptionLevel::Initial,
            number: 0,
            ..
        }
    )));
}
