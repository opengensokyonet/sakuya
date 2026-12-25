use std::sync::Arc;

use bytes::BufMut;
use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::HashAlgorithm;
use sakuya_connection::v1::{aead_usage::AeadUsage, key_phase::KeyPhaseNumbers, keys::OneRttKeys};
use sakuya_datagram_routing_v1::{
    claim::queue::DatagramDeliveryQueue,
    route::{
        association::{MatchAssociation, PacketForms, RouteMatcher},
        index::{HashMapRouteEntryRegistration, RouteIndex},
    },
};
use sakuya_packet_protection_v1::initial::INITIAL_AEAD;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid},
    header::{KeyPhase, ShortPacketHeader, VERSION, codec::write_short_packet_header},
    packet_number::{PacketNumber, PacketNumberLength},
};

use super::{
    initial_packets::{assert_drop, poll_after, server},
    *,
};
use crate::fixtures::{Posting, RECEIVE_AREA_BYTES, Target};

const PING: &[u8] = &[0x01];
const CLIENT_TRAFFIC_SECRET: u8 = 0xc1;
const SERVER_TRAFFIC_SECRET: u8 = 0x5e;

fn secret(byte: u8) -> TrafficSecret {
    TrafficSecret::new(HashAlgorithm::Sha256, &[byte; 32]).unwrap()
}

fn install_one_rtt_send(driver: &mut Server) {
    driver
        .operate(&KeyAddress::here(), |mut view| {
            let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field_mut(&mut view);
            let _ = keys.install_send(AwsLcBackend, INITIAL_AEAD, secret(SERVER_TRAFFIC_SECRET));
        })
        .unwrap()
        .unwrap();
}

pub(super) fn install_one_rtt(driver: &mut Server) {
    driver
        .operate(&KeyAddress::here(), |mut view| {
            let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field_mut(&mut view);
            let _ = keys.install(
                AwsLcBackend,
                INITIAL_AEAD,
                secret(SERVER_TRAFFIC_SECRET),
                secret(CLIENT_TRAFFIC_SECRET),
            );
        })
        .unwrap()
        .unwrap();
    driver
        .operate_named(|mut operations| {
            operations.one_rtt_keys_installed(&KeyAddress::here(), |mut firing| firing.fire(()))
        })
        .unwrap()
        .unwrap()
        .unwrap();
}

pub(super) fn client_one_rtt(number: u32, payload: &[u8]) -> Bytes {
    one_rtt(number, payload, CLIENT_TRAFFIC_SECRET, cid(&SERVER_CID))
}

fn one_rtt(number: u32, payload: &[u8], traffic_secret: u8, destination: ConnectionId) -> Bytes {
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret(traffic_secret));
    let header =
        ShortPacketHeader::new(false, KeyPhase::Zero, PacketNumberLength::Four, destination);
    let number_at = header.packet_number_offset();
    let mut packet = Vec::new();
    write_short_packet_header(&mut packet, header);
    packet.put_u32(number);
    let payload_at = packet.len();
    packet.extend_from_slice(payload);
    packet.resize(packet.len() + 16, 0);
    keys.packet()
        .seal(
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut packet,
            payload_at,
        )
        .unwrap();
    keys.header().apply(&mut packet, number_at).unwrap();
    Bytes::from(packet)
}

#[derive(Debug, PartialEq, Eq)]
struct KeyState {
    receive: Option<u64>,
    next: Option<u64>,
    previous: bool,
    previous_deadline: Option<Duration>,
    send: Option<u64>,
    failed: u64,
    lowest: Option<u64>,
}

fn key_state(driver: &mut Server) -> KeyState {
    let path = Path::at(SoleLogicalPath);
    driver
        .operate(&path, |view| {
            let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field(&view);
            let usage = ViewField::<AeadUsage>::field(&view);
            let phases = ViewField::<KeyPhaseNumbers>::field(&view);
            let receive = keys.receive();
            KeyState {
                receive: receive.map(|keys| keys.current().generation()),
                next: receive.map(|keys| keys.next().generation()),
                previous: receive.is_some_and(|keys| keys.previous().is_some()),
                previous_deadline: receive.and_then(|keys| keys.previous_deadline()),
                send: keys.send().map(|keys| keys.generation().generation()),
                failed: usage.failed_authentication(),
                lowest: phases.lowest_received(0).map(PacketNumber::get),
            }
        })
        .unwrap()
        .unwrap()
}

#[test]
fn packets_wait_for_their_keys_and_a_handshake_packet_discards_initial_keys() {
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    let keys = PacketKeys::new();
    let packet = handshake(0, PING, &keys.client_handshake);
    poll_after(&mut server, &outer, &routing, &link, packet.clone(), ms(5));
    assert_eq!(held(&mut server), 1);
    assert!(received().is_empty());
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        client_one_rtt(0, PING),
        ms(6),
    );
    assert_eq!(held(&mut server), 2);
    assert!(received().is_empty());
    assert!(has_initial_keys(&mut server));
    let initial = padded_initial(0, &[0], &keys.client_initial);

    advance_to(ms(7));
    install_handshake_keys(&mut server, keys);
    let outer = Outer::new();
    assert!(outer.poll(&mut server).is_pending());
    assert_eq!(held(&mut server), 1);
    assert_eq!(received(), [(EncryptionLevel::Handshake, 0)]);
    assert!(!has_initial_keys(&mut server));
    poll_after(&mut server, &outer, &routing, &link, packet, ms(8));
    assert_drop(EncryptionLevel::Handshake, "Duplicate");
    assert_eq!(received(), [(EncryptionLevel::Handshake, 0)]);
    poll_after(&mut server, &outer, &routing, &link, initial, ms(9));
    assert_drop(EncryptionLevel::Initial, "NoReceiveKeys");
    assert_eq!(received(), [(EncryptionLevel::Handshake, 0)]);
}

#[test]
fn a_one_rtt_packet_waits_while_only_the_send_keys_are_installed() {
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    install_one_rtt_send(&mut server);
    let send_only = key_state(&mut server);
    assert_eq!(send_only.send, Some(0));
    assert_eq!(send_only.receive, None);
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        client_one_rtt(0, PING),
        ms(6),
    );
    assert_eq!(held(&mut server), 1);
    assert_eq!(key_state(&mut server), send_only);
    assert!(received().is_empty());
}

#[test]
fn a_one_rtt_packet_of_the_current_generation_is_processed() {
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    install_one_rtt(&mut server);
    let mut expected = KeyState {
        receive: Some(0),
        next: Some(1),
        previous: false,
        previous_deadline: None,
        send: Some(0),
        failed: 0,
        lowest: None,
    };
    assert_eq!(key_state(&mut server), expected);
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        client_one_rtt(3, PING),
        ms(7),
    );
    expected.lowest = Some(3);
    assert_eq!(key_state(&mut server), expected);
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        client_one_rtt(2, PING),
        ms(8),
    );
    expected.lowest = Some(2);
    assert_eq!(key_state(&mut server), expected);
    assert_eq!(
        received(),
        [(EncryptionLevel::OneRtt, 3), (EncryptionLevel::OneRtt, 2)]
    );
    assert_eq!(idle_deadline(&mut server), Some(ms(30_008)));
}

fn competing_route(
    routing: &Routing,
) -> (
    HashMapRouteEntryRegistration<Target, common::TestLocal, std::hash::RandomState>,
    TestReceiver,
) {
    let queue = TestReceiver::new(RECEIVE_AREA_BYTES).unwrap();
    let matcher = RouteMatcher::new(
        MatchAssociation::LocalCid(NonEmptyCid::new(cid(&SERVER_CID)).unwrap()),
        PacketForms::SHORT,
        VERSION,
    );
    let registered = routing
        .router
        .index()
        .register(matcher, Arc::new(Posting(queue.poster())) as Arc<Target>);
    (registered, queue)
}

/// Takes the oldest record of the rival's receive area, which must hold
/// `expected`.
fn assert_rival_copy(queue: &mut TestReceiver, expected: &[u8]) {
    let mut area = DatagramDeliveryQueue::lock(queue);
    let delivery = area.front().expect("the rival has its own copy");
    assert_eq!(delivery.bytes(), expected);
    let removed = area.discard_front();
    drop(area);
    drop(removed);
}

#[test]
fn each_receiver_of_a_one_rtt_datagram_processes_its_own_copy() {
    let (mut server, routing, link) = server();
    let (_rival_route, mut rival) = competing_route(&routing);
    let outer = Outer::new();
    install_one_rtt(&mut server);
    let packet = client_one_rtt(3, PING);
    poll_after(&mut server, &outer, &routing, &link, packet.clone(), ms(6));
    assert_eq!(received(), [(EncryptionLevel::OneRtt, 3)]);
    assert_rival_copy(&mut rival, &packet);
    assert_eq!(key_state(&mut server).lowest, Some(3));

    // A packet that does not open with the server's keys is claimed all the
    // same, and dropped when it does not open; the rival has its copy.
    let invalid = one_rtt(4, PING, 0xb0, cid(&SERVER_CID));
    poll_after(&mut server, &outer, &routing, &link, invalid.clone(), ms(8));
    assert_rival_copy(&mut rival, &invalid);
    assert_eq!(received(), [(EncryptionLevel::OneRtt, 3)]);
    assert_eq!(key_state(&mut server).lowest, Some(3));
}

#[test]
fn a_one_rtt_datagram_waits_for_the_one_rtt_keys_and_the_rival_keeps_its_copy() {
    let (mut server, routing, link) = server();
    let (_rival_route, mut rival) = competing_route(&routing);
    let outer = Outer::new();
    let packet = client_one_rtt(3, PING);
    poll_after(&mut server, &outer, &routing, &link, packet.clone(), ms(5));
    assert_eq!(held(&mut server), 1);
    assert_eq!(credit(&mut server, &link), Some(0));
    assert!(received().is_empty());
    install_one_rtt(&mut server);
    assert!(Outer::new().poll(&mut server).is_pending());
    assert_eq!(held(&mut server), 0);
    assert_eq!(received(), [(EncryptionLevel::OneRtt, 3)]);
    assert_eq!(key_state(&mut server).lowest, Some(3));
    assert_rival_copy(&mut rival, &packet);
}

#[test]
fn a_datagram_held_for_the_one_rtt_keys_counts_its_bytes() {
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    let packet = client_one_rtt(3, PING);
    poll_after(&mut server, &outer, &routing, &link, packet.clone(), ms(5));
    assert_eq!(held(&mut server), 1);
    // the datagram moved out of the receive area is counted at its own size
    assert_eq!(held_bytes(&mut server), packet.len());
    install_one_rtt(&mut server);
    assert!(Outer::new().poll(&mut server).is_pending());
    assert_eq!(held(&mut server), 0);
    assert_eq!(held_bytes(&mut server), 0);
    assert_eq!(received(), [(EncryptionLevel::OneRtt, 3)]);
}

#[test]
fn no_datagram_is_held_when_no_bytes_may_be() {
    advance_to(ms(0));
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut server = start_server_holding(receiver, &routing, &link, 16, 0);
    let outer = Outer::new();
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        client_one_rtt(3, PING),
        ms(5),
    );
    assert_eq!(held(&mut server), 0);
    assert_eq!(held_bytes(&mut server), 0);
    install_one_rtt(&mut server);
    assert!(Outer::new().poll(&mut server).is_pending());
    assert!(received().is_empty());
}
