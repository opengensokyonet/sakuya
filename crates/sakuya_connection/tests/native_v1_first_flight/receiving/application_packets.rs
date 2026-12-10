use std::sync::Arc;

use bytes::BufMut;
use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::HashAlgorithm;
use sakuya_connection::v1::{aead_usage::AeadUsage, key_phase::KeyPhaseNumbers, keys::OneRttKeys};
use sakuya_datagram_routing_v1::{
    claim::{
        candidate::{DatagramClaimAttempt, DatagramClaimOutcome},
        deliverer::DatagramDeliverer,
        finish::ReleaseUnclaimed,
        queue::{DatagramDeliveryPoster, DatagramDeliveryQueue, RefCellDatagramDeliveryPoster},
    },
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
use crate::fixtures::{Datagram, Delivery, Target, poll_now};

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
    keys.packet
        .seal(
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut packet,
            payload_at,
        )
        .unwrap();
    keys.header.apply(&mut packet, number_at).unwrap();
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
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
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

struct Posting(RefCellDatagramDeliveryPoster<Delivery>);
impl DatagramDeliverer<Datagram, ()> for Posting {
    fn deliver(&self, delivery: Delivery) {
        self.0.post(delivery);
    }
}

fn competing_route(
    routing: &Routing,
) -> (
    HashMapRouteEntryRegistration<Target, (), std::hash::RandomState>,
    TestReceiver,
) {
    let queue = TestReceiver::new(NonZeroUsize::new(4).unwrap()).unwrap();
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

type RivalClaim = DatagramClaimAttempt<(), (), Datagram, (), ReleaseUnclaimed>;

fn rival_attempt(queue: &mut TestReceiver) -> Poll<RivalClaim> {
    let Some(DatagramDelivery::Competing(candidate)) = queue.try_recv() else {
        panic!("expected a competing datagram");
    };
    poll_now(
        candidate
            .try_exclusive(|access, _| DatagramClaimOutcome::Claimed(access.into_exclusive(), ())),
    )
}

#[test]
fn a_competing_one_rtt_datagram_is_taken_when_it_opens_and_left_otherwise() {
    let (mut server, routing, link) = server();
    let (_rival_route, mut rival) = competing_route(&routing);
    let outer = Outer::new();
    install_one_rtt(&mut server);
    let packet = client_one_rtt(3, PING);
    let size = packet.len();
    poll_after(&mut server, &outer, &routing, &link, packet, ms(6));
    assert_eq!(received(), [(EncryptionLevel::OneRtt, 3)]);
    assert!(matches!(
        rival_attempt(&mut rival),
        Poll::Ready(DatagramClaimAttempt::ClaimedElsewhere)
    ));
    assert_eq!(credit(&mut server, &link), Some(3 * size as u64));
    let state = key_state(&mut server);
    assert_eq!(state.lowest, Some(3));

    let invalid = one_rtt(4, PING, 0xb0, cid(&SERVER_CID));
    poll_after(&mut server, &outer, &routing, &link, invalid.clone(), ms(8));
    let delivery = match rival_attempt(&mut rival) {
        Poll::Ready(
            DatagramClaimAttempt::Claimed(delivery, ()) | DatagramClaimAttempt::Exclusive(delivery),
        ) => delivery,
        _ => panic!("the failed authentication should leave the datagram to the rival"),
    };
    let (datagram, _) = delivery.consume();
    assert_eq!(datagram.into_inner().payload().as_ref(), invalid.as_ref());
    assert_eq!(credit(&mut server, &link), Some(3 * size as u64));
    assert_eq!(received(), [(EncryptionLevel::OneRtt, 3)]);
    assert_eq!(key_state(&mut server), state);
}

#[test]
fn a_competing_one_rtt_datagram_waits_for_the_one_rtt_keys() {
    let (mut server, routing, link) = server();
    let (_rival_route, mut rival) = competing_route(&routing);
    let outer = Outer::new();
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        client_one_rtt(3, PING),
        ms(5),
    );
    assert_eq!(held(&mut server), 1);
    assert_eq!(credit(&mut server, &link), Some(0));
    assert!(received().is_empty());
    install_one_rtt(&mut server);
    assert!(Outer::new().poll(&mut server).is_pending());
    assert_eq!(held(&mut server), 0);
    assert_eq!(received(), [(EncryptionLevel::OneRtt, 3)]);
    assert_eq!(key_state(&mut server).lowest, Some(3));
    assert!(matches!(
        rival_attempt(&mut rival),
        Poll::Ready(DatagramClaimAttempt::ClaimedElsewhere)
    ));
}
