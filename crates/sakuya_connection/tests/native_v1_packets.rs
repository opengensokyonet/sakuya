//! Packet reception and space retirement through the native v1 driver.

#![cfg(feature = "test-util")]
#![recursion_limit = "512"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domain runs on one thread"
)]

#[path = "native_v1_packets/client_handover.rs"]
mod client_handover;
#[path = "common/handshake_native.rs"]
mod fixtures;
#[path = "native_v1_packets/handover.rs"]
mod handover;
#[path = "native_v1_packets/wire.rs"]
mod wire;

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use common::{Outer, TestClock, TestLink, TestLinkId, advance_to, events, ms};
use fixtures::*;
use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::HashAlgorithm;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{List, list, list_pat, position::In, sum::get};
use sakuya_connection::{
    kind::{Connection, ConnectionPriority, LinkPath, LogicalPath, Recovery},
    send_strategy::SendStrategy,
    share::SoleLogicalPath,
    v1::{
        self,
        ack::AckError,
        amplification::AddressValidation,
        close::{CloseReasonRecord, LocalCloseCause},
        crypto::send::CryptoSender,
        driver_declarations::PathSendJournalsOf,
        error::ConnectionError,
        events::KeyChange,
        first_flight::FirstFlight,
        keys::{DirectionKeys, HandshakeKeys, LevelKeys},
        new_token::ServerOnlyStart,
        pto::ProbeTimeout,
        recovery::LinkPathCongestionState,
        send_planning::{SendStrategyCore, SendStrategyOf},
        spaces::PacketNumbers,
    },
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::Initial;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_test_support::{
    common,
    connection_driver::{ServerChoices, ServerDriver},
};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    header::TypeFields,
    packet_number::PacketNumber,
    protected_packet::{Packet, ProtectedPacket, into_packets},
    role::Role,
};
use wire::protected_long;

type Parts = sakuya_wire::parts::List![v1::Part];
type Root = Connection<ServerChoices, Parts>;
type Path = LogicalPath<ServerChoices, Parts>;
type LinkNode = LinkPath<ServerChoices, Parts>;
type RecoveryNode = Recovery<ServerChoices, Parts>;
type CloseCause = v1::CloseCauseOf<ServerChoices, Parts>;

const PING: &[u8] = &[0x01];
const ACK_ZERO: &[u8] = &[0x02, 0, 0, 0, 0];

struct Server {
    driver: sakuya_connection::connection_driver::ExclusiveDriver<ServerDriver>,
    _handshake: sakuya_connection::v1::handshake::Handshake<ServerDriver>,
    routing: Routing,
    link: TestLinkId,
    outer: Outer,
}

impl Server {
    fn new(initial_crypto: &'static [u8], first_packet: Bytes, at: Duration) -> Self {
        common::reset_links();
        events::reset();
        advance_to(at);
        let link = link();
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let (start, args) = args::<ServerChoices, Parts>(
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::Validated,
            server_capacities(),
            FirstFlight::Datagrams(vec![arrived(first_packet, &link)]),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        )
        .into_driver_inputs();
        let sakuya_connection::v1::handshake::Started {
            connection,
            handshake,
        } = sakuya_connection::connection_driver::Connection::<ServerDriver>::start(
            TestClock,
            list![start],
            list![args, false, ()],
            SoleLogicalPath,
            TestLink(link.clone()),
        );
        let mut driver =
            sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
        if !initial_crypto.is_empty() {
            // Supply outgoing CRYPTO without having to complete the TLS handshake.
            driver
                .operate(
                    &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
                    |mut view| {
                        let sender =
                        ViewField::<CryptoSender<v1::CryptoSendBufferOf<ServerChoices>>>::field_mut(
                            &mut view,
                        );
                        let _ = sender.write(Bytes::from_static(initial_crypto)).unwrap();
                    },
                )
                .unwrap()
                .unwrap();
        }
        Self {
            driver,
            _handshake: handshake,
            routing,
            link,
            outer: Outer::new(),
        }
    }

    fn poll(&mut self) {
        assert!(self.outer.poll(&mut self.driver).is_pending());
    }

    fn receive(&mut self, packet: Bytes, at: Duration) {
        advance_to(at);
        self.routing.deliver(packet, &self.link);
        self.poll();
    }

    fn close_reason(&mut self) -> Option<CloseReason<CloseCause>> {
        self.driver
            .operate(&KeyAddress::<Root, Root>::here(), |view| {
                ViewField::<CloseReasonRecord<CloseCause>>::field(&view)
                    .reason()
                    .cloned()
            })
            .unwrap()
            .expect("the root remains present while the close is in progress")
    }

    fn install_handshake_keys(&mut self) {
        let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
        let keys = LevelKeys {
            send: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &send),
            receive: handshake_receive_keys(),
        };
        let sending = KeyAddress::<Root, Root>::child::<
            sakuya_connection::kind::BeforeDraining<ServerChoices, Parts>,
            _,
        >(());
        self.driver
            .operate(&sending, |mut view| {
                let handshake = ViewField::<HandshakeKeys<AwsLcBackend>>::field_mut(&mut view);
                let _ = handshake.install(keys);
                // This fixture gives the driver TLS output directly. Publish the
                // new sending level to the strategy as the TLS call would.
                let core =
                    ViewField::<SendStrategyCore<SendStrategyOf<ServerChoices, Parts>>>::field_mut(
                        &mut view,
                    );
                assert!(
                    core.strategy_mut()
                        .send_keys_available(EncryptionLevel::Handshake)
                        .is_possible()
                );
            })
            .unwrap()
            .unwrap();
        self.driver
            .operate_named(|mut operations| {
                operations.handshake_keys_installed(&KeyAddress::here(), |mut firing| {
                    firing.fire(());
                })
            })
            .unwrap()
            .unwrap()
            .unwrap();
    }

    fn initial_space(&mut self) -> (bool, bool) {
        let path = Path::at(SoleLogicalPath);
        self.driver
            .operate(&path, |view| {
                let list_pat![numbers, sent] = view
                    .into_fields::<List![PacketNumbers, PathSendJournalsOf<ServerChoices, Parts>]>(
                    );
                (
                    numbers.0.get(Initial).is_some(),
                    sent.journals_mut().get(Initial).is_some(),
                )
            })
            .unwrap()
            .unwrap()
    }

    fn recovery(&mut self) -> (usize, Option<Duration>, u32) {
        let at = Path::below(
            SoleLogicalPath,
            KeyAddress::below::<LinkNode, _, _>(
                self.link.clone(),
                KeyAddress::child::<RecoveryNode, _>(()),
            ),
        );
        self.driver
            .operate(&at, |view| {
                let timer = ViewField::<ProbeTimeout<Duration>>::waker(&view);
                let list_pat![congestion, timers, probe] = view.into_fields::<List![
                    LinkPathCongestionState<Duration>,
                    TimerTable<TestClock, ConnectionPriority>,
                    ProbeTimeout<Duration>
                ]>();
                (
                    congestion.bytes_in_flight(),
                    timers.get(&timer),
                    probe.backoff(),
                )
            })
            .unwrap()
            .expect("the first link path has recovery")
    }
}

fn handshake_receive_keys() -> DirectionKeys<AwsLcBackend> {
    let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
    DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret)
}

fn initial(number: u32, payload: &[u8]) -> Bytes {
    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client);
    protected_long(
        0xc3,
        &CLIENT_DCID,
        &CLIENT_CID,
        &keys,
        number,
        payload,
        MIN_DATAGRAM_SIZE,
    )
}

fn handshake_ping() -> Bytes {
    protected_long(
        0xe3,
        &SERVER_CID,
        &CLIENT_CID,
        &handshake_receive_keys(),
        0,
        PING,
        80,
    )
}

fn server_initial_payload(datagram: &Bytes, number: PacketNumber) -> Bytes {
    let dcid = cid(&CLIENT_CID);
    let mut packets = into_packets(BytesMut::from(datagram.as_ref()), dcid.length());
    let Some(Ok(Packet::Protected(ProtectedPacket::Initial(header, mut packet)))) = packets.next()
    else {
        panic!("the server sent a protected Initial");
    };
    assert_eq!(*header.dcid(), dcid);
    assert!(packets.next().is_none());
    let TypeFields::Initial { protected, .. } = header.fields() else {
        panic!("the header is Initial");
    };
    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.server);
    let pn_at = protected.start;
    let truncated = keys.header().remove(&mut packet, pn_at).unwrap();
    let payload = keys
        .packet()
        .open(number, &mut packet, pn_at + truncated.encoded_len().get())
        .unwrap();
    Bytes::copy_from_slice(payload)
}

#[test]
fn an_ack_of_a_packet_not_sent_closes_the_connection() {
    // PADDING establishes the peer connection ID without eliciting an ACK.
    let mut server = Server::new(&[], initial(0, &[0]), ms(0));
    server.poll();
    assert!(common::take_sent().is_empty());
    server.receive(initial(1, ACK_ZERO), ms(5));

    let reason = server.close_reason();
    let Some(CloseReason::Local(cause)) = reason else {
        panic!("an ACK of an unsent packet must cause a local close, got {reason:?}");
    };
    let LocalCloseCause::Connection(error) = cause.as_ref() else {
        panic!("expected a connection error, got {cause:?}");
    };
    assert!(
        matches!(
            get::<_, In<0>, _>(&error.0),
            Some(ConnectionError::Ack {
                source: AckError::UnsentPacketAcknowledged {
                    space: Initial, largest, next, ecn_counts: false,
                }
            }) if *largest == PacketNumber::ZERO && *next == PacketNumber::ZERO
        ),
        "{error:?}"
    );
}

#[test]
fn an_ack_samples_the_rtt_and_settles_what_it_newly_acknowledges() {
    let sent_at = ms(10);
    let mut server = Server::new(&[0x42; 2600], initial(0, PING), sent_at);
    server.poll();
    assert_eq!(common::take_sent().len(), 3);
    assert_eq!(server.recovery().0, 3 * MIN_DATAGRAM_SIZE);

    // ACK_ECN with one range covering packet numbers 0 through 2.
    let ack_ecn = &[0x03, 2, 0, 0, 2, 0, 0, 0];
    let acknowledged_at = ms(50);
    server.receive(initial(1, ack_ecn), acknowledged_at);
    assert_eq!(server.recovery(), (0, None, 0));
    assert!(server.close_reason().is_none());
    let metrics = events::last_recovery_metrics(Role::Server).expect("the ACK reports metrics");
    assert_eq!(metrics.bytes_in_flight, 0);
    assert_eq!(metrics.latest_rtt, acknowledged_at - sent_at);
    assert_eq!(metrics.smoothed_rtt, metrics.latest_rtt);
}

#[test]
fn an_ack_of_only_non_ack_eliciting_packets_does_not_sample_rtt() {
    // First establish a 20 ms RTT sample via an ack-eliciting Initial packet (pn 0).
    let mut server = Server::new(b"initial crypto", initial(0, PING), ms(10));
    server.poll();
    assert_eq!(common::take_sent().len(), 1);
    server.receive(initial(1, ACK_ZERO), ms(30));
    let baseline = events::last_recovery_metrics(Role::Server).expect("first sample recorded");
    assert_eq!(baseline.latest_rtt, ms(20));

    // A second client PING causes the server to send an ACK-only (non-ack-eliciting)
    // Initial packet (pn 1).
    server.receive(initial(2, PING), ms(40));
    let sent = common::take_sent();
    assert_eq!(sent.len(), 1, "expected one ACK-only Initial packet");
    assert_eq!(server.recovery().0, 0);

    // Newly acknowledging only that non-ack-eliciting packet much later must not
    // generate an RTT sample (RFC 9002 §5.1).
    let ack_one = &[0x02, 1, 0, 0, 0];
    server.receive(initial(3, ack_one), ms(500));
    assert!(server.close_reason().is_none());
    let after = events::last_recovery_metrics(Role::Server).expect("metrics remain present");
    assert_eq!(after.latest_rtt, ms(20));
    assert_eq!(after.smoothed_rtt, baseline.smoothed_rtt);
}

#[test]
fn an_ack_that_acknowledges_nothing_new_keeps_the_backoff() {
    let mut server = Server::new(&[0x42; 2600], initial(0, PING), ms(10));
    server.poll();
    assert_eq!(common::take_sent().len(), 3);

    server.receive(initial(1, ACK_ZERO), ms(50));
    assert_eq!(server.recovery(), (2 * MIN_DATAGRAM_SIZE, Some(ms(130)), 0));
    advance_to(ms(130));
    server.poll();
    assert_eq!(common::take_sent().len(), 2);
    let after_probe = server.recovery();
    assert_eq!(after_probe.2, 1);
    assert!(after_probe.0 > 0);

    server.receive(initial(2, ACK_ZERO), ms(140));
    assert_eq!(server.recovery(), after_probe);

    // The Initial flight and the two probes are packet numbers 0 through 4.
    let ack_all = &[0x02, 4, 0, 0, 4];
    server.receive(initial(3, ack_all), ms(150));
    assert_eq!(server.recovery(), (0, None, 0));
}

#[test]
fn a_server_does_not_probe_with_nothing_in_flight() {
    let mut server = Server::new(b"initial crypto", initial(0, PING), ms(10));
    server.poll();
    assert_eq!(common::take_sent().len(), 1);
    let original_deadline = server.recovery().1.expect("the Initial arms a PTO");
    server.receive(initial(1, ACK_ZERO), ms(50));
    assert_eq!(server.recovery(), (0, None, 0));

    advance_to(original_deadline + ms(5000));
    server.poll();
    assert!(common::take_sent().is_empty());
    assert_eq!(server.recovery(), (0, None, 0));
}

#[test]
fn a_delivered_ack_frame_stops_what_it_reported_from_being_reported() {
    let mut server = Server::new(&[], initial(0, PING), ms(5));
    server.poll();
    let first = common::take_sent();
    let [(_, datagram)] = first.as_slice() else {
        panic!("the server should send one Initial ACK");
    };
    assert_eq!(
        &server_initial_payload(datagram, PacketNumber::ZERO)[..5],
        ACK_ZERO
    );

    server.receive(initial(1, ACK_ZERO), ms(50));
    assert!(common::take_sent().is_empty());
    server.receive(initial(2, PING), ms(51));
    let second = common::take_sent();
    let [(_, datagram)] = second.as_slice() else {
        panic!("the next PING should elicit a single Initial ACK");
    };
    let number = PacketNumber::new(1).unwrap();
    // The new ACK covers packets 1–2. Packet 0 was already reported and settled.
    assert_eq!(
        &server_initial_payload(datagram, number)[..5],
        &[0x02, 2, 0, 0, 1]
    );
}

#[test]
fn a_lost_ack_frame_owes_again_what_it_answered() {
    let mut server = Server::new(&[0x42; 3800], initial(0, PING), ms(10));
    server.poll();
    let sent = common::take_sent();
    assert_eq!(sent.len(), 4);
    assert_eq!(
        &server_initial_payload(&sent[0].1, PacketNumber::ZERO)[..5],
        ACK_ZERO
    );

    // Packet 3 is three packets after the Initial that carried the ACK.
    server.receive(initial(1, &[0x02, 3, 0, 0, 0]), ms(50));
    assert!(events::recorded(Role::Server).iter().any(|event| {
        matches!(
            event,
            events::Recorded::Lost {
                space: Initial,
                number: 0,
                ..
            }
        )
    }));
    let retransmitted = common::take_sent();
    let [(_, datagram)] = retransmitted.as_slice() else {
        panic!("the server should retransmit the lost CRYPTO with the ACK it owes again");
    };
    let number = PacketNumber::new(4).unwrap();
    // The incoming ACK did not itself elicit an ACK, so the new frame is owed
    // because of packet 0's loss. It includes the original packet 0 again.
    assert_eq!(
        &server_initial_payload(datagram, number)[..5],
        &[0x02, 1, 0, 0, 1]
    );
}

#[test]
fn a_handshake_packet_that_fails_keeps_the_initial_keys() {
    let mut server = Server::new(b"initial crypto", initial(0, PING), ms(10));
    server.poll();
    assert_eq!(common::take_sent().len(), 1);
    assert_eq!(server.initial_space(), (true, true));
    server.install_handshake_keys();

    let mut corrupted = handshake_ping().to_vec();
    *corrupted.last_mut().expect("the authentication tag") ^= 1;
    server.receive(Bytes::from(corrupted), ms(50));

    assert_eq!(server.initial_space(), (true, true));
    assert_eq!(server.recovery().0, MIN_DATAGRAM_SIZE);
    assert!(server.close_reason().is_none());
    assert!(
        events::recorded(Role::Server).contains(&events::Recorded::Dropped {
            level: Some(EncryptionLevel::Handshake),
            reason: "PayloadNotOpened".into(),
        })
    );
}

#[test]
fn an_initial_ack_after_the_initial_space_retired_settles_nothing() {
    let mut server = Server::new(b"initial crypto", initial(0, PING), ms(10));
    server.poll();
    assert_eq!(common::take_sent().len(), 1);
    assert_eq!(server.initial_space(), (true, true));
    assert_eq!(server.recovery().0, MIN_DATAGRAM_SIZE);

    server.install_handshake_keys();
    server.receive(handshake_ping(), ms(50));
    assert_eq!(server.initial_space(), (false, false));
    assert_eq!(server.recovery().0, 0);
    let before = events::recorded(Role::Server).len();
    server.receive(initial(1, ACK_ZERO), ms(51));

    assert_eq!(server.initial_space(), (false, false));
    assert_eq!(server.recovery().0, 0);
    assert!(server.close_reason().is_none());
    assert_eq!(
        &events::recorded(Role::Server)[before..],
        &[events::Recorded::Dropped {
            level: Some(EncryptionLevel::Initial),
            reason: "NoReceiveKeys".into(),
        }]
    );
}

#[test]
fn a_partial_receipt_after_initial_retirement_keeps_the_probes_out_of_flight() {
    let mut server = Server::new(b"initial crypto", initial(0, PING), ms(10));
    server.poll();
    assert_eq!(common::take_sent().len(), 1);
    common::take_batch_sizes();
    let (flight, deadline, backoff) = server.recovery();
    assert_eq!(flight, MIN_DATAGRAM_SIZE);
    assert_eq!(backoff, 0);
    let deadline = deadline.expect("the outstanding Initial arms a PTO");
    common::plan_sends([common::SendOutcome::Hold(1)]);
    advance_to(deadline);
    server.poll();
    assert_eq!(common::take_batch_sizes(), [2]);
    assert!(common::take_sent().is_empty());
    assert_eq!(server.recovery().0, 3 * MIN_DATAGRAM_SIZE);

    server.install_handshake_keys();
    server.receive(handshake_ping(), deadline + ms(1));
    assert_eq!(server.initial_space(), (false, false));
    assert_eq!(server.recovery().0, 0);

    advance_to(deadline + ms(2));
    common::release_held_send();
    server.poll();
    advance_to(deadline + ms(3));
    server.poll();
    let accepted = common::take_sent();
    let [(_, probe), (_, ack)] = accepted.as_slice() else {
        let headers: Vec<_> = accepted
            .iter()
            .map(|(_, packet)| packet[0] & 0xf0)
            .collect();
        panic!("expected the accepted Initial probe and the Handshake ACK, got {headers:02x?}");
    };
    let dcid_len = cid(&CLIENT_CID).length();
    assert!(matches!(
        into_packets(probe.clone(), dcid_len).next(),
        Some(Ok(Packet::Protected(ProtectedPacket::Initial(..))))
    ));
    assert!(matches!(
        into_packets(ack.clone(), dcid_len).next(),
        Some(Ok(Packet::Protected(ProtectedPacket::Handshake(..))))
    ));
    assert_eq!(server.initial_space(), (false, false));
    assert_eq!(server.recovery().0, 0);
    assert!(
        events::recorded(Role::Server)
            .iter()
            .all(|event| { !matches!(event, events::Recorded::Lost { space: Initial, .. }) })
    );
    let discarded = events::recorded(Role::Server)
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                events::Recorded::KeyDiscarded(KeyChange {
                    level: EncryptionLevel::Initial,
                    ..
                })
            )
        })
        .count();
    assert_eq!(discarded, 2, "one retirement discards both directions");
}
