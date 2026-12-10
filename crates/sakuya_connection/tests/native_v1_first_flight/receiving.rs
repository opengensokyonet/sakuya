use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    ops::RangeInclusive,
    pin::pin,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{
    driver::{Driver, ViewField},
    structure::KeyAddress,
};
use nitori_hetero::list;
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    kind::{Connection, LinkEntry, LinkPath, LogicalPath, Recovery, driver_with_initial_path},
    role::LinkPathRole,
    share::SoleLogicalPath,
    v1::{
        self, CloseCauseOf, CryptoReceiveBufferOf,
        advancing::{HandshakeStart, cancel_driver::HandshakeCancellation},
        amplification::{AddressValidation, AntiAmplification},
        close::{CloseReasonRecord, LocalCloseCause},
        crypto::CryptoReceiver,
        dispatch::FrameNotPermittedError,
        error::{ConnectionError, V1ConnectionErrorOf},
        first_flight::{FirstFlight, read_first_flight},
        idle::IdleTimeout,
        input::driver::{
            NextInput, NextOwnedInput, PathInput, ReceivePathPhases, ReceiveQueuePhases,
        },
        keys::{DirectionKeys, HandshakeKeys, InitialKeys, LevelKeys},
        link::LinkFacts,
        new_token::ServerOnlyStart,
    },
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_test_support::connection_driver::{
    ServerChoices, ServerDriver, ServerEnqueueInitialPath, ServerReceiveBatch,
};
use sakuya_wire::parts::get;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        FrameRun,
        handshake_done::{HandshakeDoneFrame, codec::write_handshake_done_frame},
        set::Frames,
    },
    header::TypeFields,
    protected_packet::{Packet, ProtectedPacket, into_packets},
    role::Role,
};

use super::{
    Parts,
    common::{self, Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, events, ms},
    fixtures::{
        CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, args, arrived, cid, first_local, link,
        server_capacities, server_engine, tls_clock,
    },
    packets::{PacketKeys, client_hello, crypto, handshake, initial, padded_initial, zero_rtt},
    preread,
};

#[path = "receiving/application_packets.rs"]
mod application_packets;
#[path = "receiving/connection_ids.rs"]
mod connection_ids;
#[path = "receiving/initial_packets.rs"]
mod initial_packets;

#[path = "receiving/link_roles.rs"]
mod link_roles;

type Root = Connection<ServerChoices, Parts>;
type Path = LogicalPath<ServerChoices, Parts>;
type Server = ConnectionDriver<ServerDriver>;

fn server_args(
    flight: FirstFlight<ServerChoices>,
    receiver: TestReceiver,
    routing: &Routing,
) -> v1::ConnectionArgs<ServerChoices, Parts> {
    args(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        flight,
        receiver,
        routing,
        first_local(&SERVER_CID, 0x5e),
    )
}

fn start_server(
    flight: FirstFlight<ServerChoices>,
    receiver: TestReceiver,
    routing: &Routing,
    link: &TestLinkId,
    max_held_inputs: usize,
) -> Server {
    let mut args = server_args(flight, receiver, routing);
    args.max_held_inputs = max_held_inputs;
    build_server(args, link)
}

/// A server that holds at most `max_held_inputs` inputs and
/// `max_held_input_bytes` bytes of them.
fn start_server_holding(
    receiver: TestReceiver,
    routing: &Routing,
    link: &TestLinkId,
    max_held_inputs: usize,
    max_held_input_bytes: usize,
) -> Server {
    let mut args = server_args(FirstFlight::Datagrams(Vec::new()), receiver, routing);
    args.max_held_inputs = max_held_inputs;
    args.max_held_input_bytes = max_held_input_bytes;
    build_server(args, link)
}

fn build_server(args: v1::ConnectionArgs<ServerChoices, Parts>, link: &TestLinkId) -> Server {
    common::reset_links();
    events::reset();
    let (start, args) = args.into_driver_inputs();
    let mut driver = ConnectionDriver::<ServerDriver>::new(
        TestClock,
        list![start],
        list![args, false, ()],
        SoleLogicalPath,
        TestLink(link.clone()),
    );
    let active = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::child::<LinkPath<ServerChoices, Parts>, _>(link.clone()),
    );
    assert_eq!(
        driver.operate(&active, |view| {
            matches!(
                ViewField::<LinkPathRole<Duration>>::field(&view),
                LinkPathRole::Active
            )
        }),
        Ok(Some(true))
    );
    let recovery = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::below::<LinkPath<ServerChoices, Parts>, _, _>(
            link.clone(),
            KeyAddress::child::<Recovery<ServerChoices, Parts>, _>(()),
        ),
    );
    assert_eq!(driver.operate(&recovery, |_| ()), Ok(Some(())));
    // These tests inspect CRYPTO bytes and install the next keys explicitly.
    driver
        .operate(&KeyAddress::here(), |view| {
            ViewField::<HandshakeCancellation>::field(&view).cancel();
        })
        .unwrap()
        .unwrap();
    driver
}

fn crypto_bytes(driver: &mut Server) -> Vec<u8> {
    driver
        .operate(&KeyAddress::here(), |mut view| {
            let crypto =
                ViewField::<CryptoReceiver<CryptoReceiveBufferOf<ServerChoices>>>::field_mut(
                    &mut view,
                );
            let mut bytes = Vec::new();
            crypto.read_into(&mut bytes);
            bytes
        })
        .unwrap()
        .unwrap()
}

fn credit(driver: &mut Server, link: &TestLinkId) -> Option<u64> {
    type Entry = LinkEntry<ServerChoices, Parts>;
    let entry = KeyAddress::<Root, Root>::child::<Entry, _>(link.clone());
    driver
        .operate(&entry, |view| {
            let limit = ViewField::<AntiAmplification>::field(&view);
            let facts = ViewField::<LinkFacts>::field(&view);
            limit.credit(facts.validation)
        })
        .unwrap()
        .unwrap()
}

fn received() -> Vec<(EncryptionLevel, u64)> {
    events::recorded(Role::Server)
        .into_iter()
        .filter_map(|event| match event {
            events::Recorded::Received {
                level,
                number,
                whole: true,
            } => Some((level, number)),
            _ => None,
        })
        .collect()
}

fn idle_deadline(driver: &mut Server) -> Option<Duration> {
    driver
        .operate(&KeyAddress::here(), |view| {
            ViewField::<IdleTimeout<Duration>>::field(&view).deadline(Duration::checked_add)
        })
        .unwrap()
        .unwrap()
}

fn held(driver: &mut Server) -> usize {
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    driver
        .operate(&path, |view| {
            ViewField::<PathInput<ServerChoices>>::field(&view).held_len()
        })
        .unwrap()
        .unwrap()
}

fn held_bytes(driver: &mut Server) -> usize {
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    driver
        .operate(&path, |view| {
            ViewField::<PathInput<ServerChoices>>::field(&view).held_bytes()
        })
        .unwrap()
        .unwrap()
}

fn has_initial_keys(driver: &mut Server) -> bool {
    driver
        .operate(&KeyAddress::here(), |view| {
            ViewField::<InitialKeys<AwsLcBackend>>::field(&view)
                .receive()
                .is_some()
        })
        .unwrap()
        .unwrap()
}

fn assert_initial_ack_and_credit(
    driver: &mut Server,
    over: &TestLinkId,
    received_bytes: usize,
    keys: &DirectionKeys<AwsLcBackend>,
    range: RangeInclusive<u64>,
) {
    let sent = common::take_sent();
    let sent_bytes: u64 = sent.iter().map(|(_, bytes)| bytes.len() as u64).sum();
    let remaining = credit(driver, over).expect("the link is still unvalidated");
    assert_eq!(remaining + sent_bytes, 3 * received_bytes as u64);

    let mut acknowledgments = Vec::new();
    for (sent_at, datagram) in sent {
        assert_eq!(sent_at, common::now(), "the Initial ACK is immediately due");
        for packet in into_packets(datagram, cid(&CLIENT_CID).length()) {
            let Packet::Protected(ProtectedPacket::Initial(header, packet)) = packet.unwrap()
            else {
                continue;
            };
            let TypeFields::Initial { bounds, .. } = header.fields() else {
                panic!("an Initial packet has Initial fields");
            };
            let number_at = bounds.packet_number_offset();
            let mut packet = packet.to_vec();
            let number = keys.header.remove(&mut packet, number_at).unwrap();
            let payload: &[u8] = keys
                .packet
                .open(
                    number.decode(None),
                    &mut packet,
                    number_at + number.encoded_len().get(),
                )
                .unwrap();
            for frame in Frames::new(payload, PhantomData::<Parts>) {
                let frame = frame.unwrap();
                if let Some(FrameRun::Ack(ack)) = get::<FrameRun<&[u8]>, _, _>(&frame) {
                    acknowledgments.push(
                        ack.packet_ranges()
                            .map(|range| range.start().get()..=range.end().get())
                            .collect::<Vec<_>>(),
                    );
                }
            }
        }
    }
    assert_eq!(acknowledgments, [vec![range]]);
}

#[test]
fn the_receive_call_counts_the_whole_datagram_and_opens_each_initial() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let source = cid(&CLIENT_CID);
    let first = initial(source, 0, &crypto(0, b"hel"), 0, &keys.client_initial);
    let second = padded_initial(1, &crypto(3, b"lo"), &keys.client_initial);
    let bad = initial(source, 2, &[0x01], 0, &keys.server_initial);
    let datagram = Bytes::from([first.as_ref(), second.as_ref(), bad.as_ref()].concat());
    let size = datagram.len();
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut driver = start_server(
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        &link,
        16,
    );
    assert_eq!(credit(&mut driver, &link), Some(0));
    advance_to(ms(5));
    routing.deliver(datagram, &link);
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(crypto_bytes(&mut driver), b"hello");
    assert_eq!(
        received(),
        [(EncryptionLevel::Initial, 0), (EncryptionLevel::Initial, 1)]
    );
    assert_eq!(idle_deadline(&mut driver), Some(ms(30_005)));
    assert_initial_ack_and_credit(&mut driver, &link, size, &keys.server_initial, 0..=1);
}

#[test]
fn an_unread_first_flight_is_received_and_counted_before_routed_datagrams() {
    let keys = PacketKeys::new();
    let first = padded_initial(0, &crypto(0, b"hel"), &keys.client_initial);
    let later = padded_initial(1, &crypto(3, b"lo"), &keys.client_initial);
    let size = first.len() + later.len();
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    advance_to(ms(0));
    let mut driver = start_server(
        FirstFlight::Datagrams(vec![arrived(first, &link)]),
        receiver,
        &routing,
        &link,
        16,
    );
    assert_eq!(credit(&mut driver, &link), Some(0));
    advance_to(ms(5));
    routing.deliver(later, &link);
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(crypto_bytes(&mut driver), b"hello");
    assert_eq!(
        received(),
        [(EncryptionLevel::Initial, 0), (EncryptionLevel::Initial, 1)]
    );
    assert_eq!(idle_deadline(&mut driver), Some(ms(30_005)));
    assert_initial_ack_and_credit(&mut driver, &link, size, &keys.server_initial, 0..=1);
}

#[test]
fn a_server_started_with_an_empty_read_state_receives_the_following_initial() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut driver = start_server(
        FirstFlight::Read(preread::state()),
        receiver,
        &routing,
        &link,
        16,
    );
    assert!(has_initial_keys(&mut driver));
    assert_eq!(credit(&mut driver, &link), Some(0));
    advance_to(ms(5));
    let datagram = padded_initial(0, &crypto(0, b"hello"), &keys.client_initial);
    let size = datagram.len();
    routing.deliver(datagram, &link);
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(crypto_bytes(&mut driver), b"hello");
    assert_eq!(received(), [(EncryptionLevel::Initial, 0)]);
    assert_eq!(idle_deadline(&mut driver), Some(ms(30_005)));
    assert_initial_ack_and_credit(&mut driver, &link, size, &keys.server_initial, 0..=0);
}

#[test]
fn a_server_started_after_prereading_keeps_the_read_state() {
    let keys = PacketKeys::new();
    let hello = client_hello();
    let first = padded_initial(0, &crypto(0, &hello[..20]), &keys.client_initial);
    let second = padded_initial(1, &crypto(20, &hello[20..]), &keys.client_initial);
    let early = zero_rtt(&[0x01], &keys.client_initial);
    let coalesced = Bytes::from([second.as_ref(), early.as_ref()].concat());
    let size = first.len() + coalesced.len();
    let link = link();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    advance_to(ms(1));
    let first = arrived(first, &link);
    advance_to(ms(2));
    let mut state = preread::state();
    assert!(matches!(
        Outer::new().poll(&mut pin!(read_first_flight::<
            ServerChoices,
            Parts,
            _,
            _,
            _,
            _,
        >(
            &mut state,
            [first, arrived(coalesced, &link)],
            &mut receiver,
            MessageLimits::default(),
        ))),
        Poll::Ready(Ok(()))
    ));
    let mut driver = start_server(FirstFlight::Read(state), receiver, &routing, &link, 16);
    assert!(has_initial_keys(&mut driver));
    assert_eq!(held(&mut driver), 1);
    assert_eq!(credit(&mut driver, &link), Some(3 * size as u64));
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        received(),
        [(EncryptionLevel::Initial, 0), (EncryptionLevel::Initial, 1)]
    );
    assert!(crypto_bytes(&mut driver).is_empty());
    assert_eq!(idle_deadline(&mut driver), None);
    assert_initial_ack_and_credit(&mut driver, &link, size, &keys.server_initial, 0..=1);

    // The journal suppresses a retransmission of the same packet number.
    // The CRYPTO receiver continues at the offset after the ClientHello.
    advance_to(ms(5));
    routing.deliver(second, &link);
    let following = padded_initial(2, &crypto(hello.len(), b"after"), &keys.client_initial);
    routing.deliver(following, &link);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        received(),
        [
            (EncryptionLevel::Initial, 0),
            (EncryptionLevel::Initial, 1),
            (EncryptionLevel::Initial, 2),
        ]
    );
    assert_eq!(crypto_bytes(&mut driver), b"after");
}

#[test]
fn a_short_datagram_skips_initial_but_holds_the_handshake_packet() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let datagram = Bytes::from(
        [
            initial(
                cid(&CLIENT_CID),
                0,
                &crypto(0, b"hello"),
                0,
                &keys.client_initial,
            )
            .as_ref(),
            handshake(0, &[0x01], &keys.client_handshake).as_ref(),
        ]
        .concat(),
    );
    assert!(datagram.len() < MIN_DATAGRAM_SIZE);
    let size = datagram.len();
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut driver = start_server(
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        &link,
        16,
    );
    advance_to(ms(5));
    routing.deliver(datagram, &link);
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(held(&mut driver), 1);
    assert!(crypto_bytes(&mut driver).is_empty());
    assert!(received().is_empty());
    assert_eq!(credit(&mut driver, &link), Some(3 * size as u64));
}

#[test]
fn a_datagram_whose_packets_wait_for_keys_still_adds_credit() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let datagram = handshake(0, &[0x01], &keys.client_handshake);
    let size = datagram.len();
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut driver = start_server(
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        &link,
        16,
    );
    advance_to(ms(5));
    routing.deliver(datagram, &link);
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(held(&mut driver), 1);
    assert!(received().is_empty());
    assert_eq!(credit(&mut driver, &link), Some(3 * size as u64));
}

fn install_handshake_keys(driver: &mut Server, keys: PacketKeys) {
    driver
        .operate(&KeyAddress::here(), |mut view| {
            let handshake = ViewField::<HandshakeKeys<AwsLcBackend>>::field_mut(&mut view);
            let _ = handshake.install(LevelKeys {
                send: keys.server_handshake,
                receive: keys.client_handshake,
            });
        })
        .unwrap()
        .unwrap();
}

#[test]
fn a_packet_without_its_keys_is_held_until_they_come() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let datagram = Bytes::from(
        [
            padded_initial(0, &crypto(0, b"hello"), &keys.client_initial).as_ref(),
            handshake(0, &[0x01], &keys.client_handshake).as_ref(),
        ]
        .concat(),
    );
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut driver = start_server(
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        &link,
        16,
    );
    advance_to(ms(5));
    routing.deliver(datagram, &link);
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(received(), [(EncryptionLevel::Initial, 0)]);
    assert_eq!(crypto_bytes(&mut driver), b"hello");
    assert_eq!(held(&mut driver), 1, "{:?}", events::recorded(Role::Server));
    assert!(has_initial_keys(&mut driver));

    install_handshake_keys(&mut driver, keys);
    // A fresh outer waker re-polls the receive call after the test installs keys.
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(held(&mut driver), 0);
    assert_eq!(
        received(),
        [
            (EncryptionLevel::Initial, 0),
            (EncryptionLevel::Handshake, 0)
        ]
    );
    assert!(
        !has_initial_keys(&mut driver),
        "{:?}",
        events::recorded(Role::Server)
    );
}

#[test]
fn past_the_limit_of_held_inputs_the_new_one_is_dropped() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let (datagram, size) = two_waiting_handshake_packets(&keys);
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut driver = start_server(
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        &link,
        1,
    );
    advance_to(ms(5));
    routing.deliver(datagram, &link);
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(held(&mut driver), 1);
    assert_eq!(held_bytes(&mut driver), size);
    assert!(received().is_empty());

    install_handshake_keys(&mut driver, keys);
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(held(&mut driver), 0);
    assert_eq!(held_bytes(&mut driver), 0);
    assert_eq!(received(), [(EncryptionLevel::Handshake, 0)]);
    assert!(
        !has_initial_keys(&mut driver),
        "{:?}",
        events::recorded(Role::Server)
    );
}

/// A datagram of two Handshake packets that wait for keys, and the size of
/// each.
fn two_waiting_handshake_packets(keys: &PacketKeys) -> (Bytes, usize) {
    let first = handshake(0, &[0x01], &keys.client_handshake);
    let second = handshake(1, &[0x01], &keys.client_handshake);
    // a held packet is counted at its own size: both are alike
    assert_eq!(first.len(), second.len());
    let size = first.len();
    (
        Bytes::from([first.as_ref(), second.as_ref()].concat()),
        size,
    )
}

#[test]
fn past_the_limit_of_held_bytes_the_new_one_is_dropped() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let (datagram, size) = two_waiting_handshake_packets(&keys);
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    // the count of inputs allows both; the bytes allow one and a half
    let mut driver = start_server_holding(receiver, &routing, &link, 16, size + size / 2);
    advance_to(ms(5));
    routing.deliver(datagram, &link);
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(held(&mut driver), 1);
    assert_eq!(held_bytes(&mut driver), size);
    assert!(received().is_empty());

    install_handshake_keys(&mut driver, keys);
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(held(&mut driver), 0);
    assert_eq!(held_bytes(&mut driver), 0);
    assert_eq!(received(), [(EncryptionLevel::Handshake, 0)]);
}

#[test]
fn held_inputs_may_fill_the_limit_of_bytes_exactly() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let (datagram, size) = two_waiting_handshake_packets(&keys);
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut driver = start_server_holding(receiver, &routing, &link, 16, 2 * size);
    advance_to(ms(5));
    routing.deliver(datagram, &link);
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(held(&mut driver), 2);
    assert_eq!(held_bytes(&mut driver), 2 * size);

    install_handshake_keys(&mut driver, keys);
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(held(&mut driver), 0);
    assert_eq!(held_bytes(&mut driver), 0);
    assert_eq!(
        received(),
        [
            (EncryptionLevel::Handshake, 0),
            (EncryptionLevel::Handshake, 1)
        ]
    );
}

#[test]
fn a_packet_larger_than_the_limit_of_held_bytes_is_not_held() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let (datagram, size) = two_waiting_handshake_packets(&keys);
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut driver = start_server_holding(receiver, &routing, &link, 16, size - 1);
    advance_to(ms(5));
    routing.deliver(datagram, &link);
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(held(&mut driver), 0);
    assert_eq!(held_bytes(&mut driver), 0);
}

#[test]
fn a_connection_error_drops_the_rest_of_its_datagram() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let mut invalid = Vec::new();
    write_handshake_done_frame(&mut invalid, HandshakeDoneFrame);
    let datagram = Bytes::from(
        [
            initial(cid(&CLIENT_CID), 0, &invalid, 0, &keys.client_initial).as_ref(),
            padded_initial(1, &crypto(0, b"hello"), &keys.client_initial).as_ref(),
        ]
        .concat(),
    );
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut driver = start_server(
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        &link,
        16,
    );
    advance_to(ms(5));
    routing.deliver(datagram, &link);
    assert!(Outer::new().poll(&mut driver).is_pending());
    driver
        .operate(&KeyAddress::here(), |view| {
            let close =
                ViewField::<CloseReasonRecord<CloseCauseOf<ServerChoices, Parts>>>::field(&view);
            let Some(CloseReason::Local(cause)) = close.reason() else {
                panic!("expected a local close, got {:?}", close.reason());
            };
            let LocalCloseCause::Connection(error) = cause.as_ref() else {
                panic!("expected a connection error, got {cause:?}");
            };
            assert!(matches!(
                get::<V1ConnectionErrorOf<Parts>, _, _>(&error.0),
                Some(ConnectionError::FrameNotPermitted {
                    source: FrameNotPermittedError::NotAtLevel {
                        level: EncryptionLevel::Initial
                    },
                })
            ));
        })
        .unwrap()
        .unwrap();
    assert!(crypto_bytes(&mut driver).is_empty());
    assert!(!received().contains(&(EncryptionLevel::Initial, 1)));
}

#[test]
fn the_receive_queue_yields_at_its_poll_limit_and_wakes_for_the_next_datagram() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let first = padded_initial(0, &crypto(0, b"hel"), &keys.client_initial);
    let second = padded_initial(1, &crypto(3, b"lo"), &keys.client_initial);
    let third = padded_initial(2, &crypto(5, b"!"), &keys.client_initial);
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut args = server_args(FirstFlight::Datagrams(Vec::new()), receiver, &routing);
    args.max_datagrams_per_poll = NonZeroUsize::MIN;
    let (start, args) = args.into_driver_inputs();
    let mut driver = driver_with_initial_path::<ServerDriver, _, _, ServerEnqueueInitialPath>(
        TestClock,
        list![start],
        list![args, false, ()],
        SoleLogicalPath,
        TestLink(link.clone()),
    );
    routing.deliver(first.clone(), &link);
    routing.deliver(second.clone(), &link);

    // The native scheduler can poll a self-woken call again in the same outer
    // poll. Observe the limit at the receive queue, where the call yields.
    let outer = Outer::new();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    // A record taken out of the receive area is judged and taken as the
    // receiving call does, and let go of as once it was received.
    let poll_input = |driver: &mut Driver<ServerDriver>| {
        driver
            .run_scoped::<Path, ServerReceiveBatch, _>(&path, |mut phases| {
                match phases.poll_input(&mut Context::from_waker(outer.waker())) {
                    Poll::Ready(NextInput::Delivery) => Poll::Ready(match phases.take_delivery() {
                        Some(NextOwnedInput::Datagram(datagram)) => {
                            Some(phases.receive_queue(|queue| queue.finish_datagram(datagram)))
                        }
                        _ => None,
                    }),
                    Poll::Ready(_) => panic!("expected the next routed datagram"),
                    Poll::Pending => Poll::Pending,
                }
            })
            .unwrap()
            .unwrap()
    };
    let assert_datagram = |input: Poll<Option<Vec<u8>>>, expected: Bytes| {
        let Poll::Ready(Some(bytes)) = input else {
            panic!("expected the next routed datagram, claimed");
        };
        assert_eq!(bytes, expected.as_ref());
    };
    let held_bytes = |driver: &mut Driver<ServerDriver>| {
        driver
            .run_scoped::<Path, ServerReceiveBatch, _>(&path, |mut phases| {
                phases.receive_queue(|queue| queue.receive_area_held_bytes())
            })
            .unwrap()
            .unwrap()
    };
    // both were taken out of the receive area at once, into one block
    assert_datagram(poll_input(&mut driver), first);
    assert_eq!(held_bytes(&mut driver), 16 * 1024);
    // one posted after the take waits behind the one taken out and not
    // handled yet
    routing.deliver(third.clone(), &link);
    let wakes = outer.wakes();
    assert!(poll_input(&mut driver).is_pending());
    assert_eq!(outer.wakes(), wakes + 1);
    assert_datagram(poll_input(&mut driver), second);
    // the block of the two taken out is freed with the second
    assert_eq!(held_bytes(&mut driver), 16 * 1024);
    assert!(poll_input(&mut driver).is_pending());
    assert_datagram(poll_input(&mut driver), third);
    // read empty, nothing is held
    assert_eq!(held_bytes(&mut driver), 0);
}
