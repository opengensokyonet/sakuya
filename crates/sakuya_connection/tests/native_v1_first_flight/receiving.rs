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
    kind::{Connection, LinkEntry, LinkPath, LogicalPath, Recovery, driver_with_initial_path},
    role::{ActiveLinkPath, derive_link_path_role},
    share::SoleLogicalPath,
    v1::{
        self, CloseCauseOf, CryptoReceiveBufferOf,
        ack::AckError,
        advancing::cancel_driver::HandshakeCancellation,
        amplification::{AddressValidation, AntiAmplification},
        close::{CloseReasonRecord, LocalCloseCause},
        crypto::CryptoReceiver,
        dispatch::FrameNotPermittedError,
        error::{ConnectionError, V1ConnectionErrorOf},
        first_flight::FirstFlight,
        idle::IdleTimeout,
        input::driver::{
            NextInput, NextOwnedInput, PathInput, ReceivePathPhases, ReceiveQueuePhases,
        },
        keys::{DirectionKeys, HandshakeKeys, InitialKeys, LevelKeys},
        link::LinkFacts,
        new_token::ServerOnlyStart,
    },
};
use sakuya_connection_handshake::first_flight::read_first_flight;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_test_support::connection_driver::{
    ServerChoices, ServerDriver, ServerEnqueueInitialPath, ServerReceiveBatch,
    receive::{check_crypto_at_close, check_idle_at_close},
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
    packet_number::PacketNumber,
    protected_packet::{Packet, ProtectedPacket, into_packets},
    role::Role,
};

use super::{
    Parts,
    common::{self, Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, events, ms},
    fixtures::{
        CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, args, arrived, cid, first_local, link,
        server_capacities,
    },
    packets::{PacketKeys, client_hello, crypto, handshake, initial, padded_initial, zero_rtt},
    preread,
};

#[path = "receiving/application_packets.rs"]
mod application_packets;
#[path = "receiving/connection_ids.rs"]
mod connection_ids;
#[path = "receiving/held_at_acceptance.rs"]
mod held_at_acceptance;
#[path = "receiving/initial_packets.rs"]
mod initial_packets;

#[path = "receiving/link_roles.rs"]
mod link_roles;
#[path = "receiving/unopened_first_datagram.rs"]
mod unopened_first_datagram;

type Root = Connection<ServerChoices, Parts>;
type Path = LogicalPath<ServerChoices, Parts>;
// Keep the handshake responsibility while tests inspect unread CRYPTO.
struct Server(
    sakuya_connection::connection_driver::ExclusiveDriver<ServerDriver>,
    sakuya_connection::v1::handshake::Handshake<ServerDriver>,
);

impl std::ops::Deref for Server {
    type Target = sakuya_connection::connection_driver::ExclusiveDriver<ServerDriver>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Server {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl std::future::Future for Server {
    type Output = <sakuya_connection::connection_driver::ExclusiveDriver<ServerDriver> as std::future::Future>::Output;

    fn poll(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        std::pin::Pin::new(&mut self.get_mut().0).poll(cx)
    }
}

fn server_args(
    flight: FirstFlight<ServerChoices>,
    receiver: TestReceiver,
    routing: &Routing,
) -> v1::ConnectionArgs<ServerChoices, Parts> {
    args(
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
    let started = sakuya_connection::connection_driver::Connection::<ServerDriver>::start(
        TestClock,
        list![start],
        list![args, false, ()],
        SoleLogicalPath,
        TestLink(link.clone()),
    );
    let mut driver = Server(
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(started.connection)
            .unwrap(),
        started.handshake,
    );
    let send_side = KeyAddress::<Root, Root>::below::<
        sakuya_connection::kind::PathEntry<ServerChoices, Parts>,
        _,
        _,
    >(
        SoleLogicalPath,
        KeyAddress::child::<sakuya_connection::kind::SendSide<ServerChoices, Parts>, _>(()),
    );
    assert_eq!(
        driver.operate(&send_side, |view| {
            ViewField::<ActiveLinkPath<TestLinkId>>::field(&view).is_active(link)
        }),
        Ok(Some(true))
    );
    let recovery = Path::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkPath<ServerChoices, Parts>, _, _>(
            link.clone(),
            KeyAddress::child::<Recovery<ServerChoices, Parts>, _>(()),
        ),
    );
    assert_eq!(driver.operate(&recovery, |_| ()), Ok(Some(())));
    // These tests inspect CRYPTO bytes and install the next keys explicitly.
    let open = sakuya_connection::kind::Open::<ServerChoices, Parts>::at();
    driver
        .operate(&open, |view| {
            ViewField::<HandshakeCancellation>::field(&view).cancel();
        })
        .unwrap()
        .unwrap();
    driver
}

fn assert_open_ended(driver: &mut Server) {
    let open = sakuya_connection::kind::Open::<ServerChoices, Parts>::at();
    assert_eq!(driver.operate(&open, |_| ()), Ok(None));
}

fn crypto_bytes(driver: &mut Server) -> Vec<u8> {
    driver
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |mut view| {
                let crypto =
                    ViewField::<CryptoReceiver<CryptoReceiveBufferOf<ServerChoices>>>::field_mut(
                        &mut view,
                    );
                let mut bytes = Vec::new();
                crypto.read_into(&mut bytes);
                bytes
            },
        )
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
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |view| ViewField::<IdleTimeout<Duration>>::field(&view).deadline(Duration::checked_add),
        )
        .unwrap()
        .unwrap()
}

fn held(driver: &mut Server) -> usize {
    let path = Path::at(SoleLogicalPath);
    driver
        .operate(&path, |view| {
            ViewField::<PathInput<ServerChoices>>::field(&view).held_len()
        })
        .unwrap()
        .unwrap()
}

fn held_bytes(driver: &mut Server) -> usize {
    let path = Path::at(SoleLogicalPath);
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
            ViewField::<v1::keys::InitialKeySlot<InitialKeys<AwsLcBackend>>>::field(&view)
                .keys()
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
            let number = keys.header().remove(&mut packet, number_at).unwrap();
            let payload: &[u8] = keys
                .packet()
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
        Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
            &mut state,
            [first, arrived(coalesced, &link)],
            &mut receiver,
            MessageLimits::default(),
        ))),
        Poll::Ready(Ok(()))
    ));
    // An acceptance setting cannot retroactively take away the space
    // the first flight already used to hold 0-RTT.
    let mut driver = start_server(FirstFlight::Read(state), receiver, &routing, &link, 0);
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
    // It counts from the last Initial packet read, which came at 2 ms.
    assert_eq!(idle_deadline(&mut driver), Some(ms(30_002)));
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
    driver
        .operate_named(|mut operations| {
            operations.handshake_keys_installed(&KeyAddress::here(), |mut firing| firing.fire(()))
        })
        .unwrap()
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
fn an_unread_first_flight_with_an_ack_closes_as_nothing_was_sent() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let datagram = padded_initial(0, &[0x02, 0, 0, 0, 0], &keys.client_initial);
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut driver = start_server(
        FirstFlight::Datagrams(vec![arrived(datagram, &link)]),
        receiver,
        &routing,
        &link,
        16,
    );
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
            let error = get::<V1ConnectionErrorOf<Parts>, _, _>(&error.0).unwrap();
            assert!(
                matches!(
                    error,
                    ConnectionError::Ack {
                        source: AckError::UnsentPacketAcknowledged {
                            space: PacketNumberSpaceKind::Initial,
                            next: PacketNumber::ZERO,
                            ..
                        },
                    }
                ),
                "{error:?}"
            );
        })
        .unwrap()
        .unwrap();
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
    check_crypto_at_close(b"", || assert!(Outer::new().poll(&mut driver).is_pending()));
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
                    frame_type: _,
                    source: FrameNotPermittedError::NotAtLevel {
                        level: EncryptionLevel::Initial
                    },
                })
            ));
        })
        .unwrap()
        .unwrap();
    assert_open_ended(&mut driver);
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
    let path = Path::at(SoleLogicalPath);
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
    // one block, and the fixed memory of the few records in it
    let one_block = 16 * 1024 + 1..17 * 1024;
    // both were taken out of the receive area at once, into one block
    assert_datagram(poll_input(&mut driver), first);
    assert!(one_block.contains(&held_bytes(&mut driver)));
    // one posted after the take waits behind the one taken out and not
    // handled yet
    routing.deliver(third.clone(), &link);
    let wakes = outer.wakes();
    assert!(poll_input(&mut driver).is_pending());
    assert_eq!(outer.wakes(), wakes + 1);
    assert_datagram(poll_input(&mut driver), second);
    // the block of the two taken out is freed with the second
    assert!(one_block.contains(&held_bytes(&mut driver)));
    assert!(poll_input(&mut driver).is_pending());
    assert_datagram(poll_input(&mut driver), third);
    // read empty, nothing is held
    assert_eq!(held_bytes(&mut driver), 0);
}

#[test]
fn strict_start_checks_direct_read_and_permissive_handoff() {
    use kasen_handshake::server::handshake::FirstMessage;
    advance_to(ms(1));
    let keys = PacketKeys::new();
    let hello = client_hello();
    let link = super::fixtures::compatible_link();
    for set in [false, true] {
        let bytes = super::packets::mixed_flight(&hello, set, &keys.client_initial);
        for direct in [false, true] {
            let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
            let mut state = preread::state();
            state.keep_layout();
            assert!(matches!(
                Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
                    &mut state,
                    [arrived(bytes.clone(), &link)],
                    &mut receiver,
                    MessageLimits::default()
                ))),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(state.received_bytes(), bytes.len());
            assert_eq!(
                state.first_client_hello().unwrap().encoded().encoded(),
                hello.as_slice()
            );
            let layout = state.layout().unwrap();
            assert_eq!(layout.token().unwrap(), b"token".as_slice());
            assert_eq!(layout.datagrams()[0].packets().len(), 2);
            let flight = if direct {
                FirstFlight::Read(state)
            } else {
                state.into_first_flight(true)
            };
            let mut driver = start_server(flight, receiver, &routing, &link, 16);
            match driver.1.take_first_message() {
                FirstMessage::Read(first) => {
                    assert!(set);
                    assert_eq!(first.encoded().encoded(), hello.as_slice());
                }
                FirstMessage::NotRead => assert!(!set),
                FirstMessage::ReadElsewhere => panic!("no partial reader"),
            }
            assert!(Outer::new().poll(&mut driver).is_pending());
            assert!(crypto_bytes(&mut driver).is_empty());
            assert_eq!(held(&mut driver), 0);
            assert_eq!(received().len(), usize::from(set));
            if set {
                assert_initial_ack_and_credit(
                    &mut driver,
                    &link,
                    bytes.len(),
                    &keys.server_initial,
                    0..=0,
                );
            } else {
                assert!(common::take_sent().is_empty());
                assert_eq!(credit(&mut driver, &link), Some(3 * bytes.len() as u64));
            }
        }
    }
}

#[test]
fn strict_start_keeps_preread_window_and_set_zero_rtt_above_new_limit() {
    use v1::crypto::{CryptoReceiveCapacities, InitialWindow};
    let keys = PacketKeys::new();
    let link = super::fixtures::compatible_link();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut state = preread::state();
    state
        .ensure_initial_window(InitialWindow::check(16384, 0).unwrap())
        .unwrap();
    let early = zero_rtt(&[1, 0, 0], &keys.client_initial);
    let mut hello = client_hello();
    // Extend the last private extension by 5 KiB.
    let len = hello.len();
    hello[len - 2..].copy_from_slice(&5120u16.to_be_bytes());
    hello[2] += 20;
    hello[45] += 20;
    hello.resize(len + 5120, 0);
    let bytes = super::packets::mixed_flight(&hello, true, &keys.client_initial);
    let input = [arrived(early.clone(), &link), arrived(bytes, &link)];
    let result = Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
        &mut state,
        input,
        &mut receiver,
        MessageLimits::default()
    )));
    assert!(matches!(result, Poll::Ready(Ok(()))), "{result:?}");
    let mut args = server_args(FirstFlight::Read(state), receiver, &routing);
    args.state.crypto_receive =
        CryptoReceiveCapacities::server_initial(InitialWindow::check(4096, 0).unwrap());
    args.max_held_inputs = 0;
    args.max_held_input_bytes = 0;
    let mut driver = build_server(args, &link);
    let kasen_handshake::server::handshake::FirstMessage::Read(first) =
        driver.1.take_first_message()
    else {
        panic!("lost set Initial")
    };
    assert_eq!(first.encoded().encoded(), hello.as_slice());
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(held(&mut driver), 1);
    assert_eq!(held_bytes(&mut driver), early.len());
    driver.operate(&sakuya_connection::kind::Open::<ServerChoices,Parts>::at(), |view| {
        let crypto = ViewField::<CryptoReceiver<CryptoReceiveBufferOf<ServerChoices>>>::field(&view);
        assert!(matches!(crypto.window_state(kasen_handshake::crypto_stream::CryptoLevel::Initial),v1::crypto::CryptoWindowState::Open {capacity} if capacity >= 16384));
    }).unwrap().unwrap();
}

#[test]
fn strict_start_keeps_source_of_discarded_clear_first_packet() {
    let keys = PacketKeys::new();
    let link = super::fixtures::compatible_link();
    for same in [true, false] {
        let mut first = padded_initial(0, &[1], &keys.client_initial).to_vec();
        first[0] &= !0x40;
        let source = if same {
            cid(&CLIENT_CID)
        } else {
            cid(&[0x99; 8])
        };
        first.extend_from_slice(&initial(
            source,
            1,
            &crypto(0, b"second"),
            0,
            &keys.client_initial,
        ));
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let mut driver = start_server(
            FirstFlight::Datagrams(vec![arrived(first.into(), &link)]),
            receiver,
            &routing,
            &link,
            16,
        );
        assert!(Outer::new().poll(&mut driver).is_pending());
        assert_eq!(
            crypto_bytes(&mut driver),
            if same { &b"second"[..] } else { &[] }
        );
        assert_eq!(received().len(), usize::from(same));
    }
}

fn check_mixed_initials(split: bool) {
    use kasen_handshake::server::handshake::FirstMessage;
    use v1::crypto::{CryptoReceiveCapacities, CryptoWindowState, InitialWindow};
    advance_to(ms(1));
    let keys = PacketKeys::new();
    let link = super::fixtures::compatible_link();
    let hello = client_hello();
    let early = zero_rtt(&[1], &keys.client_initial);
    for direct in [true, false] {
        let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let mut state = preread::state();
        state.keep_layout();
        state
            .ensure_initial_window(InitialWindow::check(16384, 0).unwrap())
            .unwrap();
        let mut input = Vec::new();
        let offset = if split {
            input.push(padded_initial(
                0,
                &crypto(0, &hello[..20]),
                &keys.client_initial,
            ));
            20
        } else {
            0
        };
        input.push(super::packets::clear_ping(9, &keys.client_initial));
        input.push(padded_initial(
            1,
            &crypto(offset, &hello[offset..]),
            &keys.client_initial,
        ));
        input.push(early.clone());
        let size = input.iter().map(Bytes::len).sum();
        let result = Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
            &mut state,
            input.into_iter().map(|bytes| arrived(bytes, &link)),
            &mut receiver,
            MessageLimits::default()
        )));
        assert!(matches!(result, Poll::Ready(Ok(()))), "{result:?}");
        let flight = if direct {
            FirstFlight::Read(state)
        } else {
            state.into_first_flight(false)
        };
        let mut args = server_args(flight, receiver, &routing);
        args.max_held_inputs = 0;
        args.state.crypto_receive =
            CryptoReceiveCapacities::server_initial(InitialWindow::check(4096, 0).unwrap());
        let mut driver = build_server(args, &link);
        let FirstMessage::Read(first) = driver.1.take_first_message() else {
            panic!("lost set ClientHello")
        };
        assert_eq!(first.encoded().encoded(), hello.as_slice());
        assert!(Outer::new().poll(&mut driver).is_pending());
        let range = if split { 0..=1 } else { 1..=1 };
        assert_eq!(
            received(),
            range
                .clone()
                .map(|pn| (EncryptionLevel::Initial, pn))
                .collect::<Vec<_>>()
        );
        assert!(crypto_bytes(&mut driver).is_empty());
        assert_eq!(held(&mut driver), 1);
        assert_eq!(held_bytes(&mut driver), early.len());
        driver.operate(&sakuya_connection::kind::Open::<ServerChoices,Parts>::at(), |view| {
            let crypto = ViewField::<CryptoReceiver<CryptoReceiveBufferOf<ServerChoices>>>::field(&view);
            assert!(matches!(crypto.window_state(kasen_handshake::crypto_stream::CryptoLevel::Initial),CryptoWindowState::Open {capacity} if capacity >= 16384));
        }).unwrap().unwrap();
        assert_initial_ack_and_credit(&mut driver, &link, size, &keys.server_initial, range);
    }
}

#[test]
fn clear_ping_before_set_client_hello_keeps_strict_progress() {
    check_mixed_initials(false);
}

#[test]
fn clear_ping_between_set_fragments_keeps_strict_progress() {
    check_mixed_initials(true);
}

#[test]
fn strict_start_reports_preread_overflow_without_waiting_for_another_datagram() {
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use v1::close::TransportClose as _;
    for direct in [true, false] {
        let link = crate::fixtures::compatible_link();
        let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let state = preread::read_past_strict_window(&routing, &mut receiver, &link);
        let flight = if direct {
            FirstFlight::Read(state)
        } else {
            state.into_first_flight(false)
        };
        let mut driver = start_server(flight, receiver, &routing, &link, 16);
        let _ = Outer::new().poll(&mut driver);
        let Some(CloseReason::Local(cause)) = driver.1.close_reason() else {
            panic!("strict start must close on the first poll");
        };
        let LocalCloseCause::Connection(error) = cause.as_ref() else {
            panic!("expected a connection error, got {cause:?}");
        };
        let error = get::<V1ConnectionErrorOf<Parts>, _, _>(&error.0).unwrap();
        assert_eq!(error.code(), TransportErrorCode::CRYPTO_BUFFER_EXCEEDED);
    }
}
