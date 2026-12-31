//! Integration tests for `sakuya_connection::composition!` with multiple extensions
//! carrying independent retained feedback capabilities and independent mutable write queues.
#![recursion_limit = "2048"]

#[path = "../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[path = "multi_extension/extensions.rs"]
mod extensions;
#[path = "../../sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;

use nitori_io::prelude::*;
use std::{cell::RefCell, rc::Rc, task::Poll};

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{
    need::{Cap, Mut, Ref, SequentialNeeds},
    nitori_hetero::list_pat,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionComposition,
    kind,
    part::PartPosition,
    prelude::*,
    send_strategy::SendStrategy,
    share::SoleLogicalPath,
    v1::{
        self,
        amplification::AddressValidation,
        application_handles::atomic_caps::{NotifySendIntentsCap, SendIntentPublisherCap},
        application_handles::connection::ConnectionHandle,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        keys::OneRttKeys,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
        send_planning::{SendStrategyCore, SendStrategyOf},
    },
};
use sakuya_connection_datagram::{
    self as datagram, DatagramChoices, DatagramConnectionArgs, application::Datagrams,
    owned::OwnedDatagramQueuesConfig, send::DatagramState,
};
use sakuya_test_support::driving::{self, SharedStart};
use sakuya_wire::parts::{In, List, Sum, list};
use sakuya_wire_v1::{encryption_level::EncryptionLevel, role::Role};

use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms};
use extensions::{custom_ext, empty};
use fixtures::{
    CLIENT_CID, CLIENT_DCID, ClientConfiguration, Routing, SERVER_CID, ServerConfiguration,
    arrived, cid, client_capacities, client_configuration, first_local, link, poll_now, ready,
    server_capacities, server_configuration, tls_clock,
};

include!("../../sakuya_connection/tests/common/choices.rs");

type DatagramEventSink = common::events::RecordingEvents<Sum![datagram::DatagramEvent]>;
choices!(
    pub ClientChoices,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    DatagramEventSink
);
choices!(
    pub ServerChoices,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    DatagramEventSink
);

impl DatagramChoices for ClientChoices {}
impl DatagramChoices for ServerChoices {}

struct ClientHost;
struct ServerHost;

type ClientParts = List![v1::Part, datagram::Part, empty::Part, custom_ext::Part];
type ServerParts = List![v1::Part, custom_ext::Part, datagram::Part];

sakuya_connection::composition!(
    impl for ClientHost: client ClientChoices, [v1::Part, datagram::Part, empty::Part, custom_ext::Part]
);
sakuya_connection::composition!(
    impl for ServerHost: server ServerChoices, [v1::Part, custom_ext::Part, datagram::Part]
);

type ClientComp = ClientHost;
type ServerComp = ServerHost;
type ClientRoot = kind::Connection<ClientChoices, ClientParts>;
type ServerRoot = kind::Connection<ServerChoices, ServerParts>;
type ClientSlot = (
    <ClientParts as PartPosition<custom_ext::Part>>::Index,
    In<0>,
);
type ServerSlot = (
    <ServerParts as PartPosition<custom_ext::Part>>::Index,
    In<0>,
);

impl nitori_driver::driver::ExternalAuthority for custom_ext::CustomQueue {
    type Authority = ();
}
impl nitori_driver::driver::ExternalAuthority for custom_ext::CustomIntent {
    type Authority = ();
}

fn new_client(
    v1: v1::ConnectionArgs<ClientChoices, ClientParts>,
    datagram: DatagramConnectionArgs<OwnedDatagramQueuesConfig>,
    link: TestLink,
) -> sakuya_connection::v1::handshake::Started<ClientComp> {
    <ClientHost as ConnectionComposition>::connection(
        TestClock,
        list![v1, datagram, (), ()],
        SoleLogicalPath,
        link,
    )
}

fn enqueue_client_custom(
    driver: &mut sakuya_connection::connection_driver::Connection<ClientComp>,
    tag: u8,
) {
    let sending = KeyAddress::<ClientRoot, ClientRoot>::child::<
        kind::BeforeDraining<ClientChoices, ClientParts>,
        _,
    >(());
    driver
        .lend_authorized::<_, SequentialNeeds<
            List![
                List![
                    Mut<custom_ext::CustomQueue>,
                    Cap<SendIntentPublisherCap<ClientChoices, ClientParts>>,
                ],
                Cap<NotifySendIntentsCap>,
            ],
        >, _>(&sending, list![list![(), ()], ()], |steps| {
            let (change, notify) = steps.next(|list_pat![queue, mut publisher]| {
                let mut scoped = publisher.scoped::<custom_ext::CustomIntent, ClientSlot>(());
                queue.enqueue::<_, ClientSlot>(&mut scoped, tag);
                scoped.take_changed()
            });
            if let Some(change) = change {
                notify.next(|mut firing| firing.notify(change));
            }
        })
        .unwrap()
        .unwrap();
}

fn read_client_custom(
    driver: &mut sakuya_connection::connection_driver::Connection<ClientComp>,
) -> custom_ext::CustomQueue {
    driver
        .lend::<ClientRoot, Ref<custom_ext::CustomQueue>, _>(&KeyAddress::here(), |q| q.clone())
        .unwrap()
        .unwrap()
}

fn new_server(
    v1: v1::ConnectionArgs<ServerChoices, ServerParts>,
    datagram: DatagramConnectionArgs<OwnedDatagramQueuesConfig>,
    link: TestLink,
) -> sakuya_connection::v1::handshake::Started<ServerComp> {
    <ServerHost as ConnectionComposition>::connection(
        TestClock,
        list![v1, (), datagram],
        SoleLogicalPath,
        link,
    )
}

fn enqueue_server_custom(
    driver: &mut sakuya_connection::connection_driver::Connection<ServerComp>,
    tag: u8,
) {
    let sending = KeyAddress::<ServerRoot, ServerRoot>::child::<
        kind::BeforeDraining<ServerChoices, ServerParts>,
        _,
    >(());
    driver
        .lend_authorized::<_, SequentialNeeds<
            List![
                List![
                    Mut<custom_ext::CustomQueue>,
                    Cap<SendIntentPublisherCap<ServerChoices, ServerParts>>,
                ],
                Cap<NotifySendIntentsCap>,
            ],
        >, _>(&sending, list![list![(), ()], ()], |steps| {
            let (change, notify) = steps.next(|list_pat![queue, mut publisher]| {
                let mut scoped = publisher.scoped::<custom_ext::CustomIntent, ServerSlot>(());
                queue.enqueue::<_, ServerSlot>(&mut scoped, tag);
                scoped.take_changed()
            });
            if let Some(change) = change {
                notify.next(|mut firing| firing.notify(change));
            }
        })
        .unwrap()
        .unwrap();
}

fn read_server_custom(
    driver: &mut sakuya_connection::connection_driver::Connection<ServerComp>,
) -> custom_ext::CustomQueue {
    driver
        .lend::<ServerRoot, Ref<custom_ext::CustomQueue>, _>(&KeyAddress::here(), |q| q.clone())
        .unwrap()
        .unwrap()
}

// The ticket types depend on the sender's local part list.
fn check_loss<T>(
    sender: Role,
    mut step: impl FnMut(&mut bool) -> bool,
    send: impl Fn(u8, Bytes) -> T,
    state: impl Fn(&T) -> DatagramState,
    release: impl Fn(T),
    sent: impl Fn() -> custom_ext::CustomQueue,
    peer: impl Fn() -> custom_ext::CustomQueue,
) {
    let (first, reply) = match sender {
        Role::Client => (0x11, 0x22),
        Role::Server => (0x22, 0x11),
    };
    let lost = send(0x33, Bytes::from_static(b"lost-dg"));
    let mut drop_next = true;
    while drop_next {
        assert!(
            step(&mut drop_next),
            "{sender:?} did not send the loss probe"
        );
    }

    // Deliver the follow-up so recovery can distinguish a loss from a stalled path.
    let after = send(0x44, Bytes::from_static(b"after-loss"));
    while step(&mut drop_next) {
        let queue = sent();
        if queue.retained_lost == [0x33]
            && state(&lost) == DatagramState::Lost
            && state(&after) == DatagramState::Acknowledged
        {
            let other = peer();
            assert_eq!(other.received, [first, 0x44]);
            assert!(other.retained_lost.is_empty());
            assert_eq!(queue.received, [reply]);
            assert_eq!(queue.written, [first, 0x33, 0x44]);
            assert_eq!(queue.delivered, [first, 0x44]);
            release(lost);
            release(after);
            return;
        }
    }
    panic!(
        "{sender:?} loss feedback timed out: sender={:?} peer={:?} lost={:?} after={:?}",
        sent(),
        peer(),
        state(&lost),
        state(&after),
    );
}

#[test]
fn exchanges_both_extensions_and_dispatches_retained_loss_without_crosstalk() {
    exchange_with_loss(Role::Client);
}

#[test]
fn dispatches_server_retained_loss_without_crosstalk() {
    exchange_with_loss(Role::Server);
}

fn exchange_with_loss(sender: Role) {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));

    let clock = tls_clock();
    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client_start = new_client(
        fixtures::args::<ClientChoices, ClientParts>(
            ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
            AddressValidation::Validated,
            client_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            client_receiver,
            &client_routing,
            first_local(&CLIENT_CID, 0xc1),
        ),
        DatagramConnectionArgs::recommended(),
        TestLink(client_link.clone()),
    );
    let SharedStart {
        connection: client,
        driver: mut client_driver,
    } = driving::share(client_start, client_configuration(&clock, 1), |driver| {
        Rc::new(RefCell::new(driver))
    });
    let outer = Outer::new();
    assert!(outer.poll(&mut client_driver).is_pending());
    let first_flight = common::take_sent();
    assert!(!first_flight.is_empty());

    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server_start = new_server(
        fixtures::args::<ServerChoices, ServerParts>(
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Datagrams(
                first_flight
                    .into_iter()
                    .map(|(_, payload)| arrived(payload, &server_link))
                    .collect(),
            ),
            server_receiver,
            &server_routing,
            first_local(&SERVER_CID, 0x5e),
        ),
        DatagramConnectionArgs::recommended(),
        TestLink(server_link.clone()),
    );
    let SharedStart {
        connection: server,
        driver: mut server_driver,
    } = driving::share(server_start, server_configuration(&clock), |driver| {
        Rc::new(RefCell::new(driver))
    });
    let client_handle = ConnectionHandle::new(client.clone()).unwrap();
    let server_handle = ConnectionHandle::new(server.clone()).unwrap();

    let mut ticks = 0..3000;
    let mut step = |drop_next: &mut bool| {
        let Some(tick) = ticks.next() else {
            return false;
        };
        advance_to(ms(tick));
        loop {
            let _ = outer.poll(&mut server_driver);
            let server_sent = common::take_sent();
            let mut moved = !server_sent.is_empty();
            for (_, payload) in server_sent {
                if sender == Role::Server && std::mem::take(drop_next) {
                    continue;
                }
                client_routing.deliver(payload, &client_link);
            }
            let _ = outer.poll(&mut client_driver);
            let client_sent = common::take_sent();
            moved |= !client_sent.is_empty();
            for (_, payload) in client_sent {
                if sender == Role::Client && std::mem::take(drop_next) {
                    continue;
                }
                server_routing.deliver(payload, &server_link);
            }
            if !moved {
                return true;
            }
        }
    };

    let mut drop_next = false;
    loop {
        assert!(step(&mut drop_next), "handshake did not complete");
        if let (Poll::Ready(Ok(_)), Poll::Ready(Ok(_))) = (
            poll_now(client_handle.established()),
            poll_now(server_handle.established()),
        ) {
            break;
        }
    }
    let send_client = |tag, payload| {
        let Poll::Ready(Ok(c)) = poll_now(client_handle.established()) else {
            panic!("client established");
        };
        enqueue_client_custom(&mut client.borrow_mut(), tag);
        c.datagram_writer()
            .sync_send_unpin(payload, ())
            .expect("server supports datagrams")
    };
    let send_server = |tag, payload| {
        let Poll::Ready(Ok(s)) = poll_now(server_handle.established()) else {
            panic!("server established");
        };
        enqueue_server_custom(&mut server.borrow_mut(), tag);
        s.datagram_writer()
            .sync_send_unpin(payload, ())
            .expect("client supports datagrams")
    };
    let client_queue = || read_client_custom(&mut client.borrow_mut());
    let server_queue = || read_server_custom(&mut server.borrow_mut());
    let hello = send_client(0x11, Bytes::from_static(b"hello-1"));
    let reply = send_server(0x22, Bytes::from_static(b"reply-1"));
    loop {
        assert!(
            step(&mut drop_next),
            "exchange timed out: client={:?} server={:?} hello={:?} reply={:?}",
            client_queue(),
            server_queue(),
            hello.state(),
            reply.state(),
        );
        if client_queue().received == [0x22]
            && server_queue().received == [0x11]
            && hello.state() == DatagramState::Acknowledged
            && reply.state() == DatagramState::Acknowledged
        {
            break;
        }
    }
    let receive_server = || {
        let Poll::Ready(Ok(s)) = poll_now(server_handle.established()) else {
            panic!("server established");
        };
        ready(s.datagram_reader().receive_item_unpin())
            .expect("server datagram")
            .expect("a datagram reader never ends")
            .value
    };
    let receive_client = || {
        let Poll::Ready(Ok(c)) = poll_now(client_handle.established()) else {
            panic!("client established");
        };
        ready(c.datagram_reader().receive_item_unpin())
            .expect("client datagram")
            .expect("a datagram reader never ends")
            .value
    };
    assert_eq!(receive_server(), Bytes::from_static(b"hello-1"));
    assert_eq!(receive_client(), Bytes::from_static(b"reply-1"));

    let received = match sender {
        Role::Client => {
            check_loss(
                sender,
                step,
                send_client,
                |ticket| ticket.state(),
                drop,
                client_queue,
                server_queue,
            );
            receive_server()
        }
        Role::Server => {
            check_loss(
                sender,
                step,
                send_server,
                |ticket| ticket.state(),
                drop,
                server_queue,
                client_queue,
            );
            receive_client()
        }
    };
    assert_eq!(received, Bytes::from_static(b"after-loss"));
    drop(hello);
    drop(reply);
}

#[test]
fn writes_custom_frame_when_optional_datagram_queue_is_absent_and_returns_loans() {
    use kasen_handshake::schedule::TrafficSecret;
    use nitori_crypto::{AeadAlgorithm, HashAlgorithm};

    common::events::reset();
    common::reset_links();
    advance_to(ms(0));

    let clock = tls_clock();
    let client_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let started = new_client(
        fixtures::args::<ClientChoices, ClientParts>(
            ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
            AddressValidation::Validated,
            client_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            client_receiver,
            &client_routing,
            first_local(&CLIENT_CID, 0xc1),
        ),
        DatagramConnectionArgs::recommended(),
        TestLink(client_link),
    );
    let mut driver =
        sakuya_test_support::driving::Direct::new(started, client_configuration(&clock, 1));

    let _ = poll_now(&mut driver);

    // Install 1-RTT keys without building Established, so DATAGRAM's optional queue is None.
    let sending = KeyAddress::<ClientRoot, ClientRoot>::child::<
        kind::BeforeDraining<ClientChoices, ClientParts>,
        _,
    >(());
    driver
        .operate(&sending, |view| {
            let list_pat![keys, core] = view.into_fields::<List![
                OneRttKeys<AwsLcBackend, std::time::Duration>,
                SendStrategyCore<SendStrategyOf<ClientChoices, ClientParts>>,
            ]>();
            let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
            let receive = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
            let _ = keys.install(AwsLcBackend, AeadAlgorithm::Aes128Gcm, send, receive);
            let _ = core
                .strategy_mut()
                .send_keys_available(EncryptionLevel::OneRtt);
        })
        .unwrap()
        .unwrap();

    enqueue_client_custom(&mut driver.connection().borrow_mut(), 0x55);
    let _ = common::take_sent();
    let _ = poll_now(&mut driver);
    let sent = common::take_sent();
    assert!(
        !sent.is_empty(),
        "custom frame wrote a 1-RTT packet while Established was absent"
    );
    let custom = read_client_custom(&mut driver.connection().borrow_mut());
    assert_eq!(custom.written, [0x55]);
    assert!(custom.pending.is_empty());
}
