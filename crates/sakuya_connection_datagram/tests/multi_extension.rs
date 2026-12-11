//! Integration tests for `sakuya_connection::composition!` with multiple extensions
//! carrying independent retained feedback capabilities and independent mutable write queues.
#![recursion_limit = "2048"]

#[path = "../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[path = "multi_extension/extensions.rs"]
mod extensions;
#[path = "../../sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;

use std::{cell::RefCell, rc::Rc, task::Poll};

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{
    need::{Fire, Mut, Ref, SequentialNeeds},
    nitori_hetero::list_pat,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionDriver, NativeComposition},
    kind,
    send_strategy::SendStrategy,
    share::SoleLogicalPath,
    shared::SharedConnectionDriver,
    v1::{
        self,
        advancing::HandshakeStart,
        amplification::AddressValidation,
        application_handles::connection::ConnectionHandle,
        component_events::SendIntentsChanged,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        keys::OneRttKeys,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
        send_planning::{PublisherOf, SendStrategyCore, SendStrategyOf, SendStrategyPublisher},
    },
};
use sakuya_connection_datagram::{
    self as datagram, DatagramChoices, DatagramConnectionArgs, application::Datagrams,
    owned::OwnedDatagramQueuesConfig, send::DatagramState,
};
use sakuya_wire::parts::{Sum, list};
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms};
use extensions::{custom_ext, empty_a, empty_b};
use fixtures::{
    CLIENT_CID, CLIENT_DCID, ClientEngine, Routing, SERVER_CID, ServerEngine, arrived, cid,
    client_capacities, client_engine, first_local, link, poll_now, server_capacities,
    server_engine, tls_clock,
};

include!("../../sakuya_connection/tests/common/choices.rs");

type DatagramEventSink = common::events::RecordingEvents<Sum![datagram::DatagramEvent]>;
choices!(
    pub ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    DatagramEventSink
);
choices!(
    pub ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    DatagramEventSink
);

impl DatagramChoices for ClientChoices {}
impl DatagramChoices for ServerChoices {}

mod three_parts_handshake {
    use super::*;

    pub type Parts = sakuya_wire::parts::List![v1::Part, empty_a::Part, empty_b::Part];
    pub struct Host;

    mod server_side {
        use super::*;
        sakuya_connection::composition!(
            impl for Host: server ServerChoices, [v1::Part, empty_a::Part, empty_b::Part]
        );
    }
    mod client_side {
        use super::*;
        sakuya_connection::composition!(
            impl for Host: client ClientChoices, [v1::Part, empty_a::Part, empty_b::Part]
        );
    }
}

#[test]
fn three_parts_with_no_retained_feedback_handshake() {
    use three_parts_handshake::{Host, Parts};

    common::events::reset();
    common::reset_links();
    advance_to(ms(0));

    let clock = tls_clock();
    let limits = MessageLimits::default();
    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client = Rc::new(RefCell::new(<Host as NativeComposition<
        ClientChoices,
        Parts,
    >>::connection(
        TestClock,
        list![
            fixtures::args::<ClientChoices, Parts>(
                HandshakeStart::new(client_engine(&clock, 1), limits),
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
                AddressValidation::Validated,
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                client_receiver,
                &client_routing,
                first_local(&CLIENT_CID, 0xc1),
            ),
            (),
            ()
        ],
        SoleLogicalPath,
        TestLink(client_link.clone()),
    )));

    let outer = Outer::new();
    let mut client_driver = SharedConnectionDriver::new(client.clone());
    assert!(outer.poll(&mut client_driver).is_pending());
    let first_flight = common::take_sent();
    assert!(!first_flight.is_empty());

    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server = Rc::new(RefCell::new(<Host as NativeComposition<
        ServerChoices,
        Parts,
    >>::connection(
        TestClock,
        list![
            fixtures::args::<ServerChoices, Parts>(
                HandshakeStart::new(server_engine(&clock), limits),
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
            (),
            ()
        ],
        SoleLogicalPath,
        TestLink(server_link.clone()),
    )));
    let mut server_driver = SharedConnectionDriver::new(server.clone());
    let client_handle = ConnectionHandle::new(client);
    let server_handle = ConnectionHandle::new(server);

    for tick in 0..500 {
        advance_to(ms(tick));
        loop {
            let _ = outer.poll(&mut server_driver);
            let mut moved = false;
            for (_, payload) in common::take_sent() {
                moved = true;
                client_routing.deliver(payload, &client_link);
            }
            let _ = outer.poll(&mut client_driver);
            for (_, payload) in common::take_sent() {
                moved = true;
                server_routing.deliver(payload, &server_link);
            }
            if !moved {
                break;
            }
        }
        if matches!(poll_now(client_handle.established()), Poll::Ready(Ok(_)))
            && matches!(poll_now(server_handle.established()), Poll::Ready(Ok(_)))
        {
            return;
        }
    }
    panic!("3-part composition with 0 retained feedback did not complete handshake");
}

macro_rules! multi_extension_suite {
    ($mod_name:ident; [$($module:ident::$part:ident),+]; |$v1:ident, $datagram:ident| $make_args:expr) => {
        mod $mod_name {
            use super::*;
            use sakuya_connection::part::PartPosition;
            use sakuya_wire::parts::In;

            type Parts = sakuya_wire::parts::List![$($module::$part),+];

            struct Host;

            mod server_side {
                use super::*;
                sakuya_connection::composition!(
                    impl for Host: server ServerChoices, [$($module::$part),+]
                );
            }

            mod client_side {
                use super::*;
                sakuya_connection::composition!(
                    impl for Host: client ClientChoices, [$($module::$part),+]
                );
            }

            type ClientComp = <Host as NativeComposition<ClientChoices, Parts>>::Composition;
            type ServerComp = <Host as NativeComposition<ServerChoices, Parts>>::Composition;
            type ClientRoot = kind::Connection<ClientChoices, Parts>;
            type ServerRoot = kind::Connection<ServerChoices, Parts>;
            type CustomSlot = (<Parts as PartPosition<custom_ext::Part>>::Index, In<0>);

            fn new_client(
                $v1: v1::ConnectionArgs<ClientChoices, Parts>,
                $datagram: DatagramConnectionArgs<OwnedDatagramQueuesConfig>,
                link: TestLink,
            ) -> ConnectionDriver<ClientComp> {
                <Host as NativeComposition<ClientChoices, Parts>>::connection(
                    TestClock,
                    $make_args,
                    SoleLogicalPath,
                    link,
                )
            }

            fn new_server(
                $v1: v1::ConnectionArgs<ServerChoices, Parts>,
                $datagram: DatagramConnectionArgs<OwnedDatagramQueuesConfig>,
                link: TestLink,
            ) -> ConnectionDriver<ServerComp> {
                <Host as NativeComposition<ServerChoices, Parts>>::connection(
                    TestClock,
                    $make_args,
                    SoleLogicalPath,
                    link,
                )
            }

            fn enqueue_client_custom(driver: &mut ConnectionDriver<ClientComp>, tag: u8) {
                driver
                    .lend::<
                        ClientRoot,
                        SequentialNeeds<
                            sakuya_wire::parts::List![
                                sakuya_wire::parts::List![
                                    Mut<custom_ext::CustomQueue>,
                                    Mut<SendStrategyPublisher<PublisherOf<ClientChoices, Parts>>>,
                                ],
                                Fire<SendIntentsChanged>,
                            ],
                        >,
                        _,
                    >(&KeyAddress::here(), |steps| {
                        let (_, notify) = steps.next(|list_pat![queue, publisher]| {
                            queue.enqueue::<_, CustomSlot>(publisher.publisher_mut(), tag);
                        });
                        notify.next(|mut firing| firing.fire(()));
                    })
                    .unwrap()
                    .unwrap();
            }

            fn enqueue_server_custom(driver: &mut ConnectionDriver<ServerComp>, tag: u8) {
                driver
                    .lend::<
                        ServerRoot,
                        SequentialNeeds<
                            sakuya_wire::parts::List![
                                sakuya_wire::parts::List![
                                    Mut<custom_ext::CustomQueue>,
                                    Mut<SendStrategyPublisher<PublisherOf<ServerChoices, Parts>>>,
                                ],
                                Fire<SendIntentsChanged>,
                            ],
                        >,
                        _,
                    >(&KeyAddress::here(), |steps| {
                        let (_, notify) = steps.next(|list_pat![queue, publisher]| {
                            queue.enqueue::<_, CustomSlot>(publisher.publisher_mut(), tag);
                        });
                        notify.next(|mut firing| firing.fire(()));
                    })
                    .unwrap()
                    .unwrap();
            }

            fn read_client_custom(driver: &mut ConnectionDriver<ClientComp>) -> custom_ext::CustomQueue {
                driver
                    .lend::<ClientRoot, Ref<custom_ext::CustomQueue>, _>(&KeyAddress::here(), |q| {
                        custom_ext::CustomQueue {
                            pending: q.pending.clone(),
                            written: q.written.clone(),
                            delivered: q.delivered.clone(),
                            lost: q.lost.clone(),
                            retained_lost: q.retained_lost.clone(),
                            unfulfilled: q.unfulfilled.clone(),
                            received: q.received.clone(),
                        }
                    })
                    .unwrap()
                    .unwrap()
            }

            fn read_server_custom(driver: &mut ConnectionDriver<ServerComp>) -> custom_ext::CustomQueue {
                driver
                    .lend::<ServerRoot, Ref<custom_ext::CustomQueue>, _>(&KeyAddress::here(), |q| {
                        custom_ext::CustomQueue {
                            pending: q.pending.clone(),
                            written: q.written.clone(),
                            delivered: q.delivered.clone(),
                            lost: q.lost.clone(),
                            retained_lost: q.retained_lost.clone(),
                            unfulfilled: q.unfulfilled.clone(),
                            received: q.received.clone(),
                        }
                    })
                    .unwrap()
                    .unwrap()
            }

            #[test]
            fn exchanges_both_extensions_and_dispatches_retained_loss_without_crosstalk() {
                common::events::reset();
                common::reset_links();
                advance_to(ms(0));

                let clock = tls_clock();
                let limits = MessageLimits::default();
                let (client_link, server_link) = (link(), link());
                let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
                let client = Rc::new(RefCell::new(new_client(
                    fixtures::args::<ClientChoices, Parts>(
                        HandshakeStart::new(client_engine(&clock, 1), limits),
                        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
                        AddressValidation::Validated,
                        client_capacities(),
                        FirstFlight::Datagrams(Vec::new()),
                        client_receiver,
                        &client_routing,
                        first_local(&CLIENT_CID, 0xc1),
                    ),
                    DatagramConnectionArgs::default(),
                    TestLink(client_link.clone()),
                )));
                let outer = Outer::new();
                let mut client_driver = SharedConnectionDriver::new(client.clone());
                assert!(outer.poll(&mut client_driver).is_pending());
                let first_flight = common::take_sent();
                assert!(!first_flight.is_empty());

                let (server_routing, server_receiver) =
                    Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
                let server = Rc::new(RefCell::new(new_server(
                    fixtures::args::<ServerChoices, Parts>(
                        HandshakeStart::new(server_engine(&clock), limits),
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
                    DatagramConnectionArgs::default(),
                    TestLink(server_link.clone()),
                )));
                let mut server_driver = SharedConnectionDriver::new(server.clone());
                let client_handle = ConnectionHandle::new(client.clone());
                let server_handle = ConnectionHandle::new(server.clone());

                let mut phase = 0u8;
                let mut client_datagram_ok = None;
                let mut server_datagram_ok = None;
                let mut lost_ticket = None;
                let mut after_loss_ticket = None;
                let mut drop_next_client_packet = false;
                let mut dropped_packets = 0usize;

                for tick in 0..3000 {
                    advance_to(ms(tick));
                    loop {
                        let _ = outer.poll(&mut server_driver);
                        let server_sent = common::take_sent();
                        let mut moved = !server_sent.is_empty();
                        for (_, payload) in server_sent {
                            client_routing.deliver(payload, &client_link);
                        }
                        let _ = outer.poll(&mut client_driver);
                        let client_sent = common::take_sent();
                        moved |= !client_sent.is_empty();
                        for (_, payload) in client_sent {
                            if drop_next_client_packet {
                                drop_next_client_packet = false;
                                dropped_packets += 1;
                                continue;
                            }
                            server_routing.deliver(payload, &server_link);
                        }
                        if !moved {
                            break;
                        }
                    }

                    if phase == 0
                        && let (Poll::Ready(Ok(c)), Poll::Ready(Ok(s))) = (
                            poll_now(client_handle.established()),
                            poll_now(server_handle.established()),
                        )
                    {
                        enqueue_client_custom(&mut client.borrow_mut(), 0x11);
                        client_datagram_ok = Some(
                            c.datagram_writer()
                                .send(Bytes::from_static(b"hello-1"))
                                .expect("peer supports datagrams"),
                        );
                        enqueue_server_custom(&mut server.borrow_mut(), 0x22);
                        server_datagram_ok = Some(
                            s.datagram_writer()
                                .send(Bytes::from_static(b"reply-1"))
                                .expect("peer supports datagrams"),
                        );
                        phase = 1;
                    } else if phase == 1 {
                        let c_custom = read_client_custom(&mut client.borrow_mut());
                        let s_custom = read_server_custom(&mut server.borrow_mut());
                        let c_dg = client_datagram_ok.as_ref().unwrap().state();
                        let s_dg = server_datagram_ok.as_ref().unwrap().state();
                        if c_custom.received == [0x22]
                            && s_custom.received == [0x11]
                            && c_dg == DatagramState::Acknowledged
                            && s_dg == DatagramState::Acknowledged
                        {
                            let Poll::Ready(Ok(c)) = poll_now(client_handle.established()) else {
                                panic!("client established");
                            };
                            let Poll::Ready(Ok(s)) = poll_now(server_handle.established()) else {
                                panic!("server established");
                            };
                            let Poll::Ready(Ok(got_s)) = poll_now(s.recv_datagram()) else {
                                panic!("server datagram");
                            };
                            assert_eq!(got_s.into_bytes(), Bytes::from_static(b"hello-1"));
                            let Poll::Ready(Ok(got_c)) = poll_now(c.recv_datagram()) else {
                                panic!("client datagram");
                            };
                            assert_eq!(got_c, Bytes::from_static(b"reply-1"));

                            // Drop the next client 1-RTT packet carrying both a custom frame and a datagram.
                            drop_next_client_packet = true;
                            enqueue_client_custom(&mut client.borrow_mut(), 0x33);
                            lost_ticket = Some(
                                c.datagram_writer()
                                    .send(Bytes::from_static(b"lost-dg"))
                                    .expect("peer supports datagrams"),
                            );
                            phase = 2;
                        }
                    } else if phase == 2 && dropped_packets == 1 {
                        // Send follow-up packets that DO arrive so packet-threshold loss detection triggers.
                        let Poll::Ready(Ok(c)) = poll_now(client_handle.established()) else {
                            panic!("client established");
                        };
                        enqueue_client_custom(&mut client.borrow_mut(), 0x44);
                        after_loss_ticket = Some(
                            c.datagram_writer()
                                .send(Bytes::from_static(b"after-loss"))
                                .expect("peer supports datagrams"),
                        );
                        phase = 3;
                    } else if phase == 3 {
                        let c_custom = read_client_custom(&mut client.borrow_mut());
                        let lost_state = lost_ticket.as_ref().unwrap().state();
                        let after_state = after_loss_ticket.as_ref().unwrap().state();
                        if c_custom.retained_lost == [0x33]
                            && lost_state == DatagramState::Lost
                            && after_state == DatagramState::Acknowledged
                        {
                            let s_custom = read_server_custom(&mut server.borrow_mut());
                            assert_eq!(s_custom.received, [0x11, 0x44]);
                            assert!(s_custom.retained_lost.is_empty());
                            assert_eq!(c_custom.written, [0x11, 0x33, 0x44]);
                            assert_eq!(c_custom.delivered, [0x11, 0x44]);
                            let Poll::Ready(Ok(s)) = poll_now(server_handle.established()) else {
                                panic!("server established");
                            };
                            let Poll::Ready(Ok(got)) = poll_now(s.recv_datagram()) else {
                                panic!("server datagram after loss");
                            };
                            assert_eq!(got.into_bytes(), Bytes::from_static(b"after-loss"));
                            client_datagram_ok.take().unwrap().release();
                            server_datagram_ok.take().unwrap().release();
                            lost_ticket.take().unwrap().release();
                            after_loss_ticket.take().unwrap().release();
                            return;
                        }
                    }
                }
                let c_custom = read_client_custom(&mut client.borrow_mut());
                let s_custom = read_server_custom(&mut server.borrow_mut());
                panic!(
                    "scenario did not finish at phase {phase}: client={c_custom:?} server={s_custom:?} lost={:?} after={:?}",
                    lost_ticket.as_ref().map(|t| t.state()),
                    after_loss_ticket.as_ref().map(|t| t.state()),
                );
            }

            #[test]
            fn writes_custom_frame_when_optional_datagram_queue_is_absent_and_returns_loans() {
                use kasen_handshake::schedule::TrafficSecret;
                use nitori_crypto::{AeadAlgorithm, HashAlgorithm};

                common::events::reset();
                common::reset_links();
                advance_to(ms(0));

                let clock = tls_clock();
                let limits = MessageLimits::default();
                let (client_link, _server_link) = (link(), link());
                let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
                let mut driver = new_client(
                    fixtures::args::<ClientChoices, Parts>(
                        HandshakeStart::new(client_engine(&clock, 1), limits),
                        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
                        AddressValidation::Validated,
                        client_capacities(),
                        FirstFlight::Datagrams(Vec::new()),
                        client_receiver,
                        &client_routing,
                        first_local(&CLIENT_CID, 0xc1),
                    ),
                    DatagramConnectionArgs::default(),
                    TestLink(client_link),
                );

                let _ = poll_now(&mut driver);

                // Install 1-RTT keys without building Established, so DATAGRAM's optional queue is None.
                driver
                    .lend::<
                        ClientRoot,
                        sakuya_wire::parts::List![
                            Mut<OneRttKeys<AwsLcBackend, std::time::Duration>>,
                            Mut<SendStrategyCore<SendStrategyOf<ClientChoices, Parts>>>,
                        ],
                        _,
                    >(&KeyAddress::here(), |list_pat![keys, core]| {
                        let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
                        let receive =
                            TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
                        let _ =
                            keys.install(AwsLcBackend, AeadAlgorithm::Aes128Gcm, send, receive);
                        let _ = core
                            .strategy_mut()
                            .unwrap()
                            .send_keys_available(EncryptionLevel::OneRtt);
                    })
                    .unwrap()
                    .unwrap();

                enqueue_client_custom(&mut driver, 0x55);
                let _ = common::take_sent();
                let _ = poll_now(&mut driver);
                let sent = common::take_sent();
                assert!(!sent.is_empty(), "custom frame wrote a 1-RTT packet while Established was absent");
                let custom = read_client_custom(&mut driver);
                assert_eq!(custom.written, [0x55]);
                assert!(custom.pending.is_empty());
            }
        }
    };
}

multi_extension_suite!(
    custom_before_datagram;
    [v1::Part, custom_ext::Part, datagram::Part];
    |v1, datagram| list![v1, (), datagram]
);

multi_extension_suite!(
    datagram_before_custom;
    [v1::Part, datagram::Part, custom_ext::Part];
    |v1, datagram| list![v1, datagram, ()]
);

multi_extension_suite!(
    four_parts_with_empty_and_two_writers_and_two_retained;
    [v1::Part, custom_ext::Part, empty_a::Part, datagram::Part];
    |v1, datagram| list![v1, (), (), datagram]
);
