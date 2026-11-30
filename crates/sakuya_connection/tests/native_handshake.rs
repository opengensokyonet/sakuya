//! Complete a client and server handshake using the native v1 parts and a routed in-memory link.

#![recursion_limit = "1024"]
#![feature(impl_trait_in_assoc_type, yield_expr)]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domains run on one thread"
)]

mod common;
#[macro_use]
#[allow(unused_macros, reason = "only the construction fixtures are needed")]
#[path = "common/handshake.rs"]
mod fixtures;

#[cfg(feature = "test-util")]
#[path = "common/protected_initial.rs"]
mod protected_initial;
#[cfg(feature = "test-util")]
#[path = "native_handshake/send.rs"]
mod send;

use std::{future::Future, num::NonZeroUsize, task::Poll, time::Duration};

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, events, ms};
use fixtures::*;
use frunk_core::{hlist, hlist_pat};
use kasen_handshake::message::MessageLimits;
use nitori_driver::{
    driver::Driver,
    need::{Ref, Requests},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, Established, LinkPath, LinkPathRequest,
        LinkPathStart, LogicalPath, RecoveryStart,
    },
    part::DriverPartsOf,
    role::LinkPathRole,
    share::SoleLogicalPath,
    v1::{
        self, CloseCauseOf, Side,
        advancing::{ConnectionExporter, HandshakeStart},
        amplification::{AddressValidation, AntiAmplificationFactor},
        application_handles::connection::ExporterOf,
        close::CloseReasonRecord,
        close_request::CloseRequestCell,
        confirmation::HandshakeConfirmation,
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        first_flight::{FirstFlight, FirstFlightReadState, read_first_flight},
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        keys::OneRttKeys,
        link::LinkFacts,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{HList, HNil};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    role::Role,
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
    },
};

handshake_args!();

choices!(
    ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    events::RecordingEvents
);
choices!(
    ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    events::RecordingEvents
);

type Parts = HList![v1::Part];
type ClientRoot = Connection<ClientChoices, Parts>;
type ServerRoot = Connection<ServerChoices, Parts>;
type ClientParts = DriverPartsOf<ClientChoices, Parts, ClientDriver>;
type ServerParts = DriverPartsOf<ServerChoices, Parts, ServerDriver>;

struct ClientDriver;
struct ServerDriver;

nitori_driver::composition!(impl for ClientDriver: ClientRoot, ClientParts, TestClock, ConnectionPriority);
nitori_driver::composition!(impl for ServerDriver: ServerRoot, ServerParts, TestClock, ConnectionPriority);

macro_rules! add_initial_path {
    ($driver:expr, $root:ty, $choices:ty, $link:expr) => {{
        type Path = LogicalPath<$choices, Parts>;
        type LinkNode = LinkPath<$choices, Parts>;
        type Needs = HList![
            Requests<NodeRequest<$root, $root>>,
            Requests<NodeRequest<$root, LinkNode>>
        ];
        let root = KeyAddress::<$root, $root>::here();
        let link = $link.clone();
        let active = KeyAddress::<$root, $root>::below::<Path, _, _>(
            SoleLogicalPath,
            KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
        );
        $driver
            .operate::<$root, Needs, _, _, _>(&root, |hlist_pat![root_requests, link_requests]| {
                root_requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ));
                root_requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLinkPath {
                        path: SoleLogicalPath,
                        link: link.clone(),
                        start: LinkPathStart {
                            link: Some(TestLink(link)),
                            role: LinkPathRole::Active,
                            peer_switched_local_id: false,
                        },
                    },
                ));
                link_requests.push(NodeRequest::new(
                    active,
                    LinkPathRequest::AddRecovery(RecoveryStart::default()),
                ));
            })
            .unwrap()
            .expect("the connection root exists");
    }};
}

macro_rules! handshake_complete {
    ($driver:expr, $root:ty, $choices:ty, $role:expr) => {{
        type Needs = HList![
            Ref<OneRttKeys<RingBackend, Duration>>,
            Ref<ConnectionExporter<ExporterOf<$choices>>>,
            Ref<HandshakeConfirmation>,
            Ref<CloseReasonRecord<CloseCauseOf<$choices, Parts>>>
        ];
        let root = KeyAddress::<$root, $root>::here();
        $driver
            .operate::<$root, Needs, _, _, _>(
                &root,
                |hlist_pat![keys, exporter, confirmation, close]| {
                    assert!(
                        !close.is_written(),
                        "{:?} closed: {:?}",
                        $role,
                        close.reason()
                    );
                    matches!(keys, OneRttKeys::Live(_))
                        && exporter.exporter().is_some()
                        && *confirmation == HandshakeConfirmation::Confirmed
                },
            )
            .unwrap()
            .expect("the connection root exists")
    }};
}

fn poll_and_deliver<F: Future + Unpin>(
    outer: &Outer,
    sender: &mut F,
    peer: &Routing,
    peer_link: &TestLinkId,
) {
    assert!(outer.poll(sender).is_pending());
    for (_, datagram) in common::take_sent() {
        peer.deliver(datagram, peer_link);
    }
}

#[test]
fn both_native_connections_complete_a_handshake_over_the_link() {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let clock = tls_clock();
    let limits = MessageLimits::default();
    let client_dcid = cid(&CLIENT_DCID);
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (client_start, client_args) = args::<ClientChoices, Parts>(
        HandshakeStart::new(client_engine(&clock, 1), limits),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        client_receiver,
        &client_routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let mut client = Driver::<ClientDriver>::new(
        TestClock,
        hlist![client_start],
        hlist![client_args, ()],
        ConnectionPriority::Normal,
    );
    add_initial_path!(client, ClientRoot, ClientChoices, client_link);
    let client_outer = Outer::new();
    assert!(client_outer.poll(&mut client).is_pending());

    let first_flight = common::take_sent();
    assert!(!first_flight.is_empty(), "the client sent its first flight");
    assert!(first_flight[0].1.len() >= MIN_DATAGRAM_SIZE);
    let (server_routing, mut server_receiver) = Routing::new(&[client_dcid, cid(&SERVER_CID)]);
    let mut read = FirstFlightReadState::<ServerChoices>::new(
        &RingBackend,
        &client_dcid,
        &server_capacities(),
        MaxAckRanges::DEFAULT,
        16,
    );
    let first_flight = first_flight
        .into_iter()
        .map(|(_, payload)| arrived(payload, &server_link));
    assert!(matches!(
        poll_now(read_first_flight::<ServerChoices, Parts, _, _, _, _>(
            &mut read,
            first_flight,
            &mut server_receiver,
            limits,
        )),
        Poll::Ready(Ok(()))
    ));
    let (server_start, server_args) = args::<ServerChoices, Parts>(
        HandshakeStart::new(server_engine(&clock), limits),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Read(read),
        server_receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    assert!(server_start.first_client_hello.is_some());
    let mut server = Driver::<ServerDriver>::new(
        TestClock,
        hlist![server_start],
        hlist![server_args, ()],
        ConnectionPriority::Normal,
    );
    add_initial_path!(server, ServerRoot, ServerChoices, server_link);

    // Drain each side's accepted datagrams before polling the other side.
    // Their TestLinks share the same thread-local send log.
    let server_outer = Outer::new();
    let deadline = ms(100);
    for tick in 0..=100 {
        advance_to(ms(tick));
        poll_and_deliver(&server_outer, &mut server, &client_routing, &client_link);
        poll_and_deliver(&client_outer, &mut client, &server_routing, &server_link);

        let client_done = handshake_complete!(client, ClientRoot, ClientChoices, Role::Client);
        let server_done = handshake_complete!(server, ServerRoot, ServerChoices, Role::Server);
        if client_done && server_done {
            let client_layer = KeyAddress::<ClientRoot, ClientRoot>::child::<
                Established<ClientChoices, Parts>,
                _,
            >(());
            let server_layer = KeyAddress::<ServerRoot, ServerRoot>::child::<
                Established<ServerChoices, Parts>,
                _,
            >(());
            assert_eq!(
                client.operate::<Established<ClientChoices, Parts>, HNil, _, _, _>(
                    &client_layer,
                    |_| ()
                ),
                Ok(Some(()))
            );
            assert_eq!(
                server.operate::<Established<ServerChoices, Parts>, HNil, _, _, _>(
                    &server_layer,
                    |_| ()
                ),
                Ok(Some(()))
            );
            for role in [Role::Client, Role::Server] {
                let packets = events::recorded(role);
                assert!(
                    packets.iter().any(|event| matches!(
                        event,
                        events::Recorded::Sent {
                            level: EncryptionLevel::Handshake,
                            ..
                        }
                    )),
                    "{role:?} sent a Handshake packet: {packets:?}"
                );
                assert!(
                    packets.iter().any(|event| matches!(
                        event,
                        events::Recorded::Received {
                            level: EncryptionLevel::Handshake,
                            whole: true,
                            ..
                        }
                    )),
                    "{role:?} opened a Handshake packet: {packets:?}"
                );
            }
            return;
        }
    }
    panic!(
        "handshake did not complete by {deadline:?}: client {:?}; server {:?}",
        events::recorded(Role::Client),
        events::recorded(Role::Server)
    );
}
