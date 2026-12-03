//! Complete a client and server handshake using the native v1 parts and a routed in-memory link.

#![recursion_limit = "1024"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domains run on one thread"
)]

use sakuya_test_support::common;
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

#[path = "native_handshake/migration.rs"]
mod migration;
#[cfg(feature = "test-util")]
#[path = "native_handshake/retransmit.rs"]
mod retransmit;

use std::{future::Future, num::NonZeroUsize, task::Poll};

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, events, ms};
use fixtures::*;
use kasen_handshake::message::MessageLimits;
use nitori_driver::{
    driver::{Driver, ViewField},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::{List, list, list_pat};
use sakuya_connection::{
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, Established, LinkPath, LinkPathRequest,
        LinkPathStart, LogicalPath, RecoveryStart,
    },
    role::LinkPathRole,
    share::SoleLogicalPath,
    v1::{
        self, Side,
        advancing::{ConnectionExporter, HandshakeStart},
        amplification::{AddressValidation, AntiAmplificationFactor},
        application_handles::connection::{ConnectionHandleStateOf, ExporterOf},
        close::CloseReasonRecord,
        close_request::CloseRequestCell,
        confirmation::HandshakeConfirmation,
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        first_flight::{FirstFlight, FirstFlightReadState, read_first_flight},
        handshake_done::ClientOnlyStart,
        idle::IdleTimeout,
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
use sakuya_test_support::connection_driver::{
    ClientChoices, ClientDriver, EnqueueInitialPath, ServerChoices, ServerDriver,
    ServerEnqueueInitialPath,
};
use sakuya_var_int::VarInt;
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

type Parts = sakuya_wire::parts::List![v1::Part];
type ClientRoot = Connection<ClientChoices, Parts>;
type ServerRoot = Connection<ServerChoices, Parts>;

macro_rules! add_initial_path {
    (@operate client, $driver:expr, $at:expr, $enqueue:expr) => {
        $driver.run_scoped::<ClientRoot, EnqueueInitialPath, _>($at, $enqueue)
    };
    (@operate server, $driver:expr, $at:expr, $enqueue:expr) => {
        $driver.run_scoped::<ServerRoot, ServerEnqueueInitialPath, _>($at, $enqueue)
    };
    ($side:ident, $driver:expr, $root:ty, $choices:ty, $link:expr) => {{
        type Path = LogicalPath<$choices, Parts>;
        type LinkNode = LinkPath<$choices, Parts>;

        let root = KeyAddress::<$root, $root>::here();
        let link = $link.clone();
        let active = KeyAddress::<$root, $root>::below::<Path, _, _>(
            SoleLogicalPath,
            KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
        );
        add_initial_path!(@operate $side, $driver, &root, |needs| {
                let list_pat![root_requests, link_requests] = needs;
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
                            link: TestLink(link),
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
        let root = KeyAddress::<$root, $root>::here();
        $driver
            .operate(
                &root,
                |view| {
                    let list_pat![keys, exporter, confirmation, close] = view.into_fields::<List![
                        OneRttKeys<RingBackend, std::time::Duration>,
                        ConnectionExporter<ExporterOf<$choices>>,
                        HandshakeConfirmation,
                        CloseReasonRecord<v1::CloseCauseOf<$choices, Parts>>,
                    ]>();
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
    with_native_handshake(|_, _, _, _| ());
}

macro_rules! assert_idle_timeout_closes {
    ($driver:expr, $outer:expr, $root:ty, $choices:ty, $role:expr) => {{
        use std::sync::Arc;

        use sakuya_connection::v1::events::{CloseTrigger, EventInitiator};
        use sakuya_stream_v1::connection::CloseReason;

        // Consume any final handshake datagrams before waiting for the idle timeout.
        assert!($outer.poll($driver).is_pending());
        let root = KeyAddress::<$root, $root>::here();
        let (deadline, exporter, retained) = $driver
            .operate(
                &root,
                |view| {
                    let idle = ViewField::<IdleTimeout<std::time::Duration>>::waker(&view);
                    let list_pat![timers, connection_exporter, handle_state] = view.into_fields::<List![
                        nitori_driver_timer::TimerTable<TestClock, ConnectionPriority>,
                        ConnectionExporter<ExporterOf<$choices>>,
                        ConnectionHandleStateOf<$choices, Parts>,
                    ]>();
                    let held = connection_exporter.exporter().expect("handshake exporter");
                    // The exporter component and the application handle each hold a reference.
                    assert_eq!(Arc::strong_count(held), 2);
                    (
                        timers.get(&idle).expect("armed idle timer"),
                        Arc::downgrade(held),
                        handle_state.retain_after_end(),
                    )
                },
            )
            .unwrap()
            .expect("live connection");

        events::on_close($role, move || {
            // Both close reactions must release their references before the event, while
            // the components are still alive.
            assert_eq!(exporter.strong_count(), 0);
        });
        advance_to(deadline + ms(1));
        assert_eq!($outer.poll($driver), Poll::Ready(()));
        assert!(matches!(retained.closed(), Some(CloseReason::IdleTimeout)));
        assert!(events::recorded($role).contains(&events::Recorded::Closed {
            initiator: EventInitiator::Local,
            trigger: CloseTrigger::IdleTimeout,
        }));
    }};
}

#[test]
fn idle_timeout_notifies_handles_and_releases_the_exporter_before_ending() {
    with_native_handshake(|server, _, _, outer| {
        assert_idle_timeout_closes!(server, outer, ServerRoot, ServerChoices, Role::Server);
    });
}

#[test]
fn client_idle_timeout_notifies_the_shared_close_observer() {
    use sakuya_test_support::connection_driver::receive::{
        count_idle_closes, take_idle_close_count,
    };

    with_native_handshake_drivers(|client, outer, _, _, _, _, _, _| {
        count_idle_closes();
        assert_idle_timeout_closes!(client, outer, ClientRoot, ClientChoices, Role::Client);
        assert_eq!(take_idle_close_count(), Some(1));
    });
}

#[test]
fn ending_the_last_link_records_its_reason_and_ends_the_connection() {
    use sakuya_connection::v1::{
        close::LocalCloseCause,
        events::{CloseTrigger, EventInitiator},
    };
    use sakuya_stream_v1::connection::CloseReason;

    with_native_handshake(|server, _, link, outer| {
        let retained = server
            .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
                ViewField::<ConnectionHandleStateOf<ServerChoices, Parts>>::into_field(view)
                    .retain_after_end()
            })
            .unwrap()
            .expect("the connected server has a live root");
        common::end_link(link);

        assert_eq!(outer.poll(server), Poll::Ready(()));
        assert!(matches!(
            retained.closed(),
            Some(CloseReason::Local(cause)) if matches!(*cause, LocalCloseCause::LinkEnded(()))
        ));
        assert!(
            events::recorded(Role::Server).contains(&events::Recorded::Closed {
                initiator: EventInitiator::Local,
                trigger: CloseTrigger::LinkEnded,
            })
        );
        assert!(common::take_sent().is_empty());
    });
}

fn with_native_handshake(
    after_handshake: impl FnOnce(&mut Driver<ServerDriver>, &Routing, &TestLinkId, &Outer),
) {
    with_native_handshake_drivers(|_, _, _, _, server, routing, link, outer| {
        after_handshake(server, routing, link, outer);
    });
}

fn with_native_handshake_drivers(
    after_handshake: impl FnOnce(
        &mut Driver<ClientDriver>,
        &Outer,
        &Routing,
        &TestLinkId,
        &mut Driver<ServerDriver>,
        &Routing,
        &TestLinkId,
        &Outer,
    ),
) {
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
        list![client_start],
        list![client_args, (), ()],
        ConnectionPriority::Normal,
    );
    add_initial_path!(client, client, ClientRoot, ClientChoices, client_link);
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
        list![server_start],
        list![server_args, false, ()],
        ConnectionPriority::Normal,
    );
    add_initial_path!(server, server, ServerRoot, ServerChoices, server_link);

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
            assert_eq!(client.operate(&client_layer, |_| ()), Ok(Some(())));
            assert_eq!(server.operate(&server_layer, |_| ()), Ok(Some(())));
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
            after_handshake(
                &mut client,
                &client_outer,
                &client_routing,
                &client_link,
                &mut server,
                &server_routing,
                &server_link,
                &server_outer,
            );
            return;
        }
    }
    panic!(
        "handshake did not complete by {deadline:?}: client {:?}; server {:?}",
        events::recorded(Role::Client),
        events::recorded(Role::Server)
    );
}
