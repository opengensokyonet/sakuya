//! Receive a routed, protected datagram through the whole native path call.

#![cfg(feature = "test-util")]
#![recursion_limit = "1024"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the test uses an in-memory routing domain on one thread"
)]

use sakuya_test_support::common;
#[macro_use]
#[allow(
    unused_macros,
    reason = "only a subset of the shared handshake fixtures is needed"
)]
#[path = "common/handshake.rs"]
mod fixtures;
#[path = "common/protected_initial.rs"]
mod protected_initial;

use std::num::NonZeroUsize;

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, events, ms};
use fixtures::*;
use kasen_handshake::message::MessageLimits;
use nitori_driver::{
    driver::{Driver, ViewField},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::list;
use sakuya_connection::{
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, LinkPath, LinkPathRequest,
        LinkPathStart, LogicalPath, RecoveryStart,
    },
    role::LinkPathRole,
    share::SoleLogicalPath,
    v1::{
        self, Side,
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
        close_request::CloseRequestCell,
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        link::LinkFacts,
        retry::ContinueOnRetry,
    },
};
use sakuya_link::{Link, MIN_DATAGRAM_SIZE};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_test_support::connection_driver::{
    ClientChoices as ReceiveClient, ClientDriver as ReceiveChoices,
    receive::check_confirmation_state,
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    protected_packet::ProtectedPacket,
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

use protected_initial::initial_packet;

#[path = "native_receive_path/one_rtt.rs"]
mod one_rtt;

handshake_args!();

type Parts = sakuya_wire::parts::List![v1::Part];
type Root = Connection<ReceiveClient, Parts>;

fn receiving_connection() -> (Driver<ReceiveChoices>, Routing, TestLink) {
    check_confirmation_state();
    common::reset_links();
    advance_to(ms(0));
    events::reset();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
    let (start, args) = args::<ReceiveClient, Parts>(
        HandshakeStart::new(client_engine(&tls_clock(), 1), MessageLimits::default()),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let mut driver = Driver::<ReceiveChoices>::new(
        TestClock,
        list![start],
        list![args, (), ()],
        ConnectionPriority::Normal,
    );
    let link = TestLink(link());
    let root = KeyAddress::<Root, Root>::here();
    // The tests supply their own packets and install the 1-RTT keys directly.
    // The link path gets its recovery layer as a connection's first one does
    // (`start_initial_path`), so that a close has its period to wait.
    driver
        .operate(&root, |mut view| {
            let handshake_cancellation = ViewField::<
                v1::advancing::cancel_driver::HandshakeCancellation,
            >::field_mut(&mut view);
            handshake_cancellation.cancel()
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&root, |view| {
            let requests = view.requests;
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLogicalPath(SoleLogicalPath),
            ));
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path: SoleLogicalPath,
                    link: link.id().clone(),
                    start: LinkPathStart {
                        link: link.clone(),
                        role: LinkPathRole::Active,
                        peer_switched_local_id: false,
                    },
                },
            ));
        })
        .unwrap()
        .unwrap();
    let active = KeyAddress::<Root, Root>::below::<LogicalPath<ReceiveClient, Parts>, _, _>(
        SoleLogicalPath,
        KeyAddress::child::<LinkPath<ReceiveClient, Parts>, _>(link.id().clone()),
    );
    driver
        .operate(&active, |view| {
            view.requests.push(NodeRequest::new(
                active.clone(),
                LinkPathRequest::AddRecovery(RecoveryStart::default()),
            ));
        })
        .unwrap()
        .expect("the active link path was added");

    (driver, routing, link)
}

#[test]
fn the_receive_call_records_the_routed_initial_once() {
    let (mut driver, routing, link) = receiving_connection();
    let root = KeyAddress::<Root, Root>::here();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    let (packet, _) = initial_packet(&link, Role::Server, false).into_parts();
    let ProtectedPacket::Initial(header, bytes) = packet else {
        panic!("the fixture made an Initial packet");
    };
    assert_eq!(*header.dcid(), cid(&CLIENT_CID));
    let wire = bytes.freeze();
    assert_eq!(wire.len(), MIN_DATAGRAM_SIZE);

    let received = || {
        events::recorded(Role::Client)
            .into_iter()
            .filter(|event| matches!(event, events::Recorded::Received { .. }))
            .collect::<Vec<_>>()
    };
    let initial = [events::Recorded::Received {
        level: EncryptionLevel::Initial,
        number: 0,
        whole: true,
    }];
    routing.deliver(wire.clone(), link.id());
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(received(), initial);

    let idle = |driver: &mut Driver<ReceiveChoices>| {
        driver
            .operate(&root, |view| {
                let idle = ViewField::<v1::idle::IdleTimeout<std::time::Duration>>::waker(&view);
                let nitori_hetero::list_pat![timers, close] = view
                    .into_fields::<nitori_hetero::List![
                        nitori_driver_timer::TimerTable<TestClock, ConnectionPriority>,
                        v1::close::CloseReasonRecord<v1::CloseCauseOf<ReceiveClient, Parts>>,
                    ]>();
                assert!(!close.is_written());
                timers.get(&idle)
            })
            .unwrap()
            .unwrap()
    };
    assert_eq!(idle(&mut driver), Some(ms(30_000)));
    advance_to(ms(5));
    routing.deliver(wire, link.id());
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(received(), initial);
    assert_eq!(idle(&mut driver), Some(ms(30_000)));
}
