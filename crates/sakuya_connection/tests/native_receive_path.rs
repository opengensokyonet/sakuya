//! Receive a routed, protected datagram through the whole native path call.

#![cfg(feature = "test-util")]
#![recursion_limit = "1024"]
#![feature(impl_trait_in_assoc_type, yield_expr)]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the test uses an in-memory routing domain on one thread"
)]

mod common;
#[macro_use]
#[allow(
    unused_macros,
    reason = "only a subset of the shared handshake fixtures is needed"
)]
#[path = "common/handshake.rs"]
mod fixtures;
#[path = "common/protected_initial.rs"]
mod protected_initial;

use frunk_core::indices::Here;
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind},
    react::ReactsTo,
    structure::Share,
};
use sakuya_connection::{
    part::ConnectionPart,
    start::PartStart,
    v1::input::driver::{ReceivePathExt, ReceivePathNeeds},
};

use std::{num::NonZeroUsize, time::Duration};

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, events, ms};
use fixtures::*;
use frunk_core::{hlist, hlist_pat};
use kasen_handshake::message::MessageLimits;
use nitori_driver::{
    driver::Driver,
    id::Numbered,
    need::{Ref, Requests, WakerOf},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use sakuya_connection::{
    clock::ConnectionChoices,
    kind::{Connection, ConnectionPriority, ConnectionRequest, LinkPathStart, LogicalPath},
    part::DriverPartsOf,
    role::LinkPathRole,
    share::SoleLogicalPath,
    v1::{
        self, CloseCauseOf, Side,
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
        close::CloseReasonRecord,
        close_request::CloseRequestCell,
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        idle::IdleTimeout,
        input::InitialPathReceiver,
        link::LinkFacts,
        retry::ContinueOnRetry,
    },
};
use sakuya_link::{Link, MIN_DATAGRAM_SIZE};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{HList, HNil};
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

#[derive(Numbered)]
pub struct ReceiveWatchNumber;
impl Numbered for watch::Part {
    type Number = <ReceiveWatchNumber as Numbered>::Number;
}

choices!(
    ReceiveClient,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents
);

type Parts = HList![v1::Part, watch::Part];
type Root = Connection<ReceiveClient, Parts>;
type Path = LogicalPath<ReceiveClient, Parts>;
type DriverParts = DriverPartsOf<ReceiveClient, Parts, ReceiveChoices>;

pub(crate) struct ReceiveChoices;
nitori_driver::composition!(impl for ReceiveChoices: Root, DriverParts, TestClock, ConnectionPriority);

impl PartStart<ReceiveClient, Parts> for watch::Part {}
impl<L> ConnectionPart<ReceiveClient, Parts, L> for watch::Part {
    type Args = ();
    type Shares = HList![
        Share<Path, HNil, HList![RunReceivePath]>,
        Share<Root, HNil, HNil, HList![
            ReactsTo<v1::component_events::HandshakeConfirmed, one_rtt::ObserveConfirmation>,
            ReactsTo<v1::component_events::CloseReasonWritten, one_rtt::ObserveCloseBeforeStream>,
        ]>,
    ];
}

#[call]
pub(crate) async fn run_receive_path<W>(host: &mut impl LentAccess<Family = W>)
where
    W: CallFamily<Q = ReceiveChoices, K = Path, C = RunReceivePath>,
{
    host.receive_path::<Here, Here, _>().await;
}

impl CallKind<ReceiveChoices, Path> for RunReceivePath {
    type Needs = ReceivePathNeeds<ReceiveClient, Parts, ReceiveChoices>;
    type Op = Self;

    fn start(_: &mut ()) -> Self {
        Self::new()
    }
}

fn receiving_connection() -> (Driver<ReceiveChoices>, Routing, TestLink) {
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
        hlist![start, ()],
        hlist![args, (), ()],
        ConnectionPriority::Normal,
    );
    let link = TestLink(link());
    let root = KeyAddress::<Root, Root>::here();
    driver
        .operate::<Root, Requests<NodeRequest<Root, Root>>, _, _, _>(&root, |requests| {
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
                        link: Some(link.clone()),
                        role: LinkPathRole::Active,
                        peer_switched_local_id: false,
                    },
                },
            ));
        })
        .unwrap()
        .unwrap();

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

    type Timers = TimerTable<TestClock, ConnectionPriority>;
    type Idle = IdleTimeout<Duration>;
    type CloseRecord = CloseReasonRecord<CloseCauseOf<ReceiveClient, Parts>>;
    let idle = |driver: &mut Driver<ReceiveChoices>| {
        driver
            .operate::<Root, HList![Ref<Timers>, WakerOf<Idle>, Ref<CloseRecord>], _, _, _>(
                &root,
                |hlist_pat![timers, waker, close]| {
                    assert!(!close.is_written());
                    timers.get(&waker)
                },
            )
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
