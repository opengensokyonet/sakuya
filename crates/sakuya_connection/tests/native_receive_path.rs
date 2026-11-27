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
    structure::Share,
};
use sakuya_connection::{
    feedback::{FrameFeedback, SummaryFeedback},
    frame_source::FrameSourceKinds,
    part::ConnectionPart,
    send_strategy::SendIntentPart,
    start::PartStart,
    v1::input::driver::{ReceivePathExt, ReceivePathNeeds},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;

use std::{cell::RefCell, num::NonZeroUsize, time::Duration};

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms};
use fixtures::*;
use frunk_core::{hlist, hlist_pat};
use kasen_handshake::message::MessageLimits;
use nitori_driver::{
    capability::{Contribute, DispatchRun, PartContribution},
    driver::Driver,
    id::Numbered,
    need::{Pos, Ref, Requests, View, WakerOf},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use sakuya_connection::{
    clock::ConnectionChoices,
    dispatch::{DispatchFacts, FrameReceivers},
    error::ConnectionErrorOf,
    kind::{Connection, ConnectionPriority, ConnectionRequest, LinkPathStart, LogicalPath},
    part::{DriverPart, DriverPartsOf},
    role::LinkPathRole,
    share::{LinkPathIdentifierOf, SoleLogicalPath},
    v1::{
        self, Side,
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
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
    frame::{FrameRun, FrameType},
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

handshake_args!();

#[derive(Numbered)]
pub struct ReceiveWatchNumber;
impl Numbered for watch::Part {
    type Number = <ReceiveWatchNumber as Numbered>::Number;
}

thread_local! {
    static RECEIVED_FRAMES: RefCell<Vec<FrameType>> = const { RefCell::new(Vec::new()) };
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
type V1Part = DriverPart<v1::Part, ReceiveClient, Parts>;
type Contributions = HList![
    PartContribution<V1Part, FrameReceivers, RecordFrames>,
    PartContribution<V1Part, FrameFeedback, IgnoreFeedback>
];

pub(crate) struct ReceiveChoices;
nitori_driver::composition!(impl for ReceiveChoices: Root, DriverParts, TestClock, ConnectionPriority, Contributions);

impl PartStart<ReceiveClient, Parts> for watch::Part {}
impl<L> ConnectionPart<ReceiveClient, Parts, L> for watch::Part {
    type Args = ();
    type Shares = HList![Share<Path, HNil, HList![RunReceivePath]>];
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

pub(crate) struct RecordFrames;
impl Contribute<FrameReceivers> for RecordFrames {
    type Needs = HNil;
    type Piece<'t> = Self;

    fn assemble<'t, I: Pos>(_: View<'t, HNil, I>) -> Self::Piece<'t> {
        Self
    }
}

type Facts = DispatchFacts<Duration, LinkPathIdentifierOf<ReceiveClient, Parts>>;
impl
    DispatchRun<
        FrameReceivers,
        FrameRun<Bytes>,
        (&Facts, bool),
        Result<(), ConnectionErrorOf<Parts>>,
    > for RecordFrames
{
    fn dispatch_run(
        &mut self,
        run: FrameRun<Bytes>,
        (packet, closing): (&Facts, bool),
    ) -> Result<(), ConnectionErrorOf<Parts>> {
        assert_eq!(packet.level(), EncryptionLevel::Initial);
        assert_eq!(*packet.destination(), cid(&CLIENT_CID));
        assert!(!closing);
        RECEIVED_FRAMES.with_borrow_mut(|frames| frames.push(run.frame_type()));
        Ok(())
    }
}

pub(crate) struct IgnoreFeedback;
impl Contribute<FrameFeedback> for IgnoreFeedback {
    type Needs = HNil;
    type Piece<'t> = Self;

    fn assemble<'t, I: Pos>(_: View<'t, HNil, I>) -> Self::Piece<'t> {
        Self
    }
}

type Summary =
    <<v1::Part as SendIntentPart>::FrameSources as FrameSourceKinds>::Summaries<Duration>;
impl DispatchRun<FrameFeedback, SummaryFeedback<'_, Summary>, (Duration, PacketNumberSpaceKind), ()>
    for IgnoreFeedback
{
    fn dispatch_run(
        &mut self,
        _: SummaryFeedback<'_, Summary>,
        _: (Duration, PacketNumberSpaceKind),
    ) {
    }
}

#[test]
fn the_receive_call_records_the_routed_initial_once() {
    common::reset_links();
    advance_to(ms(0));
    RECEIVED_FRAMES.with_borrow_mut(Vec::clear);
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

    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    let wire = initial_packet(&link, Role::Server, false)
        .into_parts()
        .0
        .into_bytes()
        .freeze();
    assert_eq!(wire.len(), MIN_DATAGRAM_SIZE);
    routing.deliver(wire.clone(), link.id());
    assert!(outer.poll(&mut driver).is_pending());
    RECEIVED_FRAMES
        .with_borrow(|frames| assert_eq!(frames, &[FrameType::Ping, FrameType::Padding]));

    type Timers = TimerTable<TestClock, ConnectionPriority>;
    type Idle = IdleTimeout<Duration>;
    let idle = |driver: &mut Driver<ReceiveChoices>| {
        driver
            .operate::<Root, HList![Ref<Timers>, WakerOf<Idle>], _, _, _>(
                &root,
                |hlist_pat![timers, waker]| timers.get(&waker),
            )
            .unwrap()
            .unwrap()
    };
    assert_eq!(idle(&mut driver), Some(ms(30_000)));
    advance_to(ms(5));
    routing.deliver(wire, link.id());
    assert!(outer.poll(&mut driver).is_pending());
    RECEIVED_FRAMES
        .with_borrow(|frames| assert_eq!(frames, &[FrameType::Ping, FrameType::Padding]));
    assert_eq!(idle(&mut driver), Some(ms(30_000)));
}
