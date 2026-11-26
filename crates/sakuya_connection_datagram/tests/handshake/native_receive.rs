//! Deliver a wire DATAGRAM through the native frame receiver and locked queues.

use core::{
    marker::PhantomData,
    task::{Context, Waker},
};

use datagram::{
    DatagramQueues, DatagramQueuesOf,
    driver::{
        BoundDatagramQueues, DatagramQueueBinding, DatagramQueueContribution, DriverDatagramQueues,
        ReceiveDatagram, infer_datagram_receiver, infer_queue_binding,
    },
};
use frunk_core::{
    coproduct::Coproduct,
    hlist,
    hlist::Selector,
    hlist_pat,
    indices::{Here, There},
};
use nitori_driver::{
    capability::{Contribute, Contributed, DispatchRun, DispatchSum, PartContribution},
    driver::Driver,
    need::{Mut, Pos, Requests, View},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    dispatch::{DispatchFacts, FrameReceivers, ReceivedProtection},
    error::ConnectionErrorOf,
    kind::{Connection, ConnectionPriority, ConnectionRequest, Established, LogicalPath},
    part::{DriverPart, DriverPartsOf, ProtocolContributions},
    share::{LinkPathIdentifierOf, SoleLogicalPath},
    v1::{CloseCauseOf, parameters::LocalTransportParameters, send::SendTypes},
};
use sakuya_wire::parts::PartsError;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::frame::{FrameRun, set::Frames};

use super::*;

type ProtocolParts = HList![v1::Part, datagram::Part];
type Root = Connection<ServerChoices, ProtocolParts>;
type Path = LogicalPath<ServerChoices, ProtocolParts>;
type Layer = Established<ServerChoices, ProtocolParts>;
type DriverParts = DriverPartsOf<ServerChoices, ProtocolParts, NativeChoices>;
type Queues = DriverDatagramQueues<DatagramQueuesOf<ServerChoices, ProtocolParts>>;
type Cause = CloseCauseOf<ServerChoices, ProtocolParts>;
type QueueTypes = SendTypes<ServerChoices, ProtocolParts>;
type Packet = DispatchFacts<Duration, LinkPathIdentifierOf<ServerChoices, ProtocolParts>>;
type ReceiveError = ConnectionErrorOf<ProtocolParts>;
type Binding = impl BoundDatagramQueues<ServerChoices, ProtocolParts>;

#[define_opaque(Binding)]
fn queue_binding() -> Binding {
    infer_queue_binding::<ServerChoices, ProtocolParts, _, _, _>()
}

type DatagramPart = DriverPart<datagram::Part, ServerChoices, ProtocolParts>;
type Receiver = ReceiveDatagram<ServerChoices, ProtocolParts, There<Here>>;
const _: Receiver = infer_datagram_receiver::<ServerChoices, ProtocolParts, _>();

type Contributions = HList![
    PartContribution<DatagramPart, DatagramQueueBinding, DatagramQueueContribution<Binding>>,
    PartContribution<DatagramPart, FrameReceivers, Receiver>,
    PartContribution<DriverPart<v1::Part, ServerChoices, ProtocolParts>, FrameReceivers, UnusedV1>,
];
struct NativeChoices;
nitori_driver::composition!(
    impl for NativeChoices: Root, DriverParts, TestClock, ConnectionPriority, Contributions
);

struct UnusedV1;

impl Contribute<FrameReceivers> for UnusedV1 {
    type Needs = HNil;
    type Piece<'t> = Self;

    fn assemble<'t, I: Pos>(_: View<'t, HNil, I>) -> Self::Piece<'t> {
        Self
    }
}

impl DispatchRun<FrameReceivers, FrameRun<Bytes>, (&Packet, bool), Result<(), ReceiveError>>
    for UnusedV1
{
    fn dispatch_run(&mut self, _: FrameRun<Bytes>, _: (&Packet, bool)) -> Result<(), ReceiveError> {
        unreachable!("the test supplies only DATAGRAM frames")
    }
}

#[test]
fn the_native_datagram_receiver_checks_announced_size_and_delivers_from_a_logical_path() {
    let _: fn() -> Binding = queue_binding;
    let (start, v1) = server_driver_args!(ProtocolParts).into_driver_inputs();
    let mut driver = Driver::<NativeChoices>::new(
        TestClock,
        hlist![start, ()],
        hlist![v1, datagram_args(), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    let request = |driver: &mut Driver<NativeChoices>, request| {
        driver
            .operate::<Root, HList![Requests<NodeRequest<Root, Root>>], _, _, _>(
                &root,
                |hlist_pat![requests]| requests.push(NodeRequest::new(root.clone(), request)),
            )
            .unwrap()
            .unwrap();
    };

    request(
        &mut driver,
        ConnectionRequest::AddLogicalPath(SoleLogicalPath),
    );
    let packet = Packet::new(
        ReceivedProtection::OneRtt { key_generation: 0 },
        cid(&SERVER_CID),
        ms(0),
        link(),
    );
    let dispatch = |driver: &mut Driver<NativeChoices>, bytes: Bytes, closing: bool| {
        driver
            .operate::<Path, HList![Contributed<FrameReceivers, NativeChoices>], _, _, _>(
                &path,
                |hlist_pat![receivers]| {
                    let mut receivers =
                        <_ as ProtocolContributions<ProtocolParts>>::into_protocol(receivers);
                    let mut frames = Frames::new(bytes, PhantomData::<ProtocolParts>);
                    let frame = frames
                        .next()
                        .expect("one encoded frame")
                        .expect("legal encoding");
                    assert!(frames.next().is_none());
                    receivers.dispatch_sum(frame, (&packet, closing))
                },
            )
            .unwrap()
            .expect("the logical path was added")
    };

    let encoded = Bytes::from_static(b"\x31\x04data");
    assert!(matches!(
        dispatch(&mut driver, encoded.clone(), false),
        Err(PartsError(Coproduct::Inr(Coproduct::Inl(
            datagram::ConnectionError::NotAnnounced { has_length: true }
        ))))
    ));

    let limit = MaxDatagramFrameSize::new(VarInt::from_u32(8));
    type Local = LocalTransportParameters<datagram::Part>;
    driver
        .operate::<Root, HList![Mut<Local>], _, _, _>(&root, |hlist_pat![local]| {
            let announced = local.send_with(|configured| {
                let mut sent = *configured;
                *Selector::<Option<MaxDatagramFrameSize>, _>::get_mut(&mut sent) = Some(limit);
                sent
            });
            assert!(announced.is_some());
        })
        .unwrap()
        .unwrap();
    dispatch(&mut driver, encoded.clone(), true).unwrap();
    request(&mut driver, ConnectionRequest::AddEstablished);
    dispatch(&mut driver, encoded, false).unwrap();

    // The eight payload bytes plus the type and length exceed the limit.
    assert!(matches!(
        dispatch(&mut driver, Bytes::from_static(b"\x31\x0812345678"), false),
        Err(PartsError(Coproduct::Inr(Coproduct::Inl(
            datagram::ConnectionError::FrameTooLarge {
                has_length: true,
                frame_len: 10,
                limit: observed,
            }
        )))) if observed == limit
    ));

    driver
        .operate::<Layer, HList![Mut<Queues>], _, _, _>(&layer, |hlist_pat![queues]| {
            let mut cx = Context::from_waker(Waker::noop());
            let received =
                DatagramQueues::<Cause, QueueTypes>::poll_receive(&mut queues.0, &mut cx);
            let Poll::Ready(Ok(received)) = received else {
                panic!("the legal DATAGRAM was not delivered: {received:?}");
            };
            assert_eq!(received.into_bytes(), Bytes::from_static(b"data"));
            assert!(
                DatagramQueues::<Cause, QueueTypes>::poll_receive(&mut queues.0, &mut cx)
                    .is_pending()
            );
        })
        .unwrap()
        .expect("the established layer was added");
}
