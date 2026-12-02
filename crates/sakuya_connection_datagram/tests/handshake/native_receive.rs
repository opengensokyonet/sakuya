//! Deliver a wire DATAGRAM through the native frame receiver and locked queues.

use core::{
    marker::PhantomData,
    task::{Context, Waker},
};

use datagram::{DatagramQueues, driver::infer_datagram_receiver};
use nitori_driver::{
    capability::ContributionOf, driver::Driver, request::NodeRequest, structure::KeyAddress,
};
use sakuya_connection::{
    dispatch::{DispatchFacts, FrameReceivers, ReceivedProtection},
    kind::{Connection, ConnectionPriority, ConnectionRequest, Established, LogicalPath},
    part::DriverPart,
    share::{LinkPathIdentifierOf, SoleLogicalPath},
    v1::{CloseCauseOf, send::SendTypes},
};
use sakuya_wire::parts::{In, Lookup, PartsError, Sum2};
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::frame::set::Frames;

use super::native_feedback::{
    Binding, LayerView, NativeFeedback as NativeChoices, PathView, ReceiveFrameDispatch, RootView,
    queue_binding,
};
use super::*;

#[path = "native_ack_datagram.rs"]
mod ack;

type ProtocolParts = List![v1::Part, datagram::Part];
type Root = Connection<ServerChoices, ProtocolParts>;
type Path = LogicalPath<ServerChoices, ProtocolParts>;
type Layer = Established<ServerChoices, ProtocolParts>;
type Cause = CloseCauseOf<ServerChoices, ProtocolParts>;
type QueueTypes = SendTypes<ServerChoices, ProtocolParts>;
type Packet = DispatchFacts<Duration, LinkPathIdentifierOf<ServerChoices, ProtocolParts>>;
const _: ContributionOf<
    DriverPart<datagram::Part, ServerChoices, ProtocolParts>,
    FrameReceivers,
    NativeChoices,
> = infer_datagram_receiver::<ServerChoices, ProtocolParts, In<1>>();

#[test]
fn the_native_datagram_receiver_checks_announced_size_and_delivers_from_a_logical_path() {
    let _: fn() -> Binding = queue_binding;
    let (start, v1) = server_driver_args!(ProtocolParts).into_driver_inputs();
    let mut driver = Driver::<NativeChoices>::new(
        TestClock,
        list![start, ()],
        list![v1, datagram_args(), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    let request = |driver: &mut Driver<NativeChoices>, request| {
        driver
            .operate(&root, |RootView { requests, .. }| {
                requests.push(NodeRequest::new(root.clone(), request))
            })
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
            .run_scoped::<Path, ReceiveFrameDispatch, _>(&path, |mut receivers| {
                let mut frames = Frames::new(bytes, PhantomData::<ProtocolParts>);
                let frame = frames
                    .next()
                    .expect("one encoded frame")
                    .expect("legal encoding");
                assert!(frames.next().is_none());
                <NativeChoices as v1::receive::dispatch_driver::ReceiveFramePlans<
                    ServerChoices,
                    ProtocolParts,
                >>::dispatch::<nitori_driver::need::EmptyPos>(
                    &mut receivers,
                    frame,
                    &packet,
                    closing,
                )
            })
            .unwrap()
            .expect("the logical path was added")
    };

    let encoded = Bytes::from_static(b"\x31\x04data");
    assert!(matches!(
        dispatch(&mut driver, encoded.clone(), false),
        Err(PartsError(Sum2::V1(
            datagram::ConnectionError::NotAnnounced { has_length: true }
        )))
    ));

    let limit = MaxDatagramFrameSize::new(VarInt::from_u32(8));
    driver
        .operate(
            &root,
            |RootView {
                 datagram_local_transport_parameters: local,
                 ..
             }| {
                let announced = local.send_with(|configured| {
                    let mut sent = *configured;
                    *Lookup::<Option<MaxDatagramFrameSize>, _>::get_mut(&mut sent) = Some(limit);
                    sent
                });
                assert!(announced.is_some());
            },
        )
        .unwrap()
        .unwrap();
    dispatch(&mut driver, encoded.clone(), true).unwrap();
    request(&mut driver, ConnectionRequest::AddEstablished);
    dispatch(&mut driver, encoded, false).unwrap();

    // The eight payload bytes plus the type and length exceed the limit.
    assert!(matches!(
        dispatch(&mut driver, Bytes::from_static(b"\x31\x0812345678"), false),
        Err(PartsError(Sum2::V1(
            datagram::ConnectionError::FrameTooLarge {
                has_length: true,
                frame_len: 10,
                limit: observed,
            }
        ))) if observed == limit
    ));

    driver
        .operate(
            &layer,
            |LayerView {
                 datagram_queues: queues,
                 ..
             }| {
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
            },
        )
        .unwrap()
        .expect("the established layer was added");
}
