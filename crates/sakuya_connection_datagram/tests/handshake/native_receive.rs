//! Deliver a wire DATAGRAM through the native frame receiver and locked queues.

use std::time::Duration;

use core::{marker::PhantomData, task::Waker};

use datagram::{
    DatagramQueues,
    driver::{infer_datagram_receiver, test_queue_constructions},
};
use nitori_driver::{
    capability::ContributionOf,
    driver::{Driver, ViewField},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    dispatch::{DispatchFacts, FrameReceivers, ReceivedProtection},
    kind::{Connection, ConnectionPriority, ConnectionRequest, Established, LogicalPath},
    share::{LinkPathIdentifierOf, SoleLogicalPath},
    v1::{CloseCauseOf, parameters::LocalTransportParameters, send::SendTypes},
};
use sakuya_wire::parts::{In, Lookup, PartsError, Sum2};
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::frame::set::Frames;

use super::native_feedback::{
    DatagramOwner, NativeFeedback as NativeChoices, NativeQueues, PublisherComponent,
    ReceiveFrameDispatch,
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
const _: ContributionOf<DatagramOwner, FrameReceivers, NativeChoices> =
    infer_datagram_receiver::<ServerChoices, ProtocolParts, In<1>>();

#[test]
fn the_native_datagram_receiver_checks_announced_size_and_delivers_from_a_logical_path() {
    let before = test_queue_constructions();
    let (start, v1) = empty_server_args!(ProtocolParts).into_driver_inputs();
    let sakuya_connection::kind::BeforeInitialPath {
        mut driver,
        initial,
    } = sakuya_connection::kind::driver_before_initial_path::<NativeChoices, _, _>(
        TestClock,
        list![start, ()],
        list![v1, datagram_args(), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let path = Path::at(SoleLogicalPath);
    let layer = Layer::at();
    let request = |driver: &mut Driver<NativeChoices>, request| {
        driver
            .operate(&root, |view| {
                view.requests.push(NodeRequest::new(root.clone(), request))
            })
            .unwrap()
            .unwrap();
    };

    request(&mut driver, initial.path.request(SoleLogicalPath));
    let packet = Packet::new(
        ReceivedProtection::OneRtt { key_generation: 0 },
        cid(&SERVER_CID),
        ms(0),
        link(),
    );
    let early = Packet::new(ReceivedProtection::ZeroRtt, cid(&SERVER_CID), ms(0), link());
    let dispatch =
        |driver: &mut Driver<NativeChoices>, packet: &Packet, bytes: &[u8], closing: bool| {
            driver
                .run_scoped::<Path, ReceiveFrameDispatch, _>(&path, |mut receivers| {
                    let mut frames = Frames::new(bytes, PhantomData::<ProtocolParts>);
                    let frame = frames
                        .next()
                        .expect("one encoded frame")
                        .expect("legal encoding");
                    assert!(frames.next().is_none());
                    receivers.dispatch(frame, (packet, closing))
                })
                .unwrap()
                .expect("the logical path was added")
        };

    let encoded = b"\x31\x04data";
    assert!(matches!(
        dispatch(&mut driver, &packet, encoded, false),
        Err(PartsError(Sum2::V1(
            datagram::ConnectionError::NotAnnounced { has_length: true }
        )))
    ));

    let limit = MaxDatagramFrameSize::new(VarInt::from_u32(8));
    let open = sakuya_connection::kind::Open::<ServerChoices, ProtocolParts>::at();
    driver
        .operate(&open, |view| {
            let local =
                ViewField::<LocalTransportParameters<sakuya_connection_datagram::Part>>::into_field(
                    view,
                );
            let announced = local.send_with(|configured| {
                let mut sent = *configured;
                *Lookup::<Option<MaxDatagramFrameSize>, _>::get_mut(&mut sent) = Some(limit);
                sent
            });
            assert!(announced.is_some());
        })
        .unwrap()
        .unwrap();
    dispatch(&mut driver, &packet, encoded, true).unwrap();
    request(&mut driver, ConnectionRequest::test_add_established());

    // The eight payload bytes plus the type and length exceed the limit.
    assert!(matches!(
        dispatch(&mut driver, &packet, b"\x31\x0812345678", false),
        Err(PartsError(Sum2::V1(
            datagram::ConnectionError::FrameTooLarge {
                has_length: true,
                frame_len: 10,
                limit: observed,
            }
        ))) if observed == limit
    ));

    assert_eq!(test_queue_constructions(), before);
    dispatch(&mut driver, &early, encoded, false).unwrap();
    assert_eq!(test_queue_constructions(), before + 1);
    dispatch(&mut driver, &packet, encoded, false).unwrap();
    assert_eq!(test_queue_constructions(), before + 1);

    driver
        .operate(&layer, |view| {
            let queues = ViewField::<NativeQueues>::into_field(view).test_queues_mut();
            for early in [true, false] {
                let received = DatagramQueues::<Cause, QueueTypes>::poll_receive(
                    queues,
                    &mut None,
                    Waker::noop(),
                );
                let Poll::Ready(Ok(received)) = received else {
                    panic!("the legal DATAGRAM was not delivered: {received:?}");
                };
                assert_eq!(received.metadata.received_zero_rtt(), early);
                assert_eq!(received.value, Bytes::from_static(b"data"));
            }
            assert!(
                DatagramQueues::<Cause, QueueTypes>::poll_receive(queues, &mut None, Waker::noop())
                    .is_pending()
            );
        })
        .unwrap()
        .expect("the established layer was added");
}
