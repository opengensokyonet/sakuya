//! Exercise DATAGRAM queues through an actual Established node.
use std::{
    future::poll_fn,
    task::{Context, Waker},
};

use datagram::DatagramQueues;
use nitori_driver::{
    driver::{Driver, ViewField},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    kind::{Connection, ConnectionPriority, ConnectionRequest, Established},
    v1::{
        CloseCauseOf,
        advancing::phases::{ParameterInputs, ResumptionInputs},
        parameters::PeerTransportParameters,
        send::SendTypes,
    },
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{Lookup, list};
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::transport_parameters::TransportParameterSlots;

use super::native_feedback::{
    HandshakeParameters, NativeFeedback as NativeChoices, NativeQueues, UpdatePeerParameters,
};
use super::*;

type ProtocolParts = List![v1::Part, datagram::Part];
type Root = Connection<ServerChoices, ProtocolParts>;
type Layer = Established<ServerChoices, ProtocolParts>;
type Slots = TransportParameterSlots<ProtocolParts>;
type Cause = CloseCauseOf<ServerChoices, ProtocolParts>;
type QueueTypes = SendTypes<ServerChoices, ProtocolParts>;

fn slots_with_datagram_limit(size: u32) -> Slots {
    let mut slots = Slots::default();
    *Lookup::<Option<MaxDatagramFrameSize>, _>::get_mut(&mut slots) =
        Some(MaxDatagramFrameSize::new(VarInt::from_u32(size)));
    slots
}

#[test]
fn the_native_datagram_queues_follow_peer_parameters_and_layer_rebuild() {
    let (start, v1) = server_driver_args!(ProtocolParts).into_driver_inputs();
    let mut driver = Driver::<NativeChoices>::new(
        TestClock,
        list![start, ()],
        list![v1, datagram_args(), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    let request_layer = |driver: &mut Driver<NativeChoices>, request| {
        driver
            .operate(&root, |view| {
                view.requests.push(NodeRequest::new(root.clone(), request))
            })
            .unwrap()
            .unwrap();
    };
    let peer_limit = |driver: &mut Driver<NativeChoices>| {
        driver
            .operate(&layer, |view| {
                let queues = ViewField::<NativeQueues>::into_field(view);
                DatagramQueues::<Cause, QueueTypes>::limits(&queues.0).peer
            })
            .unwrap()
    };

    driver
        .run_scoped::<Root, UpdatePeerParameters, _>(&root, |steps| {
            let (_, notify) = steps.next(|parameters| {
                let _ = parameters.remember(slots_with_datagram_limit(100));
            });
            notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .expect("peer reactions run");

    assert_eq!(peer_limit(&mut driver), None);
    request_layer(&mut driver, ConnectionRequest::AddEstablished);
    assert_eq!(peer_limit(&mut driver), Some(97));

    driver
        .operate(&root, |view| {
            let parameters = ViewField::<PeerTransportParameters<Slots>>::into_field(view);
            assert!(
                parameters
                    .receive(slots_with_datagram_limit(1200))
                    .is_none()
            );
        })
        .unwrap()
        .unwrap();
    assert_eq!(peer_limit(&mut driver), Some(97));

    driver
        .run_scoped::<Root, UpdatePeerParameters, _>(&root, |steps| {
            let (_, notify) = steps.next(|parameters| {
                assert!(parameters.settle_received().is_some());
            });
            notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .expect("peer reactions run");
    assert_eq!(peer_limit(&mut driver), Some(1197));

    let receiver = Outer::new();
    let mut wait = poll_fn(|cx| {
        driver
            .operate(&layer, |view| {
                let queues = ViewField::<NativeQueues>::into_field(view);
                DatagramQueues::<Cause, QueueTypes>::poll_receive(&mut queues.0, cx)
            })
            .unwrap()
            .expect("the original queues exist")
    });
    assert!(receiver.poll(&mut wait).is_pending());

    request_layer(&mut driver, ConnectionRequest::RebuildEstablished);
    assert!(
        receiver.wakes() > 0,
        "the old queue woke its waiting receiver"
    );
    assert_eq!(peer_limit(&mut driver), Some(1197));
    let fresh = driver
        .operate(&layer, |view| {
            let queues = ViewField::<NativeQueues>::into_field(view);
            DatagramQueues::<Cause, QueueTypes>::poll_receive(
                &mut queues.0,
                &mut Context::from_waker(Waker::noop()),
            )
        })
        .unwrap()
        .expect("the replacement queues exist");
    assert!(fresh.is_pending());
}

#[test]
fn the_native_driver_writes_each_parts_local_parameters_once() {
    use sakuya_wire_v1::transport_parameters::integer::InitialMaxData;

    let (start, v1) = server_driver_args!(ProtocolParts).into_driver_inputs();
    let mut datagram = datagram_args();
    let maximum = MaxDatagramFrameSize::new(VarInt::from_u32(4096));
    datagram.transport_parameters = list![Some(maximum)];
    let mut driver = Driver::<NativeChoices>::new(
        TestClock,
        list![start, ()],
        list![v1, datagram, ()],
        ConnectionPriority::Normal,
    );

    let write = |driver: &mut Driver<NativeChoices>| {
        driver
            .run_scoped::<Root, HandshakeParameters, _>(&KeyAddress::here(), |mut batch| {
                let first = batch.write_parameters();
                (first.slots, first.published)
            })
            .unwrap()
            .expect("the root exists")
    };

    let (first, sent) = write(&mut driver);
    assert!(sent);
    assert_eq!(
        *Lookup::<Option<MaxDatagramFrameSize>, _>::get(&first),
        Some(maximum)
    );
    assert_eq!(
        *Lookup::<Option<InitialMaxData>, _>::get(&first),
        Some(InitialMaxData::new(VarInt::from_u32(65_536)))
    );
    let (again, sent) = write(&mut driver);
    assert_eq!(again, first);
    assert!(!sent);
}

#[test]
fn the_formal_datagram_handshake_writes_its_local_limit() {
    let (start, v1) = server_driver_args!(ProtocolParts; first_flight via super::client_connection)
        .into_driver_inputs();
    let maximum = MaxDatagramFrameSize::new(VarInt::from_u32(4096));
    let mut datagram = datagram_args();
    datagram.transport_parameters = list![Some(maximum)];
    let mut driver = Driver::<NativeChoices>::new(
        TestClock,
        list![start, ()],
        list![v1, datagram, ()],
        ConnectionPriority::Normal,
    );
    super::assert_datagram_handshake_limit!(driver, Root, ProtocolParts, maximum);
}

#[test]
fn the_native_server_rejects_early_data_if_its_datagram_limit_fell() {
    use sakuya_connection::v1::parameters::ResumingParameters;
    use sakuya_wire_v1::transport_parameters::{
        TransportParameters, codec::write_transport_parameters,
    };

    let configured = MaxDatagramFrameSize::new(VarInt::from_u32(1200));
    for (remembered_limit, expected) in [(1000, true), (1400, false)] {
        let mut parameters = TransportParameters::<Bytes, ProtocolParts>::new();
        parameters.known = slots_with_datagram_limit(remembered_limit);
        let mut encoded = Vec::new();
        write_transport_parameters(&mut encoded, parameters, Role::Server).unwrap();
        let remembered = Bytes::from(encoded);

        let (start, v1) = server_driver_args!(ProtocolParts).into_driver_inputs();
        let mut datagram = datagram_args();
        datagram.transport_parameters = list![Some(configured)];
        let mut driver = Driver::<NativeChoices>::new(
            TestClock,
            list![start, ()],
            list![v1, datagram, ()],
            ConnectionPriority::Normal,
        );

        let accepted = driver
            .run_scoped::<Root, HandshakeParameters, _>(&KeyAddress::here(), |mut batch| {
                let mut resuming = ResumingParameters::new(&remembered, None);
                batch.resume_parameters(&mut resuming);
                resuming.accepted()
            })
            .unwrap()
            .expect("the root exists");
        assert_eq!(accepted, expected, "remembered limit {remembered_limit}");
    }
}
