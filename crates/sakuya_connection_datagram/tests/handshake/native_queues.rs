//! Exercise DATAGRAM queues through an actual Established node.
use std::{future::poll_fn, task::Waker};

use datagram::{DatagramQueues, driver::test_queue_constructions};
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
    HandshakeAccessPlan, NativeFeedback as NativeChoices, NativeQueues, UpdatePeerParameters,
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
    let before = test_queue_constructions();
    let (start, v1) = empty_server_args!(ProtocolParts).into_driver_inputs();
    let mut driver = sakuya_connection::kind::driver_with_phases::<NativeChoices, _, _>(
        TestClock,
        list![start, ()],
        list![v1, datagram_args(), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let layer = Layer::at();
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
                queues.limits::<Cause, QueueTypes>().unwrap().unwrap().peer
            })
            .unwrap()
    };

    let open = sakuya_connection::kind::Open::<ServerChoices, ProtocolParts>::at();
    driver
        .run_scoped::<_, UpdatePeerParameters, _>(&open, |steps| {
            let (_, notify) = steps.next(|parameters| {
                let _ = parameters.remember(slots_with_datagram_limit(100));
            });
            notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .expect("peer reactions run");

    assert_eq!(peer_limit(&mut driver), None);
    request_layer(&mut driver, ConnectionRequest::test_add_established());
    assert_eq!(peer_limit(&mut driver), Some(97));

    driver
        .operate(&open, |view| {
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
        .run_scoped::<_, UpdatePeerParameters, _>(&open, |steps| {
            let (_, notify) = steps.next(|parameters| {
                assert!(parameters.settle_received().is_some());
            });
            notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .expect("peer reactions run");
    assert_eq!(peer_limit(&mut driver), Some(1197));

    assert_eq!(test_queue_constructions(), before);
    let receiver = Outer::new();
    let mut registration = None;
    let mut wait = poll_fn(|cx| {
        let earlier = registration.take();
        let task = sakuya_connection_datagram::application::prepare_datagram_waker(cx.waker());
        let polled = driver
            .operate(&layer, |view| {
                let queues = ViewField::<NativeQueues>::into_field(view);
                DatagramQueues::<Cause, QueueTypes>::poll_receive(
                    queues.test_queues_mut(),
                    &mut registration,
                    &task,
                )
            })
            .unwrap()
            .expect("the original queues exist");
        drop(earlier);
        polled
    });
    assert!(receiver.poll(&mut wait).is_pending());
    assert!(receiver.poll(&mut wait).is_pending());
    assert_eq!(test_queue_constructions(), before + 1);
    assert_eq!(peer_limit(&mut driver), Some(1197));

    request_layer(&mut driver, ConnectionRequest::test_rebuild_established());
    assert!(
        receiver.wakes() > 0,
        "the old queue woke its waiting receiver"
    );
    assert_eq!(peer_limit(&mut driver), Some(1197));
    assert_eq!(test_queue_constructions(), before + 1);
    let fresh = driver
        .operate(&layer, |view| {
            let queues = ViewField::<NativeQueues>::into_field(view);
            DatagramQueues::<Cause, QueueTypes>::poll_receive(
                queues.test_queues_mut(),
                &mut None,
                Waker::noop(),
            )
        })
        .unwrap()
        .expect("the replacement queues exist");
    assert!(fresh.is_pending());
    assert_eq!(test_queue_constructions(), before + 2);
}

#[test]
fn the_native_driver_writes_each_parts_local_parameters_once() {
    use sakuya_wire_v1::transport_parameters::integer::InitialMaxData;

    let (start, v1) = empty_server_args!(ProtocolParts).into_driver_inputs();
    let mut datagram = datagram_args();
    let maximum = MaxDatagramFrameSize::new(VarInt::from_u32(4096));
    datagram.transport_parameters = list![Some(maximum)];
    let mut driver = sakuya_connection::kind::driver_with_phases::<NativeChoices, _, _>(
        TestClock,
        list![start, ()],
        list![v1, datagram, ()],
        ConnectionPriority::Normal,
    );

    let write = |driver: &mut Driver<NativeChoices>| {
        driver
            .run_scoped::<_, HandshakeAccessPlan, _>(
                &sakuya_connection::kind::Open::<ServerChoices, ProtocolParts>::at(),
                |mut batch| {
                    let first = batch.write_parameters();
                    (first.slots, first.published)
                },
            )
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
    let maximum = MaxDatagramFrameSize::new(VarInt::from_u32(4096));
    let mut datagram = datagram_args();
    datagram.transport_parameters = list![Some(maximum)];
    let server_link = link();
    let started = new_server(
        preread_server_args(&server_link),
        datagram,
        TestLink(server_link),
    );
    let mut driver =
        sakuya_test_support::driving::Direct::new(started, server_configuration(&tls_clock()));
    super::assert_datagram_handshake_limit!(driver, ProtocolParts, maximum);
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

        let (start, v1) = empty_server_args!(ProtocolParts).into_driver_inputs();
        let mut datagram = datagram_args();
        datagram.transport_parameters = list![Some(configured)];
        let mut driver = sakuya_connection::kind::driver_with_phases::<NativeChoices, _, _>(
            TestClock,
            list![start, ()],
            list![v1, datagram, ()],
            ConnectionPriority::Normal,
        );

        let accepted = driver
            .run_scoped::<_, HandshakeAccessPlan, _>(
                &sakuya_connection::kind::Open::<ServerChoices, ProtocolParts>::at(),
                |mut batch| {
                    let mut resuming = ResumingParameters::new(&remembered, None);
                    batch.resume_parameters(&mut resuming);
                    resuming.accepted()
                },
            )
            .unwrap()
            .expect("the root exists");
        assert_eq!(accepted, expected, "remembered limit {remembered_limit}");
    }
}
