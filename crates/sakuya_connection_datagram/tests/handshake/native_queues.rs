//! Exercise DATAGRAM queues through an actual Established node.
use std::{
    future::poll_fn,
    task::{Context, Waker},
};

use datagram::{
    DatagramQueues, DatagramQueuesOf,
    driver::{
        BoundDatagramQueues, DatagramQueueBinding, DatagramQueueContribution, DriverDatagramQueues,
        infer_queue_binding,
    },
};
use frunk_core::{hlist, hlist::Selector, hlist_pat};
use nitori_driver::{
    capability::PartContribution,
    driver::Driver,
    need::{Cap, Mut, Plus, Ref, Requests},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    kind::{Connection, ConnectionPriority, ConnectionRequest, Established},
    part::{DriverPart, DriverPartsOf},
    v1::{
        CloseCauseOf, component_events::PeerTransportParametersKnown,
        parameters::PeerTransportParameters, send::SendTypes,
    },
};
use sakuya_var_int::VarInt;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::transport_parameters::TransportParameterSlots;

use super::*;

type ProtocolParts = HList![v1::Part, datagram::Part];
type Root = Connection<ServerChoices, ProtocolParts>;
type Layer = Established<ServerChoices, ProtocolParts>;
type DriverParts = DriverPartsOf<ServerChoices, ProtocolParts, NativeChoices>;
type Slots = TransportParameterSlots<ProtocolParts>;
type Parameters = PeerTransportParameters<Slots>;
type Queues = DriverDatagramQueues<DatagramQueuesOf<ServerChoices, ProtocolParts>>;
type Cause = CloseCauseOf<ServerChoices, ProtocolParts>;
type QueueTypes = SendTypes<ServerChoices, ProtocolParts>;
type Binding = impl BoundDatagramQueues<ServerChoices, ProtocolParts>;

#[define_opaque(Binding)]
fn queue_binding() -> Binding {
    infer_queue_binding::<ServerChoices, ProtocolParts, _, _, _>()
}

type Contributions = HList![
    PartContribution<
        DriverPart<datagram::Part, ServerChoices, ProtocolParts>,
        DatagramQueueBinding,
        DatagramQueueContribution<Binding>,
    >
];

struct NativeChoices;
nitori_driver::composition!(
    impl for NativeChoices: Root, DriverParts, TestClock, ConnectionPriority, Contributions
);

fn slots_with_datagram_limit(size: u32) -> Slots {
    let mut slots = Slots::default();
    *Selector::<Option<MaxDatagramFrameSize>, _>::get_mut(&mut slots) =
        Some(MaxDatagramFrameSize::new(VarInt::from_u32(size)));
    slots
}

#[test]
fn the_native_datagram_queues_follow_peer_parameters_and_layer_rebuild() {
    let _: fn() -> Binding = queue_binding;
    let (start, v1) = server_driver_args!(ProtocolParts).into_driver_inputs();
    let mut driver = Driver::<NativeChoices>::new(
        TestClock,
        hlist![start, ()],
        hlist![v1, datagram_args(), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    let request_layer = |driver: &mut Driver<NativeChoices>, request| {
        driver
            .operate::<Root, HList![Requests<NodeRequest<Root, Root>>], _, _, _>(
                &root,
                |hlist_pat![requests]| requests.push(NodeRequest::new(root.clone(), request)),
            )
            .unwrap()
            .unwrap();
    };
    let peer_limit = |driver: &mut Driver<NativeChoices>| {
        driver
            .operate::<Layer, HList![Ref<Queues>], _, _, _>(&layer, |hlist_pat![queues]| {
                DatagramQueues::<Cause, QueueTypes>::limits(&queues.0).peer
            })
            .unwrap()
    };

    type Update = Plus<HList![Mut<Parameters>, Cap<PeerTransportParametersKnown>]>;
    driver
        .operate::<Root, Update, _, _, _>(&root, |mut view| {
            let _ = view
                .take::<Mut<Parameters>, _>()
                .remember(slots_with_datagram_limit(100));
            view.take::<Cap<PeerTransportParametersKnown>, _>().fire(());
        })
        .unwrap()
        .unwrap();

    assert_eq!(peer_limit(&mut driver), None);
    request_layer(&mut driver, ConnectionRequest::AddEstablished);
    assert_eq!(peer_limit(&mut driver), Some(97));

    driver
        .operate::<Root, HList![Mut<Parameters>], _, _, _>(&root, |hlist_pat![parameters]| {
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
        .operate::<Root, Update, _, _, _>(&root, |mut view| {
            assert!(
                view.take::<Mut<Parameters>, _>()
                    .settle_received()
                    .is_some()
            );
            view.take::<Cap<PeerTransportParametersKnown>, _>().fire(());
        })
        .unwrap()
        .unwrap();
    assert_eq!(peer_limit(&mut driver), Some(1197));

    let receiver = Outer::new();
    let mut wait = poll_fn(|cx| {
        driver
            .operate::<Layer, HList![Mut<Queues>], _, _, _>(&layer, |hlist_pat![queues]| {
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
        .operate::<Layer, HList![Mut<Queues>], _, _, _>(&layer, |hlist_pat![queues]| {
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
    use nitori_driver::capability::Contributed;
    use sakuya_connection::{
        part::ProtocolContributions,
        v1::parameters::{LocalParameterWriters, WriteLocalParameters},
    };
    use sakuya_wire_v1::transport_parameters::integer::InitialMaxData;

    let _: fn() -> Binding = queue_binding;
    let (start, v1) = server_driver_args!(ProtocolParts).into_driver_inputs();
    let mut datagram = datagram_args();
    let maximum = MaxDatagramFrameSize::new(VarInt::from_u32(4096));
    datagram.transport_parameters = hlist![Some(maximum)];
    let mut driver = Driver::<NativeChoices>::new(
        TestClock,
        hlist![start, ()],
        hlist![v1, datagram, ()],
        ConnectionPriority::Normal,
    );

    type Writers = HList![Contributed<LocalParameterWriters, NativeChoices>];
    let write = |driver: &mut Driver<NativeChoices>| {
        driver
            .operate::<Root, Writers, _, _, _>(&KeyAddress::here(), |hlist_pat![writers]| {
                let writers = <_ as ProtocolContributions<ProtocolParts>>::into_protocol(writers);
                WriteLocalParameters::<ProtocolParts>::write_parameters(writers)
            })
            .unwrap()
            .expect("the root exists")
    };

    let (first, sent) = write(&mut driver);
    assert!(sent.is_some());
    assert_eq!(
        *Selector::<Option<MaxDatagramFrameSize>, _>::get(&first),
        Some(maximum)
    );
    assert_eq!(
        *Selector::<Option<InitialMaxData>, _>::get(&first),
        Some(InitialMaxData::new(VarInt::from_u32(65_536)))
    );
    let (again, sent) = write(&mut driver);
    assert_eq!(again, first);
    assert!(sent.is_none());
}

#[test]
fn the_native_server_rejects_early_data_if_its_datagram_limit_fell() {
    use nitori_driver::capability::{Contributed, EachPiece};
    use sakuya_connection::v1::parameters::{LocalParameterResumers, ResumingParameters};
    use sakuya_wire_v1::transport_parameters::{
        TransportParameters, codec::write_transport_parameters,
    };

    let _: fn() -> Binding = queue_binding;
    let configured = MaxDatagramFrameSize::new(VarInt::from_u32(1200));
    for (remembered_limit, expected) in [(1000, true), (1400, false)] {
        let mut parameters = TransportParameters::<Bytes, ProtocolParts>::new();
        parameters.known = slots_with_datagram_limit(remembered_limit);
        let mut encoded = Vec::new();
        write_transport_parameters(&mut encoded, parameters, Role::Server).unwrap();
        let remembered = Bytes::from(encoded);

        let (start, v1) = server_driver_args!(ProtocolParts).into_driver_inputs();
        let mut datagram = datagram_args();
        datagram.transport_parameters = hlist![Some(configured)];
        let mut driver = Driver::<NativeChoices>::new(
            TestClock,
            hlist![start, ()],
            hlist![v1, datagram, ()],
            ConnectionPriority::Normal,
        );

        type Resumers = HList![Contributed<LocalParameterResumers, NativeChoices>];
        let accepted = driver
            .operate::<Root, Resumers, _, _, _>(&KeyAddress::here(), |hlist_pat![mut resumers]| {
                let mut resuming = ResumingParameters::new(&remembered, None);
                resumers.each_piece(&mut resuming);
                resuming.accepted()
            })
            .unwrap()
            .expect("the root exists");
        assert_eq!(accepted, expected, "remembered limit {remembered_limit}");
    }
}
