//! Borrow the DATAGRAM feedback contribution from a native logical path.

use datagram::{
    DatagramQueues, DatagramQueuesOf,
    driver::{
        BoundDatagramQueues, DatagramQueueBinding, DatagramQueueContribution, DriverDatagramQueues,
        infer_queue_binding,
    },
    send::DatagramSummary,
};
use frunk_core::{coproduct::Coproduct, hlist, hlist::Selector, hlist_pat};
use nitori_driver::{
    capability::{Contributed, PartContribution},
    driver::Driver,
    need::{Mut, Requests},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    feedback::{FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    kind::{Connection, ConnectionPriority, ConnectionRequest, Established, LogicalPath},
    part::{DriverPart, DriverPartsOf},
    send_strategy::AnyActiveLinkPath,
    share::SoleLogicalPath,
    v1::{
        CloseCauseOf,
        close::CloseReasonRecord,
        parameters::PeerTransportParameters,
        send::SendTypes,
        send_planning::{PublisherOf, SendStrategyPublisher},
    },
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::transport_parameters::TransportParameterSlots;

use super::*;

type ProtocolParts = HList![v1::Part, datagram::Part];
type Root = Connection<ServerChoices, ProtocolParts>;
type Path = LogicalPath<ServerChoices, ProtocolParts>;
type Layer = Established<ServerChoices, ProtocolParts>;
type DriverParts = DriverPartsOf<ServerChoices, ProtocolParts, NativeFeedback>;
type Slots = TransportParameterSlots<ProtocolParts>;
type Queues = DriverDatagramQueues<DatagramQueuesOf<ServerChoices, ProtocolParts>>;
type Cause = CloseCauseOf<ServerChoices, ProtocolParts>;
type QueueTypes = SendTypes<ServerChoices, ProtocolParts>;
type Publisher = SendStrategyPublisher<PublisherOf<ServerChoices, ProtocolParts>>;
pub(super) type Binding = impl BoundDatagramQueues<ServerChoices, ProtocolParts>;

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

pub(super) struct NativeFeedback;
nitori_driver::composition!(
    impl for NativeFeedback: Root, DriverParts, TestClock, ConnectionPriority, Contributions
);

#[test]
fn a_logical_path_borrows_native_datagram_feedback_with_and_without_a_layer() {
    let _: fn() -> Binding = queue_binding;
    let (start, v1) = server_driver_args!(ProtocolParts).into_driver_inputs();
    let mut driver = Driver::<NativeFeedback>::new(
        TestClock,
        hlist![start, ()],
        hlist![v1, datagram_args(), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    type Parameters = PeerTransportParameters<Slots>;
    driver
        .operate::<Root, HList![Mut<Parameters>, Requests<NodeRequest<Root, Root>>], _, _, _>(
            &root,
            |hlist_pat![parameters, requests]| {
                let mut slots = Slots::default();
                *Selector::<Option<MaxDatagramFrameSize>, _>::get_mut(&mut slots) =
                    Some(MaxDatagramFrameSize::new(VarInt::from_u32(1200)));
                *parameters = PeerTransportParameters::Known(slots);
                requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ));
                requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddEstablished,
                ));
            },
        )
        .unwrap()
        .unwrap();

    let key = driver
        .operate::<Layer, HList![Mut<Queues>, Mut<Publisher>], _, _, _>(
            &layer,
            |hlist_pat![queues, publisher]| {
                DatagramQueues::<Cause, QueueTypes>::send_held::<_, _>(
                    &mut queues.0,
                    publisher.publisher_mut(),
                    Bytes::from_static(b"datagram"),
                    &Default::default(),
                    &AnyActiveLinkPath,
                )
                .expect("the peer accepts DATAGRAM")
            },
        )
        .unwrap()
        .expect("DATAGRAM queues were built");

    // Exercise dispatch and the optional loan, without claiming that a
    // queued key was put in flight or that any ticket was settled.
    let summary: FeedbackSummaryOf<ServerChoices, ProtocolParts> =
        Coproduct::Inr(Coproduct::Inl(Coproduct::Inl(DatagramSummary { key })));
    let feedback = |driver: &mut Driver<NativeFeedback>| {
        driver
            .operate::<Path, HList![Contributed<FrameFeedback, NativeFeedback>], _, _, _>(
                &path,
                |hlist_pat![mut feedback]| {
                    let facts = (ms(0), PacketNumberSpaceKind::ApplicationData);
                    feedback.dispatch_sum(SummaryFeedback::Lost(&summary).into_run(), facts);
                    feedback.dispatch_sum(SummaryFeedback::Delivered(summary).into_run(), facts);
                },
            )
            .unwrap()
            .expect("the logical path is still there");
    };
    feedback(&mut driver);

    driver
        .operate::<Root, HList![
            Mut<CloseReasonRecord<Cause>>,
            Requests<NodeRequest<Root, Root>>
        ], _, _, _>(&root, |hlist_pat![record, requests]| {
            assert!(record.record(CloseReason::IdleTimeout).is_some());
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::EndEstablished,
            ));
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        driver.operate::<Layer, HNil, _, _, _>(&layer, |_| ()),
        Ok(None)
    );
    feedback(&mut driver);
}
