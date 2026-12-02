//! Borrow the DATAGRAM feedback contribution from a native logical path.

use datagram::{
    DatagramQueues,
    driver::{
        BoundDatagramQueues, DatagramQueueBinding, DatagramQueueContribution, infer_queue_binding,
    },
    send::DatagramSummary,
};
use nitori_driver::{
    capability::PartContribution, driver::Driver, request::NodeRequest, structure::KeyAddress,
};
use sakuya_connection::{
    feedback::{FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    kind::{Connection, ConnectionPriority, ConnectionRequest, Established, LogicalPath},
    part::{DriverPart, DriverPartsOf},
    send_strategy::AnyActiveLinkPath,
    share::SoleLogicalPath,
    v1::{CloseCauseOf, parameters::PeerTransportParameters, send::SendTypes},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{Lookup, Sum1, Sum2};
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::transport_parameters::TransportParameterSlots;

use super::*;

type ProtocolParts = List![v1::Part, datagram::Part];
type Root = Connection<ServerChoices, ProtocolParts>;
type Path = LogicalPath<ServerChoices, ProtocolParts>;
type Layer = Established<ServerChoices, ProtocolParts>;
type DriverParts = DriverPartsOf<ServerChoices, ProtocolParts, NativeFeedback>;
type Slots = TransportParameterSlots<ProtocolParts>;
type Cause = CloseCauseOf<ServerChoices, ProtocolParts>;
type QueueTypes = SendTypes<ServerChoices, ProtocolParts>;
pub(super) type Binding = impl BoundDatagramQueues<ServerChoices, ProtocolParts>;

#[define_opaque(Binding)]
pub(super) fn queue_binding() -> Binding {
    infer_queue_binding::<ServerChoices, ProtocolParts, _, _, _>()
}

type Contributions = List![
    PartContribution<
        DriverPart<datagram::Part, ServerChoices, ProtocolParts>,
        DatagramQueueBinding,
        DatagramQueueContribution<Binding>,
    >
];

pub(super) struct NativeFeedback;
native_datagram_composition!(
    NativeFeedback, ServerChoices, ProtocolParts, Contributions;
    operations []
);

#[test]
fn a_logical_path_borrows_native_datagram_feedback_with_and_without_a_layer() {
    let _: fn() -> Binding = queue_binding;
    let (start, v1) = server_driver_args!(ProtocolParts).into_driver_inputs();
    let mut driver = Driver::<NativeFeedback>::new(
        TestClock,
        list![start, ()],
        list![v1, datagram_args(), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    driver
        .operate(
            &root,
            |RootView {
                 peer_transport_parameters: parameters,
                 requests,
                 ..
             }| {
                let mut slots = Slots::default();
                *Lookup::<Option<MaxDatagramFrameSize>, _>::get_mut(&mut slots) =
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
        .operate(
            &layer,
            |LayerView {
                 datagram_queues: queues,
                 parent:
                     RootView {
                         send_strategy_publisher: publisher,
                         ..
                     },
                 ..
             }| {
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
        Sum2::V1(Sum1::V0(DatagramSummary { key }));
    let feedback = |driver: &mut Driver<NativeFeedback>| {
        driver
            .operate_named()
            .return_feedback(&path, |mut feedback| {
                type Plans = NativeFeedback;
                let facts = (ms(0), PacketNumberSpaceKind::ApplicationData);
                <Plans as v1::recovery::FeedbackPlans<
                    FrameFeedback,
                    ServerChoices,
                    ProtocolParts,
                >>::dispatch::<nitori_driver::need::EmptyPos>(
                    &mut feedback,
                    SummaryFeedback::Lost(&summary).into_run(),
                    facts,
                );
                <Plans as v1::recovery::FeedbackPlans<
                    FrameFeedback,
                    ServerChoices,
                    ProtocolParts,
                >>::dispatch::<nitori_driver::need::EmptyPos>(
                    &mut feedback,
                    SummaryFeedback::Delivered(summary).into_run(),
                    facts,
                );
            })
            .unwrap()
            .expect("the logical path is still there");
    };
    feedback(&mut driver);

    driver
        .operate(
            &root,
            |RootView {
                 close_reason: record,
                 requests,
                 ..
             }| {
                assert!(record.record(CloseReason::IdleTimeout).is_some());
                requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::EndEstablished,
                ));
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(driver.operate(&layer, |_| ()), Ok(None));
    feedback(&mut driver);
}
