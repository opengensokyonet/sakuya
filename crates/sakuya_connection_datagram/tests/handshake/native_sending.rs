//! Supply a queued DATAGRAM through a native frame writer.

use bytes::BytesMut;
use datagram::{
    DatagramQueues, DatagramQueuesOf,
    driver::{
        BoundDatagramQueues, DatagramQueueBinding, DatagramQueueContribution, DriverDatagramQueues,
        WriteDatagram, infer_datagram_writer, infer_queue_binding,
    },
    send::DatagramSummary,
};
use frunk_core::{coproduct::Coproduct, hlist, hlist::Selector, hlist_pat, indices::Here};
use nitori_driver::{
    capability::{Contribute, DispatchRun, PartContribution},
    driver::Driver,
    need::{EmptyPos, Mut, Pos, Requests, View},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    feedback::FeedbackSummaryOf,
    frame_source::{
        FrameSourceItemsOf, OneRttPacket, PartsFrameSources,
        driver::{FrameWriters, PacketForFrameSource, SupplyFrameNeeds, supply_frame},
    },
    kind::{Connection, ConnectionPriority, ConnectionRequest, Established, LogicalPath},
    part::{DriverPart, DriverPartsOf},
    send_strategy::{FrameSourceSet, InHead, InTail, ranked::PublisherChange},
    share::SoleLogicalPath,
    v1::{
        CloseCauseOf,
        parameters::PeerTransportParameters,
        send::SendTypes,
        send_planning::{PublisherOf, SendStrategyPublisher},
    },
    write::{ClassOfSource, NotLast, OpenPacket, PacketWriting, Supplied},
};
use sakuya_recovery_v1::send_journals::PacketSendAttempt;
use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::{
    frame::write::FlightClass, packet_number::PacketNumber,
    transport_parameters::TransportParameterSlots,
};

// The owned queues publish directly into the ranked publisher, where the
// test can take the actual published intent without running packet planning.
use super::*;
use crate::ServerChoices;

type Parts = HList![v1::Part, datagram::Part];
type Root = Connection<ServerChoices, Parts>;
type Path = LogicalPath<ServerChoices, Parts>;
type Layer = Established<ServerChoices, Parts>;
type DriverParts = DriverPartsOf<ServerChoices, Parts, NativeSending>;
type Queues = DriverDatagramQueues<DatagramQueuesOf<ServerChoices, Parts>>;
type Publisher = SendStrategyPublisher<PublisherOf<ServerChoices, Parts>>;
type Summary = FeedbackSummaryOf<ServerChoices, Parts>;
type Position = InTail<InHead<Here>>;
type Writer = WriteDatagram<ServerChoices, Parts, Position, Position>;
const _: Writer = infer_datagram_writer::<ServerChoices, Parts, _, _>();

type Binding = impl BoundDatagramQueues<ServerChoices, Parts>;

#[define_opaque(Binding)]
const _: Binding = infer_queue_binding::<ServerChoices, Parts, _, _, _>();

type Contributions = HList![
    PartContribution<
        DriverPart<datagram::Part, ServerChoices, Parts>,
        DatagramQueueBinding,
        DatagramQueueContribution<Binding>,
    >,
    PartContribution<DriverPart<v1::Part, ServerChoices, Parts>, FrameWriters, UnusedV1>,
    PartContribution<DriverPart<datagram::Part, ServerChoices, Parts>, FrameWriters, Writer>
];
struct NativeSending;
nitori_driver::composition!(
    impl for NativeSending: Root, DriverParts, TestClock, ConnectionPriority, Contributions
);

struct UnusedV1;
impl Contribute<FrameWriters> for UnusedV1 {
    type Needs = HNil;
    type Piece<'t> = Self;

    fn assemble<'t, I: Pos>(_: View<'t, HNil, I>) -> Self::Piece<'t> {
        Self
    }
}

impl<'a, 'p>
    DispatchRun<
        FrameWriters,
        FrameSourceItemsOf<'a, v1::Part>,
        PacketForFrameSource<'_, Capture<'p>, NotLast>,
        Supplied<Capture<'p>, ClassOfSource, NotLast>,
    > for UnusedV1
{
    fn dispatch_run(
        &mut self,
        _: FrameSourceItemsOf<'a, v1::Part>,
        _: PacketForFrameSource<'_, Capture<'p>, NotLast>,
    ) -> Supplied<Capture<'p>, ClassOfSource, NotLast> {
        unreachable!("the plan contains only a DATAGRAM")
    }
}

struct Capture<'a> {
    bytes: &'a mut BytesMut,
    summaries: &'a mut Vec<Summary>,
}

impl PacketWriting for Capture<'_> {
    type Attempt = NoAttempt;
    type FillToken = ();

    fn room(&self, _: FlightClass) -> usize {
        64 - self.bytes.len()
    }

    fn buffer(&mut self) -> &mut BytesMut {
        self.bytes
    }

    fn buffer_len(&self) -> usize {
        self.bytes.len()
    }

    fn frame_written(&mut self, summary: Summary, _: bool, _: bool, _: bool) {
        self.summaries.push(summary);
    }

    fn close(&mut self) {}
    fn conclude(&mut self, _: bool) {}
}

enum NoAttempt {}
impl PacketSendAttempt for NoAttempt {
    type Summary = Summary;
    type Sealed = ();

    fn packet_number(&self) -> PacketNumber {
        match *self {}
    }

    fn record_frame(&mut self, _: Summary, _: bool, _: bool) {
        match *self {}
    }

    fn seal(self, _: usize, _: bool, _: sakuya_link::EcnMarking) -> Option<()> {
        match self {}
    }
}

fn server(established: bool) -> Driver<NativeSending> {
    let (start, v1) = server_driver_args!(Parts).into_driver_inputs();
    let mut driver = Driver::<NativeSending>::new(
        TestClock,
        hlist![start, ()],
        hlist![v1, datagram::DatagramConnectionArgs::default(), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    type Slots = TransportParameterSlots<Parts>;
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
                if established {
                    requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddEstablished,
                    ));
                }
            },
        )
        .unwrap()
        .unwrap();
    driver
}

#[test]
fn a_logical_path_supplies_the_queued_datagram_only_with_an_established_layer() {
    let mut established = server(true);
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    let (key, intent) = established
        .operate::<Layer, HList![Mut<Queues>, Mut<Publisher>], _, _, _>(
            &layer,
            |hlist_pat![queues, publisher]| {
                let publisher = publisher.publisher_mut();
                let key = DatagramQueues::<
                    CloseCauseOf<ServerChoices, Parts>,
                    SendTypes<ServerChoices, Parts>,
                >::send_held::<_, _>(
                    &mut queues.0,
                    publisher,
                    Bytes::from_static(b"data"),
                    &Default::default(),
                    &AnyActiveLinkPath,
                )
                .expect("the peer accepts DATAGRAM");
                let mut changes = publisher.take_changes();
                let Some(PublisherChange::Published { intent, .. }) = changes.pop() else {
                    panic!("the queue did not publish its DATAGRAM");
                };
                assert!(changes.is_empty());
                (key, intent)
            },
        )
        .unwrap()
        .unwrap();

    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let supply = |driver: &mut Driver<NativeSending>| {
        let mut bytes = BytesMut::from(&b"prefix"[..]);
        let mut summaries = Vec::new();
        let packet = OpenPacket::new(
            Capture {
                bytes: &mut bytes,
                summaries: &mut summaries,
            },
            &(),
        );
        let supplied = driver
            .operate::<Path, HList![SupplyFrameNeeds<NativeSending>], _, _, _>(
                &path,
                |hlist_pat![writers]| {
                    let item = PartsFrameSources::<OneRttPacket, Parts>::item(&intent)
                        .expect("1-RTT carries DATAGRAM");
                    supply_frame::<Parts, NativeSending, OneRttPacket, _, NotLast, EmptyPos>(
                        writers,
                        item,
                        packet,
                        &(),
                    )
                },
            )
            .unwrap()
            .unwrap();
        assert!(matches!(supplied, Supplied::Open(_)));
        (bytes, summaries)
    };

    let (bytes, summaries) = supply(&mut server(false));
    assert_eq!(&bytes[..], b"prefix");
    assert!(summaries.is_empty());
    let (bytes, summaries) = supply(&mut established);
    assert_eq!(&bytes[..], b"prefix\x31\x04data");
    assert!(matches!(
        summaries.as_slice(),
        [Coproduct::Inr(Coproduct::Inl(Coproduct::Inl(DatagramSummary { key: sent })))] if *sent == key
    ));
}
