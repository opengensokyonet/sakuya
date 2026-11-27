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
    need::{Mut, Pos, Requests, View},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    feedback::FeedbackSummaryOf,
    frame_source::{
        FrameSourceItemsOf, OneRttPacket, PartsFrameSources,
        driver::{FrameWriters, PacketForFrameSource, SupplyFrameNeeds},
    },
    kind::{Connection, ConnectionPriority, ConnectionRequest, Established, LogicalPath},
    part::{DriverPart, DriverPartsOf},
    send_strategy::{
        FrameSourceCursor, FrameSourceSet, InHead, InTail, PlannedItem, SendStrategyTypes,
        SupplyFeedback, ranked::PublisherChange,
    },
    share::SoleLogicalPath,
    v1::{
        CloseCauseOf,
        parameters::PeerTransportParameters,
        send::SendTypes,
        send_planning::{PublisherOf, SendStrategyPublisher},
        sending::fill_packet_driver::{PacketItems, fill_contributed_packet},
    },
    write::{ClassOfSource, OpenPacket, PacketPosition, PacketWriting, Supplied},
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
type Sources = PartsFrameSources<OneRttPacket, Parts>;
type Types = SendTypes<ServerChoices, Parts>;
type Intents = <Sources as FrameSourceSet>::Intents;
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

impl<'a, 'p, P: PacketPosition>
    DispatchRun<
        FrameWriters,
        FrameSourceItemsOf<'a, v1::Part>,
        PacketForFrameSource<'_, Capture<'p>, P>,
        Supplied<Capture<'p>, ClassOfSource, P>,
    > for UnusedV1
{
    fn dispatch_run(
        &mut self,
        _: FrameSourceItemsOf<'a, v1::Part>,
        _: PacketForFrameSource<'_, Capture<'p>, P>,
    ) -> Supplied<Capture<'p>, ClassOfSource, P> {
        unreachable!("the plan contains only a DATAGRAM")
    }
}

struct Capture<'a> {
    bytes: &'a mut BytesMut,
    summaries: &'a mut Vec<Summary>,
    capacity: usize,
}

impl PacketWriting for Capture<'_> {
    type Attempt = NoAttempt;
    type FillToken = ();

    fn room(&self, _: FlightClass) -> usize {
        self.capacity - self.bytes.len()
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

struct SingleDatagram<'a> {
    intent: Option<&'a Intents>,
    written: usize,
}

impl SupplyFeedback for SingleDatagram<'_> {
    fn supplied(&mut self, written: usize) {
        self.written = written;
    }
}

impl FrameSourceCursor<Sources> for SingleDatagram<'_> {
    type Feedback = Self;

    fn next(&mut self) -> Option<PlannedItem<'_, <Sources as FrameSourceSet>::Item<'_>, Self>> {
        let intent = self.intent.take()?;
        Some(PlannedItem::new(
            Sources::item(intent).expect("1-RTT carries DATAGRAM"),
            Types::min_lengths(intent),
            Types::flight_class(intent),
            false,
            false,
            false,
            self,
        ))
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
    let enqueue = |driver: &mut Driver<NativeSending>| {
        driver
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
            .unwrap()
    };

    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let fill = |driver: &mut Driver<NativeSending>, intent: &Intents, room| {
        let mut bytes = BytesMut::from(&b"prefix"[..]);
        let mut summaries = Vec::new();
        let mut cursor = SingleDatagram {
            intent: Some(intent),
            written: 0,
        };
        let capacity = bytes.len() + room;
        let packet = OpenPacket::new(
            Capture {
                bytes: &mut bytes,
                summaries: &mut summaries,
                capacity,
            },
            &(),
        );
        let (supplied, items) = driver
            .operate::<Path, HList![SupplyFrameNeeds<NativeSending>], _, _, _>(
                &path,
                |hlist_pat![writers]| {
                    fill_contributed_packet::<Parts, NativeSending, OneRttPacket, _, _>(
                        packet,
                        &(),
                        &mut cursor,
                        writers,
                        |_| false,
                    )
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(items, PacketItems::default());
        let closed = matches!(supplied, Supplied::Closed(_));
        (bytes, summaries, cursor.written, closed)
    };

    let (key, intent) = enqueue(&mut established);
    let min = Types::min_lengths(&intent);
    assert!(min.as_last < min.with_length);
    let (bytes, summaries, written, closed) = fill(&mut server(false), &intent, min.as_last);
    assert_eq!(&bytes[..], b"prefix");
    assert!(summaries.is_empty());
    assert_eq!(written, 0);
    assert!(!closed);

    let (bytes, summaries, written, closed) = fill(&mut established, &intent, min.with_length);
    assert_eq!(&bytes[..], b"prefix\x31\x04data");
    assert_eq!(written, min.with_length);
    assert!(!closed);
    assert!(matches!(
        summaries.as_slice(),
        [Coproduct::Inr(Coproduct::Inl(Coproduct::Inl(DatagramSummary { key: sent })))] if *sent == key
    ));

    // The cursor does not mark the item as last. The shared loop promotes
    // it when the packet has room only for the lengthless form.
    let (key, intent) = enqueue(&mut established);
    let (bytes, summaries, written, closed) = fill(&mut established, &intent, min.as_last);
    assert_eq!(&bytes[..], b"prefix\x30data");
    assert_eq!(written, min.as_last);
    assert!(closed);
    assert!(matches!(
        summaries.as_slice(),
        [Coproduct::Inr(Coproduct::Inl(Coproduct::Inl(DatagramSummary { key: sent })))] if *sent == key
    ));
}
