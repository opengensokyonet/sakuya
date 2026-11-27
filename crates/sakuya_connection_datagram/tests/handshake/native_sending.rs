//! Supply planned frames through the native v1 and DATAGRAM writers.

use core::{
    slice,
    task::{Context, Waker},
};

use bytes::BytesMut;
use datagram::{
    DatagramQueues, DatagramQueuesOf,
    driver::{
        BoundDatagramQueues, DatagramQueueBinding, DatagramQueueContribution, DriverDatagramQueues,
        WriteDatagram, infer_datagram_writer, infer_queue_binding,
    },
    send::{DatagramKey, DatagramSummary},
};
use frunk_core::{coproduct::Coproduct, hlist, hlist_pat, indices::Here};
use nitori_driver::{
    capability::PartContribution,
    driver::Driver,
    need::{EmptyPos, Mut, Requests},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    feedback::FeedbackSummaryOf,
    frame_source::{
        OneRttPacket, PartsFrameSources,
        driver::{FrameWriters, SupplyFrameNeeds},
    },
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, Established, LinkPath, LogicalPath,
        StartInitialPath, start_initial_path,
    },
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
        streams::{
            StreamSet, StreamWriterCredential,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamSummary,
        },
    },
    write::{OpenPacket, PacketWriting, Supplied},
};
use sakuya_recovery_v1::send_journals::PacketSendAttempt;
use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::{
    frame::write::FlightClass, packet_number::PacketNumber, stream_id::Directionality,
    transport_parameters::TransportParameterSlots,
};

// The owned queues publish directly into the ranked publisher, where the
// test can take the actual published intents and fix their order in a packet.
use super::*;
use crate::ServerChoices;

type Parts = HList![v1::Part, datagram::Part];
type Root = Connection<ServerChoices, Parts>;
type Path = LogicalPath<ServerChoices, Parts>;
type LinkNode = LinkPath<ServerChoices, Parts>;
type LinkAddress = KeyAddress<Root, LinkNode>;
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
    PartContribution<DriverPart<datagram::Part, ServerChoices, Parts>, FrameWriters, Writer>
];
struct NativeSending;
nitori_driver::composition!(
    impl for NativeSending: Root, DriverParts, TestClock, ConnectionPriority, Contributions
);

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

struct Plan<'a> {
    intents: slice::Iter<'a, Intents>,
    written: Vec<usize>,
}

impl SupplyFeedback for Plan<'_> {
    fn supplied(&mut self, written: usize) {
        self.written.push(written);
    }
}

impl FrameSourceCursor<Sources> for Plan<'_> {
    type Feedback = Self;

    fn next(&mut self) -> Option<PlannedItem<'_, <Sources as FrameSourceSet>::Item<'_>, Self>> {
        let intent = self.intents.next()?;
        Some(PlannedItem::new(
            Sources::item(intent).expect("1-RTT carries each planned intent"),
            Types::min_lengths(intent),
            Types::flight_class(intent),
            false,
            false,
            false,
            self,
        ))
    }
}

fn server(established: bool) -> (Driver<NativeSending>, LinkAddress) {
    let (start, v1) = server_driver_args!(Parts).into_driver_inputs();
    let mut driver = Driver::<NativeSending>::new(
        TestClock,
        hlist![start, ()],
        hlist![v1, datagram::DatagramConnectionArgs::default(), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let link = link();
    let address = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    driver
        .operate::<Root, StartInitialPath<ServerChoices, Parts>, _, _, _>(&root, |needs| {
            start_initial_path::<ServerChoices, Parts, EmptyPos>(
                needs,
                SoleLogicalPath,
                TestLink(link),
            );
        })
        .unwrap()
        .unwrap();

    type Slots = TransportParameterSlots<Parts>;
    type Parameters = PeerTransportParameters<Slots>;
    driver
        .operate::<Root, HList![Mut<Parameters>, Requests<NodeRequest<Root, Root>>], _, _, _>(
            &root,
            |hlist_pat![parameters, requests]| {
                let mut peer = TransportParameters::<Vec<u8>, Parts>::new();
                peer.set(MaxDatagramFrameSize::new(VarInt::from_u32(1200)));
                peer.set(InitialMaxStreamsBidi::new(StreamCount::new(1).unwrap()));
                peer.set(InitialMaxData::new(VarInt::from_u32(1024)));
                peer.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(1024)));
                *parameters = PeerTransportParameters::Known(peer.known);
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
    (driver, address)
}

fn take_published_intent(publisher: &mut Publisher) -> Intents {
    let mut changes = publisher.publisher_mut().take_changes();
    let Some(PublisherChange::Published { intent, .. }) = changes.pop() else {
        panic!("the source did not publish its intent");
    };
    assert!(changes.is_empty());
    intent
}

fn enqueue_datagram(
    driver: &mut Driver<NativeSending>,
    payload: &'static [u8],
) -> (DatagramKey, Intents) {
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    driver
        .operate::<Layer, HList![Mut<Queues>, Mut<Publisher>], _, _, _>(
            &layer,
            |hlist_pat![queues, publisher]| {
                let key =
                    DatagramQueues::<CloseCauseOf<ServerChoices, Parts>, Types>::send_held::<_, _>(
                        &mut queues.0,
                        publisher.publisher_mut(),
                        Bytes::from_static(payload),
                        &Default::default(),
                        &AnyActiveLinkPath,
                    )
                    .expect("the peer accepts DATAGRAM");
                (key, take_published_intent(publisher))
            },
        )
        .unwrap()
        .unwrap()
}

fn fill(
    driver: &mut Driver<NativeSending>,
    link: &LinkAddress,
    intents: &[Intents],
    room: usize,
) -> (BytesMut, Vec<Summary>, Vec<usize>, bool) {
    let mut bytes = BytesMut::from(&b"prefix"[..]);
    let mut summaries = Vec::new();
    let mut cursor = Plan {
        intents: intents.iter(),
        written: Vec::new(),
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
        .operate::<LinkNode, SupplyFrameNeeds<NativeSending>, _, _, _>(link, |writers| {
            fill_contributed_packet::<Parts, NativeSending, OneRttPacket, _, _>(
                packet,
                &(),
                &mut cursor,
                writers,
                |_| false,
            )
        })
        .unwrap()
        .unwrap();
    assert_eq!(items, PacketItems::default());
    let closed = matches!(supplied, Supplied::Closed(_));
    (bytes, summaries, cursor.written, closed)
}

#[test]
fn an_active_link_path_supplies_the_queued_datagram_only_with_an_established_layer() {
    let (mut established, active) = server(true);
    let (mut handshake, handshaking) = server(false);
    let (key, intent) = enqueue_datagram(&mut established, b"data");
    let min = Types::min_lengths(&intent);
    assert!(min.as_last < min.with_length);
    let (bytes, summaries, written, closed) = fill(
        &mut handshake,
        &handshaking,
        slice::from_ref(&intent),
        min.as_last,
    );
    assert_eq!(&bytes[..], b"prefix");
    assert!(summaries.is_empty());
    assert_eq!(written, [0]);
    assert!(!closed);

    let (bytes, summaries, written, closed) = fill(
        &mut established,
        &active,
        slice::from_ref(&intent),
        min.with_length,
    );
    assert_eq!(&bytes[..], b"prefix\x31\x04data");
    assert_eq!(written, [min.with_length]);
    assert!(!closed);
    assert!(matches!(
        summaries.as_slice(),
        [Coproduct::Inr(Coproduct::Inl(Coproduct::Inl(DatagramSummary { key: sent })))] if *sent == key
    ));

    // The cursor does not mark the item as last. The shared loop promotes
    // it when the packet has room only for the lengthless form.
    let (key, intent) = enqueue_datagram(&mut established, b"data");
    let (bytes, summaries, written, closed) = fill(
        &mut established,
        &active,
        slice::from_ref(&intent),
        min.as_last,
    );
    assert_eq!(&bytes[..], b"prefix\x30data");
    assert_eq!(written, [min.as_last]);
    assert!(closed);
    assert!(matches!(
        summaries.as_slice(),
        [Coproduct::Inr(Coproduct::Inl(Coproduct::Inl(DatagramSummary { key: sent })))] if *sent == key
    ));
}

#[test]
fn datagram_and_stream_writers_take_turns_borrowing_the_publisher() {
    type Streams = DriverStreamSetOf<ServerChoices, Parts>;
    type StreamPosition = <Parts as StreamSetPositions>::Intent;

    let (mut driver, active) = server(true);
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    let (first_key, first) = enqueue_datagram(&mut driver, b"data");
    let (stream_id, stream) = driver
        .operate::<Layer, HList![Mut<Streams>, Mut<Publisher>], _, _, _>(
            &layer,
            |hlist_pat![streams, publisher]| {
                let streams = streams.streams_mut();
                let stream_id = StreamSet::<_, Types, _>::open_held::<StreamPosition, _>(
                    streams,
                    publisher.publisher_mut(),
                    Directionality::Bidirectional,
                    None,
                )
                .expect("the peer grants a bidirectional stream");
                let mut input = &b"stream"[..];
                let mut cx = Context::from_waker(Waker::noop());
                let Poll::Ready(Ok(report)) =
                    StreamSet::<_, Types, _>::poll_write::<StreamPosition, _, _>(
                        streams,
                        publisher.publisher_mut(),
                        &StreamWriterCredential::new(stream_id),
                        &mut cx,
                        &mut input,
                        &Default::default(),
                        &AnyActiveLinkPath,
                    )
                else {
                    panic!("the peer grants credit for the stream data");
                };
                assert_eq!(report.new_bytes, VarInt::from_u32(6));
                (stream_id, take_published_intent(publisher))
            },
        )
        .unwrap()
        .unwrap();
    let (last_key, last) = enqueue_datagram(&mut driver, b"tail");

    // The STREAM and DATAGRAM sources both need the connection's mutable
    // publisher. The packet loop lends it to the selected part for each item.
    let (bytes, summaries, written, closed) =
        fill(&mut driver, &active, &[first, stream, last], 64);
    assert!(!closed);
    assert_eq!(
        &bytes[..],
        b"prefix\x31\x04data\x0a\x01\x06stream\x31\x04tail"
    );
    assert_eq!(written, [6, 9, 6]);
    let [
        Coproduct::Inr(Coproduct::Inl(Coproduct::Inl(DatagramSummary { key: first }))),
        Coproduct::Inl(v1),
        Coproduct::Inr(Coproduct::Inl(Coproduct::Inl(DatagramSummary { key: last }))),
    ] = summaries.as_slice()
    else {
        panic!("expected DATAGRAM, STREAM, DATAGRAM summaries");
    };
    assert_eq!((*first, *last), (first_key, last_key));
    assert_eq!(
        v1.get::<StreamSummary, _>(),
        Some(&StreamSummary {
            stream_id,
            offset: VarInt::ZERO,
            len: 6,
            fin: false,
        }),
    );
}
