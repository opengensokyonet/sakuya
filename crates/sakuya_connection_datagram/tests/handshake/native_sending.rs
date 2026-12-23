//! Supply planned frames through the native v1 and DATAGRAM writers.

use core::{
    cell::{Cell, RefCell},
    num::NonZeroUsize,
    slice,
    task::{Context, Waker},
    time::Duration,
};

use bytes::BytesMut;
use datagram::{
    DatagramQueues,
    driver::infer_datagram_writer,
    send::{DatagramKey, DatagramSummary},
};
use kasen_handshake::{crypto_stream::CryptoLevel, role, schedule::TrafficSecret};
use nitori_crypto::{AeadAlgorithm, HashAlgorithm};
use nitori_driver::{
    capability::ContributionOf,
    driver::{Driver, ViewField},
    need::EmptyPos,
    nitori_hetero::list_pat,
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    connection_id::DestinationConnectionIdStrategy,
    feedback::FeedbackSummaryOf,
    frame_source::{OneRttPacket, PartsFrameSources, driver::FrameWriters},
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, Established, LinkPath, LogicalPath,
        start_initial_path,
    },
    prelude::*,
    send_strategy::{
        FrameSourceCursor, FrameSourceSet, PlannedItem, SendStrategyTypes, SupplyFeedback,
        ranked::PublisherChange,
    },
    share::SoleLogicalPath,
    v1::{
        CloseCauseOf,
        feedback::CryptoSummary,
        parameters::PeerTransportParameters,
        send::SendTypes,
        send_planning::{PublisherOf, SendStrategyPublisher},
        sending::{
            DatagramBatchOf,
            fill_packet_driver::{PacketItems, fill_contributed_packet},
            send_path::SendPathPhases as _,
        },
        streams::{StreamsOf, native_set::StreamSetPositions, send::StreamSummary},
    },
    write::{OpenPacket, PacketWriting, Supplied},
};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind::{ApplicationData, Initial as InitialSpace},
    send_journals::{PacketSendAttempt, SendJournals},
};
use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;
use sakuya_test_support::lent_layer::LentLayer;
use sakuya_wire::parts::{In, Sum1, Sum2, get};
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::{
    frame::write::FlightClass,
    packet_number::PacketNumber,
    stream_count::StreamCount,
    transport_parameters::integer::{
        InitialMaxData, InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi,
    },
};

// The owned queues publish directly into the ranked publisher, where the
// test can take the actual published intents and fix their order in a packet.
use super::*;
use crate::OwnedServerChoices as ServerChoices;

type Parts = List![v1::Part, datagram::Part];
type Root = Connection<ServerChoices, Parts>;
type Path = LogicalPath<ServerChoices, Parts>;
type LinkNode = LinkPath<ServerChoices, Parts>;
type LinkAddress = KeyAddress<Root, LinkNode>;
type Layer = Established<ServerChoices, Parts>;
type Publisher = SendStrategyPublisher<PublisherOf<ServerChoices, Parts>>;
type Summary = FeedbackSummaryOf<ServerChoices, Parts>;
type Sources = PartsFrameSources<OneRttPacket, Parts>;
type Types = SendTypes<ServerChoices, Parts>;
type Intents = <Sources as FrameSourceSet>::Intents;
const _: ContributionOf<DatagramOwner, FrameWriters, NativeSending> =
    infer_datagram_writer::<ServerChoices, Parts, (In<1>, In<0>), (In<1>, In<0>)>();

pub struct NativeSending;
native_datagram_composition! {
    NativeSending, Parts;
    order [last];
    scoped {
        [InstallSendingKeys] on [kind::Connection<Choices, Protocol>] needs [
            SequentialNeeds<List![
                Mut<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>,
                Fire<SendKeysChanged>,
            ]>
        ];
        [WriteCrypto] on [kind::Connection<Choices, Protocol>] needs [
            SequentialNeeds<List![
                Under<DatagramAcceptance, Mut<CryptoSender<CryptoSendBufferOf<Choices>>>>,
                Fire<CryptoOutputChanged>,
            ]>
        ];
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
    let (start, v1) = empty_server_args!(Parts).into_driver_inputs();
    let sakuya_connection::kind::BeforeInitialPath {
        mut driver,
        initial,
    } = sakuya_connection::kind::driver_before_initial_path::<NativeSending, _, _>(
        TestClock,
        list![start, ()],
        list![v1, datagram::DatagramConnectionArgs::default(), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let link = link();
    let address = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    driver
        .run_scoped::<Root, EnqueueInitialPath, _>(&root, |needs| {
            start_initial_path::<ServerChoices, Parts, EmptyPos>(
                needs,
                initial,
                SoleLogicalPath,
                TestLink(link),
            );
        })
        .unwrap()
        .unwrap();

    let open = sakuya_connection::kind::Open::<ServerChoices, Parts>::at();
    driver
        .operate(&open, |mut view| {
            let parameters =
                ViewField::<PeerTransportParameters<TransportParameterSlots<Parts>>>::field_mut(
                    &mut view,
                );
            let mut peer = TransportParameters::<Vec<u8>, Parts>::new();
            peer.set(MaxDatagramFrameSize::new(VarInt::from_u32(1200)));
            peer.set(InitialMaxStreamsBidi::new(StreamCount::new(1).unwrap()));
            peer.set(InitialMaxData::new(VarInt::from_u32(1024)));
            peer.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(1024)));
            *parameters = PeerTransportParameters::Known(peer.known);
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&root, |view| {
            if established {
                view.requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::test_add_established(),
                ));
            }
        })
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

fn enqueue_datagram<R>(
    driver: &mut Driver<NativeSending>,
    payload: &'static [u8],
    inspect_publisher: impl FnOnce(&mut Publisher) -> R,
) -> (DatagramKey, R) {
    let layer = Layer::at();
    driver
        .operate(&layer, |view| {
            let list_pat![queues, publisher] = view.into_fields::<List![NativeQueues, Publisher]>();
            let key =
                DatagramQueues::<CloseCauseOf<ServerChoices, Parts>, Types>::send_held::<_, _, _>(
                    queues.test_queues_mut(),
                    publisher.publisher_mut(),
                    Bytes::from_static(payload),
                    &Default::default(),
                    &AnyActiveLinkPath,
                )
                .expect("the peer accepts DATAGRAM");
            (key, inspect_publisher(publisher))
        })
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
        .run_scoped::<LinkNode, RunLinkPathSend, _>(link, |mut sender| {
            sender
                .plan_and_fill_fields(|fields| {
                    fill_contributed_packet::<Parts, NativeSending, OneRttPacket, _, _>(
                        packet,
                        &(),
                        &mut cursor,
                        fields.writer,
                        |_| false,
                    )
                })
                .expect("the path has its send side")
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
    let (key, intent) = enqueue_datagram(&mut established, b"data", take_published_intent);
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
        [Sum2::V1(Sum1::V0(DatagramSummary { key: sent }))] if *sent == key
    ));

    // The cursor does not mark the item as last. The shared loop promotes
    // it when the packet has room only for the lengthless form.
    let (key, intent) = enqueue_datagram(&mut established, b"data", take_published_intent);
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
        [Sum2::V1(Sum1::V0(DatagramSummary { key: sent }))] if *sent == key
    ));
}

#[test]
fn datagram_and_stream_writers_take_turns_borrowing_the_publisher() {
    type StreamPosition = <Parts as StreamSetPositions>::Intent;

    let (mut driver, active) = server(true);
    let layer = Layer::at();
    let (first_key, first) = enqueue_datagram(&mut driver, b"data", take_published_intent);
    let driver = RefCell::new(driver);
    let streams = LentLayer::<
        StreamsOf<ServerChoices, Parts>,
        PublisherOf<ServerChoices, Parts>,
        CloseCauseOf<ServerChoices, Parts>,
    >::new(|op| {
        let _ = driver.borrow_mut().operate(&layer, |view| {
            let list_pat![streams, publisher] =
                view.into_fields::<List![DriverStreamSetOf<ServerChoices, Parts>, Publisher]>();
            op(streams.streams_mut(), publisher.publisher_mut());
        });
    });
    let (mut writer, _reader) = streams
        .try_open_bi::<StreamPosition, role::Server>()
        .expect("the peer grants a bidirectional stream");
    let mut input = &b"stream"[..];
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Ok(report)) =
        writer.poll_write_with(&mut cx, &mut input, &Default::default(), &AnyActiveLinkPath)
    else {
        panic!("the peer grants credit for the stream data");
    };
    assert_eq!(report.new_bytes, VarInt::from_u32(6));
    let stream_id = writer.stream_id();
    let stream = driver
        .borrow_mut()
        .operate(&layer, |view| {
            take_published_intent(ViewField::<Publisher>::into_field(view))
        })
        .unwrap()
        .unwrap();
    let (last_key, last) =
        enqueue_datagram(&mut driver.borrow_mut(), b"tail", take_published_intent);

    // The STREAM and DATAGRAM sources both need the connection's mutable
    // publisher. The packet loop lends it to the selected part for each item.
    let (bytes, summaries, written, closed) = fill(
        &mut driver.borrow_mut(),
        &active,
        &[first, stream, last],
        64,
    );
    assert!(!closed);
    assert_eq!(
        &bytes[..],
        b"prefix\x31\x04data\x0a\x01\x06stream\x31\x04tail"
    );
    assert_eq!(written, [6, 9, 6]);
    let [
        Sum2::V1(Sum1::V0(DatagramSummary { key: first })),
        Sum2::V0(v1),
        Sum2::V1(Sum1::V0(DatagramSummary { key: last })),
    ] = summaries.as_slice()
    else {
        panic!("expected DATAGRAM, STREAM, DATAGRAM summaries");
    };
    assert_eq!((*first, *last), (first_key, last_key));
    assert_eq!(
        get::<StreamSummary, _, _>(v1),
        Some(&StreamSummary {
            stream_id,
            offset: VarInt::ZERO,
            len: 6,
            fin: false,
        }),
    );
}

pub(super) fn set_peer_connection_id(ids: &mut common::TestDestinationConnectionIds) {
    assert!(DestinationConnectionIdStrategy::<
        common::TestLinkId,
        Duration,
        common::TestResetTokenRegistrar,
    >::on_handshake_connection_id(ids, cid(&CLIENT_CID)));
}

pub(super) fn install_one_rtt_keys(keys: &mut OneRttKeys<AwsLcBackend, Duration>) {
    let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
    let receive = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
    let _ = keys.install(AwsLcBackend, AeadAlgorithm::Aes128Gcm, send, receive);
}

#[test]
fn crypto_output_change_keeps_a_pending_datagram() {
    const CRYPTO: &[u8] = b"handshake output";

    common::reset_links();
    advance_to(ms(0));
    let (mut driver, link_path) = server(true);
    let root = KeyAddress::<Root, Root>::here();
    let path = Path::at(SoleLogicalPath);
    let link_entry = kind::link_entry_at::<Choices, Protocol>(link_path.route());
    driver
        .operate(
            &kind::SendSide::<ServerChoices, Parts>::at(SoleLogicalPath),
            |view| {
                let ids = ViewField::<PathDestinationConnectionIdsOf<Choices>>::into_field(view);
                set_peer_connection_id(ids.destination_mut());
            },
        )
        .unwrap()
        .unwrap();
    driver
        .operate(&link_entry, |view| {
            ViewField::<AntiAmplification>::into_field(view)
                .received(sakuya_link::MIN_DATAGRAM_SIZE);
        })
        .unwrap()
        .unwrap();

    let (key, ()) = enqueue_datagram(&mut driver, b"pending datagram", |_| ());
    let mut batch = DatagramBatchOf::<Choices, Protocol, SentStateOf<Choices, Protocol>>::new(
        NonZeroUsize::new(4).unwrap(),
    );
    // The planner takes in the published DATAGRAM, then waits for keys
    // that can carry it. The Initial space is already writable.
    let waiting = Outer::new();
    assert!(
        waiting
            .poll(&mut core::future::poll_fn(|cx| {
                driver
                    .run_scoped::<LinkNode, RunLinkPathSend, _>(&link_path, |mut sender| {
                        sender
                            .fill_batch(&mut batch, &Cell::new(false), cx)
                            .unwrap()
                    })
                    .unwrap()
                    .unwrap()
            }))
            .is_pending()
    );
    assert!(batch.is_empty());
    let sending = KeyAddress::<Root, Root>::child::<
        sakuya_connection::kind::BeforeDraining<ServerChoices, Parts>,
        _,
    >(());
    driver
        .operate(&sending, |view| {
            let publisher = ViewField::<Publisher>::into_field(view);
            assert!(publisher.publisher_mut().take_changes().is_empty());
        })
        .unwrap()
        .unwrap();

    let wakes_before_crypto = waiting.wakes();
    driver
        .run_scoped::<Root, WriteCrypto, _>(&root, |steps| {
            let (_, notify) = steps.next(|senders| {
                let sender = senders.expect("the connection is open");
                let _ = sender.write(Bytes::from_static(CRYPTO)).unwrap();
            });
            notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        waiting.wakes(),
        wakes_before_crypto + 1,
        "the CRYPTO content reaction wakes the waiting sender",
    );

    driver
        .run_scoped::<Root, InstallSendingKeys, _>(&root, |steps| {
            let (_, notify) = steps.next(install_one_rtt_keys);
            notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .unwrap();
    driver
        .run_scoped::<LinkNode, RunLinkPathSend, _>(&link_path, |mut sender| {
            let mut cx = Context::from_waker(Waker::noop());
            assert!(
                sender
                    .fill_batch(&mut batch, &Cell::new(false), &mut cx)
                    .unwrap()
                    .is_ready()
            );
            let count = NonZeroUsize::new(batch.len()).unwrap();
            sender.accept_datagrams(
                &mut batch,
                sakuya_link::SendAcceptance { count, at: ms(0) },
                ms(0),
                None,
            );
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&path, |view| {
            let journals = ViewField::<PathSendJournalsOf<Choices, Protocol>>::into_field(view);
            let initial = journals.journals_mut().get_mut(InitialSpace).unwrap();
            let mut records = initial.take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::ZERO));
            let record = records.next().expect("the sender planned an Initial packet");
            assert!(record.summaries.iter().any(|summary| {
                matches!(summary, Sum2::V0(frames) if get::<CryptoSummary, _, _>(frames).is_some_and(
                    |crypto| crypto.level == CryptoLevel::Initial && crypto.len == CRYPTO.len()
                ))
            }));
            drop(records);

            let application = journals.journals_mut().get_mut(ApplicationData).unwrap();
            let mut records = application.take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::ZERO));
            let record = records.next().expect("the sender kept the DATAGRAM in its plan");
            assert!(record.summaries.iter().any(|summary| {
                matches!(summary, Sum2::V1(Sum1::V0(DatagramSummary { key: sent })) if *sent == key)
            }));
        })
        .unwrap()
        .unwrap();
}
