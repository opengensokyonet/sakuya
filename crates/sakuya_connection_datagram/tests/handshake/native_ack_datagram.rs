//! Dispatch CRYPTO and ACK from one protected Initial through the native receiver.

use sakuya_connection_datagram::send::{DatagramSettlement, DatagramState};
use std::time::Duration;

use bytes::BytesMut;
use common::events::SharedRecorded;
use core::task::{Context, Waker};
use datagram::{
    DatagramLayerRemains,
    send::{DatagramKey, DatagramSummary},
};
use kasen_handshake::{crypto_stream::CryptoLevel, role};
use nitori_driver::{need::EmptyPos, nitori_hetero::list_pat};
use sakuya_connection::{
    feedback::{FeedbackSummaryOf, InjectSummary},
    kind::{LinkPath, Recovery, start_initial_path},
    prelude::*,
    send_strategy::AnyActiveLinkPath,
    v1::{
        driver_declarations::{
            CryptoReceiveBufferOf, CryptoReceiver, InitialKeySlot, PathSendJournalsOf,
            RecoveryLossDetection, StateMakerChoices,
        },
        events::StreamStateChange,
        feedback::ProbePingSummary,
        keys::{DirectionKeys, InitialKeys},
        parameters::PeerTransportParameters,
        receive::{PacketOutcome, ReceivedPacket, process_driver::receive_packet},
        send_planning::PublisherOf,
        streams::{
            StreamSet,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamSummary,
        },
    },
    write::{NotLast, OpenPacket, PacketWriting},
};
use sakuya_link::{ArrivalFacts, EcnMarking, Link, MIN_DATAGRAM_SIZE};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind::{ApplicationData, Initial},
    send_journals::{DequeSendAttempt, PacketSendAttempt, SendJournals},
};
use sakuya_stream_v1::{
    connection::{CloseReason, LayerEnd},
    send::SendStreamState,
};
use sakuya_test_support::lent_layer::LentLayer;
use sakuya_var_int::{VarIntField, VarIntWidth};
use sakuya_wire::parts::{Lookup, Sum1, Sum2, get};
use sakuya_wire_v1::{
    connection_id::ConnectionIdLength,
    frame::{
        FrameRun,
        ack::{AckFrame, codec::write_ack_frame},
        crypto::{CryptoFrame, codec::write_crypto_frame},
        write::{FlightClass, InFlightClass},
    },
    header::VERSION,
    packet_number::PacketNumber,
    protected_packet::{Packet, into_packets},
    role::Role,
    stream_count::StreamCount,
    stream_id::StreamId,
    transport_parameters::{
        TransportParameterSlots,
        integer::{InitialMaxData, InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi},
    },
};

use super::super::native_feedback::ReceiveBatch;
use super::*;

type Summary = FeedbackSummaryOf<ServerChoices, ProtocolParts>;

struct DatagramWrite<'a> {
    room: usize,
    bytes: &'a mut BytesMut,
    summaries: &'a mut Vec<Summary>,
}

impl PacketWriting for DatagramWrite<'_> {
    type Attempt = DequeSendAttempt<'static, Duration, Summary, common::TestLinkId>;
    type FillToken = ();

    fn room(&self, _: FlightClass) -> usize {
        self.room - self.bytes.len()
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

fn initial_with_crypto_and_ack(
    keys: &DirectionKeys<AwsLcBackend>,
    link: &TestLink,
    acknowledged: PacketNumber,
    crypto: &[u8],
) -> ReceivedPacket<BytesMut, TestLink> {
    const PACKET_NUMBER_LEN: usize = 4;
    let mut bytes = BytesMut::from(&[0xc3][..]);
    bytes.extend_from_slice(&VERSION.to_be_bytes());
    for id in [&CLIENT_DCID, &CLIENT_CID] {
        bytes.extend_from_slice(&[id.len().try_into().unwrap()]);
        bytes.extend_from_slice(id);
    }
    bytes.extend_from_slice(&[0]);
    let length = u16::try_from(MIN_DATAGRAM_SIZE - bytes.len() - size_of::<u16>()).unwrap();
    bytes.extend_from_slice(&(0x4000 | length).to_be_bytes());
    let number_at = bytes.len();
    bytes.extend_from_slice(&[0; PACKET_NUMBER_LEN]);
    let payload_at = bytes.len();
    write_crypto_frame(
        &mut bytes,
        CryptoFrame::new(
            VarIntField::shortest(VarInt::ZERO),
            VarIntWidth::shortest(VarInt::try_from(crypto.len()).unwrap()),
            crypto,
        )
        .unwrap(),
    );
    write_ack_frame(
        &mut bytes,
        AckFrame::from_packet_ranges(
            [acknowledged..=acknowledged],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap(),
    );
    bytes.resize(MIN_DATAGRAM_SIZE, 0);
    keys.packet()
        .seal(PacketNumber::ZERO, &mut bytes, payload_at)
        .unwrap();
    keys.header().apply(&mut bytes, number_at).unwrap();
    let Some(Ok(Packet::Protected(packet))) =
        into_packets(bytes, ConnectionIdLength::new(CLIENT_DCID.len()).unwrap()).next()
    else {
        panic!("the fixture made a protected Initial");
    };
    ReceivedPacket::new(packet, ArrivalFacts::new(link.clone(), ms(15), None))
}

fn server() -> (Driver<NativeChoices>, TestLink) {
    type Slots = TransportParameterSlots<ProtocolParts>;

    common::reset_links();
    advance_to(ms(0));
    let (start, args) = empty_server_args!(ProtocolParts).into_driver_inputs();
    let sakuya_connection::kind::BeforeInitialPath {
        mut driver,
        initial,
    } = sakuya_connection::kind::driver_before_initial_path::<NativeChoices, _, _>(
        TestClock,
        list![start, ()],
        list![args, datagram_args(), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let link = TestLink(link());
    driver
        .run_scoped::<Root, super::super::native_feedback::EnqueueInitialPath, _>(&root, |needs| {
            start_initial_path::<ServerChoices, ProtocolParts, EmptyPos>(
                needs,
                initial,
                SoleLogicalPath,
                link.clone(),
            );
        })
        .unwrap()
        .unwrap();
    let open = sakuya_connection::kind::Open::<ServerChoices, ProtocolParts>::at();
    driver
        .operate(&open, |mut view| {
            let peer = ViewField::<PeerTransportParameters<Slots>>::field_mut(&mut view);
            let mut slots = Slots::default();
            *Lookup::<Option<MaxDatagramFrameSize>, _>::get_mut(&mut slots) =
                Some(MaxDatagramFrameSize::new(VarInt::from_u32(1200)));
            *Lookup::<Option<InitialMaxStreamsBidi>, _>::get_mut(&mut slots) =
                Some(InitialMaxStreamsBidi::new(StreamCount::new(3).unwrap()));
            *Lookup::<Option<InitialMaxData>, _>::get_mut(&mut slots) =
                Some(InitialMaxData::new(VarInt::from_u32(1024)));
            *Lookup::<Option<InitialMaxStreamDataBidiRemote>, _>::get_mut(&mut slots) =
                Some(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(1024)));
            *peer = PeerTransportParameters::Known(slots);
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&root, |view| {
            view.requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::test_add_established(),
            ));
        })
        .unwrap()
        .unwrap();

    (driver, link)
}

fn write_datagram(driver: &mut Driver<NativeChoices>) -> (DatagramKey, Summary) {
    let layer = Layer::at();

    let mut bytes = BytesMut::new();
    let mut summaries = Vec::new();
    let key = driver
        .operate(&layer, |view| {
            let list_pat![queues, publisher] =
                view.into_fields::<List![NativeQueues, PublisherComponent]>();
            let publisher = publisher.publisher_mut();
            let queues = queues.test_queues_mut();
            let key = DatagramQueues::<Cause, QueueTypes>::send_held::<_, _, _>(
                queues,
                publisher,
                Bytes::from_static(b"data"),
                &Default::default(),
                &AnyActiveLinkPath,
            )
            .unwrap();
            let packet = OpenPacket::<_, InFlightClass, NotLast>::new(
                DatagramWrite {
                    room: MIN_DATAGRAM_SIZE,
                    bytes: &mut bytes,
                    summaries: &mut summaries,
                },
                &(),
            );
            let supplied = DatagramQueues::<Cause, QueueTypes>::supply_datagram::<_, _, _, _, _>(
                queues, publisher, key, packet,
            );
            assert_eq!(supplied.buffer_len(), b"\x31\x04data".len());
            key
        })
        .unwrap()
        .unwrap();
    assert_eq!(&bytes[..], b"\x31\x04data");
    assert!(matches!(
        summaries.as_slice(),
        [Sum2::V1(Sum1::V0(DatagramSummary { key: sent }))]
            if *sent == key
    ));
    (key, summaries.pop().unwrap())
}

/// Open a stream, write its data and FIN, and have the stream set write them
/// into `FRAMES` STREAM frames of four bytes each.
fn write_finished_stream<const FRAMES: usize>(
    driver: &mut Driver<NativeChoices>,
) -> (StreamId, [Summary; FRAMES]) {
    // the type, the Stream ID, the Offset, the Length and four bytes
    const ROOM: usize = 8;

    driver
        .operate(&Layer::at(), |view| {
            let list_pat![streams, publisher] = view.into_fields::<List![
                DriverStreamSetOf<ServerChoices, ProtocolParts>,
                PublisherComponent,
            ]>();
            let stream_id = {
                let layer = LentLayer::<_, PublisherOf<ServerChoices, ProtocolParts>, Cause>::over(
                    streams.streams_mut(),
                    publisher.publisher_mut(),
                );
                let (mut writer, _reader) = layer
                    .try_open_bi::<<ProtocolParts as StreamSetPositions>::Intent, role::Server>()
                    .expect("the peer grants a bidirectional stream");
                let data = b"data".repeat(FRAMES);
                let mut data = &data[..];
                assert!(matches!(
                    writer.poll_write_with(
                        &mut Context::from_waker(Waker::noop()),
                        &mut data,
                        &Default::default(),
                        &AnyActiveLinkPath,
                    ),
                    Poll::Ready(Ok(_))
                ));
                assert!(data.is_empty());
                writer.close().unwrap();
                writer.stream_id()
            };
            let summaries = core::array::from_fn(|index| {
                let mut bytes = BytesMut::new();
                let mut summaries = Vec::new();
                // the first frame has no Offset
                let room = ROOM - usize::from(index == 0);
                let packet = OpenPacket::<_, InFlightClass, NotLast>::new(
                    DatagramWrite {
                        room,
                        bytes: &mut bytes,
                        summaries: &mut summaries,
                    },
                    &(),
                );
                let _ = StreamSet::<Cause, QueueTypes, _>::supply_stream::<_, _, _, _, _>(
                    streams.streams_mut(),
                    publisher.publisher_mut(),
                    stream_id,
                    Default::default(),
                    packet,
                );
                let summary = summaries.pop().expect("the stream set wrote a frame");
                assert!(summaries.is_empty());
                let Sum2::V0(v1) = &summary else {
                    panic!("a STREAM frame is version 1's");
                };
                let written = get::<StreamSummary, _, _>(v1).expect("a STREAM frame");
                assert_eq!(written.stream_id, stream_id);
                assert_eq!(written.offset.get(), 4 * index as u64);
                assert_eq!(written.len, 4);
                assert_eq!(written.fin, index + 1 == FRAMES);
                summary
            });
            (stream_id, summaries)
        })
        .unwrap()
        .unwrap()
}

/// The streams whose sent data the server has seen acknowledged in full, in
/// the order it saw them.
fn streams_with_all_data_received() -> Vec<StreamId> {
    common::events::shared_recorded(Role::Server)
        .into_iter()
        .filter_map(|event| match event {
            SharedRecorded::StreamState {
                stream_id,
                change:
                    StreamStateChange::Sending {
                        new: Some(SendStreamState::DataRecvd),
                        ..
                    },
                ..
            } => Some(stream_id),
            _ => None,
        })
        .collect()
}

#[test]
fn one_initial_delivers_crypto_and_returns_the_acknowledged_datagram_summary() {
    let (mut driver, link) = server();
    let root = KeyAddress::<Root, Root>::here();
    let path = Path::at(SoleLogicalPath);
    let layer = Layer::at();
    let (key, summary) = write_datagram(&mut driver);
    // The fixture puts the genuine summary in the Initial journal to exercise
    // Initial ACK dispatch. A DATAGRAM frame is never sent on that wire level.
    let acknowledged = driver
        .operate(&path, |view| {
            let journals =
                ViewField::<PathSendJournalsOf<ServerChoices, ProtocolParts>>::into_field(view);
            let journal = journals.journals_mut().get_mut(Initial).unwrap();
            let mut attempt = journal.start_attempt(link.id().clone());
            let number = attempt.packet_number();
            attempt.record_frame(summary, true, true);
            let sealed = attempt
                .seal(MIN_DATAGRAM_SIZE, false, EcnMarking::NotEct)
                .unwrap();
            journal.sent(sealed, ms(1));
            number
        })
        .unwrap()
        .unwrap();
    let crypto = b"initial CRYPTO";
    let packet = driver
        .operate(&root, |view| {
            let keys = ViewField::<
                InitialKeySlot<InitialKeys<<ServerChoices as StateMakerChoices>::Crypto>>,
            >::into_field(view)
            .keys();
            initial_with_crypto_and_ack(keys.receive().unwrap(), &link, acknowledged, crypto)
        })
        .unwrap()
        .unwrap();
    advance_to(ms(15));
    let outcome = driver
        .run_scoped::<Path, ReceiveBatch, _>(&path, |mut phases| {
            receive_packet::<ServerChoices, ProtocolParts, _, _, _>(&mut phases, packet, |_| true)
        })
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        outcome,
        PacketOutcome::Processed {
            highest_numbered: true,
            non_probing: true
        }
    ));
    driver
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, ProtocolParts>::at(),
            |view| {
                let receiver =
                    ViewField::<CryptoReceiver<CryptoReceiveBufferOf<ServerChoices>>>::into_field(
                        view,
                    );
                assert_eq!(receiver.reading(), CryptoLevel::Initial);
                let mut received = Vec::new();
                assert_eq!(receiver.read_into(&mut received), crypto.len());
                assert_eq!(received.as_slice(), crypto);
            },
        )
        .unwrap()
        .unwrap();
    driver
        .operate(&layer, |view| {
            let list_pat![queues, publisher] =
                view.into_fields::<List![NativeQueues, PublisherComponent]>();
            let queues = queues.test_queues_mut();
            DatagramQueues::<Cause, QueueTypes>::layer_ended::<_, _>(
                queues,
                publisher.publisher_mut(),
                LayerEnd::ConnectionClosed(CloseReason::IdleTimeout),
            );
            let remains = DatagramQueues::<Cause, QueueTypes>::remains(queues);
            assert_eq!(
                remains.ticket_settlement(key),
                Some(DatagramSettlement::Acknowledged)
            );
        })
        .unwrap()
        .unwrap();
}

#[test]
fn an_ack_declares_the_earlier_datagram_lost_and_settles_its_ticket() {
    type LinkNode = LinkPath<ServerChoices, ProtocolParts>;
    type RecoveryNode = Recovery<ServerChoices, ProtocolParts>;

    let (mut driver, link) = server();
    let path = Path::at(SoleLogicalPath);
    let layer = Layer::at();
    let recovery = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
            link.id().clone(),
            KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
        ),
    );
    let (lost_key, lost) = write_datagram(&mut driver);
    let (acknowledged_key, acknowledged) = write_datagram(&mut driver);
    let sent_at = ms(1);
    let numbers = driver
        .operate(&path, |view| {
            let journals =
                ViewField::<PathSendJournalsOf<ServerChoices, ProtocolParts>>::into_field(view);
            let journal = journals.journals_mut().get_mut(ApplicationData).unwrap();
            let ping = || Summary::inject_summary(ProbePingSummary);
            [lost, ping(), ping(), acknowledged].map(|summary| {
                let mut attempt = journal.start_attempt(link.id().clone());
                let number = attempt.packet_number();
                attempt.record_frame(summary, true, true);
                let sealed = attempt
                    .seal(MIN_DATAGRAM_SIZE, false, EcnMarking::NotEct)
                    .unwrap();
                journal.sent(sealed, sent_at);
                number
            })
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&recovery, |view| {
            let losses =
                ViewField::<RecoveryLossDetection<ServerChoices, ProtocolParts>>::into_field(view);
            let detection = losses.0.get_mut(ApplicationData).unwrap();
            // Packet-threshold loss detection needs the accepted sequence, without
            // congestion charges from test packets.
            for number in numbers {
                detection.accept(number, sent_at, true, false, None);
            }
        })
        .unwrap()
        .unwrap();
    let at = ms(15);
    advance_to(at);
    let facts = DispatchFacts::new(
        ReceivedProtection::OneRtt { key_generation: 0 },
        cid(&SERVER_CID),
        at,
        link.id().clone(),
    );
    let [first, _, _, last] = numbers;
    let ack =
        AckFrame::from_packet_ranges([last..=last], VarIntField::shortest(VarInt::ZERO), None)
            .unwrap();
    driver
        .run_scoped::<Path, ReceiveFrameDispatch, _>(&path, |mut receivers| {
            receivers.dispatch(Sum2::V0(FrameRun::Ack(ack)), (&facts, false))
        })
        .unwrap()
        .unwrap()
        .unwrap();

    driver
        .operate(&path, |view| {
            let journals =
                ViewField::<PathSendJournalsOf<ServerChoices, ProtocolParts>>::into_field(view);
            let journal = journals.journals_mut().get_mut(ApplicationData).unwrap();
            let record = journal.take_acknowledged(&(first..=first)).next().unwrap();
            assert!(matches!(
                record.state,
                sakuya_recovery_v1::send_journals::SentPacketState::Lost { .. }
            ));
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&layer, |view| {
            let queues = ViewField::<NativeQueues>::into_field(view).test_queues_mut();
            // This is the fixture's last look at the tickets. Taking their
            // progress table does not settle them, so an in-flight ticket
            // still reads Sent if the loss feedback was omitted.
            let tickets = DatagramQueues::<Cause, QueueTypes>::remains(queues);
            assert_eq!(tickets.ticket_state(lost_key), Some(DatagramState::Lost));
            assert_eq!(
                tickets.ticket_state(acknowledged_key),
                Some(DatagramState::Acknowledged)
            );
        })
        .unwrap()
        .unwrap();
}

/// Sends `packets`, each with the frames of its summaries, and has one ACK
/// acknowledge all of them.
fn send_and_acknowledge(
    driver: &mut Driver<NativeChoices>,
    link: &TestLink,
    packets: Vec<Vec<Summary>>,
) {
    type LinkNode = LinkPath<ServerChoices, ProtocolParts>;
    type RecoveryNode = Recovery<ServerChoices, ProtocolParts>;

    let path = Path::at(SoleLogicalPath);
    let recovery = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
            link.id().clone(),
            KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
        ),
    );
    let sent_at = ms(1);
    let numbers = driver
        .operate(&path, |view| {
            let journals =
                ViewField::<PathSendJournalsOf<ServerChoices, ProtocolParts>>::into_field(view);
            let journal = journals.journals_mut().get_mut(ApplicationData).unwrap();
            packets
                .into_iter()
                .map(|summaries| {
                    let mut attempt = journal.start_attempt(link.id().clone());
                    let number = attempt.packet_number();
                    for summary in summaries {
                        attempt.record_frame(summary, true, true);
                    }
                    let sealed = attempt
                        .seal(MIN_DATAGRAM_SIZE, false, EcnMarking::NotEct)
                        .unwrap();
                    journal.sent(sealed, sent_at);
                    number
                })
                .collect::<Vec<_>>()
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&recovery, |view| {
            let losses =
                ViewField::<RecoveryLossDetection<ServerChoices, ProtocolParts>>::into_field(view);
            let detection = losses.0.get_mut(ApplicationData).unwrap();
            for number in &numbers {
                detection.accept(*number, sent_at, true, false, None);
            }
        })
        .unwrap()
        .unwrap();
    assert_eq!(streams_with_all_data_received(), []);
    let at = ms(15);
    advance_to(at);
    let facts = DispatchFacts::new(
        ReceivedProtection::OneRtt { key_generation: 0 },
        cid(&SERVER_CID),
        at,
        link.id().clone(),
    );
    let (first, last) = (numbers[0], *numbers.last().unwrap());
    let ack =
        AckFrame::from_packet_ranges([first..=last], VarIntField::shortest(VarInt::ZERO), None)
            .unwrap();
    driver
        .run_scoped::<Path, ReceiveFrameDispatch, _>(&path, |mut receivers| {
            receivers.dispatch(Sum2::V0(FrameRun::Ack(ack)), (&facts, false))
        })
        .unwrap()
        .unwrap()
        .unwrap();
}

/// Every ticket of `keys` is acknowledged. This takes the queues' tickets, so
/// it comes last. It settles none of them: a datagram whose delivery was not
/// returned is not acknowledged here.
fn assert_acknowledged(driver: &mut Driver<NativeChoices>, keys: &[DatagramKey]) {
    driver
        .operate(&Layer::at(), |view| {
            let queues = ViewField::<NativeQueues>::into_field(view).test_queues_mut();
            let tickets = DatagramQueues::<Cause, QueueTypes>::remains(queues);
            for key in keys {
                assert_eq!(
                    tickets.ticket_state(*key),
                    Some(DatagramState::Acknowledged)
                );
            }
        })
        .unwrap()
        .unwrap();
}

#[test]
fn an_ack_delivers_stream_frames_and_other_frames_interleaved_across_packets() {
    let (mut driver, link) = server();
    let (a, [stream_a]) = write_finished_stream(&mut driver);
    let (first_key, first_datagram) = write_datagram(&mut driver);
    let (b, [stream_b]) = write_finished_stream(&mut driver);
    let (c, [stream_c]) = write_finished_stream(&mut driver);
    let (second_key, second_datagram) = write_datagram(&mut driver);
    let ping = Summary::inject_summary(ProbePingSummary);

    send_and_acknowledge(
        &mut driver,
        &link,
        vec![
            vec![stream_a, first_datagram, stream_b],
            vec![stream_c, ping, second_datagram],
        ],
    );

    assert_eq!(streams_with_all_data_received(), [a, b, c]);
    assert_acknowledged(&mut driver, &[first_key, second_key]);
}

#[test]
fn an_ack_delivers_data_that_one_packet_after_another_continues() {
    let (mut driver, link) = server();
    let (a, [first, second, third, last]) = write_finished_stream(&mut driver);
    let (key, datagram) = write_datagram(&mut driver);
    let (b, [stream_b]) = write_finished_stream(&mut driver);
    let ping = Summary::inject_summary(ProbePingSummary);

    send_and_acknowledge(
        &mut driver,
        &link,
        vec![
            vec![first],
            vec![ping, second],
            vec![datagram, third],
            vec![last, stream_b],
        ],
    );

    assert_eq!(streams_with_all_data_received(), [a, b]);
    assert_acknowledged(&mut driver, &[key]);
}
