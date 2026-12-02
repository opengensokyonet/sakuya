//! Dispatch CRYPTO and ACK from one protected Initial through the native receiver.

use bytes::BytesMut;
use datagram::{DatagramLayerRemains, send::DatagramSummary};
use kasen_handshake::engine::CryptoLevel;
use nitori_driver::need::EmptyPos;
use sakuya_connection::{
    feedback::FeedbackSummaryOf,
    kind::start_initial_path,
    send_strategy::AnyActiveLinkPath,
    v1::{
        keys::DirectionKeys,
        parameters::PeerTransportParameters,
        receive::{PacketOutcome, ReceivedPacket, process_driver::receive_packet},
    },
    write::{NotLast, OpenPacket, PacketWriting},
};
use sakuya_link::{ArrivalFacts, EcnMarking, Link, MIN_DATAGRAM_SIZE};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind::Initial,
    send_journals::{DequeSendAttempt, PacketSendAttempt, SendJournals},
};
use sakuya_stream_v1::connection::{CloseReason, LayerEnd};
use sakuya_var_int::{VarIntField, VarIntWidth};
use sakuya_wire::parts::{Lookup, Sum1, Sum2};
use sakuya_wire_v1::{
    connection_id::ConnectionIdLength,
    frame::{
        ack::{AckFrame, codec::write_ack_frame},
        crypto::{CryptoFrame, codec::write_crypto_frame},
        write::{FlightClass, InFlightClass},
    },
    header::VERSION,
    packet_number::PacketNumber,
    protected_packet::{Packet, into_packets},
    transport_parameters::TransportParameterSlots,
};

use super::super::native_feedback::ReceiveBatch;
use super::*;

type Summary = FeedbackSummaryOf<ServerChoices, ProtocolParts>;

struct DatagramWrite<'a> {
    bytes: &'a mut BytesMut,
    summaries: &'a mut Vec<Summary>,
}

impl PacketWriting for DatagramWrite<'_> {
    type Attempt = DequeSendAttempt<'static, Duration, Summary, common::TestLinkId>;
    type FillToken = ();

    fn room(&self, _: FlightClass) -> usize {
        MIN_DATAGRAM_SIZE - self.bytes.len()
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
    keys: &DirectionKeys<RingBackend>,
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
    keys.packet
        .seal(PacketNumber::ZERO, &mut bytes, payload_at)
        .unwrap();
    keys.header.apply(&mut bytes, number_at).unwrap();
    let Some(Ok(Packet::Protected(packet))) =
        into_packets(bytes, ConnectionIdLength::new(CLIENT_DCID.len()).unwrap()).next()
    else {
        panic!("the fixture made a protected Initial");
    };
    ReceivedPacket::new(packet, ArrivalFacts::new(link.clone(), ms(15), None))
}

#[test]
fn one_initial_delivers_crypto_and_returns_the_acknowledged_datagram_summary() {
    type Slots = TransportParameterSlots<ProtocolParts>;

    common::reset_links();
    advance_to(ms(0));
    let (start, args) = server_driver_args!(ProtocolParts).into_driver_inputs();
    let mut driver = Driver::<NativeChoices>::new(
        TestClock,
        list![start, ()],
        list![args, datagram_args(), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    let link = TestLink(link());
    driver
        .run_scoped::<Root, super::super::native_feedback::EnqueueInitialPath, _>(&root, |needs| {
            start_initial_path::<ServerChoices, ProtocolParts, EmptyPos>(
                needs,
                SoleLogicalPath,
                link.clone(),
            );
        })
        .unwrap()
        .unwrap();
    driver
        .operate(
            &root,
            |RootView {
                 peer_transport_parameters: peer,
                 requests,
                 ..
             }| {
                let mut slots = Slots::default();
                *Lookup::<Option<MaxDatagramFrameSize>, _>::get_mut(&mut slots) =
                    Some(MaxDatagramFrameSize::new(VarInt::from_u32(1200)));
                *peer = PeerTransportParameters::Known(slots);
                requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddEstablished,
                ));
            },
        )
        .unwrap()
        .unwrap();

    let mut bytes = BytesMut::new();
    let mut summaries = Vec::new();
    let key =
        driver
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
                    let publisher = publisher.publisher_mut();
                    let key = DatagramQueues::<Cause, QueueTypes>::send_held::<_, _>(
                        &mut queues.0,
                        publisher,
                        Bytes::from_static(b"data"),
                        &Default::default(),
                        &AnyActiveLinkPath,
                    )
                    .unwrap();
                    let packet = OpenPacket::<_, InFlightClass, NotLast>::new(
                        DatagramWrite {
                            bytes: &mut bytes,
                            summaries: &mut summaries,
                        },
                        &(),
                    );
                    let supplied = DatagramQueues::<Cause, QueueTypes>::supply_datagram::<
                        _,
                        _,
                        _,
                        _,
                        _,
                    >(&mut queues.0, publisher, key, packet);
                    assert_eq!(supplied.buffer_len(), b"\x31\x04data".len());
                    key
                },
            )
            .unwrap()
            .unwrap();
    assert_eq!(&bytes[..], b"\x31\x04data");
    assert!(matches!(
        summaries.as_slice(),
        [Sum2::V1(Sum1::V0(DatagramSummary { key: sent }))]
            if *sent == key
    ));
    // The fixture puts the genuine summary in the Initial journal to exercise
    // Initial ACK dispatch. A DATAGRAM frame is never sent on that wire level.
    let acknowledged = driver
        .operate(
            &path,
            |PathView {
                 send_journals: journals,
                 ..
             }| {
                let journal = journals.journals_mut().get_mut(Initial).unwrap();
                let mut attempt = journal.start_attempt(link.id().clone());
                let number = attempt.packet_number();
                attempt.record_frame(summaries.pop().unwrap(), true, true);
                let sealed = attempt
                    .seal(MIN_DATAGRAM_SIZE, false, EcnMarking::NotEct)
                    .unwrap();
                journal.sent(sealed, ms(1));
                number
            },
        )
        .unwrap()
        .unwrap();
    let crypto = b"initial CRYPTO";
    let packet = driver
        .operate(
            &root,
            |RootView {
                 initial_keys: keys, ..
             }| {
                initial_with_crypto_and_ack(keys.receive().unwrap(), &link, acknowledged, crypto)
            },
        )
        .unwrap()
        .unwrap();
    advance_to(ms(15));
    let outcome = driver
        .run_scoped::<Path, ReceiveBatch, _>(&path, |mut phases| {
            receive_packet::<ServerChoices, ProtocolParts, _, _>(&mut phases, packet, |_| true)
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
            &root,
            |RootView {
                 crypto_receiver: receiver,
                 ..
             }| {
                assert_eq!(receiver.reading(), CryptoLevel::Initial);
                let mut received = Vec::new();
                assert_eq!(receiver.read_into(&mut received), crypto.len());
                assert_eq!(received.as_slice(), crypto);
            },
        )
        .unwrap()
        .unwrap();
    driver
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
                DatagramQueues::<Cause, QueueTypes>::layer_ended::<_, _>(
                    &mut queues.0,
                    publisher.publisher_mut(),
                    LayerEnd::ConnectionClosed(CloseReason::IdleTimeout),
                );
                let remains = DatagramQueues::<Cause, QueueTypes>::remains(&mut queues.0);
                assert_eq!(
                    remains.ticket_settlement(key),
                    Some(DatagramSettlement::Acknowledged)
                );
            },
        )
        .unwrap()
        .unwrap();
}
