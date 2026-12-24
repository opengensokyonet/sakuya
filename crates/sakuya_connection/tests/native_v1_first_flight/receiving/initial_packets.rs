use kasen_handshake::crypto_stream::CryptoLevel;
use sakuya_connection::v1::{
    CryptoSendBufferOf,
    connection_ids::PeerHandshakeConnectionId,
    crypto::{CryptoFrameError, send::CryptoSender},
};
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    frame::{FrameType, set::FrameKind},
    packet_number::PacketNumber,
};

use super::*;

const PING: &[u8] = &[0x01];

pub(super) fn server() -> (Server, Routing, TestLinkId) {
    advance_to(ms(0));
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    (
        start_server(
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &routing,
            &link,
            16,
        ),
        routing,
        link,
    )
}

pub(super) fn poll_after(
    driver: &mut Server,
    outer: &Outer,
    routing: &Routing,
    over: &TestLinkId,
    datagram: Bytes,
    at: Duration,
) {
    advance_to(at);
    routing.deliver(datagram, over);
    assert!(outer.poll(driver).is_pending());
}

pub(super) fn is_open(server: &mut Server) -> bool {
    server
        .operate(&KeyAddress::here(), |view| {
            !ViewField::<CloseReasonRecord<CloseCauseOf<ServerChoices, Parts>>>::field(&view)
                .is_written()
        })
        .unwrap()
        .unwrap()
}

pub(super) fn local_error(
    server: &mut Server,
    check: impl FnOnce(&V1ConnectionErrorOf<Parts>) -> bool,
) {
    server
        .operate(&KeyAddress::here(), |view| {
            let reason =
                ViewField::<CloseReasonRecord<CloseCauseOf<ServerChoices, Parts>>>::field(&view)
                    .reason();
            let Some(CloseReason::Local(cause)) = reason else {
                panic!("expected a local close: {reason:?}");
            };
            let LocalCloseCause::Connection(error) = cause.as_ref() else {
                panic!("expected a connection error: {cause:?}");
            };
            assert!(
                check(get::<V1ConnectionErrorOf<Parts>, _, _>(&error.0).unwrap()),
                "{error:?}"
            );
        })
        .unwrap()
        .unwrap();
}

pub(super) fn assert_drop(level: EncryptionLevel, reason: &str) {
    let recorded = events::recorded(Role::Server);
    assert!(
        recorded
            .iter()
            .any(|event| matches!(event, events::Recorded::Dropped {
        level: Some(actual), reason: text,
    } if *actual == level && text == reason)),
        "{recorded:?}"
    );
}

#[test]
fn the_connection_receives_crypto_data_as_its_side_does() {
    let (mut server, routing, link) = server();
    server
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |mut view| {
                let receiver =
                    ViewField::<CryptoReceiver<CryptoReceiveBufferOf<ServerChoices>>>::field_mut(
                        &mut view,
                    );
                assert!(matches!(
                    receiver.receive_frame(CryptoLevel::OneRtt, VarInt::ZERO, b"refused"),
                    Err(CryptoFrameError::Refused)
                ));
            },
        )
        .unwrap()
        .unwrap();
    let keys = PacketKeys::new();
    poll_after(
        &mut server,
        &Outer::new(),
        &routing,
        &link,
        padded_initial(0, &crypto(0, b"hello"), &keys.client_initial),
        ms(5),
    );
    assert_eq!(crypto_bytes(&mut server), b"hello");
}

#[test]
fn an_initial_packet_is_processed_once() {
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    let keys = PacketKeys::new();
    let first = padded_initial(0, &crypto(0, b"hello"), &keys.client_initial);
    poll_after(&mut server, &outer, &routing, &link, first.clone(), ms(5));
    assert_eq!(crypto_bytes(&mut server), b"hello");
    assert_eq!(idle_deadline(&mut server), Some(ms(30_005)));
    assert_initial_ack_and_credit(&mut server, &link, first.len(), &keys.server_initial, 0..=0);
    poll_after(&mut server, &outer, &routing, &link, first, ms(7));
    assert_drop(EncryptionLevel::Initial, "Duplicate");
    assert_eq!(idle_deadline(&mut server), Some(ms(30_005)));
    assert!(crypto_bytes(&mut server).is_empty());
    assert!(common::take_sent().is_empty());

    let mut corrupted = padded_initial(1, &crypto(5, b"unexpected"), &keys.client_initial).to_vec();
    *corrupted.last_mut().unwrap() ^= 1;
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        Bytes::from(corrupted),
        ms(9),
    );
    assert_drop(EncryptionLevel::Initial, "PayloadNotOpened");
    assert_eq!(received(), [(EncryptionLevel::Initial, 0)]);
    assert_eq!(idle_deadline(&mut server), Some(ms(30_005)));
    assert!(crypto_bytes(&mut server).is_empty());
}

#[test]
fn a_packet_needs_a_frame_and_padding_is_one() {
    assert!(FrameType::Padding.is_probing());
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    let keys = PacketKeys::new();
    let first = padded_initial(0, &[0], &keys.client_initial);
    poll_after(&mut server, &outer, &routing, &link, first.clone(), ms(5));
    assert_eq!(received(), [(EncryptionLevel::Initial, 0)]);
    assert_eq!(idle_deadline(&mut server), Some(ms(30_005)));
    assert!(is_open(&mut server));
    assert!(
        common::take_sent().is_empty(),
        "PADDING does not elicit an ACK"
    );

    let empty = initial(cid(&CLIENT_CID), 1, &[], 0, &keys.client_initial);
    let datagram = Bytes::from([empty.as_ref(), first.as_ref()].concat());
    check_idle_at_close(Some(ms(30_005)), || {
        check_crypto_at_close(b"", || {
            poll_after(&mut server, &outer, &routing, &link, datagram, ms(7));
        });
    });
    local_error(&mut server, |error| {
        matches!(
            error,
            ConnectionError::EmptyPacket {
                level: EncryptionLevel::Initial
            }
        )
    });
    assert_open_ended(&mut server);
}

#[test]
fn frames_before_one_not_permitted_are_handled_but_the_packet_is_not_recorded() {
    let (mut server, routing, link) = server();
    let keys = PacketKeys::new();
    let mut payload = crypto(0, b"hello");
    write_handshake_done_frame(&mut payload, HandshakeDoneFrame);
    check_idle_at_close(None, || {
        check_crypto_at_close(b"hello", || {
            poll_after(
                &mut server,
                &Outer::new(),
                &routing,
                &link,
                padded_initial(0, &payload, &keys.client_initial),
                ms(5),
            );
        });
    });
    local_error(&mut server, |error| {
        matches!(
            error,
            ConnectionError::FrameNotPermitted {
                frame_type,
                source: FrameNotPermittedError::NotAtLevel {
                    level: EncryptionLevel::Initial
                },
            } if frame_type.get() == 0x1e
        )
    });
    assert_open_ended(&mut server);
    let sent = opened_initials(common::take_sent(), &keys.server_initial);
    assert!(
        sent.iter()
            .flat_map(|packet| frames(&packet.payload))
            .all(|frame| !matches!(frame, FrameRun::Ack(_)))
    );
}

#[test]
fn the_first_ack_respects_the_accepted_range_limit_without_reopening_old_packets() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let hello = client_hello();
    let first = padded_initial(0, &crypto(0, &hello[..20]), &keys.client_initial);
    let last = padded_initial(2, &crypto(20, &hello[20..]), &keys.client_initial);
    let bytes = first.len() + last.len();
    let link = link();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut read = preread::state();
    let outer = Outer::new();
    assert!(matches!(
        outer.poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
            &mut read,
            [arrived(first.clone(), &link), arrived(last, &link)],
            &mut receiver,
            MessageLimits::default(),
        ))),
        Poll::Ready(Ok(()))
    ));
    assert!(read.first_client_hello().is_some());
    let mut args = server_args(FirstFlight::Read(read), receiver, &routing);
    args.state.max_ack_ranges = MaxAckRanges::new(NonZeroUsize::MIN);
    let mut server = build_server(args, &link);
    assert!(outer.poll(&mut server).is_pending());
    assert_eq!(
        received(),
        [(EncryptionLevel::Initial, 0), (EncryptionLevel::Initial, 2)]
    );
    assert_initial_ack_and_credit(&mut server, &link, bytes, &keys.server_initial, 2..=2);

    // The range no longer reported must not be accepted again. A late
    // packet in the gap above it can still join the retained range.
    poll_after(&mut server, &outer, &routing, &link, first, ms(5));
    assert_drop(EncryptionLevel::Initial, "Duplicate");
    assert!(common::take_sent().is_empty());
    let gap = padded_initial(1, PING, &keys.client_initial);
    poll_after(&mut server, &outer, &routing, &link, gap, ms(7));
    assert_eq!(
        received(),
        [
            (EncryptionLevel::Initial, 0),
            (EncryptionLevel::Initial, 2),
            (EncryptionLevel::Initial, 1),
        ]
    );
    assert_ack_ranges(
        &opened_initials(common::take_sent(), &keys.server_initial),
        1..=2,
    );
}

#[test]
fn past_the_limit_of_ack_ranges_the_oldest_goes_and_what_lies_below_it_is_a_duplicate() {
    advance_to(ms(0));
    let link = link();
    let keys = PacketKeys::new();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut args = server_args(FirstFlight::Datagrams(Vec::new()), receiver, &routing);
    args.state.max_ack_ranges = MaxAckRanges::new(NonZeroUsize::MIN);
    let mut server = build_server(args, &link);
    let outer = Outer::new();
    let packet = |number| padded_initial(number, PING, &keys.client_initial);
    let size = packet(1).len();
    poll_after(&mut server, &outer, &routing, &link, packet(1), ms(5));
    assert_initial_ack_and_credit(&mut server, &link, size, &keys.server_initial, 1..=1);
    poll_after(&mut server, &outer, &routing, &link, packet(3), ms(6));
    let second = opened_initials(common::take_sent(), &keys.server_initial);
    assert_ack_ranges(&second, 3..=3);
    assert_eq!(idle_deadline(&mut server), Some(ms(30_006)));

    poll_after(&mut server, &outer, &routing, &link, packet(0), ms(8));
    assert_drop(EncryptionLevel::Initial, "Duplicate");
    assert_eq!(idle_deadline(&mut server), Some(ms(30_006)));
    assert!(common::take_sent().is_empty());
    poll_after(&mut server, &outer, &routing, &link, packet(2), ms(9));
    let sent = opened_initials(common::take_sent(), &keys.server_initial);
    assert_ack_ranges(&sent, 2..=3);
    assert_eq!(
        received(),
        [
            (EncryptionLevel::Initial, 1),
            (EncryptionLevel::Initial, 3),
            (EncryptionLevel::Initial, 2)
        ]
    );
    assert_eq!(idle_deadline(&mut server), Some(ms(30_009)));
}

#[derive(Debug)]
struct SentInitial {
    destination: ConnectionId,
    source: ConnectionId,
    number: PacketNumber,
    payload: Bytes,
    size: usize,
    at: Duration,
}

fn opened_initials(
    datagrams: Vec<(Duration, Bytes)>,
    keys: &DirectionKeys<AwsLcBackend>,
) -> Vec<SentInitial> {
    let mut opened = Vec::new();
    for (at, datagram) in datagrams {
        for packet in into_packets(datagram, cid(&CLIENT_CID).length()) {
            let Packet::Protected(ProtectedPacket::Initial(header, packet)) = packet.unwrap()
            else {
                continue;
            };
            let TypeFields::Initial { bounds, .. } = header.fields() else {
                unreachable!()
            };
            let number_at = bounds.packet_number_offset();
            let mut packet = packet.to_vec();
            let size = packet.len();
            let truncated = keys.header().remove(&mut packet, number_at).unwrap();
            let number = truncated.decode(None);
            let payload = keys
                .packet()
                .open(
                    number,
                    &mut packet,
                    number_at + truncated.encoded_len().get(),
                )
                .unwrap();
            opened.push(SentInitial {
                destination: *header.dcid(),
                source: *header.scid(),
                number,
                payload: Bytes::copy_from_slice(payload),
                size,
                at,
            });
        }
    }
    opened
}

fn frames(payload: &Bytes) -> impl Iterator<Item = FrameRun<Bytes>> {
    Frames::new(payload.clone(), PhantomData::<Parts>).map(|frame| {
        get::<FrameRun<Bytes>, _, _>(&frame.unwrap())
            .unwrap()
            .clone()
    })
}

fn assert_ack_ranges(packets: &[SentInitial], expected: RangeInclusive<u64>) {
    let acks: Vec<_> = packets
        .iter()
        .flat_map(|packet| frames(&packet.payload))
        .filter_map(|frame| match frame {
            FrameRun::Ack(ack) => Some(
                ack.packet_ranges()
                    .map(|range| range.start().get()..=range.end().get())
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        })
        .collect();
    assert_eq!(acks, [vec![expected]]);
}

#[test]
fn a_server_sends_with_the_source_connection_id_of_the_first_initial_packet_that_opens() {
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    let keys = PacketKeys::new();
    let peer = |server: &mut Server| {
        server
            .operate(&KeyAddress::<Root, Root>::here(), |view| {
                ViewField::<PeerHandshakeConnectionId>::field(&view).get()
            })
            .unwrap()
            .unwrap()
    };
    let first = |number, source| {
        initial(
            source,
            number,
            PING,
            MIN_DATAGRAM_SIZE,
            &keys.client_initial,
        )
    };
    assert_eq!(peer(&mut server), None);
    let mut corrupt = first(1, cid(&[0xbb; 8])).to_vec();
    *corrupt.last_mut().unwrap() ^= 1;
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        Bytes::from(corrupt),
        ms(5),
    );
    assert_drop(EncryptionLevel::Initial, "PayloadNotOpened");
    assert_eq!(peer(&mut server), None);
    assert!(common::take_sent().is_empty());

    let good = cid(&[0xaa; 8]);
    poll_after(&mut server, &outer, &routing, &link, first(2, good), ms(7));
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        first(3, cid(&[0xcc; 8])),
        ms(8),
    );
    assert_drop(EncryptionLevel::Initial, "OtherSourceConnectionId");
    assert_eq!(peer(&mut server), Some(good));
    assert_eq!(received(), [(EncryptionLevel::Initial, 2)]);
    let sent = opened_initials(common::take_sent(), &keys.server_initial);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].destination, good);
    assert_ack_ranges(&sent, 2..=2);
}

/// The endpoint registers the attempt by the source of the first packet, and
/// tells its later datagrams by it.
#[test]
fn packets_of_another_source_than_the_first_of_their_datagram_are_dropped() {
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    let keys = PacketKeys::new();
    let peer = |server: &mut Server| {
        server
            .operate(&KeyAddress::<Root, Root>::here(), |view| {
                ViewField::<PeerHandshakeConnectionId>::field(&view).get()
            })
            .unwrap()
            .unwrap()
    };
    let of_other_source = || -> Vec<EncryptionLevel> {
        events::recorded(Role::Server)
            .into_iter()
            .filter_map(|event| match event {
                events::Recorded::Dropped { level, reason }
                    if reason == "OtherSourceConnectionId" =>
                {
                    level
                }
                _ => None,
            })
            .collect()
    };
    let other = initial(
        cid(&[0xaa; 8]),
        1,
        PING,
        MIN_DATAGRAM_SIZE,
        &keys.client_initial,
    );
    let mut corrupt = padded_initial(0, PING, &keys.client_initial).to_vec();
    *corrupt.last_mut().unwrap() ^= 1;
    let mut corrupt_other = other.to_vec();
    *corrupt_other.last_mut().unwrap() ^= 1;
    let early = zero_rtt(PING, &keys.client_initial);
    let mut dropped = Vec::new();
    for (first, second, level, at) in [
        (&corrupt[..], &other[..], EncryptionLevel::Initial, 5),
        (&early[..], &other[..], EncryptionLevel::Initial, 6),
        (&corrupt_other[..], &early[..], EncryptionLevel::ZeroRtt, 7),
    ] {
        let datagram = Bytes::from([first, second].concat());
        poll_after(&mut server, &outer, &routing, &link, datagram, ms(at));
        assert_eq!(
            received(),
            [],
            "at {at} ms: {:?}",
            events::recorded(Role::Server)
        );
        dropped.push(level);
        assert_eq!(of_other_source(), dropped, "at {at} ms");
        assert_eq!(peer(&mut server), None);
    }

    let good = padded_initial(2, PING, &keys.client_initial);
    let datagram = Bytes::from([early.as_ref(), good.as_ref()].concat());
    poll_after(&mut server, &outer, &routing, &link, datagram, ms(8));
    assert_eq!(received(), [(EncryptionLevel::Initial, 2)]);
    assert_eq!(peer(&mut server), Some(cid(&CLIENT_CID)));

    // once the source is chosen, it decides instead of the first packet
    let good = padded_initial(3, PING, &keys.client_initial);
    let datagram = Bytes::from([other.as_ref(), good.as_ref()].concat());
    poll_after(&mut server, &outer, &routing, &link, datagram, ms(9));
    let expected = [2, 3].map(|number| (EncryptionLevel::Initial, number));
    assert_eq!(received(), expected);
}

#[test]
fn a_server_answers_the_first_initial_packet_with_an_ack_in_an_initial_packet() {
    let (mut server, routing, link) = server();
    let keys = PacketKeys::new();
    let datagram = padded_initial(0, PING, &keys.client_initial);
    let credit = datagram.len() * 3;
    poll_after(&mut server, &Outer::new(), &routing, &link, datagram, ms(5));
    let sent = common::take_sent();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let size = sent[0].1.len();
    let packets = opened_initials(sent, &keys.server_initial);
    let [packet] = packets.as_slice() else {
        panic!("expected one Initial: {packets:?}")
    };
    assert_eq!(packet.at, ms(5));
    assert_eq!(packet.destination, cid(&CLIENT_CID));
    assert_eq!(packet.source, cid(&SERVER_CID));
    assert_eq!(packet.number, PacketNumber::ZERO);
    assert_eq!(packet.payload.as_ref(), [0x02, 0, 0, 0, 0]);
    assert_eq!(packet.size, size);
    assert_eq!(size, 1 + 4 + 1 + 8 + 1 + 8 + 1 + 2 + 1 + 16 + 5);
    assert!(size < MIN_DATAGRAM_SIZE);
    assert!(size <= credit);
}

#[test]
fn crypto_data_written_is_gathered_and_sent_in_an_initial_packet() {
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    let keys = PacketKeys::new();
    server
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |mut view| {
                let sender =
                    ViewField::<CryptoSender<CryptoSendBufferOf<ServerChoices>>>::field_mut(
                        &mut view,
                    );
                let _ = sender.write(Bytes::from_static(b"server hello")).unwrap();
            },
        )
        .unwrap()
        .unwrap();
    advance_to(ms(4));
    assert!(outer.poll(&mut server).is_pending());
    assert!(common::take_sent().is_empty());
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        padded_initial(0, PING, &keys.client_initial),
        ms(5),
    );
    let sent = common::take_sent();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let sent = opened_initials(sent, &keys.server_initial);
    let crypto: Vec<_> = sent
        .iter()
        .flat_map(|packet| frames(&packet.payload))
        .filter_map(|frame| match frame {
            FrameRun::Crypto(frame) => Some((frame.offset().get(), frame.into_data())),
            _ => None,
        })
        .collect();
    assert_eq!(
        crypto,
        [(VarInt::ZERO, Bytes::from_static(b"server hello"))]
    );
}

#[test]
fn after_confirmation_only_long_headers_with_live_keys_need_the_peer_source_id() {
    use nitori_driver::request::NodeRequest;
    use sakuya_connection::{
        kind::ConnectionRequest,
        v1::keys::{InitialKeySlot, ZeroRttReceiving},
    };

    let (mut server, routing, link) = server();
    let outer = Outer::new();
    let keys = PacketKeys::new();
    let source = cid(&[0xaa; 8]);
    assert_ne!(source, cid(&CLIENT_CID));
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        initial(source, 0, PING, MIN_DATAGRAM_SIZE, &keys.client_initial),
        ms(5),
    );
    assert_eq!(received(), [(EncryptionLevel::Initial, 0)]);

    // Model the interval after confirmation but before 0-RTT retirement.
    let early = zero_rtt(PING, &keys.client_initial);
    server
        .operate(&KeyAddress::here(), |mut view| {
            let initial =
                ViewField::<InitialKeySlot<InitialKeys<AwsLcBackend>>>::field_mut(&mut view);
            assert!(initial.keys_mut().discard().is_some());
            let handshake = ViewField::<HandshakeKeys<AwsLcBackend>>::field_mut(&mut view);
            assert!(handshake.discard().is_some());
            let early = ViewField::<ZeroRttReceiving<AwsLcBackend, Duration>>::field_mut(&mut view);
            assert!(early.open(keys.client_initial).is_some());
            view.requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::test_end_handshake(),
            ));
        })
        .unwrap()
        .unwrap();
    poll_after(&mut server, &outer, &routing, &link, early, ms(6));
    assert_drop(EncryptionLevel::ZeroRtt, "OtherSourceConnectionId");
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        handshake(1, PING, &keys.client_handshake),
        ms(7),
    );
    assert_drop(EncryptionLevel::Handshake, "NoReceiveKeys");
}

#[test]
fn server_ignores_received_version_negotiation_packet() {
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    let keys = PacketKeys::new();

    // RFC 9368 §2.1 / RFC 9000 §6: a server MUST ignore Version Negotiation packets.
    let mut vn = vec![0x80, 0, 0, 0, 0];
    vn.push(SERVER_CID.len() as u8);
    vn.extend_from_slice(&SERVER_CID);
    vn.push(CLIENT_DCID.len() as u8);
    vn.extend_from_slice(&CLIENT_DCID);
    vn.extend_from_slice(&0x6b33_43cf_u32.to_be_bytes());

    poll_after(&mut server, &outer, &routing, &link, Bytes::from(vn), ms(5));
    assert!(is_open(&mut server));
    assert!(received().is_empty());

    // Subsequent valid Initial packets still open and deliver CRYPTO.
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        padded_initial(0, &crypto(0, b"after vn"), &keys.client_initial),
        ms(6),
    );
    assert!(is_open(&mut server));
    assert_eq!(received(), [(EncryptionLevel::Initial, 0)]);
    assert_eq!(crypto_bytes(&mut server), b"after vn");
}
