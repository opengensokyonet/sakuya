use core::{pin::pin, task::Poll};

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::error::ConnectionErrorOf;
use sakuya_connection::v1::{
    ack::AckError,
    close::TransportClose as _,
    crypto::InitialWindow,
    dispatch::FrameNotPermittedError,
    error::{ConnectionError, V1ConnectionErrorOf},
    first_flight::{
        FirstFlightReadParts, FirstFlightReadState, PacketLayout, ReadFirstFlightError,
        read_initial_with_for,
    },
    input::HeldInput,
};
use sakuya_connection_handshake::first_flight::read_first_flight;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind, receive_journals::MaxAckRanges,
};
use sakuya_stream_v1::connection::{ImmediateClose, TransportImmediateClose};
use sakuya_test_support::connection_driver::ServerChoices;
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire::parts::get;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        connection_close::{
            CloseErrorCode, ConnectionCloseFrame, codec::write_connection_close_frame,
        },
        stream::{StreamFrame, codec::write_stream_frame},
    },
    header::V1,
    packet_number::PacketNumber,
    stream_id::StreamId,
    transport_error::TransportErrorCode,
};

use super::{
    Parts,
    common::{Outer, advance_to, ms},
    fixtures::{CLIENT_CID, CLIENT_DCID, Routing, arrived, cid, link, server_capacities},
    packets::{PacketKeys, client_hello, crypto, initial, padded_initial, zero_rtt, zero_rtt_from},
};

#[path = "preread/retained.rs"]
mod retained;

pub(super) fn state() -> FirstFlightReadState<ServerChoices> {
    state_holding(16, 64 << 10)
}

/// A read state that holds at most `max_held_inputs` 0-RTT packets and
/// `max_held_input_bytes` bytes of them.
pub(super) fn state_holding(
    max_held_inputs: usize,
    max_held_input_bytes: usize,
) -> FirstFlightReadState<ServerChoices> {
    FirstFlightReadState::new(
        &AwsLcBackend,
        &cid(&CLIENT_DCID),
        &server_capacities(),
        MaxAckRanges::DEFAULT,
        max_held_inputs,
        max_held_input_bytes,
    )
}

#[test]
fn reading_the_first_flight_starts_with_taken_datagrams_and_keeps_the_layout() {
    let keys = PacketKeys::new();
    let hello = client_hello();
    let first = padded_initial(0, &crypto(0, &hello[..20]), &keys.client_initial);
    let mut following = crypto(20, &hello[20..]);
    following.push(0x01); // PING
    let second = padded_initial(1, &following, &keys.client_initial);
    let early = zero_rtt(&[0x01], &keys.client_initial);
    let (first_size, initial_size) = (first.len(), second.len());
    let combined = Bytes::from([second.as_ref(), early.as_ref()].concat());
    let combined_size = combined.len();

    let first_link = link();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let mut state = state();
    state.keep_layout();
    advance_to(ms(1));
    let taken = arrived(first, &first_link);
    let outer = Outer::new();
    {
        let mut reading = pin!(read_first_flight::<ServerChoices, Parts, _, _>(
            &mut state,
            [taken],
            &mut receiver,
            MessageLimits::default(),
        ));
        assert!(outer.poll(&mut reading).is_pending());
        advance_to(ms(2));
        routing.deliver(combined, &first_link);
        assert!(matches!(outer.poll(&mut reading), Poll::Ready(Ok(()))));
    }
    assert_eq!(state.received_bytes(), first_size + combined_size);
    assert_eq!(
        state.first_client_hello().unwrap().encoded().encoded(),
        hello.as_slice()
    );
    let layout = state.layout().unwrap().clone();
    assert_eq!(layout.token(), Some(&Bytes::new()));
    let [first, second] = layout.datagrams() else {
        panic!("expected two datagrams: {layout:?}");
    };
    assert_eq!(first.size(), first_size);
    assert_eq!(second.size(), combined_size);
    let [PacketLayout::Initial(first)] = first.packets() else {
        panic!("expected one Initial packet: {first:?}");
    };
    let [PacketLayout::Initial(second), PacketLayout::ZeroRtt(0)] = second.packets() else {
        panic!("expected an Initial and a held 0-RTT packet: {second:?}");
    };
    assert_eq!(first.packet_number().get(), 0);
    assert_eq!(first.length(), first_size);
    assert_eq!(first.crypto(), std::slice::from_ref(&(0..20)));
    assert!(!first.ping());
    assert_eq!(second.packet_number().get(), 1);
    assert_eq!(second.length(), initial_size);
    assert_eq!(
        second.crypto(),
        std::slice::from_ref(&(20..hello.len() as u64))
    );
    assert!(second.ping());
    let FirstFlightReadParts {
        first_client_hello: first,
        held,
        layout: kept,
    } = state.into_parts();
    assert_eq!(first.unwrap().encoded().encoded(), hello.as_slice());
    assert_eq!(held.len(), 1);
    assert_eq!(kept, Some(layout));
}

/// The sizes of the 0-RTT packets a read state holds after the first flight
/// of an Initial and two 0-RTT packets, each of `early_size` bytes, was
/// read into it.
fn held_zero_rtt_sizes(mut state: FirstFlightReadState<ServerChoices>) -> (usize, Vec<usize>) {
    let keys = PacketKeys::new();
    let hello = client_hello();
    let first = padded_initial(0, &crypto(0, &hello), &keys.client_initial);
    let early = zero_rtt(&[0x01], &keys.client_initial);
    let early_size = early.len();
    let datagram = Bytes::from([first.as_ref(), early.as_ref(), early.as_ref()].concat());
    let (_routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    advance_to(ms(1));
    let result = Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
        &mut state,
        [arrived(datagram, &link())],
        &mut receiver,
        MessageLimits::default(),
    )));
    assert!(matches!(result, Poll::Ready(Ok(()))));
    let held = state.into_parts().held;
    let sizes = held
        .iter()
        .map(|input| match input {
            HeldInput::Packet(packet) => packet.packet().bytes().len(),
            HeldInput::Candidate(_) => panic!("reading the first flight holds no candidate"),
        })
        .collect();
    (early_size, sizes)
}

#[test]
fn the_first_flight_holds_each_zero_rtt_packet_at_its_own_size() {
    let (size, held) = held_zero_rtt_sizes(state());
    assert_eq!(held, [size, size]);
}

#[test]
fn the_first_flight_drops_a_zero_rtt_packet_that_passes_the_limit_of_bytes() {
    // the size of the packet is not known before the packets are built:
    // the limit is read off a first reading, then one packet and a half
    // fits, and two fit exactly
    let (size, _) = held_zero_rtt_sizes(state());
    let (_, held) = held_zero_rtt_sizes(state_holding(16, size + size / 2));
    assert_eq!(held, [size]);
    let (_, held) = held_zero_rtt_sizes(state_holding(16, 2 * size));
    assert_eq!(held, [size, size]);
    let (_, held) = held_zero_rtt_sizes(state_holding(16, size - 1));
    assert!(held.is_empty());
}

#[test]
fn the_first_flight_drops_a_zero_rtt_packet_that_passes_the_limit_of_inputs() {
    let (size, held) = held_zero_rtt_sizes(state_holding(1, 64 << 10));
    assert_eq!(held, [size]);
    let (_, held) = held_zero_rtt_sizes(state_holding(0, 64 << 10));
    assert!(held.is_empty());
}

#[test]
fn reading_the_first_flight_drops_the_datagrams_of_another_link_or_source() {
    let keys = PacketKeys::new();
    let hello = client_hello();
    let first = padded_initial(0, &crypto(0, &hello[..20]), &keys.client_initial);
    let elsewhere = padded_initial(1, &[0x01], &keys.client_initial);
    let other_source = initial(
        cid(&[0xaa; CLIENT_CID.len()]),
        2,
        &[0x01],
        MIN_DATAGRAM_SIZE,
        &keys.client_initial,
    );
    let following = padded_initial(3, &crypto(20, &hello[20..]), &keys.client_initial);
    let size = first.len() + following.len();

    let first_link = link();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    for (packet, over, at) in [
        (first, first_link.clone(), ms(1)),
        (elsewhere, link(), ms(2)),
        (other_source, first_link.clone(), ms(3)),
        (following, first_link, ms(4)),
    ] {
        advance_to(at);
        routing.deliver(packet, &over);
    }
    let mut state = state();
    let result = Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
        &mut state,
        [],
        &mut receiver,
        MessageLimits::default(),
    )));
    assert!(matches!(result, Poll::Ready(Ok(()))));
    assert_eq!(
        state.first_client_hello().unwrap().encoded().encoded(),
        hello.as_slice()
    );
    assert_eq!(state.received_bytes(), size);
}

#[test]
fn reading_the_first_flight_ends_at_a_frame_an_initial_packet_cannot_carry() {
    let mut payload = Vec::new();
    let id = VarIntField::shortest(StreamId::from(VarInt::ZERO));
    let stream = StreamFrame::new(id, None, &b"invalid at Initial"[..], false).unwrap();
    write_stream_frame(&mut payload, stream.into_without_length().into());
    let packet = padded_initial(0, &payload, &PacketKeys::new().client_initial);
    let (_routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let mut state = state();
    let result = Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
        &mut state,
        [arrived(packet, &link())],
        &mut receiver,
        MessageLimits::default(),
    )));
    let Poll::Ready(Err(ReadFirstFlightError::Connection { source })) = result else {
        panic!("expected an Initial frame error: {result:?}");
    };
    assert!(matches!(
        get::<V1ConnectionErrorOf<Parts>, _, _>(&source.0),
        Some(ConnectionError::FrameNotPermitted {
            frame_type,
            source: FrameNotPermittedError::NotAtLevel {
                level: EncryptionLevel::Initial
            },
        }) if frame_type.get() == 0x08
    ));
    assert!(state.first_client_hello().is_none());
}

/// Reads the first flight of `datagrams` and returns the connection error it
/// ends with.
fn first_flight_error(
    state: &mut FirstFlightReadState<ServerChoices>,
    datagrams: impl IntoIterator<Item = Bytes>,
) -> ConnectionErrorOf<Parts> {
    let (_routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let link = link();
    let result = Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
        state,
        datagrams
            .into_iter()
            .map(|datagram| arrived(datagram, &link)),
        &mut receiver,
        MessageLimits::default(),
    )));
    let Poll::Ready(Err(ReadFirstFlightError::Connection { source })) = result else {
        panic!("expected a connection error: {result:?}");
    };
    source
}

#[test]
fn reading_the_first_flight_ends_at_an_ack_as_nothing_was_sent() {
    // the frame, its Largest Acknowledged, and whether it has ECN counts
    let cases: [(&[u8], u64, bool); 2] = [
        (&[0x02, 0, 0, 0, 0], 0, false),
        (&[0x03, 3, 0, 0, 0, 1, 0, 0], 3, true),
    ];
    let keys = PacketKeys::new();
    let hello = client_hello();
    for (ack, acknowledged, has_ecn_counts) in cases {
        let first = padded_initial(0, &crypto(0, &hello[..20]), &keys.client_initial);
        let mut payload = crypto(20, &hello[20..]);
        payload.extend_from_slice(ack);
        let second = padded_initial(1, &payload, &keys.client_initial);
        let size = first.len() + second.len();
        let mut state = state();
        state.keep_layout();

        let source = first_flight_error(&mut state, [first, second]);

        let error = get::<V1ConnectionErrorOf<Parts>, _, _>(&source.0).unwrap();
        assert!(
            matches!(
                error,
                ConnectionError::Ack {
                    source: AckError::UnsentPacketAcknowledged {
                        space: PacketNumberSpaceKind::Initial,
                        largest,
                        next: PacketNumber::ZERO,
                        ecn_counts,
                    },
                } if largest.get() == acknowledged && *ecn_counts == has_ecn_counts
            ),
            "{error:?}"
        );
        assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
        assert_eq!(error.frame_type(), Some(VarInt::from_u32(ack[0].into())));
        // the datagrams count, the packet that failed is not kept
        assert_eq!(state.received_bytes(), size);
        let [first, second] = state.layout().unwrap().datagrams() else {
            panic!("expected two datagrams");
        };
        assert_eq!(first.packets().len(), 1);
        assert_eq!(second.packets(), []);
        assert!(state.first_client_hello().is_none());
    }
}

#[test]
fn reading_the_first_flight_ends_at_an_ack_that_does_not_read() {
    // the First ACK Range passes packet number zero
    let packet = padded_initial(0, &[0x02, 0, 0, 0, 1], &PacketKeys::new().client_initial);

    let source = first_flight_error(&mut state(), [packet]);

    let error = get::<V1ConnectionErrorOf<Parts>, _, _>(&source.0).unwrap();
    assert!(
        matches!(error, ConnectionError::ReadFrameFields { .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), TransportErrorCode::FRAME_ENCODING_ERROR);
}

#[test]
fn reading_the_first_flight_ends_when_the_client_closes() {
    let code = TransportErrorCode::PROTOCOL_VIOLATION;
    let reason = b"client closed";
    let frame = ConnectionCloseFrame::new(
        CloseErrorCode::Transport {
            code: VarIntField::shortest(code),
            frame_type: VarIntField::shortest(VarInt::ZERO),
        },
        VarIntWidth::One,
        &reason[..],
    )
    .unwrap();
    let mut payload = Vec::new();
    write_connection_close_frame(&mut payload, frame);
    let packet = padded_initial(0, &payload, &PacketKeys::new().client_initial);
    let (_routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let mut state = state();
    let result = Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
        &mut state,
        [arrived(packet, &link())],
        &mut receiver,
        MessageLimits::default(),
    )));
    let Poll::Ready(Err(ReadFirstFlightError::PeerClosed { close })) = result else {
        panic!("expected the peer's close: {result:?}");
    };
    assert_eq!(
        close,
        ImmediateClose::Transport(TransportImmediateClose {
            code,
            frame_type: None,
            reason_phrase: Bytes::from_static(reason),
        })
    );
    assert!(state.first_client_hello().is_none());
}

#[test]
fn cancelling_read_first_flight_preserves_remaining_and_later_datagrams() {
    use sakuya_connection::v1::input::LogicalPathDatagramReceiver as _;

    let keys = PacketKeys::new();
    let hello = client_hello();
    let first = padded_initial(0, &crypto(0, &hello[..20]), &keys.client_initial);
    let second = padded_initial(1, &crypto(20, &hello[20..]), &keys.client_initial);
    let first_link = link();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let mut state = state();
    advance_to(ms(1));
    routing.deliver(first, &first_link);

    {
        let mut reading = pin!(read_first_flight::<ServerChoices, Parts, _, _>(
            &mut state,
            [],
            &mut receiver,
            MessageLimits::default(),
        ));
        assert!(Outer::new().poll(&mut reading).is_pending());
        // Drop the future before the second fragment completes the ClientHello.
    }

    advance_to(ms(2));
    routing.deliver(second.clone(), &first_link);
    assert_eq!(receiver.lock().len(), 1);
    assert_eq!(receiver.lock().taken_bytes(), 0);
    assert_eq!(receiver.lock().front().unwrap().bytes(), second.as_ref());
}

#[test]
fn completing_read_first_flight_puts_unread_batched_datagrams_back() {
    use sakuya_connection::v1::input::LogicalPathDatagramReceiver as _;

    let keys = PacketKeys::new();
    let hello = client_hello();
    let first = padded_initial(0, &crypto(0, &hello), &keys.client_initial);
    let extra = padded_initial(1, &[0x01], &keys.client_initial);
    let first_link = link();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    advance_to(ms(1));
    routing.deliver(first, &first_link);
    routing.deliver(extra.clone(), &first_link);

    let mut state = state();
    let result = Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
        &mut state,
        [],
        &mut receiver,
        MessageLimits::default(),
    )));
    assert!(matches!(result, Poll::Ready(Ok(()))));
    assert_eq!(receiver.lock().len(), 1);
    assert_eq!(receiver.lock().taken_bytes(), 0);
    assert_eq!(receiver.lock().front().unwrap().bytes(), extra.as_ref());

    // A second call has the message already. It must not wait for a new
    // one or take the next queued packet while looking for one.
    let bytes = state.received_bytes();
    let repeated = Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
        &mut state,
        [],
        &mut receiver,
        MessageLimits::default(),
    )));
    assert!(matches!(repeated, Poll::Ready(Ok(()))));
    assert_eq!(state.received_bytes(), bytes);
    assert_eq!(
        state.first_client_hello().unwrap().encoded().encoded(),
        hello.as_slice()
    );
    assert_eq!(receiver.lock().front().unwrap().bytes(), extra.as_ref());
}

#[test]
fn forged_long_headers_with_clear_fixed_bit_are_ignored_and_not_counted() {
    let keys = PacketKeys::new();
    let hello = client_hello();
    let mut forged_first = initial(
        cid(&[0xaa; CLIENT_CID.len()]),
        0,
        &[0x01],
        MIN_DATAGRAM_SIZE,
        &keys.client_initial,
    )
    .to_vec();
    forged_first[0] &= !sakuya_wire_v1::header::FIXED_BIT;

    let first_frag = padded_initial(0, &crypto(0, &hello[..20]), &keys.client_initial);
    let mut forged_same_scid =
        padded_initial(1, &crypto(20, &hello[20..]), &keys.client_initial).to_vec();
    forged_same_scid[0] &= !sakuya_wire_v1::header::FIXED_BIT;
    let second_frag = padded_initial(2, &crypto(20, &hello[20..]), &keys.client_initial);
    let expected_bytes = first_frag.len() + second_frag.len();

    let first_link = link();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    for (bytes, at) in [
        (Bytes::from(forged_first), ms(1)),
        (first_frag, ms(2)),
        (Bytes::from(forged_same_scid), ms(3)),
        (second_frag, ms(4)),
    ] {
        advance_to(at);
        routing.deliver(bytes, &first_link);
    }

    let mut state = state();
    let result = Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
        &mut state,
        [],
        &mut receiver,
        MessageLimits::default(),
    )));
    assert!(matches!(result, Poll::Ready(Ok(()))));
    assert_eq!(
        state.first_client_hello().unwrap().encoded().encoded(),
        hello.as_slice()
    );
    // Neither forged packet locked the attempt or counted toward received_bytes.
    assert_eq!(state.received_bytes(), expected_bytes);
}

#[test]
fn an_ordered_reader_keeps_its_prefix_and_buffered_tail_across_cancellation() {
    use sakuya_connection::v1::input::LogicalPathDatagramReceiver as _;

    let keys = PacketKeys::new();
    let hello = client_hello();
    let source = link();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let mut state = state();
    let packet = |number, offset, bytes: &[u8]| {
        padded_initial(number, &crypto(offset, bytes), &keys.client_initial)
    };
    advance_to(ms(1));
    let prefix = packet(0, 0, &hello[..3]);
    let tail = packet(1, 11, &hello[11..]);
    let taken_bytes = prefix.len() + tail.len();
    let mut read = Vec::new();
    let outer = Outer::new();
    {
        // The caller owns the progress. It can drain several short reads
        // before it needs a new datagram to fill a gap.
        let mut waiting = pin!(
            read_initial_with_for::<ServerChoices, Parts, _, _, _, _, ()>(
                &mut state,
                V1,
                [arrived(prefix, &source), arrived(tail, &source)],
                &mut receiver,
                |mut input, cx| loop {
                    let mut chunk = [0; 2];
                    let Poll::Ready(n) = input.poll_read(cx, &mut &mut chunk[..]) else {
                        return Poll::Pending;
                    };
                    assert!(n > 0);
                    read.extend_from_slice(&chunk[..n]);
                },
            )
        );
        assert!(outer.poll(&mut waiting).is_pending());
    }
    assert_eq!(state.received_bytes(), taken_bytes);
    assert_eq!(read.as_slice(), &hello[..3]);
    assert!(state.first_client_hello().is_none());
    let larger = InitialWindow::check(32 * 1024, hello.len()).unwrap();
    assert!(state.ensure_initial_window(larger).unwrap());

    // The first retransmission overlaps the consumed bytes. Once the gap
    // is filled, the tail from the original flight is still available.
    advance_to(ms(2));
    routing.deliver(packet(2, 0, &hello[..11]), &source);
    let extra = padded_initial(3, &[0x01], &keys.client_initial);
    routing.deliver(extra.clone(), &source);
    let result = outer.poll(&mut pin!(read_initial_with_for::<
        ServerChoices,
        Parts,
        _,
        _,
        _,
        _,
        _,
    >(
        &mut state,
        V1,
        [],
        &mut receiver,
        |mut input, cx| loop {
            let mut chunk = [0; 7];
            let Poll::Ready(n) = input.poll_read(cx, &mut &mut chunk[..]) else {
                return Poll::Pending;
            };
            assert!(n > 0);
            read.extend_from_slice(&chunk[..n]);
            if read.len() >= hello.len() {
                return Poll::Ready(read.len());
            }
        },
    )));
    assert!(matches!(result, Poll::Ready(Ok(n)) if n == hello.len()));
    assert_eq!(read, hello);
    assert!(state.first_client_hello().is_none());
    assert_eq!(receiver.lock().taken_bytes(), 0);
    assert_eq!(receiver.lock().front().unwrap().bytes(), extra.as_ref());
}

#[test]
fn the_default_reader_preserves_the_client_hello_error_source() {
    use kasen_handshake::{
        handshake::HandshakeError, message::MessageLimit, server::hello::ReadFirstClientHelloError,
    };

    let keys = PacketKeys::new();
    let hello = client_hello();
    let first = padded_initial(0, &crypto(0, &hello), &keys.client_initial);
    let size = first.len();
    let source = link();
    let (_routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let mut state = state();
    advance_to(ms(1));
    let limits = MessageLimits {
        client_hello: MessageLimit::new(1).unwrap(),
        ..MessageLimits::default()
    };
    let result = Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
        &mut state,
        [arrived(first, &source)],
        &mut receiver,
        limits,
    )));
    assert!(matches!(
        result,
        Poll::Ready(Err(ReadFirstFlightError::ClientHello {
            source: HandshakeError::Alert {
                source: ReadFirstClientHelloError::Message { .. },
            },
        }))
    ));
    assert_eq!(state.received_bytes(), size);
    assert!(state.first_client_hello().is_none());
}

#[test]
fn a_recognizer_can_decline_packet_decoding_after_the_identity_check() {
    use core::cell::Cell;
    use sakuya_connection::v1::input::LogicalPathDatagramReceiver as _;
    use sakuya_wire::version::Version;
    use sakuya_wire_v1::header::VersionRecognizer;

    #[derive(Clone, Copy)]
    struct Once<'a>(&'a Cell<usize>);

    impl VersionRecognizer for Once<'_> {
        type Version = V1;

        fn recognize(&self, version: Version) -> Option<V1> {
            let calls = self.0.get();
            self.0.set(calls + 1);
            if calls == 0 {
                V1.recognize(version)
            } else {
                None
            }
        }
    }

    let keys = PacketKeys::new();
    let hello = client_hello();
    let first = padded_initial(0, &crypto(0, &hello), &keys.client_initial);
    for queued in [false, true] {
        advance_to(ms(1));
        let source = link();
        let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
        let mut state = state();
        state.keep_layout();
        let taken = if queued {
            routing.deliver(first.clone(), &source);
            None
        } else {
            Some(arrived(first.clone(), &source))
        };
        let calls = Cell::new(0);
        let result = Outer::new().poll(&mut pin!(read_initial_with_for::<
            ServerChoices,
            Parts,
            _,
            _,
            _,
            _,
            (),
        >(
            &mut state,
            Once(&calls),
            taken,
            &mut receiver,
            |_, _| Poll::Pending,
        )));
        assert!(result.is_pending());
        assert_eq!(calls.get(), 2, "one identity check and one packet decode");
        assert!(receiver.lock().is_empty());
        assert_eq!(receiver.lock().taken_bytes(), 0);
        assert_eq!(state.received_bytes(), first.len());
        let [datagram] = state.layout().unwrap().datagrams() else {
            panic!("the matching datagram is counted exactly once");
        };
        assert_eq!(datagram.size(), first.len());
        assert!(datagram.packets().is_empty());

        // The identity still binds the attempt. Decoding failed before
        // packet-number admission, so the same Initial can now open.
        let other = initial(
            cid(&[0xaa; CLIENT_CID.len()]),
            0,
            &[0x01],
            MIN_DATAGRAM_SIZE,
            &keys.client_initial,
        );
        let result = Outer::new().poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
            &mut state,
            [arrived(other, &source), arrived(first.clone(), &source)],
            &mut receiver,
            MessageLimits::default(),
        )));
        assert!(matches!(result, Poll::Ready(Ok(()))));
        assert_eq!(state.received_bytes(), first.len() * 2);
        assert_eq!(
            state.first_client_hello().unwrap().encoded().encoded(),
            hello.as_slice()
        );
    }
}

#[test]
fn reading_the_first_flight_drops_the_packets_of_another_source_in_the_same_datagram() {
    let keys = PacketKeys::new();
    let hello = client_hello();
    // This Initial would complete the message if it were read.
    let other_source = initial(
        cid(&[0xaa; CLIENT_CID.len()]),
        1,
        &crypto(20, &hello[20..]),
        MIN_DATAGRAM_SIZE,
        &keys.client_initial,
    );
    let start = padded_initial(0, &crypto(0, &hello[..20]), &keys.client_initial);
    let early = zero_rtt(&[0x01], &keys.client_initial);
    let other_early = zero_rtt_from(
        cid(&[0xaa; CLIENT_CID.len()]),
        &[0x01],
        &keys.client_initial,
    );
    let others = [other_source.as_ref(), other_early.as_ref()].concat();
    let coalesced = [
        Bytes::from([start.as_ref(), &others].concat()),
        Bytes::from([early.as_ref(), start.as_ref(), &others].concat()),
    ];
    for (datagram, packets) in coalesced.into_iter().zip([1, 2]) {
        let first_link = link();
        let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
        let mut state = state();
        state.keep_layout();
        advance_to(ms(1));
        let taken = arrived(datagram, &first_link);
        let outer = Outer::new();
        {
            let mut reading = pin!(read_first_flight::<ServerChoices, Parts, _, _>(
                &mut state,
                [taken],
                &mut receiver,
                MessageLimits::default(),
            ));
            assert!(outer.poll(&mut reading).is_pending());
            let following = padded_initial(2, &crypto(20, &hello[20..]), &keys.client_initial);
            routing.deliver(following, &first_link);
            assert!(matches!(outer.poll(&mut reading), Poll::Ready(Ok(()))));
        }
        let [first, second] = state.layout().unwrap().datagrams() else {
            panic!("expected two datagrams: {:?}", state.layout());
        };
        assert_eq!(first.packets().len(), packets);
        assert_eq!(second.packets().len(), 1);
    }
}

#[test]
fn tightened_read_can_resume_and_reindex_held_packets() {
    use sakuya_connection::v1::first_flight::FirstFlight;
    let keys = PacketKeys::new();
    let keys = &keys.client_initial;
    let link = crate::fixtures::compatible_link();
    let (_, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let clear = crate::packets::clear_early(keys);
    let early = zero_rtt(&[1], keys);
    let mut state = state_holding(2, clear.len() + early.len());
    state.keep_layout();
    let mut read = |state: &mut FirstFlightReadState<ServerChoices>, packets: Vec<Bytes>| {
        let result = Outer::new().poll(&mut pin!(read_initial_with_for::<
            ServerChoices,
            Parts,
            _,
            _,
            _,
            _,
            _,
        >(
            state,
            V1,
            packets.into_iter().map(|bytes| arrived(bytes, &link)),
            &mut receiver,
            |_, _| Poll::Ready(())
        )));
        assert!(matches!(result, Poll::Ready(Ok(()))), "{result:?}");
    };
    read(
        &mut state,
        vec![crate::packets::clear_ping(0, keys), clear, early.clone()],
    );
    let FirstFlight::Read(mut state) = state.into_first_flight(false) else {
        panic!("read")
    };
    read(
        &mut state,
        vec![padded_initial(0, &[1], keys), early.clone()],
    );
    let FirstFlightReadParts { held, layout, .. } = state.into_parts();
    assert_eq!(held.len(), 2);
    let layout = layout.unwrap();
    let packets = layout
        .datagrams()
        .iter()
        .flat_map(|d| d.packets())
        .collect::<Vec<_>>();
    assert!(matches!(
        packets.as_slice(),
        [
            PacketLayout::ZeroRtt(0),
            PacketLayout::Initial(_),
            PacketLayout::ZeroRtt(1)
        ]
    ));
    for packet in packets {
        if let PacketLayout::ZeroRtt(i) = packet {
            let HeldInput::Packet(p) = &held[*i] else {
                panic!("held packet")
            };
            assert_eq!(p.packet().bytes().as_ref(), early.as_ref());
        }
    }
}

#[test]
fn consumed_prefix_and_set_suffix_survive_a_clear_ping_between_polls() {
    use sakuya_connection::v1::first_flight::FirstFlight;
    let keys = &PacketKeys::new().client_initial;
    let hello = client_hello();
    let link = crate::fixtures::compatible_link();
    let (routing, mut receiver) = Routing::with_reception(
        &[cid(&CLIENT_DCID)],
        &[8],
        V1,
        [sakuya_wire_v1::header::VERSION],
        true,
    );
    let mut state = state();
    let outer = Outer::new();
    {
        let prefix = padded_initial(0, &crypto(0, &hello[..4]), keys);
        let mut reading = pin!(read_first_flight::<ServerChoices, Parts, _, _>(
            &mut state,
            [arrived(prefix, &link)],
            &mut receiver,
            MessageLimits::default(),
        ));
        assert!(outer.poll(&mut reading).is_pending());
        routing.deliver(crate::packets::clear_ping(9, keys), &link);
        assert!(outer.poll(&mut reading).is_pending());
        routing.deliver(padded_initial(1, &crypto(4, &hello[4..]), keys), &link);
        assert!(matches!(outer.poll(&mut reading), Poll::Ready(Ok(()))));
    }
    assert_eq!(state.received_bytes(), 3 * MIN_DATAGRAM_SIZE);
    let FirstFlight::Read(strict) = state.into_first_flight(false) else {
        unreachable!()
    };
    assert_eq!(
        strict.first_client_hello().unwrap().encoded().encoded(),
        hello.as_slice()
    );
}

pub(super) fn read_past_strict_window(
    routing: &Routing,
    receiver: &mut crate::common::TestReceiver,
    link: &crate::common::TestLinkId,
) -> FirstFlightReadState<ServerChoices> {
    use sakuya_connection::v1::crypto::CryptoReceiveCapacities;
    let keys = &PacketKeys::new().client_initial;
    let mut state = FirstFlightReadState::new(
        &AwsLcBackend,
        &cid(&CLIENT_DCID),
        &CryptoReceiveCapacities::server_initial(InitialWindow::check(4096, 0).unwrap()),
        MaxAckRanges::DEFAULT,
        0,
        0,
    );
    let outer = Outer::new();
    let mut bytes = Vec::new();
    {
        let mut reading = pin!(
            read_initial_with_for::<ServerChoices, Parts, _, _, _, _, _>(
                &mut state,
                V1,
                [arrived(crate::packets::clear_ping(0, keys), link)],
                receiver,
                |mut input, cx| {
                    while bytes.len() < 4097 {
                        if input.poll_read(cx, &mut bytes).is_pending() {
                            return Poll::Pending;
                        }
                    }
                    Poll::Ready(())
                },
            )
        );
        assert!(outer.poll(&mut reading).is_pending());
        for n in 0..4 {
            routing.deliver(
                padded_initial(n + 1, &crypto(1024 * n as usize, &[7; 1024]), keys),
                link,
            );
            assert!(outer.poll(&mut reading).is_pending());
        }
        routing.deliver(padded_initial(5, &crypto(4096, &[7]), keys), link);
        let result = outer.poll(&mut reading);
        assert!(matches!(result, Poll::Ready(Ok(()))), "{result:?}");
    }
    assert_eq!(bytes, [7; 4097]);
    state
}

#[test]
fn strict_window_failure_waits_for_selection_and_survives_resumed_reads() {
    use sakuya_connection::v1::first_flight::FirstFlight;
    let link = crate::fixtures::compatible_link();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let state = read_past_strict_window(&routing, &mut receiver, &link);
    let FirstFlight::Read(mut strict) = state.into_first_flight(false) else {
        unreachable!()
    };
    for _ in 0..2 {
        let result = Outer::new().poll(&mut pin!(read_initial_with_for::<
            ServerChoices,
            Parts,
            _,
            _,
            _,
            _,
            (),
        >(
            &mut strict,
            V1,
            [],
            &mut receiver,
            |_, _| panic!("a failed history must not lend its reader")
        )));
        let Poll::Ready(Err(ReadFirstFlightError::Connection { source })) = result else {
            panic!("missing strict CRYPTO error: {result:?}");
        };
        let error = get::<V1ConnectionErrorOf<Parts>, _, _>(&source.0).unwrap();
        assert_eq!(error.code(), TransportErrorCode::CRYPTO_BUFFER_EXCEEDED);
    }
}
