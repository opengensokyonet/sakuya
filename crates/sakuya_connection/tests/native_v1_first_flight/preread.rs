use core::{pin::pin, task::Poll};

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::v1::{
    dispatch::FrameNotPermittedError,
    error::{ConnectionError, V1ConnectionErrorOf},
    first_flight::{FirstFlightReadState, PacketLayout, ReadFirstFlightError, read_first_flight},
    input::HeldInput,
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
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
    stream_id::StreamId,
    transport_error::TransportErrorCode,
};

use super::{
    Parts,
    common::{Outer, advance_to, ms},
    fixtures::{CLIENT_CID, CLIENT_DCID, Routing, arrived, cid, link, server_capacities},
    packets::{PacketKeys, client_hello, crypto, initial, padded_initial, zero_rtt},
};

pub(super) fn state() -> FirstFlightReadState<ServerChoices> {
    state_holding(16, 64 << 10)
}

/// A read state that holds at most `max_held_inputs` 0-RTT packets and
/// `max_held_input_bytes` bytes of them.
fn state_holding(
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
        let mut reading = pin!(read_first_flight::<ServerChoices, Parts, _, _, _, _>(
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
    let (first, held, kept) = state.into_parts();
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
    let result = Outer::new().poll(&mut pin!(read_first_flight::<
        ServerChoices,
        Parts,
        _,
        _,
        _,
        _,
    >(
        &mut state,
        [arrived(datagram, &link())],
        &mut receiver,
        MessageLimits::default(),
    )));
    assert!(matches!(result, Poll::Ready(Ok(()))));
    let (_, held, _) = state.into_parts();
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
    let result = Outer::new().poll(&mut pin!(read_first_flight::<
        ServerChoices,
        Parts,
        _,
        _,
        _,
        _,
    >(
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
    let result = Outer::new().poll(&mut pin!(read_first_flight::<
        ServerChoices,
        Parts,
        _,
        _,
        _,
        _,
    >(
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
            source: FrameNotPermittedError::NotAtLevel {
                level: EncryptionLevel::Initial
            },
        })
    ));
    assert!(state.first_client_hello().is_none());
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
    let result = Outer::new().poll(&mut pin!(read_first_flight::<
        ServerChoices,
        Parts,
        _,
        _,
        _,
        _,
    >(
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
        let mut reading = pin!(read_first_flight::<ServerChoices, Parts, _, _, _, _>(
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
    let result = Outer::new().poll(&mut pin!(read_first_flight::<
        ServerChoices,
        Parts,
        _,
        _,
        _,
        _,
    >(
        &mut state,
        [],
        &mut receiver,
        MessageLimits::default(),
    )));
    assert!(matches!(result, Poll::Ready(Ok(()))));
    assert_eq!(receiver.lock().len(), 1);
    assert_eq!(receiver.lock().taken_bytes(), 0);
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
    let result = Outer::new().poll(&mut pin!(read_first_flight::<
        ServerChoices,
        Parts,
        _,
        _,
        _,
        _,
    >(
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
