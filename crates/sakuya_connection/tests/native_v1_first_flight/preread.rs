use core::{pin::pin, task::Poll};

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use sakuya_connection::v1::{
    dispatch::FrameNotPermittedError,
    error::{ConnectionError, V1ConnectionErrorOf},
    first_flight::{FirstFlightReadState, PacketLayout, ReadFirstFlightError, read_first_flight},
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_ring::RingBackend;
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
    FirstFlightReadState::new(
        &RingBackend,
        &cid(&CLIENT_DCID),
        &server_capacities(),
        MaxAckRanges::DEFAULT,
        16,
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
