//! Receive 1-RTT frames through the same routed path as the Initial.

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::HashAlgorithm;
use sakuya_connection::v1::keys::DirectionKeys;
use sakuya_packet_protection_v1::initial::INITIAL_AEAD;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_test_support::connection_driver::receive::{
    count_confirmations, saw_complete_stream, take_confirmation_count, take_watched_stream,
    watch_close_before_stream,
};
use sakuya_var_int::{VarIntField, VarIntWidth};
use sakuya_wire_v1::{
    frame::{
        connection_close::{
            CloseErrorCode, ConnectionCloseFrame, codec::write_connection_close_frame,
        },
        handshake_done::{HandshakeDoneFrame, codec::write_handshake_done_frame},
        stream::{StreamFrame, codec::write_stream_frame},
    },
    packet_number::PacketNumber,
    stream_id::StreamId,
};

use super::*;

fn established_connection() -> (
    Driver<ReceiveChoices>,
    Routing,
    TestLink,
    DirectionKeys<AwsLcBackend>,
) {
    let (mut driver, routing, link) = receiving_connection();
    let root = KeyAddress::<Root, Root>::here();
    let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
    let receive = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
    let wire_keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &receive);
    driver
        .operate(&root, |mut view| {
            let keys =
                ViewField::<v1::keys::OneRttKeys<AwsLcBackend, std::time::Duration>>::field_mut(
                    &mut view,
                );
            let _ = keys.install(AwsLcBackend, INITIAL_AEAD, send, receive);
            view.requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddEstablished,
            ));
        })
        .unwrap()
        .unwrap();
    (driver, routing, link, wire_keys)
}

fn protect(payload: &[u8], keys: &DirectionKeys<AwsLcBackend>) -> Bytes {
    let mut wire = vec![0b0100_0011]; // short header and four packet-number bytes
    wire.extend_from_slice(&CLIENT_CID);
    let number_at = wire.len();
    wire.extend_from_slice(&0_u32.to_be_bytes());
    let payload_at = wire.len();
    wire.extend_from_slice(payload);
    wire.resize(wire.len() + 16, 0);
    keys.packet
        .seal(PacketNumber::ZERO, &mut wire, payload_at)
        .unwrap();
    keys.header.apply(&mut wire, number_at).unwrap();
    Bytes::from(wire)
}

fn stream(payload: &mut Vec<u8>) -> StreamId {
    let id = StreamId::from(VarInt::from_u32(1)); // the server's first bidirectional stream
    let frame = StreamFrame::new(VarIntField::shortest(id), None, &b"stream"[..], true)
        .unwrap()
        .into_without_length();
    write_stream_frame(payload, frame.into());
    id
}

#[test]
fn handshake_done_reacts_to_the_confirmed_state() {
    let (mut driver, routing, link, keys) = established_connection();
    count_confirmations();
    let mut payload = Vec::new();
    write_handshake_done_frame(&mut payload, HandshakeDoneFrame);
    routing.deliver(protect(&payload, &keys), link.id());
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(take_confirmation_count(), Some(1));
}

#[test]
fn the_stream_frame_reaches_the_established_stream_set() {
    let (mut driver, routing, link, keys) = established_connection();
    let mut payload = Vec::new();
    let id = stream(&mut payload);
    routing.deliver(protect(&payload, &keys), link.id());
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert!(saw_complete_stream(id));
}

#[test]
fn a_stream_frame_without_an_established_layer_is_only_ignored_when_closing() {
    use core::marker::PhantomData;

    use sakuya_connection::{
        dispatch::{DispatchFacts, ReceivedProtection},
        kind::{Established, LogicalPath},
        v1::error::V1ConnectionErrorOf,
    };
    use sakuya_test_support::connection_driver::ReceiveBatch;
    use sakuya_wire::parts::uninject;
    use sakuya_wire_v1::frame::{FrameType, set::Frames};
    use v1::receive::process_driver::ReceivePacketPhases as _;

    type Path = LogicalPath<ReceiveClient, Parts>;
    type Layer = Established<ReceiveClient, Parts>;

    let (mut driver, _routing, link) = receiving_connection();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    assert_eq!(driver.operate(&layer, |_| ()).unwrap(), None);

    let mut payload = Vec::new();
    stream(&mut payload);
    let payload = Bytes::from(payload);
    let packet = DispatchFacts::new(
        ReceivedProtection::OneRtt { key_generation: 0 },
        cid(&CLIENT_CID),
        ms(0),
        link.id().clone(),
    );
    let mut dispatch = |closing| {
        let mut frames = Frames::new(payload.clone(), PhantomData::<Parts>);
        let frame = frames.next().expect("one STREAM frame").unwrap();
        assert!(frames.next().is_none());
        driver
            .run_scoped::<Path, ReceiveBatch, _>(&path, |mut loan| {
                loan.dispatch_frame(link.id(), frame, &packet, closing)
            })
            .unwrap()
            .expect("the logical path is live")
    };

    let error = dispatch(false).unwrap_err();
    assert!(matches!(
        uninject::<V1ConnectionErrorOf<Parts>, _, _>(error.0),
        Ok(v1::error::ConnectionError::NoEstablishedLayer { frame_type })
            if frame_type.kind() == FrameType::Stream
    ));
    dispatch(true).unwrap();
}

#[test]
fn a_stream_frame_after_the_peer_close_reaches_the_still_present_stream_set() {
    let (mut driver, routing, link, keys) = established_connection();
    let mut payload = Vec::new();
    let close = ConnectionCloseFrame::new(
        CloseErrorCode::Application {
            code: VarIntField::shortest(VarInt::from_u32(7).into()),
        },
        VarIntWidth::One,
        &b"peer closed"[..],
    )
    .unwrap();
    write_connection_close_frame(&mut payload, close);
    let id = stream(&mut payload);
    watch_close_before_stream(id);
    routing.deliver(protect(&payload, &keys), link.id());
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert!(take_watched_stream().is_none());
    assert_eq!(
        driver.operate(&KeyAddress::here(), |view| {
            let close_reason = ViewField::<
                v1::close::CloseReasonRecord<v1::CloseCauseOf<ReceiveClient, Parts>>,
            >::field(&view);
            matches!(close_reason.reason(), Some(CloseReason::Peer(_)))
        }),
        Ok(Some(true))
    );
    assert!(saw_complete_stream(id));
}
