//! Receive 1-RTT frames through the same routed path as the Initial.

use std::cell::Cell;

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::HashAlgorithm;
use nitori_driver::{
    need::{Mut, Pos, View},
    react::Reaction,
};
use sakuya_connection::v1::{
    component_events::{CloseReasonWritten, HandshakeConfirmed},
    confirmation::HandshakeConfirmation,
    events::{EventInitiator, StreamStateChange},
    keys::{DirectionKeys, OneRttKeys},
};
use sakuya_packet_protection_v1::initial::INITIAL_AEAD;
use sakuya_stream_v1::{connection::CloseReason, receive::ReceiveStreamState};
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

thread_local! {
    static CONFIRMATIONS: Cell<usize> = const { Cell::new(0) };
    static STREAM_AFTER_CLOSE: Cell<Option<StreamId>> = const { Cell::new(None) };
}

pub(super) struct ObserveConfirmation;

impl Reaction<HandshakeConfirmed> for ObserveConfirmation {
    type Needs = Ref<HandshakeConfirmation>;

    fn run<I: Pos>(state: View<'_, Self::Needs, I>, _: ()) {
        assert_eq!(*state, HandshakeConfirmation::Confirmed);
        CONFIRMATIONS.set(CONFIRMATIONS.get() + 1);
    }
}

type Reason = CloseReasonRecord<CloseCauseOf<ReceiveClient, Parts>>;

pub(super) struct ObserveCloseBeforeStream;

impl Reaction<CloseReasonWritten> for ObserveCloseBeforeStream {
    type Needs = Ref<Reason>;

    fn run<I: Pos>(reason: View<'_, Self::Needs, I>, _: ()) {
        if let Some(id) = STREAM_AFTER_CLOSE.take() {
            assert!(matches!(reason.reason(), Some(CloseReason::Peer(_))));
            assert!(!saw_complete_stream(id));
        }
    }
}

fn established_connection() -> (
    Driver<ReceiveChoices>,
    Routing,
    TestLink,
    DirectionKeys<RingBackend>,
) {
    let (mut driver, routing, link) = receiving_connection();
    let root = KeyAddress::<Root, Root>::here();
    let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
    let receive = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
    let wire_keys = DirectionKeys::derive(&RingBackend, INITIAL_AEAD, &receive);
    type Needs = HList![
        Mut<OneRttKeys<RingBackend, Duration>>,
        Requests<NodeRequest<Root, Root>>
    ];
    driver
        .operate::<Root, Needs, _, _, _>(&root, |hlist_pat![keys, requests]| {
            let _ = keys.install(RingBackend, INITIAL_AEAD, send, receive);
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddEstablished,
            ));
        })
        .unwrap()
        .unwrap();
    (driver, routing, link, wire_keys)
}

fn protect(payload: &[u8], keys: &DirectionKeys<RingBackend>) -> Bytes {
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

fn saw_complete_stream(id: StreamId) -> bool {
    events::shared_recorded(Role::Client).iter().any(|event| {
        matches!(event, events::SharedRecorded::StreamState {
            stream_id,
            change: StreamStateChange::Receiving { new: Some(ReceiveStreamState::DataRecvd), .. },
            trigger: EventInitiator::Remote,
        } if *stream_id == id)
    })
}

#[test]
fn handshake_done_reacts_to_the_confirmed_state() {
    let (mut driver, routing, link, keys) = established_connection();
    CONFIRMATIONS.set(0);
    let mut payload = Vec::new();
    write_handshake_done_frame(&mut payload, HandshakeDoneFrame);
    routing.deliver(protect(&payload, &keys), link.id());
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(CONFIRMATIONS.get(), 1);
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
    STREAM_AFTER_CLOSE.set(Some(id));
    routing.deliver(protect(&payload, &keys), link.id());
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert!(STREAM_AFTER_CLOSE.get().is_none());
    assert_eq!(
        driver.operate::<Root, Ref<Reason>, _, _, _>(&KeyAddress::here(), |r| {
            matches!(r.reason(), Some(CloseReason::Peer(_)))
        }),
        Ok(Some(true))
    );
    assert!(saw_complete_stream(id));
}
