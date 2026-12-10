//! How much memory a forwarding application's zero-copy writes keep alive
//! on the sending side of another connection, when that connection's peer
//! acknowledges all but the last byte of each write.
//!
//! The application reads STREAM data from connection A and writes each chunk
//! it reads to a stream of connection B as it is (`PageChunk` -> `Bytes`, via
//! `Buf::copy_to_bytes`), which the send buffer keeps without copying
//! (`OffsetMapStreamSendBuffer`, accounting by logical bytes until
//! acknowledged).
//!
//! Connection A uses the default receive composition (`PagedReceiveBuffer`,
//! `SlidingWindowAdvertisement`, and `FollowingTermination`, matching
//! `sakuya_connection`'s `streams/set_state.rs`, `new_receiving_end`): each
//! datagram is read out of the UDP binding's lent `UdpLentPayload` guard,
//! copied once as routing delivers it, and copied into A's 16 KiB pages.
//! Because A's chunks are smaller than one 16 KiB page, `read_chunk` copies
//! each delivered 32-byte chunk into a tight `PageChunk`, which `B.write`
//! turns into an exact-sized `Bytes` without pinning any 256 KiB UDP receive
//! block.
//!
//! Bounding how many logical unacknowledged bytes B's send buffer retains when
//! a peer refuses to acknowledge is left to the send-side budget design; this
//! test verifies that switching A to `PagedReceiveBuffer` eliminates
//! cross-connection pinning of 256 KiB UDP receive blocks while preserving
//! B's logical-byte accounting until acknowledgment.

#![cfg(target_os = "linux")]

mod retention;

use core::num::NonZeroUsize;
use std::sync::Arc;

use bytes::Bytes;
use retention::{BLOCK, CONNECTION_WINDOW, CloseCause, LiveBytes, STREAM_WINDOW, Wire, live, run};
use sakuya_receive_buffer_paged::PagedReceiveBuffer;
use sakuya_stream_sets::{
    receive::StreamReceiver,
    send::{StreamSender, termination::ResetOnAbandonTermination},
};
use sakuya_stream_v1::{
    connection_receive_flow::ConnectionReceiveFlowController,
    connection_send_credit::{
        AtomicConnectionCreditReservation, AtomicConnectionSendFlowController,
    },
    receive::{
        composition::ReceiveComposition, flow_control::SlidingWindowAdvertisement,
        read::ReadOutcome, termination::FollowingTermination,
    },
    send::{composition::SendComposition, flow_control::FullCeilingAdmission, write::WriteOutcome},
    send_buffer::offset_map::OffsetMapStreamSendBuffer,
    send_options::{SendOptions, destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode, frame::stream::StreamFrame, stream_id::StreamId,
};

#[global_allocator]
static ALLOCATOR: LiveBytes = LiveBytes;

/// The chunks forwarded, one per UDP receive block.
const CHUNKS: u32 = 64;

/// How many times every unacknowledged byte is declared lost.
const LOSSES: usize = 1000;

/// The STREAM data of each of A's datagrams.
const CHUNK_LEN: usize = 32;

type Receiver = StreamReceiver<
    ReceiveComposition<PagedReceiveBuffer, SlidingWindowAdvertisement, FollowingTermination>,
    CloseCause,
>;

type Options = SendOptions<Urgency, AnyActiveLinkPath>;

type Sender = StreamSender<
    SendComposition<
        OffsetMapStreamSendBuffer<Bytes, AtomicConnectionCreditReservation, Options>,
        FullCeilingAdmission,
        ResetOnAbandonTermination,
    >,
    AtomicConnectionSendFlowController,
    CloseCause,
>;

fn code() -> ApplicationErrorCode {
    ApplicationErrorCode::new(VarInt::from_u32(0))
}

fn receiver() -> Receiver {
    let window = VarInt::from_u32(STREAM_WINDOW);
    StreamReceiver::new(
        ReceiveComposition::new(
            PagedReceiveBuffer::new(),
            SlidingWindowAdvertisement::new(window),
            FollowingTermination::new(code()),
        ),
        window,
    )
}

/// The sender of B, under the limits B's peer grants: the default windows.
fn sender(connection: &Arc<AtomicConnectionSendFlowController>) -> Sender {
    StreamSender::new(
        StreamId::from_var_int(VarInt::from_u32(0)),
        VarInt::from_u32(STREAM_WINDOW),
        SendComposition::new(
            OffsetMapStreamSendBuffer::new(),
            FullCeilingAdmission::new(),
            ResetOnAbandonTermination::new(code(), code()),
        ),
        Arc::clone(connection),
    )
}

fn chunk_frame(offset: u32, data: &[u8]) -> StreamFrame<&[u8], impl Sized> {
    StreamFrame::new(
        VarIntField::shortest(StreamId::from_var_int(VarInt::from_u32(0))),
        Some(VarIntField::shortest(VarInt::from_u32(offset))),
        data,
        false,
    )
    .expect("a valid STREAM frame")
}

#[test]
fn partly_acknowledged_forwarded_chunks_pin_whole_receive_blocks() {
    run(async {
        let wire = Wire::new().await;
        let mut a_flow = ConnectionReceiveFlowController::new(VarInt::from_u32(CONNECTION_WINDOW));
        let mut a = receiver();
        let b_flow = Arc::new(AtomicConnectionSendFlowController::new(VarInt::from_u32(
            CONNECTION_WINDOW,
        )));
        let mut b = sender(&b_flow);
        let options = Options::new(Urgency::default(), AnyActiveLinkPath);
        let before = live();

        let mut offset = 0;
        for _ in 0..CHUNKS {
            let carrier = wire.carrier().await;
            a.on_stream_frame(chunk_frame(offset, &carrier[..CHUNK_LEN]), &mut a_flow)
                .expect("within both windows");
            drop(carrier);
            // the application forwards what A delivers
            let ReadOutcome::Data(mut chunk) =
                a.read_chunk(NonZeroUsize::MAX).expect("the stream is open")
            else {
                panic!("the chunk is delivered at once");
            };
            assert!(matches!(
                b.write(&mut chunk, &options),
                Ok(WriteOutcome::Written(_))
            ));
            // B sends it, and B's peer acknowledges all of it but the last byte
            let selected = b
                .select(&AnyActiveLinkPath, CHUNK_LEN)
                .expect("the write waits to be sent");
            let start = selected.offset;
            let last = start.saturating_add(VarInt::from_u32(CHUNK_LEN as u32 - 1));
            drop(selected);
            b.on_data_acknowledged(start..last);
            offset += CHUNK_LEN as u32;
            wire.fill().await;
        }
        a.report_release(&mut a_flow).expect("the same controller");

        // B's peer never acknowledges the last bytes: each loss puts them
        // back to wait, and they are selected again, as often as it happens
        let mut reselected = 0;
        for _ in 0..LOSSES {
            for index in 0..CHUNKS {
                let tail = VarInt::from_u32((index + 1) * CHUNK_LEN as u32 - 1);
                b.on_data_lost(tail..tail.saturating_add(VarInt::from_u32(1)));
            }
            while let Some(selected) = b.select(&AnyActiveLinkPath, CHUNK_LEN) {
                reselected += selected.bytes.len();
            }
        }

        let holding = live();
        let a_pages = a.parts().buffer.held_page_count();
        drop(a);
        let a_freed = holding - live();
        let unacknowledged: usize = b
            .composition()
            .buffer
            .retained()
            .map(|(_, bytes)| bytes.len())
            .sum();
        let b_state = b.send_state();
        let before_b = live();
        drop(b);
        let pinned = before_b - live();

        println!("chunks: {CHUNKS} of {CHUNK_LEN} bytes, one per block of {BLOCK} bytes");
        println!(
            "A: used {} bytes, released {} bytes, active pages {a_pages}; dropping A frees {a_freed} bytes",
            a_flow.used().get(),
            a_flow.released().get(),
        );
        println!(
            "B: written {} bytes, unacknowledged {unacknowledged} bytes",
            CHUNKS as usize * CHUNK_LEN
        );
        println!(
            "live heap while B holds them, over the start: {} bytes",
            holding - before
        );
        println!("freed by dropping B's stream sender: {pinned} bytes");
        println!(
            "pinned / unacknowledged: {:.0}",
            pinned as f64 / unacknowledged as f64
        );
        println!(
            "after {LOSSES} losses of each: {reselected} bytes selected again, the stream {:?}",
            b_state
        );

        assert_eq!(
            unacknowledged, CHUNKS as usize,
            "one byte of each write stays"
        );
        assert_eq!(
            a_pages, 1,
            "A keeps only the single partial 16 KiB page being written"
        );
        assert!(
            (0..=24 * 1024).contains(&a_freed),
            "dropping A freed {a_freed} bytes, expected at most one partial 16 KiB page + metadata"
        );
        assert!(
            pinned >= 0 && (pinned as usize) < BLOCK,
            "dropping B freed {pinned} bytes; B must not pin 256 KiB UDP receive blocks"
        );
        assert!(
            holding - before <= 6 * BLOCK as i64,
            "live heap growth {} exceeded UDP pool bound; blocks were not reclaimed",
            holding - before
        );
    });
}
