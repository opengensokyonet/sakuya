//! How much memory out-of-order STREAM data keeps alive on the receive path,
//! against how much the receive windows let the peer use, plus leak assertions
//! for the paged receive buffer, receive area (`BlockRecordQueue`), and
//! endpoint reflow/incoming byte quotas.
//!
//! Each piece is one byte of STREAM data, read out of a datagram the UDP
//! binding lent (`UdpLentPayload`), copied as routing copies kept datagrams
//! (see [`retention`]), and given as a borrowed slice to a stream receiver of
//! the default composition (`PagedReceiveBuffer`, `SlidingWindowAdvertisement`,
//! and `FollowingTermination`, matching `sakuya_connection`'s
//! `streams/set_state.rs`, `new_receiving_end`) under the default windows.
//!
//! The pieces sit above a gap at offset 0, so none is delivered.
//!
//! # Tight bound derivation (`PagedReceiveBuffer<16384>`)
//!
//! - Page size `PAGE_SIZE = 16_384` bytes (16 KiB).
//! - All 64 one-byte pieces at offsets `1..=64` fall inside page 0 (`[0, 16384)`),
//!   so `touched_pages == 1`.
//! - Each partial page allocates `PAGE_SIZE` bytes for the page payload
//!   (`16_384` B) plus a `PAGE_SIZE / 8 = 2_048` B bitmap (`Box<[u64]>` of
//!   `16_384 / 64 = 256` words).
//! - Allowing `CONTAINER_OVERHEAD = 4_096` bytes for the `BTreeMap` leaf node
//!   and `StreamReceiver`'s interval metadata gives a tight bound of
//!   `touched_pages * (PAGE_SIZE + PAGE_SIZE / 8) + CONTAINER_OVERHEAD = 22_528` B,
//!   preventing regression to the former ~16.8 MB UDP-block retention.

#![cfg(target_os = "linux")]
#![recursion_limit = "512"]

#[path = "retention/endpoint_reflow.rs"]
mod endpoint_reflow;
mod retention;

use core::num::NonZeroUsize;

use retention::{
    BLOCK, CARRIER_LEN, CONNECTION_WINDOW, CloseCause, LiveBytes, STREAM_WINDOW, Wire, live, run,
};
use sakuya_link::record_queue::{BlockRecordQueue, RecordQueue as _};
use sakuya_receive_buffer_paged::PagedReceiveBuffer;
use sakuya_stream_sets::receive::StreamReceiver;
use sakuya_stream_v1::{
    connection_receive_flow::ConnectionReceiveFlowController,
    receive::{
        composition::ReceiveComposition, flow_control::SlidingWindowAdvertisement,
        read::ReadOutcome, termination::FollowingTermination,
    },
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode, frame::stream::StreamFrame, stream_id::StreamId,
};

#[global_allocator]
static ALLOCATOR: LiveBytes = LiveBytes;

/// The pieces the attacker leaves, one per UDP receive block.
const PIECES: u32 = 64;

/// Default page size of `PagedReceiveBuffer` (16 KiB).
const PAGE_SIZE: usize = 16 * 1024;

/// 1 bit per byte bitmap allocation for an unfulfilled page (`2048` bytes).
const BITMAP_BYTES_PER_PAGE: usize = PAGE_SIZE / 8;

/// Fixed upper bound for `BTreeMap` node + receiver range-set container overhead.
const CONTAINER_OVERHEAD: usize = 4096;

/// Default block size of `BlockRecordQueue` used by connection receive areas.
const RECEIVE_AREA_BLOCK: usize = 16 * 1024;

type Receiver = StreamReceiver<
    ReceiveComposition<PagedReceiveBuffer, SlidingWindowAdvertisement, FollowingTermination>,
    CloseCause,
>;

fn receiver() -> Receiver {
    let window = VarInt::from_u32(STREAM_WINDOW);
    StreamReceiver::new(
        ReceiveComposition::new(
            PagedReceiveBuffer::new(),
            SlidingWindowAdvertisement::new(window),
            FollowingTermination::new(ApplicationErrorCode::new(VarInt::from_u32(0))),
        ),
        window,
    )
}

/// STREAM data of stream 0 at `offset`.
fn piece(offset: u32, data: &[u8]) -> StreamFrame<&[u8], impl Sized> {
    StreamFrame::new(
        VarIntField::shortest(StreamId::from_var_int(VarInt::from_u32(0))),
        Some(VarIntField::shortest(VarInt::from_u32(offset))),
        data,
        false,
    )
    .expect("a valid STREAM frame")
}

#[test]
fn out_of_order_pieces_pin_whole_receive_blocks() {
    run(async {
        let wire = Wire::new().await;
        let mut connection =
            ConnectionReceiveFlowController::new(VarInt::from_u32(CONNECTION_WINDOW));
        let mut stream = receiver();
        let before = live();

        for index in 0..PIECES {
            let carrier = wire.carrier().await;
            // above the gap at offset 0, one byte apart
            stream
                .on_stream_frame(piece(1 + index, &carrier[..1]), &mut connection)
                .expect("within both windows");
            drop(carrier);
            wire.fill().await;
        }

        let holding = live();
        let accounted = connection.used().get();
        let touched_pages = stream.parts().buffer.held_page_count();
        drop(stream);
        let pinned = holding - live();

        let tight_bound = touched_pages * (PAGE_SIZE + BITMAP_BYTES_PER_PAGE) + CONTAINER_OVERHEAD;
        // `ReceivePool` keeps at most 1 current block + 4 retired blocks (5 * 256 KiB);
        // 64 rounds (> 16 MiB total UDP traffic) must not retain 64 blocks.
        let pool_bound = 6 * BLOCK;

        let sent = u64::from(PIECES) * CARRIER_LEN as u64;
        println!("pieces: {PIECES}, one per UDP pool block of {BLOCK} bytes");
        println!("accounted by flow control (connection used): {accounted} bytes");
        println!("held pages (held_page_count): {touched_pages}");
        println!(
            "live heap while holding, over the start: {} bytes (pool bound {pool_bound} bytes)",
            holding - before
        );
        println!(
            "freed by dropping the stream receiver: {pinned} bytes (tight bound {tight_bound} bytes)"
        );
        println!(
            "pinned / accounted: {:.0}",
            pinned as f64 / accounted as f64
        );
        println!(
            "pinned / attacker's datagram bytes: {:.0}",
            pinned as f64 / sent as f64
        );
        println!(
            "one-byte pieces the default windows admit: {STREAM_WINDOW} on a bidirectional stream, {CONNECTION_WINDOW} on the connection"
        );

        assert_eq!(
            touched_pages, 1,
            "all 64 one-byte pieces lie within page 0 ([0, 16384))"
        );
        assert_eq!(
            accounted,
            u64::from(PIECES) + 1,
            "flow control counts up to the last offset"
        );
        assert!(
            pinned >= 0 && (pinned as usize) <= tight_bound,
            "pinned heap {pinned} exceeded tight page-structure bound {tight_bound}"
        );
        assert!(
            holding - before <= pool_bound as i64,
            "live heap growth {} exceeded UDP pool bound {pool_bound}; blocks were not reclaimed",
            holding - before
        );
    });
}

#[test]
fn paged_receive_buffer_releases_full_pages_when_drained() {
    run(async {
        let rest = vec![0xab; 2 * PAGE_SIZE - 1];
        let mut connection =
            ConnectionReceiveFlowController::new(VarInt::from_u32(CONNECTION_WINDOW));
        let mut stream = receiver();
        let before = live();

        // Fill two complete 16 KiB pages out of order and then close the gap at offset 0.
        stream
            .on_stream_frame(piece(1, &rest), &mut connection)
            .expect("within windows");
        drop(rest);
        assert_eq!(stream.parts().buffer.held_page_count(), 2);

        stream
            .on_stream_frame(piece(0, &[0xaa]), &mut connection)
            .expect("within windows");

        let mut drained = 0usize;
        while let ReadOutcome::Data(chunk) = stream
            .read_chunk(NonZeroUsize::MAX)
            .expect("stream remains open")
        {
            drained += chunk.len();
            drop(chunk);
        }

        assert_eq!(drained, 2 * PAGE_SIZE);
        assert_eq!(
            stream.parts().buffer.held_page_count(),
            0,
            "full pages are removed from the buffer once read"
        );
        let after_drain = live();
        drop(stream);
        assert!(
            after_drain - before <= CONTAINER_OVERHEAD as i64,
            "drained buffer retained {} bytes beyond container overhead",
            after_drain - before
        );
    });
}

#[test]
fn receive_area_returns_all_blocks_when_drained() {
    run(async {
        let wire = Wire::new().await;
        let mut records = Vec::with_capacity(12);
        for _ in 0..12 {
            let carrier = wire.carrier().await;
            let mut record = vec![0x5a; 3000];
            record[0] = carrier[0];
            drop(carrier);
            records.push(record);
            wire.fill().await;
        }

        let before = live();
        let mut queue = BlockRecordQueue::<u32, RECEIVE_AREA_BLOCK>::new(4 * RECEIVE_AREA_BLOCK);

        // Write 3000-byte records across multiple 16 KiB blocks.
        let mut pushed = 0u32;
        for (index, record) in records.iter().enumerate() {
            if queue.push(index as u32, record).is_ok() {
                pushed += 1;
            }
        }
        assert!(pushed >= 6, "expected multiple records across blocks");
        assert!(
            queue.held_bytes() >= 2 * RECEIVE_AREA_BLOCK,
            "expected at least two 16 KiB blocks held, got {}",
            queue.held_bytes()
        );

        let mut popped = 0u32;
        while !queue.is_empty() {
            if popped.is_multiple_of(2) {
                let record = queue.pop_front().expect("non-empty queue");
                drop(record);
            } else {
                let _ = queue.discard_front().expect("non-empty queue");
            }
            popped += 1;
        }
        assert_eq!(popped, pushed);
        assert_eq!(
            queue.held_bytes(),
            0,
            "receive area held_bytes must return to zero once drained"
        );
        drop(queue);
        assert_eq!(
            live(),
            before,
            "dropping drained receive area leaked {} bytes",
            live() - before
        );
    });
}

#[test]
fn endpoint_reflow_quotas_return_to_zero_after_handoff_and_drop() {
    run(endpoint_reflow::run_reflow_quota_zero_checks());
}
