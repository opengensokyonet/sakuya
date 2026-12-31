//! Lending storage and keeping what was put there.
use super::*;
use crate::send_buffer::lending::{LendingSendBuffer, LentStorage as _};
use crate::send_buffer::offset_map::LentBlocks;
use core::num::NonZeroUsize;

fn n(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).unwrap()
}

/// Lends for `wanted` bytes, puts `length` of them, each the low byte of its
/// offset, and appends them with `options`; the address of the first.
fn lend_with(
    buffer: &mut Buffer,
    connection: &AtomicConnectionSendFlowController,
    wanted: usize,
    length: u32,
    options: Options,
) -> *const u8 {
    let mut storage = buffer.lend(n(wanted));
    fill(&mut storage, buffer.written_end(), length);
    let start = storage.chunk().as_ptr();
    append_storage(buffer, connection, storage, options);
    start
}

fn fill(storage: &mut LentBlocks, offset: VarInt, length: u32) {
    let start = offset.get();
    let bytes: Vec<u8> = (start..start + u64::from(length))
        .map(|offset| offset as u8)
        .collect();
    storage.put_slice(&bytes);
}

fn append_storage(
    buffer: &mut Buffer,
    connection: &AtomicConnectionSendFlowController,
    storage: LentBlocks,
    options: Options,
) {
    let length = VarInt::try_from(storage.remaining()).unwrap();
    let reservation = connection.reserve(stream(), length).unwrap();
    buffer
        .append_lent(CoveredBytes::new(storage, reservation, options).unwrap())
        .unwrap();
}

fn assert_contents(buffer: &Buffer) {
    for (offset, bytes) in buffer.retained() {
        for (index, &byte) in bytes.iter().enumerate() {
            assert_eq!(byte, (offset.get() as usize + index) as u8);
        }
    }
    let sum: usize = buffer.retained().map(|(_, bytes)| bytes.len()).sum();
    assert_eq!(buffer.retained_bytes(), sum);
}

#[test]
fn data_put_into_lent_storage_is_kept_where_it_was_put() {
    let connection = AtomicConnectionSendFlowController::new(v(1000));
    let mut buffer = Buffer::new();
    let start = lend_with(&mut buffer, &connection, 100, 100, any());
    assert_eq!(buffer.written_end(), v(100));
    let selected = buffer.select(&Path::Any, 100).unwrap();
    assert_eq!(selected.bytes.as_ptr(), start);
    assert_eq!(selected.bytes.len(), 100);
    assert_eq!(connection.reserved(), v(100));
}

#[test]
fn small_loans_that_wait_together_are_one_piece() {
    let connection = AtomicConnectionSendFlowController::new(v(1000));
    let mut buffer = Buffer::new();
    for _ in 0..500 {
        lend_with(&mut buffer, &connection, 1, 1, any());
    }
    assert_eq!(retained_ranges(&buffer), [(0, 500)]);
    assert_eq!(buffer.retained_pieces(), 1);
    assert_eq!(buffer.ready_len(&Path::Any, 1200), 500);
    assert_contents(&buffer);
}

#[test]
fn data_that_joins_a_piece_counts_as_ready() {
    let connection = AtomicConnectionSendFlowController::new(v(1000));
    let mut buffer = Buffer::new();
    lend_with(&mut buffer, &connection, 100, 10, any());
    buffer.select(&Path::Any, 4).unwrap();
    assert_eq!(buffer.ready_len(&Path::Any, 1200), 6);
    lend_with(&mut buffer, &connection, 100, 20, any());
    lend_with(&mut buffer, &connection, 100, 30, any());
    assert_eq!(buffer.ready_len(&Path::Any, 1200), 56);
}

#[test]
fn data_that_joins_a_piece_behind_those_counted_is_not_ready_with_them() {
    let connection = AtomicConnectionSendFlowController::new(v(1000));
    let mut buffer = Buffer::new();
    lend_with(&mut buffer, &connection, 100, 10, any());
    let later = || SendOptions::new(urgency(5), Route::ANY);
    lend_with(&mut buffer, &connection, 100, 20, later());
    assert_eq!(buffer.ready_len(&Path::Any, 1200), 10);
    lend_with(&mut buffer, &connection, 100, 30, later());
    assert_eq!(retained_ranges(&buffer), [(0, 10), (10, 50)]);
    assert_eq!(buffer.ready_len(&Path::Any, 1200), 10);
}

#[test]
fn a_loan_does_not_join_data_already_selected() {
    let connection = AtomicConnectionSendFlowController::new(v(1000));
    let mut buffer = Buffer::new();
    lend_with(&mut buffer, &connection, 100, 10, any());
    let selected = buffer.select(&Path::Any, 100).unwrap();
    lend_with(&mut buffer, &connection, 100, 10, any());
    assert_eq!(selected.bytes.len(), 10);
    assert_eq!(retained_ranges(&buffer), [(0, 10), (10, 10)]);
    // cut by a selection, the rest still takes more
    buffer.select(&Path::Any, 4).unwrap();
    lend_with(&mut buffer, &connection, 100, 10, any());
    assert_eq!(retained_ranges(&buffer), [(0, 10), (10, 4), (14, 16)]);
    // lost, the piece waits again but takes no more
    buffer.on_lost(v(0)..v(10));
    assert_contents(&buffer);
}

#[test]
fn a_loan_with_another_marker_is_a_piece_of_its_own() {
    let connection = AtomicConnectionSendFlowController::new(v(1000));
    let mut buffer = Buffer::new();
    lend_with(&mut buffer, &connection, 10, 10, any());
    let urgent = SendOptions::new(urgency(0), Route::ANY);
    lend_with(&mut buffer, &connection, 10, 10, urgent);
    assert_eq!(retained_ranges(&buffer), [(0, 10), (10, 10)]);
    // nor does one join data a write appended
    append(&mut buffer, &connection, 10);
    lend_with(&mut buffer, &connection, 10, 10, any());
    assert_eq!(
        retained_ranges(&buffer),
        [(0, 10), (10, 10), (20, 10), (30, 10)]
    );
    assert_contents(&buffer);
}

#[test]
fn loans_out_at_once_are_kept_in_the_order_they_are_appended() {
    let connection = AtomicConnectionSendFlowController::new(v(1000));
    let mut buffer = Buffer::new();
    lend_with(&mut buffer, &connection, 10, 10, any());
    let mut first = buffer.lend(n(10));
    let mut second = buffer.lend(n(10));
    fill(&mut second, v(10), 5);
    append_storage(&mut buffer, &connection, second, any());
    append(&mut buffer, &connection, 5);
    fill(&mut first, v(20), 5);
    append_storage(&mut buffer, &connection, first, any());
    assert_eq!(buffer.written_end(), v(25));
    assert_contents(&buffer);
}

#[test]
fn a_fill_of_one_byte_in_a_large_loan_leaves_the_rest_for_the_next() {
    let connection = AtomicConnectionSendFlowController::new(v(100_000));
    let mut buffer = Buffer::new();
    let first = lend_with(&mut buffer, &connection, 1 << 20, 1, any());
    let second = lend_with(&mut buffer, &connection, 1 << 20, 1, any());
    assert_eq!(second, first.wrapping_add(1));
}

#[test]
fn blocks_grow_to_the_largest_and_no_further() {
    let connection = AtomicConnectionSendFlowController::new(v(1 << 20));
    let mut buffer = Buffer::new();
    let mut sizes = Vec::new();
    for _ in 0..7 {
        let mut storage = buffer.lend(n(1 << 20));
        let size = storage.room();
        fill(&mut storage, buffer.written_end(), size as u32);
        append_storage(&mut buffer, &connection, storage, any());
        sizes.push(size);
    }
    assert_eq!(sizes[0], Buffer::FIRST_BLOCK);
    assert_eq!(sizes[6], Buffer::LARGEST_BLOCK);
    assert!(sizes.is_sorted());
    assert_contents(&buffer);
}

#[test]
fn a_block_whose_data_was_acknowledged_is_lent_again() {
    let connection = AtomicConnectionSendFlowController::new(v(1 << 20));
    let mut buffer = Buffer::new();
    let mut used = std::collections::BTreeSet::new();
    for _ in 0..40 {
        let start = buffer.written_end();
        let mut storage = buffer.lend(n(1 << 20));
        let length = storage.room() as u32;
        fill(&mut storage, start, length);
        used.insert(storage.chunk().as_ptr());
        append_storage(&mut buffer, &connection, storage, any());
        drop(buffer.select(&Path::Any, usize::MAX));
        buffer.on_acknowledged(start..buffer.written_end());
        assert_eq!(buffer.retained_pieces(), 0);
    }
    assert!(used.len() <= 5, "{} blocks", used.len());
}

#[test]
fn storage_taken_back_keeps_nothing() {
    let connection = AtomicConnectionSendFlowController::new(v(1000));
    let mut buffer = Buffer::new();
    let mut storage = buffer.lend(n(10));
    fill(&mut storage, v(77), 10);
    let start = storage.chunk().as_ptr();
    buffer.take_back(storage);
    assert_eq!(buffer.written_end(), VarInt::ZERO);
    assert_eq!(lend_with(&mut buffer, &connection, 10, 10, any()), start);
    assert_contents(&buffer);
}

#[test]
fn a_reset_refuses_what_is_lent_and_returns_it() {
    let connection = AtomicConnectionSendFlowController::new(v(1000));
    let mut buffer = Buffer::new();
    lend_with(&mut buffer, &connection, 10, 10, any());
    let mut storage = buffer.lend(n(10));
    fill(&mut storage, v(10), 10);
    buffer.apply_reset(retention(10, 4)).unwrap();
    let reservation = connection.reserve(stream(), v(10)).unwrap();
    let error = buffer
        .append_lent(CoveredBytes::new(storage, reservation, any()).unwrap())
        .unwrap_err();
    assert!(matches!(error, AppendError::AfterReset { .. }));
    let CoveredBytesParts {
        bytes: storage,
        reservation,
        ..
    } = error.into_data().into_parts();
    assert_eq!((storage.remaining(), reservation.amount()), (10, v(10)));
    assert_eq!(retained_ranges(&buffer), [(0, 4)]);
}

/// A stream whose data is acknowledged before it writes again does with one
/// block, and each write is one loan.
#[test]
fn a_block_whose_data_is_gone_is_lent_whole_again() {
    let connection = AtomicConnectionSendFlowController::new(v(100_000));
    let mut buffer = Buffer::new();
    let mut last = None;
    for _ in 0..10 {
        let offset = buffer.written_end();
        let start = lend_with(&mut buffer, &connection, 700, 700, any());
        assert!(last.is_none_or(|last| last == start), "the same storage");
        last = Some(start);
        buffer.on_acknowledged(offset..buffer.written_end());
    }
}

/// The same for one that asks for all there is, as writes that share a loan
/// do: it stays in its first block, whether or not much of it was left.
#[test]
fn a_small_block_whose_data_is_gone_is_lent_again_to_who_wants_more() {
    let connection = AtomicConnectionSendFlowController::new(v(100_000));
    let largest = Buffer::LARGEST_LOAN;
    for count in [400, 700, 1024] {
        let mut buffer = Buffer::new();
        let mut last = None;
        for _ in 0..10 {
            let offset = buffer.written_end();
            let start = lend_with(&mut buffer, &connection, largest, count, any());
            assert!(last.is_none_or(|last| last == start), "the same storage");
            last = Some(start);
            buffer.on_acknowledged(offset..buffer.written_end());
            let again = buffer.lend(n(largest));
            assert_eq!(again.room(), Buffer::FIRST_BLOCK, "all of it");
            buffer.take_back(again);
        }
    }
}

/// With little room left the next block is lent too. What is put across the
/// two is a piece in each, and the next loan goes on behind it.
#[test]
fn a_loan_goes_on_into_the_next_block() {
    let connection = AtomicConnectionSendFlowController::new(v(100_000));
    let mut buffer = Buffer::new();
    let largest = Buffer::LARGEST_LOAN;
    let first = Buffer::FIRST_BLOCK;
    lend_with(&mut buffer, &connection, largest, 512, any());
    assert_eq!(buffer.lend(n(largest)).room(), 512, "enough alone");
    let mut buffer = Buffer::new();
    lend_with(&mut buffer, &connection, largest, 513, any());
    assert_eq!(buffer.lend(n(largest)).room(), 511 + 2 * first);

    let mut buffer = Buffer::new();
    lend_with(&mut buffer, &connection, largest, 924, any());
    let wants_little = buffer.lend(n(100));
    assert_eq!(wants_little.room(), 100, "all that is wanted");
    buffer.take_back(wants_little);

    let mut storage = buffer.lend(n(largest));
    assert_eq!(
        (storage.block_room(), storage.room()),
        (100, 100 + 2 * first)
    );
    fill(&mut storage, v(924), 300);
    assert_eq!(
        (storage.remaining(), storage.room()),
        (300, 2 * first - 200)
    );
    append_storage(&mut buffer, &connection, storage, any());
    assert_eq!(retained_ranges(&buffer), [(0, 1024), (1024, 200)]);
    assert_eq!(buffer.ready_len(&Path::Any, 5000), 1224);
    assert_contents(&buffer);

    lend_with(&mut buffer, &connection, largest, 10, any());
    assert_eq!(retained_ranges(&buffer), [(0, 1024), (1024, 210)]);
    // the block behind that is twice as large again
    let rest = 2 * first as u32 - 210 - 1;
    lend_with(&mut buffer, &connection, largest, rest, any());
    assert_eq!(buffer.lend(n(largest)).room(), 1 + 4 * first);
}

/// Bytes put across the blocks can be cut off again, back into the first.
#[test]
fn what_was_put_across_blocks_is_cut_off_or_taken_back() {
    let connection = AtomicConnectionSendFlowController::new(v(100_000));
    let mut buffer = Buffer::new();
    let largest = Buffer::LARGEST_LOAN;
    for kept in [0, 60, 100, 130] {
        let mut buffer = Buffer::new();
        lend_with(&mut buffer, &connection, largest, 924, any());
        let mut storage = buffer.lend(n(largest));
        fill(&mut storage, v(924), 150);
        storage.truncate(kept);
        assert_eq!(storage.remaining(), kept);
        fill(&mut storage, v(924 + kept as u32), 20);
        append_storage(&mut buffer, &connection, storage, any());
        assert_eq!(buffer.written_end(), v(944 + kept as u32));
        assert_contents(&buffer);
    }

    lend_with(&mut buffer, &connection, largest, 924, any());
    let mut storage = buffer.lend(n(largest));
    fill(&mut storage, v(924), 150);
    buffer.take_back(storage);
    assert_eq!(retained_ranges(&buffer), [(0, 924)]);
    // the room of the block that was allocated for it stays
    assert_eq!(buffer.lend(n(largest)).room(), 2 * Buffer::FIRST_BLOCK);
}

/// A full block is kept for when its data is gone, also when a loan that was
/// out beside it comes back with nothing.
#[test]
fn a_full_block_is_kept_when_another_loan_comes_back_empty() {
    let connection = AtomicConnectionSendFlowController::new(v(100_000));
    let mut buffer = Buffer::new();
    let largest = Buffer::LARGEST_LOAN;
    let block = lend_with(&mut buffer, &connection, largest, 1, any());
    let mut full = buffer.lend(n(largest));
    let unused = buffer.lend(n(largest));
    fill(&mut full, v(1), 1023);
    append_storage(&mut buffer, &connection, full, any());
    buffer.take_back(unused);
    buffer.on_acknowledged(v(0)..v(1024));
    let start = lend_with(&mut buffer, &connection, largest, 1, any());
    assert_eq!(start, block);
}

/// Once the end of the stream was sent, no block stays for more data.
#[test]
fn the_end_of_the_stream_leaves_no_room() {
    for (content, room) in [
        (ExposedContent::Data, Buffer::FIRST_BLOCK),
        (ExposedContent::FinalSize, 0),
    ] {
        let connection = AtomicConnectionSendFlowController::new(v(100_000));
        let mut buffer = Buffer::new();
        lend_with(&mut buffer, &connection, 1024, 1024, any());
        buffer.expose_usage_through(v(1024), content).unwrap();
        buffer.on_acknowledged(v(0)..v(1024));
        assert_eq!(buffer.lend(n(1024)).block_room(), room);
    }
}
