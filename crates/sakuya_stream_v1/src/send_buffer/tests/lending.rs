//! Lending storage and keeping what was put there.
use super::*;
use crate::send_buffer::lending::LendingSendBuffer;
use bytes::{BufMut as _, BytesMut};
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
    let start = storage.as_ptr();
    append_storage(buffer, connection, storage, options);
    start
}

fn fill(storage: &mut BytesMut, offset: VarInt, length: u32) {
    let start = offset.get();
    for offset in start..start + u64::from(length) {
        storage.put_u8(offset as u8);
    }
}

fn append_storage(
    buffer: &mut Buffer,
    connection: &AtomicConnectionSendFlowController,
    storage: BytesMut,
    options: Options,
) {
    let length = VarInt::try_from(storage.len()).unwrap();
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
        let size = storage.capacity();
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
        let length = storage.capacity() as u32;
        used.insert(storage.as_ptr());
        fill(&mut storage, start, length);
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
    let start = storage.as_ptr();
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
    let (storage, reservation, _) = error.into_data().into_parts();
    assert_eq!((storage.len(), reservation.amount()), (10, v(10)));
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
