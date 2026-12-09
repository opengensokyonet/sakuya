use crate::{PagedReceiveBuffer, Storage};
use bytes::{Buf, Bytes};
use sakuya_stream_v1::receive_buffer::{StreamDataInput, StreamReceiveBuffer};
use sakuya_var_int::VarInt;

mod contract;
mod model;

fn v(value: u32) -> VarInt {
    VarInt::from_u32(value)
}

/// `len` bytes whose values are their stream offsets modulo 251.
fn data(offset: u32, len: u32) -> Bytes {
    (offset..offset + len)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect()
}

/// The fields of a frame and its payload, which an input borrows.
struct Frame {
    offset: u32,
    len: u32,
    fin: bool,
    payload: Bytes,
}

impl Frame {
    fn input(&self) -> StreamDataInput<'_> {
        let (offset, end) = (v(self.offset), v(self.offset + self.len));
        StreamDataInput::new(offset, end, self.fin, &self.payload).unwrap()
    }
}

fn frame(offset: u32, len: u32, fin: bool) -> Frame {
    Frame {
        offset,
        len,
        fin,
        payload: data(offset, len),
    }
}

fn read_all<const S: usize>(buffer: &mut PagedReceiveBuffer<S>, limit: VarInt) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = buffer.read_chunk(limit) {
        assert!(chunk.has_remaining());
        out.extend_from_slice(&chunk);
    }
    out
}

/// Where the bytes of page `number` live.
fn page_address<const S: usize>(buffer: &PagedReceiveBuffer<S>, number: u64) -> *const u8 {
    let Storage::Holding(pages) = &buffer.storage else {
        panic!("the buffer is destroyed");
    };
    pages.by_number[&number].bytes().as_ptr()
}

/// Runs each contract test of [`contract`] with the default page size, a
/// small one and a tiny one.
macro_rules! contract_tests {
    ($($test:ident),* $(,)?) => {
        mod default_page {
            $(#[test] fn $test() { super::contract::$test::<16384>(); })*
        }
        mod page_64 {
            $(#[test] fn $test() { super::contract::$test::<64>(); })*
        }
        mod page_8 {
            $(#[test] fn $test() { super::contract::$test::<8>(); })*
        }
    };
}

contract_tests!(
    out_of_order_fin_then_fill,
    accounted_end_follows_highest_end,
    readable_end_differs_from_accounted_end,
    release_keeps_history_and_reset_extends_accounting,
    shorter_duplicate_does_not_replace_longer_data,
    overlapping_inputs_store_only_uncovered_pieces,
    delivered_data_is_not_stored_again,
    reads_stop_at_the_limit,
    read_into_spans_inputs,
    release_truncates_straddling_data,
    destroy_keeps_scalars_and_ignores_payload,
    first_final_size_is_kept,
    trimmed_payload_still_accounts_the_whole_frame,
);

/// One input across three pages: the two full ones are handed out whole,
/// the last one copied.
#[test]
fn input_across_pages() {
    let mut buffer = PagedReceiveBuffer::<64>::new();
    buffer.receive_data(frame(0, 130, false).input());
    assert_eq!(buffer.held_page_count(), 3);
    let lengths: Vec<_> = core::iter::from_fn(|| buffer.read_chunk(VarInt::MAX))
        .map(|chunk| chunk.remaining())
        .collect();
    assert_eq!(lengths, [64, 64, 2]);
    assert_eq!(buffer.delivered_end(), v(130));
    // The last page is not full and stays for the rest of its bytes.
    assert_eq!(buffer.held_page_count(), 1);
    buffer.receive_data(frame(130, 62, false).input());
    assert_eq!(buffer.read_chunk(VarInt::MAX).unwrap().remaining(), 62);
    assert_eq!(buffer.held_page_count(), 0);
}

/// Out-of-order and overlapping inputs whose repeated bytes agree, as
/// QUIC's are, read back as the stream.
#[test]
fn out_of_order_overlapping_inputs() {
    let mut buffer = PagedReceiveBuffer::<64>::new();
    for (offset, len) in [(150, 50), (40, 100), (0, 50), (120, 40), (130, 70)] {
        buffer.receive_data(frame(offset, len, offset + len == 200).input());
    }
    assert_eq!(buffer.held_len(), 200);
    assert_eq!(buffer.held_page_count(), 4);
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(0, 200));
}

/// The contiguous end stops at a hole, within a page and across pages, and
/// moves past it once the hole is filled.
#[test]
fn contiguous_end_stops_at_a_hole() {
    let mut buffer = PagedReceiveBuffer::<16>::new();
    buffer.receive_data(frame(0, 10, false).input());
    buffer.receive_data(frame(11, 40, false).input());
    let mut out = Vec::new();
    assert_eq!(buffer.read_into(VarInt::MAX, &mut out), 10);
    assert!(buffer.read_chunk(VarInt::MAX).is_none());
    assert_eq!(buffer.delivered_end(), v(10));
    // A hole at a page boundary.
    buffer.receive_data(frame(52, 20, false).input());
    buffer.receive_data(frame(10, 1, false).input());
    assert_eq!(buffer.read_into(VarInt::MAX, &mut out), 41);
    assert_eq!(out, data(0, 51));
    buffer.receive_data(frame(51, 1, false).input());
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(51, 21));
}

/// A peer sending every other byte fills no page until the gaps arrive, and
/// the pages stay bounded by the range sent.
#[test]
fn every_other_byte() {
    let mut buffer = PagedReceiveBuffer::<64>::new();
    for at in (1..256).step_by(2) {
        buffer.receive_data(frame(at, 1, false).input());
    }
    assert_eq!(buffer.held_page_count(), 4);
    assert!(buffer.read_chunk(VarInt::MAX).is_none());
    for at in (0..256).step_by(2) {
        buffer.receive_data(frame(at, 1, false).input());
    }
    let mut out = Vec::new();
    assert_eq!(buffer.read_into(VarInt::MAX, &mut out), 256);
    assert_eq!(out, data(0, 256));
    assert_eq!(buffer.held_page_count(), 0);
}

/// A full page is handed out whole: the chunk is the page's own memory,
/// starting at the read position.
#[test]
fn full_page_is_handed_out_without_copying() {
    let mut buffer = PagedReceiveBuffer::<64>::new();
    buffer.receive_data(frame(0, 128, false).input());
    let first = page_address(&buffer, 0);
    let second = page_address(&buffer, 1);

    let chunk = buffer.read_chunk(VarInt::MAX).unwrap();
    assert_eq!(chunk.chunk().as_ptr(), first);
    assert_eq!(&*chunk, &data(0, 64)[..]);

    // Read part of the second page first: the rest is still handed out
    // whole, from the read position.
    let mut out = [0u8; 10];
    assert_eq!(buffer.read_into(VarInt::MAX, &mut &mut out[..]), 10);
    let chunk = buffer.read_chunk(VarInt::MAX).unwrap();
    assert_eq!(chunk.chunk().as_ptr(), second.wrapping_add(10));
    assert_eq!(&*chunk, &data(74, 54)[..]);
    assert_eq!(buffer.held_page_count(), 0);
}

/// Data of a page that is not full, or cut by the limit, is copied and the
/// page stays.
#[test]
fn page_that_is_not_full_is_copied() {
    let mut buffer = PagedReceiveBuffer::<64>::new();
    buffer.receive_data(frame(0, 10, false).input());
    let page = page_address(&buffer, 0);
    let chunk = buffer.read_chunk(VarInt::MAX).unwrap();
    assert_ne!(chunk.chunk().as_ptr(), page);
    assert_eq!(&*chunk, &data(0, 10)[..]);
    assert_eq!(buffer.held_page_count(), 1);

    // Now full, but the limit cuts it: copied again.
    buffer.receive_data(frame(10, 54, false).input());
    let chunk = buffer.read_chunk(v(20)).unwrap();
    assert_ne!(chunk.chunk().as_ptr(), page.wrapping_add(10));
    assert_eq!(&*chunk, &data(10, 10)[..]);
    // Without the limit, the rest of the page goes whole.
    let chunk = buffer.read_chunk(VarInt::MAX).unwrap();
    assert_eq!(chunk.chunk().as_ptr(), page.wrapping_add(20));
    assert_eq!(&*chunk, &data(20, 44)[..]);
}

/// `read_into` copies across pages and stops at the target's room; full
/// pages read to their end leave the buffer.
#[test]
fn read_into_across_pages() {
    let mut buffer = PagedReceiveBuffer::<8>::new();
    buffer.receive_data(frame(0, 30, false).input());
    assert_eq!(buffer.held_page_count(), 4);
    let mut small = [0u8; 13];
    assert_eq!(buffer.read_into(VarInt::MAX, &mut &mut small[..]), 13);
    assert_eq!(&small[..], &data(0, 13)[..]);
    assert_eq!(buffer.held_page_count(), 3);
    let mut out = Vec::new();
    assert_eq!(buffer.read_into(VarInt::MAX, &mut out), 17);
    assert_eq!(out, data(13, 17));
    // [24, 30) of the last page: not full, still held.
    assert_eq!(buffer.held_page_count(), 1);
    buffer.receive_data(frame(30, 2, false).input());
    let mut out = Vec::new();
    assert_eq!(buffer.read_into(VarInt::MAX, &mut out), 2);
    assert_eq!(buffer.held_page_count(), 0);
}

/// Releasing drops the pages above the release point and those left with
/// nothing to read.
#[test]
fn release_drops_pages() {
    let mut buffer = PagedReceiveBuffer::<16>::new();
    buffer.receive_data(frame(0, 100, false).input());
    assert_eq!(buffer.held_page_count(), 7);
    buffer.release_from(v(40));
    assert_eq!(buffer.held_page_count(), 3);
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(0, 40));

    let mut buffer = PagedReceiveBuffer::<16>::new();
    buffer.receive_data(frame(0, 10, false).input());
    buffer.receive_data(frame(50, 10, false).input());
    buffer.release_from(v(52));
    assert_eq!(buffer.held_page_count(), 2);
    // Page 3 keeps nothing below 50.
    buffer.release_from(v(50));
    assert_eq!(buffer.held_page_count(), 1);
    // Release below the read position releases from the read position:
    // the page at it has nothing left to read and goes.
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(0, 10));
    buffer.release_from(v(0));
    assert_eq!(buffer.held_page_count(), 0);
    // A page made again at the read position counts what was read as
    // written, so it is full once the rest arrives.
    buffer.receive_data(frame(10, 6, false).input());
    let chunk = buffer.read_chunk(VarInt::MAX).unwrap();
    assert_eq!(&*chunk, &data(10, 6)[..]);
    assert_eq!(buffer.held_page_count(), 0);
}

/// Released data inside a page can arrive again and be read.
#[test]
fn released_bytes_can_arrive_again() {
    let mut buffer = PagedReceiveBuffer::<64>::new();
    buffer.receive_data(frame(0, 64, false).input());
    buffer.release_from(v(20));
    buffer.receive_data(frame(10, 30, false).input());
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(0, 40));
}

#[test]
fn destroy_releases_pages() {
    let mut buffer = PagedReceiveBuffer::<64>::new();
    buffer.receive_data(frame(0, 200, false).input());
    assert_eq!(buffer.held_page_count(), 4);
    buffer.destroy();
    assert_eq!(buffer.held_page_count(), 0);
    assert_eq!(buffer.accounted_end(), v(200));
}

/// Taking all that remains of a chunk as `Bytes` keeps its memory.
#[test]
fn chunk_into_bytes_without_copying() {
    let mut buffer = PagedReceiveBuffer::<64>::new();
    buffer.receive_data(frame(0, 64, false).input());
    let mut out = [0u8; 4];
    buffer.read_into(VarInt::MAX, &mut &mut out[..]);
    let mut chunk = buffer.read_chunk(VarInt::MAX).unwrap();
    let address = chunk.chunk().as_ptr();
    chunk.advance(2);
    let head = chunk.copy_to_bytes(8);
    assert_eq!(head, data(6, 8));
    let rest = chunk.copy_to_bytes(chunk.remaining());
    assert_eq!(rest.as_ptr(), address.wrapping_add(10));
    assert_eq!(rest, data(14, 50));
    assert!(!chunk.has_remaining());
}

/// The largest offsets: the last page ends past `VarInt::MAX`.
#[test]
fn data_at_the_largest_offsets() {
    let mut buffer = PagedReceiveBuffer::<64>::new();
    let start = VarInt::MAX.get() - 9;
    let input =
        StreamDataInput::new(VarInt::new(start).unwrap(), VarInt::MAX, true, &[7; 9]).unwrap();
    buffer.receive_data(input);
    assert_eq!(buffer.held_len(), 9);
    assert!(buffer.read_chunk(VarInt::MAX).is_none());
    buffer.release_from(VarInt::MAX);
    assert_eq!(buffer.held_page_count(), 1);
    buffer.release_from(VarInt::new(start).unwrap());
    assert_eq!(buffer.held_page_count(), 0);
}
