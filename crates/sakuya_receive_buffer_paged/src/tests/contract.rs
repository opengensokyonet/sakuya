//! The contract of [`StreamReceiveBuffer`], as the tests of the fragmented
//! buffer (`sakuya_stream_receive_buffer_fragmented`) state it, for any page
//! size.

use super::{data, frame, read_all, v};
use crate::PagedReceiveBuffer;
use bytes::Bytes;
use sakuya_stream_v1::receive_buffer::{StreamDataInput, StreamReceiveBuffer};
use sakuya_var_int::VarInt;

/// [100, 200) with FIN, then [0, 100): data becomes contiguous only with the
/// second frame; everything is delivered once 200 is read.
pub(super) fn out_of_order_fin_then_fill<const S: usize>() {
    let mut buffer = PagedReceiveBuffer::<S>::new();
    buffer.receive_data(frame(100, 100, true).input());
    assert_eq!(buffer.final_size(), Some(v(200)));
    assert_eq!(buffer.accounted_end(), v(200));
    assert!(buffer.read_chunk(VarInt::MAX).is_none());

    buffer.receive_data(frame(0, 100, false).input());
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(0, 200));
    assert_eq!(buffer.delivered_end(), v(200));
    assert_eq!(buffer.held_len(), 0);
}

/// The accounted end follows the highest end, not the stored bytes.
pub(super) fn accounted_end_follows_highest_end<const S: usize>() {
    let mut buffer = PagedReceiveBuffer::<S>::new();
    buffer.receive_data(frame(100, 10, false).input());
    assert_eq!(buffer.accounted_end(), v(110));
    buffer.receive_data(frame(0, 100, false).input());
    assert_eq!(buffer.accounted_end(), v(110));
    buffer.receive_final_size(v(300));
    assert_eq!(buffer.accounted_end(), v(300));
    assert_eq!(buffer.final_size(), Some(v(300)));
    // A final size adds no readable data.
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(0, 110));
    assert!(buffer.read_chunk(VarInt::MAX).is_none());
}

/// [512, 768) then [0, 256): the readable end is 256 while the accounted end
/// is 768, and it stays 768 after reading.
pub(super) fn readable_end_differs_from_accounted_end<const S: usize>() {
    let mut buffer = PagedReceiveBuffer::<S>::new();
    buffer.receive_data(frame(512, 256, false).input());
    buffer.receive_data(frame(0, 256, false).input());
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(0, 256));
    assert_eq!(buffer.delivered_end(), v(256));
    assert_eq!(buffer.accounted_end(), v(768));
}

/// Releasing the undelivered tail keeps 768 as the accounted end; a reset
/// with final size 1024 then accounts up to 1024 while data stops at 768.
pub(super) fn release_keeps_history_and_reset_extends_accounting<const S: usize>() {
    let mut buffer = PagedReceiveBuffer::<S>::new();
    buffer.receive_data(frame(0, 768, false).input());
    buffer.release_from(v(256));
    assert_eq!(buffer.held_len(), 256);
    assert_eq!(buffer.accounted_end(), v(768));
    buffer.receive_final_size(v(1024));
    assert_eq!(buffer.accounted_end(), v(1024));
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(0, 256));
}

pub(super) fn shorter_duplicate_does_not_replace_longer_data<const S: usize>() {
    let mut buffer = PagedReceiveBuffer::<S>::new();
    buffer.receive_data(frame(0, 100, false).input());
    let other = Bytes::from(vec![0xee; 50]);
    buffer.receive_data(StreamDataInput::new(v(0), v(50), false, &other).unwrap());
    assert_eq!(buffer.held_len(), 100);
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(0, 100));
}

pub(super) fn overlapping_inputs_store_only_uncovered_pieces<const S: usize>() {
    let mut buffer = PagedReceiveBuffer::<S>::new();
    buffer.receive_data(frame(10, 10, false).input());
    buffer.receive_data(frame(30, 10, false).input());
    // Covers both pieces and the gaps around them, with different bytes.
    let other = Bytes::from(vec![0xee; 50]);
    buffer.receive_data(StreamDataInput::new(v(0), v(50), false, &other).unwrap());
    assert_eq!(buffer.held_len(), 50);
    let read = read_all(&mut buffer, VarInt::MAX);
    assert_eq!(&read[..10], &[0xee; 10]);
    assert_eq!(&read[10..20], &data(10, 10)[..]);
    assert_eq!(&read[20..30], &[0xee; 10]);
    assert_eq!(&read[30..40], &data(30, 10)[..]);
    assert_eq!(&read[40..], &[0xee; 10]);
}

/// With nothing held the read position still filters old duplicates.
pub(super) fn delivered_data_is_not_stored_again<const S: usize>() {
    let mut buffer = PagedReceiveBuffer::<S>::new();
    buffer.receive_data(frame(0, 100, false).input());
    assert_eq!(read_all(&mut buffer, VarInt::MAX).len(), 100);
    buffer.receive_data(frame(0, 100, false).input());
    buffer.receive_data(frame(50, 60, false).input());
    assert_eq!(buffer.held_len(), 10);
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(100, 10));
}

pub(super) fn reads_stop_at_the_limit<const S: usize>() {
    let mut buffer = PagedReceiveBuffer::<S>::new();
    buffer.receive_data(frame(0, 100, false).input());
    // A chunk ends at a page boundary too: small pages take several.
    assert_eq!(read_all(&mut buffer, v(30)), data(0, 30));
    assert!(buffer.read_chunk(v(30)).is_none());

    let mut target = [0u8; 50];
    let mut slice = &mut target[..];
    assert_eq!(buffer.read_into(v(60), &mut slice), 30);
    assert_eq!(&target[..30], &data(30, 30)[..]);
    assert_eq!(buffer.delivered_end(), v(60));

    let mut small = [0u8; 7];
    let mut slice = &mut small[..];
    assert_eq!(buffer.read_into(VarInt::MAX, &mut slice), 7);
    assert_eq!(&small[..], &data(60, 7)[..]);
    let mut rest = Vec::new();
    assert_eq!(buffer.read_into(VarInt::MAX, &mut rest), 33);
    assert_eq!(rest, data(67, 33));
}

pub(super) fn read_into_spans_inputs<const S: usize>() {
    let mut buffer = PagedReceiveBuffer::<S>::new();
    buffer.receive_data(frame(0, 10, false).input());
    buffer.receive_data(frame(10, 10, false).input());
    buffer.receive_data(frame(30, 10, false).input());
    let mut out = Vec::new();
    assert_eq!(buffer.read_into(VarInt::MAX, &mut out), 20);
    assert_eq!(out, data(0, 20));
}

pub(super) fn release_truncates_straddling_data<const S: usize>() {
    let mut buffer = PagedReceiveBuffer::<S>::new();
    buffer.receive_data(frame(0, 100, false).input());
    buffer.receive_data(frame(150, 100, false).input());
    buffer.release_from(v(50));
    assert_eq!(buffer.held_len(), 50);
    // Later data above the release point is the stream receive component's
    // business to trim; the buffer itself keeps accepting it.
    assert_eq!(read_all(&mut buffer, VarInt::MAX), data(0, 50));
}

pub(super) fn destroy_keeps_scalars_and_ignores_payload<const S: usize>() {
    let mut buffer = PagedReceiveBuffer::<S>::new();
    buffer.receive_data(frame(0, 100, false).input());
    buffer.destroy();
    assert!(buffer.is_destroyed());
    assert_eq!(buffer.held_len(), 0);
    assert_eq!(buffer.held_page_count(), 0);
    buffer.receive_data(frame(100, 100, true).input());
    assert_eq!(buffer.held_len(), 0);
    assert_eq!(buffer.held_page_count(), 0);
    assert_eq!(buffer.accounted_end(), v(200));
    assert_eq!(buffer.final_size(), Some(v(200)));
    assert!(buffer.read_chunk(VarInt::MAX).is_none());
    assert_eq!(buffer.read_into(VarInt::MAX, &mut Vec::new()), 0);
}

pub(super) fn first_final_size_is_kept<const S: usize>() {
    let mut buffer = PagedReceiveBuffer::<S>::new();
    buffer.receive_data(frame(0, 10, true).input());
    buffer.receive_final_size(v(20));
    assert_eq!(buffer.final_size(), Some(v(10)));
    assert_eq!(buffer.accounted_end(), v(20));
}

pub(super) fn trimmed_payload_still_accounts_the_whole_frame<const S: usize>() {
    let mut buffer = PagedReceiveBuffer::<S>::new();
    let payload = data(0, 40);
    let input = StreamDataInput::new(v(0), v(100), true, &payload).unwrap();
    buffer.receive_data(input);
    assert_eq!(buffer.accounted_end(), v(100));
    assert_eq!(buffer.final_size(), Some(v(100)));
    assert_eq!(buffer.held_len(), 40);
}
