//! The bytes a level keeps, and the CRYPTO frames written from them.

use core::{marker::PhantomData, num::NonZeroUsize};

use bytes::BytesMut;
use nitori_hetero::sum::{Sum1, get};
use sakuya_recovery_v1::send_journals::{DequeSendJournals, SendJournals as _};
use sakuya_wire_v1::{
    frame::{FrameRun, set::Frames},
    role::Role,
};

use super::*;
use crate::v1::{
    aead_usage::AeadUsage,
    datagram_batch::tests::{Accounts, Batch, one_rtt_keys},
    feedback::FeedbackSummary,
    packet_writer::FILL_TOKEN,
    receive::open_one_rtt,
};
use crate::{frame_source::driver::PacketForFrameSource, write::ClassOfSource};

fn v(value: u64) -> VarInt {
    VarInt::try_from(value).unwrap()
}

fn data(len: usize, from: u8) -> Bytes {
    (0..len).map(|i| from.wrapping_add(i as u8)).collect()
}

fn buffer_of(len: usize) -> OffsetMapCryptoSendBuffer {
    let mut buffer = OffsetMapCryptoSendBuffer::new();
    buffer.append(data(len, 0));
    buffer
}

fn taken(buffer: &mut OffsetMapCryptoSendBuffer, max_len: usize) -> Option<(u64, usize)> {
    buffer
        .take_unsent(max_len)
        .map(|(offset, data)| (offset.get(), data.len()))
}

#[test]
fn unsent_bytes_go_out_in_order_once() {
    let mut buffer = OffsetMapCryptoSendBuffer::new();
    buffer.append(data(10, 0));
    buffer.append(data(10, 10));
    assert_eq!(buffer.written_end(), v(20));
    // a block is handed out up to its end at most
    assert_eq!(taken(&mut buffer, 4), Some((0, 4)));
    assert_eq!(taken(&mut buffer, 100), Some((4, 6)));
    let (offset, bytes) = buffer.take_unsent(100).unwrap();
    assert_eq!((offset, &bytes[..]), (v(10), &data(10, 10)[..]));
    assert_eq!(buffer.first_unsent(), None);
    assert_eq!(buffer.take_unsent(100), None);
}

#[test]
fn lost_bytes_are_sent_again_at_their_offsets() {
    let mut buffer = buffer_of(30);
    assert_eq!(taken(&mut buffer, 10), Some((0, 10)));
    assert_eq!(taken(&mut buffer, 10), Some((10, 10)));
    buffer.lost(v(0), 10);
    // the lost range comes before what was never sent
    assert_eq!(buffer.first_unsent(), Some(v(0)));
    let (offset, bytes) = buffer.take_unsent(100).unwrap();
    assert_eq!((offset, &bytes[..]), (v(0), &data(10, 0)[..]));
    assert_eq!(taken(&mut buffer, 100), Some((20, 10)));
}

#[test]
fn acknowledged_bytes_stay_acknowledged_when_a_copy_is_lost() {
    let mut buffer = buffer_of(30);
    assert_eq!(taken(&mut buffer, 30), Some((0, 30)));
    buffer.acknowledged(v(10), 10);
    // the packet that carried all of it is lost: only what is not
    // acknowledged is sent again
    buffer.lost(v(0), 30);
    assert_eq!(taken(&mut buffer, 100), Some((0, 10)));
    assert_eq!(taken(&mut buffer, 100), Some((20, 10)));
    assert_eq!(buffer.first_unsent(), None);
}

#[test]
fn a_late_acknowledgment_takes_lost_bytes_out_of_the_unsent() {
    let mut buffer = buffer_of(20);
    assert_eq!(taken(&mut buffer, 20), Some((0, 20)));
    buffer.lost(v(0), 20);
    buffer.acknowledged(v(0), 20);
    assert_eq!(buffer.first_unsent(), None);
    // what is acknowledged from the start is released
    assert!(buffer.blocks.is_empty());
    assert_eq!(buffer.released_end, 20);
}

#[test]
fn acknowledged_data_is_released_from_the_first_byte_not_acknowledged() {
    let mut buffer = OffsetMapCryptoSendBuffer::new();
    buffer.append(data(10, 0));
    buffer.append(data(10, 10));
    assert_eq!(taken(&mut buffer, 10), Some((0, 10)));
    assert_eq!(taken(&mut buffer, 10), Some((10, 10)));
    buffer.acknowledged(v(5), 10);
    // bytes 0..5 are not acknowledged: nothing is released
    assert_eq!(buffer.released_end, 0);
    buffer.acknowledged(v(0), 5);
    assert_eq!(buffer.released_end, 15);
    // the second block is cut to what is not acknowledged
    assert_eq!(buffer.blocks.len(), 1);
    assert_eq!(&buffer.blocks[&15][..], &data(5, 15)[..]);
    // bytes 15..20 are lost and sent again from the cut block
    buffer.lost(v(10), 10);
    let (offset, bytes) = buffer.take_unsent(100).unwrap();
    assert_eq!((offset, &bytes[..]), (v(15), &data(5, 15)[..]));
}

#[test]
fn the_handshake_writes_at_its_level_and_only_moves_forward() {
    let mut sender = CryptoSender::<OffsetMapCryptoSendBuffer>::new();
    drop(sender.write(data(3, 0)).unwrap());
    sender.move_output_to(CryptoLevel::Handshake);
    drop(sender.write(data(4, 0)).unwrap());
    sender.move_output_to(CryptoLevel::Initial);
    assert_eq!(sender.writing(), CryptoLevel::Handshake);
    assert_eq!(sender.first_unsent(CryptoLevel::Initial), Some(v(0)));
    assert_eq!(sender.first_unsent(CryptoLevel::Handshake), Some(v(0)));
    assert!(!sender.has_unsent(CryptoLevel::OneRtt));
}

#[test]
fn a_discarded_level_keeps_nothing() {
    let mut sender = CryptoSender::<OffsetMapCryptoSendBuffer>::new();
    drop(sender.write(data(3, 0)).unwrap());
    drop(sender.discard(CryptoLevel::Initial));
    assert!(sender.is_discarded(CryptoLevel::Initial));
    assert!(!sender.has_unsent(CryptoLevel::Initial));
    // what comes back of its packets, or is written to it, is dropped
    sender.lost(CryptoLevel::Initial, v(0), 3);
    drop(sender.write(data(3, 0)).unwrap());
    assert!(!sender.has_unsent(CryptoLevel::Initial));
}

/// The CRYPTO frames `sender` writes of `level` into a 1-RTT packet of a
/// datagram of at most `max_len` bytes, as the peer reads them, with the
/// summaries the packet's record keeps; and whether it wrote any.
#[allow(clippy::type_complexity)]
fn crypto_frames_written(
    sender: &mut CryptoSender<OffsetMapCryptoSendBuffer>,
    level: CryptoLevel,
    max_len: usize,
) -> (Vec<(u64, Vec<u8>)>, Vec<CryptoSummary>, bool) {
    type Summary = Sum1<FeedbackSummary<u64>>;
    let (keys, receiver) = one_rtt_keys();
    let mut journals = DequeSendJournals::<u64, Summary, ()>::new();
    let mut usage = AeadUsage::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    let wrote;
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, max_len, max_len, false);
        let packet = datagram
            .start_one_rtt_packet(
                journals.start_attempt(()),
                keys.send().unwrap(),
                &mut usage,
                None,
            )
            .unwrap();
        let open = packet.open::<ClassOfSource>();
        let before = open.buffer_len();
        let supplied = PacketForFrameSource::new(open, &FILL_TOKEN).supply(sender, level);
        wrote = supplied.buffer_len() > before;
    }
    let summaries = journals
        .take_link_path(&())
        .flat_map(|record| record.summaries)
        .filter_map(|summary| match summary {
            Sum1::V0(summary) => get::<CryptoSummary, _, _>(&summary).copied(),
            Sum1::Next(never) => match never {},
        })
        .collect();
    let Some(datagram) = batch.datagrams().next() else {
        return (Vec::new(), summaries, wrote);
    };
    let mut packet = BytesMut::from(datagram);
    let (opened, _) = open_one_rtt(
        receiver.receive().unwrap(),
        &crate::share::SoleLogicalPath,
        None,
        &mut packet,
        9,
        None,
    )
    .unwrap();
    let payload = &packet[opened.payload.clone()];
    let frames = Frames::new(
        payload,
        PhantomData::<sakuya_wire::parts::List![sakuya_wire_v1::Part]>,
    )
    .filter_map(|run| match run.unwrap().extract() {
        FrameRun::Crypto(frame) => Some((frame.offset().get().get(), frame.data().to_vec())),
        _ => None,
    })
    .collect();
    (frames, summaries, wrote)
}

#[test]
fn crypto_frames_take_what_the_room_holds_with_their_summaries() {
    let mut sender = CryptoSender::<OffsetMapCryptoSendBuffer>::new();
    sender.move_output_to(CryptoLevel::OneRtt);
    drop(sender.write(data(100, 0)).unwrap());
    drop(sender.write(data(100, 100)).unwrap());
    // a 1-RTT packet takes 26 bytes beyond its frames here; 60 bytes of
    // room: a frame of 57 bytes of data at offset 0 (type, offset, length)
    let (frames, summaries, wrote) = crypto_frames_written(&mut sender, CryptoLevel::OneRtt, 86);
    assert!(wrote);
    assert_eq!(frames, [(0, data(57, 0).to_vec())]);
    assert_eq!(
        summaries,
        [CryptoSummary {
            level: CryptoLevel::OneRtt,
            offset: v(0),
            len: 57
        }]
    );
    assert_eq!(sender.first_unsent(CryptoLevel::OneRtt), Some(v(57)));
    // a larger packet takes the rest of the first block and some of the
    // second, as two frames
    let (frames, summaries, _) = crypto_frames_written(&mut sender, CryptoLevel::OneRtt, 26 + 100);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0], (57, data(43, 57).to_vec()));
    assert_eq!(frames[1].0, 100);
    let len = frames[1].1.len();
    // 3 + 43, then the frame at offset 100 takes two bytes for its offset
    assert_eq!(len, 100 - (3 + 43) - 4);
    assert_eq!(
        summaries,
        [
            CryptoSummary {
                level: CryptoLevel::OneRtt,
                offset: v(57),
                len: 43
            },
            CryptoSummary {
                level: CryptoLevel::OneRtt,
                offset: v(100),
                len
            },
        ]
    );
}

#[test]
fn nothing_is_written_of_a_level_without_unsent_bytes() {
    let mut sender = CryptoSender::<OffsetMapCryptoSendBuffer>::new();
    drop(sender.write(data(10, 0)).unwrap());
    let (frames, summaries, wrote) = crypto_frames_written(&mut sender, CryptoLevel::OneRtt, 1200);
    assert!(!wrote);
    assert!(frames.is_empty() && summaries.is_empty());
    drop(sender.discard(CryptoLevel::Initial));
    let (_, _, wrote) = crypto_frames_written(&mut sender, CryptoLevel::Initial, 1200);
    assert!(!wrote);
}

#[test]
fn a_packet_that_carries_all_of_a_levels_waiting_bytes_leaves_them_unsent_for_the_next_once() {
    let mut sender = CryptoSender::<OffsetMapCryptoSendBuffer>::new();
    drop(sender.write(data(100, 0)).unwrap());
    drop(sender.write(data(50, 100)).unwrap());
    sender.repeat_in_packet(CryptoLevel::Initial);
    // the whole level in one packet, as two frames: unsent again afterwards
    let (frames, summaries, wrote) = crypto_frames_written(&mut sender, CryptoLevel::Initial, 1200);
    assert!(wrote);
    assert_eq!(
        frames,
        [(0, data(100, 0).to_vec()), (100, data(50, 100).to_vec())]
    );
    assert_eq!(summaries.len(), 2);
    assert_eq!(sender.first_unsent(CryptoLevel::Initial), Some(v(0)));
    // once: the next packet carries it again, and it is in flight then
    let (again, _, _) = crypto_frames_written(&mut sender, CryptoLevel::Initial, 1200);
    assert_eq!(again, frames);
    assert_eq!(sender.first_unsent(CryptoLevel::Initial), None);
    // one copy is acknowledged; the other one's loss sends nothing again
    sender.acknowledged(CryptoLevel::Initial, v(0), 100);
    sender.acknowledged(CryptoLevel::Initial, v(100), 50);
    sender.lost(CryptoLevel::Initial, v(0), 100);
    sender.lost(CryptoLevel::Initial, v(100), 50);
    assert!(!sender.has_unsent(CryptoLevel::Initial));
}

#[test]
fn a_packet_that_carries_only_the_waiting_part_of_a_level_leaves_that_part_unsent() {
    // the rest of the level after an earlier packet took the start: what
    // the earlier packet carries stays in flight
    let mut sender = CryptoSender::<OffsetMapCryptoSendBuffer>::new();
    drop(sender.write(data(200, 0)).unwrap());
    sender.repeat_in_packet(CryptoLevel::Initial);
    let (frames, _, _) = crypto_frames_written(&mut sender, CryptoLevel::Initial, 86);
    assert_eq!(frames, [(0, data(57, 0).to_vec())]);
    assert_eq!(sender.first_unsent(CryptoLevel::Initial), Some(v(57)));
    let (frames, _, _) = crypto_frames_written(&mut sender, CryptoLevel::Initial, 1200);
    assert_eq!(frames, [(57, data(143, 57).to_vec())]);
    assert_eq!(sender.first_unsent(CryptoLevel::Initial), Some(v(57)));
    let (again, _, _) = crypto_frames_written(&mut sender, CryptoLevel::Initial, 1200);
    assert_eq!(again, frames);
    assert_eq!(sender.first_unsent(CryptoLevel::Initial), None);
    // the start of the level handed back as lost, as a probe timeout
    // does, while the end is in flight: only the start is unsent again
    let mut sender = CryptoSender::<OffsetMapCryptoSendBuffer>::new();
    sender.move_output_to(CryptoLevel::Handshake);
    drop(sender.write(data(150, 0)).unwrap());
    let _ = crypto_frames_written(&mut sender, CryptoLevel::Handshake, 1200);
    sender.lost(CryptoLevel::Handshake, v(0), 100);
    sender.repeat_in_packet(CryptoLevel::Handshake);
    let (frames, _, _) = crypto_frames_written(&mut sender, CryptoLevel::Handshake, 1200);
    assert_eq!(frames, [(0, data(100, 0).to_vec())]);
    let (again, _, _) = crypto_frames_written(&mut sender, CryptoLevel::Handshake, 1200);
    assert_eq!(again, frames);
    assert_eq!(sender.first_unsent(CryptoLevel::Handshake), None);
}

#[test]
fn a_packet_that_leaves_bytes_of_its_level_waiting_or_of_another_level_leaves_them_in_flight() {
    // part of the level: what went stays in flight
    let mut sender = CryptoSender::<OffsetMapCryptoSendBuffer>::new();
    drop(sender.write(data(200, 0)).unwrap());
    sender.repeat_in_packet(CryptoLevel::Initial);
    let _ = crypto_frames_written(&mut sender, CryptoLevel::Initial, 86);
    sender.clear_repeats();
    let (frames, _, _) = crypto_frames_written(&mut sender, CryptoLevel::Initial, 1200);
    assert_eq!(frames, [(57, data(143, 57).to_vec())]);
    assert_eq!(sender.first_unsent(CryptoLevel::Initial), None);
    // a level not set: in flight once written whole
    let mut sender = CryptoSender::<OffsetMapCryptoSendBuffer>::new();
    sender.move_output_to(CryptoLevel::Handshake);
    drop(sender.write(data(10, 0)).unwrap());
    sender.repeat_in_packet(CryptoLevel::Initial);
    let _ = crypto_frames_written(&mut sender, CryptoLevel::Handshake, 1200);
    assert_eq!(sender.first_unsent(CryptoLevel::Handshake), None);
    // nor once it is cleared
    let mut sender = CryptoSender::<OffsetMapCryptoSendBuffer>::new();
    drop(sender.write(data(10, 0)).unwrap());
    sender.repeat_in_packet(CryptoLevel::Initial);
    sender.clear_repeats();
    let _ = crypto_frames_written(&mut sender, CryptoLevel::Initial, 1200);
    assert_eq!(sender.first_unsent(CryptoLevel::Initial), None);
}
