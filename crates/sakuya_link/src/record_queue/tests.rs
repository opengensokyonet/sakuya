//! Tests for the record queues.

use bytes::Buf;

use super::*;

/// Pops the oldest record and returns its metadata and its bytes.
fn pop<Q: RecordQueue<Meta = u32>>(queue: &mut Q) -> Option<(u32, Vec<u8>)> {
    let record = queue.pop_front()?;
    let mut owned = record.bytes;
    Some((record.meta, owned.copy_to_bytes(owned.remaining()).to_vec()))
}

fn check_empty_queue_answers_none<Q: RecordQueue<Meta = u32>>(mut queue: Q) {
    assert!(queue.is_empty());
    assert_eq!(queue.len(), 0);
    assert_eq!(queue.held_bytes(), 0);
    assert!(queue.front_mut().is_none());
    assert!(queue.pop_front().is_none());
    assert!(queue.discard_front().is_none());
    assert_eq!(queue.held_bytes(), 0);
}

fn check_front_mut_changes_are_seen_by_pop<Q: RecordQueue<Meta = u32>>(mut queue: Q) {
    queue.push(1, &[1, 2, 3]).unwrap();
    queue.push(2, &[4, 5]).unwrap();
    {
        let front = queue.front_mut().unwrap();
        assert_eq!((*front.meta, &*front.bytes), (1, &[1, 2, 3][..]));
        front.bytes[0] = 9;
        front.bytes[2] = 7;
        *front.meta = 10;
    }
    assert_eq!(pop(&mut queue), Some((10, vec![9, 2, 7])));
    let front = queue.front_mut().unwrap();
    assert_eq!((*front.meta, &*front.bytes), (2, &[4, 5][..]));
}

fn check_discard_front_returns_only_the_meta<Q: RecordQueue<Meta = u32>>(mut queue: Q) {
    queue.push(1, &[1; 5]).unwrap();
    queue.push(2, &[2; 6]).unwrap();
    assert_eq!(queue.discard_front(), Some(1));
    assert_eq!(queue.len(), 1);
    assert_eq!(pop(&mut queue), Some((2, vec![2; 6])));
    assert_eq!(queue.discard_front(), None);
}

fn check_order_is_first_in_first_out<Q: RecordQueue<Meta = u32>>(mut queue: Q) {
    for i in 0..20u32 {
        let byte = u8::try_from(i).unwrap();
        queue.push(i, &vec![byte; 5 + i as usize]).unwrap();
    }
    for i in 0..20u32 {
        let byte = u8::try_from(i).unwrap();
        if i % 3 == 0 {
            assert_eq!(queue.discard_front(), Some(i));
        } else {
            assert_eq!(pop(&mut queue), Some((i, vec![byte; 5 + i as usize])));
        }
    }
    assert!(queue.is_empty());
    assert_eq!(queue.held_bytes(), 0);
}

fn check_zero_length_records_are_records<Q: RecordQueue<Meta = u32>>(mut queue: Q) {
    queue.push(1, &[]).unwrap();
    queue.push(2, &[8]).unwrap();
    queue.push(3, &[]).unwrap();
    assert_eq!(queue.len(), 3);
    assert_eq!(pop(&mut queue), Some((1, vec![])));
    assert_eq!(pop(&mut queue), Some((2, vec![8])));
    assert_eq!(pop(&mut queue), Some((3, vec![])));
    assert_eq!(queue.held_bytes(), 0);
}

#[test]
fn empty_queues_answer_none() {
    check_empty_queue_answers_none(BlockRecordQueue::<u32, 64>::new(1000));
    check_empty_queue_answers_none(BoxedRecordQueue::<u32>::new(1000));
}

#[test]
fn front_mut_changes_are_seen_by_pop_front() {
    check_front_mut_changes_are_seen_by_pop(BlockRecordQueue::<u32, 64>::new(1000));
    check_front_mut_changes_are_seen_by_pop(BoxedRecordQueue::<u32>::new(1000));
}

#[test]
fn discard_front_returns_only_the_meta() {
    check_discard_front_returns_only_the_meta(BlockRecordQueue::<u32, 64>::new(1000));
    check_discard_front_returns_only_the_meta(BoxedRecordQueue::<u32>::new(1000));
}

#[test]
fn order_is_kept_across_blocks() {
    check_order_is_first_in_first_out(BlockRecordQueue::<u32, 64>::new(100_000));
    check_order_is_first_in_first_out(BoxedRecordQueue::<u32>::new(100_000));
}

#[test]
fn zero_length_records_are_kept() {
    check_zero_length_records_are_records(BlockRecordQueue::<u32, 64>::new(1000));
    check_zero_length_records_are_records(BoxedRecordQueue::<u32>::new(1000));
}

#[test]
fn a_record_does_not_cross_a_block() {
    let mut queue = BlockRecordQueue::<u32>::new(1 << 20);
    queue.push(1, &[1; 10_000]).unwrap();
    // The block counts in full from when it is allocated.
    assert_eq!(queue.blocks.len(), 1);
    assert_eq!(queue.held_bytes(), 16_384);
    queue.push(2, &[2; 10_000]).unwrap();
    // The second record starts a new block; the 6384 bytes left in the
    // first one stay held.
    assert_eq!(queue.blocks.len(), 2);
    assert_eq!(queue.held_bytes(), 2 * 16_384);
    assert_eq!(queue.blocks[0].size, 16_384);
    assert_eq!(queue.blocks[1].size, 16_384);
    // A small record fills the newest block, not the first.
    queue.push(3, &[3; 6384]).unwrap();
    assert_eq!(queue.blocks.len(), 2);
    assert_eq!(queue.blocks[1].data.len(), 16_384);
    assert_eq!(queue.held_bytes(), 2 * 16_384);
    assert_eq!(pop(&mut queue), Some((1, vec![1; 10_000])));
    assert_eq!(queue.blocks.len(), 1);
    assert_eq!(queue.held_bytes(), 16_384);
    assert_eq!(pop(&mut queue), Some((2, vec![2; 10_000])));
    assert_eq!(pop(&mut queue), Some((3, vec![3; 6384])));
}

#[test]
fn a_record_that_fills_the_block_exactly_fits() {
    let mut queue = BlockRecordQueue::<u32, 64>::new(1000);
    queue.push(1, &[1; 40]).unwrap();
    queue.push(2, &[2; 24]).unwrap();
    assert_eq!(queue.blocks.len(), 1);
    assert_eq!(queue.held_bytes(), 64);
    queue.push(3, &[3; 1]).unwrap();
    assert_eq!(queue.blocks.len(), 2);
    assert_eq!(queue.held_bytes(), 128);
}

#[test]
fn a_record_longer_than_a_block_has_a_block_of_its_own() {
    let mut queue = BlockRecordQueue::<u32, 64>::new(1000);
    queue.push(1, &[1; 10]).unwrap();
    queue.push(2, &[2; 100]).unwrap();
    queue.push(3, &[3; 64]).unwrap();
    assert_eq!(queue.blocks.len(), 3);
    assert_eq!(queue.blocks[1].size, 100);
    assert_eq!(queue.blocks[2].size, 64);
    // A block, 100 exactly, a block.
    assert_eq!(queue.held_bytes(), 64 + 100 + 64);
    // The oversize block is full: the next record starts a new block.
    queue.push(4, &[4; 1]).unwrap();
    assert_eq!(queue.blocks.len(), 4);
    assert_eq!(pop(&mut queue), Some((1, vec![1; 10])));
    assert_eq!(pop(&mut queue), Some((2, vec![2; 100])));
    assert_eq!(queue.held_bytes(), 64 + 64);
    assert_eq!(queue.blocks.len(), 2);
}

#[test]
fn the_block_queue_judges_the_capacity_by_what_it_allocates() {
    let mut queue = BlockRecordQueue::<u32, 64>::new(128);
    queue.push(1, &[1; 40]).unwrap();
    assert_eq!(queue.held_bytes(), 64);
    queue.push(2, &[2; 40]).unwrap();
    assert_eq!(queue.held_bytes(), 128);
    // 30 bytes do not fit in the 24 left of the second block, and a third
    // block would pass the capacity, although the records total 110.
    let error = queue.push(3, &[3; 30]).unwrap_err();
    assert_eq!(error.to_string(), "the record queue is full");
    assert_eq!(error.into_meta(), 3);
    assert_eq!(
        (queue.len(), queue.held_bytes(), queue.blocks.len()),
        (2, 128, 2)
    );
    // The queue is unchanged: what fits in the newest block still fits,
    // with no more memory held.
    queue.push(4, &[4; 24]).unwrap();
    assert_eq!(queue.held_bytes(), 128);
    queue.push(5, &[]).unwrap();
    assert_eq!(queue.push(6, &[6]).unwrap_err().into_meta(), 6);
    // Taking the first block's record out frees its whole 64 bytes.
    assert_eq!(pop(&mut queue), Some((1, vec![1; 40])));
    assert_eq!(queue.held_bytes(), 64);
    // An oversize block counts its own length.
    assert_eq!(queue.push(7, &[7; 65]).unwrap_err().into_meta(), 7);
    queue.push(8, &[8; 64]).unwrap();
    assert_eq!(queue.held_bytes(), 128);
}

#[test]
fn the_block_queue_tells_how_much_a_push_grows_what_it_holds() {
    let mut queue = BlockRecordQueue::<u32, 64>::new(1024);
    // no block yet: a new one, or one of the record's own length
    assert_eq!(queue.growth_for(10), 64);
    assert_eq!(queue.growth_for(100), 100);
    queue.push(1, &[1; 40]).unwrap();
    // what fits in the 24 bytes left costs nothing, the rest a new block
    assert_eq!(queue.growth_for(24), 0);
    assert_eq!(queue.growth_for(0), 0);
    assert_eq!(queue.growth_for(25), 64);
    for len in [0, 24, 25, 64, 65] {
        let before = queue.held_bytes();
        let growth = queue.growth_for(len);
        queue.push(2, &vec![0; len]).unwrap();
        assert_eq!(queue.held_bytes() - before, growth, "len {len}");
    }
}

#[test]
fn the_block_queue_never_allocates_past_its_capacity() {
    // Records of every length up to a little over a block, pushed until
    // full and then taken out in turns: the blocks allocated, which the
    // queue counts, never pass the capacity.
    let mut queue = BlockRecordQueue::<u32, 64>::new(300);
    for (meta, round) in (0..200usize).enumerate() {
        let len = (round * 37) % 80;
        let _ = queue.push(u32::try_from(meta).unwrap(), &vec![1; len]);
        if round % 3 == 0 {
            queue.discard_front();
        }
        let allocated: usize = queue.blocks.iter().map(|block| block.size).sum();
        assert_eq!(queue.held_bytes(), allocated);
        assert!(allocated <= queue.byte_capacity());
    }
}

#[test]
fn a_block_queue_below_a_block_holds_nothing() {
    let mut queue = BlockRecordQueue::<u32, 64>::new(63);
    assert_eq!(queue.push(1, &[1]).unwrap_err().into_meta(), 1);
    assert_eq!(queue.push(2, &[]).unwrap_err().into_meta(), 2);
    assert_eq!((queue.len(), queue.held_bytes()), (0, 0));
}

#[test]
fn an_oversize_record_over_the_capacity_is_refused() {
    let mut queue = BlockRecordQueue::<u32, 64>::new(100);
    assert_eq!(queue.push(1, &[0; 101]).unwrap_err().into_meta(), 1);
    assert!(queue.is_empty());
    assert_eq!(queue.blocks.len(), 0);
    queue.push(2, &[0; 100]).unwrap();
    assert_eq!(queue.held_bytes(), 100);
}

#[test]
fn the_boxed_queue_judges_the_capacity_by_the_record_lengths() {
    let mut queue = BoxedRecordQueue::<u32>::new(10);
    queue.push(1, &[1; 6]).unwrap();
    assert_eq!(queue.push(2, &[2; 5]).unwrap_err().into_meta(), 2);
    queue.push(3, &[3; 4]).unwrap();
    assert_eq!((queue.len(), queue.held_bytes()), (2, 10));
    assert_eq!(queue.discard_front(), Some(1));
    assert_eq!(queue.held_bytes(), 4);
    queue.push(4, &[4; 6]).unwrap();
    assert_eq!(queue.held_bytes(), 10);
}

#[test]
fn the_boxed_queue_hands_out_the_allocation() {
    let mut queue = BoxedRecordQueue::<u32>::new(100);
    queue.push(1, &[1, 2, 3, 4]).unwrap();
    let held = queue.records.front().unwrap().bytes.as_ptr();
    let record = queue.pop_front().unwrap();
    assert_eq!(&record.bytes[..], &[1, 2, 3, 4]);
    assert_eq!(record.bytes.as_ptr(), held);
    assert_eq!(queue.held_bytes(), 0);
}

#[test]
fn the_block_queue_copies_out() {
    let mut queue = BlockRecordQueue::<u32, 64>::new(1000);
    queue.push(1, &[1, 2, 3, 4]).unwrap();
    let held = queue.blocks.front().unwrap().data.as_ptr();
    let record = queue.pop_front().unwrap();
    assert_eq!(&record.bytes[..], &[1, 2, 3, 4]);
    assert_ne!(record.bytes.as_ptr(), held);
}

#[test]
fn the_queues_copy_in() {
    let mut source = [1u8, 2, 3];
    let mut block = BlockRecordQueue::<u32, 64>::new(1000);
    let mut boxed = BoxedRecordQueue::<u32>::new(1000);
    block.push(1, &source).unwrap();
    boxed.push(1, &source).unwrap();
    source.fill(9);
    assert_eq!(source, [9; 3]);
    assert_eq!(pop(&mut block), Some((1, vec![1, 2, 3])));
    assert_eq!(pop(&mut boxed), Some((1, vec![1, 2, 3])));
}

#[test]
fn a_read_block_is_freed() {
    let mut queue = BlockRecordQueue::<u32, 64>::new(10_000);
    for i in 0..10u32 {
        queue.push(i, &[0; 50]).unwrap();
    }
    assert_eq!(queue.blocks.len(), 10);
    assert_eq!(queue.held_bytes(), 10 * 64);
    for i in 0..10u32 {
        if i % 2 == 0 {
            assert_eq!(queue.discard_front(), Some(i));
        } else {
            assert_eq!(pop(&mut queue).map(|record| record.0), Some(i));
        }
        assert_eq!(queue.blocks.len(), 9 - i as usize);
    }
    assert_eq!(queue.blocks.len(), 0);
    assert_eq!(queue.held_bytes(), 0);
    assert!(queue.is_empty());
    // The queue starts over with a new block.
    queue.push(0, &[0; 5]).unwrap();
    assert_eq!((queue.blocks.len(), queue.held_bytes()), (1, 64));
}

#[test]
fn a_partly_read_block_stays_held() {
    let mut queue = BlockRecordQueue::<u32, 64>::new(10_000);
    queue.push(1, &[1; 20]).unwrap();
    queue.push(2, &[2; 20]).unwrap();
    assert_eq!(queue.discard_front(), Some(1));
    assert_eq!((queue.blocks.len(), queue.held_bytes()), (1, 64));
    assert_eq!(pop(&mut queue), Some((2, vec![2; 20])));
    assert_eq!((queue.blocks.len(), queue.held_bytes()), (0, 0));
}

#[test]
fn prepended_records_come_first_in_their_blocks() {
    let mut taken = BlockRecordQueue::<u32, 64>::new(1000);
    taken.push(1, &[1; 20]).unwrap();
    taken.push(2, &[2; 20]).unwrap();
    let mut queue = BlockRecordQueue::<u32, 64>::new(1000);
    queue.push(3, &[3; 20]).unwrap();
    queue.prepend(taken);
    assert_eq!(
        (queue.len(), queue.blocks.len(), queue.held_bytes()),
        (3, 2, 128)
    );
    // the newest block is still the one posted to last
    queue.push(4, &[4; 20]).unwrap();
    assert_eq!(queue.held_bytes(), 128);
    assert_eq!(pop(&mut queue), Some((1, vec![1; 20])));
    assert_eq!(pop(&mut queue), Some((2, vec![2; 20])));
    // the first block went with its last record
    assert_eq!(queue.held_bytes(), 64);
    assert_eq!(pop(&mut queue), Some((3, vec![3; 20])));
    assert_eq!(pop(&mut queue), Some((4, vec![4; 20])));
    assert_eq!(queue.held_bytes(), 0);
}

#[test]
fn prepending_to_an_empty_queue_keeps_writing_the_last_block() {
    let mut taken = BlockRecordQueue::<u32, 64>::new(1000);
    taken.push(1, &[1; 20]).unwrap();
    let mut queue = BlockRecordQueue::<u32, 64>::new(1000);
    queue.prepend(taken);
    queue.push(2, &[2; 20]).unwrap();
    assert_eq!((queue.blocks.len(), queue.held_bytes()), (1, 64));
    assert_eq!(pop(&mut queue), Some((1, vec![1; 20])));
    assert_eq!(pop(&mut queue), Some((2, vec![2; 20])));
}

#[test]
fn a_queue_past_its_capacity_takes_no_new_block() {
    let mut taken = BlockRecordQueue::<u32, 64>::new(64);
    taken.push(1, &[1; 64]).unwrap();
    let mut queue = BlockRecordQueue::<u32, 64>::new(64);
    queue.push(2, &[2; 64]).unwrap();
    queue.prepend(taken);
    assert_eq!(queue.held_bytes(), 128);
    assert!(queue.push(3, &[3; 1]).is_err());
}

#[test]
fn debug_shows_counts_and_not_bytes() {
    let mut block = BlockRecordQueue::<u32, 64>::new(1000);
    block.push(1, b"secret").unwrap();
    let text = format!("{block:?}");
    assert!(
        text.contains("len: 1") && text.contains("held_bytes: 64"),
        "{text}"
    );
    assert!(!text.contains("secret"));
    let mut boxed = BoxedRecordQueue::<u32>::new(1000);
    boxed.push(1, b"secret").unwrap();
    let text = format!("{boxed:?}");
    assert!(
        text.contains("len: 1") && text.contains("held_bytes: 6"),
        "{text}"
    );
    assert!(!text.contains("secret"));
}

#[test]
fn the_boxed_queue_does_not_overflow_near_usize_max() {
    let mut queue = BoxedRecordQueue::<u32>::new(usize::MAX);
    queue.held_bytes = usize::MAX - 2;
    assert_eq!(queue.push(1, &[1, 2, 3]).unwrap_err().into_meta(), 1);
    assert_eq!(queue.held_bytes(), usize::MAX - 2);
}
