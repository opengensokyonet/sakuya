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
    assert_eq!(queue.blocks.len(), 1);
    assert_eq!(queue.held_bytes(), 10_000);
    queue.push(2, &[2; 10_000]).unwrap();
    // The second record starts a new block, and the 6384 bytes left in the
    // first one are held as well.
    assert_eq!(queue.blocks.len(), 2);
    assert_eq!(queue.held_bytes(), 16_384 + 10_000);
    assert_eq!(queue.blocks[0].data.len(), 16_384);
    assert_eq!(queue.blocks[1].data.len(), 16_384);
    // A small record fills the newest block, not the first.
    queue.push(3, &[3; 6384]).unwrap();
    assert_eq!(queue.blocks.len(), 2);
    assert_eq!(queue.held_bytes(), 16_384 + 16_384);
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
    assert_eq!(queue.held_bytes(), 65);
}

#[test]
fn a_record_longer_than_a_block_has_a_block_of_its_own() {
    let mut queue = BlockRecordQueue::<u32, 64>::new(1000);
    queue.push(1, &[1; 10]).unwrap();
    queue.push(2, &[2; 100]).unwrap();
    queue.push(3, &[3; 64]).unwrap();
    assert_eq!(queue.blocks.len(), 3);
    assert_eq!(queue.blocks[1].data.len(), 100);
    assert_eq!(queue.blocks[2].data.len(), 64);
    // 10 + 54 left over in the first block, 100 exactly, 64.
    assert_eq!(queue.held_bytes(), 64 + 100 + 64);
    // The oversize block is full: the next record starts a new block.
    queue.push(4, &[4; 1]).unwrap();
    assert_eq!(queue.blocks.len(), 4);
    assert_eq!(pop(&mut queue), Some((1, vec![1; 10])));
    assert_eq!(pop(&mut queue), Some((2, vec![2; 100])));
    assert_eq!(queue.held_bytes(), 64 + 1);
    assert_eq!(queue.blocks.len(), 2);
}

#[test]
fn the_block_queue_judges_the_capacity_by_what_it_holds() {
    let mut queue = BlockRecordQueue::<u32, 64>::new(100);
    queue.push(1, &[1; 40]).unwrap();
    // 40 + 24 lost + 40 = 104 > 100, although the records total 80.
    let error = queue.push(2, &[2; 40]).unwrap_err();
    assert_eq!(error.to_string(), "the record queue is full");
    assert_eq!(error.into_meta(), 2);
    assert_eq!(
        (queue.len(), queue.held_bytes(), queue.blocks.len()),
        (1, 40, 1)
    );
    // The queue is unchanged: what fits in the same block still fits.
    queue.push(3, &[3; 24]).unwrap();
    assert_eq!(queue.held_bytes(), 64);
    // A new block now: 64 + 36 = 100 fits, 64 + 37 does not.
    assert_eq!(queue.push(4, &[4; 37]).unwrap_err().into_meta(), 4);
    queue.push(5, &[5; 36]).unwrap();
    assert_eq!(queue.held_bytes(), 100);
    queue.push(6, &[]).unwrap();
    assert_eq!(queue.push(7, &[7]).unwrap_err().into_meta(), 7);
    // Taking the first block's records out frees its whole 64 bytes.
    assert_eq!(pop(&mut queue), Some((1, vec![1; 40])));
    assert_eq!(queue.held_bytes(), 100);
    assert_eq!(pop(&mut queue), Some((3, vec![3; 24])));
    assert_eq!(queue.held_bytes(), 36);
    queue.push(8, &[8; 28]).unwrap();
    assert_eq!(queue.held_bytes(), 64);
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
    assert_eq!(queue.held_bytes(), 9 * 64 + 50);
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
    assert_eq!((queue.blocks.len(), queue.held_bytes()), (1, 5));
}

#[test]
fn a_partly_read_block_stays_held() {
    let mut queue = BlockRecordQueue::<u32, 64>::new(10_000);
    queue.push(1, &[1; 20]).unwrap();
    queue.push(2, &[2; 20]).unwrap();
    assert_eq!(queue.discard_front(), Some(1));
    assert_eq!((queue.blocks.len(), queue.held_bytes()), (1, 40));
    assert_eq!(pop(&mut queue), Some((2, vec![2; 20])));
    assert_eq!((queue.blocks.len(), queue.held_bytes()), (0, 0));
}

#[test]
fn debug_shows_counts_and_not_bytes() {
    let mut block = BlockRecordQueue::<u32, 64>::new(1000);
    block.push(1, b"secret").unwrap();
    let text = format!("{block:?}");
    assert!(
        text.contains("len: 1") && text.contains("held_bytes: 6"),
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
