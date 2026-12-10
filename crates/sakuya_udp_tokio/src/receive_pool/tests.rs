use super::*;
use nitori_bytes::ReclaimableSlice;

/// Reads `len` bytes, as a receive does: splits them off the room.
fn read(pool: &mut ReceivePool, len: usize) -> ReclaimableSlice {
    pool.room().split_to(len)
}

#[test]
fn a_block_whose_slices_are_gone_is_reused() {
    let mut pool = ReceivePool::new();
    // Each receive takes the most a receive can: the fourth leaves less
    // than a receive's room.
    for _ in 0..4 {
        drop(read(&mut pool, sys::RECEIVE_SIZE));
    }
    assert_eq!(pool.allocated, 1);

    // The next receive moves on to a block; none is free yet, since the
    // used-up one is still current.
    drop(read(&mut pool, sys::RECEIVE_SIZE));
    assert_eq!((pool.allocated, pool.reclaimed), (2, 0));
    for _ in 0..3 {
        drop(read(&mut pool, sys::RECEIVE_SIZE));
    }

    // The first block's slices are all gone: it is taken again, whole.
    let datagram = read(&mut pool, 1200);
    assert_eq!((pool.allocated, pool.reclaimed), (2, 1));
    assert_eq!(pool.room().len(), BLOCK_SIZE - 1200);
    assert_eq!(datagram.len(), 1200);
}

#[test]
fn a_block_with_a_slice_left_is_not_reused() {
    let mut pool = ReceivePool::new();
    let kept = read(&mut pool, 1200);
    for _ in 0..4 {
        drop(read(&mut pool, sys::RECEIVE_SIZE));
    }
    for _ in 0..4 {
        drop(read(&mut pool, sys::RECEIVE_SIZE));
    }
    // The first block is pinned by `kept`, the second is current: a third
    // is allocated.
    drop(read(&mut pool, 1200));
    assert_eq!((pool.allocated, pool.reclaimed), (3, 0));

    drop(kept);
    for _ in 0..4 {
        drop(read(&mut pool, sys::RECEIVE_SIZE));
    }
    assert_eq!((pool.allocated, pool.reclaimed), (3, 1));
}

#[test]
fn the_pool_keeps_a_bounded_number_of_used_up_blocks() {
    let mut pool = ReceivePool::new();
    let mut kept = Vec::new();
    for _ in 0..(MAX_RETIRED_BLOCKS + 3) {
        kept.push(read(&mut pool, 1200));
        for _ in 0..4 {
            drop(read(&mut pool, sys::RECEIVE_SIZE - 1200));
        }
    }
    assert!(pool.retired.len() <= MAX_RETIRED_BLOCKS);
}
