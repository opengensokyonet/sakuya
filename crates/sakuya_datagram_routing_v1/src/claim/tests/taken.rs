//! Records taken out of a receive area at once: the synchronization is held
//! only for taking them, and what they hold counts against the capacity
//! with what is queued until each block is freed

use std::sync::Arc;

use sakuya_link::byte_quota::ByteQuota;

use super::support::{Candidate, Probe, Reflowed, TestLink, UnclaimedSink, arrived, route};
use crate::claim::queue::{
    DatagramDeliveryPoster, DatagramDeliveryQueue, PostRefusedError, RefCellDatagramDeliveryQueue,
};
use crate::claim::shared::DatagramFinishPolicy;

type Queue = RefCellDatagramDeliveryQueue<Reflowed, TestLink, UnclaimedSink>;

const BLOCK: usize = 16 * 1024;

/// A candidate of a datagram of `bytes`, under `finish`, reflowed to `sink`.
fn candidate_under(
    bytes: &[u8],
    finish: DatagramFinishPolicy<UnclaimedSink>,
    sink: &UnclaimedSink,
) -> Candidate {
    let probe = Probe::new();
    route(bytes, finish, sink, &[&probe]);
    probe.candidate()
}

/// Posts a datagram of `len` bytes, each `byte`, to `queue`.
fn post(queue: &Queue, len: usize, byte: u8) -> Result<(), PostRefusedError> {
    let bytes = vec![byte; len];
    let sink = UnclaimedSink::default();
    let candidate = candidate_under(&bytes, DatagramFinishPolicy::LastTakes, &sink);
    queue.poster().post(&arrived(&bytes), candidate)
}

#[test]
fn taking_out_holds_the_area_only_while_it_takes() {
    let mut queue = Queue::new(4 * BLOCK).unwrap();
    post(&queue, 100, 1).unwrap();
    post(&queue, 100, 2).unwrap();
    let mut taken = queue.lock().take_all();
    // the cell is not borrowed any more: routing posts at once, while the
    // receiver holds the records it took
    post(&queue, 100, 3).unwrap();
    assert_eq!(taken.len(), 2);
    let delivery = taken.front().unwrap();
    assert_eq!(delivery.bytes(), &[1; 100]);
    delivery.claim()[0] = 9;
    assert_eq!(taken.front().unwrap().bytes()[0], 9);
    drop(taken.discard_front());
    assert_eq!(taken.front().unwrap().bytes(), &[2; 100]);
    let mut area = queue.lock();
    assert_eq!(area.len(), 1);
    assert_eq!(area.front().unwrap().bytes(), &[3; 100]);
}

#[test]
fn what_is_taken_out_counts_against_the_capacity_until_freed() {
    let mut queue = Queue::new(2 * BLOCK).unwrap();
    // two blocks, one record in each
    post(&queue, BLOCK, 1).unwrap();
    post(&queue, BLOCK, 2).unwrap();
    let mut taken = queue.lock().take_all();
    assert_eq!(queue.lock().held_bytes(), 0);
    assert_eq!(queue.lock().taken_bytes(), 2 * BLOCK);
    // the area is empty, but what was taken out fills the capacity
    assert_eq!(post(&queue, 10, 3), Err(PostRefusedError::AreaFull));
    assert_eq!(queue.lock().dropped(), 1);
    // freeing one block gives its bytes back at once
    drop(taken.discard_front());
    assert_eq!(queue.lock().taken_bytes(), BLOCK);
    assert_eq!(post(&queue, 10, 3), Ok(()));
    // one block of room was given back, and the new block took it
    assert_eq!(post(&queue, BLOCK, 4), Err(PostRefusedError::AreaFull));
    drop(taken.discard_front());
    assert_eq!(queue.lock().taken_bytes(), 0);
    assert_eq!(post(&queue, BLOCK, 4), Ok(()));
    assert_eq!(queue.lock().held_bytes(), 2 * BLOCK);
}

#[test]
fn a_block_shared_by_records_is_given_back_with_its_last_record() {
    let mut queue = Queue::new(BLOCK).unwrap();
    post(&queue, 100, 1).unwrap();
    post(&queue, 100, 2).unwrap();
    let mut taken = queue.lock().take_all();
    assert_eq!(taken.held_bytes(), BLOCK);
    drop(taken.discard_front());
    assert_eq!(queue.lock().taken_bytes(), BLOCK);
    let boxed = taken.box_front().unwrap();
    assert_eq!(boxed.bytes(), &[2; 100]);
    assert!(taken.is_empty());
    assert_eq!(queue.lock().taken_bytes(), 0);
}

#[test]
fn records_taken_out_keep_their_order_across_takes() {
    let mut queue = Queue::new(8 * BLOCK).unwrap();
    for byte in 1..=3 {
        post(&queue, 10, byte).unwrap();
    }
    let mut seen = Vec::new();
    let mut taken = queue.lock().take_all();
    // the receiver handles one, and the deliverers post more meanwhile
    seen.push(taken.front().unwrap().bytes()[0]);
    drop(taken.discard_front());
    post(&queue, 10, 4).unwrap();
    // the records left are older than those posted since: they go first
    while let Some(delivery) = taken.front() {
        seen.push(delivery.bytes()[0]);
        drop(taken.discard_front());
    }
    let mut taken = queue.lock().take_all();
    post(&queue, 10, 5).unwrap();
    while let Some(delivery) = taken.front() {
        seen.push(delivery.bytes()[0]);
        drop(taken.discard_front());
    }
    let mut area = queue.lock();
    seen.push(area.front().unwrap().bytes()[0]);
    assert_eq!(seen, [1, 2, 3, 4, 5]);
}

#[test]
fn records_put_back_come_before_those_posted_since() {
    let mut queue = Queue::new(4 * BLOCK).unwrap();
    post(&queue, 10, 1).unwrap();
    post(&queue, 10, 2).unwrap();
    let mut taken = queue.lock().take_all();
    drop(taken.discard_front());
    post(&queue, 10, 3).unwrap();
    queue.lock().put_back(taken);
    let mut area = queue.lock();
    assert_eq!(area.taken_bytes(), 0);
    assert_eq!(area.held_bytes(), 2 * BLOCK);
    assert_eq!(area.len(), 2);
    assert_eq!(area.front().unwrap().bytes(), &[2; 10]);
    drop(area.discard_front());
    assert_eq!(area.held_bytes(), BLOCK);
    assert_eq!(area.front().unwrap().bytes(), &[3; 10]);
}

#[test]
fn dropping_what_was_taken_out_gives_everything_back() {
    let sink = UnclaimedSink::default();
    let mut queue = Queue::new(4 * BLOCK).unwrap();
    for byte in 1..=3 {
        let bytes = vec![byte; BLOCK];
        let candidate = candidate_under(&bytes, sink.policy(), &sink);
        queue.poster().post(&arrived(&bytes), candidate).unwrap();
    }
    let mut taken = queue.lock().take_all();
    taken.front().unwrap().claim();
    drop(taken.discard_front());
    assert_eq!(queue.lock().taken_bytes(), 2 * BLOCK);
    // the connection goes, with the records it took and did not read
    drop(taken);
    assert_eq!(queue.lock().taken_bytes(), 0);
    assert_eq!(queue.lock().held_bytes(), 0);
    // neither was claimed: dropping them said they are not wanted
    assert_eq!(sink.handed(), 2);
}

#[test]
fn closing_leaves_what_was_taken_out_to_the_receiver() {
    let sink = UnclaimedSink::default();
    let mut queue = Queue::new(4 * BLOCK).unwrap();
    let poster = queue.poster();
    let bytes = vec![1; 10];
    let candidate = candidate_under(&bytes, sink.policy(), &sink);
    poster.post(&arrived(&bytes), candidate).unwrap();
    let mut taken = queue.lock().take_all();
    drop(queue);
    assert!(poster.is_closed());
    // the records taken out are still the receiver's to read
    assert_eq!(taken.front().unwrap().bytes(), &[1; 10]);
    assert_eq!(sink.handed(), 0);
    drop(taken);
    assert_eq!(sink.handed(), 1);
}

#[test]
fn taken_records_give_their_charge_back_as_they_are_freed() {
    let mut queue = Queue::new(8 * BLOCK).unwrap();
    let quota = ByteQuota::new(4 * BLOCK);
    queue.lock().charge_to(Arc::clone(&quota)).unwrap();
    post(&queue, BLOCK, 1).unwrap();
    post(&queue, BLOCK, 2).unwrap();
    let mut taken = queue.lock().take_all();
    assert_eq!(quota.used(), 2 * BLOCK);
    post(&queue, BLOCK, 3).unwrap();
    assert_eq!(quota.used(), 3 * BLOCK);
    drop(taken.discard_front());
    assert_eq!(quota.used(), 2 * BLOCK);
    // the quota stops counting what is held: the records taken out too
    queue.lock().stop_charging();
    assert_eq!(quota.used(), 0);
    drop(taken);
    assert_eq!(quota.used(), 0);
    assert_eq!(queue.lock().taken_bytes(), 0);
}

#[test]
fn records_put_back_stay_charged() {
    let mut queue = Queue::new(8 * BLOCK).unwrap();
    let quota = ByteQuota::new(4 * BLOCK);
    queue.lock().charge_to(Arc::clone(&quota)).unwrap();
    post(&queue, BLOCK, 1).unwrap();
    let taken = queue.lock().take_all();
    queue.lock().put_back(taken);
    assert_eq!(quota.used(), BLOCK);
    drop(queue.lock().discard_front());
    assert_eq!(quota.used(), 0);
}

#[test]
fn reading_everything_leaves_nothing_held_or_charged() {
    let mut queue = Queue::new(8 * BLOCK).unwrap();
    let quota = ByteQuota::new(8 * BLOCK);
    queue.lock().charge_to(Arc::clone(&quota)).unwrap();
    for round in 0..3_u8 {
        for byte in 0..5 {
            post(&queue, 3000, round * 10 + byte).unwrap();
        }
        let mut taken = queue.lock().take_all();
        post(&queue, 3000, 99).unwrap();
        while taken.front().is_some() {
            drop(taken.discard_front());
        }
        assert_eq!(taken.held_bytes(), 0);
    }
    let mut taken = queue.lock().take_all();
    while taken.front().is_some() {
        drop(taken.discard_front());
    }
    let area = queue.lock();
    assert_eq!((area.held_bytes(), area.taken_bytes()), (0, 0));
    assert_eq!(quota.used(), 0);
}
