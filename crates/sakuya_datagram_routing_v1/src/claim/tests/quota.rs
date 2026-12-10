//! A receive area charged to a byte quota, and what a post says when it
//! queued nothing

use std::sync::Arc;

use sakuya_link::byte_quota::ByteQuota;

use super::support::{Candidate, Probe, Reflowed, TestLink, UnclaimedSink, arrived, route};
use crate::claim::queue::{
    DatagramDeliveryPoster, DatagramDeliveryQueue, PostRefusedError, QueueNotEmptyError,
    RefCellDatagramDeliveryQueue,
};
use crate::claim::shared::DatagramFinishPolicy;

type Queue = RefCellDatagramDeliveryQueue<Reflowed, TestLink, UnclaimedSink>;

/// A candidate of a datagram of `len` bytes, for posting.
fn candidate(len: usize) -> Candidate {
    let probe = Probe::new();
    let sink = UnclaimedSink::default();
    route(
        &vec![7; len],
        DatagramFinishPolicy::LastTakes,
        &sink,
        &[&probe],
    );
    probe.candidate()
}

/// Posts a datagram of `len` bytes to `queue`.
fn post(queue: &Queue, len: usize) -> Result<(), PostRefusedError> {
    queue.poster().post(&arrived(&vec![7; len]), candidate(len))
}

/// A queue of `byte_capacity` charged to a new quota of `quota_capacity`.
fn charged(byte_capacity: usize, quota_capacity: usize) -> (Queue, Arc<ByteQuota>) {
    let mut queue = Queue::new(byte_capacity).unwrap();
    let quota = ByteQuota::new(quota_capacity);
    queue.lock().charge_to(Arc::clone(&quota)).unwrap();
    (queue, quota)
}

const BLOCK: usize = 16 * 1024;

#[test]
fn a_charged_area_reserves_what_it_allocates_and_gives_it_back() {
    let (mut queue, quota) = charged(64 * BLOCK, 4 * BLOCK);
    assert_eq!(post(&queue, 100), Ok(()));
    // the block, not the datagram
    assert_eq!(quota.used(), BLOCK);
    assert_eq!(post(&queue, 100), Ok(()));
    assert_eq!(quota.used(), BLOCK);
    drop(queue.lock().discard_front());
    assert_eq!(quota.used(), BLOCK);
    // the block is freed with its last record
    drop(queue.lock().discard_front());
    assert_eq!(quota.used(), 0);
    assert_eq!(quota.refused(), 0);
}

#[test]
fn a_post_the_quota_cannot_take_is_refused_and_counted() {
    let (mut queue, quota) = charged(64 * BLOCK, BLOCK);
    assert_eq!(post(&queue, 100), Ok(()));
    // exactly full: what fits in the block costs nothing more
    assert_eq!(quota.used(), quota.capacity());
    assert_eq!(post(&queue, 100), Ok(()));
    // a new block would pass the quota
    assert_eq!(post(&queue, BLOCK), Err(PostRefusedError::QuotaFull));
    assert_eq!(quota.refused(), 1);
    assert_eq!(quota.used(), BLOCK);
    let mut area = queue.lock();
    assert_eq!(area.len(), 2);
    // the quota's refusal is not the area's
    assert_eq!(area.dropped(), 0);
    drop(area.discard_front());
    drop(area.discard_front());
    drop(area);
    assert_eq!(quota.used(), 0);
    // with room again, the same datagram is queued
    assert_eq!(post(&queue, BLOCK), Ok(()));
    assert_eq!(quota.used(), BLOCK);
}

#[test]
fn a_full_area_is_told_from_a_full_quota_and_reserves_nothing() {
    let (mut queue, quota) = charged(BLOCK + 100, 64 * BLOCK);
    assert_eq!(post(&queue, 10_000), Ok(()));
    assert_eq!(post(&queue, 10_000), Err(PostRefusedError::AreaFull));
    assert_eq!(quota.used(), BLOCK);
    assert_eq!(quota.refused(), 0);
    assert_eq!(queue.lock().dropped(), 1);
}

#[test]
fn a_queue_that_is_not_charged_is_not_affected_by_stopping() {
    let mut queue = Queue::new(8 * BLOCK).unwrap();
    assert_eq!(post(&queue, 100), Ok(()));
    queue.lock().stop_charging();
    assert_eq!(post(&queue, 100), Ok(()));
    assert_eq!(queue.lock().len(), 2);
}

#[test]
fn stopping_gives_back_what_the_area_holds_and_later_posts_are_not_charged() {
    let (mut queue, quota) = charged(64 * BLOCK, 2 * BLOCK);
    assert_eq!(post(&queue, BLOCK), Ok(()));
    assert_eq!(quota.used(), BLOCK);
    queue.lock().stop_charging();
    assert_eq!(quota.used(), 0);
    // no longer charged: more than the quota has is queued
    assert_eq!(post(&queue, BLOCK), Ok(()));
    assert_eq!(post(&queue, BLOCK), Ok(()));
    assert_eq!(post(&queue, BLOCK), Ok(()));
    assert_eq!((quota.used(), quota.refused()), (0, 0));
    // what is read after stopping gives nothing back a second time
    drop(queue.lock().discard_front());
    assert_eq!(quota.used(), 0);
}

#[test]
fn a_record_moved_out_gives_its_block_back() {
    let (mut queue, quota) = charged(64 * BLOCK, 4 * BLOCK);
    assert_eq!(post(&queue, 100), Ok(()));
    let boxed = queue.lock().box_front().unwrap();
    assert_eq!(quota.used(), 0);
    drop(boxed);
}

#[test]
fn dropping_the_queue_gives_everything_back() {
    let (queue, quota) = charged(64 * BLOCK, 4 * BLOCK);
    for _ in 0..3 {
        assert_eq!(post(&queue, BLOCK), Ok(()));
    }
    assert_eq!(quota.used(), 3 * BLOCK);
    let poster = queue.poster();
    drop(queue);
    assert_eq!(quota.used(), 0);
    // and the queue is closed to its posters
    assert_eq!(
        poster.post(&arrived(b"late"), candidate(4)),
        Err(PostRefusedError::Closed)
    );
}

#[test]
fn a_quota_of_nothing_takes_nothing() {
    let (queue, quota) = charged(64 * BLOCK, 0);
    assert_eq!(post(&queue, 1), Err(PostRefusedError::QuotaFull));
    assert_eq!(quota.refused(), 1);
}

#[test]
fn a_both_full_area_and_quota_report_area_full_without_counting_quota_refusal() {
    let (mut queue, quota) = charged(BLOCK, BLOCK);
    assert_eq!(post(&queue, 100), Ok(()));
    assert_eq!(quota.used(), quota.capacity());
    assert_eq!(post(&queue, BLOCK), Err(PostRefusedError::AreaFull));
    assert_eq!(quota.refused(), 0);
    assert_eq!(queue.lock().dropped(), 1);
}

#[test]
fn charge_to_rejects_a_queue_with_queued_or_taken_records() {
    let mut queue = Queue::new(8 * BLOCK).unwrap();
    let quota = ByteQuota::new(4 * BLOCK);
    assert_eq!(post(&queue, 100), Ok(()));
    assert_eq!(
        queue.lock().charge_to(Arc::clone(&quota)),
        Err(QueueNotEmptyError)
    );

    let mut taken = queue.lock().take_all();
    assert!(queue.lock().is_empty());
    assert_eq!(
        queue.lock().charge_to(Arc::clone(&quota)),
        Err(QueueNotEmptyError)
    );

    drop(taken.discard_front());
    drop(taken);
    assert_eq!(queue.lock().charge_to(Arc::clone(&quota)), Ok(()));
    assert_eq!(post(&queue, 100), Ok(()));
    assert_eq!(quota.used(), BLOCK);
}
