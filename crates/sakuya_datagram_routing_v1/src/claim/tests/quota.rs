//! A receive area charged to a byte quota, and what a post says when it
//! queued nothing

use std::sync::Arc;

use sakuya_link::byte_quota::ByteQuota;

use super::support::{
    BLOCK, CORE, Candidate, ONE, Probe, RECORD, Reflowed, TestLink, UnclaimedSink, arrived, route,
};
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

#[test]
fn a_shared_quota_releases_each_record_before_its_block() {
    let (mut queue, quota) = charged(64 * BLOCK, 2 * RECORD + 300);
    post(&queue, 100).unwrap();
    post(&queue, 200).unwrap();
    assert_eq!(quota.used(), quota.capacity());
    assert_eq!(queue.lock().held_bytes(), BLOCK + 2 * RECORD);
    drop(queue.lock().discard_front());
    assert_eq!(quota.used(), 200 + RECORD);
    assert_eq!(queue.lock().held_bytes(), BLOCK + 2 * RECORD);
    assert_eq!(post(&queue, 101), Err(PostRefusedError::QuotaFull));
    assert_eq!(quota.used(), 200 + RECORD);
    assert_eq!(quota.refused(), 1);
    post(&queue, 100).unwrap();
    let mut taken = queue.lock().take_all();
    assert_eq!(quota.used(), quota.capacity());
    drop(taken.box_front());
    assert_eq!(quota.used(), 100 + RECORD);
    assert_eq!(taken.held_bytes(), BLOCK + 3 * RECORD);
    queue.lock().put_back(taken);
    assert_eq!(quota.used(), 100 + RECORD);
    drop(queue.lock().box_front());
    assert_eq!(quota.used(), 0);
    assert_eq!(queue.lock().held_bytes(), 0);
}

#[test]
fn a_post_the_quota_cannot_take_is_refused_and_counted() {
    let (mut queue, quota) = charged(64 * BLOCK, 100 + 2 * RECORD);
    post(&queue, 100).unwrap();
    assert_eq!(post(&queue, 1), Err(PostRefusedError::QuotaFull));
    assert_eq!(quota.refused(), 1);
    assert_eq!(quota.used(), 100 + RECORD);
    post(&queue, 0).unwrap();
    assert_eq!(quota.used(), quota.capacity());
    assert_eq!(post(&queue, 0), Err(PostRefusedError::QuotaFull));
    assert_eq!(quota.refused(), 2);
    assert_eq!(quota.used(), quota.capacity());
    let mut area = queue.lock();
    assert_eq!(area.len(), 2);
    assert_eq!(area.dropped(), 0);
    drop(area.discard_front());
    assert_eq!(quota.used(), RECORD);
    drop(area.discard_front());
    drop(area);
    assert_eq!(quota.used(), 0);
    post(&queue, 1).unwrap();
    assert_eq!(quota.used(), 1 + RECORD);
}

#[test]
fn a_full_area_is_told_from_a_full_quota_and_reserves_nothing() {
    let (mut queue, quota) = charged(2 * BLOCK, 64 * BLOCK);
    assert_eq!(post(&queue, 10_000), Ok(()));
    assert_eq!(post(&queue, 10_000), Err(PostRefusedError::AreaFull));
    assert_eq!(quota.used(), 10_000 + RECORD);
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
    assert_eq!(quota.used(), ONE);
    queue.lock().stop_charging();
    assert_eq!(quota.used(), 0);
    // no longer charged: more than the quota has is queued
    assert_eq!(post(&queue, BLOCK), Ok(()));
    assert_eq!(post(&queue, BLOCK), Ok(()));
    assert_eq!(post(&queue, BLOCK), Ok(()));
    assert_eq!((quota.used(), quota.refused()), (0, 0));
    // what is read after stopping gives nothing back a second time
    let discarded = queue.lock().discard_front();
    drop(discarded);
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
    assert_eq!(quota.used(), 3 * ONE);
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
    let (mut queue, quota) = charged(ONE, 100 + RECORD);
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
    assert_eq!(quota.used(), 100 + RECORD);
}

#[test]
fn claiming_does_not_lose_the_original_record_charge() {
    let (mut queue, quota) = charged(BLOCK + 2 * (RECORD + CORE), 64 * BLOCK);
    let sink = UnclaimedSink::default();
    let undecided = || {
        let probe = Probe::new();
        route(&[7; 10], sink.policy(), &sink, &[&probe]);
        probe.candidate()
    };
    for _ in 0..2 {
        let posted = queue.poster().post(&arrived(&[7; 10]), undecided());
        assert_eq!(posted, Ok(()));
    }
    assert_eq!(quota.used(), 2 * (10 + RECORD + CORE));
    assert_eq!(queue.lock().held_bytes(), BLOCK + 2 * (RECORD + CORE));
    // full: a record without a core does not fit either
    assert_eq!(post(&queue, 10), Err(PostRefusedError::AreaFull));
    // claiming releases the core at once, but the area counts it until the
    // block goes
    queue.lock().front().unwrap().claim();
    assert_eq!(quota.used(), 2 * (10 + RECORD + CORE));
    let discarded = queue.lock().discard_front();
    drop(discarded);
    assert_eq!(quota.used(), 10 + RECORD + CORE);
    let discarded = queue.lock().discard_front();
    drop(discarded);
    assert_eq!(quota.used(), 0);
}

#[test]
fn a_datagram_posted_without_its_decision_keeps_no_core_and_is_handed_off_only_if_unclaimed() {
    let (mut queue, quota) = charged(BLOCK + RECORD, 64 * BLOCK);
    let sink = UnclaimedSink::default();
    let poster = queue.poster();
    let post = || {
        let probe = Probe::new();
        route(&[7; 10], sink.policy(), &sink, &[&probe]);
        let mut candidate = probe.candidate();
        let decision = candidate.take_decision();
        assert!(decision.undecided() && !candidate.undecided());
        assert_eq!(decision.route_match(), candidate.route_match());
        let posted = poster.post(&arrived(&[7; 10]), candidate);
        // whatever became of the post, nothing is decided yet
        assert_eq!(sink.handed(), 0);
        (posted, decision)
    };
    let (posted, decision) = post();
    assert_eq!(posted, Ok(()));
    assert_eq!(quota.used(), 10 + RECORD);
    decision.claim();
    let (posted, decision) = post();
    assert_eq!(posted, Err(PostRefusedError::AreaFull));
    decision.claim();
    assert_eq!(sink.handed(), 0);
    let closed = queue.lock().close();
    drop(closed);
    let (posted, decision) = post();
    assert_eq!(posted, Err(PostRefusedError::Closed));
    drop(decision);
    assert_eq!(sink.handed(), 1);
    drop(queue);
    assert_eq!(quota.used(), 0);
}

#[test]
fn separate_taken_batches_return_only_their_own_remaining_charges() {
    let (mut queue, quota) = charged(4 * BLOCK, 4 * BLOCK);
    for len in [1, 2] {
        post(&queue, len).unwrap();
    }
    let mut first = queue.lock().take_all();
    post(&queue, 3).unwrap();
    let second = queue.lock().take_all();
    drop(first.discard_front());
    assert_eq!(quota.used(), 5 + 2 * RECORD);
    drop(second);
    assert_eq!(quota.used(), 2 + RECORD);
    queue.lock().stop_charging();
    assert_eq!(quota.used(), 0);
    queue.lock().put_back(first);
    drop(queue.lock().discard_front());
    assert_eq!(quota.used(), 0);
}

#[test]
fn a_record_overflowing_the_shared_total_leaves_both_ledgers_unchanged() {
    let (mut queue, quota) = charged(2 * BLOCK, usize::MAX);
    let reserved = quota.charge(usize::MAX - RECORD).unwrap();
    assert_eq!(post(&queue, 1), Err(PostRefusedError::QuotaFull));
    assert_eq!(quota.used(), usize::MAX - RECORD);
    assert_eq!(quota.refused(), 1);
    assert_eq!(queue.lock().held_bytes(), 0);
    post(&queue, 0).unwrap();
    assert_eq!(quota.used(), usize::MAX);
    drop(queue.lock().discard_front());
    assert_eq!(quota.used(), usize::MAX - RECORD);
    drop(reserved);
    assert_eq!(quota.used(), 0);
}
