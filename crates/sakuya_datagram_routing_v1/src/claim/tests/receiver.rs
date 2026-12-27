//! A receiver behind a delivery queue: the receive area, the view, and the
//! records moved out

use std::sync::Arc;

use sakuya_link::byte_quota::ByteQuota;
use sakuya_link::{Link as _, ReceivedDatagram};

use super::support::{
    BLOCK, CORE, Candidate, ONE, Probe, RECORD, Reflowed, TestLink, UnclaimedSink, arrived,
    route_info,
};
use crate::claim::deliverer::DatagramDeliverer;
use crate::claim::erased::ErasedDatagramDeliverer;
use crate::claim::group::dispatch_claim;
use crate::claim::queue::{
    DatagramDeliveryPoster, DatagramDeliveryQueue, MAX_QUEUE_BYTE_CAPACITY,
    RefCellDatagramDeliveryPoster, RefCellDatagramDeliveryQueue,
};
use crate::claim::shared::DatagramFinishPolicy;

type Queue = RefCellDatagramDeliveryQueue<Reflowed, TestLink, UnclaimedSink>;

/// Copies every datagram into its receiver's queue.
struct Queued(RefCellDatagramDeliveryPoster<Reflowed, TestLink, UnclaimedSink>);

impl DatagramDeliverer<Reflowed, TestLink> for Queued {
    type Handoff = UnclaimedSink;

    fn deliver(&self, datagram: &ReceivedDatagram<&[u8], TestLink>, candidate: Candidate) {
        let _ = self.0.post(datagram, candidate);
    }
}

type LocalTarget = dyn ErasedDatagramDeliverer<Reflowed, TestLink, UnclaimedSink>;

/// Two receivers, each behind its own queue of `byte_capacity`.
fn receivers(byte_capacity: usize) -> [(Queue, Arc<LocalTarget>); 2] {
    [(), ()].map(|()| {
        let queue = Queue::new(byte_capacity).unwrap();
        #[expect(
            clippy::arc_with_non_send_sync,
            reason = "routing takes deliverers as `Arc`; this receiver is single-threaded"
        )]
        let deliverer: Arc<LocalTarget> = Arc::new(Queued(queue.poster()));
        (queue, deliverer)
    })
}

/// Routes `bytes` to the deliverers under `finish`.
fn route(
    bytes: &[u8],
    finish: DatagramFinishPolicy<UnclaimedSink>,
    sink: &UnclaimedSink,
    deliverers: &[&Arc<LocalTarget>],
) {
    let datagram = arrived(bytes);
    let entries = deliverers
        .iter()
        .map(|deliverer| (Arc::clone(deliverer), route_info()))
        .collect::<Vec<_>>();
    dispatch_claim(&datagram, finish, || sink.reflow(&datagram), entries);
}

#[test]
fn each_receiver_reads_its_own_copy_and_both_claims_stand() {
    let [(mut first, to_first), (mut second, to_second)] = receivers(64 * 1024);
    let sink = UnclaimedSink::default();
    route(b"datagram", sink.policy(), &sink, &[&to_first, &to_second]);
    {
        let mut area = first.lock();
        let delivery = area.front().unwrap();
        assert_eq!(delivery.bytes(), b"datagram");
        assert_eq!(delivery.route_match(), &route_info());
        assert_eq!(delivery.arrival().link().id().local, 7);
        let bytes = delivery.claim();
        // Processed in place: the receiver's own copy changes.
        bytes.fill(0);
        drop(area.discard_front());
    }
    let mut area = second.lock();
    let delivery = area.front().unwrap();
    assert_eq!(delivery.bytes(), b"datagram");
    delivery.claim();
    drop(area.discard_front());
    assert!(area.is_empty());
    assert_eq!(sink.handed(), 0);
}

#[test]
fn discarding_without_claiming_is_not_wanting() {
    let [(mut first, to_first), (mut second, to_second)] = receivers(64 * 1024);
    let sink = UnclaimedSink::default();
    route(b"nobody", sink.policy(), &sink, &[&to_first, &to_second]);
    let discarded = first.lock().discard_front();
    drop(discarded);
    assert_eq!(sink.handed(), 0);
    let discarded = second.lock().discard_front();
    drop(discarded);
    assert_eq!(sink.handed(), 1);
}

#[test]
fn a_discarded_record_keeps_the_use_of_its_link_past_the_area() {
    let mut queue = Queue::new(64 * 1024).unwrap();
    // posts a datagram whose record is left with the last use of its link
    let post = |queue: &Queue| {
        let datagram = arrived(b"last");
        let uses = datagram.arrival().link().uses();
        let probe = Probe::new();
        let sink = UnclaimedSink::default();
        super::support::route(b"last", DatagramFinishPolicy::LastTakes, &sink, &[&probe]);
        queue.poster().post(&datagram, probe.candidate()).unwrap();
        drop(datagram);
        assert_eq!(uses.strong_count(), 1);
        uses
    };

    let uses = post(&queue);
    let mut area = queue.lock();
    let discarded = area.discard_front();
    assert!(area.is_empty());
    assert_eq!(uses.strong_count(), 1);
    drop(area);
    drop(discarded);
    assert_eq!(uses.strong_count(), 0);

    let uses = post(&queue);
    let mut taken = queue.lock().take_all();
    let discarded = taken.discard_front();
    assert!(taken.is_empty());
    assert_eq!(uses.strong_count(), 1);
    drop(discarded);
    assert_eq!(uses.strong_count(), 0);
}

#[test]
fn a_record_moved_out_keeps_its_say() {
    let [(mut first, to_first), (mut second, to_second)] = receivers(64 * 1024);
    let sink = UnclaimedSink::default();
    route(b"later", sink.policy(), &sink, &[&to_first, &to_second]);
    let mut boxed = first.lock().box_front().unwrap();
    // The record left the receive area, whose block is freed.
    assert!(first.lock().is_empty());
    assert_eq!(first.lock().held_bytes(), 0);
    assert_eq!(boxed.bytes(), b"later");
    assert_eq!(boxed.arrival().link().id().local, 7);
    let discarded = second.lock().discard_front();
    drop(discarded);
    assert_eq!(sink.handed(), 0);
    let delivery = boxed.delivery();
    assert_eq!(delivery.bytes(), b"later");
    delivery.claim()[0] = b'L';
    assert_eq!(boxed.bytes(), b"Later");
    drop(boxed);
    assert_eq!(sink.handed(), 0);
}

#[test]
fn a_full_receive_area_drops_the_newest_and_counts_it() {
    // One block of 16 KiB fits, a second does not.
    let [(mut queue, deliverer), _] = receivers(BLOCK + RECORD + CORE);
    let sink = UnclaimedSink::default();
    let big = vec![1; 10_000];
    route(&big, DatagramFinishPolicy::LastTakes, &sink, &[&deliverer]);
    route(&big, DatagramFinishPolicy::LastTakes, &sink, &[&deliverer]);
    let mut area = queue.lock();
    assert_eq!(area.len(), 1);
    assert_eq!(area.held_bytes(), ONE);
    assert_eq!(area.dropped(), 1);
    drop(area.discard_front());
    assert_eq!(area.held_bytes(), 0);
    drop(area);
    // A datagram that does not fit is lost: it is not handed off as one the
    // receiver does not want, not even once the receiver declines the one
    // that is queued.
    route(&big, sink.policy(), &sink, &[&deliverer]);
    route(&big, sink.policy(), &sink, &[&deliverer]);
    assert_eq!(sink.handed(), 0);
    assert_eq!(queue.lock().dropped(), 2);
    let discarded = queue.lock().discard_front();
    drop(discarded);
    assert_eq!(sink.handed(), 1);
}

#[test]
fn a_datagram_the_quota_has_no_room_for_is_lost() {
    let [(mut queue, deliverer), _] = receivers(64 * 1024);
    let sink = UnclaimedSink::default();
    queue
        .lock()
        .charge_to(ByteQuota::new(b"dropped".len()))
        .unwrap();
    // The payload fits the quota, the fixed memory of its record does not.
    route(b"dropped", sink.policy(), &sink, &[&deliverer]);
    assert!(queue.lock().is_empty());
    assert_eq!(sink.handed(), 0);
}

#[test]
fn a_record_of_more_than_a_block_has_a_block_of_its_own() {
    let [(mut queue, deliverer), _] = receivers(64 * 1024);
    let sink = UnclaimedSink::default();
    route(
        &[2; 20_000],
        DatagramFinishPolicy::LastTakes,
        &sink,
        &[&deliverer],
    );
    route(
        &[3; 10],
        DatagramFinishPolicy::LastTakes,
        &sink,
        &[&deliverer],
    );
    let mut area = queue.lock();
    assert_eq!(area.held_bytes(), 20_000 + RECORD + ONE);
    assert_eq!(area.front().unwrap().bytes().len(), 20_000);
    drop(area.discard_front());
    assert_eq!(area.front().unwrap().bytes(), &[3; 10]);
}

#[test]
fn a_post_after_the_queue_closed_drops_the_candidate_at_once() {
    let [(queue, deliverer), _] = receivers(64 * 1024);
    let sink = UnclaimedSink::default();
    drop(queue);
    route(b"late", sink.policy(), &sink, &[&deliverer]);
    assert_eq!(sink.handed(), 1);
}

#[test]
fn closing_drops_the_records_still_queued() {
    let [(queue, deliverer), _] = receivers(64 * 1024);
    let sink = UnclaimedSink::default();
    route(b"queued", sink.policy(), &sink, &[&deliverer]);
    assert_eq!(sink.handed(), 0);
    drop(queue);
    assert_eq!(sink.handed(), 1);
}

#[test]
fn a_posted_record_wakes_the_waiting_receiver() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let count = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    let [(mut queue, deliverer), _] = receivers(64 * 1024);
    assert!(queue.lock().poll_ready(&mut cx).is_pending());
    assert!(queue.lock().ensure_byte_capacity(128 * 1024).unwrap());
    assert_eq!(count.0.load(Ordering::Relaxed), 0);
    let sink = UnclaimedSink::default();
    route(
        b"wake",
        DatagramFinishPolicy::LastTakes,
        &sink,
        &[&deliverer],
    );
    assert_eq!(count.0.load(Ordering::Relaxed), 1);
    assert_eq!(queue.lock().poll_ready(&mut cx), Poll::Ready(()));
}

#[test]
fn a_byte_capacity_beyond_the_maximum_is_rejected() {
    let error = Queue::new(MAX_QUEUE_BYTE_CAPACITY + 1).unwrap_err();
    assert_eq!(error.byte_capacity(), MAX_QUEUE_BYTE_CAPACITY + 1);
    assert!(Queue::new(MAX_QUEUE_BYTE_CAPACITY).is_ok());
    assert!(Queue::new(0).is_ok());
}

#[test]
fn a_capacity_of_exactly_one_block_holds_nothing() {
    let [(mut queue, deliverer), _] = receivers(BLOCK);
    let sink = UnclaimedSink::default();
    route(&[], DatagramFinishPolicy::LastTakes, &sink, &[&deliverer]);
    assert!(queue.lock().is_empty());
    assert_eq!(queue.lock().dropped(), 1);
    assert!(queue.lock().ensure_byte_capacity(ONE).unwrap());
    route(&[], DatagramFinishPolicy::LastTakes, &sink, &[&deliverer]);
    assert_eq!(queue.lock().len(), 1);
}

#[test]
fn the_poster_sees_the_queue_close() {
    let [(queue, _), _] = receivers(1024);
    let poster = queue.poster();
    assert!(!poster.is_closed());
    drop(queue);
    assert!(poster.is_closed());
}
