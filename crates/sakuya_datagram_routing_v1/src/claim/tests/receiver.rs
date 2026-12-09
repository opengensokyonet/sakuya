//! A receiver behind a delivery queue: the receive area, the view, and the
//! records moved out

use std::sync::Arc;

use sakuya_link::{Link as _, ReceivedDatagram};

use super::support::{Candidate, Reflowed, TestLink, UnclaimedSink, arrived, route_info};
use crate::claim::deliverer::DatagramDeliverer;
use crate::claim::erased::ErasedDatagramDeliverer;
use crate::claim::group::prepare_claim;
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
    prepare_claim(
        finish,
        datagram.payload().len(),
        || sink.reflow(&datagram),
        entries,
    )
    .dispatch(&datagram);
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
    let candidate = first.lock().discard_front();
    drop(candidate);
    assert_eq!(sink.handed(), 0);
    let candidate = second.lock().discard_front();
    drop(candidate);
    assert_eq!(sink.handed(), 1);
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
    drop(second.lock().discard_front());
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
    let [(mut queue, deliverer), _] = receivers(16 * 1024 + 100);
    let sink = UnclaimedSink::default();
    let big = vec![1; 10_000];
    route(&big, DatagramFinishPolicy::LastTakes, &sink, &[&deliverer]);
    route(&big, DatagramFinishPolicy::LastTakes, &sink, &[&deliverer]);
    let mut area = queue.lock();
    assert_eq!(area.len(), 1);
    assert_eq!(area.held_bytes(), 16 * 1024);
    assert_eq!(area.dropped(), 1);
    drop(area.discard_front());
    assert_eq!(area.held_bytes(), 0);
    drop(area);
    // A datagram that does not fit drops its candidate at once: under the
    // on-unclaimed policy, that is the last to decide.
    route(&big, sink.policy(), &sink, &[&deliverer]);
    route(&big, sink.policy(), &sink, &[&deliverer]);
    assert_eq!(sink.handed(), 1);
    assert_eq!(queue.lock().dropped(), 2);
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
    assert_eq!(area.held_bytes(), 20_000 + 16 * 1024);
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
fn the_poster_sees_the_queue_close() {
    let [(queue, _), _] = receivers(1024);
    let poster = queue.poster();
    assert!(!poster.is_closed());
    drop(queue);
    assert!(poster.is_closed());
}
