//! Tests of the item queue that carries unclaimed work

use std::cell::Cell;
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use super::{ItemQueueState, RefCellItemQueue};

struct Tracked(Rc<Cell<usize>>);

impl Drop for Tracked {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

fn with_capacity<T>(capacity: usize) -> RefCellItemQueue<T> {
    RefCellItemQueue::new(NonZeroUsize::new(capacity).unwrap()).unwrap()
}

#[test]
fn capacity_beyond_the_maximum_is_rejected() {
    let largest = NonZeroUsize::new(ItemQueueState::<()>::MAX_CAPACITY).unwrap();
    let too_large = largest.checked_add(1).unwrap();
    assert_eq!(
        RefCellItemQueue::<()>::new(too_large)
            .unwrap_err()
            .capacity(),
        too_large
    );
    assert!(RefCellItemQueue::<()>::new(NonZeroUsize::MIN).is_ok());
}

#[test]
fn queued_items_arrive_in_order() {
    let mut queue = with_capacity(2);
    let poster = queue.poster();
    poster.post(1);
    poster.post(2);
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(queue.poll_recv(&mut cx), Poll::Ready(1));
    assert_eq!(queue.try_recv(), Some(2));
    assert!(queue.poll_recv(&mut cx).is_pending());
}

#[test]
fn a_posted_item_wakes_the_waiting_receiver() {
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let count = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    let mut queue = with_capacity(1);
    let poster = queue.poster();
    assert!(queue.poll_recv(&mut cx).is_pending());
    poster.post(7);
    assert_eq!(count.0.load(Ordering::Relaxed), 1);
    assert_eq!(queue.poll_recv(&mut cx), Poll::Ready(7));
}

#[test]
fn an_emptied_queue_keeps_the_room_its_last_stretch_needed() {
    let mut queue = with_capacity(64);
    assert_eq!(queue.shared.borrow().room(), 0);
    let poster = queue.poster();
    let stretch = |queue: &mut RefCellItemQueue<usize>, depth: usize| {
        for item in 0..depth {
            poster.post(item);
        }
        for item in 0..depth {
            assert_eq!(queue.try_recv(), Some(item));
        }
        assert_eq!(queue.try_recv(), None);
        queue.shared.borrow().room()
    };
    // a deep stretch keeps its room for the next one
    assert!(stretch(&mut queue, 20) >= 32);
    assert!(stretch(&mut queue, 30) >= 32);
    // a shallow stretch gives it back, down to four slots
    assert_eq!(stretch(&mut queue, 1), 4);
    assert_eq!(stretch(&mut queue, 3), 4);
    // between four and eight, eight
    assert_eq!(stretch(&mut queue, 6), 8);
    assert_eq!(stretch(&mut queue, 2), 4);
}

#[test]
fn post_after_close_drops_the_item_at_once() {
    let drops = Rc::new(Cell::new(0));
    let queue = with_capacity(1);
    let poster = queue.poster();
    drop(queue);
    assert!(poster.is_closed());
    poster.post(Tracked(drops.clone()));
    assert_eq!(drops.get(), 1);
}

#[test]
fn full_queue_drops_the_item_without_retrying() {
    let drops = Rc::new(Cell::new(0));
    let queue = with_capacity(1);
    let poster = queue.poster();
    poster.post(Tracked(drops.clone()));
    poster.post(Tracked(drops.clone()));
    assert_eq!(drops.get(), 1);
    drop(queue);
    assert_eq!(drops.get(), 2);
}

#[test]
fn close_racing_with_a_post_does_not_retain_the_item() {
    // The interleaving a concurrent post can produce: the poster upgrades,
    // the receiver closes, then the poster sends.
    let drops = Rc::new(Cell::new(0));
    let queue = with_capacity(1);
    let poster = queue.poster();
    let temporary = poster.shared.upgrade().unwrap();
    drop(queue);
    assert!(poster.is_closed());
    drop(temporary.borrow_mut().try_post(Tracked(drops.clone())));
    assert_eq!(drops.get(), 1);
    drop(temporary);
    assert!(poster.shared.upgrade().is_none());
}

#[test]
fn item_sent_before_close_is_released_by_the_close() {
    let drops = Rc::new(Cell::new(0));
    let queue = with_capacity(1);
    let poster = queue.poster();
    let temporary = poster.shared.upgrade().unwrap();
    temporary
        .borrow_mut()
        .try_post(Tracked(drops.clone()))
        .ok()
        .unwrap();
    drop(queue);
    // The poster's temporary reference is still alive, yet the queued
    // item went with the closed queue.
    assert_eq!(drops.get(), 1);
    drop(temporary);
    assert_eq!(drops.get(), 1);
}
