//! A layer gives the strategy one waker for all its payload waits, and
//! keeps the wakers of the tasks itself: a change to either source wakes
//! them all, and a wait that is dropped takes its own back at once.

use std::{
    sync::Arc,
    task::{Wake, Waker},
};

use sakuya_stream_v1::waker_registration::{WakerRegistration, WakerRegistry};

/// The tasks of one layer's waits, which the strategy wakes as one.
#[derive(Default)]
struct Waiting(WakerRegistry);

impl Wake for Waiting {
    fn wake(self: Arc<Self>) {
        self.0.wake_all();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.wake_all();
    }
}

/// Who is waiting, and how many times the peer updated the limit.
/// The layer keeps the limit even before the queues exist.
#[derive(Default)]
pub(crate) struct PayloadWaiters {
    peer_generation: u64,
    waiting: Option<Arc<Waiting>>,
}

impl PayloadWaiters {
    pub(crate) fn peer_generation(&self) -> u64 {
        self.peer_generation
    }

    pub(super) fn peer_updated(&mut self) {
        self.peer_generation = self.peer_generation.wrapping_add(1);
        if let Some(waiting) = &self.waiting {
            waiting.0.wake_all();
        }
    }

    /// Register `waker` as `registration`, before handing the shared waker
    /// this returns to the strategy. The layer has one shared waker, so the
    /// strategy keeps one record for all the waits.
    ///
    /// `registration` must be empty: the caller keeps the one the wait had
    /// until it gave the connection back, as dropping it drops a waker.
    pub(crate) fn register(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
    ) -> Waker {
        debug_assert!(
            registration.is_none(),
            "dropped under the connection's borrow"
        );
        let waiting = self.waiting.get_or_insert_with(Arc::default);
        *registration = Some(waiting.0.register(waker));
        Waker::from(Arc::clone(waiting))
    }
}

impl Drop for PayloadWaiters {
    fn drop(&mut self) {
        // The layer ended, also when a panic skipped its end hook.
        if let Some(waiting) = &self.waiting {
            waiting.0.wake_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Count {
        fn wakes(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    /// Register `task` for `wait`, as a poll does: the registration it had
    /// is dropped afterwards.
    fn register(
        waiters: &mut PayloadWaiters,
        wait: &mut Option<WakerRegistration>,
        task: &Arc<Count>,
    ) -> Waker {
        let replaced = wait.take();
        let shared = waiters.register(wait, &Waker::from(Arc::clone(task)));
        drop(replaced);
        shared
    }

    /// The peer's update wakes each task that waits once; the strategy has
    /// one waker for them all, whose wake then finds no one.
    #[test]
    fn peer_update_wakes_each_wait_once() {
        let mut waiters = PayloadWaiters::default();
        let tasks = [Arc::new(Count::default()), Arc::new(Count::default())];
        let mut waits = [None, None];
        let wake = register(&mut waiters, &mut waits[0], &tasks[0]);
        assert!(wake.will_wake(&register(&mut waiters, &mut waits[0], &tasks[0])));
        assert!(wake.will_wake(&register(&mut waiters, &mut waits[1], &tasks[1])));
        let before = waiters.peer_generation();
        waiters.peer_updated();
        assert_ne!(waiters.peer_generation(), before);
        assert_eq!(tasks.each_ref().map(|task| task.wakes()), [1, 1]);
        wake.wake();
        assert_eq!(tasks.each_ref().map(|task| task.wakes()), [1, 1]);
        assert_eq!(tasks.each_ref().map(Arc::strong_count), [1, 1]);
    }

    /// A wait polled by another task, and then dropped by a third: the
    /// layer's end wakes only the task that polled a wait last and still
    /// holds it.
    #[test]
    fn the_end_wakes_the_task_that_polled_last() {
        let mut waiters = PayloadWaiters::default();
        let tasks: [_; 3] = std::array::from_fn(|_| Arc::new(Count::default()));
        let mut moved = None;
        let mut dropped = None;
        register(&mut waiters, &mut moved, &tasks[0]);
        register(&mut waiters, &mut moved, &tasks[1]);
        register(&mut waiters, &mut dropped, &tasks[2]);
        drop(dropped);
        drop(waiters);
        assert_eq!(tasks.each_ref().map(|task| task.wakes()), [0, 1, 0]);
    }
}
