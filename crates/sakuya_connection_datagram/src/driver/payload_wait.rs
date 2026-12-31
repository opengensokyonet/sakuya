//! A layer gives the strategy one waker for all its payload waits, once
//! until the next change, and keeps a waker for each wait itself: a change to
//! either source wakes them all, a wait polled again has its waker replaced,
//! and one that is dropped takes it back at once.

use std::{
    sync::Arc,
    task::{Wake, Waker},
};

use sakuya_stream_v1::waker_registration::{WakerRegistration, WakerRegistry};

/// The tasks of one layer's waits, which the strategy wakes as one.
#[derive(Default)]
struct Waiting(WakerRegistry);

impl Waiting {
    fn notify(&self) {
        self.0.wake_all();
    }
}

impl Wake for Waiting {
    fn wake(self: Arc<Self>) {
        self.notify();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.notify();
    }
}

/// Who is waiting, and how many times the peer updated the limit.
/// The layer keeps the limit even before the queues exist.
#[derive(Default)]
pub(crate) struct PayloadWaiters {
    wakes: Option<sakuya_connection::shared::DeferredWakes>,
    peer_generation: u64,
    waiting: Option<Arc<Waiting>>,
    /// The generation of the strategy at which it was given the layer's
    /// waker, which it keeps until that generation changes.
    strategy_waker_given_at: Option<u64>,
}

impl PayloadWaiters {
    pub(super) fn new(wakes: sakuya_connection::shared::DeferredWakes) -> Self {
        Self {
            wakes: Some(wakes),
            peer_generation: 0,
            waiting: None,
            strategy_waker_given_at: None,
        }
    }
    pub(crate) fn peer_generation(&self) -> u64 {
        self.peer_generation
    }

    pub(super) fn peer_updated(&mut self) {
        self.peer_generation = self.peer_generation.wrapping_add(1);
        if let Some(waiting) = &self.waiting {
            waiting.notify();
        }
    }

    /// Register `waker` as `registration`. Returns the layer's waker when the
    /// strategy, now at `strategy_generation`, is still to be given it; say
    /// so then ([`strategy_waker_given`](Self::strategy_waker_given)).
    ///
    /// `registration` must be empty: the caller keeps the one the wait had
    /// until it gave the connection back, as dropping it drops a waker.
    pub(crate) fn register(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: Waker,
        strategy_generation: u64,
    ) -> Option<Waker> {
        debug_assert!(
            registration.is_none(),
            "dropped under the connection's borrow"
        );
        let waiting = self.waiting.get_or_insert_with(Arc::default);
        let task = match &self.wakes {
            Some(wakes) => wakes.wrap(waker),
            None => waker,
        };
        *registration = Some(waiting.0.register_owned(task));
        (self.strategy_waker_given_at != Some(strategy_generation))
            .then(|| Waker::from(Arc::clone(waiting)))
    }

    /// The strategy was given the layer's waker, and its generation was
    /// `strategy_generation` before and after.
    pub(crate) fn strategy_waker_given(&mut self, strategy_generation: u64) {
        self.strategy_waker_given_at = Some(strategy_generation);
    }
}

impl Drop for PayloadWaiters {
    fn drop(&mut self) {
        // The layer ended, also when a panic skipped its end hook.
        if let Some(waiting) = &self.waiting {
            waiting.notify();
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
        strategy_generation: u64,
    ) -> Option<Waker> {
        let replaced = wait.take();
        let waker = Waker::from(Arc::clone(task));
        let shared = waiters.register(wait, waker, strategy_generation);
        drop(replaced);
        shared
    }

    #[test]
    fn peer_update_and_layer_end_notify_after_the_loan() {
        use sakuya_connection::v1::application_handles::connection::ConnectionHandleState;
        let wakes = ConnectionHandleState::<(), (), (), ()>::new().deferred_wakes();
        let mut waiters = PayloadWaiters::new(wakes.clone());
        let task = Arc::new(Count::default());
        let mut wait = None;
        register(&mut waiters, &mut wait, &task, 0);
        wakes.with_loan(|| {
            waiters.peer_updated();
            assert_eq!(task.wakes(), 0);
        });
        assert_eq!(task.wakes(), 1);
        register(&mut waiters, &mut wait, &task, 0);
        wakes.with_loan(|| {
            drop(waiters);
            assert_eq!(task.wakes(), 1);
        });
        assert_eq!(task.wakes(), 2);
    }

    /// The peer's update wakes each task that waits once; the strategy is
    /// given one waker for them all, whose wake then finds no one, and is
    /// given it again only at another generation.
    #[test]
    fn peer_update_wakes_each_wait_once() {
        let mut waiters = PayloadWaiters::default();
        let tasks = [Arc::new(Count::default()), Arc::new(Count::default())];
        let mut waits = [None, None];
        let wake = register(&mut waiters, &mut waits[0], &tasks[0], 7).expect("not given yet");
        waiters.strategy_waker_given(7);
        assert!(register(&mut waiters, &mut waits[0], &tasks[0], 7).is_none());
        assert!(register(&mut waiters, &mut waits[1], &tasks[1], 7).is_none());
        let before = waiters.peer_generation();
        waiters.peer_updated();
        assert_ne!(waiters.peer_generation(), before);
        assert_eq!(tasks.each_ref().map(|task| task.wakes()), [1, 1]);
        wake.wake();
        assert_eq!(tasks.each_ref().map(|task| task.wakes()), [1, 1]);
        assert_eq!(tasks.each_ref().map(Arc::strong_count), [1, 1]);
        assert!(register(&mut waiters, &mut waits[0], &tasks[0], 7).is_none());
        assert!(register(&mut waiters, &mut waits[0], &tasks[0], 8).is_some());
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
        register(&mut waiters, &mut moved, &tasks[0], 0);
        register(&mut waiters, &mut moved, &tasks[1], 0);
        register(&mut waiters, &mut dropped, &tasks[2], 0);
        drop(dropped);
        drop(waiters);
        assert_eq!(tasks.each_ref().map(|task| task.wakes()), [0, 1, 0]);
    }
}
