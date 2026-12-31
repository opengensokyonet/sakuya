//! What waits for the datagram room to change: a count of the changes, and
//! the wakers to wake at the next one.
//!
//! The core and the planners of its link paths share one watch: the core
//! learns of some changes itself, and a planner is told of the others
//! ([`Observe`](super::Observe)) with no access to the core.

use core::task::Waker;
use std::sync::{Mutex, MutexGuard, PoisonError};

use smallvec::SmallVec;

#[derive(Debug, Default)]
struct State {
    generation: u64,
    wakers: SmallVec<[Waker; 1]>,
}

/// The count of the changes that may change an answer of the datagram room,
/// and the wakers waiting for the next one.
#[derive(Debug, Default)]
pub(super) struct RoomWatch {
    state: Mutex<State>,
}

impl RoomWatch {
    /// What the mutex holds, whether or not a holder panicked: every holder
    /// writes whole values.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The count of the changes so far.
    pub(super) fn generation(&self) -> u64 {
        self.state().generation
    }

    /// The room may have changed: the count moves on, and every waker
    /// waiting is woken, once.
    pub(super) fn changed(&self) {
        self.changed_with(Vec::new());
    }

    /// A change of carriers can select both room observers and waiting paths.
    pub(super) fn changed_with(&self, paths: Vec<Waker>) {
        let wakers = {
            let mut state = self.state();
            state.generation = state.generation.wrapping_add(1);
            core::mem::take(&mut state.wakers)
        };
        // A layer's waker can synchronously poll the connection again.
        let mut batch = crate::shared::writer_wakes::WakeBatch::default();
        for waker in wakers {
            batch.run(|| crate::protocol::wake_after_loan(waker));
        }
        for path in paths {
            batch.wake(path);
        }
    }

    /// Wake `waker` at the next change; a waker that wakes the same task
    /// as one already waiting is kept once.
    pub(super) fn wake_on_change(&self, waker: &Waker) {
        let mut state = self.state();
        if !state.wakers.iter().any(|kept| kept.will_wake(waker)) {
            state.wakers.push(waker.clone());
        }
    }
}

#[test]
fn failing_room_observer_does_not_starve_other_observers_or_paths() {
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::Wake,
    };

    struct Task {
        count: AtomicUsize,
        failure: Option<&'static str>,
    }

    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.count.fetch_add(1, Ordering::Relaxed);
            if let Some(message) = self.failure {
                std::panic::panic_any(message);
            }
        }
    }

    let tasks = [Some("room"), None, Some("path"), None].map(|failure| {
        Arc::new(Task {
            count: AtomicUsize::new(0),
            failure,
        })
    });
    let room = RoomWatch::default();
    for observer in &tasks[..2] {
        room.wake_on_change(&Waker::from(observer.clone()));
    }
    let paths = tasks[2..].iter().cloned().map(Waker::from).collect();
    let error = catch_unwind(AssertUnwindSafe(|| room.changed_with(paths))).unwrap_err();
    assert_eq!(error.downcast_ref::<&str>(), Some(&"room"));
    assert_eq!(tasks.map(|task| task.count.load(Ordering::Relaxed)), [1; 4]);
}
