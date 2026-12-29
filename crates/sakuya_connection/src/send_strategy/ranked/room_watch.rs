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
        let wakers = {
            let mut state = self.state();
            state.generation = state.generation.wrapping_add(1);
            core::mem::take(&mut state.wakers)
        };
        // A layer's waker can synchronously poll the connection again.
        for waker in wakers {
            crate::protocol::wake_after_loan(waker);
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
