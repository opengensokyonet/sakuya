//! The wakes put off while a component that publishes holds a lock of its
//! own ([`HoldWakes`](super::HoldWakes)).

use core::{
    fmt, mem,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    task::Waker,
};
use std::sync::{Arc, Mutex};

use super::{SyncZone, lock};

/// How many holds live, and the wakers kept for them.
///
/// Its lock is taken under none of the strategy's and takes none, and no waker
/// is woken or dropped under it. Without a hold, and for a hold nothing was
/// kept for, only the two atomics are touched.
#[derive(Debug, Default)]
pub(super) struct HeldWakes {
    holds: AtomicUsize,
    /// Whether `kept` holds a waker; written under its lock.
    keeps: AtomicBool,
    kept: Mutex<Vec<Waker>>,
}

impl HeldWakes {
    /// Wake `wakers`, or keep them while a hold lives.
    pub(super) fn wake(&self, mut wakers: Vec<Waker>) {
        if wakers.is_empty() {
            return;
        }
        if self.holds.load(Ordering::SeqCst) == 0 {
            wake_each(wakers);
            return;
        }
        {
            let mut kept = lock(&self.kept);
            // Those that wake the same task are told apart once a hold goes:
            // the caller may hold a lock no waker may be dropped under.
            kept.append(&mut wakers);
            self.keeps.store(true, Ordering::SeqCst);
        }
        // The last hold may have gone since, and looked before the store. It
        // counts itself out before it looks, and this looks at the count
        // after the store; all four are in one order, so at least one of the
        // two finds the wakers.
        if self.holds.load(Ordering::SeqCst) == 0 {
            self.wake_kept();
        }
    }

    fn hold(&self) {
        self.holds.fetch_add(1, Ordering::SeqCst);
    }

    /// One hold goes: the wakes kept so far are made.
    fn let_go(&self) {
        self.holds.fetch_sub(1, Ordering::SeqCst);
        if self.keeps.load(Ordering::SeqCst) {
            self.wake_kept();
        }
    }

    /// Wake each task the kept wakers wake, once.
    fn wake_kept(&self) {
        let kept = {
            let mut kept = lock(&self.kept);
            self.keeps.store(false, Ordering::SeqCst);
            mem::take(&mut *kept)
        };
        let mut tasks: Vec<Waker> = Vec::new();
        for waker in kept {
            if !tasks.iter().any(|other| other.will_wake(&waker)) {
                tasks.push(waker);
            }
        }
        wake_each(tasks);
    }
}

/// Wake each of `wakers`.
fn wake_each(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

/// Puts off the wakes the intake of the ranked strategy and its tickets
/// cause, until it or another of the same strategy is dropped
/// (`RankedWakeHold`).
#[must_use = "the wakes are put off only while it lives"]
pub struct RankedWakeHold<C> {
    zone: Arc<SyncZone<C>>,
}

impl<C> RankedWakeHold<C> {
    pub(super) fn new(zone: &Arc<SyncZone<C>>) -> Self {
        zone.held_wakes.hold();
        Self {
            zone: Arc::clone(zone),
        }
    }
}

impl<C> fmt::Debug for RankedWakeHold<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RankedWakeHold").finish_non_exhaustive()
    }
}

/// The wakes kept so far are made, on this thread, also while other holds
/// live.
impl<C> Drop for RankedWakeHold<C> {
    fn drop(&mut self) {
        self.zone.held_wakes.let_go();
    }
}

#[cfg(test)]
mod tests {
    use std::{task::Wake, thread, time::Duration};

    use super::*;

    #[derive(Default)]
    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The last hold goes after a publisher saw it and before it kept its
    /// waker: the hold finds nothing to wake, and the publisher wakes it.
    #[test]
    fn a_waker_kept_as_the_last_hold_goes_is_woken() {
        let held = HeldWakes::default();
        let count = Arc::new(Count::default());
        held.hold();
        thread::scope(|scope| {
            // the publisher waits for this lock with its waker
            let kept = lock(&held.kept);
            let publisher = scope.spawn(|| held.wake(vec![Waker::from(Arc::clone(&count))]));
            // A publisher that takes longer finds no hold and wakes at once,
            // which passes too.
            thread::sleep(Duration::from_millis(50));
            held.let_go();
            drop(kept);
            publisher.join().expect("it does not panic");
        });
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
    }
}
