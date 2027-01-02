//! Whether two wakers wake the same task, for the tables that keep one waker
//! of each task that waits ([`wakes_same_task`]).

use core::task::Waker;

/// Whether `kept` and `waker` wake the same task: they carry the same data,
/// and their tables hold the same functions.
///
/// [`Waker::will_wake`] compares the tables by their addresses. One table may
/// have several, as one made in a generic function has in each unit of code
/// the function is compiled in, and the copies of a waker may then all name
/// another address than the waker itself does. So does the waker that tokio's
/// current-thread runtime gives the future it blocks on, before tokio 1.55. A
/// table of waiters that keeps copies would never find the task again, and keep one more each
/// time the task is polled.
///
/// It may still fail to find a task: nothing keeps the functions from having
/// several addresses too, and an executor may make a new waker for each poll.
/// It never takes another task for `waker`'s.
///
/// Neither waker's own code is called, so it may be asked under a lock.
pub(crate) fn wakes_same_task(kept: &Waker, waker: &Waker) -> bool {
    kept.will_wake(waker) || kept.data() == waker.data() && kept.vtable() == waker.vtable()
}

#[cfg(test)]
mod tests {
    use core::{
        ptr,
        sync::atomic::{AtomicUsize, Ordering},
        task::{RawWaker, RawWakerVTable},
    };

    use sakuya_test_support::measure::TwoTableTask;

    use super::*;

    #[test]
    fn a_copy_that_names_another_table_wakes_the_same_task() {
        let task = TwoTableTask::default();
        let waker = task.waker();
        let copy = waker.clone();
        assert!(!copy.will_wake(&waker), "the tables have two addresses");
        assert!(wakes_same_task(&copy, &waker));
        assert!(!wakes_same_task(&copy, &TwoTableTask::default().waker()));
    }

    /// Two executors may give their wakers the same data, none for example.
    #[test]
    fn the_same_data_with_other_functions_is_another_task() {
        static WAKES: AtomicUsize = AtomicUsize::new(0);
        static TABLE: RawWakerVTable = RawWakerVTable::new(
            |data| RawWaker::new(data, &TABLE),
            |_| _ = WAKES.fetch_add(1, Ordering::Relaxed),
            |_| _ = WAKES.fetch_add(1, Ordering::Relaxed),
            |_| {},
        );
        #[allow(unsafe_code)]
        // SAFETY: the functions of the table never read the data
        let counts = unsafe { Waker::from_raw(RawWaker::new(ptr::null(), &TABLE)) };
        assert_eq!(counts.data(), Waker::noop().data());
        assert!(!wakes_same_task(Waker::noop(), &counts));
    }
}
