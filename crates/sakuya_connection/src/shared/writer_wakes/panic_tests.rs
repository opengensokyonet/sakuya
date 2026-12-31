//! Delivery of a batch with multiple failing executors.
use super::*;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::atomic::{AtomicUsize, Ordering},
};

#[derive(Default)]
struct Counter(AtomicUsize);
impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct Panics(&'static str);

impl Wake for Panics {
    fn wake(self: Arc<Self>) {
        std::panic::panic_any(self.0);
    }
}

fn failing_batch(queue: &Queue, later: &[Arc<Counter>; 2]) {
    for (message, task) in ["first", "second"].into_iter().zip(later) {
        queue.wake(Waker::from(Arc::new(Panics(message))));
        queue.wake(Waker::from(task.clone()));
    }
}

#[test]
fn dropping_a_loan_wakes_every_waiter_before_resuming_the_first_panic() {
    let queue = Queue::default();
    let later = [(); 2].map(|_| Arc::new(Counter::default()));
    let error = catch_unwind(AssertUnwindSafe(|| {
        let hold = queue.hold();
        failing_batch(&queue, &later);
        drop(hold);
    }))
    .unwrap_err();
    assert_eq!(error.downcast_ref::<&str>(), Some(&"first"));
    assert_eq!(later.map(|task| task.0.load(Ordering::Relaxed)), [1, 1]);
}

#[test]
fn dropping_a_loan_during_unwind_wakes_every_waiter_and_preserves_the_outer_panic() {
    let queue = Queue::default();
    let later = [(); 2].map(|_| Arc::new(Counter::default()));
    let error = catch_unwind(AssertUnwindSafe(|| {
        let _hold = queue.hold();
        failing_batch(&queue, &later);
        panic!("outer");
    }))
    .unwrap_err();
    assert_eq!(error.downcast_ref::<&str>(), Some(&"outer"));
    assert_eq!(later.map(|task| task.0.load(Ordering::Relaxed)), [1, 1]);
}

#[test]
fn link_loan_finishes_wakes_and_releases_before_propagating_a_panic() {
    use crate::protocol::Releases;
    use std::{cell::Cell, rc::Rc};

    struct Release {
        later: Arc<Counter>,
        observed: Rc<Cell<Option<(usize, bool)>>>,
    }

    impl Drop for Release {
        fn drop(&mut self) {
            self.observed.set(Some((
                self.later.0.load(Ordering::Relaxed),
                std::thread::panicking(),
            )));
        }
    }

    struct LoanGuard<H> {
        wakes: Option<Hold>,
        ids: Option<H>,
    }

    impl<H> Drop for LoanGuard<H> {
        fn drop(&mut self) {
            let mut steps = nitori_sync::unwinding::Steps::new();
            steps.run(|| drop(self.wakes.take()));
            steps.run(|| drop(self.ids.take()));
        }
    }

    for unwind in [false, true] {
        let observed = Rc::new(Cell::new(None));
        let later = Arc::new(Counter::default());
        let error = catch_unwind(AssertUnwindSafe(|| {
            let releases = Releases::default();
            let queue = Queue::default();
            let _loan = LoanGuard {
                wakes: Some(queue.hold()),
                ids: Some(releases.hold()),
            };
            drop(releases.protect(Release {
                later: later.clone(),
                observed: observed.clone(),
            }));
            queue.wake(Waker::from(Arc::new(Panics("first"))));
            queue.wake(Waker::from(later.clone()));
            if unwind {
                panic!("outer");
            }
        }))
        .unwrap_err();
        let expected = if unwind { "outer" } else { "first" };
        assert_eq!(error.downcast_ref::<&str>(), Some(&expected));
        assert_eq!(observed.get(), Some((1, unwind)));
    }
}
