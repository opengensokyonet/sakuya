use super::*;
use alloc::{sync::Arc, task::Wake};
use core::sync::atomic::{AtomicUsize, Ordering};
use sakuya_var_int::VarInt;

/// Counts how often it is woken.
#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Wakes who waits for the budget, as a task does that gives some back as
/// soon as it is woken.
struct GivesBack(SharedSendBufferBudget);

impl Wake for GivesBack {
    fn wake(self: Arc<Self>) {
        self.0.wake_all();
    }
}

/// A writer let go is withdrawn before anyone is woken: what the woken do wakes
/// it no more.
#[test]
fn a_writer_let_go_is_withdrawn_before_anyone_is_woken() {
    let budget = SharedSendBufferBudget::new(None);
    let queue = Queue::default();
    let writer = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&writer));
    let mut wakes = WriterWakes::default();
    let signal = queue.register(waker.clone());
    wakes.let_go_writers([WaitingWriter {
        shared: Some(SharedWait::new(
            WriteWait::Admission,
            budget.register_waker(&signal.waker()),
            signal,
        )),
        waker,
    }]);
    let mut woken = PartWaiters::new();
    woken.push(Waker::from(Arc::new(GivesBack(budget.clone()))));
    wakes.wake(&mut woken);
    wakes.settle(
        &budget,
        &AtomicConnectionSendFlowController::new(VarInt::ZERO),
        &queue,
    );
    assert_eq!(writer.0.load(Ordering::SeqCst), 0);
    assert_eq!(Arc::strong_count(&writer), 1);
}

/// A wait for the budget that is let go passes its turn on although its writer
/// is not known to be woken: its registry may be about to wake it.
#[test]
fn a_wait_let_go_passes_its_turn_on() {
    let budget = SharedSendBufferBudget::new(None);
    let queue = Queue::default();
    let [(let_go, waits), (next, _waits)] = [(); 2].map(|()| {
        let writer = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&writer));
        let signal = queue.register(waker.clone());
        let registration = budget.register_waker(&signal.waker());
        let shared = Some(SharedWait::new(WriteWait::Admission, registration, signal));
        (writer, WaitingWriter { waker, shared })
    });
    let mut wakes = WriterWakes::default();
    wakes.let_go_writers([waits]);
    wakes.settle(
        &budget,
        &AtomicConnectionSendFlowController::new(VarInt::ZERO),
        &queue,
    );
    assert_eq!(let_go.0.load(Ordering::SeqCst), 0);
    assert_eq!(next.0.load(Ordering::SeqCst), 1);
}

/// Closing a woken writer also tells its own task. A panic there must
/// not strand another stream while the budget still has room.
#[test]
fn a_local_wake_that_panics_still_passes_on_the_turn() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    struct Panics;
    impl Wake for Panics {
        fn wake(self: Arc<Self>) {
            panic!("the local task panics");
        }
    }

    let budget = SharedSendBufferBudget::new(None);
    let queue = Queue::default();
    let signal = queue.register(Waker::noop().clone());
    let registration = budget.register_waker(&signal.waker());
    let next = Arc::new(Wakes::default());
    let _wait = budget.register_waker(&Waker::from(Arc::clone(&next)));
    budget.wake_next();
    assert_eq!(next.0.load(Ordering::SeqCst), 0);
    let mut wakes = WriterWakes::default();
    wakes.wake_writers([WaitingWriter {
        waker: Waker::from(Arc::new(Panics)),
        shared: Some(SharedWait::new(WriteWait::Admission, registration, signal)),
    }]);
    let panic = catch_unwind(AssertUnwindSafe(|| {
        wakes.settle(
            &budget,
            &AtomicConnectionSendFlowController::new(VarInt::ZERO),
            &queue,
        );
    }))
    .expect_err("the local wake ran");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"the local task panics"));
    assert_eq!(next.0.load(Ordering::SeqCst), 1);
}
