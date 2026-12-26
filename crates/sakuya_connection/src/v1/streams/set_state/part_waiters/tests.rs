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
    let writer = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&writer));
    let mut wakes = WriterWakes::default();
    wakes.let_go_writers([WaitingWriter {
        shared: Some(budget.register_waker(&waker)),
        waker,
    }]);
    let mut woken = PartWaiters::new();
    woken.push(Waker::from(Arc::new(GivesBack(budget.clone()))));
    wakes.wake(&mut woken);
    wakes.settle(
        &budget,
        &AtomicConnectionSendFlowController::new(VarInt::ZERO),
    );
    assert_eq!(writer.0.load(Ordering::SeqCst), 0);
    assert_eq!(Arc::strong_count(&writer), 1);
}
