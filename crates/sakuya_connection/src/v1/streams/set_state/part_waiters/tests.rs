use super::*;
use core::sync::atomic::AtomicUsize;
use sakuya_test_support::measure::TwoTableTask;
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

/// The result of a write ends the waits made with the waker it was polled
/// with, though they keep a copy that names another table.
#[test]
fn a_shared_wait_is_found_by_the_waker_it_was_made_with() {
    let budget = SharedSendBufferBudget::new(None);
    let waker = TwoTableTask::default().waker();
    let wait = SharedWait::new(WriteWait::Admission, &waker, |waker| {
        budget.register_waker(waker)
    });
    assert!(wait.is_of(&waker));
    assert!(!wait.is_of(&TwoTableTask::default().waker()));
}

/// A wait let go is withdrawn before anyone is woken: what the woken do wakes
/// its writer no more.
#[test]
fn a_wait_let_go_is_withdrawn_before_anyone_is_woken() {
    let budget = SharedSendBufferBudget::new(None);
    let writer = Arc::new(Wakes::default());
    let wait = SharedWait::new(
        WriteWait::Admission,
        &Waker::from(Arc::clone(&writer)),
        |waker| budget.register_waker(waker),
    );
    let mut wakes = WriterWakes::default();
    wakes.release_shared([wait]);
    let mut woken = PartWaiters::new();
    woken.push(Waker::from(Arc::new(GivesBack(budget.clone()))));
    wakes.wake(&mut woken);
    wakes.settle(
        &budget,
        &AtomicConnectionSendFlowController::new(VarInt::ZERO),
    );
    assert_eq!(writer.0.load(Ordering::SeqCst), 0);
}
