use super::SendEndState;
use super::flow_control::{
    AdmissionGrantError, AdmissionGuard, BudgetedSendAdmission, SendFlowContext,
    SendFlowControlPolicy, SharedSendBufferBudget, WriteAttempt,
};
use super::local_reset::LocalReset;
use super::test_support::{stream, v};
use crate::waker_registration::WakerRegistration;
use core::num::NonZeroUsize;
use sakuya_var_int::VarInt;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Wake, Waker};
use std::thread;

struct CountWaker(AtomicUsize);

impl Wake for CountWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn context(peer_stream_limit: VarInt) -> SendFlowContext<LocalReset> {
    SendFlowContext::new(
        stream(),
        VarInt::ZERO,
        VarInt::ZERO,
        peer_stream_limit,
        None,
        SendEndState::Open,
        None,
    )
}

#[test]
fn admission_guards_are_checked_at_construction() {
    let attempt = WriteAttempt {
        offset: v(10),
        requested: v(50),
        stream_available: v(40),
        write_limit_remaining: None,
        connection_available: v(1000),
        ceiling: v(40),
    };
    let guard = AdmissionGuard::new(&attempt, v(40)).unwrap();
    assert_eq!((guard.offset(), guard.granted()), (v(10), v(40)));
    let Err(AdmissionGrantError::AboveCeiling { source }) = AdmissionGuard::new(&attempt, v(41))
    else {
        panic!("a grant above the ceiling is rejected");
    };
    assert_eq!((source.granted(), source.ceiling()), (v(41), v(40)));
    assert_eq!(
        AdmissionGuard::new(&attempt, VarInt::ZERO),
        Err(AdmissionGrantError::Zero)
    );
}

/// What a piece counts beside its bytes.
const OVERHEAD: usize = SharedSendBufferBudget::PIECE_OVERHEAD;

#[test]
fn shared_budget_unbounded_allows_everything_without_charging() {
    let budget = SharedSendBufferBudget::new(None);
    assert_eq!(budget.limit(), None);
    assert_eq!(budget.available(), None);
    assert!(budget.has_room());
    assert_eq!(budget.reserve_up_to(v(10_000)), v(10_000));
    assert_eq!(budget.used(), 0);
    budget.release(10_000);
    assert_eq!(budget.used(), 0);
}

#[test]
fn shared_budget_concurrent_reserves_never_overdraw() {
    let cap = NonZeroUsize::new(2_000).unwrap();
    let budget = SharedSendBufferBudget::new(Some(cap));
    let total_reserved = Arc::new(AtomicUsize::new(0));

    let handles: Vec<_> = (0..8)
        .map(|_| {
            let budget = budget.clone();
            let total_reserved = Arc::clone(&total_reserved);
            thread::spawn(move || {
                for _ in 0..50 {
                    let got = budget.reserve_up_to(v(7)).get() as usize;
                    assert!(budget.used() <= cap.get());
                    if got > 0 {
                        total_reserved.fetch_add(got + OVERHEAD, Ordering::SeqCst);
                    }
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }

    assert_eq!(total_reserved.load(Ordering::SeqCst), budget.used());
    assert!(cap.get() - budget.used() <= OVERHEAD);
    assert!(!budget.has_room());
    assert_eq!(budget.reserve_up_to(v(1)), VarInt::ZERO);
}

/// A ceiling that has no room for the overhead of one piece still lets a
/// write through while nothing is kept, one at a time.
#[test]
fn shared_budget_below_the_overhead_takes_one_write_at_a_time() {
    let budget = SharedSendBufferBudget::new(NonZeroUsize::new(1));
    assert!(budget.has_room());
    assert_eq!(budget.reserve_up_to(v(10)), v(1));
    assert_eq!(budget.used(), 1 + OVERHEAD);
    assert!(!budget.has_room());
    assert_eq!(budget.reserve_up_to(v(10)), VarInt::ZERO);
    budget.release(1 + OVERHEAD);
    assert!(budget.has_room());
}

/// Sending splits what is kept into more pieces: they are charged past the
/// ceiling, and given back as they go.
#[test]
fn budgeted_send_admission_charges_pieces_split_later() {
    let budget = SharedSendBufferBudget::new(NonZeroUsize::new(100 + OVERHEAD));
    let ctx = context(v(1000));
    let mut policy = BudgetedSendAdmission::new(budget.clone());
    let attempt = WriteAttempt::new(v(0), v(100), v(1000), None, v(1000), v(100));
    let guard = policy.admit_write(&attempt, &ctx).unwrap();
    policy.on_admission_used(guard, v(100), &ctx);
    assert_eq!(policy.charged(), 100 + OVERHEAD);

    assert_eq!(policy.sync_retained_bytes(100 + 2 * OVERHEAD), 0);
    assert_eq!(policy.charged(), 100 + 2 * OVERHEAD);
    assert_eq!(budget.used(), 100 + 2 * OVERHEAD);

    assert_eq!(policy.sync_retained_bytes(60 + OVERHEAD), 40 + OVERHEAD);
    assert_eq!(budget.used(), 60 + OVERHEAD);
    drop(policy);
    assert_eq!(budget.used(), 0);
}

#[test]
fn shared_budget_higher_limit_wakes_the_next_waiting_writer() {
    let budget = SharedSendBufferBudget::new(Some(NonZeroUsize::new(10).unwrap()));
    let waker_counter = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&waker_counter));
    let later = Arc::new(CountWaker(AtomicUsize::new(0)));
    assert_eq!(budget.reserve_up_to(v(10)), v(10));
    assert!(!budget.has_room());
    let _registration = budget.register_waker(&waker);
    let _later = budget.register_waker(&Waker::from(Arc::clone(&later)));

    budget.set_limit(NonZeroUsize::new(10).unwrap());
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 0);

    budget.set_limit(NonZeroUsize::new(25 + 2 * OVERHEAD).unwrap());
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 1);
    assert_eq!(later.0.load(Ordering::SeqCst), 0, "one at a time");
    assert_eq!(budget.limit(), NonZeroUsize::new(25 + 2 * OVERHEAD));
    assert_eq!(budget.available(), Some(15 + OVERHEAD));
    assert!(budget.has_room());
    assert_eq!(budget.reserve_up_to(v(20)), v(15));
    assert_eq!(budget.used(), 25 + 2 * OVERHEAD);
}

#[test]
fn shared_budget_lower_limit_below_used_holds_writers_until_release() {
    let budget = SharedSendBufferBudget::new(Some(NonZeroUsize::new(30 + OVERHEAD).unwrap()));
    let waker_counter = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&waker_counter));
    assert_eq!(budget.reserve_up_to(v(20)), v(20));
    let _registration = budget.register_waker(&waker);

    budget.set_limit(NonZeroUsize::new(12 + OVERHEAD).unwrap());
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 0);
    assert_eq!(budget.used(), 20 + OVERHEAD);
    assert_eq!(budget.available(), Some(0));
    assert!(!budget.has_room());
    assert_eq!(budget.reserve_up_to(v(1)), VarInt::ZERO);

    budget.release(5);
    assert_eq!(budget.reserve_up_to(v(1)), VarInt::ZERO);
    budget.release(10 + OVERHEAD);
    assert_eq!(budget.used(), 5);
    assert_eq!(budget.available(), Some(7 + OVERHEAD));
    assert_eq!(budget.reserve_up_to(v(10)), v(7));
}

#[test]
fn shared_budget_unbounded_ignores_set_limit() {
    let budget = SharedSendBufferBudget::new(None);
    let waker_counter = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&waker_counter));
    let _registration = budget.register_waker(&waker);

    budget.set_limit(NonZeroUsize::new(5).unwrap());
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 0);
    assert_eq!(budget.limit(), None);
    assert_eq!(budget.available(), None);
    assert_eq!(budget.reserve_up_to(v(10_000)), v(10_000));
    assert_eq!(budget.used(), 0);
}

/// A write that panics settles nothing with its admission; the next
/// reconciliation gives back what it held.
#[test]
fn what_a_write_that_panicked_held_is_released_as_the_budget_is_reconciled() {
    let budget = SharedSendBufferBudget::new(Some(NonZeroUsize::new(100 + OVERHEAD).unwrap()));
    let mut policy = BudgetedSendAdmission::new(budget.clone());
    let ctx = context(v(1000));
    let attempt = WriteAttempt::new(v(0), v(60), v(1000), None, v(1000), v(60));
    let _unsettled = policy.admit_write(&attempt, &ctx).unwrap();
    assert_eq!(budget.used(), 60 + OVERHEAD);

    assert_eq!(policy.sync_retained_bytes_without_wake(0), 60 + OVERHEAD);
    assert_eq!(policy.pending_grant(), 0);
    assert_eq!(budget.used(), 0);
}

/// What a write that panicked held and what the buffer keeps more by now are
/// settled as one change: only what is left over is released.
#[test]
fn a_reconciliation_releases_only_what_the_stream_holds_less() {
    for (retained, released) in [(20, 40 + OVERHEAD), (60 + OVERHEAD, 0), (90 + OVERHEAD, 0)] {
        let budget = SharedSendBufferBudget::new(Some(NonZeroUsize::new(100 + OVERHEAD).unwrap()));
        let mut policy = BudgetedSendAdmission::new(budget.clone());
        let ctx = context(v(1000));
        let attempt = WriteAttempt::new(v(0), v(60), v(1000), None, v(1000), v(60));
        let _unsettled = policy.admit_write(&attempt, &ctx).unwrap();
        let waker_counter = Arc::new(CountWaker(AtomicUsize::new(0)));
        let _registration = budget.register_waker(&Waker::from(Arc::clone(&waker_counter)));

        assert_eq!(policy.sync_retained_bytes(retained), released);
        assert_eq!((policy.charged(), policy.pending_grant()), (retained, 0));
        assert_eq!(budget.used(), retained);
        assert_eq!(
            waker_counter.0.load(Ordering::SeqCst),
            usize::from(released > 0)
        );
    }
}

/// An admission used only after a reconciliation gave back what it held is
/// charged again, so that what it keeps is given back once.
#[test]
fn an_admission_used_after_the_budget_is_reconciled_is_charged_again() {
    let budget = SharedSendBufferBudget::new(Some(NonZeroUsize::new(100 + OVERHEAD).unwrap()));
    let mut policy = BudgetedSendAdmission::new(budget.clone());
    let ctx = context(v(1000));
    let attempt = WriteAttempt::new(v(0), v(60), v(1000), None, v(1000), v(60));
    let guard = policy.admit_write(&attempt, &ctx).unwrap();
    assert_eq!(policy.sync_retained_bytes_without_wake(0), 60 + OVERHEAD);

    policy.on_admission_used(guard, v(60), &ctx);
    assert_eq!(policy.charged(), 60 + OVERHEAD);
    assert_eq!(budget.used(), 60 + OVERHEAD);
    assert_eq!(policy.sync_retained_bytes_without_wake(0), 60 + OVERHEAD);
    assert_eq!(budget.used(), 0);
}

#[test]
fn budgeted_send_admission_tracks_used_abandoned_sync_and_drop() {
    let budget = SharedSendBufferBudget::new(Some(NonZeroUsize::new(100 + 2 * OVERHEAD).unwrap()));
    let waker_counter = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&waker_counter));
    let ctx = context(v(1000));

    let mut policy_a = BudgetedSendAdmission::new(budget.clone());
    let mut policy_b = BudgetedSendAdmission::new(budget.clone());

    // Stream A requests 60, reserves 60, uses 40 -> 20 returned immediately.
    let attempt = WriteAttempt::new(v(0), v(60), v(1000), None, v(1000), v(60));
    let guard = policy_a.admit_write(&attempt, &ctx).unwrap();
    assert_eq!(guard.granted(), v(60));
    assert_eq!(budget.used(), 60 + OVERHEAD);
    assert_eq!(policy_a.pending_grant(), 60 + OVERHEAD);

    policy_a.on_admission_used(guard, v(40), &ctx);
    assert_eq!(policy_a.pending_grant(), 0);
    assert_eq!(policy_a.charged(), 40 + OVERHEAD);
    assert_eq!(budget.used(), 40 + OVERHEAD);

    // Stream A requests 80, reserves remaining 60, then abandons -> 60 returned.
    let attempt = WriteAttempt::new(v(40), v(80), v(960), None, v(0), v(80));
    let guard = policy_a.admit_write(&attempt, &ctx).unwrap();
    assert_eq!(guard.granted(), v(60));
    assert_eq!(budget.used(), 100 + 2 * OVERHEAD);
    policy_a.on_admission_abandoned(guard, &ctx);
    assert_eq!(policy_a.pending_grant(), 0);
    assert_eq!(policy_a.charged(), 40 + OVERHEAD);
    assert_eq!(budget.used(), 40 + OVERHEAD);

    // Stream B fills the remaining 60 bytes.
    let attempt_b = WriteAttempt::new(v(0), v(60), v(1000), None, v(1000), v(60));
    let guard_b = policy_b.admit_write(&attempt_b, &ctx).unwrap();
    policy_b.on_admission_used(guard_b, v(60), &ctx);
    assert_eq!(budget.used(), 100 + 2 * OVERHEAD);
    assert!(!budget.has_room());

    // Blocked attempt on Stream A does not trigger STREAM_DATA_BLOCKED when stream credit exists.
    let blocked_attempt = WriteAttempt::new(v(40), v(10), v(960), None, v(1000), v(10));
    assert!(policy_a.admit_write(&blocked_attempt, &ctx).is_none());
    assert!(!policy_a.wants_stream_data_blocked(&ctx));

    // Register waker and sync retained bytes on Stream A -> frees 25 bytes, which are no
    // room for a write yet, and then the rest, which wakes the waiter.
    let _registration = budget.register_waker(&waker);
    assert_eq!(policy_a.sync_retained_bytes(15 + OVERHEAD), 25);
    assert_eq!(policy_a.charged(), 15 + OVERHEAD);
    assert_eq!(budget.used(), 75 + 2 * OVERHEAD);
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 0);
    assert_eq!(policy_a.sync_retained_bytes(0), 15 + OVERHEAD);
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 1);

    // Stream-limited attempt with zero ceiling still sets STREAM_DATA_BLOCKED intent.
    let zero_stream_ctx = context(v(15));
    let stream_blocked_attempt = WriteAttempt::new(v(15), v(10), v(0), None, v(1000), v(0));
    assert!(
        policy_a
            .admit_write(&stream_blocked_attempt, &zero_stream_ctx)
            .is_none()
    );
    assert!(policy_a.wants_stream_data_blocked(&zero_stream_ctx));

    // Dropping both policies returns all remaining charged bytes cleanly.
    drop(policy_a);
    assert_eq!(budget.used(), 60 + OVERHEAD);
    drop(policy_b);
    assert_eq!(budget.used(), 0);
}

#[test]
fn budgeted_send_admission_suppresses_blocked_signal_when_local_budget_truncates_or_blocks() {
    let ctx = context(v(1000));
    let stream_limited = WriteAttempt::new(v(0), v(2000), v(1000), None, v(2000), v(1000));
    assert!(stream_limited.is_stream_limited());

    // Local budget 0: blocked locally, must not want STREAM_DATA_BLOCKED.
    let empty_budget = SharedSendBufferBudget::new(Some(NonZeroUsize::new(100).unwrap()));
    let filler = empty_budget.reserve_up_to(v(100));
    assert_eq!(filler, v(100));
    let mut policy = BudgetedSendAdmission::new(empty_budget);
    assert!(policy.admit_write(&stream_limited, &ctx).is_none());
    assert!(!policy.wants_stream_data_blocked(&ctx));

    // Local budget 100 (< stream_available 1000): truncated locally, must not
    // want STREAM_DATA_BLOCKED.
    let partial_budget = SharedSendBufferBudget::new(Some(NonZeroUsize::new(100).unwrap()));
    let mut policy = BudgetedSendAdmission::new(partial_budget);
    let guard = policy.admit_write(&stream_limited, &ctx).unwrap();
    assert_eq!(guard.granted(), v(100));
    assert!(!policy.wants_stream_data_blocked(&ctx));
    policy.on_admission_abandoned(guard, &ctx);

    // Local budget >= 1000: peer stream limit binds, so STREAM_DATA_BLOCKED is wanted.
    let sufficient_budget = SharedSendBufferBudget::new(Some(NonZeroUsize::new(1000).unwrap()));
    let mut policy = BudgetedSendAdmission::new(sufficient_budget);
    let guard = policy.admit_write(&stream_limited, &ctx).unwrap();
    assert_eq!(guard.granted(), v(1000));
    assert!(policy.wants_stream_data_blocked(&ctx));
}

#[test]
fn budgeted_send_admission_defers_wake_on_unused_and_abandoned_releases() {
    let budget = SharedSendBufferBudget::new(Some(NonZeroUsize::new(100 + 2 * OVERHEAD).unwrap()));
    let waker_counter = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&waker_counter));
    let ctx = context(v(1000));
    let mut policy = BudgetedSendAdmission::new(budget.clone());

    let _registration = budget.register_waker(&waker);

    // Partial on_admission_used returns unused bytes without waking inside the policy.
    let attempt = WriteAttempt::new(v(0), v(60), v(1000), None, v(1000), v(60));
    let guard = policy.admit_write(&attempt, &ctx).unwrap();
    policy.on_admission_used(guard, v(40), &ctx);
    assert_eq!(budget.used(), 40 + OVERHEAD);
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 0);
    assert!(policy.take_pending_wake());
    assert!(!policy.take_pending_wake());
    budget.wake_for_released();
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 1);

    // on_admission_abandoned returns pending bytes without waking inside the policy.
    let _registration = budget.register_waker(&waker);
    let attempt = WriteAttempt::new(v(40), v(60), v(960), None, v(0), v(60));
    let guard = policy.admit_write(&attempt, &ctx).unwrap();
    assert_eq!(budget.used(), 100 + 2 * OVERHEAD);
    policy.on_admission_abandoned(guard, &ctx);
    assert_eq!(budget.used(), 40 + OVERHEAD);
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 1);
    assert!(policy.take_pending_wake());
    assert!(!policy.take_pending_wake());
    budget.wake_for_released();
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 2);
}

/// Three writers wait while `kept` bytes and an admission not settled yet are
/// reserved, and have room once `kept` is released.
fn three_wait(
    kept: VarInt,
) -> (
    SharedSendBufferBudget,
    BudgetedSendAdmission,
    [(Arc<CountWaker>, WakerRegistration); 3],
) {
    let limit = NonZeroUsize::new(20 + 2 * OVERHEAD).unwrap();
    let budget = SharedSendBufferBudget::new(Some(limit));
    let mut policy = BudgetedSendAdmission::new(budget.clone());
    let attempt = WriteAttempt::new(v(0), v(10), v(1000), None, v(1000), v(10));
    policy.admit_write(&attempt, &context(v(1000))).unwrap();
    assert_eq!(budget.reserve_up_to(kept), kept);
    assert!(!budget.has_room());
    let waits = [(); 3].map(|()| {
        let wakes = Arc::new(CountWaker(AtomicUsize::new(0)));
        let registration = budget.register_waker(&Waker::from(Arc::clone(&wakes)));
        (wakes, registration)
    });
    (budget, policy, waits)
}

fn woken(waits: &[(Arc<CountWaker>, WakerRegistration)]) -> Vec<usize> {
    waits
        .iter()
        .map(|(wakes, _)| wakes.0.load(Ordering::SeqCst))
        .collect()
}

/// Room that comes back wakes one, and the next one is woken once that one
/// came back, if there is room, or once more room comes back.
#[test]
fn shared_budget_wakes_one_waiting_writer_at_a_time() {
    let (budget, _policy, waits) = three_wait(v(10));
    budget.release(5);
    budget.wake_next();
    assert_eq!(woken(&waits), [0, 0, 0], "no room for a write");
    budget.release(5 + OVERHEAD - 1);
    assert_eq!(woken(&waits), [1, 0, 0]);
    budget.wake_next();
    assert_eq!(woken(&waits), [1, 0, 0], "the first has yet to come back");
    budget.release(1);
    assert_eq!(woken(&waits), [1, 1, 0]);
    let [first, second, third] = waits;
    drop(first);
    budget.wake_next();
    assert_eq!(woken(core::slice::from_ref(&third)), [0]);
    drop(second);
    budget.wake_next();
    assert_eq!(woken(&[third]), [1]);
}

/// An admission counts as data that will come back until it is lent. Once it
/// is, nothing may come back any more, and all are woken.
#[test]
fn shared_budget_wakes_all_once_only_lent_storage_is_reserved() {
    // lent before the rest is released
    let (budget, mut policy, waits) = three_wait(v(10));
    policy.lend_admission(10 + OVERHEAD);
    assert!(!policy.take_pending_wake());
    budget.release(10 + OVERHEAD);
    assert_eq!(woken(&waits), [1, 1, 1]);

    // and after it
    let (budget, mut policy, waits) = three_wait(v(10));
    budget.release(10 + OVERHEAD);
    assert_eq!(woken(&waits), [1, 0, 0]);
    policy.lend_admission(10 + OVERHEAD);
    assert!(policy.take_pending_wake());
    budget.wake_for_released();
    assert_eq!(woken(&waits), [1, 1, 1]);

    // what is lent is not released by reconciling, and is once it is settled
    assert_eq!(policy.sync_retained_bytes(0), 0);
    assert_eq!(budget.used(), 10 + OVERHEAD);
    policy.resume_admission(10 + OVERHEAD);
    assert_eq!(policy.sync_retained_bytes(0), 10 + OVERHEAD);
    assert_eq!(budget.used(), 0);
    assert_data_wakes_one(&budget);
}

/// Data that is kept brings room back, so that room wakes one of two.
fn assert_data_wakes_one(budget: &SharedSendBufferBudget) {
    let used = budget.used();
    assert_eq!(budget.reserve_up_to(v(2)), v(2));
    let waits = [(); 2].map(|()| {
        let wakes = Arc::new(CountWaker(AtomicUsize::new(0)));
        let registration = budget.register_waker(&Waker::from(Arc::clone(&wakes)));
        (wakes, registration)
    });
    budget.release(1);
    assert_eq!(woken(&waits), [1, 0]);
    budget.release(1 + OVERHEAD);
    assert_eq!(budget.used(), used);
}

/// A stream dropped while storage of it is lent counts nothing as lent any
/// more.
#[test]
fn a_dropped_admission_counts_nothing_as_lent() {
    let (budget, mut policy, waits) = three_wait(v(10));
    drop(waits);
    policy.lend_admission(10 + OVERHEAD);
    drop(policy);
    assert_eq!(budget.used(), 10 + OVERHEAD);
    budget.release(10 + OVERHEAD);
    assert_data_wakes_one(&budget);
}

#[test]
fn the_last_data_wakes_every_writer_even_if_the_first_panics() {
    struct Panics;
    impl Wake for Panics {
        fn wake(self: Arc<Self>) {
            panic!("first budget wake");
        }
    }
    let (budget, mut policy, waits) = three_wait(v(10));
    drop(waits);
    policy.lend_admission(10 + OVERHEAD);
    let _first = budget.register_waker(&Waker::from(Arc::new(Panics)));
    let others = [(); 2].map(|()| {
        let seen = Arc::new(CountWaker(AtomicUsize::new(0)));
        let registration = budget.register_waker(&Waker::from(seen.clone()));
        (seen, registration)
    });
    let panic = std::panic::catch_unwind(|| budget.release(10 + OVERHEAD)).unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"first budget wake"));
    assert_eq!(woken(&others), [1, 1]);
    budget.wake_all();
    assert_eq!(woken(&others), [1, 1]);
}
