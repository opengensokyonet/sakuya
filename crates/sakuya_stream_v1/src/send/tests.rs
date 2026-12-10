use super::SendEndState;
use super::flow_control::{
    AdmissionGrantError, AdmissionGuard, BudgetedSendAdmission, SendFlowContext,
    SendFlowControlPolicy, SharedSendBufferBudget, WriteAttempt,
};
use super::local_reset::LocalReset;
use super::test_support::{stream, v};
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
    let cap = NonZeroUsize::new(100).unwrap();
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
                    total_reserved.fetch_add(got, Ordering::SeqCst);
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }

    assert_eq!(total_reserved.load(Ordering::SeqCst), cap.get());
    assert_eq!(budget.used(), cap.get());
    assert!(!budget.has_room());
    assert_eq!(budget.reserve_up_to(v(1)), VarInt::ZERO);
}

#[test]
fn budgeted_send_admission_tracks_used_abandoned_sync_and_drop() {
    let budget = SharedSendBufferBudget::new(Some(NonZeroUsize::new(100).unwrap()));
    let waker_counter = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&waker_counter));
    let ctx = context(v(1000));

    let mut policy_a = BudgetedSendAdmission::new(budget.clone());
    let mut policy_b = BudgetedSendAdmission::new(budget.clone());

    // Stream A requests 60, reserves 60, uses 40 -> 20 returned immediately.
    let attempt = WriteAttempt::new(v(0), v(60), v(1000), None, v(1000), v(60));
    let guard = policy_a.admit_write(&attempt, &ctx).unwrap();
    assert_eq!(guard.granted(), v(60));
    assert_eq!(budget.used(), 60);
    assert_eq!(policy_a.pending_grant(), 60);

    policy_a.on_admission_used(guard, v(40), &ctx);
    assert_eq!(policy_a.pending_grant(), 0);
    assert_eq!(policy_a.charged(), 40);
    assert_eq!(budget.used(), 40);

    // Stream A requests 80, reserves remaining 60, then abandons -> 60 returned.
    let attempt = WriteAttempt::new(v(40), v(80), v(960), None, v(0), v(80));
    let guard = policy_a.admit_write(&attempt, &ctx).unwrap();
    assert_eq!(guard.granted(), v(60));
    assert_eq!(budget.used(), 100);
    policy_a.on_admission_abandoned(guard, &ctx);
    assert_eq!(policy_a.pending_grant(), 0);
    assert_eq!(policy_a.charged(), 40);
    assert_eq!(budget.used(), 40);

    // Stream B fills the remaining 60 bytes.
    let attempt_b = WriteAttempt::new(v(0), v(60), v(1000), None, v(1000), v(60));
    let guard_b = policy_b.admit_write(&attempt_b, &ctx).unwrap();
    policy_b.on_admission_used(guard_b, v(60), &ctx);
    assert_eq!(budget.used(), 100);
    assert!(!budget.has_room());

    // Blocked attempt on Stream A does not trigger STREAM_DATA_BLOCKED when stream credit exists.
    let blocked_attempt = WriteAttempt::new(v(40), v(10), v(960), None, v(1000), v(10));
    assert!(policy_a.admit_write(&blocked_attempt, &ctx).is_none());
    assert!(!policy_a.wants_stream_data_blocked(&ctx));

    // Register waker and sync retained bytes on Stream A -> wakes waiter and frees 25 bytes.
    budget.register_waker(&waker);
    assert_eq!(policy_a.sync_retained_bytes(15), 25);
    assert_eq!(policy_a.charged(), 15);
    assert_eq!(budget.used(), 75);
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
    assert_eq!(budget.used(), 60);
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
    let budget = SharedSendBufferBudget::new(Some(NonZeroUsize::new(100).unwrap()));
    let waker_counter = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&waker_counter));
    let ctx = context(v(1000));
    let mut policy = BudgetedSendAdmission::new(budget.clone());

    budget.register_waker(&waker);

    // Partial on_admission_used returns unused bytes without waking inside the policy.
    let attempt = WriteAttempt::new(v(0), v(60), v(1000), None, v(1000), v(60));
    let guard = policy.admit_write(&attempt, &ctx).unwrap();
    policy.on_admission_used(guard, v(40), &ctx);
    assert_eq!(budget.used(), 40);
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 0);
    assert!(policy.take_pending_wake());
    assert!(!policy.take_pending_wake());
    budget.wake_all();
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 1);

    // on_admission_abandoned returns pending bytes without waking inside the policy.
    budget.register_waker(&waker);
    let attempt = WriteAttempt::new(v(40), v(60), v(960), None, v(0), v(60));
    let guard = policy.admit_write(&attempt, &ctx).unwrap();
    assert_eq!(budget.used(), 100);
    policy.on_admission_abandoned(guard, &ctx);
    assert_eq!(budget.used(), 40);
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 1);
    assert!(policy.take_pending_wake());
    assert!(!policy.take_pending_wake());
    budget.wake_all();
    assert_eq!(waker_counter.0.load(Ordering::SeqCst), 2);
}
