//! Writers that wait for a send buffer budget, woken one at a time.
use core::{future::poll_fn, num::NonZeroUsize, task::Poll};
use std::task::Waker;

use loom::{future::block_on, thread};
use sakuya_stream_v1::send::{
    SendEndState,
    flow_control::{SendFlowContext, SendFlowControlPolicy, WriteAttempt},
    local_reset::LocalReset,
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::stream_id::StreamId;
use send_buffer_loom::{
    budget::{BudgetedSendAdmission, SharedSendBufferBudget},
    waker_registration::WakerRegistration,
};

/// How many bytes each writes.
const BYTES: VarInt = VarInt::from_u32(10);

/// What one write takes of the budget.
const PIECE: usize = 10 + SharedSendBufferBudget::PIECE_OVERHEAD;

/// A budget with room for `pieces` writes, all of it taken by data that is
/// kept.
fn full(pieces: usize) -> SharedSendBufferBudget {
    let budget = SharedSendBufferBudget::new(NonZeroUsize::new(pieces * PIECE));
    for _ in 0..pieces {
        assert_eq!(budget.reserve_up_to(BYTES), BYTES);
    }
    assert!(!budget.has_room());
    budget
}

/// One write, which waits as a write of a stream does.
fn write(budget: &SharedSendBufferBudget) {
    let mut waits: Option<WakerRegistration> = None;
    block_on(poll_fn(|cx| {
        loop {
            if budget.reserve_up_to(BYTES) == BYTES {
                if let Some(ended) = waits.take() {
                    drop(ended);
                    budget.wake_next();
                }
                return Poll::Ready(());
            }
            let again = match &waits {
                Some(before) => budget.register_waker_at(cx.waker(), before.place()),
                None => budget.register_waker(cx.waker()),
            };
            if let Some(replaced) = waits.replace(again) {
                drop(replaced);
                budget.wake_next();
            }
            if !budget.has_room() {
                return Poll::Pending;
            }
        }
    }));
}

/// A stream that was admitted to write.
fn admitted(budget: &SharedSendBufferBudget) -> BudgetedSendAdmission {
    let mut admission = BudgetedSendAdmission::new(budget.clone());
    let credit = VarInt::from_u32(1000);
    let context = SendFlowContext::<LocalReset>::new(
        StreamId::from(VarInt::from_u32(4)),
        VarInt::ZERO,
        VarInt::ZERO,
        credit,
        None,
        SendEndState::Open,
        None,
    );
    let attempt = WriteAttempt::new(BYTES, credit, None, credit, BYTES);
    let guard = admission.admit_write(&attempt, &context);
    assert!(guard.is_some());
    admission
}

fn lend(admission: &mut BudgetedSendAdmission) {
    admission.lend_admission(PIECE);
    if admission.take_pending_wake() {
        admission.budget().wake_for_released();
    }
}

fn model(check: impl Fn() + Send + Sync + 'static) {
    let mut model = loom::model::Builder::new();
    model.preemption_bound = Some(5);
    model.max_branches = 10_000;
    model.check(check);
}

#[test]
fn every_writer_has_its_turn() {
    model(|| {
        let budget = full(1);
        let writers = [(); 2].map(|()| {
            let budget = budget.clone();
            thread::spawn(move || {
                write(&budget);
                budget.release(PIECE);
            })
        });
        budget.release(PIECE);
        for writer in writers {
            writer.join().unwrap();
        }
        assert_eq!(budget.used(), 0);
    });
}

/// There is room for both at once, and one more piece stays, so that only the
/// first has the second woken.
#[test]
fn a_writer_that_leaves_room_has_the_next_one_woken() {
    model(|| {
        let budget = full(3);
        let release = thread::spawn({
            let budget = budget.clone();
            move || budget.release(2 * PIECE)
        });
        let other = thread::spawn({
            let budget = budget.clone();
            move || write(&budget)
        });
        write(&budget);
        other.join().unwrap();
        release.join().unwrap();
    });
}

/// Two threads release data while a writer that is woken never comes back,
/// and as much as `kept` writes take stays.
fn never_comes_back(kept: usize) {
    model(move || {
        let budget = full(2 + kept);
        let _never_polled = budget.register_waker(Waker::noop());
        let releases = [(); 2].map(|()| {
            let budget = budget.clone();
            thread::spawn(move || budget.release(PIECE))
        });
        write(&budget);
        for release in releases {
            release.join().unwrap();
        }
    });
}

#[test]
fn one_that_never_comes_back_holds_up_no_other() {
    never_comes_back(1);
}

#[test]
fn one_that_never_comes_back_holds_up_no_other_as_the_last_data_goes() {
    never_comes_back(0);
}

#[test]
fn one_that_gives_up_passes_its_turn_on() {
    model(|| {
        let budget = full(2);
        let given_up = budget.register_waker(Waker::noop());
        let gives_up = thread::spawn({
            let budget = budget.clone();
            move || {
                drop(given_up);
                budget.wake_next();
            }
        });
        let release = thread::spawn({
            let budget = budget.clone();
            move || budget.release(PIECE)
        });
        write(&budget);
        gives_up.join().unwrap();
        release.join().unwrap();
    });
}

#[test]
fn storage_lent_as_the_last_data_goes_holds_up_nobody() {
    model(|| {
        let budget = SharedSendBufferBudget::new(NonZeroUsize::new(2 * PIECE));
        let mut admission = admitted(&budget);
        assert_eq!(budget.reserve_up_to(BYTES), BYTES);
        let _never_polled = budget.register_waker(Waker::noop());
        let lends = thread::spawn(move || {
            lend(&mut admission);
            admission
        });
        let release = thread::spawn({
            let budget = budget.clone();
            move || budget.release(PIECE)
        });
        write(&budget);
        let _still_lent = lends.join().unwrap();
        release.join().unwrap();
    });
}

#[test]
fn lent_storage_that_comes_back_as_the_last_data_goes_holds_up_nobody() {
    model(|| {
        let budget = SharedSendBufferBudget::new(NonZeroUsize::new(2 * PIECE));
        let mut admission = admitted(&budget);
        assert_eq!(budget.reserve_up_to(BYTES), BYTES);
        lend(&mut admission);
        let _never_polled = budget.register_waker(Waker::noop());
        let comes_back = thread::spawn(move || drop(admission));
        let release = thread::spawn({
            let budget = budget.clone();
            move || budget.release(PIECE)
        });
        write(&budget);
        comes_back.join().unwrap();
        release.join().unwrap();
    });
}

/// Only the first waiter is selected per release. A competing write may
/// consume the whole opening before that waiter withdraws.
#[test]
fn handoff_checks_room_and_preserves_the_exact_wake_order() {
    use loom::sync::Mutex;
    use std::{sync::Arc, task::Wake};
    struct Task(usize, Arc<Mutex<Vec<usize>>>);
    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.1.lock().unwrap().push(self.0);
        }
    }
    model(|| {
        let budget = full(3);
        let order = Arc::new(Mutex::new(Vec::new()));
        let [first, second, third] = [0, 1, 2]
            .map(|id| budget.register_waker(&Waker::from(Arc::new(Task(id, order.clone())))));
        let check = |expected: &[usize]| assert_eq!(*order.lock().unwrap(), expected);
        budget.release(PIECE);
        check(&[0]);
        budget.wake_next();
        check(&[0]);

        let other = budget.clone();
        thread::spawn(move || assert_eq!(other.reserve_up_to(BYTES), BYTES))
            .join()
            .unwrap();
        drop(first);
        budget.wake_next();
        check(&[0]);

        budget.release(PIECE);
        check(&[0, 1]);
        drop(second);
        budget.wake_next();
        check(&[0, 1, 2]);
        drop(third);
        budget.wake_next();
        budget.wake_all();
        check(&[0, 1, 2]);
    });
}

#[test]
fn two_live_loans_return_while_a_competing_stream_reserves() {
    model(|| {
        let budget = SharedSendBufferBudget::new(NonZeroUsize::new(2 * PIECE));
        let mut admission = BudgetedSendAdmission::new(budget.clone());
        let credit = VarInt::from_u32(1000);
        let context = SendFlowContext::<LocalReset>::new(
            StreamId::from(VarInt::from_u32(4)),
            VarInt::ZERO,
            VarInt::ZERO,
            credit,
            None,
            SendEndState::Open,
            None,
        );
        let mut grant = || {
            let attempt = WriteAttempt::new(BYTES, credit, None, credit, BYTES);
            let guard = admission.admit_write(&attempt, &context).unwrap();
            <BudgetedSendAdmission as SendFlowControlPolicy<LocalReset>>::on_admission_lent(
                &mut admission,
                10,
            );
            guard
        };
        let first = grant();
        let second = grant();
        assert_eq!(budget.used(), 2 * PIECE);
        let other = budget.clone();
        let competing = thread::spawn(move || {
            if other.reserve_up_to(BYTES) == BYTES {
                assert_eq!(other.used(), 2 * PIECE);
                other.release(PIECE);
            }
        });
        <BudgetedSendAdmission as SendFlowControlPolicy<LocalReset>>::on_admission_resumed(
            &mut admission,
            10,
        );
        admission.on_admission_abandoned(second, &context);
        <BudgetedSendAdmission as SendFlowControlPolicy<LocalReset>>::on_admission_resumed(
            &mut admission,
            10,
        );
        admission.on_admission_used(first, BYTES, &context);
        competing.join().unwrap();
        assert_eq!(budget.used(), PIECE);
        drop(admission);
        assert_eq!(budget.used(), 0);
    });
}
