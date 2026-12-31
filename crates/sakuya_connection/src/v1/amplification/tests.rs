use core::{
    sync::atomic::{AtomicUsize, Ordering},
    task::Waker,
};
use std::sync::Arc;

use super::{AddressValidation, AntiAmplification, AntiAmplificationFactor, PendingPrepayment};

struct CountWakes(AtomicUsize);

impl std::task::Wake for CountWakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn counting_waker() -> (Arc<CountWakes>, Waker) {
    let count = Arc::new(CountWakes(AtomicUsize::new(0)));
    (count.clone(), Waker::from(count))
}

const NOT_VALIDATED: AddressValidation = AddressValidation::NotValidated;

#[test]
fn without_prepayment_credit_is_factor_times_received_less_sent() {
    let mut limit = AntiAmplification::new(AntiAmplificationFactor::MAX);
    assert_eq!(limit.credit(NOT_VALIDATED), Some(0));
    limit.add_prepayment(0);
    assert_eq!(limit.credit(NOT_VALIDATED), Some(0));
    limit.received(100);
    limit.sent(250);
    assert_eq!(limit.credit(NOT_VALIDATED), Some(50));
    limit.sent(100);
    assert_eq!(limit.credit(NOT_VALIDATED), Some(0));
}

#[test]
fn prepayment_lets_this_side_send_first() {
    let mut limit = AntiAmplification::new(AntiAmplificationFactor::MAX);
    limit.add_prepayment(1000);
    assert_eq!(limit.credit(NOT_VALIDATED), Some(1000));
    limit.sent(600);
    assert_eq!(limit.credit(NOT_VALIDATED), Some(400));
    limit.sent(600);
    assert_eq!(limit.credit(NOT_VALIDATED), Some(0));
}

#[test]
fn received_bytes_add_to_prepayment_by_the_factor() {
    let factor = AntiAmplificationFactor::new(2).unwrap();
    let mut limit = AntiAmplification::new(factor);
    limit.add_prepayment(500);
    limit.sent(500);
    assert_eq!(limit.credit(NOT_VALIDATED), Some(0));
    limit.received(100);
    assert_eq!(limit.credit(NOT_VALIDATED), Some(200));
}

#[test]
fn a_validated_address_is_not_limited() {
    let mut limit = AntiAmplification::new(AntiAmplificationFactor::MAX);
    limit.add_prepayment(10);
    limit.sent(5000);
    assert_eq!(limit.credit(AddressValidation::Validated), None);
}

#[test]
fn prepayments_accumulate_and_wake_waiters() {
    let mut limit = AntiAmplification::new(AntiAmplificationFactor::MAX);
    limit.add_prepayment(300);
    let (wakes, waker) = counting_waker();
    limit.wait(&waker);
    limit.add_prepayment(0);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    limit.add_prepayment(200);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert_eq!(limit.credit(NOT_VALIDATED), Some(500));
}

#[test]
fn pending_prepayment_is_taken_once() {
    let mut pending = PendingPrepayment::new(700);
    assert_eq!(pending.take(), 700);
    assert_eq!(pending.take(), 0);
}

struct PanickingWaker;

impl std::task::Wake for PanickingWaker {
    fn wake(self: Arc<Self>) {
        panic!("waiter wake failed");
    }
}

#[test]
fn panicking_waiter_does_not_starve_later_waiters() {
    let mut limit = AntiAmplification::new(AntiAmplificationFactor::MAX);
    let first = Waker::from(Arc::new(PanickingWaker));
    let (wakes, second) = counting_waker();
    limit.wait(&first);
    limit.wait(&second);

    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        limit.received(100);
    }));
    assert!(outcome.is_err());
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
}
