use super::*;
use nitori_bytes::{SplitTo, SplitToError};

fn v(value: u32) -> VarInt {
    VarInt::from_u32(value)
}

fn stream(index: u64) -> StreamId {
    use sakuya_wire_v1::stream_id::{Directionality, Initiator};
    StreamId::new(Initiator::Client, Directionality::Bidirectional, index).unwrap()
}

fn assert_ledger(controller: &AtomicConnectionSendFlowController, reserved: u32, committed: u32) {
    assert_eq!(controller.reserved(), v(reserved), "reserved");
    assert_eq!(controller.committed(), v(committed), "committed");
}

/// L = 100: reserving 80 leaves 20, committing 30 of it still leaves 20, and
/// discarding the other 50 at a reset leaves 70.
#[test]
fn reserve_commit_and_discard_example() {
    let controller = AtomicConnectionSendFlowController::new(v(100));
    let mut reservation = controller.reserve(stream(0), v(80)).unwrap();
    assert_ledger(&controller, 80, 0);
    assert_eq!(controller.available(), v(20));

    let exposed = reservation.split_to(30).unwrap();
    assert_eq!(exposed.commit(), v(30));
    assert_ledger(&controller, 50, 30);
    assert_eq!(controller.available(), v(20));

    drop(reservation);
    assert_ledger(&controller, 0, 30);
    assert_eq!(controller.available(), v(70));
}

#[test]
fn explicit_release_matches_drop() {
    let controller = AtomicConnectionSendFlowController::new(v(100));
    let reservation = controller.reserve(stream(0), v(40)).unwrap();
    assert_eq!(reservation.release(), v(40));
    assert_ledger(&controller, 0, 0);
    assert_eq!(controller.available(), v(100));
}

#[test]
fn splitting_and_merging_conserve_the_amount() {
    let controller = AtomicConnectionSendFlowController::new(v(100));
    let mut first = controller.reserve(stream(0), v(60)).unwrap();
    let second = first.split_to(25).unwrap();
    assert_eq!((first.amount(), second.amount()), (v(35), v(25)));
    assert_eq!(second.stream_id(), first.stream_id());
    assert_ledger(&controller, 60, 0);

    first.absorb(second).unwrap();
    assert_eq!(first.amount(), v(60));
    assert_ledger(&controller, 60, 0);

    let empty = first.split_to(0).unwrap();
    drop(empty);
    assert_ledger(&controller, 60, 0);
}

#[test]
fn reserving_more_than_available_fails_without_effect() {
    let controller = AtomicConnectionSendFlowController::new(v(100));
    let _held = controller.reserve(stream(0), v(70)).unwrap();
    let error = controller.reserve(stream(4), v(31)).unwrap_err();
    assert_eq!(
        error,
        InsufficientConnectionCreditError {
            requested: v(31),
            available: v(30),
        }
    );
    assert_ledger(&controller, 70, 0);
}

#[test]
fn reserve_up_to_takes_what_is_available() {
    let controller = AtomicConnectionSendFlowController::new(v(100));
    let first = controller.reserve_up_to(stream(0), v(60)).unwrap();
    assert_eq!(first.amount(), v(60));
    let second = controller.reserve_up_to(stream(4), v(60)).unwrap();
    assert_eq!(second.amount(), v(40));
    assert!(controller.reserve_up_to(stream(8), v(1)).is_none());
    drop(second);
    assert!(controller.reserve_up_to(stream(8), VarInt::ZERO).is_none());
}

#[test]
fn max_data_only_raises_the_limit() {
    let controller = AtomicConnectionSendFlowController::new(v(100));
    controller.on_max_data(v(80));
    controller.on_max_data(v(100));
    assert_eq!(controller.limit(), v(100));
    controller.on_max_data(v(150));
    assert_eq!(controller.limit(), v(150));
    controller.on_max_data(v(120));
    assert_eq!(controller.limit(), v(150));
}

#[test]
fn committed_credit_survives_the_stream() {
    let controller = AtomicConnectionSendFlowController::new(v(100));
    let reservation = controller.reserve(stream(0), v(50)).unwrap();
    reservation.commit();
    // Nothing of the stream remains, but its usage stays committed.
    assert_ledger(&controller, 0, 50);
    assert_eq!(controller.available(), v(50));
}

#[test]
fn dropping_an_uncommitted_reservation_releases_it() {
    let controller = AtomicConnectionSendFlowController::new(v(100));
    let reservation = controller.reserve(stream(0), v(40)).unwrap();
    assert_ledger(&controller, 40, 0);
    drop(reservation);
    assert_ledger(&controller, 0, 0);
    assert_eq!(controller.available(), v(100));

    // A committed reservation is not released by being dropped afterwards:
    // commit consumes it.
    let reservation = controller.reserve(stream(0), v(40)).unwrap();
    assert_eq!(reservation.commit(), v(40));
    assert_ledger(&controller, 0, 40);
    assert_eq!(controller.available(), v(60));
}

#[test]
fn reservations_of_one_controller_commit_into_it_whatever_handle_holds_them() {
    let first = AtomicConnectionSendFlowController::new(v(100));
    let second = AtomicConnectionSendFlowController::new(v(100));
    let reservation = first.reserve(stream(0), v(10)).unwrap();
    // The reservation carries its own controller's counters.
    assert_eq!(reservation.commit(), v(10));
    assert_ledger(&first, 0, 10);
    assert_ledger(&second, 0, 0);
}

#[test]
fn merging_reservations_of_different_streams_fails_and_returns_them() {
    let controller = AtomicConnectionSendFlowController::new(v(100));
    let mut first = controller.reserve(stream(0), v(10)).unwrap();
    let second = controller.reserve(stream(4), v(15)).unwrap();
    let error = first.absorb(second).unwrap_err();
    assert!(
        matches!(error, AbsorbError::DifferentStream { stream_id, .. } if stream_id == stream(0))
    );
    let second = error.into_other();
    assert_eq!((first.amount(), second.amount()), (v(10), v(15)));
    assert_ledger(&controller, 25, 0);
}

#[test]
fn merging_reservations_of_different_controllers_fails() {
    let controller = AtomicConnectionSendFlowController::new(v(100));
    let other = AtomicConnectionSendFlowController::new(v(100));
    let mut first = controller.reserve(stream(0), v(10)).unwrap();
    let foreign = other.reserve(stream(0), v(5)).unwrap();
    let error = first.absorb(foreign).unwrap_err();
    assert!(matches!(error, AbsorbError::ForeignController { .. }));
    drop(error);
    assert_ledger(&other, 0, 0);
    assert_eq!(first.amount(), v(10));
}

#[test]
fn splitting_more_than_owned_fails_without_effect() {
    let controller = AtomicConnectionSendFlowController::new(v(100));
    let mut reservation = controller.reserve(stream(0), v(10)).unwrap();
    let error: SplitToError = reservation.split_to(11).unwrap_err();
    assert_eq!((error.at(), error.length()), (11, 10));
    assert_eq!(reservation.amount(), v(10));
    assert_ledger(&controller, 10, 0);
}

#[derive(Default)]
struct Wakes(std::sync::atomic::AtomicUsize);

impl std::task::Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A write waiting for credit is woken once by a larger limit and once by
/// credit given back; an equal limit and a commit wake nobody.
#[test]
fn credit_wakers_are_woken_when_credit_may_be_available() {
    let controller = AtomicConnectionSendFlowController::new(v(10));
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let count = || wakes.0.load(Ordering::SeqCst);
    let reservation = controller.reserve_up_to(stream(0), v(10)).unwrap();
    let _registration = controller.register_credit_waker(&waker);
    controller.on_max_data(v(10));
    assert_eq!(count(), 0, "a limit that does not grow wakes nobody");
    controller.on_max_data(v(20));
    assert_eq!(count(), 1, "a larger limit wakes it");
    controller.on_max_data(v(30));
    assert_eq!(count(), 1, "each registration wakes once");
    let _registration = controller.register_credit_waker(&waker);
    let mut reservation = reservation;
    let committed = reservation.split_to(4).unwrap();
    committed.commit();
    assert_eq!(count(), 1, "a commit gives nothing back");
    drop(reservation);
    assert_eq!(count(), 2, "a dropped reservation gives its credit back");
    assert_eq!(controller.limit(), v(30));
}

/// A controller that defers them leaves the wakes of credit given back to be
/// settled, once for all that was given back; a larger limit still wakes at
/// once.
#[test]
fn deferred_release_wakes_come_when_they_are_settled() {
    let controller = AtomicConnectionSendFlowController::with_deferred_release_wakes(v(100));
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let count = || wakes.0.load(Ordering::SeqCst);
    let _registration = controller.register_credit_waker(&waker);
    controller.settle_release_wakes();
    assert_eq!(count(), 0, "nothing was given back");

    let dropped = controller.reserve(stream(0), v(60)).unwrap();
    let released = controller.reserve(stream(4), v(40)).unwrap();
    drop(dropped);
    released.release();
    assert_eq!(controller.available(), v(100), "the credit is back at once");
    assert_eq!(count(), 0, "nobody is woken yet");
    controller.settle_release_wakes();
    assert_eq!(count(), 1);
    let _registration = controller.register_credit_waker(&waker);
    controller.settle_release_wakes();
    assert_eq!(count(), 1, "settled already");

    controller
        .reserve(stream(0), v(10))
        .expect("available")
        .commit();
    controller.settle_release_wakes();
    assert_eq!(count(), 1, "committed credit does not come back");
    controller.on_max_data(v(200));
    assert_eq!(count(), 2, "a larger limit wakes at once");
}

/// Settling does nothing where a reservation wakes as it gives credit back.
#[test]
fn settling_wakes_nobody_whose_controller_does_not_defer() {
    let controller = AtomicConnectionSendFlowController::new(v(100));
    let wakes = Arc::new(Wakes::default());
    let reservation = controller.reserve(stream(0), v(60)).unwrap();
    let waker = Waker::from(Arc::clone(&wakes));
    let _registration = controller.register_credit_waker(&waker);
    drop(reservation);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    let _registration = controller.register_credit_waker(&waker);
    controller.settle_release_wakes();
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
}

/// Dropping the registration lets the waker go before any credit comes.
#[test]
fn a_dropped_credit_registration_lets_the_waker_go() {
    let controller = AtomicConnectionSendFlowController::new(v(0));
    let wakes = Arc::new(Wakes::default());
    for _ in 0..100 {
        drop(controller.register_credit_waker(&Waker::from(Arc::clone(&wakes))));
    }
    assert_eq!(Arc::strong_count(&wakes), 1);
    controller.on_max_data(v(10));
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
}

#[test]
fn credit_broadcast_survives_a_panicking_first_task() {
    struct Panics;
    impl std::task::Wake for Panics {
        fn wake(self: Arc<Self>) {
            panic!("first credit wake");
        }
    }
    for raised in [true, false] {
        let controller = AtomicConnectionSendFlowController::with_deferred_release_wakes(v(10));
        let reservation = controller.reserve_up_to(stream(0), v(10)).unwrap();
        let _first = controller.register_credit_waker(&Waker::from(Arc::new(Panics)));
        let others = [(); 2].map(|()| {
            let seen = Arc::new(Wakes::default());
            let wait = controller.register_credit_waker(&Waker::from(seen.clone()));
            (seen, wait)
        });
        let panic = std::panic::catch_unwind(|| {
            if raised {
                controller.on_max_data(v(20));
            } else {
                drop(reservation);
                controller.settle_release_wakes();
            }
        })
        .unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"first credit wake"));
        let counts = || {
            others
                .each_ref()
                .map(|(seen, _)| seen.0.load(Ordering::SeqCst))
        };
        assert_eq!(counts(), [1, 1]);
        controller.on_max_data(v(30));
        assert_eq!(counts(), [1, 1]);
    }
}
