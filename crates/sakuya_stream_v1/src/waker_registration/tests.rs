use super::{WaitPlace, WakerRegistration, WakerRegistry};
use core::task::Waker;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Wake;

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting() -> (Arc<Wakes>, Waker) {
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    (wakes, waker)
}

#[test]
fn every_registration_is_woken_once() {
    let registry = WakerRegistry::default();
    let (first, first_waker) = counting();
    let (second, second_waker) = counting();
    let _first = registry.register(&first_waker);
    let _second = registry.register(&second_waker);
    registry.wake_all();
    registry.wake_all();
    assert_eq!(first.0.load(Ordering::SeqCst), 1);
    assert_eq!(second.0.load(Ordering::SeqCst), 1);
    assert_eq!(registry.len(), 0);
}

/// Notes its number when it is woken.
struct Noted {
    order: Arc<Mutex<Vec<usize>>>,
    number: usize,
}

impl Wake for Noted {
    fn wake(self: Arc<Self>) {
        self.order.lock().unwrap().push(self.number);
    }
}

/// Who registers again at the place it had is woken before those who came
/// after it, and who registers anew after them.
#[test]
fn a_registration_at_an_earlier_place_is_woken_first() {
    let registry = WakerRegistry::default();
    let order = Arc::<Mutex<Vec<usize>>>::default();
    let register = |number, place: Option<WaitPlace>| {
        let waker = Waker::from(Arc::new(Noted {
            order: Arc::clone(&order),
            number,
        }));
        match place {
            Some(place) => registry.register_at(&waker, place),
            None => registry.register(&waker),
        }
    };
    let first: Vec<_> = (0..3).map(|number| register(number, None)).collect();
    registry.wake_all();
    assert_eq!(*order.lock().unwrap(), [0, 1, 2]);
    order.lock().unwrap().clear();

    // the first had what it waited for, and waits for more
    let again = [
        register(0, None),
        register(2, Some(first[2].place())),
        register(1, Some(first[1].place())),
    ];
    assert_eq!(again[2].place(), first[1].place());
    // one that is withdrawn takes no other at its place along
    drop(register(3, Some(first[1].place())));
    registry.wake_all();
    assert_eq!(*order.lock().unwrap(), [1, 2, 0]);
}

/// One woken with others is ahead of its turn while the registration of one
/// before it stays, and no more once all are woken after it.
#[test]
fn who_is_woken_ahead_of_another_is_told() {
    let registry = WakerRegistry::default();
    let [first, second, third] = [(); 3].map(|()| registry.register(Waker::noop()));
    assert!(!third.is_woken_ahead(), "nobody is woken");
    registry.wake_all();
    let waits = registry.register(Waker::noop());
    let ahead = [&first, &second, &third, &waits].map(WakerRegistration::is_woken_ahead);
    assert_eq!(ahead, [false, true, true, false]);
    drop(first);
    assert!(!second.is_woken_ahead());
    assert!(third.is_woken_ahead());
    registry.wake_all();
    assert!(!third.is_woken_ahead(), "that was the wake before");
}

/// Woken one at a time, each is ahead of those before it that have not come
/// back, until one of a later place did: they had their chance then.
#[test]
fn those_woken_one_at_a_time_are_ahead_of_who_never_comes_back_once() {
    let registry = WakerRegistry::default();
    let [first, second, third] = [(); 3].map(|()| registry.register(Waker::noop()));
    registry.wake_another();
    assert!(!first.is_woken_ahead());
    registry.wake_another();
    registry.wake_another();
    assert!(second.is_woken_ahead());
    assert!(third.is_woken_ahead());
    drop(second);
    assert!(!third.is_woken_ahead());
}

/// One that waits again at its place and is woken again after a later one was
/// is not passed over as the later one comes back: that one gave way to who was
/// there before.
#[test]
fn one_woken_again_is_not_passed_over() {
    for comes_back in [false, true] {
        let registry = WakerRegistry::default();
        let [first, second] = [(); 2].map(|()| registry.register(Waker::noop()));
        let (last_wakes, last_waker) = counting();
        let last = registry.register(&last_waker);
        registry.wake_another();
        registry.wake_another();
        let again = registry.register_at(Waker::noop(), first.place());
        drop(first);
        registry.wake_another();
        drop(second);
        if comes_back {
            drop(again);
            registry.wake_next();
        } else {
            registry.wake_another();
            assert!(last.is_woken_ahead());
        }
        assert_eq!(last_wakes.0.load(Ordering::SeqCst), 1);
    }
}

/// Whoever was woken last has the next one woken once it comes back, and
/// nobody else does.
#[test]
fn the_one_woken_last_is_waited_for() {
    let registry = WakerRegistry::default();
    let [first, second] = [(); 2].map(|()| registry.register(Waker::noop()));
    let (third, third_waker) = counting();
    let _third = registry.register(&third_waker);
    registry.wake_another();
    registry.wake_another();
    drop(first);
    registry.wake_next();
    assert_eq!(third.0.load(Ordering::SeqCst), 0);
    drop(second);
    registry.wake_next();
    assert_eq!(third.0.load(Ordering::SeqCst), 1);
    // all are woken, and nobody is waited for
    registry.wake_all();
    let _kept = registry.register(Waker::noop());
    registry.wake_all();
    let (later, later_waker) = counting();
    let _later = registry.register(&later_waker);
    registry.wake_next();
    assert_eq!(later.0.load(Ordering::SeqCst), 1);
}

#[test]
fn a_dropped_registration_keeps_nothing_and_wakes_nobody() {
    let registry = WakerRegistry::default();
    let (wakes, waker) = counting();
    let registration = registry.register(&waker);
    drop(waker);
    assert_eq!(Arc::strong_count(&wakes), 2);
    drop(registration);
    assert_eq!(Arc::strong_count(&wakes), 1, "the waker is let go");
    registry.wake_all();
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
}

#[test]
fn a_registration_dropped_after_its_wake_leaves_later_ones() {
    let registry = WakerRegistry::default();
    let (wakes, waker) = counting();
    let woken = registry.register(&waker);
    registry.wake_all();
    let later = registry.register(&waker);
    drop(woken);
    assert_eq!(registry.len(), 1);
    registry.wake_all();
    assert_eq!(wakes.0.load(Ordering::SeqCst), 2);
    drop(later);
}

/// A waker whose drop withdraws another registration of the same registry,
/// as a task does that owns a stream waiting for the same thing.
#[test]
fn a_waker_is_dropped_outside_the_lock() {
    struct Owner {
        _owned: Mutex<Option<WakerRegistration>>,
    }
    #[expect(
        clippy::manual_noop_waker,
        reason = "the waker owns a registration, which the no-op waker cannot"
    )]
    impl Wake for Owner {
        fn wake(self: Arc<Self>) {}
    }

    let registry = WakerRegistry::default();
    let owned = registry.register(Waker::noop());
    let outer = registry.register(&Waker::from(Arc::new(Owner {
        _owned: Mutex::new(Some(owned)),
    })));
    assert_eq!(registry.len(), 2);
    drop(outer);
    assert_eq!(registry.len(), 0);
}

#[test]
fn constant_live_observers_recycle_entries_and_reject_exhaustion() {
    let registry = WakerRegistry::default();
    let (count, waker) = counting();
    let mut live = [registry.register(&waker), registry.register(&waker)];
    for i in 0..4096 {
        live[i % 2] = registry.register(&waker);
        assert_eq!(registry.len(), 2);
        assert_eq!(Arc::strong_count(&count), 4);
    }
    super::lock(&registry.waiting).next = u64::MAX - 1;
    live[0] = registry.register(&waker);
    assert!(std::panic::catch_unwind(|| registry.register(&waker)).is_err());
    assert_eq!(registry.len(), 2);
    drop(live);
    assert_eq!(registry.len(), 0);
    assert_eq!(Arc::strong_count(&count), 2);
}
