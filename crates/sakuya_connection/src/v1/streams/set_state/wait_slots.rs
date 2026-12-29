//! Who waits on one part of a stream, each in the slot of its handle
//! ([`WaitSlots`]).
//!
//! A handle has one wait at most in a table: polling again replaces what is in
//! its slot, a result or dropping the handle empties it. Wakers are never
//! compared to find out who waits: an executor may make a new one for each
//! poll, and a wait may go on in another task or executor.

use core::num::NonZeroU64;

use smallvec::SmallVec;

/// The slot of one handle in a [`WaitSlots`] (`WaitSlot`), which the handle
/// keeps from the first try that waits to the result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::v1::streams) struct WaitSlot(NonZeroU64);

impl WaitSlot {
    /// The slot of the borrowed half of a held stream, which keeps none
    /// itself: each part has one such half at most.
    pub(in crate::v1::streams) const BORROWED: Self = Self(NonZeroU64::MIN);
}

/// Those who wait for one thing of a part of a stream, each with what is to be
/// done for it (`WaitSlots`): one handle most often, and several when the
/// holders of a shared part wait at once.
///
/// What is taken out holds a waker. It is dropped once the part's lock is let
/// go, as dropping a waker runs code of its executor.
pub(in crate::v1::streams) struct WaitSlots<W> {
    waiting: SmallVec<[(WaitSlot, W); 1]>,
    /// The slot given last. None is given twice, so a handle that keeps its
    /// slot after it was woken never meets the wait of another.
    last: WaitSlot,
}

impl<W> WaitSlots<W> {
    pub(super) fn new() -> Self {
        Self {
            waiting: SmallVec::new(),
            last: WaitSlot::BORROWED,
        }
    }

    #[cfg(test)]
    pub(in crate::v1::streams) fn exhaust(&mut self) {
        self.last = WaitSlot(NonZeroU64::MAX);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// Draining the table does not release identities held by woken handles.
    /// Reserve before taking ownership of any task. Exhaustion aborts the
    /// operation while the caller's unlocked cleanup still owns the waker.
    pub(super) fn reserve(&mut self, slot: &mut Option<WaitSlot>) -> WaitSlot {
        *slot.get_or_insert_with(|| {
            let Some(next) = self.last.0.checked_add(1) else {
                panic!("stream wait slot IDs exhausted");
            };
            self.last = WaitSlot(next);
            self.last
        })
    }

    pub(super) fn keep(&mut self, slot: WaitSlot, wait: W) -> Option<W> {
        if let Some(kept) = self.get_mut(Some(slot)) {
            return Some(core::mem::replace(kept, wait));
        }
        self.waiting.push((slot, wait));
        None
    }

    /// What is in `slot`.
    pub(super) fn get_mut(&mut self, slot: Option<WaitSlot>) -> Option<&mut W> {
        let slot = slot?;
        self.waiting
            .iter_mut()
            .find_map(|(kept, wait)| (*kept == slot).then_some(wait))
    }

    /// Take `slot` back, if the handle has one: what was there.
    pub(super) fn withdraw(&mut self, slot: &mut Option<WaitSlot>) -> Option<W> {
        let slot = slot.take()?;
        let place = self.waiting.iter().position(|(kept, _)| *kept == slot)?;
        Some(self.waiting.remove(place).1)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &W> {
        self.waiting.iter().map(|(_, wait)| wait)
    }

    /// Whether `is` holds for what is in any slot.
    pub(super) fn any(&self, mut is: impl FnMut(&W) -> bool) -> bool {
        self.waiting.iter().any(|(_, wait)| is(wait))
    }

    /// Empty the slots for which `takes` holds: what was there, in the order
    /// it came.
    pub(super) fn take_where(&mut self, takes: impl Fn(&W) -> bool) -> SmallVec<[W; 1]> {
        let mut taken = SmallVec::new();
        if !self.any(&takes) {
            return taken;
        }
        let mut kept = SmallVec::new();
        for (slot, wait) in self.waiting.drain(..) {
            if takes(&wait) {
                taken.push(wait);
            } else {
                kept.push((slot, wait));
            }
        }
        self.waiting = kept;
        taken
    }

    /// Empty every slot: what was there, in the order it came.
    pub(super) fn take(&mut self) -> impl Iterator<Item = W> + use<W> {
        core::mem::take(&mut self.waiting)
            .into_iter()
            .map(|(_, wait)| wait)
    }
}

#[test]
fn taking_alternating_handles_preserves_both_orders_and_their_slots() {
    let mut waits = WaitSlots::new();
    let mut slots = [None; 64];
    for (index, slot) in slots.iter_mut().enumerate() {
        let id = waits.reserve(slot);
        assert!(waits.keep(id, index).is_none());
    }
    let taken = waits.take_where(|index| index % 2 == 0);
    assert!(taken.into_iter().eq((0..64).step_by(2)));
    for (index, slot) in slots.into_iter().enumerate() {
        assert_eq!(
            waits.get_mut(slot).copied(),
            (index % 2 == 1).then_some(index)
        );
    }
    assert!(waits.take().eq((1..64).step_by(2)));
}

#[test]
fn exhaustion_never_reuses_the_last_slot() {
    use super::part_waiters::WaitingWriter;
    use std::{
        sync::{
            Arc, Mutex, Weak,
            atomic::{AtomicBool, Ordering},
        },
        task::{Wake, Waker},
    };
    struct Probe {
        waits: Weak<Mutex<WaitSlots<WaitingWriter>>>,
        outside: Arc<AtomicBool>,
    }
    impl Wake for Probe {
        fn wake(self: Arc<Self>) {
            panic!("rejected registration")
        }
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            let waits = self.waits.upgrade().unwrap();
            self.outside.store(
                !matches!(waits.try_lock(), Err(std::sync::TryLockError::WouldBlock)),
                Ordering::SeqCst,
            );
        }
    }
    let mut table = WaitSlots::new();
    table.last = WaitSlot(NonZeroU64::new(u64::MAX - 1).unwrap());
    let mut first = None;
    let id = table.reserve(&mut first);
    assert!(
        table
            .keep(
                id,
                WaitingWriter {
                    waker: Waker::noop().clone(),
                    shared: None
                }
            )
            .is_none()
    );
    let waits = Arc::new(Mutex::new(table));
    let outside = Arc::new(AtomicBool::new(false));
    let mut another = None;
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let pending = WaitingWriter {
                waker: Waker::from(Arc::new(Probe {
                    waits: Arc::downgrade(&waits),
                    outside: outside.clone(),
                })),
                shared: None,
            };
            let mut locked = waits.lock().unwrap();
            let id = locked.reserve(&mut another);
            locked.keep(id, pending)
        }))
        .is_err()
    );
    assert!(outside.load(Ordering::SeqCst));
    assert_eq!(another, None);
    assert!(
        waits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .withdraw(&mut first)
            .is_some()
    );
}

#[test]
fn the_last_two_handles_keep_distinct_slots_even_after_a_broadcast() {
    let mut waits = WaitSlots::new();
    waits.last = WaitSlot(NonZeroU64::new(u64::MAX - 2).unwrap());
    let (mut first, mut second) = (None, None);
    let a = waits.reserve(&mut first);
    let b = waits.reserve(&mut second);
    assert_ne!(a, b);
    assert_eq!(b, WaitSlot(NonZeroU64::MAX));
    assert_eq!(waits.keep(a, 1), None);
    assert_eq!(waits.keep(b, 2), None);
    assert!(waits.take().eq([1, 2]));

    for _ in 0..2 {
        let mut fresh = None;
        let rejected =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| waits.reserve(&mut fresh)));
        assert!(rejected.is_err());
        assert_eq!(fresh, None);
    }
    assert_eq!(waits.reserve(&mut second), b);
    assert_eq!(waits.reserve(&mut first), a);
    assert_eq!(waits.keep(b, 3), None);
    assert_eq!(waits.keep(a, 4), None);
    assert_eq!(waits.withdraw(&mut first), Some(4));
    assert_eq!(waits.withdraw(&mut second), Some(3));
}
