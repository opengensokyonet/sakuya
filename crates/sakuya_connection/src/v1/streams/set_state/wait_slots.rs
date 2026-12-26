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

    pub(super) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// Have `wait` in `slot`, which is given here to a handle that has none.
    /// Returns what was there.
    pub(super) fn keep(&mut self, slot: &mut Option<WaitSlot>, wait: W) -> Option<W> {
        if let Some(kept) = self.get_mut(*slot) {
            return Some(core::mem::replace(kept, wait));
        }
        let slot = *slot.get_or_insert_with(|| {
            // invariant: no handles are made as often as this counts
            self.last = WaitSlot(self.last.0.saturating_add(1));
            self.last
        });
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

    /// Empty every slot: what was there, in the order it came.
    pub(super) fn take(&mut self) -> impl Iterator<Item = W> + use<W> {
        core::mem::take(&mut self.waiting)
            .into_iter()
            .map(|(_, wait)| wait)
    }
}
