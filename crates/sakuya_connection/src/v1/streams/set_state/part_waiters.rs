//! The wakers a stream's part keeps for those who wait on it, and what a
//! change of a part leaves to be woken and dropped once the part's lock is let
//! go ([`WriterWakes`], [`ReaderWakes`]).
//!
//! Waking a task and dropping its waker run code of the task's executor,
//! which may use the same stream at once, or drop a capability of it. So a
//! change made under a part's lock only takes the wakers out of the part;
//! whoever took the lock wakes and drops them once it let it go.
//!
//! What was taken out is nowhere else: the driver's panic only finds the
//! wakers still in the parts. The code called before they are woken, the
//! strategy's publisher and the events' receiver above all, is the host's and
//! may panic, so whoever holds them across such a call keeps them in an
//! [`OnPanic`], which wakes them as the panic unwinds. A task woken early
//! polls again and keeps its waker anew. The guard is declared before the
//! locks, which are then let go before it runs.

use alloc::vec::Vec;
use core::task::Waker;

use sakuya_stream_v1::{
    connection_send_credit::AtomicConnectionSendFlowController,
    send::flow_control::SharedSendBufferBudget,
    waker_registration::{WakerRegistration, WakerRegistry},
};
use smallvec::SmallVec;

use super::wait_slots::WaitSlots;

/// Holds a value, which its closure gets when this is dropped, as a panic
/// unwinds or a return leaves it behind.
pub(in crate::v1::streams) struct OnPanic<T, F: FnOnce(T)>(Option<(T, F)>);

impl<T, F: FnOnce(T)> OnPanic<T, F> {
    pub(in crate::v1::streams) fn new(held: T, settle: F) -> Self {
        Self(Some((held, settle)))
    }

    pub(in crate::v1::streams) fn held(&mut self) -> &mut T {
        // invariant: only `disarm` and the drop take it, which end `self`.
        &mut self.0.as_mut().expect("held until it ends").0
    }

    /// The value, with nothing left to be run.
    pub(in crate::v1::streams) fn disarm(mut self) -> T {
        // invariant: as in `held`.
        self.0.take().expect("held until it ends").0
    }
}

impl<T, F: FnOnce(T)> Drop for OnPanic<T, F> {
    fn drop(&mut self) {
        if let Some((held, settle)) = self.0.take() {
            settle(held);
        }
    }
}

/// The wakers of those who wait on one part of a stream, or did before they
/// were taken out (`PartWaiters`).
pub(in crate::v1::streams) type PartWaiters = SmallVec<[Waker; 1]>;

/// Wake those who waited to open or to accept a stream, taken out of the set,
/// under no lock of it.
pub(in crate::v1::streams) fn wake_waiting(waiting: Vec<Waker>) {
    for waker in waiting {
        waker.wake();
    }
}

/// Wake each of `waiters`, under no lock of the set.
fn wake_part_waiters(waiters: PartWaiters) {
    // most changes leave nobody to wake
    if waiters.is_empty() {
        return;
    }
    for waker in waiters {
        waker.wake();
    }
}

/// What the changes of a receiving part, made under its lock, leave to be done
/// once the lock is let go: the readers waiting for data or an end, and those
/// waiting for a reset without reading, to wake, and the wakers to drop.
#[derive(Default)]
#[must_use = "whoever waited is woken only once it is settled"]
pub(in crate::v1::streams) struct ReaderWakes {
    readers: PartWaiters,
    /// Dropped without being woken.
    dropped: PartWaiters,
    registered: SmallVec<[WakerRegistry; 1]>,
}

impl ReaderWakes {
    /// Collect every one of `readers` and any reset-wait registry
    /// `registered`.
    pub(super) fn taken_from(
        readers: &mut WaitSlots<Waker>,
        registered: Option<WakerRegistry>,
    ) -> Self {
        let mut out = Self::default();
        // most frames find nobody waiting
        if !readers.is_empty() {
            out.readers.extend(readers.take());
        }
        out.registered.extend(registered);
        out
    }

    /// Drop `reader`, which waits no more, without waking it.
    pub(super) fn let_go(&mut self, reader: Option<Waker>) {
        self.dropped.extend(reader);
    }

    /// Wake each of `readers` too.
    pub(super) fn wake_readers(&mut self, mut readers: PartWaiters) {
        self.readers.append(&mut readers);
    }

    /// Wake the waits registered in `registry` too.
    pub(super) fn wake_also(&mut self, registry: Option<WakerRegistry>) {
        self.registered.extend(registry);
    }

    /// Append `other`'s wakers and registries to `self`.
    pub(in crate::v1::streams) fn extend(&mut self, mut other: Self) {
        self.readers.append(&mut other.readers);
        self.dropped.append(&mut other.dropped);
        self.registered.append(&mut other.registered);
    }

    /// Wake each reader and each reset waiter, and drop the other wakers,
    /// under no lock of the set.
    pub(in crate::v1::streams) fn wake(self) {
        wake_part_waiters(self.readers);
        for waits in self.registered {
            waits.wake_all();
        }
        drop(self.dropped);
    }

    /// Drop the wakers and registries without waking anyone, under no lock of
    /// the set.
    pub(in crate::v1::streams) fn drop_without_waking(self) {
        drop(self.readers);
        drop(self.dropped);
        drop(self.registered);
    }
}

/// What the changes of a sending part, made under its lock, leave to be done
/// once the lock is let go ([`settle`](Self::settle)): the writers to wake,
/// the wakers and registrations to drop, and whether the changes gave send
/// buffer budget back.
#[derive(Default)]
#[must_use = "whoever waited is woken only once it is settled"]
pub(in crate::v1::streams) struct WriterWakes {
    /// Woken.
    woken: PartWaiters,
    /// Dropped without being woken.
    dropped: PartWaiters,
    /// The registrations for what the streams share, withdrawn.
    released: Vec<WakerRegistration>,
    /// Those who wait for an acknowledgment, woken.
    registered: SmallVec<[WakerRegistry; 1]>,
    /// Whether bytes of the send buffer budget were given back.
    pub(super) budget_released: bool,
    /// Whether the change gave a loan back and goes on: what was put there is
    /// to be sent also if what follows, an input of the application, panics.
    pub(in crate::v1::streams) gave_loan_back: bool,
    /// Whether the operation goes on after the change, which leaves the part's
    /// events to it: they are given once the rest of it is done.
    pub(in crate::v1::streams) goes_on: bool,
    /// Whether the change only lent storage: what the stream has due, and
    /// whether it is done, are as before it.
    pub(in crate::v1::streams) only_lent: bool,
}

impl WriterWakes {
    /// Wake each of `wakers`, who wait no more.
    pub(super) fn wake(&mut self, wakers: &mut PartWaiters) {
        self.woken.append(wakers);
    }

    /// Wake each of `writers`, which wait no more.
    pub(super) fn wake_writers(&mut self, writers: &mut WaitSlots<WaitingWriter>) {
        // most changes find nobody waiting
        if writers.is_empty() {
            return;
        }
        for WaitingWriter { waker, shared } in writers.take() {
            self.woken.push(waker);
            self.release_shared(shared);
        }
    }

    /// Wake everyone registered in `waits`, who wait no more.
    pub(super) fn wake_registered(&mut self, waits: Option<WakerRegistry>) {
        self.registered.extend(waits);
    }

    /// Drop each of `wakers`, who wait no more, without waking it.
    pub(super) fn let_go(&mut self, wakers: &mut PartWaiters) {
        self.dropped.append(wakers);
    }

    /// Drop each of `writers`, which wait no more, without waking it.
    pub(super) fn let_go_writers(&mut self, writers: impl IntoIterator<Item = WaitingWriter>) {
        for WaitingWriter { waker, shared } in writers {
            self.dropped.push(waker);
            self.release_shared(shared);
        }
    }

    /// Withdraw `registration`.
    pub(super) fn release_shared(&mut self, registration: Option<WakerRegistration>) {
        self.released.extend(registration);
    }

    /// Wake and drop what was taken out, and wake who waits for `budget` or
    /// for the credit of `connection` if some of it was given back. Called
    /// under no lock of the set. Nothing is left in it then.
    ///
    /// Every write comes here, and the wakes are large to copy: they are not
    /// moved unless something was taken out.
    #[inline]
    pub(in crate::v1::streams) fn settle(
        &mut self,
        budget: &SharedSendBufferBudget,
        connection: &AtomicConnectionSendFlowController,
    ) {
        let budget_released = core::mem::take(&mut self.budget_released);
        // most changes leave nobody to wake and nothing to drop
        if !self.is_empty() {
            core::mem::take(self).settle_waiters();
        }
        if budget_released {
            budget.wake_all();
        }
        connection.settle_release_wakes();
    }

    /// Whether no waker and no registration was taken out.
    #[inline]
    fn is_empty(&self) -> bool {
        self.woken.is_empty()
            && self.dropped.is_empty()
            && self.released.is_empty()
            && self.registered.is_empty()
    }

    /// Wake and drop what was taken out.
    #[inline(never)]
    fn settle_waiters(self) {
        // before anything is woken, so that nothing wakes the same writer
        // again through them
        drop(self.released);
        wake_part_waiters(self.woken);
        for waits in &self.registered {
            waits.wake_all();
        }
        drop(self.dropped);
    }
}

/// A writer that waits (`WaitingWriter`).
pub(in crate::v1::streams) struct WaitingWriter {
    pub(super) waker: Waker,
    /// The registration of `waker` for what the streams of the connection
    /// share, while the write waits for that. It waits for one such thing at
    /// a time.
    pub(super) shared: Option<WakerRegistration>,
}

#[cfg(test)]
mod tests;
