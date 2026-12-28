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

use crate::shared::writer_wakes::{Queue, Registration};

use core::task::Waker;

use sakuya_stream_v1::{
    connection_send_credit::AtomicConnectionSendFlowController,
    send::{flow_control::SharedSendBufferBudget, write::WriteWait},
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
pub(in crate::v1::streams) fn wake_waiting(
    queue: &Queue,
    waiting: impl Into<super::super::credit::Waiting>,
) {
    let waiting = waiting.into();
    if waiting.tasks.is_empty() && waiting.broadcasts.is_empty() {
        return;
    }
    // Select the entire FIFO before invoking any executor. The queue
    // also holds the batch across enclosing application/driver borrows.
    let _batch = queue.hold();
    for waker in waiting.tasks {
        queue.wake(waker);
    }
    for observers in waiting.broadcasts {
        observers.notify();
    }
}

/// What the changes of a receiving part, made under its lock, leave to be done
/// once the lock is let go: the readers waiting for data or an end, and those
/// waiting for a reset without reading, to wake, and the wakers to drop.
#[derive(Default)]
#[must_use = "whoever waited is woken only once it is settled"]
pub(in crate::v1::streams) struct ReaderWakes {
    readers: PartWaiters,
    discarded: SmallVec<[WakerRegistry; 1]>,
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
        self.discarded.append(&mut other.discarded);
        self.dropped.append(&mut other.dropped);
        self.registered.append(&mut other.registered);
    }

    /// A selected reader can still be inside the shared connection.
    pub(in crate::v1::streams) fn notify(self, queue: &Queue) {
        if self.discarded.is_empty()
            && self.readers.is_empty()
            && self.registered.is_empty()
            && self.dropped.is_empty()
        {
            return;
        }
        let _batch = queue.hold();
        for registry in self.discarded {
            queue.discard(registry);
        }
        for task in self.readers {
            queue.wake(task);
        }
        for waits in self.registered {
            queue.broadcast(waits);
        }
        for task in self.dropped {
            queue.release(task);
        }
    }

    /// Move abandoned waits into the same guard as other removals.
    pub(in crate::v1::streams) fn discard(&mut self, mut other: Self) {
        self.dropped.append(&mut other.readers);
        self.dropped.append(&mut other.dropped);
        self.discarded.append(&mut other.registered);
        self.discarded.append(&mut other.discarded);
    }
}

/// What the changes of a sending part, made under its lock, leave to be done
/// once the lock is let go ([`settle`](Self::settle)): the writers to wake,
/// the wakers and registrations to drop, and whether those who wait for the
/// send buffer budget are to be woken.
#[derive(Default)]
#[must_use = "whoever waited is woken only once it is settled"]
pub(in crate::v1::streams) struct WriterWakes {
    /// Woken.
    woken: PartWaiters,
    /// Dropped without being woken.
    dropped: PartWaiters,
    /// The waits for what the streams share, withdrawn.
    released: SmallVec<[SharedWait; 1]>,
    /// Those who wait for an acknowledgment, woken.
    registered: SmallVec<[WakerRegistry; 1]>,
    /// Whether those who wait for the send buffer budget are to be woken, as
    /// bytes of it were given back or nothing but lent storage is reserved.
    pub(super) budget_released: bool,
    /// Whether a committed prefix still needs publishing if the input
    /// or termination policy unwinds before normal publication.
    pub(in crate::v1::streams) publish_prefix: bool,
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
    pub(super) fn wake_writers(&mut self, writers: impl IntoIterator<Item = WaitingWriter>) {
        for WaitingWriter { waker, shared } in writers {
            self.woken.push(waker);
            self.release_shared(shared);
        }
    }

    /// Wake the current task and let go of the one polled before.
    pub(super) fn repoll(&mut self, kept: &mut Waker, local: Waker, task: Waker) {
        self.dropped.push(core::mem::replace(kept, local));
        self.woken.push(task);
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

    /// Withdraw `wait`.
    fn release_shared(&mut self, wait: Option<SharedWait>) {
        self.released.extend(wait);
    }

    /// Wake and drop what was taken out, and wake who waits for `budget` or
    /// for the credit of `connection` if some of it was given back. Called
    /// under no lock of the set. Nothing is left in it then.
    ///
    /// Those who wait for `budget` are woken one after another
    /// ([`SharedSendBufferBudget`]): if a wait for it was taken out, whose
    /// turn it may have been, the next one is woken.
    ///
    /// Every write comes here, and the wakes are large to copy: they are not
    /// moved unless something was taken out.
    #[inline]
    pub(in crate::v1::streams) fn settle(
        &mut self,
        budget: &SharedSendBufferBudget,
        connection: &AtomicConnectionSendFlowController,
        queue: &Queue,
    ) {
        let budget_released = core::mem::take(&mut self.budget_released);
        // A local wake or the destructor of a replaced task can panic.
        // Pass on the turn even then, after withdrawing the registrations.
        let _credit = OnPanic::new(
            connection,
            AtomicConnectionSendFlowController::settle_release_wakes,
        );
        let came_back = self.took_budget_wait();
        let _room = OnPanic::new(budget, |budget| {
            if budget_released {
                budget.wake_for_released();
            } else if came_back {
                budget.wake_next();
            }
        });
        if !self.is_empty() {
            core::mem::take(self).settle_waiters(queue);
        }
    }

    /// Whether a wait for the send buffer budget was taken out. Whether it was
    /// woken is not asked: its registry may have taken its waker and not woken
    /// it yet.
    fn took_budget_wait(&self) -> bool {
        self.released
            .iter()
            .any(|wait| wait.wait == WriteWait::Admission)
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
    fn settle_waiters(self, queue: &Queue) {
        // Select every local notification before calling the first task.
        let _batch = queue.hold();
        // before anything is woken, so that nothing wakes the same writer
        // again through them
        drop(self.released);
        for task in self.woken {
            queue.wake(task);
        }
        for waits in self.registered {
            queue.broadcast(waits);
        }
        for task in self.dropped {
            queue.release(task);
        }
    }
}

/// A writer that waits (`WaitingWriter`).
pub(in crate::v1::streams) struct WaitingWriter {
    pub(super) waker: Waker,
    /// The wait for what the streams of the connection share, while the write
    /// waits for that. It waits for one such thing at a time.
    pub(super) shared: Option<SharedWait>,
}

/// The registration of a writer that waits for what the streams of the
/// connection share (`SharedWait`).
pub(in crate::v1::streams) struct SharedWait {
    wait: WriteWait,
    registration: WakerRegistration,
    // Drop order matters. Withdraw before returning the slot for reuse.
    _slot: Registration,
    gives_way: GivesWay,
}

/// How far a write woken ahead of its turn is with giving way to those before
/// it, which it does once: a write that is not polled holds up no other.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GivesWay {
    NotYet,
    Now,
    Did,
}

impl SharedWait {
    /// The wait for `wait` that `registration` is for.
    pub(super) fn new(
        wait: WriteWait,
        registration: WakerRegistration,
        slot: Registration,
    ) -> Self {
        Self {
            wait,
            registration,
            _slot: slot,
            gives_way: GivesWay::NotYet,
        }
    }

    /// Whether the write was woken ahead of those before it, and has not
    /// given way yet; it does now ([`gave_way`](Self::gave_way)). Then what it
    /// waits for.
    pub(super) fn give_way(&mut self) -> Option<WriteWait> {
        let ahead = self.gives_way == GivesWay::NotYet && self.registration.is_woken_ahead();
        ahead.then(|| {
            self.gives_way = GivesWay::Now;
            self.wait
        })
    }

    /// Whether the write gives way now; it did then.
    pub(super) fn gave_way(&mut self) -> bool {
        let gives_way = self.gives_way == GivesWay::Now;
        if gives_way {
            self.gives_way = GivesWay::Did;
        }
        gives_way
    }
}

#[cfg(test)]
mod tests;
