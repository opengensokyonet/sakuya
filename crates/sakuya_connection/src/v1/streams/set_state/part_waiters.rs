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

use alloc::{sync::Arc, task::Wake, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    task::Waker,
};

use sakuya_stream_v1::{
    connection_send_credit::AtomicConnectionSendFlowController,
    send::{flow_control::SharedSendBufferBudget, write::WriteWait},
    waker_registration::{WakerRegistration, WakerRegistry},
};
use smallvec::SmallVec;

use crate::waker_identity::wakes_same_task;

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

/// The wakers of those who wait on one part of a stream (`PartWaiters`):
/// one task most often, and several when the holders of a shared part wait
/// at once, each of which is woken.
pub(in crate::v1::streams) type PartWaiters = SmallVec<[Waker; 1]>;

/// Wake those who waited to open or to accept a stream, taken out of the set,
/// under no lock of it.
pub(in crate::v1::streams) fn wake_waiting(waiting: Vec<Waker>) {
    for waker in waiting {
        waker.wake();
    }
}

/// Keep `waker` among `waiters`, unless one there wakes the same task.
pub(super) fn keep_part_waiter(waiters: &mut PartWaiters, waker: &Waker) {
    if !waiters.iter().any(|kept| wakes_same_task(kept, waker)) {
        waiters.push(waker.clone());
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
/// waiting for a reset without reading.
#[derive(Default)]
#[must_use = "whoever waited is woken only once it is settled"]
pub(in crate::v1::streams) struct ReaderWakes {
    readers: PartWaiters,
    registered: SmallVec<[WakerRegistry; 1]>,
}

impl ReaderWakes {
    /// Collect `readers` and any reset-wait registry `registered`.
    pub(super) fn from_parts(readers: PartWaiters, registered: Option<WakerRegistry>) -> Self {
        let mut out = Self {
            readers,
            registered: SmallVec::new(),
        };
        out.registered.extend(registered);
        out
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
        self.registered.append(&mut other.registered);
    }

    /// Wake each reader and each reset waiter, under no lock of the set.
    pub(in crate::v1::streams) fn wake(self) {
        wake_part_waiters(self.readers);
        for waits in self.registered {
            waits.wake_all();
        }
    }

    /// Drop the wakers and registries without waking anyone, under no lock of
    /// the set.
    pub(in crate::v1::streams) fn drop_without_waking(self) {
        drop(self.readers);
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
    /// The waits for what the streams share that a result of their task
    /// ended.
    ended: Vec<SharedWait>,
    /// The waits for what the streams share that are only let go.
    released: Vec<SharedWait>,
    /// Those who wait for an acknowledgment, woken.
    registered: SmallVec<[WakerRegistry; 1]>,
    /// Whether bytes of the send buffer budget were given back.
    pub(super) budget_released: bool,
    /// Whether the change only lent storage: what the stream has due, and
    /// whether it is done, are as before it.
    pub(in crate::v1::streams) only_lent: bool,
}

impl WriterWakes {
    /// Wake each of `writers`, which wait no more.
    pub(super) fn wake(&mut self, writers: &mut PartWaiters) {
        self.woken.append(writers);
    }

    /// Wake everyone registered in `waits`, who wait no more.
    pub(super) fn wake_registered(&mut self, waits: Option<WakerRegistry>) {
        self.registered.extend(waits);
    }

    /// Drop each of `writers`, which wait no more, without waking it.
    pub(super) fn let_go(&mut self, writers: &mut PartWaiters) {
        self.dropped.append(writers);
    }

    /// End each of `waits` ([`SharedWait::end`]).
    pub(super) fn end_shared(&mut self, waits: impl IntoIterator<Item = SharedWait>) {
        self.ended.extend(waits);
    }

    /// Drop each of `waits` without waking its writer.
    pub(super) fn release_shared(&mut self, waits: impl IntoIterator<Item = SharedWait>) {
        self.released.extend(waits);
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
            && self.ended.is_empty()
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
        for wait in self.ended {
            wait.end();
        }
        drop(self.dropped);
    }
}

/// The registration of a write that waits for what the streams of the
/// connection share (`SharedWait`).
pub(super) struct SharedWait {
    writer: Arc<SharedWaitWaker>,
    wait: WriteWait,
    registration: WakerRegistration,
}

impl SharedWait {
    /// The wait of the writer with `waker` for `wait`, registered with
    /// `register`.
    pub(super) fn new(
        wait: WriteWait,
        waker: &Waker,
        register: impl FnOnce(&Waker) -> WakerRegistration,
    ) -> Self {
        let writer = Arc::new(SharedWaitWaker {
            task: waker.clone(),
            woken: AtomicBool::new(false),
        });
        let registration = register(&Waker::from(Arc::clone(&writer)));
        Self {
            writer,
            wait,
            registration,
        }
    }

    /// Whether it is a wait of the task `waker` wakes.
    pub(super) fn is_of(&self, waker: &Waker) -> bool {
        wakes_same_task(&self.writer.task, waker)
    }

    /// Whether `other` takes its place: its registration woke its task
    /// already, or `other` waits for the same with the same task.
    pub(super) fn is_replaced_by(&self, other: &Self) -> bool {
        self.writer.was_woken() || self.wait == other.wait && self.is_of(&other.writer.task)
    }

    /// Drop the registration, and wake the writer unless the registration
    /// did. Several writers of one task may wait with one waker, and the
    /// result of one ends the registration of all: the others would miss
    /// what came in between.
    fn end(self) {
        let Self {
            writer,
            registration,
            ..
        } = self;
        drop(registration);
        if !writer.was_woken() {
            writer.task.wake_by_ref();
        }
    }
}

/// What a [`SharedWait`] registers: the waker of the writer's task, and
/// whether the registration woke it.
struct SharedWaitWaker {
    task: Waker,
    woken: AtomicBool,
}

impl SharedWaitWaker {
    /// Whether the registration woke the task, or is about to.
    fn was_woken(&self) -> bool {
        self.woken.load(Ordering::SeqCst)
    }
}

impl Wake for SharedWaitWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        // told before it wakes: who sees it told relies on the wake
        self.woken.store(true, Ordering::SeqCst);
        self.task.wake_by_ref();
    }
}

#[cfg(test)]
mod tests;
