//! The one place of a binding driver among those who wait for what stops it.

use alloc::{sync::Arc, task::Wake};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll, Waker},
};

use futures_util::task::AtomicWaker;
use sakuya_datagram_routing_v1::route::index::RouteIndex;

use crate::domain::BindingRegistration;

/// How a binding driver waits for its endpoint to stop it (`StopWait`).
///
/// A driver asks whether it is stopped each time it is polled, which every
/// datagram makes happen, and what it waits for may take as long as the
/// endpoint lives. So it is registered there once, with a notice of its own,
/// and the notice wakes the task that polled the driver last. Whoever keeps
/// the waiters need not tell from a waker whether a task is among them
/// already, which `Waker::will_wake` may fail to do however often it is asked.
///
/// Dropping it lets go of the task, also where the notice is still kept.
#[must_use = "dropping this wait releases the binding driver task"]
pub struct StopWait {
    notice: Arc<StopNotice>,
}

/// What wakes the driver of `binding`.
pub(crate) struct StopNotice {
    pub(crate) binding: BindingRegistration,
    /// The task that polled the driver last.
    task: AtomicWaker,
    /// Whether the endpoint was given the notice, for its close.
    waits_for_close: AtomicBool,
    /// Whether the routing index keeps the notice, for its last
    /// registration: it was given it, and did not wake it since.
    waits_for_empty: AtomicBool,
}

impl StopNotice {
    /// Wakes the driver, to look again at what stops it.
    pub(crate) fn notify(&self) {
        self.task.wake();
    }
}

/// How the routing index wakes the driver: it keeps no waker it woke.
impl Wake for StopNotice {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        // before the task is woken, which then registers again if it must
        self.waits_for_empty.store(false, Ordering::Release);
        self.notify();
    }
}

impl StopWait {
    /// The wait of the driver of `binding`, registered nowhere yet.
    pub(crate) fn new(binding: BindingRegistration) -> Self {
        Self {
            notice: Arc::new(StopNotice {
                binding,
                task: AtomicWaker::new(),
                waits_for_close: AtomicBool::new(false),
                waits_for_empty: AtomicBool::new(false),
            }),
        }
    }

    /// Wakes the task of `waker` from now on, and no other. Called before the
    /// driver looks at what stops it, so that what comes in between is not
    /// missed.
    pub(crate) fn register(&self, waker: &Waker) {
        self.notice.task.register(waker);
    }

    /// The notice for the endpoint to keep until it closes, the first time it
    /// is asked for.
    pub(crate) fn first_for_close(&self) -> Option<Arc<StopNotice>> {
        let given = self.notice.waits_for_close.swap(true, Ordering::Relaxed);
        (!given).then(|| Arc::clone(&self.notice))
    }

    /// Ready when `index` has no registration; otherwise the driver is woken
    /// once the last one is revoked.
    pub(crate) fn poll_empty<Local, I: RouteIndex<Local>>(&self, index: &I) -> Poll<()> {
        // set first: the index may wake the notice before it returns
        if self.notice.waits_for_empty.swap(true, Ordering::Acquire) {
            // an index that lost the notice, as when another waker panicked
            // while it woke them all, does not hold the driver for ever
            return if index.registration_count() == 0 {
                Poll::Ready(())
            } else {
                Poll::Pending
            };
        }
        let waker = Waker::from(Arc::clone(&self.notice));
        let polled = index.poll_empty(&mut Context::from_waker(&waker));
        if polled.is_ready() {
            self.notice.waits_for_empty.store(false, Ordering::Release);
        }
        polled
    }
}

impl Drop for StopWait {
    fn drop(&mut self) {
        drop(self.notice.task.take());
    }
}
