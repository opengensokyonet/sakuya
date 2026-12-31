//! A separate registration for each pending future on a binding or link.

use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::sync::Arc;

use nitori_clock::MonotonicClock;

use super::{Observations, lock};

/// The identity travels with its future even if the future moves or the
/// executor changes its waker. Allocate only on the first pending poll.
#[derive(Default)]
pub(super) struct Waiter(Option<Arc<()>>);

impl Waiter {
    pub(super) fn registered(&self) -> bool {
        self.0.is_some()
    }
}

#[derive(Default)]
pub(super) struct Waiters(Vec<(Arc<()>, Waker)>);

impl Waiters {
    /// Return the old waker for the caller to drop after unlocking.
    pub(super) fn register(&mut self, waiter: &mut Waiter, waker: Waker) -> Option<Waker> {
        let id = waiter.0.get_or_insert_with(Arc::default);
        if let Some((_, old)) = self.0.iter_mut().find(|(key, _)| Arc::ptr_eq(key, id)) {
            return Some(core::mem::replace(old, waker));
        }
        self.0.push((Arc::clone(id), waker));
        None
    }

    pub(super) fn remove(&mut self, waiter: &mut Waiter) -> Option<Waker> {
        let id = waiter.0.take()?;
        let index = self.0.iter().position(|(key, _)| Arc::ptr_eq(key, &id))?;
        Some(self.0.swap_remove(index).1)
    }

    pub(super) fn wake_all(self) {
        for (_, waker) in self.0 {
            waker.wake();
        }
    }
}

/// The future of [`max_datagram_size_changed`](sakuya_link::Link::max_datagram_size_changed)
/// on a [`MemoryLink`](super::MemoryLink).
#[must_use = "futures do nothing unless polled"]
pub struct MemoryLimitChanged<C: MonotonicClock + 'static> {
    pub(super) observations: Arc<Observations<C>>,
    pub(super) generation: u64,
    pub(super) waiter: Waiter,
}

impl<C: MonotonicClock + 'static> Future for MemoryLimitChanged<C> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let waker = cx.waker().clone();
        let mut state = lock(&this.observations.state);
        if state.generation != this.generation {
            return Poll::Ready(());
        }
        // The end was already visible at construction. The limit cannot
        // change again, so there is no need to retain a waker.
        if this.observations.end.get().is_some() {
            return Poll::Pending;
        }
        let old = state.limit_wakers.register(&mut this.waiter, waker);
        drop(state);
        drop(old);
        Poll::Pending
    }
}

impl<C: MonotonicClock + 'static> Drop for MemoryLimitChanged<C> {
    fn drop(&mut self) {
        if self.waiter.registered() {
            let old = lock(&self.observations.state)
                .limit_wakers
                .remove(&mut self.waiter);
            drop(old);
        }
    }
}
