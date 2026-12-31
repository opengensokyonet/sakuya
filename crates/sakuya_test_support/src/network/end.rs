//! How a binding of the network in memory ends, and what its links, accepts
//! and connects give after that.

use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use std::sync::Arc;

use nitori_clock::MonotonicClock;
use snafu::Snafu;

use super::{Observations, Waiter, lock};

/// Why a [`MemoryBinding`](super::MemoryBinding) ended: its
/// [`EndReason`](sakuya_link::LinkBinding::EndReason), and, since every link of it ends
/// with it, the error its links, accepts and connects give from then on.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[non_exhaustive]
pub enum BindingEndedError {
    /// The holder of the binding ended it ([`end`](sakuya_link::LinkBinding::end)).
    #[snafu(display("the binding was ended by its holder"))]
    Requested,
}

/// The future of [`ended`](sakuya_link::LinkBinding::ended).
#[must_use = "futures do nothing unless polled"]
pub struct BindingEnded<C: MonotonicClock + 'static> {
    waiter: Waiter,
    observations: Arc<Observations<C>>,
}

impl<C: MonotonicClock + 'static> BindingEnded<C> {
    pub(super) fn new(observations: &Arc<Observations<C>>) -> Self {
        Self {
            waiter: Waiter::default(),
            observations: Arc::clone(observations),
        }
    }
}

impl<C: MonotonicClock + 'static> Future for BindingEnded<C> {
    type Output = BindingEndedError;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<BindingEndedError> {
        let this = self.get_mut();
        let waker = cx.waker().clone();
        let mut state = lock(&this.observations.state);
        if let Some(end) = this.observations.end.get() {
            return Poll::Ready(end.clone());
        }
        let old = state.enders.register(&mut this.waiter, waker);
        drop(state);
        drop(old);
        Poll::Pending
    }
}

impl<C: MonotonicClock + 'static> Drop for BindingEnded<C> {
    fn drop(&mut self) {
        if self.waiter.registered() {
            let old = lock(&self.observations.state)
                .enders
                .remove(&mut self.waiter);
            drop(old);
        }
    }
}

/// Why [`MemoryLink::send`](super::MemoryLink) gave up a datagram.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[non_exhaustive]
pub enum SendDatagramError {
    /// The first datagram is larger than the link's limit.
    #[snafu(display("the datagram is larger than the link's limit"))]
    TooLarge,
    /// The binding of the link has ended; the link has ended.
    #[snafu(display("the link has ended"), context(false))]
    Ended {
        /// Why the binding ended.
        source: BindingEndedError,
    },
}

/// The future of [`MemoryLink::ended`](super::MemoryLink): ready with the end of
/// the link's binding, which is the only way a link ends.
#[must_use = "futures do nothing unless polled"]
pub struct MemoryLinkEnded<C: MonotonicClock + 'static> {
    pub(super) ended: BindingEnded<C>,
}

impl<C: MonotonicClock + 'static> Future for MemoryLinkEnded<C> {
    type Output = BindingEndedError;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<BindingEndedError> {
        Pin::new(&mut self.get_mut().ended).poll(cx)
    }
}
