//! The future of a receive on a link of the network in memory.

use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::BytesMut;
use nitori_clock::MonotonicClock;
use sakuya_link::{ArrivalFacts, ReceivedDatagram};

use super::{BindingEndedError, MemoryLink, Waiter, lock};

/// The future of a [`MemoryLink`]'s [`recv`](sakuya_link::Link::recv): ready
/// with the first datagram due, sleeping on the network's clock until the
/// first one on its way is.
#[must_use = "futures do nothing unless polled"]
pub struct MemoryRecv<'a, C: MonotonicClock + 'static> {
    pub(super) link: &'a MemoryLink<C>,
    pub(super) waiter: Waiter,
    pub(super) sleep: Option<DueSleep<C>>,
}

/// A sleep until the instant it holds.
type DueSleep<C> = (
    <C as MonotonicClock>::Instant,
    Pin<Box<<C as MonotonicClock>::Sleep>>,
);

// nothing of it is pinned in place: the sleep is boxed
impl<C: MonotonicClock + 'static> Unpin for MemoryRecv<'_, C> {}

impl<C: MonotonicClock + 'static> Future for MemoryRecv<'_, C> {
    type Output = Result<ReceivedDatagram<BytesMut, MemoryLink<C>>, BindingEndedError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            let now = this.link.network.clock.now();
            let waker = cx.waker().clone();
            let next = {
                let mut state = lock(&this.link.shared.state);
                if let Some(end) = this.link.shared.end() {
                    drop(state);
                    this.sleep = None;
                    return Poll::Ready(Err(end));
                }
                let front = state.queue.front().map(|(due, _)| *due);
                if front.is_some_and(|due| due <= now) {
                    // invariant: the front was just looked at
                    let (_, payload) = state.queue.pop_front().expect("a front");
                    let old = state.receivers.remove(&mut this.waiter);
                    drop(state);
                    drop(old);
                    this.sleep = None;
                    return Poll::Ready(Ok(ReceivedDatagram::new(
                        payload,
                        ArrivalFacts::new(this.link.clone(), now, None),
                    )));
                }
                let old = state.receivers.register(&mut this.waiter, waker);
                drop(state);
                drop(old);
                front
            };
            let Some(due) = next else {
                this.sleep = None;
                return Poll::Pending;
            };
            if this.sleep.as_ref().is_none_or(|(at, _)| *at != due) {
                this.sleep = Some((due, Box::pin(this.link.network.clock.sleep_until(due))));
            }
            // invariant: set just above
            let (_, sleep) = this.sleep.as_mut().expect("a sleep");
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.sleep = None;
        }
    }
}

impl<C: MonotonicClock + 'static> Drop for MemoryRecv<'_, C> {
    fn drop(&mut self) {
        if self.waiter.registered() {
            let old = lock(&self.link.shared.state)
                .receivers
                .remove(&mut self.waiter);
            drop(old);
        }
    }
}
