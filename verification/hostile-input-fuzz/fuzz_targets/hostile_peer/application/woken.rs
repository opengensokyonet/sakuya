//! An application task that is polled only once its waker woke it.

use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use super::super::{harness::WakeFlag, memory};

/// A suspended future paired with its own real `WakeFlag`.
pub(super) struct WokenTask<T> {
    fut: Pin<Box<dyn Future<Output = T>>>,
    wake: WakeFlag,
    /// Set once the future has been polled at least once and returned `Pending`.
    parked: bool,
}

impl<T> WokenTask<T> {
    pub(super) fn new(fut: impl Future<Output = T> + 'static) -> Self {
        memory::paused(|| Self {
            fut: Box::pin(fut),
            wake: WakeFlag::new(true),
            parked: false,
        })
    }

    /// Polls the future ONLY if its `WakeFlag` is set.
    pub(super) fn poll_if_woken(&mut self) -> Option<T> {
        if !self.wake.take() {
            return None;
        }
        let waker = self.wake.waker();
        let mut cx = Context::from_waker(&waker);
        match memory::running(|| self.fut.as_mut().poll(&mut cx)) {
            Poll::Ready(out) => Some(out),
            Poll::Pending => {
                self.parked = true;
                None
            }
        }
    }

    /// Verifies R3 after the connection has closed: any parked task MUST have
    /// been woken by a real `Waker` and MUST resolve to `Poll::Ready` now.
    pub(super) fn assert_finishes_on_close(mut self, label: &str) -> T {
        if self.parked {
            assert!(
                self.wake.take(),
                "R3 missed wakeup: parked application task '{label}' was NOT woken when connection closed"
            );
        }
        let waker = self.wake.waker();
        let mut cx = Context::from_waker(&waker);
        match memory::running(|| self.fut.as_mut().poll(&mut cx)) {
            Poll::Ready(out) => out,
            Poll::Pending => {
                panic!(
                    "R3 hang: parked application task '{label}' returned Pending after connection closed"
                )
            }
        }
    }
}
