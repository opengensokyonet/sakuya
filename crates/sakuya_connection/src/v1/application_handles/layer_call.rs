//! The asynchronous operations of an established layer's components
//! ([`LayerOperation`]), and the one future that runs them ([`LayerCall`]).
//!
//! A component writes what one step of an operation does and how its wait is
//! withdrawn. The future borrows the layer once for each step
//! ([`LayerLender`]), holds nothing borrowed while it waits, and withdraws
//! the wait when it is dropped.
//!
//! # What must not happen while the layer is borrowed
//!
//! Dropping a handle that a component gave out may borrow the connection
//! again: the last handle of a part of a stream gives the part back to the
//! stream set, and another that waited to read or write withdraws its wait
//! there; the last ticket of a datagram sent gives the datagram back to queues
//! the connection holds; and a [`LayerCall`] that waits, as one that opens or
//! accepts a stream, withdraws its wait. On the thread that borrows the connection
//! already, that borrow panics with a `RefCell` and never returns with a
//! `Mutex`.
//!
//! So code that runs while the connection is borrowed never drops such a
//! handle or future there. That is the code of the host's strategies and
//! observers, and that of every waker, as it is woken and as it is dropped: a
//! waker queues its task, and leaves it to the executor to poll or drop the
//! task later. The types cannot enforce it. The usual executors keep to it.

#[cfg(test)]
mod tests;

use crate::v1::streams::credit::LayerNotifications;
use core::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use sakuya_stream_v1::connection::LayerEndedError;

/// An entry to one established layer that borrows it again and again
/// (`LayerLender`): each time it lends one of the layer's components, and
/// what the component publishes its send intents through. A clone is an entry
/// to the same layer.
pub trait LayerLender: Clone {
    /// The component lent, such as the layer's stream set.
    type Set;
    /// What the component publishes its send intents through.
    type Publisher;
    /// This endpoint's reason for closing, which the layer's end carries.
    type CloseCause;

    /// Borrow the layer once for `op`. When the publisher took changes there,
    /// whoever plans the sending is told of them.
    ///
    /// Once the layer ended `op` does not run: it never sees a component whose
    /// layer ended. What must not happen in `op`, and in the wakers it wakes,
    /// is in the [module documentation](self).
    ///
    /// # Errors
    ///
    /// How the layer ended, once it did.
    fn with<R>(
        &self,
        op: impl FnOnce(&mut Self::Set, &mut Self::Publisher) -> R,
    ) -> Result<R, LayerEndedError<Self::CloseCause>>;
}

/// One operation of a layer's component that may have to wait
/// (`LayerOperation`), as a [`LayerCall`] runs it through the entry `A`.
pub trait LayerOperation<A: LayerLender> {
    /// Whether the operation may record stream events under the layer borrow.
    const STREAM_EVENTS: bool = false;
    /// What it gives.
    type Output;
    /// The registration of its wait in the component.
    type WaitRegistration;

    /// Go on as far as it can now. While it gives nothing, `waker` is
    /// registered in the component and `wait` holds the registration, the same
    /// one from one try to the next; once it gives its result, nothing is
    /// registered any more.
    ///
    /// `lender` is for the handles in the result, which keep a clone of it. It
    /// is borrowed already, so the operation does not borrow it again; and it
    /// makes a handle only as its last step, as one dropped here would.
    fn poll(
        &mut self,
        set: &mut A::Set,
        publish: &mut A::Publisher,
        lender: &A,
        wait: &mut Option<Self::WaitRegistration>,
        waker: &Waker,
    ) -> Poll<Self::Output>;

    /// Withdraw `wait`, which was given up. The waker of the next one that
    /// waits, if `wait` was woken for something it now leaves to them: the
    /// caller wakes it once nothing is borrowed.
    #[must_use = "the next one that waits is to be woken"]
    fn cancel_wait(set: &mut A::Set, wait: Self::WaitRegistration) -> Option<Waker>;
}

/// The future of a [`LayerOperation`] (`LayerCall`): each poll borrows the
/// layer once. It borrows nothing between two polls, so it may be stored or
/// given to another task. It fails once the layer ended.
///
/// Dropping it withdraws its wait, which borrows the layer once more: it is
/// not dropped while the connection is borrowed (see the [module
/// documentation](self)).
///
/// # Panics
///
/// Polling it again after it gave its result panics.
#[must_use = "a call does nothing until it is polled"]
pub struct LayerCall<A: LayerLender, Op: LayerOperation<A>> {
    stage: Stage<A, Op>,
}

/// Where a call stands.
enum Stage<A: LayerLender, Op: LayerOperation<A>> {
    /// It gave no result yet.
    Running {
        lender: A,
        operation: Op,
        wait: Option<Op::WaitRegistration>,
    },
    /// It gave its result.
    Done,
}

impl<A: LayerLender, Op: LayerOperation<A>> LayerCall<A, Op> {
    /// The call of `operation` on the layer `lender` lends.
    pub fn new(lender: A, operation: Op) -> Self {
        Self {
            stage: Stage::Running {
                lender,
                operation,
                wait: None,
            },
        }
    }
}

/// Nothing of it is pinned.
impl<A: LayerLender, Op: LayerOperation<A>> Unpin for LayerCall<A, Op> {}

impl<A: LayerLender, Op: LayerOperation<A>> Future for LayerCall<A, Op> {
    type Output = Result<Op::Output, LayerEndedError<A::CloseCause>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        crate::v1::streams::delivery::within(
            Op::STREAM_EVENTS.then(crate::v1::streams::delivery::scope),
            || {
                let stage = &mut self.get_mut().stage;
                let Stage::Running {
                    lender,
                    operation,
                    wait,
                } = stage
                else {
                    panic!("a LayerCall was polled after it gave its result");
                };
                let mut hold = None;
                let task = crate::v1::streams::credit::independent(cx.waker());
                let polled = lender.with(|set, publish| {
                    hold = LayerNotifications::hold_notifications(set);
                    operation.poll(set, publish, &*lender, wait, &task)
                });
                let result = match polled {
                    Ok(Poll::Pending) => return Poll::Pending,
                    Ok(Poll::Ready(output)) => Ok(output),
                    Err(ended) => Err(ended),
                };
                // the registration, if any, went with the result or with the layer
                *stage = Stage::Done;
                Poll::Ready(result)
            },
        )
    }
}

impl<A: LayerLender, Op: LayerOperation<A>> Drop for LayerCall<A, Op> {
    fn drop(&mut self) {
        let mut hold = None;
        if let Stage::Running { lender, wait, .. } = &mut self.stage
            && let Some(wait) = wait.take()
            && let Ok(Some(next)) = lender.with(|set, _| {
                hold = LayerNotifications::hold_notifications(set);
                Op::cancel_wait(set, wait)
            })
        {
            crate::shared::writer_wakes::wake_each([next]);
        }
    }
}

impl<A: LayerLender, Op: LayerOperation<A>> fmt::Debug for LayerCall<A, Op> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LayerCall")
            .field("done", &matches!(self.stage, Stage::Done))
            .finish_non_exhaustive()
    }
}
