//! The tasks that wait for the connection to close.

use alloc::{sync::Arc, task::Wake};
use core::task::Waker;

/// The tasks a close wakes.
///
/// A handshake keeps one waker for its connection's stop. A function waits for
/// that in two ways, though, with a read and beside a service of its own, and
/// may do both at once in tasks of their own.
///
/// Nothing says that a wait beside a service has ended, so its task is kept
/// until another waits so, or the connection has closed. A close wakes that task
/// once more if the function went on in another.
#[derive(Default)]
pub(super) struct ClosingTasks {
    read: Option<Waker>,
    closing: Option<Waker>,
}

/// What waits for the close.
#[derive(Clone, Copy)]
pub(super) enum ClosingWait {
    /// A read, for which no bytes come once the connection has closed.
    Read,
    /// `poll_closing` of a side's connection.
    Closing,
}

impl ClosingTasks {
    /// The waker to keep, once `waker` is that of the task of `wait`.
    pub(super) fn waker(&mut self, wait: ClosingWait, waker: &Waker) -> Waker {
        let (this, other) = match wait {
            ClosingWait::Read => (&mut self.read, &self.closing),
            ClosingWait::Closing => (&mut self.closing, &self.read),
        };
        let this = this.insert(waker.clone());
        match other {
            Some(other) if !other.will_wake(this) => {
                Waker::from(Arc::new(BothTasks(this.clone(), other.clone())))
            }
            _ => this.clone(),
        }
    }

    /// The waker to keep once no read waits, if one did.
    pub(super) fn end_read(&mut self) -> Option<Waker> {
        self.read.take()?;
        Some(self.closing.as_ref().unwrap_or(Waker::noop()).clone())
    }
}

struct BothTasks(Waker, Waker);

impl Wake for BothTasks {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.wake_by_ref();
        self.1.wake_by_ref();
    }
}
