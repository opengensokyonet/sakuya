//! The sockets of a binding, and which of them have something to read. Which
//! sockets a binding has is in `per_interface` for Linux, and in `per_address`
//! for systems that do not keep a socket to an interface.

#[cfg(any(test, not(target_os = "linux")))]
mod per_address;
#[cfg(target_os = "linux")]
mod per_interface;

#[cfg(any(test, target_os = "linux"))]
use core::net::SocketAddr;
use core::{
    future::poll_fn,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex, Weak},
    task::Wake,
};

use futures_util::task::AtomicWaker;

#[cfg(not(target_os = "linux"))]
pub(crate) use self::per_address::{Places, Sockets};
#[cfg(target_os = "linux")]
pub(crate) use self::per_interface::{Places, Sockets};
use crate::{
    shared::lock,
    sys::{IoSocket, Opened, SendLimits},
};

/// How often a binding looks for another port when the system chose one that does
/// not do for it: it is taken for a further socket of the binding, as the system
/// chooses the port for the first one only, and another program can have it on one
/// interface or address alone; or another binding of the driver covers it.
pub(crate) const PORT_ATTEMPTS: usize = 16;

/// How long after a socket could not be opened it is tried again, while nothing
/// changes on the network: another program may release the port, or this process
/// other files.
const REOPEN_AFTER: Duration = Duration::from_secs(5);

/// How long a socket rests after a receive failed for now. Each further failure
/// doubles it, up to [`LONGEST_REST`].
const FIRST_REST: Duration = Duration::from_millis(1);
const LONGEST_REST: Duration = Duration::from_millis(100);

/// A socket of a binding.
pub(crate) struct Socket {
    pub(crate) io: IoSocket,
    /// The address it is bound to. Where each address has a socket, the table of
    /// them has it too.
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) local: SocketAddr,
    pub(crate) limits: SendLimits,
    readiness: Arc<Readiness>,
    /// How many receives in a row have failed for now. Only the reader counts.
    failed_receives: AtomicU32,
}

impl Socket {
    fn new(opened: Opened, ready: &Arc<Ready>) -> io::Result<Arc<Self>> {
        let io = IoSocket::from_std(opened.socket)?;
        Ok(Arc::new_cyclic(|socket| Self {
            io,
            #[cfg(any(test, target_os = "linux"))]
            local: opened.local,
            limits: opened.limits,
            readiness: Arc::new(Readiness {
                socket: Weak::clone(socket),
                queued: AtomicBool::new(false),
                ready: Arc::clone(ready),
            }),
            failed_receives: AtomicU32::new(0),
        }))
    }

    /// A receive gave something, or found that there is nothing.
    pub(crate) fn receive_worked(&self) {
        self.failed_receives.store(0, Ordering::Relaxed);
    }

    /// A receive failed for now: how long the socket rests before the next one.
    pub(crate) fn rest_after_failure(&self) -> Duration {
        let before = self.failed_receives.fetch_add(1, Ordering::Relaxed);
        // Doubled seven times it is above the longest.
        (FIRST_REST * (1 << before.min(7))).min(LONGEST_REST)
    }

    /// Puts the socket back at the end of those that may have something to
    /// read, after it was taken from them ([`Ready::take_ready`]).
    pub(crate) fn put_back(&self) {
        self.readiness.queue();
    }

    /// Has the socket come back to those that may have something to read once
    /// it does. A receive has just found nothing, or it is new.
    ///
    /// # Errors
    ///
    /// The runtime is shut down.
    pub(crate) fn wait_for_more(&self) -> io::Result<()> {
        self.readiness.queued.store(false, Ordering::Release);
        let waker = Waker::from(Arc::clone(&self.readiness));
        match self.io.poll_recv_ready(&mut Context::from_waker(&waker)) {
            Poll::Pending => Ok(()),
            Poll::Ready(Ok(())) => {
                waker.wake();
                Ok(())
            }
            Poll::Ready(Err(error)) => Err(error),
        }
    }
}

/// Whether a socket is among those that may have something to read. The runtime
/// holds it as the socket's waker.
struct Readiness {
    socket: Weak<Socket>,
    queued: AtomicBool,
    ready: Arc<Ready>,
}

impl Readiness {
    fn queue(&self) {
        self.queued.store(true, Ordering::Release);
        lock(&self.ready.queue).push_back(Weak::clone(&self.socket));
    }
}

impl Wake for Readiness {
    fn wake(self: Arc<Self>) {
        if !self.queued.swap(true, Ordering::AcqRel) {
            lock(&self.ready.queue).push_back(Weak::clone(&self.socket));
            self.ready.reader.wake();
        }
    }
}

/// The sockets that may have something to read, each at most once, and the
/// reader that waits for one. A reader looks at these only, however many
/// sockets the binding has, and takes them in turn.
#[derive(Default)]
pub(crate) struct Ready {
    queue: Mutex<VecDeque<Weak<Socket>>>,
    reader: AtomicWaker,
}

/// The socket of a place that needs one.
enum Obtained {
    /// It was there.
    Open(Arc<Socket>),
    /// It has just been put there, and is not read yet.
    New(Arc<Socket>),
}

/// What became of the places where a binding was without a socket.
#[derive(Default)]
pub(crate) struct Reopened {
    /// Those just put there, which are not read yet.
    pub(crate) sockets: Vec<Arc<Socket>>,
    /// How long after this to try again, if a place is still without one.
    pub(crate) retry_after: Option<Duration>,
}

impl Ready {
    /// Waits until a socket may have something to read. Only the reader waits
    /// for it.
    pub(crate) async fn readable(&self) {
        poll_fn(|cx| {
            self.register_reader(cx.waker());
            if lock(&self.queue).is_empty() {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
    }

    /// Makes `waker` the one that [`wake_reader`](Self::wake_reader), and a
    /// socket with something to read, wake.
    pub(crate) fn register_reader(&self, waker: &Waker) {
        self.reader.register(waker);
    }

    /// Has the reader look again at what it waits for.
    pub(crate) fn wake_reader(&self) {
        self.reader.wake();
    }

    /// Takes the next socket that may have something to read. It is not among them
    /// again until the caller calls [`Socket::put_back`] or
    /// [`Socket::wait_for_more`] on it.
    pub(crate) fn take_ready(&self) -> Option<Arc<Socket>> {
        let mut queue = lock(&self.queue);
        // One that is closed is dropped here.
        core::iter::from_fn(|| queue.pop_front()).find_map(|socket| socket.upgrade())
    }
}
