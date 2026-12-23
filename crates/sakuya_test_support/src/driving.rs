//! Run the transport and its external handshake in the same test task.
//!
//! Use [`Direct::new`] when a test borrows its driver between polls, or
//! [`share`] to keep the connection accessible through ordinary handles.
//! Both futures return the transport's close reason, including TLS failures.

use std::{
    cell::RefCell,
    future::Future,
    ops::{Deref, DerefMut},
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};

use sakuya_connection::{
    connection_driver::ConnectionDriver,
    shared::{SharedConnection, SharedConnectionDriver},
    v1::{
        application_handles::connection::ConnectionHandle,
        handshake::{HandshakeConnection, Started},
    },
};
use sakuya_connection_handshake::connection_io::{HandshakeIo, SharedHandshakeIo};

mod configured;
mod functions;
pub use configured::{ClientHandshakeConfig, Configured, ServerHandshakeConfig};
pub use functions::{DirectFunction, SharedFunction, TestHandshake};

// The first transport poll starts the path and delivers pending input.
// A handshake poll can now write CRYPTO, change keys or request closure.
// Give the transport one more turn to service those wakes (in particular,
// send the first ClientHello). Both polls use the caller's real waker.
// Never loop to consume another application message or wait for TLS.
fn advance<D, H>(
    driver: &mut D,
    work: &mut Option<H>,
    cx: &mut Context<'_>,
    poll: impl FnOnce(&mut H, &mut D, &mut Context<'_>) -> Poll<()>,
) -> Poll<D::Output>
where
    D: Future + Unpin,
{
    let first = Pin::new(&mut *driver).poll(cx);
    if first.is_ready() {
        *work = None;
        return first;
    }
    let Some(function) = work.as_mut() else {
        return Poll::Pending;
    };
    if poll(function, driver, cx).is_ready() {
        *work = None;
    }
    let result = Pin::new(driver).poll(cx);
    if result.is_ready() {
        *work = None;
    }
    result
}

/// A connection and its handshake driven together, with direct access
/// to the original transport between polls.
#[must_use = "poll this driver to run the connection and its handshake"]
pub struct Direct<C: HandshakeConnection> {
    driver: ConnectionDriver<C>,
    work: Option<DirectFunction<C>>,
}

impl<C: HandshakeConnection> Direct<C> {
    /// Start both parts of a native connection in this test task.
    pub fn new(started: Started<C>, configuration: impl TestHandshake<C>) -> Self {
        Self {
            driver: started.driver,
            work: Some(configuration.run_direct(HandshakeIo::new(started.handshake))),
        }
    }

    /// Switch a running direct test to local handles without restarting
    /// the handshake or losing pending ticket processing.
    ///
    /// The handshake still borrows the driver for each poll.
    pub fn into_shared(self) -> SharedStart<Rc<RefCell<ConnectionDriver<C>>>> {
        let connection = Rc::new(RefCell::new(self.driver));
        SharedStart {
            driver: Shared {
                driver: SharedConnectionDriver::new(connection.clone()),
                connection: connection.clone(),
                work: self.work.map(SharedWork::Lent),
            },
            connection,
        }
    }
}

impl<C: HandshakeConnection> Deref for Direct<C> {
    type Target = ConnectionDriver<C>;

    fn deref(&self) -> &Self::Target {
        &self.driver
    }
}

impl<C: HandshakeConnection> DerefMut for Direct<C> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.driver
    }
}

// The handshake owns the pins for its active calls.
impl<C: HandshakeConnection> Unpin for Direct<C> {}

impl<C: HandshakeConnection> Future for Direct<C> {
    type Output = <ConnectionDriver<C> as Future>::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        advance(
            &mut this.driver,
            &mut this.work,
            cx,
            |function, driver, cx| function(driver, cx),
        )
    }
}

enum SharedWork<S: SharedConnection> {
    /// Has the shared connection, and borrows it for each operation.
    Shared(SharedFunction),
    /// Began with the driver, and borrows it for each poll.
    Lent(DirectFunction<S::Composition>),
}

/// A shared transport driver and the external handshake that operates
/// through a matching handle. No borrow spans a wait of the handshake.
#[must_use = "poll this driver to run the connection and its handshake"]
pub struct Shared<S: SharedConnection> {
    driver: SharedConnectionDriver<S>,
    connection: S,
    work: Option<SharedWork<S>>,
}

// As in Direct, no field is pinned structurally.
impl<S: SharedConnection> Unpin for Shared<S> {}

impl<S: SharedConnection> Future for Shared<S> {
    type Output = <SharedConnectionDriver<S> as Future>::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let connection = &this.connection;
        advance(
            &mut this.driver,
            &mut this.work,
            cx,
            |work, _, cx| match work {
                SharedWork::Shared(function) => function.as_mut().poll(cx),
                SharedWork::Lent(function) => connection.with(|driver| function(driver, cx)),
            },
        )
    }
}

/// The wrapper for creating application handles and the future to run.
#[must_use = "run the driver alongside the application"]
pub struct SharedStart<S: SharedConnection> {
    /// The original wrapper, also used by the driver and the handshake.
    pub connection: S,
    /// The task to spawn or poll.
    pub driver: Shared<S>,
}

/// Wrap the transport once, for example with `Rc<RefCell<_>>` or
/// `Arc<Mutex<_>>`. The handshake runs outside that wrapper.
pub fn share<C, S>(
    started: Started<C>,
    configuration: impl TestHandshake<C>,
    wrap: impl FnOnce(ConnectionDriver<C>) -> S,
) -> SharedStart<S>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C> + 'static,
{
    let connection = wrap(started.driver);
    let io = SharedHandshakeIo::new(
        HandshakeIo::new(started.handshake),
        ConnectionHandle::new(connection.clone()),
    );
    SharedStart {
        driver: Shared {
            driver: SharedConnectionDriver::new(connection.clone()),
            connection: connection.clone(),
            work: Some(SharedWork::Shared(configuration.run_shared(io))),
        },
        connection,
    }
}
