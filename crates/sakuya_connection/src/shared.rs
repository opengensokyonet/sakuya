//! A connection in a wrapper the host chooses ([`SharedConnection`]), so
//! that the application's handles reach it by borrowing it for one
//! operation at a time, and the future that drives it from there
//! ([`SharedConnectionDriver`]).
//!
//! The connection does not know whether it is shared, nor with what: the
//! wrapper is the host's, `Rc<RefCell<…>>` for a connection that stays on
//! one thread, or a mutex for one whose handles are on other threads (with
//! `nitori_sync`'s `std` feature, as `Arc<Mutex<…>>`). Each operation of a
//! handle borrows the connection once ([`nitori_sync::SharedState`]) and
//! accesses the state it needs through the [`ConnectionDriver`]. The
//! host spawns the future on the wrapper, not on the connection itself.
pub(crate) mod writer_wakes;
pub use writer_wakes::DeferredWakes;

use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use nitori_sync::SharedState;
use sakuya_stream_v1::connection::CloseReason;

use crate::{
    connection_driver::{ConnectionComposition, ConnectionDriver, Discarded},
    v1::CloseCauseOf,
};

/// A [`ConnectionDriver`] in a [`SharedState`] wrapper that is cloned for
/// each user: every `S` whose state is a driver and that is `Clone`, such as
/// `Rc<RefCell<ConnectionDriver<C>>>` and `Arc<Mutex<ConnectionDriver<C>>>`.
///
/// A clone is the same connection. An operation of a user borrows it `&mut`
/// for as long as it runs, and must not borrow it again while it runs.
/// The blanket implementation holds [`DeferredWakes`] past the wrapper
/// unlock. Custom implementations get that protection through the library's
/// driver and handle entries. A direct call to a custom `with` does not
/// establish it automatically.
pub trait SharedConnection: Clone {
    /// The composition shared with the driver.
    type Composition: ConnectionComposition;

    /// Run `op` on the connection, borrowed for as long as it runs.
    fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<Self::Composition>) -> R) -> R;
}

impl<S, C> SharedConnection for S
where
    S: SharedState<State = ConnectionDriver<C>> + Clone,
    C: ConnectionComposition,
{
    type Composition = C;

    fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<C>) -> R) -> R {
        let _links = crate::protocol::LinkLoan::enter();
        crate::v1::streams::delivery::within(
            crate::v1::streams::delivery::connection_scope::<C>(),
            || {
                let mut hold = None;
                SharedState::with(self, |driver| {
                    hold = Some(driver.writers.hold());
                    op(driver)
                })
            },
        )
    }
}

/// Borrow `connection` once for `op`, and drop what its driver gave up
/// meanwhile, such as the nodes of its tree that ended, once it is let go,
/// also when `op` unwinds.
pub(crate) fn borrow<S: SharedConnection, R>(
    connection: &S,
    op: impl FnOnce(&mut ConnectionDriver<S::Composition>) -> R,
) -> R {
    let _links = crate::protocol::LinkLoan::enter();
    crate::v1::streams::delivery::within(
        crate::v1::streams::delivery::connection_scope::<S::Composition>(),
        || {
            let mut discarded = Discarded::default();
            let out = connection.with(|driver| driver.deferring(&mut discarded, op));
            drop(discarded);
            out
        },
    )
}

/// The future that drives a connection in a wrapper
/// (`SharedConnectionDriver`): what the host spawns. It completes with the
/// [`CloseReason`] when the connection ends, as a [`ConnectionDriver`] does,
/// and is not polled again after that.
///
/// Dropped before the connection ends, the connection ends as when its
/// driver is dropped, or after a panic that unwound through a poll drops the
/// tree and leaves the close reason in the wrapper for the handles to see.
/// The tree is dropped after the connection is let go.
pub struct SharedConnectionDriver<S: SharedConnection> {
    connection: S,
    wakes: Option<DeferredWakes>,
}

impl<S: SharedConnection> SharedConnectionDriver<S> {
    pub(crate) fn connection(&self) -> &S {
        &self.connection
    }

    /// The future that drives `connection`.
    pub const fn new(connection: S) -> Self {
        Self {
            connection,
            wakes: None,
        }
    }
}

/// Nothing of it is pinned structurally.
impl<S: SharedConnection> Unpin for SharedConnectionDriver<S> {}

impl<S: SharedConnection> Future for SharedConnectionDriver<S> {
    type Output = CloseReason<
        CloseCauseOf<
            <S::Composition as ConnectionComposition>::Choices,
            <S::Composition as ConnectionComposition>::Protocol,
        >,
    >;

    /// Polls the connection, which is borrowed while it runs.
    ///
    /// # Panics
    ///
    /// When polled again after it completed, or after the poll that was to
    /// complete it unwound as the tree was dropped. The connection's handles
    /// still give its close reason.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        // Keep the const constructor independent of the wrapper. The first
        // loan only looks up the queue and never receives an executor task.
        let wakes = this.wakes.get_or_insert_with(|| {
            this.connection
                .with(|driver| DeferredWakes(driver.writers.clone()))
        });
        let task = wakes.wrap(cx.waker().clone());
        borrow(&this.connection, |driver| {
            Pin::new(driver).poll(&mut Context::from_waker(&task))
        })
    }
}

impl<S: SharedConnection> Drop for SharedConnectionDriver<S> {
    fn drop(&mut self) {
        borrow(&self.connection, ConnectionDriver::abandon);
    }
}
