//! The futures of the waits on what the connection handle's state keeps
//! ([`ConnectionHandleState`](super::super::connection::ConnectionHandleState)).
//!
//! Each poll borrows the connection once. A wait that is pending holds the
//! registration of its waker, which is withdrawn as the future is dropped:
//! that takes the lock of the registry only, not the connection.

use alloc::sync::Arc;
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use nitori_driver::nitori_hetero::{list, list_pat};
use sakuya_stream_v1::{
    connection::{CloseReason, ConnectionClosedError, LayerEnd},
    waker_registration::WakerRegistration,
};

use super::{ChoicesOf, ProtocolOf};
use crate::{
    SAKUYA_AUTH,
    shared::{ConnectionState, SharedState},
    v1::{
        CloseCauseOf,
        application_handles::{
            connection::{
                ConnectionAccess, ConnectionHandle, ConnectionHandleRemainsOf,
                ConnectionHandleStateOf, ExporterOf, HandleStateNeeds, HandshakeFactsOf,
            },
            entry::{ConnectionLoan, lend_connection_with_of},
            established_layer::{EstablishedLayerHandle, SharedEstablishedLayer},
        },
    },
};

type CauseOf<S> = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;
type StateOf<S> = ConnectionHandleStateOf<ChoicesOf<S>, ProtocolOf<S>>;
type RemainsOf<S> = ConnectionHandleRemainsOf<ChoicesOf<S>, ProtocolOf<S>>;

/// One wait on the state of the connection handle.
struct StateWait<'a, S> {
    connection: &'a S,
    /// The waker of the last poll, while the wait is pending.
    registration: Option<WakerRegistration>,
}

impl<'a, S> StateWait<'a, S>
where
    S: SharedState + ConnectionState<Composition: ConnectionAccess>,
{
    fn new(connection: &'a S) -> Self {
        Self {
            connection,
            registration: None,
        }
    }

    /// `Ready` with what `live` finds in the state, or, once the tree is
    /// gone, `ended` in what is kept of it. `Pending` registers the waker of
    /// `cx` in the same loan that found nothing.
    fn poll<R>(
        &mut self,
        cx: &Context<'_>,
        live: impl FnOnce(&mut StateOf<S>) -> Option<R>,
        ended: impl FnOnce(&RemainsOf<S>) -> Option<R>,
    ) -> Poll<R> {
        // Both cloning and releasing the executor task can reenter the
        // connection. Only transfer ownership in the loan that needs it.
        let mut task = Some(cx.waker().clone());
        let (found, registration) =
            lend_connection_with_of::<S, HandleStateNeeds<ChoicesOf<S>, ProtocolOf<S>>, _, _>(
                self.connection,
                list![SAKUYA_AUTH],
                SAKUYA_AUTH,
                |loan| match loan {
                    ConnectionLoan::Live(list_pat![state]) => match live(state) {
                        Some(found) => (Some(found), None),
                        None => {
                            let task = task.take().expect("one registration per poll");
                            (None, Some(state.register_waker(task)))
                        }
                    },
                    ConnectionLoan::Ended(connection) => {
                        let found = ended(connection.kept);
                        // invariant: with the reason there, every wait finds
                        // its result
                        debug_assert!(
                            found.is_some(),
                            "a wait finds nothing once the connection ended"
                        );
                        (found, None)
                    }
                },
            );
        // Release the previous registration and any unused task outside
        // the loan, including when the connection has already ended.
        self.registration = registration;
        found.map_or(Poll::Pending, Poll::Ready)
    }

    /// As [`poll`](Self::poll), with `look` for both.
    fn poll_kept<R>(
        &mut self,
        cx: &Context<'_>,
        look: impl Fn(&RemainsOf<S>) -> Option<R>,
    ) -> Poll<R> {
        self.poll(cx, |state| state.kept(&look), &look)
    }
}

/// The future of [`CloseConnection::closed`](super::CloseConnection::closed).
#[must_use = "futures do nothing unless polled"]
pub struct ClosedFuture<'a, S>(StateWait<'a, S>);

impl<'a, S: SharedState + ConnectionState<Composition: ConnectionAccess>> ClosedFuture<'a, S> {
    pub(super) fn new(handle: &'a ConnectionHandle<S>) -> Self {
        Self(StateWait::new(&handle.connection))
    }
}

impl<S: SharedState + ConnectionState<Composition: ConnectionAccess>> Future
    for ClosedFuture<'_, S>
{
    type Output = CloseReason<CauseOf<S>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().0.poll_kept(cx, |kept| kept.closed())
    }
}

/// The future of
/// [`HandshakeCompleted::handshake_completed`](super::HandshakeCompleted::handshake_completed).
#[must_use = "futures do nothing unless polled"]
pub struct HandshakeCompletedFuture<'a, S>(StateWait<'a, S>);

impl<'a, S: SharedState + ConnectionState<Composition: ConnectionAccess>>
    HandshakeCompletedFuture<'a, S>
{
    pub(super) fn new(handle: &'a ConnectionHandle<S>) -> Self {
        Self(StateWait::new(&handle.connection))
    }
}

impl<S> Future for HandshakeCompletedFuture<'_, S>
where
    S: SharedState + ConnectionState<Composition: ConnectionAccess>,
    HandshakeFactsOf<ChoicesOf<S>>: Clone,
{
    type Output = Result<HandshakeFactsOf<ChoicesOf<S>>, ConnectionClosedError<CauseOf<S>>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut()
            .0
            .poll_kept(cx, |kept| kept.handshake_completed())
    }
}

/// The future of [`HandshakeCompleted::exporter`](super::HandshakeCompleted::exporter).
#[must_use = "futures do nothing unless polled"]
pub struct ExporterFuture<'a, S>(StateWait<'a, S>);

impl<'a, S: SharedState + ConnectionState<Composition: ConnectionAccess>> ExporterFuture<'a, S> {
    pub(super) fn new(handle: &'a ConnectionHandle<S>) -> Self {
        Self(StateWait::new(&handle.connection))
    }
}

impl<S: SharedState + ConnectionState<Composition: ConnectionAccess>> Future
    for ExporterFuture<'_, S>
{
    type Output = Result<Arc<ExporterOf<ChoicesOf<S>>>, ConnectionClosedError<CauseOf<S>>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut()
            .0
            .poll(cx, |state| state.exporter(), |kept| kept.closed_error())
    }
}

/// The future of
/// [`TakeEstablishedLayers::early`](super::TakeEstablishedLayers::early).
#[must_use = "futures do nothing unless polled"]
pub struct EarlyFuture<'a, S> {
    handle: &'a ConnectionHandle<S>,
    wait: StateWait<'a, S>,
}

impl<'a, S: SharedState + Clone + ConnectionState<Composition: ConnectionAccess>>
    EarlyFuture<'a, S>
{
    pub(super) fn new(handle: &'a ConnectionHandle<S>) -> Self {
        Self {
            handle,
            wait: StateWait::new(&handle.connection),
        }
    }
}

impl<S: SharedState + Clone + ConnectionState<Composition: ConnectionAccess>> Future
    for EarlyFuture<'_, S>
{
    type Output = Result<Option<EstablishedLayerHandle<S>>, ConnectionClosedError<CauseOf<S>>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.wait
            .poll(cx, |state| state.take_early(), |kept| kept.early())
            .map_ok(|early| early.map(|given| this.handle.layer(given)))
    }
}

/// The future of
/// [`TakeEstablishedLayers::established`](super::TakeEstablishedLayers::established).
#[must_use = "futures do nothing unless polled"]
pub struct EstablishedFuture<'a, S> {
    handle: &'a ConnectionHandle<S>,
    wait: StateWait<'a, S>,
}

impl<'a, S: SharedState + Clone + ConnectionState<Composition: ConnectionAccess>>
    EstablishedFuture<'a, S>
{
    pub(super) fn new(handle: &'a ConnectionHandle<S>) -> Self {
        Self {
            handle,
            wait: StateWait::new(&handle.connection),
        }
    }
}

impl<S: SharedState + Clone + ConnectionState<Composition: ConnectionAccess>> Future
    for EstablishedFuture<'_, S>
{
    type Output = Result<EstablishedLayerHandle<S>, ConnectionClosedError<CauseOf<S>>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.wait
            .poll_kept(cx, |kept| kept.established())
            .map_ok(|given| this.handle.layer(given))
    }
}

/// The future of [`EstablishedLayerEnded::ended`](super::EstablishedLayerEnded::ended).
#[must_use = "futures do nothing unless polled"]
pub struct EndedFuture<'a, S> {
    layer: &'a SharedEstablishedLayer<S>,
    wait: StateWait<'a, S>,
}

impl<'a, S: SharedState + Clone + ConnectionState<Composition: ConnectionAccess>>
    EndedFuture<'a, S>
{
    pub(super) fn new(layer: &'a SharedEstablishedLayer<S>) -> Self {
        Self {
            layer,
            wait: StateWait::new(&layer.connection),
        }
    }
}

impl<S: SharedState + Clone + ConnectionState<Composition: ConnectionAccess>> Future
    for EndedFuture<'_, S>
{
    type Output = LayerEnd<CauseOf<S>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let id = this.layer.id;
        this.wait.poll_kept(cx, |kept| kept.layer_end(id))
    }
}
