//! What the connection handle and the handle of an established layer can
//! do besides their own fields (application-handles «各部分的能力分到三级
//! 句柄»): a trait for each kind of operation, implemented on the handle
//! that provides it, and brought in by the [prelude](crate::prelude).
//!
//! - [`CloseConnection`]: ask for the close and wait for its reason;
//! - [`HandshakeCompleted`]: wait for the handshake's facts and its exporter;
//! - [`TakeEstablishedLayers`]: take the handle of the established layer,
//!   before the handshake completed or once it did;
//! - [`EstablishedLayerEnded`]: wait for the end of an established layer.
//!
//! The first three are implemented on [`ConnectionHandle`]. They, and what
//! an established layer and its streams can do, share the type of the reason
//! the connection closed for ([`ConnectionCloseCause`]), so that a bound on
//! several of them names it once. The futures they give are associated types, named for the
//! method that gives them, as the futures of [`Link`](sakuya_link::Link)
//! are; each borrows the handle and nothing else, and every task that waits
//! gets the same result.

mod waits;

pub use waits::{
    ClosedFuture, EarlyFuture, EndedFuture, EstablishedFuture, ExporterFuture,
    HandshakeCompletedFuture,
};

use alloc::sync::Arc;
use core::future::Future;

use nitori_driver::need::Cap;
use sakuya_stream_v1::connection::{CloseReason, ConnectionClosedError, LayerEnd};

use super::{
    atomic_caps::RecordCloseCap,
    connection::{ConnectionAccess, ConnectionHandle, ExporterOf, HandshakeFactsOf},
    entry::ConnectionLoan,
    established_layer::EstablishedLayerHandle,
};
use crate::{
    connection_driver::ConnectionComposition,
    shared::{ConnectionState, SharedState},
    v1::{ApplicationErrorOf, CloseCauseOf},
};

/// The type of the reason a connection closed for (`ConnectionCloseCause`),
/// which the capabilities of the handles of a connection, of its established
/// layers and of their streams share: a capability whose signatures name
/// that type, as in the error for a layer that ended, has this as a
/// supertrait and declares no such type of its own.
pub trait ConnectionCloseCause {
    /// This endpoint's reason for closing, which the connection's close
    /// reason and the end of its layers carry.
    type CloseCause;
}

/// A borrowed handle is of the same connection.
impl<H: ConnectionCloseCause + ?Sized> ConnectionCloseCause for &H {
    type CloseCause = H::CloseCause;
}

/// A handle borrowed to be changed is of the same connection.
impl<H: ConnectionCloseCause + ?Sized> ConnectionCloseCause for &mut H {
    type CloseCause = H::CloseCause;
}

/// Ask for a connection to close, and wait for the reason it closed for
/// (`CloseConnection`). A protocol that runs on one layer of the connection
/// closes it with
/// [`CloseLayerConnection`](super::established_layer::CloseLayerConnection).
pub trait CloseConnection: ConnectionCloseCause {
    /// What the application gives as the reason to close.
    type ApplicationError;
    /// The future of [`closed`](Self::closed).
    type Closed<'a>: Future<Output = CloseReason<Self::CloseCause>> + 'a
    where
        Self: 'a;

    /// Ask to close the connection with `error`. When the connection's
    /// record of why it closed has no reason yet, the request becomes the
    /// reason at once, and [`closed`] finds it; it does not wait for data to
    /// be sent, and tells nothing of which reason is first: that is
    /// [`closed`]'s. The rest of the close, ending the established layer and
    /// sealing the close packet, goes on in the connection driver's next
    /// poll. A client whose link accepted no datagram of the connection yet
    /// ends it then, with nothing sent. Once the connection ended, nothing
    /// happens.
    ///
    /// [`closed`]: Self::closed
    fn close(&self, error: Self::ApplicationError);

    /// The reason the connection closed for, once it did: the first in its
    /// record, the same for every caller.
    fn closed(&self) -> Self::Closed<'_>;
}

/// Waits for the handshake of a connection to complete
/// (`HandshakeCompleted`): a handle that has this trait can wait for it, not
/// one whose handshake has completed.
pub trait HandshakeCompleted: ConnectionCloseCause {
    /// What the application learns of its handshake.
    type HandshakeFacts;
    /// The exporter of the handshake.
    type HandshakeExporter;
    /// The future of [`handshake_completed`](Self::handshake_completed).
    type HandshakeCompleted<'a>: Future<Output = Result<Self::HandshakeFacts, ConnectionClosedError<Self::CloseCause>>>
        + 'a
    where
        Self: 'a,
        Self::HandshakeFacts: Clone;
    /// The future of [`exporter`](Self::exporter).
    type Exporter<'a>: Future<
            Output = Result<Arc<Self::HandshakeExporter>, ConnectionClosedError<Self::CloseCause>>,
        > + 'a
    where
        Self: 'a;

    /// The facts of the handshake, once it completed; also after the
    /// connection closed.
    ///
    /// # Errors
    ///
    /// [`ConnectionClosedError`] when the connection closed before the
    /// handshake completed.
    fn handshake_completed(&self) -> Self::HandshakeCompleted<'_>
    where
        Self::HandshakeFacts: Clone;

    /// The exporter of the handshake, once it completed: the connection's
    /// own, shared. A clone kept may be used after the connection closed.
    ///
    /// # Errors
    ///
    /// [`ConnectionClosedError`] once the connection closed, before the
    /// handshake completed or after: it lets its exporter go then.
    fn exporter(&self) -> Self::Exporter<'_>;
}

/// Take the handle of the established layer of a connection
/// (`TakeEstablishedLayers`).
pub trait TakeEstablishedLayers: ConnectionCloseCause {
    /// The handle of an established layer.
    type Layer: ConnectionCloseCause<CloseCause = Self::CloseCause>;
    /// The future of [`early`](Self::early).
    type Early<'a>: Future<Output = Result<Option<Self::Layer>, ConnectionClosedError<Self::CloseCause>>>
        + 'a
    where
        Self: 'a;
    /// The future of [`established`](Self::established).
    type Established<'a>: Future<Output = Result<Self::Layer, ConnectionClosedError<Self::CloseCause>>>
        + 'a
    where
        Self: 'a;

    /// The handle of the established layer before the handshake completed,
    /// once it is settled whether there is one: `None` when the connection
    /// never had one, `Some` when it had, also once the handshake completed.
    /// A server has one from its ServerHello written; a client has one from
    /// its ClientHello written when it sends 0-RTT. A client that takes it
    /// asks for 0-RTT (RFC 9001 §5.6): its close before the handshake
    /// completes then goes in a 0-RTT packet too.
    ///
    /// # Errors
    ///
    /// [`ConnectionClosedError`] when the connection closed before it was
    /// settled.
    fn early(&self) -> Self::Early<'_>;

    /// The handle of the established layer once the handshake completed;
    /// also after the connection closed, when the layer's operations report
    /// its end.
    ///
    /// # Errors
    ///
    /// [`ConnectionClosedError`] when the connection closed before the
    /// handshake completed.
    fn established(&self) -> Self::Established<'_>;
}

/// Waits for an established layer to end (`EstablishedLayerEnded`): a handle
/// that has this trait can wait for it, not one whose layer has ended.
///
/// It is not [`LayerEnded`](super::entry::LayerEnded), which is what a loan of
/// a layer gives once the layer has ended.
pub trait EstablishedLayerEnded: ConnectionCloseCause {
    /// The future of [`ended`](Self::ended).
    type Ended<'a>: Future<Output = LayerEnd<Self::CloseCause>> + 'a
    where
        Self: 'a;

    /// How the layer ended, once it did; called again, the same end at
    /// once.
    fn ended(&self) -> Self::Ended<'_>;
}

type ChoicesOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Protocol;

impl<S> ConnectionCloseCause for ConnectionHandle<S>
where
    S: SharedState + ConnectionState,
{
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;
}

impl<S> ConnectionCloseCause for EstablishedLayerHandle<S>
where
    S: SharedState + Clone + ConnectionState,
{
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;
}

impl<S> CloseConnection for ConnectionHandle<S>
where
    S: SharedState + ConnectionState<Composition: ConnectionAccess>,
{
    type ApplicationError = ApplicationErrorOf<ChoicesOf<S>>;
    type Closed<'a>
        = ClosedFuture<'a, S>
    where
        Self: 'a;

    fn close(&self, error: ApplicationErrorOf<ChoicesOf<S>>) {
        self.lend_connection::<Cap<RecordCloseCap<ChoicesOf<S>, ProtocolOf<S>>>, (), _>(|loan| {
            match loan {
                ConnectionLoan::Live(mut closer) => closer.close(error),
                // an ended connection has nothing to close
                ConnectionLoan::Ended(_) => {}
            }
        });
    }

    fn closed(&self) -> Self::Closed<'_> {
        ClosedFuture::new(self)
    }
}

impl<S> HandshakeCompleted for ConnectionHandle<S>
where
    S: SharedState + ConnectionState<Composition: ConnectionAccess>,
{
    type HandshakeFacts = HandshakeFactsOf<ChoicesOf<S>>;
    type HandshakeExporter = ExporterOf<ChoicesOf<S>>;
    type HandshakeCompleted<'a>
        = HandshakeCompletedFuture<'a, S>
    where
        Self: 'a,
        Self::HandshakeFacts: Clone;
    type Exporter<'a>
        = ExporterFuture<'a, S>
    where
        Self: 'a;

    fn handshake_completed(&self) -> Self::HandshakeCompleted<'_>
    where
        Self::HandshakeFacts: Clone,
    {
        HandshakeCompletedFuture::new(self)
    }

    fn exporter(&self) -> Self::Exporter<'_> {
        ExporterFuture::new(self)
    }
}

impl<S> TakeEstablishedLayers for ConnectionHandle<S>
where
    S: SharedState + Clone + ConnectionState<Composition: ConnectionAccess>,
{
    type Layer = EstablishedLayerHandle<S>;
    type Early<'a>
        = EarlyFuture<'a, S>
    where
        Self: 'a;
    type Established<'a>
        = EstablishedFuture<'a, S>
    where
        Self: 'a;

    fn early(&self) -> Self::Early<'_> {
        EarlyFuture::new(self)
    }

    fn established(&self) -> Self::Established<'_> {
        EstablishedFuture::new(self)
    }
}

impl<S> EstablishedLayerEnded for EstablishedLayerHandle<S>
where
    S: SharedState + Clone + ConnectionState<Composition: ConnectionAccess>,
{
    type Ended<'a>
        = EndedFuture<'a, S>
    where
        Self: 'a;

    fn ended(&self) -> Self::Ended<'_> {
        EndedFuture::new(self.reach())
    }
}
