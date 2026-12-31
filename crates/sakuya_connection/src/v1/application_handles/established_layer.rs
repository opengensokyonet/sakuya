//! The handle of an established layer ([`EstablishedLayerHandle`]) and
//! what it can do with the streams of its layer ([`OpenStreams`],
//! [`AcceptStreams`]) and with the connection ([`CloseLayerConnection`]).
//!
//! A handle is tied to one established layer: it ends with that layer, and
//! so do the streams opened or accepted through it. It keeps what it reads
//! of the layer, its application protocol and on a server the selected
//! target, also after the layer ended. It holds the connection in its
//! wrapper and the layer's identity; each operation borrows the connection
//! once and is lent the established layer while it is the handle's own.
//! Opening and accepting are capabilities version 1 gives the handle, a
//! trait each, for every stream set; the set says what the writers and the
//! readers are. Their futures borrow nothing.

use alloc::sync::Arc;
use core::{fmt, future::Future};

use bytes::Bytes;
use kasen_handshake::{extension::alpn::ProtocolName, role, server::targets::SelectedTarget};
use nitori_driver::need::Cap;
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd, LayerEndedError};
use snafu::Snafu;

use super::{
    atomic_caps::RecordCloseCap,
    capabilities::ConnectionCloseCause,
    connection::{ConnectionAccess, LayerId, LayerSelectionOf},
    entry::{ConnectionLoan, lend_connection_of},
    stream::{StreamSendOptions, StreamWriter},
};
use crate::{
    connection_driver::ConnectionComposition,
    shared::{ConnectionState, SharedState},
    v1::{ApplicationErrorOf, V1Choices, common_choices::CommonSide},
};

/// The handle of an established layer in the application's hands
/// (`EstablishedLayerHandle`).
///
/// `S` is the connection in the wrapper the host chose ([`SharedState`]);
/// the composition's choices give what the layer runs with of the handshake's
/// selection. A clone is the same handle.
pub struct EstablishedLayerHandle<S: SharedState + Clone + ConnectionState> {
    layer: SharedEstablishedLayer<S>,
    selection: Arc<LayerSelectionOf<<S::Composition as ConnectionComposition>::Choices>>,
}

impl<S: SharedState + Clone + ConnectionState> EstablishedLayerHandle<S> {
    /// The handle of the layer `id` of `connection`, which runs with
    /// `selection`.
    pub(crate) fn new(
        connection: S,
        id: LayerId,
        selection: Arc<LayerSelectionOf<<S::Composition as ConnectionComposition>::Choices>>,
    ) -> Self {
        Self {
            layer: SharedEstablishedLayer { connection, id },
            selection,
        }
    }
}

/// One established layer of a connection, reached through the shared
/// connection (`SharedEstablishedLayer`): the connection in the wrapper the
/// host chose, and the layer's identity among the layers of that
/// connection.
///
/// The two are made together, as the connection gives the layer's handle,
/// and cannot be taken apart and paired anew, so a lend of the layer names
/// a layer of the connection it borrows. A capability through the shared
/// connection holds one; a clone is the same layer.
#[derive(Clone)]
pub struct SharedEstablishedLayer<S> {
    pub(super) connection: S,
    pub(super) id: LayerId,
}

impl<S> SharedEstablishedLayer<S> {
    /// The layer's identity among the layers of its connection.
    pub fn id(&self) -> LayerId {
        self.id
    }
}

/// It shows which layer it is, not the connection.
impl<S> fmt::Debug for SharedEstablishedLayer<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedEstablishedLayer")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl<S: SharedState + Clone + ConnectionState> EstablishedLayerHandle<S> {
    /// The layer reached through the shared connection: the connection in
    /// its wrapper and the layer's identity.
    pub fn reach(&self) -> &SharedEstablishedLayer<S> {
        &self.layer
    }
}

/// The end of a layer whose end is not kept.
pub(crate) fn unknown_end<C>() -> LayerEnd<C> {
    // invariant: a layer is reached only with the connection that built it
    // (`SharedEstablishedLayer` pairs the two as the handle is given), and a
    // layer that is no longer the connection's has its end kept, as has
    // every layer once the connection ended
    debug_assert!(false, "a layer that is gone has no end kept");
    LayerEnd::ConnectionClosed(CloseReason::Aborted(AbortCause::DriverDropped))
}

impl<S: SharedState + Clone + ConnectionState> EstablishedLayerHandle<S>
where
    LayerSelectionOf<<S::Composition as ConnectionComposition>::Choices>: LayerSelection,
{
    /// The application protocol the layer uses, also after it ended.
    pub fn application_protocol(&self) -> Option<&ProtocolName<Bytes>> {
        self.selection.application_protocol()
    }
}

/// A server's layer runs with the target and application protocol its
/// handshake selected, from its ServerHello on.
impl<S, X> EstablishedLayerHandle<S>
where
    S: SharedState + Clone + ConnectionState,
    <S::Composition as ConnectionComposition>::Choices:
        V1Choices<Side: CommonSide<LayerSelection = SelectedTarget<X>>>,
{
    /// The target the layer serves and its application protocol, also
    /// after it ended.
    ///
    /// A client's layer has no selected target, so calling `selected` on a
    /// client handle fails to compile:
    ///
    /// ```compile_fail,E0599
    /// use bytes::Bytes;
    /// use kasen_handshake::extension::alpn::ProtocolName;
    /// use sakuya_connection::{
    ///     connection_driver::ConnectionComposition,
    ///     shared::{ConnectionState, SharedState},
    ///     v1::{
    ///         application_handles::established_layer::EstablishedLayerHandle,
    ///         common_choices::{CommonSide, V1Choices},
    ///     },
    /// };
    ///
    /// fn call_selected<S>(layer: &EstablishedLayerHandle<S>)
    /// where
    ///     S: SharedState + Clone + ConnectionState,
    ///     <S::Composition as ConnectionComposition>::Choices:
    ///         V1Choices<Side: CommonSide<LayerSelection = Option<ProtocolName<Bytes>>>>,
    /// {
    ///     let _ = layer.selected();
    /// }
    /// ```
    pub fn selected(&self) -> &SelectedTarget<X> {
        &self.selection
    }
}

/// A clone is the same handle.
impl<S: SharedState + Clone + ConnectionState> Clone for EstablishedLayerHandle<S> {
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
            selection: Arc::clone(&self.selection),
        }
    }
}

impl<S: SharedState + Clone + ConnectionState> fmt::Debug for EstablishedLayerHandle<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EstablishedLayerHandle")
            .field("id", &self.layer.id)
            .finish_non_exhaustive()
    }
}

/// What a layer runs with of the handshake's selection (`LayerSelection`),
/// and so which side the layer is of: `Role` is
/// [`role::Client`] or [`role::Server`]. The handle's capabilities give
/// what they make the side, as a stream reader that tells a server
/// whether the stream had data in 0-RTT packets.
pub trait LayerSelection {
    /// The side's role.
    type Role: role::HandshakeRole;

    /// The application protocol the layer uses.
    fn application_protocol(&self) -> Option<&ProtocolName<Bytes>>;
}

/// A client's layer runs with the application protocol alone.
impl LayerSelection for Option<ProtocolName<Bytes>> {
    type Role = role::Client;

    fn application_protocol(&self) -> Option<&ProtocolName<Bytes>> {
        self.as_ref()
    }
}

/// A server's layer runs with the selected target.
impl<T> LayerSelection for SelectedTarget<T> {
    type Role = role::Server;

    fn application_protocol(&self) -> Option<&ProtocolName<Bytes>> {
        self.application_protocol.as_ref()
    }
}

// ---- closing the connection ----

/// Closing the connection for one of its established layers
/// (`CloseLayerConnection`).
///
/// A connection can go on without a layer: a client whose 0-RTT the server
/// rejected gets a new layer. A protocol that runs on a layer closes the
/// connection through that layer's handle, so that one still busy with the
/// layer that ended does not close the connection for the protocol that runs
/// on the new one. [`CloseConnection`](super::capabilities::CloseConnection)
/// closes it whatever layer it has.
pub trait CloseLayerConnection {
    /// What the application gives as the reason to close.
    type ApplicationError;

    /// Asks to close the whole connection with `error`, as
    /// [`CloseConnection::close`](super::capabilities::CloseConnection::close)
    /// does, unless the layer ended: then nothing happens. The layer is looked
    /// at and the close asked for in one borrow of the connection.
    fn close_connection(&self, error: Self::ApplicationError);
}

type ChoicesOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Protocol;

impl<S> CloseLayerConnection for EstablishedLayerHandle<S>
where
    S: SharedState + Clone + ConnectionState<Composition: ConnectionAccess>,
{
    type ApplicationError = ApplicationErrorOf<ChoicesOf<S>>;

    fn close_connection(&self, error: ApplicationErrorOf<ChoicesOf<S>>) {
        let SharedEstablishedLayer { connection, id } = &self.layer;
        lend_connection_of::<S, Cap<RecordCloseCap<ChoicesOf<S>, ProtocolOf<S>>>, (), _>(
            connection,
            |loan| match loan {
                ConnectionLoan::Live(mut closer) => closer.close_from_layer(*id, error),
                // an ended connection has nothing to close
                ConnectionLoan::Ended(_) => {}
            },
        );
    }
}

// ---- the capabilities of streams ----

/// Opening this side's streams on a layer (`OpenStreams`): what version 1
/// gives the handle of an established layer, whatever its stream set, which
/// says what the writer and the reader of a stream are
/// ([`ApplicationStreams`](super::stream_layer::ApplicationStreams)).
///
/// The futures borrow nothing, so they may be stored or given to another
/// task: several tasks may open streams at once. Dropping one that waits
/// borrows the connection, to withdraw the wait, so it is not dropped while
/// the connection is borrowed ([`LayerCall`](super::layer_call::LayerCall)).
/// A stream writer comes with the default parameters, to any active link path;
/// the application changes them on the writer.
///
/// Tasks that wait for the limit are woken in the order they began to wait,
/// one for each stream the peer newly allows. Nobody holds the place of one
/// that was woken: until it is polled, a try to open, or the first poll of
/// another open, may take its stream. It then waits again, behind the others.
pub trait OpenStreams: ConnectionCloseCause {
    /// The share of a stream's sending part, which its writer holds.
    type SendStream: StreamSendOptions
        + super::stream::LocalSend
        + super::stream::CloseStream<CloseCause = Self::CloseCause>;
    /// The reader of a stream, which holds its receiving part.
    type ReceiveStream: super::stream::ReadProgress
        + super::stream::PeerReceive<CloseCause = Self::CloseCause>;
    /// The future of [`open_bi`](Self::open_bi).
    #[allow(clippy::type_complexity)] // a writer and a reader
    type OpenBi: Future<
            Output = Result<
                (StreamWriter<Self::SendStream>, Self::ReceiveStream),
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;
    /// The future of [`open_uni`](Self::open_uni).
    type OpenUni: Future<Output = Result<StreamWriter<Self::SendStream>, LayerEndedError<Self::CloseCause>>>
        + 'static;

    /// Opens a bidirectional stream, waiting while the peer's limit on this
    /// side's streams allows none (the peer's MAX_STREAMS raises it).
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended.
    fn open_bi(&self) -> Self::OpenBi;

    /// Opens a unidirectional stream, waiting as
    /// [`open_bi`](Self::open_bi) does.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended.
    fn open_uni(&self) -> Self::OpenUni;

    /// Opens a bidirectional stream at once, or fails when the peer's limit
    /// allows none; the peer is then told this side is blocked
    /// (STREAMS_BLOCKED, RFC 9000 §4.6).
    ///
    /// # Errors
    ///
    /// [`TryOpenStreamError::AtLimit`] at the limit,
    /// [`TryOpenStreamError::LayerEnded`] once the layer ended.
    #[allow(clippy::type_complexity)] // a writer and a reader
    fn try_open_bi(
        &self,
    ) -> Result<
        (StreamWriter<Self::SendStream>, Self::ReceiveStream),
        TryOpenStreamError<Self::CloseCause>,
    >;

    /// Opens a unidirectional stream at once, as
    /// [`try_open_bi`](Self::try_open_bi) does.
    ///
    /// # Errors
    ///
    /// As [`try_open_bi`](Self::try_open_bi).
    fn try_open_uni(
        &self,
    ) -> Result<StreamWriter<Self::SendStream>, TryOpenStreamError<Self::CloseCause>>;
}

/// Accepting the streams the peer opens on a layer (`AcceptStreams`), as
/// [`OpenStreams`] opens this side's.
///
/// Streams of a type are accepted in the order of their IDs, which is the
/// order they open in: one that opened with a higher one (RFC 9000 §3.2) is
/// accepted before its own first frame arrives. Several tasks may wait at
/// once: they are woken in the order they began to wait, one task for each
/// stream that opens. One that finds its stream taken by another try waits
/// again, behind the others, and a wait dropped leaves nothing behind.
pub trait AcceptStreams: ConnectionCloseCause {
    /// The share of a stream's sending part, which its writer holds.
    type SendStream: StreamSendOptions
        + super::stream::LocalSend
        + super::stream::CloseStream<CloseCause = Self::CloseCause>;
    /// The reader of a stream, which holds its receiving part.
    type ReceiveStream: super::stream::ReadProgress
        + super::stream::PeerReceive<CloseCause = Self::CloseCause>;
    /// The future of [`accept_bi`](Self::accept_bi).
    #[allow(clippy::type_complexity)] // a writer and a reader
    type AcceptBi: Future<
            Output = Result<
                (StreamWriter<Self::SendStream>, Self::ReceiveStream),
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;
    /// The future of [`accept_uni`](Self::accept_uni).
    type AcceptUni: Future<Output = Result<Self::ReceiveStream, LayerEndedError<Self::CloseCause>>>
        + 'static;

    /// The next bidirectional stream the peer opened.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended.
    fn accept_bi(&self) -> Self::AcceptBi;

    /// The next unidirectional stream the peer opened.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended.
    fn accept_uni(&self) -> Self::AcceptUni;
}

/// [`OpenStreams::try_open_bi`] and [`OpenStreams::try_open_uni`] opened no
/// stream; `C` is this endpoint's reason for closing.
#[derive(Debug, Snafu)]
pub enum TryOpenStreamError<C> {
    /// The peer's limit on this side's streams of the type allows no more.
    #[snafu(display("the peer's limit on streams is reached"))]
    AtLimit,
    /// The layer ended.
    #[snafu(transparent)]
    LayerEnded {
        /// How it ended.
        source: LayerEndedError<C>,
    },
}

/// Observe local stream creation credit without taking a stream number
/// or sending STREAMS_BLOCKED. A positive answer reserves nothing.
pub trait StreamCredit: ConnectionCloseCause {
    /// A cancellable wait for a fresh observation of available credit.
    type WaitForCredit: Future<Output = Result<(), LayerEndedError<Self::CloseCause>>> + 'static;
    /// Whether a stream number is available now.
    fn can_open(
        &self,
        direction: sakuya_wire_v1::stream_id::Directionality,
    ) -> Result<bool, LayerEndedError<Self::CloseCause>>;
    /// Wait for credit, rechecking after every wake. Dropping withdraws only this wait.
    fn wait_for_credit(
        &self,
        direction: sakuya_wire_v1::stream_id::Directionality,
    ) -> Self::WaitForCredit;
}
/// The stream count advertised by this endpoint to the peer.
pub trait PeerStreamLimit: ConnectionCloseCause {
    /// The upper bound for the number of streams initiated by the peer.
    fn peer_limit(
        &self,
        direction: sakuya_wire_v1::stream_id::Directionality,
    ) -> Result<sakuya_wire_v1::stream_count::StreamCount, LayerEndedError<Self::CloseCause>>;
}
