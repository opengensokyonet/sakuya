//! The connection handle ([`ConnectionHandle`]), the state of the
//! connection node it reads ([`ConnectionHandleState`]), what the state
//! keeps once the connection ended ([`ConnectionHandleRemains`]), and the
//! results of the handshake it gives ([`ClientHandshakeFacts`],
//! [`ServerHandshakeFacts`]).
//!
//! The state is a data component of the connection node. It is written by
//! what happens in the connection:
//!
//! - the record of why the connection closed: once written, the state
//!   keeps its reason, lets the exporter go, and every wait that has not
//!   ended ends with it;
//! - the handshake: a client's ClientHello written settles whether
//!   it has a layer before the handshake completes, which it has when it
//!   sends 0-RTT, with the application protocol of the ticket; a server's
//!   ServerHello written keeps the selected target for the layer; the
//!   handshake completed keeps the facts and the exporter;
//! - the stream set of the established layer: built, it has the state give
//!   the layer its identity, which is the layer the connection has now;
//!   ended, it has the layer's end kept. The state gives the layer's handle
//!   once the layer was built and the handshake's selection came, in
//!   whichever order.
//!
//! The connection handle holds the connection in its wrapper
//! ([`SharedState`]) and nothing else: each of its operations borrows
//! the connection once through the connection's entry
//! ([`lend_connection`](ConnectionHandle::lend_connection)) and is lent the
//! state at the connection node. A wait reads the state and registers its
//! waker there until the state changes; the wait holds the registration, so
//! one that is dropped takes its waker along without borrowing the
//! connection. What stays once the connection ended
//! ([`ConnectionHandleRemains`]) is kept outside the tree from the start. It
//! is settled where the connection's driver gives its tree up, so whoever
//! enters while the tree is being dropped reads the end that stays, and the
//! entry lends it in the state's place.
//!
//! What a wait gives depends on what happened, not on when it is called
//! (application-handles «连接先结束时各个等待的结果»): a handshake that
//! completed gives `Ok` also once the connection closed, and so does the
//! established layer's handle, whose operations then report the end.
//!
//! The state is made together with the record, and takes the record's
//! reason also when the connection node ends: a connection that ends at
//! once where its reason is written ends before the state reads the record
//! again. When the connection's future is dropped, the state takes the
//! reason the record has then, [`CloseReason::Aborted`] unless one was
//! written before; after a panic, which runs no end action, it also ends
//! the layer the connection has. The stream set and the datagram queues
//! hear of the panic themselves, in their own layer
//! ([`StreamSet::driver_panicked`](crate::v1::streams::StreamSet::driver_panicked)).

pub(in crate::v1) mod driver;
pub(in crate::v1) mod established_driver;
#[doc(hidden)]
pub use driver::{
    RetainHandleNeeds, RetainedHandleState, RetainedHandleStateOf, RetainedLayerOf,
    retain_handle_records,
};

use crate::v1::common_choices::CommonSide;
use alloc::{sync::Arc, vec::Vec};
use core::{fmt, task::Waker};

use bytes::Bytes;
use kasen_handshake::{
    client::{checks::encrypted_extensions::EarlyDataOutcome, handshake::ServerIdentity},
    extension::alpn::ProtocolName,
    server::targets::SelectedTarget,
};

use sakuya_stream_v1::{
    connection::{AbortCause, CloseReason, ConnectionClosedError, LayerEnd},
    waker_registration::{WakerRegistration, WakerRegistry},
};

use nitori_driver::{
    driver::{ExternalAuthority, Lend},
    need::{Cap, Mut, WakerOf, Wakes},
};

use super::atomic_caps::RecordCloseCap;
use super::established_layer::EstablishedLayerHandle;
use crate::SakuyaAuth;
use crate::connection_driver::ConnectionComposition;
use crate::kind;
use crate::v1::{
    close::{CloseReasonRecord, RetainedCloseReason},
    close_request::ApplicationCloseRequest,
};
use crate::{
    shared::{ConnectionState, SharedState},
    v1::{CloseCauseOf, V1Choices},
};

#[cfg(test)]
mod tests;

/// What a client knows of its handshake once it completed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHandshakeFacts {
    /// Who the server is.
    pub identity: ServerIdentity,
    /// The application protocol the server selected.
    pub application_protocol: Option<ProtocolName<Bytes>>,
    /// What became of 0-RTT.
    pub early_data: EarlyDataOutcome,
}

/// What a server knows of its handshake once it completed; `T` is the type
/// of the selected target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHandshakeFacts<T> {
    /// The selected target and application protocol.
    pub selected: SelectedTarget<T>,
    /// Whether the client authenticated with the PSK of a ticket.
    pub resumed: bool,
}

/// The identity of an established layer among the layers of one
/// connection (`LayerId`): the layers are counted as they are built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerId(u64);

/// What the state keeps of one established layer whose handle it gave.
struct LayerRecord<A, C> {
    id: LayerId,
    /// What the layer runs with of the handshake's selection.
    selection: Arc<A>,
    /// How the layer ended, once it did.
    end: Option<LayerEnd<C>>,
}

/// Whether the connection had an established layer before its handshake
/// completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EarlyLayer {
    /// Not settled yet.
    Undecided,
    /// It had none.
    Absent,
    /// It had this one.
    Present(LayerId),
}

/// What the connection handle's state keeps after the connection ended
/// (`ConnectionHandleRemains`): the reason it closed for, the facts of
/// the handshake when it completed, whether it had a layer before the
/// handshake completed, and the identity, selection and end of each layer
/// whose handle was given. Version 1's part of what the parts keep after
/// the end.
///
/// `C` is this endpoint's reason for closing, `F` the facts of the side's
/// handshake, `A` what a layer runs with of the handshake's selection. The
/// live state answers the waits from the same records.
pub struct ConnectionHandleRemains<C, F, A> {
    /// The first reason in the record of why the connection closed, shared
    /// with that record: written before the state hears of it. Without one,
    /// the reason the connection ended with, for the tree's components to
    /// read as they end after it.
    first_close: Arc<RetainedCloseReason<C>>,
    pub(crate) writers: crate::shared::writer_wakes::Queue,
    /// The reason the connection closed for, once the record has one.
    closed: Option<CloseReason<C>>,
    /// The facts of the handshake, once it completed.
    facts: Option<F>,
    early: EarlyLayer,
    /// The latest layer whose handle was given.
    layer: Option<LayerId>,
    layers: Vec<LayerRecord<A, C>>,
    /// Whether the connection ended: nothing changes what is kept any more.
    ended: bool,
}

impl<C, F, A> ExternalAuthority for ConnectionHandleRemains<C, F, A> {
    type Authority = SakuyaAuth;
}

/// Nothing happened yet.
impl<C, F, A> Default for ConnectionHandleRemains<C, F, A> {
    fn default() -> Self {
        Self {
            first_close: Arc::new(RetainedCloseReason::new()),
            writers: Default::default(),
            closed: None,
            facts: None,
            early: EarlyLayer::Undecided,
            layer: None,
            layers: Vec::new(),
            ended: false,
        }
    }
}

/// It shows how far the connection got, not what it holds.
impl<C, F, A> fmt::Debug for ConnectionHandleRemains<C, F, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionHandleRemains")
            .field("handshake_completed", &self.facts.is_some())
            .field("layers", &self.layers.len())
            .field("closed", &self.closed.is_some())
            .finish()
    }
}

/// The result of a wait on the handshake or on a layer's handle, or `None`
/// while it waits.
type Waited<R, C> = Option<Result<R, ConnectionClosedError<C>>>;

impl<C, F, A> ConnectionHandleRemains<C, F, A> {
    /// The record of the layer `id`.
    fn record(&self, id: LayerId) -> Option<&LayerRecord<A, C>> {
        self.layers.iter().find(|record| record.id == id)
    }

    /// The layer `id` with its selection.
    fn given(&self, id: LayerId) -> Option<(LayerId, Arc<A>)> {
        self.record(id)
            .map(|record| (id, Arc::clone(&record.selection)))
    }

    /// The connection closed: `Err` with the reason.
    pub(super) fn closed_error<R>(&self) -> Waited<R, C> {
        self.closed
            .as_ref()
            .map(|reason| Err(ConnectionClosedError::new(reason.clone())))
    }

    pub(super) fn closed(&self) -> Option<CloseReason<C>> {
        self.closed.clone()
    }

    pub(super) fn handshake_completed(&self) -> Waited<F, C>
    where
        F: Clone,
    {
        match &self.facts {
            Some(facts) => Some(Ok(facts.clone())),
            None => self.closed_error(),
        }
    }

    pub(super) fn early(&self) -> Waited<Option<(LayerId, Arc<A>)>, C> {
        match self.early {
            EarlyLayer::Present(id) => self.given(id).map(|given| Ok(Some(given))),
            EarlyLayer::Absent => Some(Ok(None)),
            EarlyLayer::Undecided => self.closed_error(),
        }
    }

    pub(super) fn established(&self) -> Waited<(LayerId, Arc<A>), C> {
        match (&self.facts, self.layer) {
            (Some(_), Some(id)) => self.given(id).map(Ok),
            // a handshake that completed without its layer, or did not
            // complete, before the connection closed
            _ => self.closed_error(),
        }
    }

    /// How the layer `id` ended, once it did.
    pub fn layer_end(&self, id: LayerId) -> Option<LayerEnd<C>> {
        self.record(id)?.end.clone()
    }

    /// The first reason the connection closed for, also while the state has
    /// not heard of it.
    pub(crate) fn first_reason(&self) -> Option<CloseReason<C>> {
        self.first_close.reason().or_else(|| self.closed.clone())
    }

    /// The connection ended: the reason is the first one recorded, or
    /// `Aborted` for `cause` when none was, and every layer that did not
    /// end ended with it. Later ends change nothing.
    pub(crate) fn end(&mut self, cause: AbortCause) {
        if self.ended {
            return;
        }
        let reason = self.first_reason().unwrap_or(CloseReason::Aborted(cause));
        for record in &mut self.layers {
            record
                .end
                .get_or_insert_with(|| LayerEnd::ConnectionClosed(reason.clone()));
        }
        self.first_close.keep(&reason);
        self.closed = Some(reason);
        self.ended = true;
    }
}

/// The state of the connection node that the connection handle reads
/// (`ConnectionHandleState`); see the [module documentation](self).
///
/// `C` is this endpoint's reason for closing, `F` the facts of the side's
/// handshake, `X` its exporter, `A` what an established layer runs with of
/// the handshake's selection. Every wait registers its waker here, and every
/// change wakes them all.
pub struct ConnectionHandleState<C, F, X, A> {
    /// What is kept after the connection ended, outside the tree from the
    /// start.
    kept: RetainedHandleState<C, F, A>,
    /// The exporter, from the handshake's completion until the connection
    /// closes.
    exporter: Option<Arc<X>>,
    /// What the handshake selected the next layer to run with, once it
    /// did.
    selection: Option<A>,
    /// The layer built whose handle waits for its selection.
    built: Option<LayerId>,
    /// The layer the connection has now.
    current: Option<LayerId>,
    /// How many layers were built.
    layers_built: u64,
    /// Whether the application took the handle of the layer before the
    /// handshake completed: a client's application asks for 0-RTT so
    /// (RFC 9001 §5.6).
    early_taken: bool,
    wakers: std::sync::OnceLock<WakerRegistry>,
}

impl<C, F, X, A> ExternalAuthority for ConnectionHandleState<C, F, X, A> {
    type Authority = SakuyaAuth;
}

impl<C, F, X, A> ConnectionHandleState<C, F, X, A> {
    /// The state of a connection where nothing has happened yet.
    pub fn new() -> Self {
        Self {
            kept: RetainedHandleState::new(),
            exporter: None,
            selection: None,
            built: None,
            current: None,
            layers_built: 0,
            early_taken: false,
            wakers: std::sync::OnceLock::new(),
        }
    }

    /// Notification queue shared by the driver, application loans and
    /// extension components of this connection. See [`crate::shared::DeferredWakes`]
    /// for participating borrows and cancellation. Obtaining this value
    /// alone does not establish a protected borrow.
    pub fn deferred_wakes(&self) -> crate::shared::DeferredWakes {
        crate::shared::DeferredWakes(self.kept.writers())
    }

    /// Whether the application took the handle of the layer before the
    /// handshake completed.
    pub(crate) fn early_taken(&self) -> bool {
        self.early_taken
    }

    /// Mark the layer taken in the same loan that finds it: a close can
    /// seal its packet as soon as the loan ends.
    pub(super) fn take_early(&mut self) -> Waited<Option<(LayerId, Arc<A>)>, C> {
        let early = self.kept(ConnectionHandleRemains::early);
        if matches!(early, Some(Ok(Some(_)))) {
            self.early_taken = true;
        }
        early
    }

    /// The exporter once the handshake completed, until the connection
    /// closes.
    pub(super) fn exporter(&self) -> Waited<Arc<X>, C> {
        match &self.exporter {
            Some(exporter) => Some(Ok(Arc::clone(exporter))),
            // not there yet, or let go because the connection closed
            None => self.kept(ConnectionHandleRemains::closed_error),
        }
    }

    /// Change the state with `change`, and wake every waiter.
    fn change(&mut self, change: impl FnOnce(&mut Self)) {
        change(self);
        self.notify_waiters();
    }

    // Detach this generation now. A wait registered before delivery but
    // after this change belongs to the next generation.
    fn notify_waiters(&mut self) {
        if let Some(batch) = self.wakers.take() {
            self.deferred_wakes().broadcast(batch);
        }
    }

    test_util_pub! {
        /// Keep `waker` until the state changes or the registration is
        /// dropped. Clone the executor task before borrowing the connection.
        pub fn register_waker(&self, waker: Waker) -> WakerRegistration {
            // Withdrawal may itself run inside a connection loan.
            let registry = self.wakers.get_or_init(WakerRegistry::default);
            self.deferred_wakes().register(registry, waker)
        }
    }

    /// Read what is kept after the connection ended, as it is now.
    pub(crate) fn kept<R>(&self, read: impl FnOnce(&ConnectionHandleRemains<C, F, A>) -> R) -> R {
        self.kept.read(read)
    }

    /// The state goes with its tree: what is kept ends, for `cause` unless
    /// a reason was recorded, and every wait wakes.
    fn end(&mut self, cause: AbortCause) {
        self.kept.end(cause);
        self.exporter = None;
        self.notify_waiters();
    }

    /// Whether `id` is the layer the connection has now.
    pub(crate) fn is_current(&self, id: LayerId) -> bool {
        self.current == Some(id)
    }

    /// The layer built last: the one the connection has, or, once it ended,
    /// the one that ended last. Read by a part of the established layer as
    /// the layer ends, whatever the order of the parts' end actions.
    pub fn latest_layer(&self) -> Option<LayerId> {
        self.layers_built.checked_sub(1).map(LayerId)
    }

    /// The identity of the established layer being built, read by a part
    /// of it as it is built, whatever the order of the parts'
    /// constructors: version 1's marks the layer built, and the parts
    /// listed before version 1 build before it.
    #[doc(hidden)]
    pub fn building_layer(&self) -> LayerId {
        // invariant: a layer is built only where the connection has no
        // current layer: the first one, and one that replaces a layer
        // whose 0-RTT was rejected, which ends first and is told
        // `ZeroRttRejected` (`Edit::replace` ends the old child before it
        // adds the new one), which ends it here; so the connection has a
        // current layer while one is built only once version 1's
        // constructor ran for it
        self.current.unwrap_or(LayerId(self.layers_built))
    }

    /// Give the layer built once its selection came.
    fn give_when_complete(&mut self) {
        if self.built.is_none() || self.selection.is_none() {
            return;
        }
        let (Some(id), Some(selection)) = (self.built.take(), self.selection.take()) else {
            return;
        };
        self.kept.change(|kept| {
            kept.layers.push(LayerRecord {
                id,
                selection: Arc::new(selection),
                end: None,
            });
            // the layer before the handshake completed when it has not
            if kept.early == EarlyLayer::Undecided {
                kept.early = match kept.facts {
                    None => EarlyLayer::Present(id),
                    Some(_) => EarlyLayer::Absent,
                };
            }
            kept.layer = Some(id);
        });
    }

    // ---- what the connection writes ----

    /// The connection closed for `reason`, the first one in its record: the
    /// state lets its exporter go. Only the first reason is kept.
    pub(crate) fn connection_closed(&mut self, reason: CloseReason<C>) {
        self.change(|state| {
            state.kept.change(|kept| {
                kept.closed.get_or_insert(reason);
            });
            state.exporter = None;
        });
    }

    /// The hello this side sends first is written, and this side has no
    /// established layer before its handshake completes: a client that
    /// sends no 0-RTT.
    pub(crate) fn no_early_layer(&mut self) {
        self.change(|state| {
            state.kept.change(|kept| {
                if kept.early == EarlyLayer::Undecided {
                    kept.early = EarlyLayer::Absent;
                }
            });
        });
    }

    /// The next established layer runs with `selection` of the handshake's
    /// selection.
    #[doc(hidden)]
    pub fn keep_selection(&mut self, selection: A) {
        self.change(|state| {
            state.selection = Some(selection);
            state.give_when_complete();
        });
    }

    /// The handshake completed with `facts` and the connection's exporter,
    /// `None` when the connection let it go already. A connection that
    /// closed already does not keep the exporter.
    pub(crate) fn handshake_completed(&mut self, facts: F, exporter: Option<Arc<X>>) {
        self.change(|state| {
            state.kept.change(|kept| {
                if kept.facts.is_none() {
                    kept.facts = Some(facts);
                    state.exporter = exporter.filter(|_| kept.closed.is_none());
                }
            });
        });
    }

    /// An established layer was built: it is the layer the connection has
    /// now, with an identity of its own. Its handle is given once the
    /// handshake selected what it runs with, as the handle of the layer
    /// before the handshake completed when it has not.
    pub(crate) fn layer_built(&mut self) {
        self.change(|state| {
            let id = LayerId(state.layers_built);
            state.layers_built += 1;
            state.current = Some(id);
            state.built = Some(id);
            state.give_when_complete();
        });
    }

    /// The layer the connection has ended as `end`; only its first end is
    /// kept. A layer whose handle was not given yet gives none.
    pub(crate) fn layer_ended(&mut self, end: LayerEnd<C>) {
        self.change(|state| {
            let Some(id) = state.current.take() else {
                return;
            };
            if state.built == Some(id) {
                state.built = None;
            }
            state.kept.change(|kept| {
                if let Some(record) = kept.layers.iter_mut().find(|record| record.id == id) {
                    record.end.get_or_insert(end);
                }
            });
        });
    }
}

impl<C, F, X, A> Default for ConnectionHandleState<C, F, X, A> {
    fn default() -> Self {
        Self::new()
    }
}

/// It shows how far the connection got, not what the state holds.
impl<C, F, X, A> fmt::Debug for ConnectionHandleState<C, F, X, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionHandleState")
            .field(
                "handshake_completed",
                &self.kept.read(|kept| kept.facts.is_some()),
            )
            .field("layer", &self.current.is_some())
            .field("closed", &self.kept.read(|kept| kept.closed.is_some()))
            .finish_non_exhaustive()
    }
}

// ---- the types of the choices ----

/// The facts of the handshake of the side of the choices `T`.
pub type HandshakeFactsOf<T> = <<T as V1Choices>::Side as CommonSide>::HandshakeFacts;

/// What an established layer of the choices `T` runs with of the
/// handshake's selection.
pub type LayerSelectionOf<T> = <<T as V1Choices>::Side as CommonSide>::LayerSelection;

/// The exporter of the side of the choices `T`.
pub type ExporterOf<T> = <<T as V1Choices>::Side as CommonSide>::Exporter;

/// The state the connection handle of the choices `T` and the list of
/// parts `L` reads.
pub type ConnectionHandleStateOf<T, L> = ConnectionHandleState<
    CloseCauseOf<T, L>,
    HandshakeFactsOf<T>,
    ExporterOf<T>,
    LayerSelectionOf<T>,
>;

/// What the state of the choices `T` and the list of parts `L` keeps after
/// the connection ended.
pub type ConnectionHandleRemainsOf<T, L> =
    ConnectionHandleRemains<CloseCauseOf<T, L>, HandshakeFactsOf<T>, LayerSelectionOf<T>>;

// ---- reading the state through the connection ----

/// What the connection handle borrows of the connection node: its state.
#[doc(hidden)]
pub type HandleStateNeeds<T, L> = nitori_hetero::List![Mut<ConnectionHandleStateOf<T, L>>];

/// What the connection handle borrows of the connection node to ask for
/// the close: the record of why it closed, its own state, the application's
/// close request, its component waker and the wake queue.
#[doc(hidden)]
pub type CloseRequestNeeds<T, L> = nitori_hetero::List![
    Mut<CloseReasonRecord<CloseCauseOf<T, L>>>,
    Mut<ConnectionHandleStateOf<T, L>>,
    Mut<ApplicationCloseRequest>,
    WakerOf<ApplicationCloseRequest>,
    Wakes<kind::ConnectionPriority>,
];

/// A composition whose connections the connection handle works with
/// (`ConnectionAccess`): its driver lends the state of the connection node
/// ([`HandleStateNeeds`]) and the atomic close capability
/// ([`RecordCloseCap`]). Every composition `composition!` writes is one.
pub trait ConnectionAccess:
    ConnectionComposition<
    Driver: Lend<
        kind::Connection<Self::Choices, Self::Protocol>,
        HandleStateNeeds<Self::Choices, Self::Protocol>,
    > + Lend<
        kind::Connection<Self::Choices, Self::Protocol>,
        Cap<RecordCloseCap<Self::Choices, Self::Protocol>>,
    >,
>
{
}

impl<C> ConnectionAccess for C where
    C: ConnectionComposition<
        Driver: Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            HandleStateNeeds<Self::Choices, Self::Protocol>,
        > + Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            Cap<RecordCloseCap<Self::Choices, Self::Protocol>>,
        >,
    >
{
}

// ---- the connection handle ----

/// The handle of a connection in the application's hands
/// (`ConnectionHandle`): it asks for the close, and waits for the reason,
/// the handshake's result and the handles of the established layers.
///
/// `S` is the connection in the wrapper the host chose
/// ([`SharedState`]). A clone is the same handle; dropping every handle
/// does not close the connection. Every operation borrows the connection
/// once; the futures of the waits borrow the handle and nothing else, and
/// every task that waits gets the same result.
///
/// The state is a [`Connection`](crate::connection_driver::Connection)
/// of a composition with [`ConnectionAccess`]: every composition
/// `composition!` writes.
pub struct ConnectionHandle<S> {
    pub(in crate::v1) connection: S,
}

/// A control handle was requested before the driver was claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, snafu::Snafu)]
#[snafu(display("the connection driver has not been claimed"))]
pub struct DriverNotClaimedError;

impl<S: SharedState + ConnectionState> ConnectionHandle<S> {
    /// The connection's queue for extension notifications. Prepare a
    /// proxy here before borrowing the connection to register a wait.
    pub fn deferred_wakes(&self) -> crate::shared::DeferredWakes {
        self.connection
            .with(|state| crate::shared::DeferredWakes(state.writers().clone()))
    }

    /// Claims a control handle after the unique driver has been constructed.
    pub fn new(connection: S) -> Result<Self, DriverNotClaimedError> {
        if !connection.with(|state| state.claimed()) {
            return Err(DriverNotClaimedError);
        }
        Ok(Self { connection })
    }
}

impl<S: SharedState + Clone + ConnectionState<Composition: ConnectionAccess>> ConnectionHandle<S> {
    /// The handle of the layer `id`, which runs with `selection`.
    pub(super) fn layer(
        &self,
        (id, selection): (
            LayerId,
            Arc<LayerSelectionOf<<S::Composition as ConnectionComposition>::Choices>>,
        ),
    ) -> EstablishedLayerHandle<S> {
        EstablishedLayerHandle::new(self.connection.clone(), id, selection)
    }
}

/// A clone is the same handle.
impl<S: Clone> Clone for ConnectionHandle<S> {
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
        }
    }
}

impl<S> fmt::Debug for ConnectionHandle<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionHandle").finish_non_exhaustive()
    }
}
