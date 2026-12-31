//! An external handshake and one short interaction with its QUIC connection.
//!
//! The host drives the connection even when the handshake is waiting for
//! input or an external service. A handoff moves the handshake and its
//! progress together. Only the original connection accepts this authority.

mod client;
mod crypto;
mod server;
pub mod transport;
pub mod version;
use version::VersionParameters;

use core::{
    future::{Future, Pending, pending},
    mem,
    pin::Pin,
    task::{Context, Poll},
};
use std::sync::Arc;

use bytes::{Buf, BufMut};
use futures_util::future::Abortable;
use kasen_handshake::{
    crypto_stream::CryptoLevel, handshake::HandshakeError, server::handshake::FirstMessage,
};
use nitori_driver::{
    call::Composition,
    driver::{OperateError, OperationSet, ScopedOperation},
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::{parameters::ParametersOf, transport_parameters::TransportParameterSpace};
use snafu::{ResultExt as _, Snafu};

use crate::{
    connection_driver::{
        BasePartRetained, Connection, ConnectionComposition, ConnectionEntry, PartsRetainedOf,
        handshake_watch::Owner,
    },
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    kind,
    protocol::{ProtocolList, VersionOf},
    share::LogicalPathKeys,
    shared::{ConnectionState, SharedState, borrow},
    start::PartStarts,
};

use super::{
    Choices, CloseCauseOf, OpenStart, ServerSide,
    advancing::HandshakeInputs,
    application_handles::connection::ConnectionHandle,
    close::LocalCloseCause,
    common_choices::{CommonSide, V1Choices},
};

/// What the host receives when opening a connection. Either part may move
/// to another task independently. Driving just the packet and timer work
/// cannot advance the external handshake.
#[must_use = "drive the connection and its handshake to keep them alive"]
pub struct Started<C: ConnectionComposition> {
    /// The transport state. Claim its driver before constructing handles.
    pub connection: Connection<C>,
    /// The unique authority for this connection's handshake.
    pub handshake: Handshake<C>,
}

/// The one reader and writer of handshake data. It holds no TLS
/// state: the host runs a handshake with the operations of this type.
/// Dropping it before completion requests a transport close. On a client the
/// responsibility continues after completion, for post-handshake messages.
#[must_use = "dropping unfinished handshake work requests connection closure"]
pub struct Handshake<C: ConnectionComposition> {
    owner: Owner,
    /// What the connection's parts keep outside its tree, the reason it closed
    /// for among it. It stays when the driver is gone.
    outside: Arc<PartsRetainedOf<C::Choices, C::Protocol>>,
    versions: VersionParameters<C::Protocol>,
    first_message: FirstMessage,
    cancelled: Abortable<Pending<()>>,
    progress: Progress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientEarly {
    Absent,
    Offered,
    Withdrawn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Progress {
    Initial,
    ClientParameters,
    ClientHello(ClientEarly),
    ClientHandshake {
        early: ClientEarly,
        aead: nitori_crypto::AeadAlgorithm,
    },
    ClientPeer {
        early: ClientEarly,
        aead: nitori_crypto::AeadAlgorithm,
    },
    ServerParameters {
        compatible_early_data: bool,
    },
    ServerHandshake {
        aead: nitori_crypto::AeadAlgorithm,
        early_layer: bool,
    },
    ServerSending {
        early_layer: bool,
    },
    Complete,
    Failed,
}

impl<C: ConnectionComposition> Handshake<C> {
    pub(crate) fn new(
        owner: Owner,
        open: &mut OpenStart<C::Choices>,
        versions: VersionParameters<C::Protocol>,
        outside: Arc<PartsRetainedOf<C::Choices, C::Protocol>>,
    ) -> Self {
        Self {
            owner,
            outside,
            first_message: mem::replace(&mut open.first_message, FirstMessage::ReadElsewhere),
            versions,
            cancelled: Abortable::new(pending(), open.handshake_cancellation.take_registration()),
            progress: Progress::Initial,
        }
    }

    /// Wait for closure even during work that is not waiting for CRYPTO.
    /// Poll this before polling the external handshake. Replacing the task
    /// replaces its wake registration.
    pub fn poll_stopped(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.cancelled).poll(cx).map(|_| ())
    }

    /// The reason this handshake's own connection closes or closed for, from
    /// the moment the first one is recorded, or `None` while it is open.
    ///
    /// It needs neither the driver nor a handle, so it is also there once the
    /// driver is gone, and is never the reason of another connection.
    pub fn close_reason(&self) -> Option<CloseReason<CloseCauseOf<C::Choices, C::Protocol>>> {
        <C::Protocol as BasePartRetained<C::Choices, C::Protocol>>::base(&self.outside)
            .lend(|kept| kept.and_then(|kept| kept.first_reason()))
    }

    /// Gives the handshake up, as dropping it does: the connection closes at
    /// its driver's next poll, and takes no other operation of this handshake.
    /// Nothing happens once a server's handshake completed, or when the
    /// connection has a reason to close already.
    pub fn abandon(&mut self) {
        self.owner.abandon();
    }

    /// Whether the handshake result has been published. This is separate
    /// from QUIC handshake confirmation.
    pub fn is_complete(&self) -> bool {
        self.progress == Progress::Complete
    }
}

impl<C> Handshake<C>
where
    C: ConnectionComposition<Choices: V1Choices<Side: ServerSide>>,
{
    /// Whether a reader took the first bytes of the client's handshake
    /// before the connection was made and
    /// [recorded no message](super::first_flight::FirstFlightReadState::record_first_client_hello)
    /// for it, or the message was taken from here already. The bytes do not
    /// come again: a handshake that has not got the message waits for it
    /// forever.
    pub fn first_message_read_elsewhere(&self) -> bool {
        matches!(self.first_message, FirstMessage::ReadElsewhere)
    }

    /// Takes the client's first message, when it was read before the
    /// connection was made; after that the answer is
    /// [`FirstMessage::ReadElsewhere`]. It is [`FirstMessage::NotRead`], and
    /// stays so, when no byte of it was read: the handshake reads it from
    /// the CRYPTO data.
    pub fn take_first_message(&mut self) -> FirstMessage {
        match &self.first_message {
            FirstMessage::NotRead => FirstMessage::NotRead,
            _ => mem::replace(&mut self.first_message, FirstMessage::ReadElsewhere),
        }
    }
}

/// The short loan declared for the open node of a native composition.
#[doc(hidden)]
pub trait HandshakeAccess<
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
>: Composition<Root = kind::Connection<T, P>> + OperationSet
{
    /// The generated projection, including all extension parameter writers.
    type Plan: ScopedOperation<Self, kind::Open<T, P>>;
    /// Checks on parameter limits when the peer accepts 0-RTT.
    type Check;
    /// Runs the open node's handshake projection in a named batch.
    fn run_handshake<R>(
        operations: Self::Operations<'_>,
        op: impl for<'a> FnOnce(Loan<'a, T, P, Self>) -> R,
    ) -> Result<Option<R>, OperateError>;
}

type Loan<'a, T, P, Q> =
    <<Q as HandshakeAccess<T, P>>::Plan as ScopedOperation<Q, kind::Open<T, P>>>::View<'a>;

/// Direct access to a connection for one handshake operation.
///
/// A [`Connection`], its [driver](crate::connection_driver::ConnectionDriver)
/// or an existing [`ConnectionEntry`] can be lent to [`Handshake::interact`].
/// Only the handshake belonging to that connection can use the loan.
pub trait HandshakeDriver<C: ConnectionComposition>: access::Sealed<C> {}

impl<C: ConnectionComposition, D: access::Sealed<C>> HandshakeDriver<C> for D {}

mod access {
    use super::{Connection, ConnectionComposition, ConnectionEntry};
    use crate::connection_driver::{ConnectionDriver, ConnectionState};

    // A handshake view names just C. Erase the access wrapper for the
    // duration of the view, and invoke the operation exactly once.
    pub trait Sealed<C: ConnectionComposition> {
        fn with_entry(&mut self, op: &mut dyn FnMut(&mut ConnectionEntry<'_, '_, '_, C>));
    }

    impl<C: ConnectionComposition> Sealed<C> for Connection<C> {
        fn with_entry(&mut self, op: &mut dyn FnMut(&mut ConnectionEntry<'_, '_, '_, C>)) {
            self.with_driver(op)
        }
    }

    impl<C: ConnectionComposition, S: ConnectionState<Composition = C>> Sealed<C>
        for ConnectionDriver<S>
    {
        fn with_entry(&mut self, op: &mut dyn FnMut(&mut ConnectionEntry<'_, '_, '_, C>)) {
            self.with_driver(op)
        }
    }

    impl<C: ConnectionComposition> Sealed<C> for ConnectionEntry<'_, '_, '_, C> {
        fn with_entry(&mut self, op: &mut dyn FnMut(&mut ConnectionEntry<'_, '_, '_, C>)) {
            op(self)
        }
    }
}

/// The handshake could not borrow the requested connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum HandshakeAccessError {
    /// The authority belongs to a different instance, even if it has the same type.
    #[snafu(display("the handshake belongs to another connection"))]
    DifferentConnection,
    /// A reason for closure is already recorded, the open node has ended or
    /// the handshake was given up.
    #[snafu(display("the connection is no longer open"))]
    Closed,
    /// The underlying driver rejected the operation.
    #[snafu(display("cannot access the connection driver"))]
    Driver {
        /// The driver's reason.
        source: OperateError,
    },
}

/// One interaction. Its fields and any references to them remain inside
/// the driver's borrow. Use the return value to continue the handshake outside.
pub struct Interaction<'a, 'v, T, P, Q>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    Q: HandshakeAccess<T, P>,
{
    versions: &'v VersionParameters<P>,
    fields: Loan<'a, T, P, Q>,
    change: Option<super::continuation::Change>,
    progress: Progress,
}

impl<C, T, P, Q> Handshake<C>
where
    C: ConnectionComposition<Choices = T, Protocol = P, Driver = Q>,
    T: Choices,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    Q: HandshakeAccess<T, P>,
    for<'a> Loan<'a, T, P, Q>: HandshakeInputs<T, P>,
{
    /// Borrow the connection for one synchronous operation.
    ///
    /// # Errors
    ///
    /// Reports a different connection, closure or an ended driver. The
    /// callback is never entered on failure.
    pub fn interact<R>(
        &mut self,
        driver: &mut dyn HandshakeDriver<C>,
        op: impl for<'a, 'v> FnOnce(&mut Interaction<'a, 'v, T, P, Q>) -> R,
    ) -> Result<R, HandshakeAccessError> {
        let mut op = Some(op);
        let mut result = None;
        driver.with_entry(&mut |entry| {
            result = Some(self.interact_entry(entry, &mut op));
        });
        result.expect("a handshake driver enters the connection once")
    }

    fn interact_entry<R>(
        &mut self,
        driver: &mut ConnectionEntry<'_, '_, '_, C>,
        op: &mut Option<impl for<'a, 'v> FnOnce(&mut Interaction<'a, 'v, T, P, Q>) -> R>,
    ) -> Result<R, HandshakeAccessError> {
        if self.owner.abandoned() || self.owner.driver_gone() {
            return Err(HandshakeAccessError::Closed);
        }
        if !self.owner.matches(driver) {
            return Err(HandshakeAccessError::DifferentConnection);
        }
        let mut change = None;
        let result = driver
            .operate_named(|operations| {
                Q::run_handshake(operations, |mut fields| {
                    if self.progress == Progress::Failed
                        || fields.with_close_record(|record| record.is_written())
                    {
                        return Err(HandshakeAccessError::Closed);
                    }
                    let mut interaction = Interaction {
                        change: None,
                        fields,
                        versions: &self.versions,
                        progress: self.progress,
                    };
                    let result = op.take().expect("one handshake operation")(&mut interaction);
                    self.progress = interaction.progress;
                    change = interaction.change;
                    if self.is_complete() && T::Side::ROLE == sakuya_wire_v1::role::Role::Server {
                        self.owner.finish();
                    }
                    Ok(result)
                })
            })
            .flatten()
            .context(handshake_access_error::DriverSnafu)?
            .ok_or(HandshakeAccessError::Closed)?;
        if let Some(change) = change {
            driver.request_components(change);
        }
        result
    }

    /// Run the same operation via the shared connection's ordinary handle.
    ///
    /// # Errors
    ///
    /// As for [`interact`](Self::interact).
    pub fn interact_shared<S: SharedState + ConnectionState<Composition = C>, R>(
        &mut self,
        handle: &ConnectionHandle<S>,
        op: impl for<'a, 'v> FnOnce(&mut Interaction<'a, 'v, T, P, Q>) -> R,
    ) -> Result<R, HandshakeAccessError> {
        let mut op = Some(op);
        borrow(&handle.connection, |entry| {
            self.interact_entry(entry, &mut op)
        })
    }
}

/// A composition that provides access to the handshake's transport.
/// The associated view lives for only one synchronous operation.
pub trait HandshakeConnection: ConnectionComposition {
    /// Operations supported by this connection's role.
    type Interaction<'a, 'v>: transport::Transport<
            Error = ConnectionErrorOf<Self::Protocol>,
            Alert = <<Self::Choices as V1Choices>::Side as CommonSide>::AlertError,
        >;
    /// Use a directly held driver.
    fn interact<R>(
        handshake: &mut Handshake<Self>,
        driver: &mut dyn HandshakeDriver<Self>,
        op: impl for<'a, 'v> FnOnce(&mut Self::Interaction<'a, 'v>) -> R,
    ) -> Result<R, HandshakeAccessError>;
    /// Use a handle without exposing that handle's shared wrapper.
    fn interact_shared<S: SharedState + ConnectionState<Composition = Self>, R>(
        handshake: &mut Handshake<Self>,
        handle: &ConnectionHandle<S>,
        op: impl for<'a, 'v> FnOnce(&mut Self::Interaction<'a, 'v>) -> R,
    ) -> Result<R, HandshakeAccessError> {
        let mut op = Some(op);
        borrow(&handle.connection, |entry| {
            Self::interact(handshake, entry, |fields| {
                op.take().expect("one shared handshake operation")(fields)
            })
        })
    }
}
