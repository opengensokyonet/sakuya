//! How a connection fails a handshake function.

use sakuya_connection::v1::handshake::{
    HandshakeAccessError, transport::HandshakeOperationError, version::VersionExchangeError,
};
use sakuya_stream_v1::connection::ConnectionClosedError;
use snafu::Snafu;

use super::ReceiveWindowError;

/// The connection's error in a handshake function.
///
/// `C` is the cause of a close by this endpoint. An error the connection
/// finds, such as TRANSPORT_PARAMETER_ERROR, closes it, and is in the reason
/// of [`Closed`](Self::Closed), shared with every other reader of the reason.
/// The other variants are mistakes of the host, which no close reason
/// describes: the connection closes for them as for a handshake given up. Once
/// the server's handshake completed there is none to give up, and the
/// connection stays open.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum HandshakeConnectionError<C> {
    /// The connection has closed, whoever closed it.
    #[snafu(display("connection closed during the handshake"))]
    Closed {
        /// The reason.
        source: ConnectionClosedError<C>,
    },
    /// The connection cannot be reached.
    #[snafu(display("cannot reach the connection of the handshake"))]
    Access {
        /// Why not.
        source: HandshakeAccessError,
    },
    /// The window of the next level cannot be opened.
    #[snafu(display("cannot open the receive window of the next level"))]
    Window {
        /// Why not.
        source: ReceiveWindowError,
    },
    /// The connection's version settings do not fit the handshake.
    #[snafu(display("cannot exchange versions"))]
    Version {
        /// Why not.
        source: VersionExchangeError<!>,
    },
    /// The function's operations came in another order than the handshake's.
    #[snafu(display("the handshake operation does not apply at this stage"))]
    OutOfOrder,
}

/// How an operation on an open connection fails, told apart by whose failure
/// it is.
pub(super) enum OperationFailure<E> {
    /// The connection's own, which it closes for.
    Connection(E),
    /// The host's.
    Host(HostFailure),
}

/// A mistake of the host that an operation finds.
pub(super) enum HostFailure {
    Window(ReceiveWindowError),
    Version(VersionExchangeError<!>),
    OutOfOrder,
}

impl<E> From<HandshakeOperationError<E>> for OperationFailure<E> {
    fn from(error: HandshakeOperationError<E>) -> Self {
        match error {
            HandshakeOperationError::Protocol { source }
            | HandshakeOperationError::Version {
                source: VersionExchangeError::Transport { source },
            } => Self::Connection(source),
            HandshakeOperationError::Version {
                source: VersionExchangeError::Ended,
            } => Self::Host(HostFailure::Version(VersionExchangeError::Ended)),
            HandshakeOperationError::Version {
                source: VersionExchangeError::WrongRole,
            } => Self::Host(HostFailure::Version(VersionExchangeError::WrongRole)),
            HandshakeOperationError::Window { source } => {
                Self::Host(HostFailure::Window(source.into()))
            }
            HandshakeOperationError::OutOfOrder => Self::Host(HostFailure::OutOfOrder),
        }
    }
}

impl<E> From<ReceiveWindowError> for OperationFailure<E> {
    fn from(source: ReceiveWindowError) -> Self {
        Self::Host(HostFailure::Window(source))
    }
}

impl<C> From<HostFailure> for HandshakeConnectionError<C> {
    fn from(failure: HostFailure) -> Self {
        match failure {
            HostFailure::Window(source) => Self::Window { source },
            HostFailure::Version(source) => Self::Version { source },
            HostFailure::OutOfOrder => Self::OutOfOrder,
        }
    }
}
