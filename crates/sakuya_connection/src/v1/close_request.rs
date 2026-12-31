//! The application's request to close a connection: how it is put into
//! the connection, and how the connection takes it into the record of why
//! it closed.
//!
//! The application asks from outside the connection's tree, through the
//! connection handle's entry ([`ConnectionHandle::lend_connection`]), where
//! the record of why the connection closed is kept. Asking writes the
//! reason into the record when it has none, so the first reason is the
//! first request that finds the record empty, gives the handle's state the
//! reason at once, and wakes the connection's [`ApplicationCloseRequest`].
//! The next poll applies the request after reporting the connection's
//! start and before polling any call, including one ready to receive. It
//! tells the reactions of the reason, and the connection closes as it does
//! for any reason of this endpoint:
//!
//! - when this side is the client and the link has accepted no datagram of
//!   the connection yet ([`DatagramAcceptance`]), the peer cannot know of
//!   the connection: the connection ends at once, with nothing sent;
//! - otherwise each link path enters `Closing` and seals its close packet
//!   once the peer's connection ID is known. A server always closes so:
//!   what the client sent before the server accepted it shows the client
//!   knows of the connection.
//!
//! [`ConnectionHandle::lend_connection`]: super::application_handles::connection::ConnectionHandle::lend_connection

pub(in crate::v1) mod driver;

use alloc::sync::Arc;

use sakuya_stream_v1::connection::CloseReason;

use super::{
    Choices, CloseCauseOf,
    close::{LocalCloseCause, roles_driver::CloseDisposition},
};
use crate::error::ConnectionErrorsOf;
use crate::v1::ApplicationErrorOf;

/// The application's request to close, waiting to be applied
/// (`ApplicationCloseRequest`): a component of the connection node. The
/// connection handle records the reason, marks this request and schedules
/// it with the component waker from the same loan. On the next poll the
/// request tells the reactions of the reason and begins closing.
pub struct ApplicationCloseRequest {
    begin: bool,
}

impl nitori_driver::driver::ExternalAuthority for ApplicationCloseRequest {
    type Authority = crate::SakuyaAuth;
}

impl ApplicationCloseRequest {
    /// A request with nothing to apply.
    pub(crate) fn new() -> Self {
        Self { begin: false }
    }

    /// Mark that closing is to begin.
    pub(crate) fn ask_begin(&mut self) {
        self.begin = true;
    }

    /// Whether closing is to begin; clears it.
    pub(crate) fn take_begin(&mut self) -> bool {
        core::mem::take(&mut self.begin)
    }
}

impl Default for ApplicationCloseRequest {
    fn default() -> Self {
        Self::new()
    }
}

/// The reason an application's close writes into the record of why the
/// connection closed.
#[doc(hidden)]
pub fn application_reason<T, P>(error: ApplicationErrorOf<T>) -> CloseReason<CloseCauseOf<T, P>>
where
    T: Choices,
    P: ConnectionErrorsOf,
{
    CloseReason::Local(Arc::new(LocalCloseCause::Application(error)))
}

/// Tell the reactions of the reason the application's close wrote, and
/// begin closing as its disposition says.
#[doc(hidden)]
pub fn begin_closing_in_driver<T, P>(mut closing: impl CloseDisposition<T, P>)
where
    T: Choices,
    P: ConnectionErrorsOf,
{
    closing.notify_close();
    closing.begin_closing();
}

/// Whether a link has accepted a datagram of the connection: whether the
/// peer can know of the connection.
///
/// The sending calls note the first datagram a link accepts; it is the last
/// boundary this side sees, not that the datagram went out. A client that
/// closes before any was accepted ends with nothing sent
/// ([`close_request`](super::close_request)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramAcceptance {
    /// No link has accepted a datagram of the connection yet.
    NoneAccepted,
    /// A link has accepted a datagram of the connection.
    Accepted,
}
