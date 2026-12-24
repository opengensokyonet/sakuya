//! The connection as the handshake functions of kasen take it.
//!
//! [`server::handshake`](fn@kasen_handshake::server::handshake) and
//! [`client::handshake`](fn@kasen_handshake::client::handshake) take the
//! connection as an access whose family has the capabilities of their side.
//! [`ConnectionFamily`] is that family, for both sides of the connections of
//! one composition, so a handshake function of the host's own takes the same
//! accesses.
//!
//! A [`HandshakeIo`] has the connection's [`Handshake`] with what the host
//! gives it before the start. The host reaches the connection with it in one
//! of two ways:
//!
//! - It shares the connection, and gives the function a [`SharedHandshakeIo`]
//!   by value.
//! - It holds the connection's driver, and lends it to a [`DirectHandshake`]
//!   for each poll, which runs the function as an operation: one of
//!   [`operations`], or the host's own.
//!
//! For an access of its own, the host makes the [`HandshakeView`] of each
//! visit with [`HandshakeIo::with_driver`] or [`HandshakeIo::with_handle`].
//! The connection is borrowed for one operation at a time, not for the visit.
//!
//! # How a function ends
//!
//! An error the connection itself finds closes it at once, as the reason
//! [`LocalCloseCause::Handshake`](sakuya_connection::v1::close::LocalCloseCause::Handshake).
//! The function gets the close reason back, which shares the original error.
//!
//! So does an error found once the handshake completed: bytes the peer sent at
//! the Handshake level after its Finished, or a ticket that cannot be sent.
//! Such a connection closed after the handshake completed, and the function
//! returns `Ok(())` as for any other close from then on. The close reason
//! tells the error.
//!
//! The functions of kasen end with the connection also while they wait for
//! something else, such as a signature. A function of the host's own waits for
//! the close beside it, with `poll_closing` of
//! [`ServerConnection`](kasen_handshake::server::handshake::ServerConnection)
//! or [`ClientConnection`](kasen_handshake::client::handshake::ClientConnection),
//! or of [`HandshakeView`] where those are not implemented.

//!
//! # Application protocols and QUIC versions
//!
//! An application protocol may allow only some QUIC versions, and a server
//! selects one that the version of the connection allows (RFC 9001 §8.1). The
//! host sees to that: it offers and accepts only application protocols that
//! run over every version it enables. Nothing here checks it. A protocol that
//! runs over version 1 also runs over version 2 (RFC 9369 §7).

use core::marker::PhantomData;

use nitori_call::ReceiverFamily;
use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    error::ConnectionErrorOf,
    shared::SharedConnection,
    v1::{
        CloseCauseOf,
        application_handles::connection::ConnectionHandle,
        common_choices::{CommonSide, V1Choices},
        crypto::{HandshakeWindow, OneRttWindow},
        handshake::{Handshake, HandshakeConnection, transport::ServerEarlyLayer},
    },
};

mod client;
mod closing;
mod direct;
mod error;
/// The handshake functions of kasen as operations for a [`DirectHandshake`].
#[expect(
    missing_docs,
    reason = "the call macro generates fields, constructors and helper traits from the documented operations"
)]
pub mod operations;
mod server;
mod shared;
#[cfg(test)]
mod tests;
mod view;
mod window;

use closing::ClosingTasks;

pub use direct::DirectHandshake;
pub use error::HandshakeConnectionError;
pub use shared::{SharedHandshakeIo, SharedHandshakeIoParts};
pub use view::HandshakeView;
pub use window::{ReceiveWindowError, ReceiveWindowOperationError};

type AlertOf<C> =
    <<<C as ConnectionComposition>::Choices as V1Choices>::Side as CommonSide>::AlertError;
type ProtocolErrorOf<C> = ConnectionErrorOf<<C as ConnectionComposition>::Protocol>;

/// The error of a handshake function on a connection of the composition `C`.
pub type HandshakeConnectionErrorOf<C> = HandshakeConnectionError<
    CloseCauseOf<<C as ConnectionComposition>::Choices, <C as ConnectionComposition>::Protocol>,
>;

/// The capabilities of both sides' handshake functions, on the connections of
/// the composition `C`.
pub struct ConnectionFamily<C>(PhantomData<fn() -> C>);

impl<C: HandshakeConnection> ReceiverFamily for ConnectionFamily<C> {
    type ReceiverView<'v>
        = HandshakeView<'v, C>
    where
        Self: 'v;
}

/// A connection's handshake with what the host gives it before the start.
#[must_use = "dropping unfinished handshake work requests connection closure"]
pub struct HandshakeIo<C: ConnectionComposition> {
    handshake: Handshake<C>,
    handshake_window: Option<HandshakeWindow>,
    one_rtt_window: Option<OneRttWindow>,
    early_layer: ServerEarlyLayer,
    /// The failure of a capability that has no error of its own to return.
    /// The next one that has reports it.
    deferred: Option<HandshakeConnectionErrorOf<C>>,
    closing: ClosingTasks,
}

impl<C: HandshakeConnection> HandshakeIo<C> {
    /// `handshake` with the windows its connection was made with, and a
    /// server's layer from the Handshake keys on.
    pub fn new(handshake: Handshake<C>) -> Self {
        Self {
            handshake,
            handshake_window: None,
            one_rtt_window: None,
            early_layer: ServerEarlyLayer::Enable,
            deferred: None,
            closing: ClosingTasks::default(),
        }
    }

    /// The window to open the Handshake level with. A connection that was made
    /// with a window for that level has it raised to this one, and keeps a
    /// larger one.
    ///
    /// The function checks it before it starts. Choose the size with
    /// [`HandshakeWindow::client_message_requirement`] or
    /// [`HandshakeWindow::server_message_requirement`], the latter also for
    /// whether the handshake asks for a client certificate, which the check
    /// leaves out: a certificate that does not fit closes the connection with
    /// CRYPTO_BUFFER_EXCEEDED during the handshake.
    pub fn set_handshake_window(&mut self, window: HandshakeWindow) {
        self.handshake_window = Some(window);
    }

    /// The window to open a client's 1-RTT level with. A connection that was
    /// made with a window for that level has it raised to this one, and keeps a
    /// larger one.
    ///
    /// The function checks it before it starts. Choose the size with
    /// [`OneRttWindow::client_message_requirement`].
    pub fn set_one_rtt_window(&mut self, window: OneRttWindow) {
        self.one_rtt_window = Some(window);
    }

    /// When a server's layer begins.
    pub fn set_server_early_layer(&mut self, early_layer: ServerEarlyLayer) {
        self.early_layer = early_layer;
    }

    /// Whether the handshake completed. A connection that closes afterwards
    /// ends a handshake function without an error.
    pub fn is_complete(&self) -> bool {
        self.handshake.is_complete()
    }

    /// The handshake with its connection, which `driver` drives.
    pub fn with_driver<'v>(
        &'v mut self,
        driver: &'v mut ConnectionDriver<C>,
    ) -> HandshakeView<'v, C> {
        HandshakeView::on_driver(self, driver)
    }

    /// The handshake with its connection, which `handle` is a handle of.
    pub fn with_handle<'v, S: SharedConnection<Composition = C>>(
        &'v mut self,
        handle: &'v ConnectionHandle<S>,
    ) -> HandshakeView<'v, C> {
        HandshakeView::on_shared(self, handle)
    }

    /// The handshake alone.
    pub fn into_handshake(self) -> Handshake<C> {
        self.handshake
    }
}
