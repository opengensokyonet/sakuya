//! The connection as kasen's handshake functions take it.
//!
//! A handshake function reaches the connection through an access whose family
//! has the capabilities of its side. [`ConnectionFamily`] is that family, for
//! both sides of the connections of one composition. A [`HandshakeIo`] has
//! what the capabilities use beside the connection: the [`Handshake`], and
//! what the host gives it before the start. For each visit it is joined with
//! the connection to a [`HandshakeView`], either with the connection's driver
//! ([`HandshakeIo::with_driver`]) or with a handle of a shared connection
//! ([`HandshakeIo::with_handle`]). The connection is borrowed for one
//! operation at a time, not for the visit.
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
mod error;
mod server;
#[cfg(test)]
mod tests;
mod view;
mod window;

pub(crate) use error::HandshakeConnectionError;
pub(crate) use view::HandshakeView;
pub(crate) use window::ReceiveWindowError;

type AlertOf<C> =
    <<<C as ConnectionComposition>::Choices as V1Choices>::Side as CommonSide>::AlertError;
type ProtocolErrorOf<C> = ConnectionErrorOf<<C as ConnectionComposition>::Protocol>;

/// The error of a handshake function on a connection of the composition `C`.
pub(crate) type HandshakeConnectionErrorOf<C> = HandshakeConnectionError<
    CloseCauseOf<<C as ConnectionComposition>::Choices, <C as ConnectionComposition>::Protocol>,
>;

/// The capabilities of both sides' handshake functions, on the connections of
/// the composition `C`.
pub(crate) struct ConnectionFamily<C>(PhantomData<fn() -> C>);

impl<C: HandshakeConnection> ReceiverFamily for ConnectionFamily<C> {
    type ReceiverView<'v>
        = HandshakeView<'v, C>
    where
        Self: 'v;
}

/// A connection's handshake with what the host gives it before the start.
#[must_use = "dropping unfinished handshake work requests connection closure"]
pub(crate) struct HandshakeIo<C: ConnectionComposition> {
    handshake: Handshake<C>,
    handshake_window: Option<HandshakeWindow>,
    one_rtt_window: Option<OneRttWindow>,
    early_layer: ServerEarlyLayer,
    /// The failure of a capability that has no error of its own to return.
    /// The next one that has reports it.
    deferred: Option<HandshakeConnectionErrorOf<C>>,
}

impl<C: HandshakeConnection> HandshakeIo<C> {
    /// `handshake` with the windows its connection was made with, and a
    /// server's layer from the Handshake keys on.
    pub(crate) fn new(handshake: Handshake<C>) -> Self {
        Self {
            handshake,
            handshake_window: None,
            one_rtt_window: None,
            early_layer: ServerEarlyLayer::Enable,
            deferred: None,
        }
    }

    /// The window to open the Handshake level with. A connection that was made
    /// with a window for that level has it raised to this one, and keeps a
    /// larger one.
    pub(crate) fn set_handshake_window(&mut self, window: HandshakeWindow) {
        self.handshake_window = Some(window);
    }

    /// The window to open a client's 1-RTT level with. A connection that was
    /// made with a window for that level has it raised to this one, and keeps a
    /// larger one.
    pub(crate) fn set_one_rtt_window(&mut self, window: OneRttWindow) {
        self.one_rtt_window = Some(window);
    }

    /// When a server's layer begins.
    pub(crate) fn set_server_early_layer(&mut self, early_layer: ServerEarlyLayer) {
        self.early_layer = early_layer;
    }

    /// Whether the handshake completed. A connection that closes afterwards
    /// ends a handshake function without an error.
    pub(crate) fn is_complete(&self) -> bool {
        self.handshake.is_complete()
    }

    /// The handshake with its connection, which `driver` drives.
    pub(crate) fn with_driver<'v>(
        &'v mut self,
        driver: &'v mut ConnectionDriver<C>,
    ) -> HandshakeView<'v, C> {
        HandshakeView::on_driver(self, driver)
    }

    /// The handshake with its connection, which `handle` is a handle of.
    pub(crate) fn with_handle<'v, S: SharedConnection<Composition = C>>(
        &'v mut self,
        handle: &'v ConnectionHandle<S>,
    ) -> HandshakeView<'v, C> {
        HandshakeView::on_shared(self, handle)
    }

    /// The handshake alone.
    pub(crate) fn into_handshake(self) -> Handshake<C> {
        self.handshake
    }
}
