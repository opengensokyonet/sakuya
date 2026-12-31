//! Choosing stream sets and application datagram queues during the handshake.
//!
//! Compositions that pick their implementations at construction use the
//! ordinary connection driver. To postpone the choice, select
//! [`DeferredStreams`](super::streams::owner::DeferredStreams) for streams
//! or `sakuya_connection_datagram::owner::DeferredDatagrams` for DATAGRAM
//! queues. The wire capabilities and send strategy are still fixed before
//! the handshake advertises the local transport parameters.
//!
//! Wrap the [connection driver](crate::connection_driver::ConnectionDriver)
//! in [`Running`], with either exclusive or shared storage. Keep polling
//! the external handshake alongside it. A direct handshake borrows the
//! transport with [`Running::with_driver`]. A shared handshake can still
//! use the connection handle issued before any application state existed.
//!
//! [`Running::poll_step`] returns a [`Selection`] before processing
//! packets that may require a new choice. At [`Selection::EarlyWrite`]
//! an application may choose just streams and use
//! [`InDriver`](super::streams::access::InDriver) for a still unused slot.
//! [`Selection::EarlyReceive`] and [`Selection::Established`] require all
//! deferred receive components. Make the choice with [`Running::select`]
//! and continue polling the returned owner. [`ContinueError`] returns all
//! the inputs when the choice cannot be applied. A pending choice pauses
//! normal transport progress. Closing the connection is still possible.
//!
//! For example, a client can use [`UseStreams`] with an owned stream set
//! for early writing and add a DATAGRAM queue at completion. If the server
//! accepts early data, the same stream set remains active. A component
//! selected but unused keeps its original start settings. Only an actual
//! rejection, or the absence of a previous selection, gives the
//! [component's conversion](ContinueFrom) an empty input.
//!
//! The first operation or incoming frame that needs a component builds it
//! from the connection's current facts. This includes flow-control frames
//! that can arrive before stream data. Application operations use
//! [`Running::with_stream_access`] and the DATAGRAM extension's
//! `RunningDatagrams`. After the final selection,
//! [`Running::share_established`] gives other tasks a cloneable application
//! handle. Neither handoff restarts in-flight sends, receive waits or timers.

mod control;
mod running;
mod selection;
mod shared;
mod streams;

use super::packet_service::{Application, ApplicationPlacement, Placement};
use crate::connection_driver::{ConnectionComposition, ConnectionEntry};

/// The next point at which the owner can supply application components.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    /// The application can send early. It can choose just what it uses.
    EarlyWrite,
    /// The server accepted early data. It must be able to receive it.
    EarlyReceive,
    /// Application data can be received with 1-RTT protection.
    Established,
}

#[derive(Clone, Copy)]
pub(crate) enum Change {
    EarlyWrite,
    EarlyReceive,
    Establish,
    Rejected,
}

impl Change {
    pub(super) fn selection(self) -> Selection {
        match self {
            Self::EarlyWrite => Selection::EarlyWrite,
            Self::EarlyReceive => Selection::EarlyReceive,
            Self::Establish | Self::Rejected => Selection::Established,
        }
    }
}

/// Only the owner can answer while a selection is active. Before the
/// first choice the ordinary transport can also run on its own.
#[derive(Clone, Copy)]
pub(crate) enum Attachment {
    Transport,
    Choosing(Change),
    Selected,
}

impl<C: ConnectionComposition> ConnectionEntry<'_, '_, '_, C> {
    pub(crate) fn request_components(&mut self, change: Change) {
        if <ApplicationPlacement<C::Choices, C::Protocol> as Placement>::SELECT_AT_HANDOFF {
            self.set_attachment(Attachment::Choosing(change));
            self.wake_driver();
        }
    }

    /// Which components the transport will need before it can continue.
    /// This does not consume a choice or modify the connection.
    pub fn selection(&self) -> Option<Selection> {
        match self.attachment() {
            Attachment::Choosing(change) => Some(change.selection()),
            Attachment::Transport | Attachment::Selected => None,
        }
    }
}

pub use control::{Layer, Participant};
pub use running::{ContinueError, Running, SelectionError};
pub use selection::{ContinueFrom, Start, UseStreams};
#[doc(hidden)]
pub use shared::ApplicationOwner;
pub use shared::{
    ApplicationDriver, ApplicationHandle, ApplicationSlot, ApplicationStorage, NotEstablishedError,
    SharedApplication,
};
