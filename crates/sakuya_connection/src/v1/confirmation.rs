//! Whether the handshake is confirmed.

use nitori_driver::{
    component::{ArgsOf, Component, Part, PartList},
    id::Numbered,
    need::{Pos, View},
};

use super::component_events::HandshakeConfirmed;
use crate::{
    clock::ConnectionChoices,
    component_event::Happened,
    kind,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
};

/// Whether the handshake is confirmed (RFC 9001 §4.1.2), as this side
/// knows it.
///
/// A connection starts not confirmed. A server's handshake is confirmed
/// when it completes; a client's when it receives HANDSHAKE_DONE. A client
/// does not take an acknowledgment of a 1-RTT packet it sent as
/// confirming it, which RFC 9001 §4.1.2 allows. Until then a client arms the
/// probe timeout even with nothing in flight (RFC 9002 §6.2.2.1), and the
/// probe timeout does not cover the Application Data space (§6.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Numbered)]
pub enum HandshakeConfirmation {
    /// Not confirmed yet.
    NotConfirmed,
    /// Confirmed.
    Confirmed,
}

impl HandshakeConfirmation {
    /// Confirm the handshake. What happened, when it was not confirmed
    /// before.
    #[must_use = "what happened is to be published in the lend"]
    pub fn confirm(&mut self) -> Option<Happened<HandshakeConfirmed>> {
        if *self == Self::Confirmed {
            return None;
        }
        *self = Self::Confirmed;
        Some(Happened::new())
    }
}

/// Notify the observers once, after the driver releases the confirmation state.
#[doc(hidden)]
pub fn confirm_handshake<S>(confirm: impl FnOnce() -> (bool, S), notify: impl FnOnce(S)) -> bool {
    let (changed, state) = confirm();
    if changed {
        notify(state);
    }
    changed
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, Parts> nitori_driver::component::Build<O, L, kind::Connection<T, Parts>>
    for HandshakeConfirmation
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    Parts: LogicalPathKeys + PartStarts<T, Parts> + 'static,
{
    fn build<P: Pos>(
        _: &mut ConnectionStartOf<T, Parts>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self::NotConfirmed
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, Parts> Component<O, L, kind::Connection<T, Parts>> for HandshakeConfirmation
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    Parts: LogicalPathKeys + PartStarts<T, Parts> + 'static,
{
}
