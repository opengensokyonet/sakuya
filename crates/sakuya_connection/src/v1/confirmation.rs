//! Whether the handshake is confirmed.

use nitori_driver::{
    capability::Capability,
    component::{ArgsOf, Component, Part, PartList},
    id::Numbered,
    need::{Members, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::List,
};

use super::{advancing::cancel_driver::HandshakeCancellation, close_request::DatagramAcceptance};
use crate::{clock::ConnectionChoices, kind, share::LogicalPathKeys};

/// Whether the handshake is confirmed (RFC 9001 §4.1.2), as this side
/// knows it. Borrow `Cap<HandshakeConfirmation>` to read the value from
/// the tree. Only an open connection whose handshake node has ended is
/// confirmed. During the immediate notification the node is still present.
///
/// A connection starts not confirmed. A server's handshake is confirmed
/// when it completes; a client's when it receives HANDSHAKE_DONE. A client
/// does not take an acknowledgment of a 1-RTT packet it sent as
/// confirming it, which RFC 9001 §4.1.2 allows. Until then a client arms the
/// probe timeout even with nothing in flight (RFC 9002 §6.2.2.1), and the
/// probe timeout does not cover the Application Data space (§6.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeConfirmation {
    /// Not confirmed yet.
    NotConfirmed,
    /// Confirmed.
    Confirmed,
}

// The loans are separate so external users can read from either side of the tree.
// The notice's contents never affect what an ordinary reader sees.
#[nitori_driver::export_needs(export)]
impl Capability for HandshakeConfirmation {
    type Needs = SequentialNeeds<
        List![
            Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
            Under<DatagramAcceptance, Ref<HandshakeNotice>>,
        ],
    >;
    type Object<'a, I: Pos> = Self;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        let (open, next) = steps.next(|nodes| nodes.iter().next().is_some());
        let (handshaking, _) = next.next(|nodes| nodes.iter().next().is_some());
        Self::from_phases(open, handshaking)
    }
}

impl nitori_driver::driver::AuthorizedCapability for HandshakeConfirmation {
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as nitori_driver::driver::AuthorizedNeed>::Proof {
        nitori_driver::nitori_hetero::list![(), ()]
    }
}

impl HandshakeConfirmation {
    fn from_phases(open: bool, handshaking: bool) -> Self {
        if open && !handshaking {
            Self::Confirmed
        } else {
            Self::NotConfirmed
        }
    }
}

/// The same read inside a simultaneous driver loan. Such a loan cannot
/// contain a capability that holds the tree between sequential borrows.
#[doc(hidden)]
pub struct HandshakePhase;

#[nitori_driver::export_needs(export)]
impl Capability for HandshakePhase {
    type Needs = List![
        Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
        Under<DatagramAcceptance, Ref<HandshakeNotice>>,
    ];
    type Object<'a, I: Pos> = HandshakeConfirmation;

    fn assemble<'a, I: Pos>(
        nitori_hetero::list_pat![open, handshakes]: View<'a, Self::Needs, I>,
    ) -> Self::Object<'a, I> {
        HandshakeConfirmation::from_phases(
            open.iter().next().is_some(),
            handshakes.iter().next().is_some(),
        )
    }
}

/// The right to report confirmation once, while the handshake node still
/// exists. The first notification consumes it before running reactions.
#[doc(hidden)]
#[derive(Numbered)]
pub struct HandshakeNotice(Option<()>);

impl HandshakeNotice {
    pub(super) fn take(&mut self) -> bool {
        self.0.take().is_some()
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, Parts> nitori_driver::component::Build<O, L, kind::Handshake<T, Parts>>
    for HandshakeNotice
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    Parts: LogicalPathKeys + 'static,
{
    fn build<P: Pos>(
        _: &mut (),
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self(Some(()))
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, Parts> Component<O, L, kind::Handshake<T, Parts>> for HandshakeNotice
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    Parts: LogicalPathKeys + 'static,
{
}
