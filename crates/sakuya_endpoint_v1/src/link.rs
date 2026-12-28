//! The endpoint's link: the sum of the links of its bindings.
//!
//! An endpoint can have bindings of several transports, each with its own
//! link type. What it hands on, to routing and to connections, is one type
//! for all of them: an [`EndpointLink`], which holds one member link and
//! the member's [`LinkId`] with its two ends injected into the sums of the
//! members' ends. The binding and the identity of the member's `LinkId` are
//! kept, so an `EndpointLink` has the identity of the link it holds.
//!
//! The endpoint keeps one [`LinkCore`] for each `LinkId`, in its set of
//! dispatched links and in the link's receive loop; those do not count as
//! uses. Every `EndpointLink` made from it is a use: the ones connections,
//! incoming and outgoing connections hold, the one each received datagram
//! carries until it is taken or dropped, and the one each response
//! holds while it is queued or being sent. When no use is
//! left, the endpoint lets the link go: it stops receiving on it as the
//! last clone of the member goes, so the transport closes the link at the
//! same moment.

use core::{
    error::Error,
    fmt,
    future::{Future, poll_fn},
    ops::{Deref, DerefMut},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use futures_util::task::AtomicWaker;
use sakuya_link::{ArrivalFacts, Link, LinkId, OutgoingDatagram, ReceivedDatagram};
use sakuya_wire::parts::{ErrorSum, PartsError};

use self::sum::{Arrived, LentBytes, LinkSum};
use crate::{
    binding::shared::{Admitted, DriverEnded, LinkRegistry},
    domain::BindingRegistration,
    endpoint::EndpointClosedError,
    synchronization::EndpointSynchronization,
};

/// What the endpoint itself keeps of one link: the member and the count of
/// its uses, which this does not add to.
///
/// The dispatched set and the receive loop of the link hold it; whatever
/// leaves the endpoint's own bookkeeping, to routing or to a connection, is
/// an [`EndpointLink`] made from it.
#[doc(hidden)]
pub struct LinkCore<M: LinkSum, Y: EndpointSynchronization> {
    member: M,
    shared: Arc<Shared<M, Y>>,
}

/// What a link's core and its uses share: its identity, the registry of
/// its binding and the count of its uses.
struct Shared<M: LinkSum, Y: EndpointSynchronization> {
    id: LinkId<M::Local, M::Peer>,
    /// Where the binding's links are admitted, which the link gets links
    /// beside itself in.
    accepts_clear: bool,
    registry: LinkRegistry<M, Y>,
    /// How many uses of the link exist: how many [`EndpointLink`]s.
    uses: AtomicUsize,
    /// Woken when the last use is gone.
    unused: AtomicWaker,
}

impl<M: LinkSum, Y: EndpointSynchronization> LinkCore<M, Y> {
    /// The core of `member`, a link of one of the bindings injected into
    /// the sum, with no use yet, of a binding whose driver has ended.
    #[cfg(test)]
    pub(crate) fn from_member(member: M) -> Self {
        let registry = LinkRegistry::detached();
        let accepts_clear = registry.accepts_clear && member.allows_any_first_byte();
        Self::on_binding(member, registry, accepts_clear)
    }

    /// The core of `member`, a link of the binding whose links are
    /// admitted in `registry`, with no use yet.
    pub(crate) fn on_binding(member: M, registry: LinkRegistry<M, Y>, accepts_clear: bool) -> Self {
        let id = member.injected_id();
        Self {
            member,
            shared: Arc::new(Shared {
                id,
                accepts_clear,
                registry,
                uses: AtomicUsize::new(0),
                unused: AtomicWaker::new(),
            }),
        }
    }

    /// The link's identity.
    pub(crate) fn id(&self) -> &LinkId<M::Local, M::Peer> {
        &self.shared.id
    }

    /// A new use of the link.
    pub(crate) fn endpoint_link(&self) -> EndpointLink<M, Y> {
        let core = self.clone();
        self.shared.uses.fetch_add(1, Ordering::AcqRel);
        EndpointLink { core }
    }

    /// How many uses of the link exist.
    ///
    /// It is an observation: uses can be made or dropped right after it is
    /// read.
    pub(crate) fn uses(&self) -> usize {
        self.shared.uses.load(Ordering::Acquire)
    }

    /// Ready when no use of the link is left.
    ///
    /// Being unused is not final: the dispatched set can give out a use
    /// again, which whoever acts on this future checks within its borrow of
    /// the set.
    pub(crate) fn unused(&self) -> impl Future<Output = ()> + '_ {
        poll_fn(|cx| {
            crate::poll_after_register(&self.shared.unused, cx, || (self.uses() == 0).then_some(()))
        })
    }

    /// Receives the next datagram on the member, which arrives on a new use
    /// of the link; its payload is the member's, lent as long as this core
    /// is borrowed.
    pub(crate) async fn recv(
        &self,
    ) -> Result<
        ReceivedDatagram<LentPayloadSum<M::LentPayload<'_>>, EndpointLink<M, Y>>,
        M::RecvError,
    > {
        let Arrived { payload, at, ecn } = self.member.recv().await?;
        Ok(ReceivedDatagram::new(
            LentPayloadSum(payload),
            ArrivalFacts::new(self.endpoint_link(), at, ecn),
        ))
    }
}

/// Clones share the count without adding to it.
impl<M: LinkSum, Y: EndpointSynchronization> Clone for LinkCore<M, Y> {
    fn clone(&self) -> Self {
        Self {
            member: self.member.clone(),
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<M: LinkSum, Y: EndpointSynchronization> fmt::Debug for LinkCore<M, Y> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkCore")
            .field("id", &self.shared.id)
            .field("uses", &self.uses())
            .finish_non_exhaustive()
    }
}

/// The link of an endpoint: one link of one of its bindings, as a value of
/// the sum of their link types.
///
/// `M` is the sum of the bindings' link types, such as `Sum![UdpLink<C>]`
/// for UDP alone. Multiple bindings can use the same position. `Y` is
/// how the endpoint's state is synchronized, which the registry of the
/// link's binding is kept with; it is
/// [`EndpointChoices::Synchronization`](crate::choices::EndpointChoices::Synchronization).
/// Its
/// [`Local`](Link::Local) and [`Peer`](Link::Peer) are the sums of the
/// members' ends, its errors and futures the sums of theirs, its
/// [`LentPayload`](Link::LentPayload) the sum of theirs
/// ([`LentPayloadSum`]), and its [`Instant`](Link::Instant) that of the
/// members, which must all have the same one.
///
/// Its [`LinkId`] is the member's, with the two ends injected into the
/// sums: it keeps the member's binding and identity, so it equals the
/// identity of no other link. A datagram it receives arrives on a new
/// `EndpointLink` of the same link.
///
/// Each `EndpointLink` is a use of the link, and so is each clone: making
/// one and dropping one add to and take from the link's count of uses, one
/// atomic operation each. The endpoint's own bookkeeping holds none. When
/// the last use is gone, the endpoint stops receiving on the link, unless
/// the link came from accepting and has not received its first datagram
/// yet; the transport closes the link once every clone of the member is
/// gone.
///
/// # Getting a link beside it
///
/// [`connect_beside`](Link::connect_beside) asks the member for the link and
/// admits it in the binding the link came from, as the binding's handle
/// admits what it connects: when that link is dispatched already, it is the
/// link given, and otherwise the binding's driver receives on it from then
/// on. It gives `None` when the member does, or when `peer` is of another
/// member of the sum than this link. It fails with
/// [`EndpointLinkConnectBesideError`] when the member's link could not be
/// got, when the endpoint has been closed, or when the binding's driver
/// has ended or been dropped, which is when nothing receives on the
/// binding's links any more.
pub struct EndpointLink<M: LinkSum, Y: EndpointSynchronization> {
    core: LinkCore<M, Y>,
}

impl<M: LinkSum, Y: EndpointSynchronization> EndpointLink<M, Y> {
    pub(crate) fn registration(&self) -> BindingRegistration {
        BindingRegistration {
            id: self.core.id().binding.clone(),
            generation: self.core.shared.registry.generation(),
        }
    }

    /// Only the registry that admitted this link can receive on its behalf.
    pub(crate) fn binding_stopped(&self) -> bool {
        self.core.shared.registry.driver_ended()
    }

    /// Publication follows this link's original driver and endpoint.
    pub(crate) fn publication_stops(&self) -> [&Arc<AtomicBool>; 2] {
        self.core.shared.registry.publication_stops()
    }

    /// How many uses of this link exist, this one included.
    #[cfg(test)]
    pub(crate) fn uses(&self) -> usize {
        self.core.uses()
    }
}

impl<M: LinkSum, Y: EndpointSynchronization> Clone for EndpointLink<M, Y> {
    fn clone(&self) -> Self {
        self.core.endpoint_link()
    }
}

impl<M: LinkSum, Y: EndpointSynchronization> Drop for EndpointLink<M, Y> {
    fn drop(&mut self) {
        if self.core.shared.uses.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.core.shared.unused.wake();
        }
    }
}

impl<M: LinkSum, Y: EndpointSynchronization> fmt::Debug for EndpointLink<M, Y> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointLink")
            .field("id", &self.core.shared.id)
            .finish_non_exhaustive()
    }
}

impl<M: LinkSum, Y: EndpointSynchronization> Link for EndpointLink<M, Y> {
    type Local = M::Local;
    type Peer = M::Peer;
    /// The member's payload, in the sum of the members' payloads.
    type LentPayload<'a>
        = LentPayloadSum<M::LentPayload<'a>>
    where
        Self: 'a;
    type Instant = M::Instant;
    /// The member's reason for ending, in the sum of the members'
    /// reasons, wrapped to be one error.
    type RecvError = PartsError<M::RecvError>;
    type Recv<'a>
        = impl Future<Output = Result<ReceivedDatagram<Self::LentPayload<'a>, Self>, Self::RecvError>>
        + 'a
    where
        Self: 'a;
    type Ended = impl Future<Output = Self::RecvError>;
    type MaxDatagramSizeError = M::MaxDatagramSizeError;
    type SendError = M::SendError;
    type Send<'a> = M::Send<'a>;
    type MaxDatagramSizeChanged = M::MaxDatagramSizeChanged;
    /// The member's reason for not giving the link, in the sum of the
    /// members', or that the endpoint or the binding's driver is done.
    type ConnectBesideError = EndpointLinkConnectBesideError<M::ConnectBesideError>;
    type ConnectBeside = impl Future<Output = Result<Self, Self::ConnectBesideError>>;

    fn id(&self) -> &LinkId<M::Local, M::Peer> {
        self.core.id()
    }

    fn allows_any_first_byte(&self) -> bool {
        self.core.shared.accepts_clear
    }
    fn may_mark_ecn(&self) -> bool {
        self.core.member.may_mark_ecn()
    }

    fn max_datagram_size(&self) -> Result<usize, M::MaxDatagramSizeError> {
        self.core.member.max_datagram_size()
    }

    fn recv(&self) -> Self::Recv<'_> {
        let recv = self.core.recv();
        async move { recv.await.map_err(PartsError) }
    }

    fn ended(&self) -> Self::Ended {
        let ended = self.core.member.ended();
        async move { PartsError(ended.await) }
    }

    fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> M::Send<'a> {
        self.core.member.send(batch)
    }

    fn max_datagram_size_changed(&self) -> M::MaxDatagramSizeChanged {
        self.core.member.max_datagram_size_changed()
    }

    fn datagram_size_conclusion(&self) -> usize {
        self.core.member.datagram_size_conclusion()
    }

    fn record_datagram_size_confirmed(&self, size: usize) {
        self.core.member.record_datagram_size_confirmed(size);
    }

    fn record_datagram_size_lowered(&self, size: usize) {
        self.core.member.record_datagram_size_lowered(size);
    }

    /// Gives `None` when the member does and when `peer` is of another
    /// member of the sum than this link. The future checks that the
    /// endpoint is open and the binding's driver is running both before
    /// polling the member and when admitting the link it gives.
    fn connect_beside(&self, peer: M::Peer) -> Option<Self::ConnectBeside> {
        let connect = self.core.member.connect_beside(peer)?;
        let registry = self.core.shared.registry.clone();
        Some(async move {
            if registry.endpoint_closed() || registry.driver_ended() {
                return Err(registry.refusal());
            }
            let member = connect
                .await
                .map_err(EndpointLinkConnectBesideError::Member)?;
            if registry.endpoint_closed() {
                return Err(registry.refusal());
            }
            registry
                .admit(member, Admitted::Connected)
                .map_err(|DriverEnded| registry.refusal())
        })
    }
}

/// Why an [`EndpointLink`] did not give a link beside it; `Es` is the sum of
/// the reasons of the members of the endpoint's links, one member for each
/// link type.
#[derive(Debug)]
pub enum EndpointLinkConnectBesideError<Es> {
    /// The link of the binding could not be got, for its own reason: it
    /// shows as that reason.
    Member(Es),
    /// The endpoint has been closed.
    EndpointClosed(EndpointClosedError),
    /// The driver of the link's binding has ended or been dropped: the
    /// endpoint receives on no link of the binding any more.
    BindingStopped,
}

impl<Es: ErrorSum> fmt::Display for EndpointLinkConnectBesideError<Es> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Member(reason) => fmt::Display::fmt(reason.as_error(), f),
            Self::EndpointClosed(_) => {
                f.write_str("getting a link beside one on a closed endpoint")
            }
            Self::BindingStopped => f.write_str("getting a link beside one of a stopped binding"),
        }
    }
}

impl<Es: ErrorSum + fmt::Debug> Error for EndpointLinkConnectBesideError<Es> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Member(reason) => reason.as_error().source(),
            Self::EndpointClosed(source) => Some(source),
            Self::BindingStopped => None,
        }
    }
}

impl<M: LinkSum, Y: EndpointSynchronization> LinkRegistry<M, Y> {
    /// Why no link is admitted: the endpoint has been closed, which is the
    /// reason when it has been, or the driver has ended without it.
    fn refusal<Es>(&self) -> EndpointLinkConnectBesideError<Es> {
        if self.endpoint_closed() {
            EndpointLinkConnectBesideError::EndpointClosed(EndpointClosedError)
        } else {
            EndpointLinkConnectBesideError::BindingStopped
        }
    }
}

/// The payload an [`EndpointLink`] lends: the sum `S` of its members'
/// payloads, which dereferences to the bytes of the one it holds.
///
/// Like each member's, it borrows the link it came from, and dropping it
/// gives the datagram back to the member that lent it.
pub struct LentPayloadSum<S>(S);

impl<S: LentBytes> Deref for LentPayloadSum<S> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.0.bytes()
    }
}

impl<S: LentBytes> DerefMut for LentPayloadSum<S> {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.0.bytes_mut()
    }
}

impl<S: LentBytes> fmt::Debug for LentPayloadSum<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LentPayloadSum").field(&&**self).finish()
    }
}

pub(crate) mod sum;

#[cfg(test)]
mod tests;
