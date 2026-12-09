//! Accepting new Initial receivers through non-inline reflow
//!
//! A supported Initial that the routing domain may accept, or a supported
//! 0-RTT packet heading a datagram, which carries the destination connection
//! ID of the client's first Initial, is routed with the on-unclaimed finish
//! policy: delivery makes one more copy of the datagram, the reflow copy. If
//! no candidate claims, the last candidate to decide hands it as an
//! [`UnclaimedWork`] to the [`ReflowProvider`], synchronously and exactly
//! once, through the routing domain's [`ReflowHandoff`]. The provider only takes the work over: the next
//! round runs later, outside that call stack, when the outer layer passes the
//! work back to [`DatagramRouter::resume`](super::router::DatagramRouter::resume),
//! or first to
//! [`DatagramRouter::offer_to_existing_entries`](super::router::DatagramRouter::offer_to_existing_entries)
//! when it checks the work before resuming it.
//!
//! Nothing here requires `Send`. A routing domain used on one thread can
//! accept new Initials with local deliverers, datagrams and providers; a
//! domain shared between threads uses a `Send + Sync` provider, which makes
//! its [`ReflowHandoff`] `Send`, so that the candidates of its datagrams can
//! move between threads.
//!
//! Resuming prepares a new receiver with the [`InitialReceiverFactory`]
//! first, outside the index, and then rechecks the key of the Initial within
//! one entry access of the index:
//!
//! - entries that apply and had no chance at this datagram yet, including
//!   ones published since the last round, become the next round of
//!   candidates, again under the on-unclaimed policy;
//! - otherwise the prepared deliverer is published under the Initial
//!   association, and its registration immediately belongs to the prepared
//!   receiver, which receives the datagram by value;
//! - otherwise, when nothing could be prepared, the datagram is released.
//!
//! Two datagrams that both found nothing therefore never both create a
//! receiver blindly: whichever rechecks second finds the first one's new
//! entry and offers itself to it first. Unused prepared material is dropped
//! outside the index.

use alloc::sync::Arc;
use core::fmt;

use super::index::{OfferedRouteHistory, RouteIndex};
use super::interpretation::RecognizedInitial;
use crate::claim::finish::UnclaimedHandoff;
#[cfg(test)]
use crate::claim::queue::RefCellItemPoster;
use sakuya_link::ReceivedDatagram;

/// A datagram that no candidate claimed, with what routing needs to
/// continue.
///
/// It holds the reflow copy of the datagram, the route entries and interpretations
/// that already had their chance at it, and the Initial routing recognized.
/// The capabilities to look up, prepare and publish come from the router the
/// work is resumed with. Taking it over only moves ownership; dropping it
/// releases the datagram and its history. It is `Send` when the datagram is.
///
/// It also holds the ticket the provider gave for the copy
/// ([`ReflowProvider::admit_copy`]), which stays with the copy until the work
/// is dropped or resumed.
pub struct UnclaimedWork<Payload, Link: sakuya_link::Link, Ticket = ()> {
    datagram: ReceivedDatagram<Payload, Link>,
    offered: OfferedRouteHistory,
    initial: RecognizedInitial<Link::Local>,
    ticket: Option<Ticket>,
}

impl<Payload, Link: sakuya_link::Link, Ticket> UnclaimedWork<Payload, Link, Ticket> {
    /// The unclaimed datagram.
    pub fn datagram(&self) -> &ReceivedDatagram<Payload, Link> {
        &self.datagram
    }

    /// The Initial routing recognized in the datagram.
    pub fn initial(&self) -> &RecognizedInitial<Link::Local> {
        &self.initial
    }

    /// Returns the datagram, dropping the routing history and the ticket.
    pub fn into_datagram(self) -> ReceivedDatagram<Payload, Link> {
        self.datagram
    }

    pub(crate) fn from_parts(
        datagram: ReceivedDatagram<Payload, Link>,
        offered: OfferedRouteHistory,
        initial: RecognizedInitial<Link::Local>,
        ticket: Option<Ticket>,
    ) -> Self {
        Self {
            datagram,
            offered,
            initial,
            ticket,
        }
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        ReceivedDatagram<Payload, Link>,
        OfferedRouteHistory,
        RecognizedInitial<Link::Local>,
        Option<Ticket>,
    ) {
        (self.datagram, self.offered, self.initial, self.ticket)
    }

    #[cfg(test)]
    pub(crate) fn offered_len(&self) -> usize {
        self.offered.len()
    }
}

impl<Payload, Link: sakuya_link::Link, Ticket> fmt::Debug for UnclaimedWork<Payload, Link, Ticket>
where
    Link::Local: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnclaimedWork")
            .field("initial", &self.initial)
            .field("offered", &self.offered)
            .finish_non_exhaustive()
    }
}

/// The outside capability that takes over unclaimed work.
///
/// [`hand_off`](Self::hand_off) is called synchronously by the last candidate
/// of a group to decide, which may be anywhere downstream: in a connection
/// loop, in a cancelled future, while a record is dropped. It must take the work over
/// and return without continuing the work on that call stack: running the next
/// round inside the call, or from a waker it wakes inline, breaks the
/// contract. Running it later on the same thread, or on another thread even
/// before `hand_off` returns, is fine. It may also drop the work, which
/// releases the datagram. The signature cannot prove any of this; it is the
/// provider's contract.
///
/// The trait requires neither `Send` nor `Sync`. A provider shared by the
/// candidates of a routing domain used across threads must be both, so that
/// the domain's [`ReflowHandoff`] is `Send`.
pub trait ReflowProvider<Payload, Link: sakuya_link::Link> {
    /// What the provider gives for a reflow copy it admitted, kept with the
    /// copy until it is released. A provider that bounds what it holds gives
    /// a guard that gives the room back when dropped; one that does not
    /// gives `()`.
    type Ticket;

    /// Whether the provider takes a reflow copy of a datagram of `len`
    /// bytes, and with which ticket. Routing asks it before it makes the
    /// copy, once per datagram and round, under the on-unclaimed policy; a
    /// provider that holds no more than it can declines, and no copy is made.
    ///
    /// It runs while routing may be within an access of its index: it must
    /// not call back into routing, wait or run other author code.
    fn admit_copy(&self, len: usize) -> Option<Self::Ticket>;

    /// Takes over one round of unclaimed work.
    fn hand_off(&self, work: UnclaimedWork<Payload, Link, Self::Ticket>);

    /// Called, from where [`hand_off`](Self::hand_off) is, when no candidate
    /// claimed a datagram whose copy [`admit_copy`](Self::admit_copy)
    /// declined: there is no work to take over, and the datagram is lost.
    /// The same contract as for `hand_off` applies. The default does
    /// nothing.
    fn copy_refused(&self) {}
}

/// The unclaimed handoff of a routing domain that accepts new Initials.
///
/// Routing gives every acceptable Initial one of these: it carries the
/// domain's [`ReflowProvider`], the entries that already had a chance at the
/// datagram, the Initial routing recognized, and the provider's ticket for
/// the reflow copy once there is one. When the last candidate
/// decides and none claimed, it hands the reflow copy to the provider as
/// [`UnclaimedWork`]. Only routing
/// creates it; the type appears in the deliverer type of such a domain, as
/// [`DatagramDeliverer::Handoff`](crate::claim::deliverer::DatagramDeliverer::Handoff).
///
/// It is `Send` when the provider is `Send + Sync` and its ticket is `Send`.
pub struct ReflowHandoff<Provider, Local, Ticket = ()> {
    provider: Arc<Provider>,
    offered: OfferedRouteHistory,
    initial: RecognizedInitial<Local>,
    ticket: Option<Ticket>,
}

impl<Provider, Local, Ticket> ReflowHandoff<Provider, Local, Ticket> {
    /// A handoff for a datagram whose reflow copy has `ticket` already, when
    /// it has one: the copy of an earlier round, which the next round's copy
    /// replaces, keeps its ticket.
    pub(crate) fn new(
        provider: &Arc<Provider>,
        offered: OfferedRouteHistory,
        initial: RecognizedInitial<Local>,
        ticket: Option<Ticket>,
    ) -> Self {
        Self {
            provider: Arc::clone(provider),
            offered,
            initial,
            ticket,
        }
    }
}

impl<Payload, Link: sakuya_link::Link, Provider: ReflowProvider<Payload, Link>>
    UnclaimedHandoff<ReceivedDatagram<Payload, Link>>
    for ReflowHandoff<Provider, Link::Local, Provider::Ticket>
{
    fn admit_copy(&mut self, len: usize) -> bool {
        if self.ticket.is_some() {
            return true;
        }
        self.ticket = self.provider.admit_copy(len);
        self.ticket.is_some()
    }

    fn hand_off(self, datagram: ReceivedDatagram<Payload, Link>) {
        self.provider.hand_off(UnclaimedWork {
            datagram,
            offered: self.offered,
            initial: self.initial,
            ticket: self.ticket,
        });
    }

    fn copy_refused(self) {
        self.provider.copy_refused();
    }
}

impl<Provider, Local: fmt::Debug, Ticket> fmt::Debug for ReflowHandoff<Provider, Local, Ticket> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReflowHandoff")
            .field("initial", &self.initial)
            .field("offered", &self.offered)
            .finish_non_exhaustive()
    }
}

/// Builds receivers for Initials that no existing receiver claimed, for the
/// routing domain of the index `Index`.
///
/// The router calls it outside every access of the index.
pub trait InitialReceiverFactory<Payload, Link: sakuya_link::Link, Index: RouteIndex<Link::Local>> {
    /// The receiver this factory prepares.
    type Receiver: InitialDatagramReceiver<Payload, Link, Index>;

    /// Whether the routing domain may create a receiver for this Initial at
    /// all, for example given the datagram size the protocol requires.
    ///
    /// When it returns `false`, the Initial is still offered to every existing
    /// entry, as any other datagram, and released if they all exit.
    fn admits(
        &self,
        initial: &RecognizedInitial<Link::Local>,
        datagram: &ReceivedDatagram<&[u8], Link>,
    ) -> bool;

    /// Prepares a receiver whose deliverer can receive as soon as it is
    /// published; `None` when none can be made now.
    ///
    /// Preparation happens before the recheck and may be wasted when an
    /// existing entry turns out to apply; the prepared receiver is then
    /// dropped.
    fn prepare(
        &self,
        initial: &RecognizedInitial<Link::Local>,
    ) -> Option<PreparedReceiver<Index::Target, Self::Receiver>>;
}

/// A deliverer ready to be published, and the receiver that will hold its
/// registration.
pub struct PreparedReceiver<Target: ?Sized, Receiver> {
    deliverer: Arc<Target>,
    receiver: Receiver,
}

impl<Target: ?Sized, Receiver> PreparedReceiver<Target, Receiver> {
    /// Pairs a deliverer with its receiver.
    ///
    /// The deliverer must already be able to take deliveries: once published,
    /// another datagram may reach it before the first one reaches the
    /// receiver.
    pub fn new(deliverer: Arc<Target>, receiver: Receiver) -> Self {
        Self {
            deliverer,
            receiver,
        }
    }

    pub(crate) fn into_parts(self) -> (Arc<Target>, Receiver) {
        (self.deliverer, self.receiver)
    }
}

impl<Target: ?Sized, Receiver> fmt::Debug for PreparedReceiver<Target, Receiver> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedReceiver").finish_non_exhaustive()
    }
}

/// The datagram receiver of a newly published Initial entry of the index
/// `Index`.
pub trait InitialDatagramReceiver<Payload, Link: sakuya_link::Link, Index: RouteIndex<Link::Local>>
{
    /// Takes over the registration of the new entry and the first datagram.
    ///
    /// The receiver now owns the registration and is responsible for revoking
    /// it when it rejects the connection attempt, fails, or closes. The first
    /// datagram, the reflow copy, is the receiver's alone; it was not a
    /// candidate of the new deliverer. Nothing about it is authenticated.
    fn receive_first(
        self,
        registration: Index::Registration,
        datagram: ReceivedDatagram<Payload, Link>,
        initial: RecognizedInitial<Link::Local>,
    );
}

/// The capability to accept new Initial receivers: a receiver factory and a
/// reflow provider.
///
/// A router with this acceptance hands unclaimed Initials off through a
/// [`ReflowHandoff`] carrying `Provider`; the deliverers of its routing domain
/// name that handoff as their
/// [`Handoff`](crate::claim::deliverer::DatagramDeliverer::Handoff). Neither
/// the factory nor the provider needs to be `Send`.
pub struct InitialAcceptance<Factory, Provider> {
    factory: Factory,
    provider: Arc<Provider>,
}

impl<Factory, Provider> InitialAcceptance<Factory, Provider> {
    /// Accepts with `factory`, handing unclaimed work to `provider`.
    pub fn new(factory: Factory, provider: Arc<Provider>) -> Self {
        Self { factory, provider }
    }

    pub(crate) fn factory(&self) -> &Factory {
        &self.factory
    }

    pub(crate) fn provider(&self) -> &Arc<Provider> {
        &self.provider
    }
}

impl<Factory, Provider> fmt::Debug for InitialAcceptance<Factory, Provider> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitialAcceptance").finish_non_exhaustive()
    }
}

// Queues reflow work for the outer layer to resume later, in the tests:
// posting never runs the next round, the owner of the matching queue takes
// the work out and resumes it on its own stack.
#[cfg(test)]
impl<Payload, Link: sakuya_link::Link> ReflowProvider<Payload, Link>
    for RefCellItemPoster<UnclaimedWork<Payload, Link>>
{
    type Ticket = ();

    fn admit_copy(&self, _len: usize) -> Option<()> {
        Some(())
    }

    fn hand_off(&self, work: UnclaimedWork<Payload, Link>) {
        self.post(work);
    }
}
