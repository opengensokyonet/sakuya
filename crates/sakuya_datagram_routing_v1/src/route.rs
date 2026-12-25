//! Datagram routing: from a received datagram to its claim candidates
//!
//! A link's datagram dispatcher receives each complete UDP datagram, with the
//! facts of its arrival, as a [`ReceivedDatagram`] and passes it to
//! [`DatagramRouter::route`] or [`DatagramRouter::route_with`]. The latter
//! gives [direct misses](router::Unmatched) to the caller for that datagram
//! in place of the version and stateless reset services.
//! Routing keeps the receive registrations of one routing domain in a
//! [`RouteIndex`], recognizes the first packet of the datagram, finds every
//! route entry that applies, and delivers one claim candidate per entry
//! through the [claim mechanism](crate::claim). Delivery completing means only
//! that routing handed the candidates over; it does not mean that anything
//! was claimed, authenticated, accepted or processed. Routing never advances
//! TLS and never updates acknowledgements, packet numbers, flow control or
//! path validation.
//!
//! # Associations and the index
//!
//! A route entry is found under a [`MatchAssociation`]: a local connection ID,
//! an Initial destination connection ID, or the zero-length connection ID on
//! this side's end of the arrival link. Every kind holds any number of entries; each registration is
//! its own [`DatagramRouteEntry`] with its own identity, published together
//! with its [`RouteMatcher`] and its erased deliverer. The datagram receiver
//! holds the index's [registration](index::RouteIndex::Registration) and revokes
//! exactly its entry by dropping it. Revoking stops new lookups from finding the entry; candidates
//! already delivered keep the original deliverer.
//!
//! # Interpretations
//!
//! A [`FirstPacketInterpretation`] states how a candidate reads the first
//! packet. Long headers state their connection IDs; for short headers a
//! [`ConnectionIdRecognizer`] yields every applicable destination connection
//! ID length, zero included only when it says so. The same entry under two
//! interpretations is two chances; the same entry and interpretation found
//! twice is one.
//!
//! # One round
//!
//! All recognition, lookup and delivery happen while the link still lends
//! the datagram, on the receive loop's stack. The complete set of entries is
//! frozen, the index is left, the light candidate objects are built, and only
//! then is each deliverer called, to copy the datagram into its receiver.
//! Entries registered after the freeze do not join the round. Delivery of
//! an admissible Initial or 0-RTT with no local connection ID match uses
//! the on-unclaimed finish policy. Other deliveries use last takes.
//!
//! # Accepting new Initials
//!
//! With no candidates for an admissible Initial or 0-RTT, the provider
//! [borrows the datagram](acceptance::ReflowProvider::borrow_initial) and can choose
//! whether to keep a copy. With candidates, if none claims, the last to decide
//! hands an [`UnclaimedWork`], holding the reflow copy of the datagram, to
//! the configured [`ReflowProvider`] through the domain's [`ReflowHandoff`],
//! without continuing on that call stack. The outer layer
//! later passes it to [`DatagramRouter::resume`], which prepares a receiver,
//! rechecks the Initial's key within one entry access, and either offers the
//! datagram to entries that had no chance yet, publishes the prepared
//! receiver, or releases the datagram. See [`InitialAcceptance`]. An outer
//! layer that checks the work before it resumes it, as a server endpoint's
//! stateless steps do, first passes it to
//! [`DatagramRouter::offer_to_existing_entries`], which offers it to the existing
//! entries only and gives it back when there are none, so that the check
//! runs only on a datagram that no entry published since the handoff takes.
//!
//! # Stateless resets
//!
//! Before any of this, the last 16 bytes of a datagram are checked by the
//! configured [`StatelessResetDetector`]; a hit ends ordinary routing. A
//! datagram that begins with a short header an entry applies to is delivered
//! **unchecked**: its receiver must check it when the first packet does not
//! open ([`DatagramRouter::route`]).
//!
//! Sending a stateless reset is a separate matter: a short header datagram
//! whose lookups found no entry, read with a non-empty destination connection
//! ID, goes to the configured [`StatelessResetService`] with
//! [`DatagramRouter::route`] or to the caller with [`DatagramRouter::route_with`].
//!
//! [`DatagramRouter::route`]: router::DatagramRouter::route
//! [`DatagramRouter::route_with`]: router::DatagramRouter::route_with
//! [`DatagramRouter::resume`]: router::DatagramRouter::resume
//! [`DatagramRouter::offer_to_existing_entries`]: router::DatagramRouter::offer_to_existing_entries
//! [`ReceivedDatagram`]: sakuya_link::ReceivedDatagram
//! [`RouteIndex`]: index::RouteIndex
//! [`MatchAssociation`]: association::MatchAssociation
//! [`DatagramRouteEntry`]: index::DatagramRouteEntry
//! [`RouteMatcher`]: association::RouteMatcher
//! [`FirstPacketInterpretation`]: interpretation::FirstPacketInterpretation
//! [`ConnectionIdRecognizer`]: recognizer::ConnectionIdRecognizer
//! [`UnclaimedWork`]: acceptance::UnclaimedWork
//! [`ReflowProvider`]: acceptance::ReflowProvider
//! [`ReflowHandoff`]: acceptance::ReflowHandoff
//! [`InitialAcceptance`]: acceptance::InitialAcceptance
//! [`StatelessResetDetector`]: reset::StatelessResetDetector
//! [`StatelessResetService`]: router::StatelessResetService

pub mod acceptance;
pub mod association;
pub mod index;
pub mod interpretation;
pub mod recognizer;
pub mod reset;
pub mod router;

#[cfg(test)]
mod tests;
