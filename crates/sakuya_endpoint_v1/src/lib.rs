#![feature(associated_type_defaults)]
#![feature(impl_trait_in_assoc_type)]
#![forbid(unsafe_code)]
//! QUIC endpoints for sakuya.
//!
//! An [endpoint](endpoint::Endpoint) shares a routing domain across link
//! bindings. The host runs a [driver](binding::BindingDriver) for each
//! binding. Routing gives datagrams with no recipient to the host's
//! [receiver](unmatched::ReceiveUnmatched). The host can use independent
//! [queues](unmatched::queue) and [tasks](unmatched::serving) for new
//! attempts and Version Negotiation, or supply its own receiver.
//!
//! When serving new attempts, keep taking input while earlier registrations
//! wait for an Initial. A later Initial may already be in the queue behind
//! the 0-RTT datagram that created its receiver. Run the stateless reply
//! tasks independently and bound the outstanding waits in the host.
//!
//! Choose a server configuration once a registered attempt
//! [has an Initial](incoming::registered::ReadyInput), or a client
//! configuration on an [outgoing link](outgoing::OutgoingLink).
//! Starting either returns a [driver and handshake authority](sakuya_connection::v1::handshake::Started).
//! The endpoint does not run the handshake: the application configures it
//! and runs it alongside the driver. Closing the endpoint stops new
//! connections and interrupts pending input waits.
//! Existing connections continue until they end.
//!
//! - [`choices`]: what an endpoint is composed with, and the types of its
//!   routing domain, among them the datagram receiver of its connections.
//! - [`role`]: the server and client roles chosen per connection.
//! - [`synchronization`]: how the endpoint's state is synchronized, a
//!   family the host chooses, and the wrapper of its state.
//! - [`config`]: the configuration of the endpoint and its roles, and the
//!   checks it passes.
//! - [`part`]: the parts of an endpoint, standing for the parts of its
//!   connections, the configuration of each, and how the connection's start
//!   values are made from it; [`v1`] is QUIC version 1's.
//! - [`endpoint`], [`unmatched`], [`incoming`], [`outgoing`]: the endpoint,
//!   the host receiver and the incoming and outgoing connections.
//! - [`passthrough`]: what an incoming connection hands off when the server
//!   forwards its datagrams instead of starting local I/O: what
//!   it takes to build the first flight again for the other server, and a
//!   receiver of the client's later datagrams. The proof of concept, a Relay
//!   that serves one name and forwards another from the same socket, is the
//!   test `forwarding`, which needs the package's feature
//!   `passthrough_experiment`.
//! - [`domain`]: what bindings and connections of one endpoint share.
//! - [`address_token`]: address validation tokens, issued in Retry packets and
//!   NEW_TOKEN frames and validated when a client returns them
//!   ([RFC 9000 §8.1]); [`address_token::AeadAddressTokens`] seals them with
//!   an AEAD under a key derived for each token.
//! - [`retry`]: the Retry packet a server sends before it keeps any state, and
//!   the policy that decides when to send one.
//! - [`stateless_check`]: the initial checks before registration.
//! - [`invalid_token`]: the Initial packet that closes a connection attempt
//!   with INVALID_TOKEN when a client returns a Retry token that does not
//!   validate.
//! - [`version_negotiation`]: the Version Negotiation packet a server sends
//!   for a version it does not support ([RFC 9000 §6]).
//! - [`send_set`]: a bounded set of sends for a host-managed reply task.
//! - [`quota`]: shared byte budgets and suggested limits for host tasks.
//! - [`dropped_input`]: what an endpoint dropped of that work, counted by
//!   the bound that was reached.
//! - [`zero_length`]: the local ends on which a connection uses
//!   zero-length local connection IDs, and the recognizer that reads short
//!   headers there accordingly.
//! - [`client_token`]: where a client keeps the tokens servers gave it for
//!   later connections.
//! - [`link`]: the endpoint's link, the sum of the links of its bindings.
//! - [`binding`]: the driver of each link binding, which takes the binding's
//!   new links and receives on each of them.
//!
//! [RFC 9000 §6]: https://www.rfc-editor.org/rfc/rfc9000.html#section-6
//! [RFC 9000 §8.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1

extern crate alloc;

pub mod address_token;
pub mod binding;
pub mod choices;
pub mod client_token;
pub mod config;
mod connection;
pub mod domain;
pub mod dropped_input;
pub mod endpoint;
pub mod incoming;
pub mod invalid_token;
pub mod issuer;
pub mod link;
pub mod outgoing;
pub mod part;
pub mod passthrough;
pub mod quota;
pub mod retry;
pub mod role;
pub mod send_set;
pub mod stateless_check;
pub mod synchronization;
pub mod unmatched;
pub mod v1;
pub mod version_negotiation;
pub mod version_negotiation_part;
pub mod zero_length;

#[cfg(test)]
mod memory_link;
#[cfg(test)]
mod test_link;

use core::task::{Context, Poll};
use futures_util::task::AtomicWaker;

/// Attempts `try_take`; if `None`, registers `cx.waker()` on `waker` and
/// checks once more so an item published before registration is not missed.
pub(crate) fn poll_after_register<T>(
    waker: &AtomicWaker,
    cx: &mut Context<'_>,
    mut try_take: impl FnMut() -> Option<T>,
) -> Poll<T> {
    if let Some(item) = try_take() {
        return Poll::Ready(item);
    }
    waker.register(cx.waker());
    // An item published between the first look and registration woke no one;
    // look again.
    match try_take() {
        Some(item) => Poll::Ready(item),
        None => Poll::Pending,
    }
}
