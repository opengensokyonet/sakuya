//! UDP link bindings and links for sakuya over a tokio runtime.
//!
//! A [`UdpBinding`] is one UDP socket. It takes new links as datagrams from
//! new peers arrive ([`AcceptingLinkBinding`](sakuya_link::AcceptingLinkBinding))
//! and sets up links to the peers it is asked to reach
//! ([`ConnectingLinkBinding`](sakuya_link::ConnectingLinkBinding)); each
//! [`UdpLink`] is one peer, from one local address, and all of them share
//! the socket. The links report the instants of their arrivals and sends on
//! the clock the binding was given, which the endpoint composed with them
//! uses as well.
//!
//! The socket does not fragment and ignores the path MTU the kernel learns,
//! reads and marks ECN, takes IPv4 on an IPv6 socket bound to the unspecified
//! address, and batches with GSO and GRO when the kernel can
//! ([`UdpBinding`]). Because the kernel can refuse a send for ECN or GSO with
//! an error that a datagram or peer can also cause, the binding stops marking
//! ECN only once an unmarked send goes through, and a [`UdpLink`] pauses GSO
//! for itself alone only once a single-datagram send goes through; a paused
//! link automatically probes GSO again with exponential backoff after its
//! cooldown and enough successful single-datagram sends.
//!
//! Whichever receive or accept of a binding holds the reader's turn reads the
//! socket for all of them, with the turn handed on when it is done or
//! dropped; a datagram read goes into the queue of its link, so a dropped
//! receive loses none. Datagrams that cannot be replied to (from port 0, or
//! to a broadcast or multicast address) make no link, and the links not yet
//! accepted share one bound on the number and one on the bytes of the
//! datagrams they hold ([`UdpBindingConfig::max_unaccepted_datagrams`],
//! [`UdpBindingConfig::max_unaccepted_datagram_bytes`]).
//!
//! A receive lends the datagram's bytes ([`UdpLentPayload`]) and sends
//! borrow theirs. The socket is read into large buffers, and the datagram of
//! a link that was accepted or connected to is a slice of one; a buffer is
//! reused once no slice of it is left, so a receiver drops what it was lent
//! as soon as it has used it. A datagram that arrives for a link not yet
//! accepted is copied into an allocation of its own size, so links that
//! wait pin no buffer.
//!
//! Only Linux is supported: on other targets the crate is empty.

#![cfg_attr(target_os = "linux", feature(impl_trait_in_assoc_type))]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(target_os = "linux")]
mod binding;
#[cfg(target_os = "linux")]
mod link;
#[cfg(target_os = "linux")]
mod receive_pool;
#[cfg(target_os = "linux")]
mod shared;
#[cfg(target_os = "linux")]
mod sys;

#[cfg(target_os = "linux")]
pub use binding::{ConnectError, UdpBinding, UdpBindingConfig};
#[cfg(target_os = "linux")]
pub use link::{
    LinkEndedError, SendDatagramError, SocketFailedError, UdpLentPayload, UdpLink, UdpLocal,
};
#[cfg(target_os = "linux")]
pub use sys::BindError;
