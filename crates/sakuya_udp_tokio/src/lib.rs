//! UDP link bindings and links for sakuya over a tokio runtime.
//!
//! A [`UdpLinkDriver`] reads the interfaces and addresses of the host, and
//! gives a binding for each [`UdpBindingRequest`]: one address, one
//! interface, or the whole host. When what a binding covers is gone the
//! binding ends; when an interface is disconnected, or an address of a
//! binding that covers others is gone, the links on it end.
//!
//! A [`UdpBinding`] is one UDP socket, or, for the whole host, one on each
//! interface, all on the same port, which it opens and closes as interfaces
//! come and go; on macOS and Windows it has one for each address
//! ([`UdpLinkDriver::bind`]). By default it only connects to specified peers.
//! With [`UdpBindingConfig::server`] it takes new links as datagrams from new peers
//! arrive ([`AcceptingLinkBinding`](sakuya_link::AcceptingLinkBinding))
//! and sets up links to the peers it is asked to reach
//! ([`ConnectingLinkBinding`](sakuya_link::ConnectingLinkBinding)); each
//! [`UdpLink`] is one peer, from one local address, and all of them share
//! the sockets. The links report the instants of their arrivals and sends on
//! the clock the binding was given, which the endpoint composed with them
//! uses as well.
//!
//! When the socket's no-fragment option succeeds, it prevents fragmentation.
//! Otherwise see [`max_datagram_size`](struct.UdpLink.html#method.max_datagram_size) for the
//! reduced limit. The socket reads and marks ECN and sends each link's
//! datagrams through the link's interface. On Linux it takes IPv4 on an IPv6
//! socket when it covers both, and batches with GSO and GRO when the kernel can;
//! Windows has GSO alone, macOS neither ([`UdpBinding`]). Because the kernel can
//! refuse a send for ECN or GSO with an error that a datagram or peer can
//! also cause, a [`UdpLink`] stops marking ECN only once an unmarked send goes
//! through, and pauses GSO only once a single-datagram send goes through, each
//! for itself alone; a paused link automatically probes GSO
//! again with exponential backoff after its cooldown and enough successful
//! single-datagram sends.
//!
//! A link's datagram size limit is taken from the MTU of its interface, on
//! Windows that for the peer's IP version, and follows it as it changes ([`UdpLink`]).
//!
//! A binding also ends when a socket of it fails or when its holder calls
//! [`end`](sakuya_link::LinkBinding::end); the reason is a
//! [`BindingEndedError`], which is also what its accepts and connects report
//! from then on; the receives and sends of its links report
//! [`LinkEndedError::BindingEnded`] with it. Every link of a binding ends with
//! it, and none is given by
//! [`connect_beside`](sakuya_link::Link::connect_beside) afterwards.
//!
//! Nothing runs in the background, and a host spawns nothing for the driver:
//! whatever waits on a binding or link also takes in the changes of the
//! network for all of them.
//!
//! Whichever receive or accept of a binding holds the reader's turn reads the
//! sockets for all of them, with the turn handed on when it is done or
//! dropped; a datagram read goes into the queue of its link, so a dropped
//! receive loses none. Datagrams that cannot be replied to (from port 0, or
//! to a broadcast or multicast address) make no link, and the links not yet
//! accepted share one bound on the number and one on the bytes of the
//! datagrams they hold ([`UdpBindingConfig::max_unaccepted_datagrams`],
//! [`UdpBindingConfig::max_unaccepted_datagram_bytes`]).
//!
//! A receive lends the datagram's bytes ([`UdpLentPayload`]) and sends
//! borrow theirs. The sockets are read into large buffers, and the datagram of
//! a link that was accepted or connected to is a slice of one; a buffer is
//! reused once no slice of it is left, so a receiver drops what it was lent
//! as soon as it has used it. A datagram that arrives for a link not yet
//! accepted is copied into an allocation of its own size, so links that
//! wait pin no buffer.
//!
//! Linux, macOS and Windows are supported: on other targets the crate is empty. On
//! Linux, a binding of an interface or of the whole host takes Linux 5.7, or
//! `CAP_NET_RAW` ([`BindError::InterfaceNotPermitted`]).
//!
//! # macOS
//!
//! It takes macOS 15 or later. What is different there:
//!
//! - A binding has a socket for each address it covers, and only what it sends is
//!   kept to an interface ([`UdpLinkDriver::bind`]).
//! - A port below 1024 takes root, because each socket is bound to a specific
//!   address: [`BindError::Bind`] says that permission was denied.
//! - There is no GSO or GRO: each send carries one datagram
//!   ([`SendAcceptance`](sakuya_link::SendAcceptance)).
//! - An IPv4 address of one interface does not reach one of another interface of
//!   the same host. That concerns a binding of one address or one interface, and
//!   links made [beside](sakuya_link::Link::connect_beside) others. A binding of
//!   the whole host sends to such a peer from the peer's own address.
//! - From an IPv6 address on `lo0` nothing can be sent to other hosts, although
//!   what they send to it arrives: the first send of such a link reports
//!   [`SendDatagramError::Refused`].
//! - An interface whose cable is unplugged can keep its addresses and routes.
//!   If the system still reports it as running, links can still be made on it
//!   and the layers above have to notice the loss by their timeouts.
//! - In the App Sandbox the system does not tell that an interface was
//!   disconnected. The links on it then last until the interface is down or its
//!   addresses are gone, or until a timeout above them. Nor does it tell there of
//!   an IPv4 address added or removed beside another of its network: a binding has
//!   a socket at the new one only after another change, and the links of the
//!   removed one end when they send.
//!
//! Disconnecting an interface was tested with virtual interfaces, not by pulling a
//! cable.
//!
//! # Windows
//!
//! It takes Windows 10 version 2004 or Windows Server 2022, or later. What is
//! different there:
//!
//! - A binding has a socket for each address it covers, and only what it sends is
//!   kept to an interface ([`UdpLinkDriver::bind`]).
//! - There is GSO where the system has it, and no GRO: each receive gives one
//!   datagram.
//! - From an address of one interface nothing can be sent to an address of another
//!   interface of the same host, nor to a loopback one: the send reports
//!   [`SendDatagramError::Refused`], and the link goes on. That concerns a binding
//!   of one address or one interface, and links made
//!   [beside](sakuya_link::Link::connect_beside) others. A binding of the whole host
//!   sends to such a peer from the peer's own address.
//! - The system does not report every change of an MTU. A smaller one is found when
//!   it refuses a datagram as too large. A larger one is found only when something
//!   else changes on the network, and the size limits of the links stay lower until
//!   then.
//! - A disabled interface loses its addresses, those set by hand too, so a binding of
//!   one of them ends with [`BindingEndedError::AddressGone`], also when the interface
//!   is enabled again at once. A binding of the interface goes on, and so does one of
//!   the whole host. Their links on it end, and new ones can be made once it is enabled
//!   and the system has checked its addresses for duplicates, which takes a few
//!   seconds. An interface that is disabled when the driver is made is not found until
//!   it is enabled.
//! - Taking one IP version from an interface disconnects it: the links of the other
//!   version on it end too.
//!
//! Pulling a cable was not tested. It should end the links on the interface, and
//! leave the bindings of its addresses.

#![cfg_attr(
    any(target_os = "linux", target_os = "macos", windows),
    feature(impl_trait_in_assoc_type)
)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod binding;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod demux;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod driver;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod egress;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod end;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod gso;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod link;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod network;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod receive_pool;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod request;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod shared;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod sockets;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod sys;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use binding::{BindingEndedError, ConnectError, UdpBinding, UdpBindingConfig};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use driver::{BindError, BoundInterface, ReadInterfacesError, UdpLinkDriver};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use link::{LinkEndedError, SendDatagramError, SocketFailedError, UdpLentPayload, UdpLink};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use request::{
    InterfaceIndex, InterfaceSelector, IpVersions, UdpBindingRequest, UdpBindingScope,
};
