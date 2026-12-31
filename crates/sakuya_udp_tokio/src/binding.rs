//! The binding: UDP sockets on one port, with the links of their peers.

use core::{
    future::{Future, Ready},
    net::{IpAddr, SocketAddr},
    pin::pin,
};
use std::sync::Arc;

use futures_util::future::{Either, select};
use nitori_clock::MonotonicClock;
use sakuya_link::{AcceptingLinkBinding, BindingId, ConnectingLinkBinding, LinkBinding};
use snafu::{OptionExt, Snafu};

use crate::{
    BoundInterface, SocketFailedError, UdpLink,
    driver::link_local,
    network::{Route, Tie},
    request::InterfaceIndex,
    shared::{Shared, on_interface},
    sys,
};

/// Whether a [`UdpBinding`] takes new peers, and what it keeps.
///
/// The default is [`client`](Self::client). Use [`server`](Self::server)
/// to accept links from previously unknown peers.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UdpBindingConfig {
    /// Whether datagrams from a peer with no link make a new link for
    /// [`accept`](AcceptingLinkBinding::accept). Without it, the binding
    /// only reaches the peers it is asked to connect to and drops the
    /// datagrams of any other. Disabled by default. Enable it only when
    /// someone will accept the queued links.
    pub accept_new_peers: bool,
    /// How many new links may wait to be accepted; datagrams from further
    /// new peers are dropped meanwhile. Default: 1024.
    pub max_unaccepted_links: usize,
    /// How many datagrams may wait, in all the links not yet accepted
    /// together; more for those links are dropped. A link stops counting
    /// against it once it is accepted, or connected to. Default: 1024.
    pub max_unaccepted_datagrams: usize,
    /// How many bytes the datagrams waiting in all the links not yet
    /// accepted may take together, as [`max_unaccepted_datagrams`] bounds
    /// their number; a datagram that would go past it is dropped. A link
    /// stops counting against it once it is accepted, or connected to: the
    /// datagrams it holds then are its own. Default: 2 MiB.
    ///
    /// Each of those datagrams is a copy in an allocation of its own size,
    /// so a link that waits pins no buffer the socket is read into.
    ///
    /// [`max_unaccepted_datagrams`]: Self::max_unaccepted_datagrams
    pub max_unaccepted_datagram_bytes: usize,
    /// How many datagrams may wait in one link to be received; more are
    /// dropped. Default: 256.
    ///
    /// Those of a link that was accepted or connected to are slices of the
    /// buffers the socket is read into, which are reused once no slice of
    /// them is left: a link whose receiver falls behind keeps those
    /// buffers from being reused.
    pub max_queued_datagrams: usize,
}

impl Default for UdpBindingConfig {
    fn default() -> Self {
        Self::client()
    }
}

impl UdpBindingConfig {
    /// Connect to known peers and discard datagrams from unknown peers.
    #[must_use = "pass the configuration to the UDP link driver"]
    pub fn client() -> Self {
        Self {
            accept_new_peers: false,
            max_unaccepted_links: 1024,
            max_unaccepted_datagrams: 1024,
            max_unaccepted_datagram_bytes: 2 * 1024 * 1024,
            max_queued_datagrams: 256,
        }
    }

    /// Accept new peers as well as connecting to peers on request.
    #[must_use = "pass the configuration to the UDP link driver"]
    pub fn server() -> Self {
        Self {
            accept_new_peers: true,
            ..Self::client()
        }
    }
}

#[test]
fn accepting_new_peers_requires_opt_in() {
    let config = UdpBindingConfig::default();
    assert!(!config.accept_new_peers);
    assert_eq!(config, UdpBindingConfig::client());
    assert!(UdpBindingConfig::server().accept_new_peers);
}

/// Why a [`UdpBinding`] ended: its
/// [`EndReason`](LinkBinding::EndReason), and, since every link of it ends
/// with it, the error that its links, and what the binding itself is asked
/// after the end, give.
///
/// The first reason is the one kept.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[non_exhaustive]
pub enum BindingEndedError {
    /// The holder of the binding ended it
    /// ([`end`](LinkBinding::end)).
    #[snafu(display("the binding was ended by its holder"))]
    Requested,
    /// A socket of the binding failed for good. The loss of an interface is no
    /// such failure.
    #[snafu(display("the binding ended because its socket failed"), context(false))]
    SocketFailed {
        /// The failure of the socket.
        source: SocketFailedError,
    },
    /// The one address the binding covers left its interface. Linux takes the
    /// IPv6 addresses from an interface that is taken down, and leaves the
    /// IPv4 ones. macOS reports the IPv4 ones as gone then, and leaves the
    /// IPv6 ones; it also does so when an IPv4 address is set again as it was.
    /// Windows takes the addresses from an interface that is disabled.
    #[snafu(display("the binding ended because {address} left its interface"))]
    AddressGone {
        /// The address.
        address: IpAddr,
    },
    /// The one interface the binding covers is gone.
    #[snafu(display("the binding ended because interface number {interface} is gone"))]
    InterfaceGone {
        /// The interface.
        interface: InterfaceIndex,
    },
}

/// A link could not be set up by [`UdpBinding::connect`].
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
#[non_exhaustive]
pub enum ConnectError {
    /// The binding covers no address that reaches the peer: the peer is of
    /// an IP version it does not cover, or a link-local address on another
    /// interface, or without its interface where the binding has several.
    #[snafu(display("the binding cannot reach {peer}"))]
    Unreachable {
        /// The peer.
        peer: SocketAddr,
    },
    /// The system has no route to the peer from what the binding covers, or
    /// one from an address that no interface the binding covers has. A
    /// route through an interface known to be disconnected also fails
    /// with [`std::io::ErrorKind::NetworkDown`]. On a
    /// binding of one interface, Linux takes an IPv4 peer without a route for
    /// one directly on that interface.
    #[snafu(display("no local address routes to {peer}"))]
    NoRoute {
        /// The peer.
        peer: SocketAddr,
        /// The error of the lookup.
        source: std::io::Error,
    },
    /// The binding has ended.
    #[snafu(display("the binding has ended"), context(false))]
    Ended {
        /// Why the binding ended.
        source: BindingEndedError,
    },
}

/// A UDP port as a link binding, given by a
/// [`UdpLinkDriver`](crate::UdpLinkDriver): each peer it exchanges datagrams
/// with, from each local address, is one [`UdpLink`].
///
/// Its links report instants on `C`, the clock the endpoint composed with
/// them uses as well.
///
/// It ends when the one address or interface it covers is gone. When an
/// interface is disconnected, only the links on it end.
///
/// It has one socket that receives, except that a binding of the whole host has
/// one on each interface, and that on macOS and Windows every binding has one for
/// each address ([`UdpLinkDriver::bind`](crate::UdpLinkDriver::bind)). An interface
/// or address where that could not be opened neither receives nor sends, and the
/// binding goes on without it.
///
/// When the no-fragment option succeeds for the IP version, IPv4
/// datagrams carry DF and IPv6 ones are
/// not fragmented locally; on Linux and Windows, neither follows the path MTU the
/// kernel learns from ICMP. If the option fails, see
/// [`max_datagram_size`](struct.UdpLink.html#method.max_datagram_size) for the reduced limit.
/// The socket reads the ECN codepoint of what arrives, marks what
/// it sends, and batches with GSO and GRO when the kernel can. A [`UdpLink`] whose
/// marked send was refused marks no more if an unmarked one goes through; one that
/// fell back from GSO probes it again after a cooldown and enough successful
/// single-datagram sends. macOS has neither GSO nor
/// GRO, and on Windows there is no GRO.
///
/// Dropping the binding stops accepting new peers and releases queued
/// links locally. Links already handed out keep working until they or
/// the binding end.
#[must_use = "dropping the binding stops acceptance and releases queued links"]
pub struct UdpBinding<C: MonotonicClock + 'static> {
    shared: Arc<Shared<C>>,
    interface: Option<BoundInterface>,
}

impl<C: MonotonicClock + 'static> UdpBinding<C> {
    pub(crate) fn new(shared: Arc<Shared<C>>, interface: Option<BoundInterface>) -> Self {
        Self { shared, interface }
    }

    /// The interface the binding follows: the one it covers, or the one that
    /// has the one address it covers. `None` for a binding of the whole host.
    #[must_use]
    pub fn interface(&self) -> Option<&BoundInterface> {
        self.interface.as_ref()
    }

    /// The address the binding is bound to, with the port the system chose
    /// when the request asked for port 0.
    ///
    /// For a binding of an interface or the whole host, its IP address is the
    /// unspecified one. No link has that as its local end: each link's is the
    /// specific address its datagrams arrive at.
    #[must_use]
    pub fn local_address(&self) -> SocketAddr {
        self.shared.sockets.bound
    }

    #[cfg(test)]
    pub(crate) fn shared(&self) -> &Arc<Shared<C>> {
        &self.shared
    }

    async fn take_link(&self) -> Result<UdpLink<C>, BindingEndedError> {
        let shared = &self.shared;
        loop {
            let mut new_link = pin!(shared.new_link.notified());
            // In the queue before looking at the backlog: two links that come
            // before the wait is first polled would leave one permit, and
            // wake one of two accepts.
            new_link.as_mut().enable();
            if let Some(end) = shared.end.get() {
                return Err(end.clone());
            }
            if let Some(link) = shared.take_unaccepted() {
                return Ok(link);
            }
            let turn = pin!(shared.reader.acquire());
            if let Either::Right((Ok(permit), _)) = select(new_link, turn).await {
                shared.read(None).await;
                drop(permit);
            }
        }
    }

    fn connect_now(&self, peer: SocketAddr) -> Result<UdpLink<C>, ConnectError> {
        let shared = &self.shared;
        shared.network.refresh();
        if let Some(end) = shared.end.get() {
            return Err(end.clone().into());
        }
        let peer = sys::canonical(peer);
        if !shared.coverage.versions.include(peer.ip()) {
            return UnreachableSnafu { peer }.fail();
        }
        let (peer, only) = match shared.coverage.tie {
            Tie::Address(interface, address, _) => {
                return shared.connect_from(address, interface, peer);
            }
            Tie::Interface(interface, _) => {
                let peer = on_interface(peer, interface).context(UnreachableSnafu { peer })?;
                (peer, Some(interface))
            }
            Tie::Host => {
                // A link-local peer says which interface leads to it.
                let only = match peer {
                    SocketAddr::V6(v6) => InterfaceIndex::new(v6.scope_id()),
                    SocketAddr::V4(_) => None,
                };
                if only.is_none() && link_local(peer.ip()) {
                    return UnreachableSnafu { peer }.fail();
                }
                (peer, only)
            }
        };
        let Route { interface, source } = shared.outgoing(peer, only)?;
        shared.connect_link(source, interface, peer)
    }
}

impl<C: MonotonicClock + 'static> Drop for UdpBinding<C> {
    /// Takes no more new peers and releases links not yet accepted; links
    /// already delivered stay live.
    fn drop(&mut self) {
        let unaccepted = self.shared.demux().stop_accepting();
        // Outside the lock: dropping the last clone of a link takes it.
        drop(unaccepted);
    }
}

impl<C: MonotonicClock + 'static> LinkBinding for UdpBinding<C> {
    type Link = UdpLink<C>;
    type EndReason = BindingEndedError;
    type Ended = impl Future<Output = BindingEndedError>;

    fn id(&self) -> &BindingId {
        &self.shared.id
    }

    /// Ready when a socket has failed, the address or interface the binding
    /// covers is gone, or [`end`](Self::end) was called: whichever came first
    /// is the reason. Keeping this wait does not keep
    /// the sockets open.
    fn ended(&self) -> Self::Ended {
        let end = Arc::clone(&self.shared.end);
        let network = Arc::clone(&self.shared.network);
        let clock = self.shared.clock.clone();
        async move { network.during(&clock, end.reached()).await.clone() }
    }

    /// Ends the binding and all its links with
    /// [`BindingEndedError::Requested`], unless it has ended already. The
    /// sockets stay open until the binding and every link are dropped.
    fn end(&self) {
        self.shared.end_with(BindingEndedError::Requested);
    }
}

impl<C: MonotonicClock + 'static> AcceptingLinkBinding for UdpBinding<C> {
    type AcceptError = BindingEndedError;
    type Accept<'a>
        = impl Future<Output = Result<UdpLink<C>, BindingEndedError>> + 'a
    where
        Self: 'a;

    /// The next link a new peer's datagram made, or the end of the binding.
    /// A binding configured not to accept new peers never gives one.
    fn accept(&self) -> Self::Accept<'_> {
        self.take_link()
    }
}

impl<C: MonotonicClock + 'static> ConnectingLinkBinding for UdpBinding<C> {
    type Remote = SocketAddr;
    type ConnectError = ConnectError;
    type Connect<'a>
        = Ready<Result<UdpLink<C>, ConnectError>>
    where
        Self: 'a;

    /// The link to `remote`; it is ready at once. An IPv4 address mapped
    /// into IPv6 is taken as the IPv4 address it is.
    fn connect(&self, remote: SocketAddr) -> Self::Connect<'_> {
        core::future::ready(self.connect_now(remote))
    }
}
