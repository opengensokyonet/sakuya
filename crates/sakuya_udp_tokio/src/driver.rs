//! The driver: it reads the network of the host and gives bindings.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::{
    io,
    sync::{Arc, Mutex, Weak},
};

use nitori_clock::MonotonicClock;
use sakuya_link::BindingId;
use snafu::{OptionExt, ResultExt, Snafu};

use crate::{
    UdpBinding, UdpBindingConfig,
    network::{Interfaces, Network, Tie},
    request::{InterfaceIndex, InterfaceSelector, IpVersions, UdpBindingRequest, UdpBindingScope},
    shared::{Shared, lock},
    sockets::{PORT_ATTEMPTS, Places, Sockets},
    sys,
};

/// The interfaces of the host could not be read.
#[derive(Debug, Snafu)]
#[snafu(display("could not read the network interfaces"))]
pub struct ReadInterfacesError {
    source: io::Error,
}

/// A request a [`UdpLinkDriver`] could not give a binding for.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
#[non_exhaustive]
pub enum BindError {
    /// The address is not one a binding can have: it is the unspecified
    /// address, a broadcast or multicast one, or an IPv4 address mapped into
    /// IPv6. A binding of every address asks for
    /// [`Host`](UdpBindingScope::Host).
    #[snafu(display("{address} is not a specific unicast address"))]
    UnusableAddress {
        /// The address.
        address: IpAddr,
    },
    /// The address is not on this host, or not on the interface asked for.
    /// An IPv6 address the system still checks for duplicates is not there
    /// yet either, nor on Windows an IPv4 one.
    #[snafu(display("{address} is not an address of this host or interface"))]
    AddressNotLocal {
        /// The address.
        address: IpAddr,
    },
    /// The interface has to be given with the address: it is a link-local
    /// one, or several interfaces have it.
    #[snafu(display("the interface of {address} must be given"))]
    InterfaceRequired {
        /// The address.
        address: IpAddr,
    },
    /// There is no such interface.
    #[snafu(display("there is no interface {interface}"))]
    InterfaceNotFound {
        /// The interface asked for.
        interface: InterfaceSelector,
    },
    /// Another binding of this driver may cover the same address and port.
    /// One that has ended does so until it and all its links are dropped.
    /// For a request with port 0, this was so on every port the system chose.
    #[snafu(display("another binding of the driver covers port {port} there"))]
    Overlap {
        /// The other binding.
        binding: BindingId,
        /// The port.
        port: u16,
    },
    /// Another socket of the system has the port; for a binding of the whole
    /// host, it may have it on one interface only. On Windows, also a port that
    /// the system keeps for itself.
    #[snafu(display("the port of {address} is in use"))]
    PortInUse {
        /// The address of the socket, unspecified for more than one.
        address: SocketAddr,
    },
    /// The socket could not be created.
    #[snafu(display("could not create the socket"))]
    Create {
        /// The error of the system.
        source: io::Error,
    },
    /// The IPv6 socket could not be set to take, or not to take, IPv4 too.
    #[snafu(display("could not set whether the IPv6 socket takes IPv4"))]
    DualStack {
        /// The error of the system.
        source: io::Error,
    },
    /// The process may not limit a socket to an interface, which a binding of
    /// an interface or of the whole host does. Linux before 5.7 lets only a
    /// process with `CAP_NET_RAW` do it.
    #[snafu(display(
        "the process may not bind a socket to interface number {interface}, \
         which takes Linux 5.7 or CAP_NET_RAW"
    ))]
    InterfaceNotPermitted {
        /// The interface.
        interface: InterfaceIndex,
        /// The error of the system.
        source: io::Error,
    },
    /// The socket could not be limited to one interface.
    #[snafu(display("could not bind the socket to interface number {interface}"))]
    BindToInterface {
        /// The interface.
        interface: InterfaceIndex,
        /// The error of the system.
        source: io::Error,
    },
    /// The host has no interface, not even a loopback one.
    #[snafu(display("the host has no network interface"))]
    NoInterface,
    /// The socket could not be made to report the local IPv4 address and
    /// the interface each datagram arrived at.
    #[snafu(display("could not ask for the local IPv4 address of arrivals"))]
    Ipv4PacketInfo {
        /// The error of the system.
        source: io::Error,
    },
    /// The socket could not be made to report the local IPv6 address and
    /// the interface each datagram arrived at.
    #[snafu(display("could not ask for the local IPv6 address of arrivals"))]
    Ipv6PacketInfo {
        /// The error of the system.
        source: io::Error,
    },
    /// The socket could not be bound for another reason than those above.
    #[snafu(display("could not bind to {address}"))]
    Bind {
        /// The address of the socket, unspecified for more than one.
        address: SocketAddr,
        /// The error of the system.
        source: io::Error,
    },
    /// The address the socket was bound to could not be read.
    #[snafu(display("could not read the bound address"))]
    LocalAddress {
        /// The error of the system.
        source: io::Error,
    },
    /// The socket that sends IPv6 through one interface wherever the routes
    /// lead could not be opened.
    #[snafu(display("could not open the socket that sends through interface number {interface}"))]
    OpenSender {
        /// The interface.
        interface: InterfaceIndex,
        /// The error of the system.
        source: io::Error,
    },
    /// The socket could not be registered with the tokio runtime.
    #[snafu(display("could not register the socket with the runtime"))]
    Register {
        /// The error of tokio.
        source: io::Error,
    },
}

impl BindError {
    /// The error of the system that opening a socket failed with.
    pub(crate) fn into_system_error(self) -> io::Error {
        match self {
            Self::Create { source }
            | Self::DualStack { source }
            | Self::InterfaceNotPermitted { source, .. }
            | Self::BindToInterface { source, .. }
            | Self::Ipv4PacketInfo { source }
            | Self::Ipv6PacketInfo { source }
            | Self::Bind { source, .. }
            | Self::LocalAddress { source }
            | Self::OpenSender { source, .. }
            | Self::Register { source } => source,
            Self::PortInUse { .. } => io::Error::from_raw_os_error(sys::ADDRESS_IN_USE),
            Self::AddressNotLocal { .. } => {
                io::Error::from_raw_os_error(sys::ADDRESS_NOT_AVAILABLE)
            }
            other @ (Self::UnusableAddress { .. }
            | Self::InterfaceRequired { .. }
            | Self::InterfaceNotFound { .. }
            | Self::Overlap { .. }
            | Self::NoInterface) => io::Error::other(other),
        }
    }
}

/// Gives [`UdpBinding`]s on this host, and ends them and their links when what
/// they stand on is gone.
///
/// It reads the interfaces and addresses of the host, and their changes, for
/// all its bindings. Nothing of it runs in the background: the waits on any of
/// its bindings and links take in the changes for all of them, and so do the
/// calls. The bindings and links keep working when the driver is dropped.
///
/// Its bindings report instants on `C`, the clock the endpoint composed with
/// them uses as well.
#[must_use = "use the driver to bind UDP sockets"]
pub struct UdpLinkDriver<C: MonotonicClock + 'static> {
    clock: C,
    network: Arc<Network<Shared<C>>>,
    /// The bindings whose sockets may be open. Held through a bind, so that
    /// of two overlapping requests one sees the other.
    bindings: Mutex<Vec<Bound<C>>>,
}

/// A binding as later requests are compared with it.
struct Bound<C: MonotonicClock + 'static> {
    shared: Weak<Shared<C>>,
    id: BindingId,
    coverage: Coverage,
    port: u16,
}

/// What a request comes to on the interfaces there are.
pub(crate) struct Coverage {
    pub(crate) tie: Tie,
    pub(crate) versions: IpVersions,
}

impl<C: MonotonicClock + 'static> UdpLinkDriver<C> {
    /// Reads the interfaces of the host. The links of its bindings read
    /// `clock`.
    ///
    /// # Errors
    ///
    /// The interfaces could not be read.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver enabled.
    pub fn new(clock: C) -> Result<Self, ReadInterfacesError> {
        Ok(Self {
            clock,
            network: Arc::new(Network::open().context(ReadInterfacesSnafu)?),
            bindings: Mutex::new(Vec::new()),
        })
    }

    /// Binds what `request` asks for, with the limits of `config`.
    ///
    /// # Errors
    ///
    /// The request names something that is not there, overlaps another
    /// binding of this driver, or the system refuses the socket.
    ///
    /// # A socket for each interface
    ///
    /// On Linux, a binding of the whole host has a socket on each interface, loopback
    /// ones included, all on one port, and each receives and sends for its
    /// interface. Those for the interfaces there are open here, and the binding
    /// fails if one cannot be opened: because another program has the port on
    /// that interface, or because the process has too many files open. This
    /// takes Linux 5.7 or `CAP_NET_RAW`, as a binding of one interface does.
    ///
    /// It takes what arrives on every interface, those of a VRF included: Linux
    /// would keep these from one socket for all of them, unless
    /// `net.ipv4.udp_l3mdev_accept` is set.
    ///
    /// An interface that comes later gets its socket when any wait or call on
    /// a binding or link of this driver takes in that it is there. What arrives
    /// there before is lost, and the system may answer it with an ICMP error.
    /// Where the socket cannot be opened, the binding does without it: nothing
    /// is received on that interface, and each send through it reports the
    /// error. It is tried again whenever something changes on the network,
    /// before each such send, and every five seconds while something waits to
    /// receive or accept. A process that has given up the privilege to bind a
    /// low port cannot open it again.
    ///
    /// A binding of an IPv6 address that is not link-local receives on one
    /// socket, and has another one to send through each interface but loopback
    /// ones, whether that has an IPv6 address or not. The binding fails if one
    /// of those for the interfaces there are cannot be opened; the one for an
    /// interface that comes later is opened by the first send that needs it,
    /// with the same limit on low ports.
    ///
    /// # A socket for each address on macOS and Windows
    ///
    /// These do not keep a socket to an interface as Linux does, so there a
    /// binding has a socket at each address it covers, all on one port. The
    /// addresses that come and go get and lose theirs as interfaces do above. One
    /// that the system still checks for duplicates gets its socket once that is
    /// done: Windows reports it, and otherwise it is tried again every second.
    ///
    /// A binding with a given port, of the whole host or of one interface, fails
    /// with [`PortInUse`](BindError::PortInUse) if any of its addresses has the
    /// port taken at that moment. Where it is taken at an address that comes later,
    /// the binding only does without that address. On Windows, a program of the same
    /// user that has the port on all addresses, and did not ask for it alone
    /// (`SO_EXCLUSIVEADDRUSE`), does not take it: the binding succeeds, and gets what
    /// is sent to its addresses in place of that program. An address that two interfaces
    /// have at the same time, which macOS allows, has one socket, so of two bindings
    /// with the same port, one of each interface, the second finds the port in use.
    ///
    /// Such a socket sends through the interface that has its address, and through
    /// no other. It receives what is sent to its address on whichever interface it
    /// arrives; a binding of one interface drops what arrives on another.
    ///
    /// # Binding a port again
    ///
    /// The port is free again once a binding and all its links are dropped, or
    /// a moment later where another thread is taking in a change of the network
    /// just then.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver enabled.
    pub fn bind(
        &self,
        request: &UdpBindingRequest,
        config: UdpBindingConfig,
    ) -> Result<UdpBinding<C>, BindError> {
        // Windows does not report another name of an interface.
        if cfg!(windows) {
            self.network.read_again();
        } else {
            self.network.catch_up();
        }
        let port = request.port;
        let (coverage, interface, places) = {
            let interfaces = self.network.interfaces();
            let coverage = cover(&interfaces, &request.scope)?;
            let interface = coverage.interface().and_then(|index| {
                let name = interfaces.get(index)?.name.clone();
                Some(BoundInterface { index, name })
            });
            let places = Places::of(&coverage, &interfaces);
            (coverage, interface, places)
        };

        let mut bindings = lock(&self.bindings);
        bindings.retain(|bound| bound.shared.strong_count() > 0);
        let overlapping = |port| {
            bindings
                .iter()
                .find(|bound| bound.port == port && bound.coverage.overlaps(&coverage))
                .map(|bound| bound.id.clone())
        };
        let (port, sockets) = open_apart(port, overlapping, |port| {
            let sockets = Sockets::open(&coverage, port, &places)?;
            Ok((sockets.bound.port(), sockets))
        })?;
        let (tie, versions) = (coverage.tie, coverage.versions);
        let shared = Arc::new(Shared::new(
            sockets,
            config,
            self.clock.clone(),
            Arc::clone(&self.network),
            coverage,
        ));
        bindings.push(Bound {
            shared: Arc::downgrade(&shared),
            id: shared.id.clone(),
            coverage: Coverage { tie, versions },
            port,
        });
        drop(bindings);
        self.network.listen(Arc::downgrade(&shared));
        // What was lost, or came, before it listened.
        shared.end_what_was_lost();
        shared.open_missing();
        Ok(UdpBinding::new(shared, interface))
    }
}

/// The interface a [`UdpBinding`] follows.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BoundInterface {
    /// Its number.
    pub index: InterfaceIndex,
    /// The name it had when the binding was made.
    pub name: String,
}

/// Has `open` open sockets on `port`, or for 0 on one that the system chooses, and
/// gives them with their port. `overlapping` says which other binding is in the way on
/// a port.
///
/// The system can choose the port of such a binding: that one may be without a socket
/// at an address that both cover.
fn open_apart<T>(
    port: u16,
    overlapping: impl Fn(u16) -> Option<BindingId>,
    open: impl Fn(u16) -> Result<(u16, T), BindError>,
) -> Result<(u16, T), BindError> {
    if port != 0 {
        return match overlapping(port) {
            Some(binding) => OverlapSnafu { binding, port }.fail(),
            None => open(port),
        };
    }
    // They stay open until another port is found, so that the system does not choose
    // theirs again. A binding that covers no address yet has none to keep open.
    let mut in_the_way = Vec::new();
    loop {
        let (port, sockets) = open(0)?;
        let Some(binding) = overlapping(port) else {
            return Ok((port, sockets));
        };
        in_the_way.push(sockets);
        if in_the_way.len() == PORT_ATTEMPTS {
            return OverlapSnafu { binding, port }.fail();
        }
    }
}

/// What `scope` comes to on `interfaces`.
fn cover(interfaces: &Interfaces, scope: &UdpBindingScope) -> Result<Coverage, BindError> {
    let find = |interface: &InterfaceSelector| {
        interfaces
            .find(interface)
            .with_context(|| InterfaceNotFoundSnafu {
                interface: interface.clone(),
            })
    };
    match scope {
        UdpBindingScope::Host { versions } => Ok(Coverage {
            tie: Tie::Host,
            versions: *versions,
        }),
        UdpBindingScope::Interface {
            interface,
            versions,
        } => {
            let index = find(interface)?;
            let tie = interfaces
                .tie_to_interface(index)
                .expect("an interface just found is there");
            Ok(Coverage {
                tie,
                versions: *versions,
            })
        }
        UdpBindingScope::Address { address, interface } => {
            let address = *address;
            if !usable(address) {
                return UnusableAddressSnafu { address }.fail();
            }
            let index = match interface {
                Some(interface) => find(interface)?,
                None if link_local(address) => {
                    return InterfaceRequiredSnafu { address }.fail();
                }
                None => match interfaces.holders(address)[..] {
                    [] => return AddressNotLocalSnafu { address }.fail(),
                    [index] => index,
                    _ => return InterfaceRequiredSnafu { address }.fail(),
                },
            };
            let tie = interfaces
                .tie_to_address(index, address)
                .context(AddressNotLocalSnafu { address })?;
            Ok(Coverage {
                tie,
                versions: IpVersions::of(address),
            })
        }
    }
}

fn usable(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && match address {
            IpAddr::V4(v4) => !v4.is_broadcast(),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().is_none(),
        }
}

/// Whether every interface can have `address`, so that it means something only
/// with one. IPv4 link-local addresses are kept apart by the system itself.
pub(crate) fn link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

/// `ip` and `port`, with the interface where the address needs it.
pub(crate) fn scoped(ip: IpAddr, port: u16, interface: InterfaceIndex) -> SocketAddr {
    match ip {
        IpAddr::V6(v6) if link_local(ip) => SocketAddrV6::new(v6, port, 0, interface.get()).into(),
        _ => SocketAddr::new(ip, port),
    }
}

impl Coverage {
    pub(crate) fn interface(&self) -> Option<InterfaceIndex> {
        match self.tie {
            Tie::Host => None,
            Tie::Interface(index, _) | Tie::Address(index, ..) => Some(index),
        }
    }

    /// The address a socket is bound to for this, with `port`: the unspecified
    /// one for more than one address.
    pub(crate) fn socket_address(&self, port: u16) -> SocketAddr {
        match (self.tie, self.versions) {
            (Tie::Address(index, address, _), _) => scoped(address, port, index),
            (_, IpVersions::V4) => (Ipv4Addr::UNSPECIFIED, port).into(),
            (_, IpVersions::V6 | IpVersions::Both) => (Ipv6Addr::UNSPECIFIED, port).into(),
        }
    }

    /// Whether, on the same port, both may cover the same address. An
    /// address may come to be on any interface, so it overlaps a binding of
    /// one, except a link-local address, which stays apart on each.
    fn overlaps(&self, other: &Self) -> bool {
        let same_place = match (self.tie, other.tie) {
            (Tie::Host, _) | (_, Tie::Host) => true,
            (Tie::Interface(a, _), Tie::Interface(b, _)) => a == b,
            (Tie::Address(a, a_ip, _), Tie::Address(b, b_ip, _)) => {
                a_ip == b_ip && (a == b || !link_local(a_ip))
            }
            (Tie::Interface(a, _), Tie::Address(b, ip, _))
            | (Tie::Address(b, ip, _), Tie::Interface(a, _)) => a == b || !link_local(ip),
        };
        same_place && self.versions.overlap(other.versions)
    }
}

#[cfg(test)]
mod tests;
