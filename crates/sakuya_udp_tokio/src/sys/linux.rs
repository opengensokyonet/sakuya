//! The system calls of Linux: opening a socket with its options, and
//! receiving and sending a datagram or a GSO batch with control messages.
//! Reading the interfaces and routes is in [`rtnetlink`].

mod rtnetlink;

use core::task::{Context, Poll};
use std::{
    ffi::OsString,
    hash::{BuildHasher, RandomState},
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
};

use nix::{
    errno::Errno,
    libc,
    sys::socket::{
        AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockProtocol,
        SockType, SockaddrStorage, bind, getsockname, getsockopt, recvmsg, sendmsg, setsockopt,
        socket, sockopt,
    },
};
use rustix::net::{
    netdevice::{index_to_name, name_to_index},
    sockopt::{
        Ipv4PathMtuDiscovery, Ipv6PathMtuDiscovery, set_ip_mtu_discover, set_ipv6_freebind,
        set_ipv6_mtu_discover,
    },
};
use snafu::ResultExt;
use tokio::{io::Interest, net::UdpSocket};

pub(crate) use self::rtnetlink::NetworkWatch;
use super::{Failure, Opened, Received, Send, SendLimits, canonical, canonical_ip, ecn_codepoint};
use crate::{
    driver::{
        BindError, CreateSnafu, DualStackSnafu, Ipv4PacketInfoSnafu, Ipv6PacketInfoSnafu,
        LocalAddressSnafu,
    },
    request::InterfaceIndex,
};

/// The most datagrams one GSO send carries (`UDP_MAX_SEGMENTS`).
pub(crate) const MAX_GSO_SEGMENTS: usize = 64;

/// The most bytes one GSO send carries: one UDP payload over IPv4.
pub(crate) const MAX_GSO_BYTES: usize = 65_507;

/// Whether a loopback interface has every address of its prefixes, not only
/// those put on it: `127.0.0.5` can be used as it is.
pub(crate) const LOOPBACK_TAKES_ITS_PREFIXES: bool = true;

/// The error code of an address and port that another socket has.
pub(crate) const ADDRESS_IN_USE: i32 = libc::EADDRINUSE;

/// The error code of an address that is not one of this host.
pub(crate) const ADDRESS_NOT_AVAILABLE: i32 = libc::EADDRNOTAVAIL;

/// The error code of a socket that is none, or not any more.
pub(crate) const BAD_SOCKET: i32 = libc::EBADF;

/// The error code of an interface that is not there.
pub(crate) const INTERFACE_GONE: i32 = libc::ENODEV;

/// The receive buffer a socket asks for, in bytes, when the buffer it starts
/// with is smaller: room for bursts that arrive while the endpoint is still
/// handling the last batch.
///
/// A new Linux socket starts with `net.core.rmem_default`; a request is capped
/// at `net.core.rmem_max` and then doubled. With both at the common default of
/// 212 992 bytes the socket ends up with 425 984 bytes, with `rmem_max` at
/// 4 MiB with 8 MiB. Where `rmem_default` is more than twice `rmem_max` the
/// request shrinks the buffer. On a 1 Gbit/s, 80 ms path, with `rmem_max` at
/// 4 MiB, a client left at the 212 992-byte default dropped datagrams in its
/// socket in 17 of 30 runs and with this request in none.
const RECEIVE_BUFFER_REQUEST: usize = 4 << 20;

/// A socket a binding needs.
pub(crate) struct SocketRequest {
    /// The address to bind; the unspecified one for a binding of more than
    /// one address.
    pub(crate) address: SocketAddr,
    /// For the unspecified IPv6 address: take IPv4 too.
    pub(crate) dual_stack: bool,
    /// The one interface it sends and receives on.
    pub(crate) device: Option<InterfaceIndex>,
}

/// Opens a non-blocking UDP socket as `request` says.
///
/// Options that only improve what the socket reports, how it batches or how
/// much it holds are set when the kernel allows them and left otherwise: DF,
/// reading ECN, GRO, a larger receive buffer.
pub(crate) fn open(request: &SocketRequest) -> Result<Opened, BindError> {
    let address = request.address;
    let fd = match request.device {
        Some(interface) => create_on(address, interface)?,
        None => create(address)
            .map_err(io::Error::from)
            .context(CreateSnafu)?,
    };
    let takes_v6 = address.is_ipv6();
    let takes_v4 = !takes_v6 || request.dual_stack;
    if takes_v6 {
        setsockopt(&fd, sockopt::Ipv6V6Only, &!request.dual_stack)
            .map_err(io::Error::from)
            .context(DualStackSnafu)?;
    }

    let no_fragment_v4 = takes_v4 && set_ip_mtu_discover(&fd, Ipv4PathMtuDiscovery::PROBE).is_ok();
    let no_fragment_v6 =
        takes_v6 && set_ipv6_mtu_discover(&fd, Ipv6PathMtuDiscovery::PROBE).is_ok();
    if takes_v4 {
        let _ = setsockopt(&fd, sockopt::IpRecvTos, &true);
    }
    if takes_v6 {
        let _ = setsockopt(&fd, sockopt::Ipv6RecvTClass, &true);
    }
    if takes_v4 {
        setsockopt(&fd, sockopt::Ipv4PacketInfo, &true)
            .map_err(io::Error::from)
            .context(Ipv4PacketInfoSnafu)?;
    }
    if takes_v6 {
        setsockopt(&fd, sockopt::Ipv6RecvPacketInfo, &true)
            .map_err(io::Error::from)
            .context(Ipv6PacketInfoSnafu)?;
    }
    let _ = setsockopt(&fd, sockopt::UdpGroSegment, &true);
    if getsockopt(&fd, sockopt::RcvBuf).is_ok_and(|current| current < RECEIVE_BUFFER_REQUEST) {
        let _ = setsockopt(&fd, sockopt::RcvBuf, &RECEIVE_BUFFER_REQUEST);
    }

    bind(fd.as_raw_fd(), &SockaddrStorage::from(address)).map_err(|errno| match errno {
        Errno::EADDRINUSE => BindError::PortInUse { address },
        Errno::EADDRNOTAVAIL => BindError::AddressNotLocal {
            address: address.ip(),
        },
        errno => BindError::Bind {
            address,
            source: errno.into(),
        },
    })?;
    let local = getsockname::<SockaddrStorage>(fd.as_raw_fd())
        .map_err(io::Error::from)
        .context(LocalAddressSnafu)
        .map(|storage| socket_address(&storage).unwrap_or(address))?;
    Ok(Opened {
        socket: std::net::UdpSocket::from(fd),
        local,
        limits: SendLimits {
            no_fragment_v4,
            no_fragment_v6,
            send_buffer: None,
        },
    })
}

fn create(address: SocketAddr) -> Result<OwnedFd, Errno> {
    socket(
        match address {
            SocketAddr::V4(_) => AddressFamily::Inet,
            SocketAddr::V6(_) => AddressFamily::Inet6,
        },
        SockType::Datagram,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        SockProtocol::Udp,
    )
}

/// Creates a socket for `address` that sends and receives on `interface` alone.
///
/// The kernel takes the interface by its name, which another one can get
/// meanwhile: the socket is used only if the name is still that interface's
/// afterwards. A process without privileges can give a socket an interface only
/// once, so each attempt has a new socket.
fn create_on(address: SocketAddr, interface: InterfaceIndex) -> Result<OwnedFd, BindError> {
    let failed = |source: io::Error| match source.kind() {
        io::ErrorKind::PermissionDenied => BindError::InterfaceNotPermitted { interface, source },
        _ => BindError::BindToInterface { interface, source },
    };
    loop {
        let fd = create(address)
            .map_err(io::Error::from)
            .context(CreateSnafu)?;
        let name = index_to_name(&fd, interface.get()).map_err(|errno| failed(errno.into()))?;
        match setsockopt(&fd, sockopt::BindToDevice, &OsString::from(&name)) {
            // The name is not in use any more: look for the new one.
            Err(Errno::ENODEV) => continue,
            result => result.map_err(|errno| failed(errno.into()))?,
        }
        if name_to_index(&fd, &name) == Ok(interface.get()) {
            return Ok(fd);
        }
    }
}

/// Whether `error`, of opening a socket on an interface, says that the interface
/// is gone.
pub(crate) fn is_gone(error: &io::Error) -> bool {
    error.raw_os_error() == Some(INTERFACE_GONE)
}

/// Opens a socket that sends for an IPv6 socket bound to the specific address
/// `bound`, from its port, and only through `interface`.
///
/// For a send with a given source address, the kernel takes an interface
/// given with it only as a preference: where a policy rule or a better route
/// leads elsewhere, the datagram leaves there. It keeps to the interface
/// only for a socket bound to it, which one becomes when it is bound to a
/// link-local address there.
///
/// Nothing arrives at this socket: its address is a random one that the
/// interface does not have. It is another address than `bound`, so both can have
/// the port.
pub(crate) fn open_sender(bound: SocketAddr, interface: InterfaceIndex) -> io::Result<Opened> {
    let unused = RandomState::new().hash_one(interface);
    let unused = Ipv6Addr::from_bits((0xfe80 << 112) | u128::from(unused));
    let address = SocketAddrV6::new(unused, bound.port(), 0, interface.get());
    let fd = create(bound)?;
    setsockopt(&fd, sockopt::Ipv6V6Only, &true)?;
    set_ipv6_freebind(&fd, true)?;
    // Whether the main socket could be kept from fragmenting is what the
    // links report, so this one must be too.
    set_ipv6_mtu_discover(&fd, Ipv6PathMtuDiscovery::PROBE)?;
    bind(fd.as_raw_fd(), &SockaddrStorage::from(address))?;
    Ok(Opened {
        socket: fd.into(),
        local: address.into(),
        limits: SendLimits {
            no_fragment_v4: false,
            no_fragment_v6: true,
            send_buffer: None,
        },
    })
}

/// A socket on the runtime.
pub(crate) struct IoSocket(UdpSocket);

impl IoSocket {
    /// Registers `socket`, which is non-blocking.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver enabled.
    pub(crate) fn from_std(socket: std::net::UdpSocket) -> io::Result<Self> {
        UdpSocket::from_std(socket).map(Self)
    }

    /// Receives once into `buffer`; `control` is the space for control
    /// messages. With nothing to receive, the error is of the kind
    /// [`WouldBlock`](io::ErrorKind::WouldBlock), and
    /// [`poll_recv_ready`](Self::poll_recv_ready) then waits for more. What does
    /// not fit into `buffer` is lost, with the error `EMSGSIZE`.
    pub(crate) fn try_receive(
        &self,
        buffer: &mut [u8],
        control: &mut ControlSpace,
    ) -> io::Result<Received> {
        self.0.try_io(Interest::READABLE, || {
            receive(self.0.as_fd(), buffer, &mut control.0)
        })
    }

    /// Sends once. Without room for it, the error is of the kind
    /// [`WouldBlock`](io::ErrorKind::WouldBlock), and
    /// [`writable`](Self::writable) then waits for room.
    pub(crate) fn try_send(&self, message: &Send<'_>) -> io::Result<()> {
        self.0
            .try_io(Interest::WRITABLE, || send(self.0.as_fd(), message))
    }

    /// Ready when there may be something to receive. Only the last waker given
    /// is woken.
    ///
    /// # Errors
    ///
    /// The runtime is shut down.
    pub(crate) fn poll_recv_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_recv_ready(cx)
    }

    /// Waits until there may be room to send.
    ///
    /// # Errors
    ///
    /// The runtime is shut down.
    pub(crate) async fn writable(&self) -> io::Result<()> {
        self.0.writable().await
    }
}

/// The control message space one receive needs: the local address, the
/// traffic class or TOS, and the GRO segment size, with room to spare.
pub(crate) struct ControlSpace(Vec<u8>);

impl Default for ControlSpace {
    fn default() -> Self {
        Self(nix::cmsg_space!(
            libc::in6_pktinfo,
            libc::in_pktinfo,
            libc::c_int,
            libc::c_int,
            libc::c_int
        ))
    }
}

/// Receives once into `buffer`; `control` is the space for control
/// messages.
///
/// A receive whose control messages did not fit, which a [`ControlSpace`]
/// does not allow, reports neither the local address nor ECN.
fn receive(fd: BorrowedFd<'_>, buffer: &mut [u8], control: &mut [u8]) -> io::Result<Received> {
    let mut slices = [IoSliceMut::new(buffer)];
    let message = recvmsg::<SockaddrStorage>(
        fd.as_raw_fd(),
        &mut slices,
        Some(control),
        MsgFlags::empty(),
    )?;
    // Part of a datagram is of no use, and must not pass for a whole one.
    if message.flags.contains(MsgFlags::MSG_TRUNC) {
        return Err(Errno::EMSGSIZE.into());
    }
    let peer = message
        .address
        .as_ref()
        .and_then(socket_address)
        .ok_or(Errno::EAFNOSUPPORT)?;
    let mut received = Received {
        len: message.bytes,
        stride: message.bytes,
        peer: canonical(peer),
        arrival: None,
        ecn: None,
        to_group: false,
    };
    let messages = message.cmsgs();
    // A `ControlSpace` holds every control message the socket
    // asks for, so they are never truncated.
    debug_assert!(messages.is_ok(), "the control messages were truncated");
    if let Ok(messages) = messages {
        for control in messages {
            match control {
                ControlMessageOwned::Ipv4PacketInfo(info) => {
                    // The header's destination differs from the local
                    // address of the arrival for a broadcast or multicast.
                    let to = Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes());
                    let local = Ipv4Addr::from(info.ipi_spec_dst.s_addr.to_ne_bytes());
                    received.to_group |= to != local;
                    let interface = InterfaceIndex::new(info.ipi_ifindex.cast_unsigned());
                    received.arrival = interface.map(|interface| (IpAddr::V4(to), interface));
                }
                ControlMessageOwned::Ipv6PacketInfo(info) => {
                    let to = canonical_ip(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
                    received.to_group |= to.is_multicast();
                    let interface = InterfaceIndex::new(info.ipi6_ifindex);
                    received.arrival = interface.map(|interface| (to, interface));
                }
                ControlMessageOwned::Ipv4Tos(tos) => received.ecn = Some(ecn_codepoint(tos)),
                ControlMessageOwned::Ipv6TClass(class) => {
                    received.ecn = Some(ecn_codepoint(class.to_le_bytes()[0]));
                }
                ControlMessageOwned::UdpGroSegments(size) => {
                    if let Ok(size @ 1..) = usize::try_from(size) {
                        received.stride = size;
                    }
                }
                _ => {}
            }
        }
    }
    Ok(received)
}

/// Sends once.
fn send(fd: BorrowedFd<'_>, send: &Send<'_>) -> io::Result<()> {
    let v4_peer = send.peer.is_ipv4();
    let destination = match (send.peer, send.ipv6_socket) {
        (SocketAddr::V4(peer), true) => SocketAddr::V6(SocketAddrV6::new(
            peer.ip().to_ipv6_mapped(),
            peer.port(),
            0,
            0,
        )),
        (peer, _) => peer,
    };
    let tos = send.ecn.unwrap_or(0);
    let class = libc::c_int::from(tos);
    let segment = send.segment.unwrap_or(0);
    let v4_info = match send.local_ip {
        IpAddr::V4(ip) => Some(libc::in_pktinfo {
            ipi_ifindex: send.interface.get().cast_signed(),
            ipi_spec_dst: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            },
            ipi_addr: libc::in_addr { s_addr: 0 },
        }),
        IpAddr::V6(_) => None,
    };
    let v6_info = match send.local_ip {
        IpAddr::V6(ip) => Some(libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr {
                s6_addr: ip.octets(),
            },
            ipi6_ifindex: send.interface.get(),
        }),
        IpAddr::V4(_) => None,
    };
    let mut controls = Vec::with_capacity(3);
    if send.ecn.is_some() {
        controls.push(if v4_peer {
            ControlMessage::Ipv4Tos(&tos)
        } else {
            ControlMessage::Ipv6TClass(&class)
        });
    }
    if let Some(info) = &v4_info {
        controls.push(ControlMessage::Ipv4PacketInfo(info));
    }
    if let Some(info) = &v6_info {
        controls.push(ControlMessage::Ipv6PacketInfo(info));
    }
    if send.segment.is_some() {
        controls.push(ControlMessage::UdpGsoSegments(&segment));
    }
    sendmsg(
        fd.as_raw_fd(),
        send.payloads,
        &controls,
        MsgFlags::empty(),
        Some(&SockaddrStorage::from(destination)),
    )?;
    Ok(())
}

/// What `error`, of a receive or send, means for the socket.
///
/// Those that pass are transient or concern one datagram: a full buffer, an
/// ICMP error reported on the socket.
pub(crate) fn failure(error: &io::Error) -> Failure {
    let Some(code) = error.raw_os_error() else {
        return Failure::Passing;
    };
    match code {
        libc::EINTR => Failure::Interrupted,
        libc::EIO => Failure::Segmentation,
        libc::EINVAL => Failure::SendOption,
        libc::EMSGSIZE => Failure::TooLarge,
        libc::EBADF | libc::ENOTSOCK | libc::EFAULT | libc::EOPNOTSUPP => Failure::Fatal,
        _ => Failure::Passing,
    }
}

fn socket_address(storage: &SockaddrStorage) -> Option<SocketAddr> {
    if let Some(v4) = storage.as_sockaddr_in() {
        Some(SocketAddr::V4(SocketAddrV4::from(*v4)))
    } else {
        storage
            .as_sockaddr_in6()
            .map(|v6| SocketAddr::V6(SocketAddrV6::from(*v6)))
    }
}

#[cfg(test)]
mod tests {
    use core::{future::poll_fn, task::Waker};

    use super::*;

    #[test]
    fn each_error_code_of_a_receive_or_send_has_its_meaning_and_the_rest_pass() {
        let known = [
            (libc::EINTR, Failure::Interrupted),
            (libc::EIO, Failure::Segmentation),
            (libc::EINVAL, Failure::SendOption),
            (libc::EMSGSIZE, Failure::TooLarge),
            (libc::EBADF, Failure::Fatal),
            (libc::ENOTSOCK, Failure::Fatal),
            (libc::EFAULT, Failure::Fatal),
            (libc::EOPNOTSUPP, Failure::Fatal),
        ];
        // The kernel gives no code above 4095.
        for code in 1..=4095 {
            let expected = known
                .iter()
                .find(|(of, _)| *of == code)
                .map_or(Failure::Passing, |(_, failure)| *failure);
            let error = io::Error::from_raw_os_error(code);
            assert_eq!(failure(&error), expected, "{error}");
        }
    }

    #[test]
    fn an_error_without_a_code_does_not_end_the_socket() {
        let without_code = io::Error::other("no code");
        let input_output = io::Error::from_raw_os_error(libc::EIO);
        assert_eq!(failure(&without_code), Failure::Passing);
        assert_eq!(failure(&input_output), Failure::Segmentation);
    }

    #[test]
    fn a_socket_read_empty_waits_for_more() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime builds");
        runtime.block_on(async {
            let opened = open(&SocketRequest {
                address: SocketAddr::from(([127, 0, 0, 1], 0)),
                dual_stack: false,
                device: None,
            })
            .unwrap();
            let local = opened.local;
            let socket = IoSocket::from_std(opened.socket).unwrap();
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            peer.send_to(b"one", local).unwrap();
            poll_fn(|cx| socket.poll_recv_ready(cx)).await.unwrap();

            let mut buffer = [0; 16];
            let mut control = ControlSpace::default();
            let mut receive = || {
                let received = socket.try_receive(&mut buffer, &mut control);
                received.map(|received| received.len)
            };
            assert_eq!(receive().unwrap(), 3);
            assert_eq!(receive().unwrap_err().kind(), io::ErrorKind::WouldBlock);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(socket.poll_recv_ready(&mut cx).is_pending());
        });
    }

    #[test]
    fn a_datagram_larger_than_the_buffer_is_lost_and_the_next_is_received() {
        let opened = open(&SocketRequest {
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            dual_stack: false,
            device: None,
        })
        .unwrap();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.send_to(b"larger", opened.local).unwrap();
        peer.send_to(b"fits", opened.local).unwrap();

        let mut buffer = [0; 4];
        let mut control = ControlSpace::default();
        let mut next = || receive(opened.socket.as_fd(), &mut buffer, &mut control.0);
        let error = next().err().expect("it does not fit");
        assert_eq!(failure(&error), Failure::TooLarge);
        assert_eq!(next().unwrap().len, 4);
    }

    fn net_core(name: &str) -> Option<usize> {
        std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    #[test]
    fn a_socket_asks_for_a_larger_receive_buffer_up_to_what_the_system_allows() {
        let opened = open(&SocketRequest {
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            dual_stack: false,
            device: None,
        })
        .unwrap();
        let actual = getsockopt(&opened.socket, sockopt::RcvBuf).unwrap();
        // A new socket reports `rmem_default` as it is; after a request it
        // reports twice what was granted, the request capped at `rmem_max`.
        if let (Some(default), Some(max)) = (net_core("rmem_default"), net_core("rmem_max")) {
            if default < RECEIVE_BUFFER_REQUEST {
                let granted = 2 * RECEIVE_BUFFER_REQUEST.min(max);
                assert!(actual >= granted, "{actual} < {granted}");
            } else {
                assert_eq!(actual, default);
            }
        }
    }
}
