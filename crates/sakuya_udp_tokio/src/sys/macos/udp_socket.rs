//! The sockets of a binding on macOS, each bound to one address: opening one, and
//! receiving and sending a datagram.

use core::task::{Context, Poll};
use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::{AsRawFd, OwnedFd},
    sync::Mutex,
};

use nix::{
    errno::Errno,
    libc,
    sys::socket::{
        AddressFamily, ControlMessageOwned, MsgFlags, SockFlag, SockProtocol, SockType,
        SockaddrStorage, UnknownCmsg, bind, getsockopt, recvmsg, sendmsg, setsockopt, socket,
        sockopt,
    },
};
use rustix::{
    io::{FdFlags, fcntl_setfd},
    net::sockopt::{
        set_ip_recvtos, set_ip_tos, set_ipv6_recvtclass, set_ipv6_tclass, set_socket_nosigpipe,
    },
};
use snafu::ResultExt;
use tokio::{io::Interest, net::UdpSocket};

use crate::{
    driver::{
        BindError, CreateSnafu, DualStackSnafu, Ipv4PacketInfoSnafu, Ipv6PacketInfoSnafu,
        LocalAddressSnafu,
    },
    request::InterfaceIndex,
    shared::lock,
    sys::{Failure, Opened, Received, Send, SendLimits, canonical, ecn_codepoint},
};

/// The most datagrams one send carries: macOS does not segment.
pub(crate) const MAX_GSO_SEGMENTS: usize = 1;

/// The most bytes one send carries: one UDP payload over IPv4.
pub(crate) const MAX_GSO_BYTES: usize = 65_507;

/// The error code of an address and port that another socket has.
pub(crate) const ADDRESS_IN_USE: i32 = libc::EADDRINUSE;

/// The error code of an address that is not one of this host.
pub(crate) const ADDRESS_NOT_AVAILABLE: i32 = libc::EADDRNOTAVAIL;

/// The error code of a socket that is none, or not any more.
pub(crate) const BAD_SOCKET: i32 = libc::EBADF;

/// The error code of an interface that is not there.
pub(crate) const INTERFACE_GONE: i32 = libc::ENXIO;

/// The receive buffer a socket asks for, in bytes, when the buffer it starts
/// with is smaller: room for bursts that arrive while the endpoint is still
/// handling the last batch. The kernel refuses more than
/// `kern.ipc.maxsockbuf` allows, and the buffer then stays as it was.
const RECEIVE_BUFFER_REQUEST: usize = 4 << 20;

/// Opens a non-blocking UDP socket at `address`, a specific one, for its IP
/// version alone. It shares its address and port with no other.
///
/// The kernel sends from it through the interface that has the address.
///
/// Options that only improve what the socket reports or how much it holds are
/// set when the kernel allows them and left otherwise: DF, reading ECN, a larger
/// receive buffer.
pub(crate) fn open_at(address: SocketAddr) -> Result<Opened, BindError> {
    let fd = create(address).context(CreateSnafu)?;
    let no_fragment = if address.is_ipv4() {
        let _ = set_ip_recvtos(&fd, true);
        setsockopt(&fd, sockopt::Ipv4PacketInfo, &true)
            .map_err(io::Error::from)
            .context(Ipv4PacketInfoSnafu)?;
        setsockopt(&fd, sockopt::IpDontFrag, &true).is_ok()
    } else {
        setsockopt(&fd, sockopt::Ipv6V6Only, &true)
            .map_err(io::Error::from)
            .context(DualStackSnafu)?;
        let _ = set_ipv6_recvtclass(&fd, true);
        setsockopt(&fd, sockopt::Ipv6RecvPacketInfo, &true)
            .map_err(io::Error::from)
            .context(Ipv6PacketInfoSnafu)?;
        setsockopt(&fd, sockopt::Ipv6DontFrag, &true).is_ok()
    };
    if getsockopt(&fd, sockopt::RcvBuf).is_ok_and(|current| current < RECEIVE_BUFFER_REQUEST) {
        let _ = setsockopt(&fd, sockopt::RcvBuf, &RECEIVE_BUFFER_REQUEST);
    }
    // A datagram larger than the send buffer is refused as too large.
    let send_buffer = getsockopt(&fd, sockopt::SndBuf).ok();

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
    let socket = std::net::UdpSocket::from(fd);
    let local = socket.local_addr().context(LocalAddressSnafu)?;
    Ok(Opened {
        socket,
        local,
        limits: SendLimits {
            no_fragment_v4: address.is_ipv4() && no_fragment,
            no_fragment_v6: address.is_ipv6() && no_fragment,
            send_buffer,
        },
    })
}

/// A non-blocking socket for the IP version of `address`, closed in programs that
/// this process starts.
fn create(address: SocketAddr) -> io::Result<OwnedFd> {
    let family = match address {
        SocketAddr::V4(_) => AddressFamily::Inet,
        SocketAddr::V6(_) => AddressFamily::Inet6,
    };
    let fd = socket(
        family,
        SockType::Datagram,
        SockFlag::empty(),
        SockProtocol::Udp,
    )?;
    fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
    // A failed send says so with its error alone.
    set_socket_nosigpipe(&fd, true)?;
    let socket = std::net::UdpSocket::from(fd);
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// A socket on the runtime.
pub(crate) struct IoSocket {
    socket: UdpSocket,
    /// The address it is bound to.
    local: IpAddr,
    /// The TOS or traffic class the socket was last given; a new one has 0.
    ///
    /// It is a setting of the socket, not of a send, so it is held from the
    /// setting to the end of the send that is meant to have it. No other lock is
    /// taken meanwhile, and nothing waited for.
    marking: Mutex<u8>,
}

impl IoSocket {
    /// Registers `socket`, which is non-blocking.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver enabled.
    pub(crate) fn from_std(socket: std::net::UdpSocket) -> io::Result<Self> {
        let local = socket.local_addr()?.ip();
        Ok(Self {
            socket: UdpSocket::from_std(socket)?,
            local,
            marking: Mutex::new(0),
        })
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
        self.socket
            .try_io(Interest::READABLE, || self.receive(buffer, &mut control.0))
    }

    /// Sends once. Without room for it, the error is of the kind
    /// [`WouldBlock`](io::ErrorKind::WouldBlock), and
    /// [`writable`](Self::writable) then waits for room.
    pub(crate) fn try_send(&self, message: &Send<'_>) -> io::Result<()> {
        self.socket
            .try_io(Interest::WRITABLE, || self.send(message))
    }

    /// Ready when there may be something to receive. Only the last waker given
    /// is woken.
    ///
    /// # Errors
    ///
    /// The runtime is shut down.
    pub(crate) fn poll_recv_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.poll_recv_ready(cx)
    }

    /// Waits until there may be room to send.
    ///
    /// # Errors
    ///
    /// The runtime is shut down.
    pub(crate) async fn writable(&self) -> io::Result<()> {
        self.socket.writable().await
    }

    /// A receive whose control messages did not fit, which a [`ControlSpace`]
    /// does not allow, reports neither the local address nor ECN.
    fn receive(&self, buffer: &mut [u8], control: &mut [u8]) -> io::Result<Received> {
        let mut slices = [IoSliceMut::new(buffer)];
        let message = recvmsg::<SockaddrStorage>(
            self.socket.as_raw_fd(),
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
        for control in messages.into_iter().flatten() {
            let (to, interface) = match control {
                ControlMessageOwned::Ipv4PacketInfo(info) => (
                    IpAddr::from(info.ipi_addr.s_addr.to_ne_bytes()),
                    info.ipi_ifindex,
                ),
                ControlMessageOwned::Ipv6PacketInfo(info) => {
                    (IpAddr::from(info.ipi6_addr.s6_addr), info.ipi6_ifindex)
                }
                ControlMessageOwned::Unknown(control) => {
                    if let Some(tos) = traffic_class(&control) {
                        received.ecn = Some(ecn_codepoint(tos));
                    }
                    continue;
                }
                _ => continue,
            };
            // The kernel also gives a socket what is sent to a broadcast or
            // multicast address, and says so by the destination alone.
            received.to_group |= to != self.local;
            received.arrival = InterfaceIndex::new(interface).map(|interface| (to, interface));
        }
        Ok(received)
    }

    /// The datagram has no control messages: with packet information, the kernel
    /// refuses the largest ones as if there were no room for them yet, always. The
    /// socket already sends from its own address, through the interface of that.
    fn send(&self, send: &Send<'_>) -> io::Result<()> {
        debug_assert!(send.segment.is_none(), "one datagram is not segmented");
        let marking = send.ecn.unwrap_or(0);
        let mut last = lock(&self.marking);
        if *last != marking {
            match send.peer {
                SocketAddr::V4(_) => set_ip_tos(&self.socket, marking)?,
                SocketAddr::V6(_) => set_ipv6_tclass(&self.socket, marking.into())?,
            }
            *last = marking;
        }
        sendmsg(
            self.socket.as_raw_fd(),
            send.payloads,
            &[],
            MsgFlags::empty(),
            Some(&SockaddrStorage::from(send.peer)),
        )?;
        Ok(())
    }
}

/// The TOS or traffic class of a datagram, if `control` is the message with it. A
/// datagram without a mark has one too.
fn traffic_class(control: &UnknownCmsg) -> Option<u8> {
    let UnknownCmsg {
        cmsg_header,
        data_bytes,
    } = control;
    match (cmsg_header.cmsg_level, cmsg_header.cmsg_type) {
        (libc::IPPROTO_IP, libc::IP_RECVTOS) => data_bytes.first().copied(),
        (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
            let class = libc::c_int::from_ne_bytes(*data_bytes.first_chunk()?);
            u8::try_from(class).ok()
        }
        _ => None,
    }
}

/// The control message space one receive needs: the local address and the
/// traffic class or TOS, with room to spare.
pub(crate) struct ControlSpace(Vec<u8>);

impl Default for ControlSpace {
    fn default() -> Self {
        Self(nix::cmsg_space!(
            libc::in6_pktinfo,
            libc::in_pktinfo,
            libc::c_int,
            libc::c_int
        ))
    }
}

/// What `error`, of a receive or send, means for the socket. One without an
/// error code passes.
///
/// Those that pass are transient or concern one datagram. Among them are the ones
/// of a peer that no route leads to, which macOS also gives while the user has not
/// let the program use the local network.
pub(crate) fn failure(error: &io::Error) -> Failure {
    match error.raw_os_error().unwrap_or(libc::EIO) {
        libc::EINTR => Failure::Interrupted,
        libc::EINVAL => Failure::SendOption,
        libc::EMSGSIZE => Failure::TooLarge,
        libc::EADDRNOTAVAIL => Failure::AddressGone,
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
mod tests;
