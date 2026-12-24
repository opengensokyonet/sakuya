//! The sockets of a binding on Windows, each bound to one address: opening one,
//! and receiving and sending a datagram.

use core::task::{Context, Poll};
use std::{io, net::SocketAddr, os::windows::io::AsSocket};

use sakuya_udp_windows::{
    IpVersion, MessageSocket, ignore_icmp_errors, segments_sends, set_exclusive_address_use,
    set_path_mtu_probe, set_receive_ecn, set_receive_packet_info,
};
use snafu::ResultExt;
use socket2::{Domain, MsgHdr, Protocol, SockAddr, SockRef, Socket, Type};
use tokio::io::Interest;

use super::send_control::SendControl;
use crate::{
    driver::{
        BindError, CreateSnafu, DualStackSnafu, Ipv4PacketInfoSnafu, Ipv6PacketInfoSnafu,
        LocalAddressSnafu,
    },
    request::InterfaceIndex,
    sys::{Failure, Opened, Received, Send, SendLimits, canonical, ecn_codepoint},
};

/// The most datagrams of one segmented send. Windows 11 may take more.
pub(crate) const MAX_GSO_SEGMENTS: usize = 64;

/// The most bytes of one segmented send: one UDP payload over IPv4.
pub(crate) const MAX_GSO_BYTES: usize = 65_507;

/// `WSAEADDRINUSE`: the error code of an address and port that another socket
/// has.
pub(crate) const ADDRESS_IN_USE: i32 = 10048;

/// `WSAEADDRNOTAVAIL`: the error code of an address that is not one of this
/// host, or not yet.
pub(crate) const ADDRESS_NOT_AVAILABLE: i32 = 10049;

/// `WSAENOTSOCK`: the error code of a socket that is none, or not any more.
pub(crate) const BAD_SOCKET: i32 = 10038;

/// `WSAENETDOWN`: the error code given for an interface that is not there.
pub(crate) const INTERFACE_GONE: i32 = 10050;

/// `ERROR_INVALID_HANDLE`
const INVALID_HANDLE: i32 = 6;
/// `WSAEINTR`
const INTERRUPTED: i32 = 10004;
/// `WSAEBADF`
const BAD_HANDLE: i32 = 10009;
/// `WSAEACCES`
const ACCESS_DENIED: i32 = 10013;
/// `WSAEFAULT`
const BAD_POINTER: i32 = 10014;
/// `WSAEINVAL`
const INVALID_ARGUMENT: i32 = 10022;
/// `WSAEMSGSIZE`
const MESSAGE_TOO_LONG: i32 = 10040;
/// `WSAENOPROTOOPT`
const UNKNOWN_OPTION: i32 = 10042;
/// `WSAEOPNOTSUPP`
const NOT_SUPPORTED: i32 = 10045;
/// `WSAENETRESET`
const NETWORK_RESET: i32 = 10052;
/// `WSAECONNRESET`
const CONNECTION_RESET: i32 = 10054;
/// `WSANOTINITIALISED`
const WINSOCK_NOT_STARTED: i32 = 10093;

/// The receive buffer a socket asks for, in bytes, when the buffer it starts
/// with is smaller: room for bursts that arrive while the endpoint is still
/// handling the last batch.
const RECEIVE_BUFFER_REQUEST: usize = 4 << 20;

/// How many errors of earlier sends one receive reads past.
const ERRORS_PER_RECEIVE: usize = 32;

/// Opens a UDP socket at `address`, a specific one, for its IP version alone. It
/// shares its address and port with no other.
///
/// The system sends from it through the interface that has the address.
///
/// Options that only improve what the socket reports or how much it holds are
/// set when the system allows them and left otherwise: DF, reading ECN, leaving
/// out ICMP errors, a larger receive buffer.
pub(crate) fn open_at(address: SocketAddr) -> Result<Opened, BindError> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )
    .context(CreateSnafu)?;
    let options = socket.as_socket();
    let version = match address {
        SocketAddr::V4(_) => IpVersion::V4,
        SocketAddr::V6(_) => {
            socket.set_only_v6(true).context(DualStackSnafu)?;
            IpVersion::V6
        }
    };
    set_exclusive_address_use(options).context(CreateSnafu)?;
    let packet_info = set_receive_packet_info(options, version);
    match version {
        IpVersion::V4 => packet_info.context(Ipv4PacketInfoSnafu)?,
        IpVersion::V6 => packet_info.context(Ipv6PacketInfoSnafu)?,
    }
    let no_fragment = set_path_mtu_probe(options, version).is_ok();
    let _ = set_receive_ecn(options, version);
    let _ = ignore_icmp_errors(options);
    if socket
        .recv_buffer_size()
        .is_ok_and(|current| current < RECEIVE_BUFFER_REQUEST)
    {
        let _ = socket.set_recv_buffer_size(RECEIVE_BUFFER_REQUEST);
    }

    socket
        .bind(&SockAddr::from(address))
        .map_err(|source| match source.raw_os_error() {
            // Access is denied where a socket of another program has the port on
            // every address for itself alone, and where the system keeps the port.
            Some(ADDRESS_IN_USE | ACCESS_DENIED) => BindError::PortInUse { address },
            Some(ADDRESS_NOT_AVAILABLE) => BindError::AddressNotLocal {
                address: address.ip(),
            },
            _ => BindError::Bind { address, source },
        })?;
    let socket = std::net::UdpSocket::from(socket);
    let local = socket.local_addr().context(LocalAddressSnafu)?;
    Ok(Opened {
        socket,
        local,
        limits: SendLimits {
            no_fragment_v4: address.is_ipv4() && no_fragment,
            no_fragment_v6: address.is_ipv6() && no_fragment,
            // Windows takes a datagram of any size, whatever the buffer holds.
            send_buffer: None,
        },
    })
}

/// A socket on the runtime.
pub(crate) struct IoSocket {
    socket: MessageSocket,
    /// Whether the system can split a send. One that cannot may ignore that it is
    /// asked to, and send everything as one datagram.
    segments: bool,
}

impl IoSocket {
    /// Registers `socket`, and makes it non-blocking.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver enabled.
    pub(crate) fn from_std(socket: std::net::UdpSocket) -> io::Result<Self> {
        let segments = segments_sends(socket.as_socket());
        Ok(Self {
            socket: MessageSocket::from_std(socket).map_err(io::Error::other)?,
            segments,
        })
    }

    /// Receives once into `buffer`. With nothing to receive, the error is of the
    /// kind [`WouldBlock`](io::ErrorKind::WouldBlock), and
    /// [`poll_recv_ready`](Self::poll_recv_ready) then waits for more. What does
    /// not fit into `buffer` is lost, with the error `WSAEMSGSIZE`.
    pub(crate) fn try_receive(
        &self,
        buffer: &mut [u8],
        _control: &mut ControlSpace,
    ) -> io::Result<Received> {
        let received = past_earlier_sends(|| self.socket.try_receive(buffer))?;
        Ok(Received {
            len: received.length,
            stride: received.length,
            peer: canonical(received.peer),
            arrival: received.arrival.and_then(|arrival| {
                let interface = InterfaceIndex::new(arrival.interface.get())?;
                Some((arrival.address, interface))
            }),
            ecn: received.ecn.map(ecn_codepoint),
            to_group: received.to_group,
        })
    }

    /// Sends once. Without room for it, the error is of the kind
    /// [`WouldBlock`](io::ErrorKind::WouldBlock), and
    /// [`writable`](Self::writable) then waits for room.
    pub(crate) fn try_send(&self, send: &Send<'_>) -> io::Result<()> {
        // Windows refuses to mark CE as it refuses ECN it cannot do.
        debug_assert_ne!(send.ecn, Some(0b11), "this side never sends CE");
        if send.segment.is_some() && !self.segments {
            return Err(io::Error::from_raw_os_error(INVALID_ARGUMENT));
        }
        let peer = SockAddr::from(send.peer);
        let control = <SendControl>::new(send.peer, send.ecn, send.segment);
        let mut message = MsgHdr::new().with_addr(&peer).with_buffers(send.payloads);
        if !control.bytes().is_empty() {
            message = message.with_control(control.bytes());
        }
        let socket = self.socket.socket();
        socket.try_io(Interest::WRITABLE, || {
            SockRef::from(socket).sendmsg(&message, 0)
        })?;
        Ok(())
    }

    /// Ready when there may be something to receive. Only the last waker given
    /// is woken.
    ///
    /// # Errors
    ///
    /// The runtime is shut down.
    pub(crate) fn poll_recv_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.socket().poll_recv_ready(cx)
    }

    /// Waits until there may be room to send.
    ///
    /// # Errors
    ///
    /// The runtime is shut down.
    pub(crate) async fn writable(&self) -> io::Result<()> {
        self.socket.socket().writable().await
    }
}

/// The control message space one receive needs: none, as the socket brings its
/// own.
#[derive(Default)]
pub(crate) struct ControlSpace(());

/// Calls `receive` until it gives something else than the error of an earlier
/// send. Each call uses one of those up, and none says anything of what there is
/// to receive.
///
/// After [`ERRORS_PER_RECEIVE`] of them, it was interrupted: the caller can go on
/// at once, and lets others have their turn as after any receive.
fn past_earlier_sends<T>(mut receive: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..ERRORS_PER_RECEIVE {
        match receive() {
            Err(error)
                if matches!(error.raw_os_error(), Some(CONNECTION_RESET | NETWORK_RESET)) => {}
            received => return received,
        }
    }
    Err(io::Error::from_raw_os_error(INTERRUPTED))
}

/// What `error`, of a receive or send, means for the socket. One without an
/// error code passes.
///
/// Those that pass are transient or concern one datagram, such as one to a peer
/// that no route leads to.
pub(crate) fn failure(error: &io::Error) -> Failure {
    let Some(code) = error.raw_os_error() else {
        return Failure::Passing;
    };
    match code {
        INTERRUPTED => Failure::Interrupted,
        INVALID_ARGUMENT | UNKNOWN_OPTION | NOT_SUPPORTED => Failure::SendOption,
        MESSAGE_TOO_LONG => Failure::TooLarge,
        ADDRESS_NOT_AVAILABLE => Failure::AddressGone,
        INVALID_HANDLE | BAD_HANDLE | BAD_SOCKET | BAD_POINTER | WINSOCK_NOT_STARTED => {
            Failure::Fatal
        }
        _ => Failure::Passing,
    }
}

#[cfg(test)]
mod tests;
