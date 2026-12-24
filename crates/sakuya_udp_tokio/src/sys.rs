//! What the driver asks of the system's sockets and network, and what it gets
//! back. The system calls are in a module for each system.

#[cfg(target_os = "linux")]
mod linux;
// What needs no system call is tested on every system that has the types.
#[cfg(any(all(test, unix), target_os = "macos"))]
mod macos;
#[cfg(any(test, not(target_os = "linux")))]
mod source_address;
#[cfg(any(test, windows))]
mod windows;

use std::{
    io::IoSlice,
    net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

use sakuya_link::EcnCodepoint;

#[cfg(target_os = "linux")]
pub(crate) use self::linux::{
    ADDRESS_IN_USE, ADDRESS_NOT_AVAILABLE, BAD_SOCKET, ControlSpace, INTERFACE_GONE, IoSocket,
    LOOPBACK_TAKES_ITS_PREFIXES, MAX_GSO_BYTES, MAX_GSO_SEGMENTS, NetworkWatch, SocketRequest,
    failure, is_gone, open, open_sender,
};
#[cfg(target_os = "macos")]
pub(crate) use self::macos::{
    ADDRESS_IN_USE, ADDRESS_NOT_AVAILABLE, BAD_SOCKET, ControlSpace, INTERFACE_GONE, IoSocket,
    LOOPBACK_TAKES_ITS_PREFIXES, MAX_GSO_BYTES, MAX_GSO_SEGMENTS, NetworkWatch, failure, open_at,
};
#[cfg(not(target_os = "linux"))]
pub(crate) use self::source_address::source_towards;
#[cfg(windows)]
pub(crate) use self::windows::{
    ADDRESS_IN_USE, ADDRESS_NOT_AVAILABLE, BAD_SOCKET, ControlSpace, INTERFACE_GONE, IoSocket,
    LOOPBACK_TAKES_ITS_PREFIXES, MAX_GSO_BYTES, MAX_GSO_SEGMENTS, NetworkWatch, failure, open_at,
};
use crate::{driver::link_local, request::InterfaceIndex};

/// The most bytes one receive takes: a GRO batch is at most 64 KiB.
pub(crate) const RECEIVE_SIZE: usize = 1 << 16;

/// A socket just opened, with what its options turned out to allow.
pub(crate) struct Opened {
    pub(crate) socket: std::net::UdpSocket,
    pub(crate) local: SocketAddr,
    pub(crate) limits: SendLimits,
}

/// How large the datagrams are that a socket can send in one piece.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SendLimits {
    /// IPv4 datagrams leave with DF set and the kernel's PMTU ignored.
    pub(crate) no_fragment_v4: bool,
    /// IPv6 datagrams are never fragmented locally and the kernel's PMTU is
    /// ignored.
    pub(crate) no_fragment_v6: bool,
    /// The most bytes of one datagram the send buffer takes; `None` where it
    /// takes one of any size.
    pub(crate) send_buffer: Option<usize>,
}

impl SendLimits {
    /// The most bytes of a datagram to `peer` that can be sent, whatever the
    /// interface takes; `None` if it could not be kept from being fragmented.
    pub(crate) fn largest_unfragmented(&self, peer: IpAddr) -> Option<usize> {
        let no_fragment = match peer {
            IpAddr::V4(_) => self.no_fragment_v4,
            IpAddr::V6(_) => self.no_fragment_v6,
        };
        let largest = largest_payload(peer);
        no_fragment.then(|| self.send_buffer.map_or(largest, |room| largest.min(room)))
    }
}

/// The most bytes one UDP datagram to `peer` carries, whatever the socket and
/// the interface take.
pub(crate) fn largest_payload(peer: IpAddr) -> usize {
    match peer {
        IpAddr::V4(_) => 65_507,
        IpAddr::V6(_) => 65_527,
    }
}

/// What one receive gave: `len` bytes from `peer`, in segments of `stride`
/// bytes (the last may be shorter) when GRO joined several datagrams.
pub(crate) struct Received {
    pub(crate) len: usize,
    pub(crate) stride: usize,
    pub(crate) peer: SocketAddr,
    /// The local address the datagrams arrived at, and the interface.
    pub(crate) arrival: Option<(IpAddr, InterfaceIndex)>,
    /// The ECN codepoint of the datagrams' IP header, when the kernel
    /// reported it: GRO joins only datagrams with the same one.
    pub(crate) ecn: Option<EcnCodepoint>,
    /// The datagrams were sent to a broadcast or multicast address, not to
    /// the local address alone.
    pub(crate) to_group: bool,
}

impl Received {
    /// Whether a reply can go back: the datagrams came from a unicast
    /// address and port and were sent to this side alone.
    ///
    /// No program takes replies at port 0. Linux refuses to send there, or
    /// from a broadcast or multicast address, with the same `EINVAL` that a
    /// socket gives when it cannot segment or mark ECN. So such datagrams get
    /// no link.
    pub(crate) fn replyable(&self) -> bool {
        !self.to_group && unicast(self.peer)
    }
}

/// Whether `address` is a unicast address and port a datagram can be sent
/// to.
fn unicast(address: SocketAddr) -> bool {
    let ip = address.ip();
    let group = match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_multicast(),
    };
    address.port() != 0 && !ip.is_unspecified() && !group
}

/// One send: `payloads` in order to `peer`, as one datagram or, with
/// `segment`, as a GSO batch of datagrams of that size.
pub(crate) struct Send<'a> {
    pub(crate) payloads: &'a [IoSlice<'a>],
    pub(crate) peer: SocketAddr,
    /// The ECN bits to set; `None` sends without a mark.
    pub(crate) ecn: Option<u8>,
    /// The local address to send from. On other systems each socket is bound to
    /// one, and sends from it through the interface that has it.
    #[cfg(target_os = "linux")]
    pub(crate) local_ip: IpAddr,
    /// The interface to send through.
    #[cfg(target_os = "linux")]
    pub(crate) interface: InterfaceIndex,
    pub(crate) segment: Option<u16>,
    /// The socket is IPv6, so IPv4 peers are reached at their mapped
    /// address.
    #[cfg(target_os = "linux")]
    pub(crate) ipv6_socket: bool,
}

/// What a failed receive or send means for the socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// Nothing happened: the same call can be made again.
    Interrupted,
    /// What a system or driver that cannot segment gives.
    #[cfg(target_os = "linux")]
    Segmentation,
    /// What refusing an option of the send gives: segmentation or ECN.
    SendOption,
    /// The datagram is larger than the interface takes, or one that arrived is
    /// larger than the space given for it, and lost.
    TooLarge,
    /// The local address may not be one of this host any more. A socket that is
    /// bound to it works again once it is back. Windows also gives this for a
    /// datagram from an address of another interface to a loopback one.
    #[cfg(not(target_os = "linux"))]
    AddressGone,
    /// It concerns this datagram, its peer or the moment.
    Passing,
    /// The socket can do nothing more.
    Fatal,
}

/// An IPv4 address mapped into IPv6 as the IPv4 address it is. An IPv6
/// address keeps its scope if it is link-local, where the scope tells apart
/// the same address on different interfaces, and drops its flow label, which
/// does not name the peer.
pub(crate) fn canonical(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => {
                let scope = if link_local(address.ip()) {
                    v6.scope_id()
                } else {
                    0
                };
                SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, scope))
            }
        },
        SocketAddr::V4(_) => address,
    }
}

#[cfg(target_os = "linux")]
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn ecn_codepoint(tos: u8) -> EcnCodepoint {
    match tos & 0b11 {
        0b00 => EcnCodepoint::NotEct,
        0b01 => EcnCodepoint::Ect1,
        0b10 => EcnCodepoint::Ect0,
        _ => EcnCodepoint::Ce,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn a_mapped_address_is_the_ipv4_address_and_ipv6_keeps_its_scope() {
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(),
            443,
            7,
            0,
        ));
        assert_eq!(canonical(mapped), SocketAddr::from(([192, 0, 2, 1], 443)));
        let link_local = SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 7, 3);
        assert_eq!(
            canonical(SocketAddr::V6(link_local)),
            SocketAddr::V6(SocketAddrV6::new(*link_local.ip(), 443, 0, 3))
        );
        let global = SocketAddrV6::new("2001:db8::1".parse().unwrap(), 443, 7, 3);
        assert_eq!(
            canonical(SocketAddr::V6(global)),
            SocketAddr::V6(SocketAddrV6::new(*global.ip(), 443, 0, 0))
        );
    }

    fn received(peer: SocketAddr, to_group: bool) -> Received {
        Received {
            len: 0,
            stride: 0,
            peer,
            arrival: None,
            ecn: None,
            to_group,
        }
    }

    #[test]
    fn only_datagrams_from_a_unicast_peer_to_this_side_alone_can_be_replied_to() {
        let peer = SocketAddr::from(([192, 0, 2, 1], 4433));
        assert!(received(peer, false).replyable());
        assert!(!received(peer, true).replyable());
        for unreplyable in [
            SocketAddr::from(([192, 0, 2, 1], 0)),
            SocketAddr::from(([0, 0, 0, 0], 4433)),
            SocketAddr::from(([255, 255, 255, 255], 4433)),
            SocketAddr::from(([224, 0, 0, 1], 4433)),
            "[ff02::1]:4433".parse().unwrap(),
            "[::]:4433".parse().unwrap(),
        ] {
            assert!(!received(unreplyable, false).replyable(), "{unreplyable}");
        }
    }
}
