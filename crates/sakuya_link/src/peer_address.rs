//! What a peer's address says about its network, and its bytes.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use bytes::{Buf, BufMut};
use nitori_hetero::sum::{FullSum, Sum0, Sum1, Sum2, Sum3, Sum4, Sum5, Sum6, Sum7};
use nitori_io::SplitTo;

/// The address of a link's peer, as a transport that tells its network layer
/// apart from its own routing.
///
/// A peer's address is [`Link::Peer`](crate::Link::Peer): the type a link
/// chooses for the far end. The part of it that names the network is its
/// network address; what is left over, such as the port of a UDP address, is
/// the transport's own routing. Two addresses with the same network address
/// differ only in that routing. Whether a change of peer address is a
/// change of network path, and whether an address validation token still
/// matches, depend on this and nothing else.
pub trait PeerAddress {
    /// The network address of a peer address: the IP address for UDP. For a
    /// sum of peer address types, the sum of their network addresses.
    type NetworkAddress: Eq;

    /// The network address of this peer address.
    ///
    /// `None` when the transport cannot say, as for a target reached through
    /// a relay: the address then counts as a different network address from
    /// every other address, which is always safe.
    fn network_address(&self) -> Option<Self::NetworkAddress>;
}

/// Whether `a` and `b` have the same network address, which both must be
/// able to state.
#[must_use]
pub fn same_network_address<P: PeerAddress>(a: &P, b: &P) -> bool {
    matches!(
        (a.network_address(), b.network_address()),
        (Some(a), Some(b)) if a == b
    )
}

impl PeerAddress for SocketAddr {
    type NetworkAddress = IpAddr;

    fn network_address(&self) -> Option<IpAddr> {
        Some(self.ip())
    }
}

impl PeerAddress for Sum0 {
    type NetworkAddress = Sum0;

    fn network_address(&self) -> Option<Sum0> {
        match *self {}
    }
}

/// A peer address's stable byte form, for state kept outside the connection
/// that must be read back: the address in an address validation token.
///
/// The contract: a value whose [`network_address`](PeerAddress::network_address)
/// is `Some` reads back equal from what it wrote; a value whose network
/// address is `None` is never written. Reading what was not written by this
/// implementation fails or gives another value, which the user of the bytes
/// must survive; it must never be taken for proof.
///
/// Reading takes the source by [`Buf`] and [`SplitTo`], and writing takes a
/// [`BufMut`], as every format that is read and written whole in memory does.
pub trait PeerAddressCodec: PeerAddress + Sized {
    /// Writes this address.
    fn write_peer(&self, dst: &mut impl BufMut);

    /// Reads an address from the start of `src`, leaving what follows it.
    ///
    /// # Errors
    ///
    /// [`PeerAddressReadError`] when `src` holds no address of this type.
    fn read_peer<S: Buf + SplitTo>(src: &mut S) -> Result<Self, PeerAddressReadError>;
}

/// The bytes of a sum of peer address types: one byte, the position of the
/// member in the sum, then the member's own bytes.
///
/// The position counts members across segment boundaries. This trait
/// encodes and decodes the segment and all segments after it.
pub trait PeerAddressTailCodec: PeerAddressCodec {
    /// Writes the position of the member this value is, counted from
    /// `index` for the first member of this tail, then the member.
    fn write_member(&self, index: u8, dst: &mut impl BufMut);

    /// Reads the member at position `index` of this tail, counting down: the
    /// first member of the tail when `index` is zero.
    ///
    /// # Errors
    ///
    /// [`PeerAddressReadError`] when `index` names no member, or the bytes
    /// are not that member's.
    fn read_member<S: Buf + SplitTo>(index: u8, src: &mut S) -> Result<Self, PeerAddressReadError>;
}

macro_rules! peer_address_segment {
    ($sum:ident, $width:literal; $(($variant:ident, $index:literal, $member:ident)),+ $(,)?) => {
        impl<$($member: PeerAddress,)+ R: FullSum + PeerAddress> PeerAddress for $sum<$($member,)+ R>
        where
            R::NetworkAddress: FullSum,
        {
            type NetworkAddress = $sum<$($member::NetworkAddress,)+ R::NetworkAddress>;

            fn network_address(&self) -> Option<Self::NetworkAddress> {
                match self {
                    $(Self::$variant(member) => member.network_address().map($sum::$variant),)+
                    Self::Next(rest) => rest.network_address().map($sum::Next),
                }
            }
        }

        impl<$($member: PeerAddressCodec,)+ R: FullSum + PeerAddressTailCodec>
            PeerAddressCodec for $sum<$($member,)+ R>
        where
            R::NetworkAddress: FullSum,
        {
            fn write_peer(&self, dst: &mut impl BufMut) {
                self.write_member(0, dst);
            }

            fn read_peer<S: Buf + SplitTo>(src: &mut S) -> Result<Self, PeerAddressReadError> {
                if !src.has_remaining() {
                    return Err(PeerAddressReadError::Incomplete);
                }
                let index = src.get_u8();
                Self::read_member(index, src)
            }
        }

        impl<$($member: PeerAddressCodec,)+ R: FullSum + PeerAddressTailCodec>
            PeerAddressTailCodec for $sum<$($member,)+ R>
        where
            R::NetworkAddress: FullSum,
        {
            fn write_member(&self, index: u8, dst: &mut impl BufMut) {
                match self {
                    $(Self::$variant(member) => {
                        dst.put_u8(index + $index);
                        member.write_peer(dst);
                    })+
                    // The token format reserves one byte for the member number.
                    Self::Next(rest) => rest.write_member(index + $width, dst),
                }
            }

            fn read_member<S: Buf + SplitTo>(
                index: u8,
                src: &mut S,
            ) -> Result<Self, PeerAddressReadError> {
                match index {
                    $($index => $member::read_peer(src).map(Self::$variant),)+
                    _ => R::read_member(index - $width, src).map(Self::Next),
                }
            }
        }
    };
}

peer_address_segment!(Sum1, 1; (V0, 0, A));
peer_address_segment!(Sum2, 2; (V0, 0, A), (V1, 1, B));
peer_address_segment!(Sum3, 3; (V0, 0, A), (V1, 1, B), (V2, 2, C));
peer_address_segment!(Sum4, 4; (V0, 0, A), (V1, 1, B), (V2, 2, C), (V3, 3, D));
peer_address_segment!(Sum5, 5; (V0, 0, A), (V1, 1, B), (V2, 2, C), (V3, 3, D), (V4, 4, E));
peer_address_segment!(Sum6, 6; (V0, 0, A), (V1, 1, B), (V2, 2, C), (V3, 3, D), (V4, 4, E), (V5, 5, F));
peer_address_segment!(Sum7, 7; (V0, 0, A), (V1, 1, B), (V2, 2, C), (V3, 3, D), (V4, 4, E), (V5, 5, F), (V6, 6, G));

impl PeerAddressCodec for Sum0 {
    fn write_peer(&self, _: &mut impl BufMut) {
        match *self {}
    }

    fn read_peer<S: Buf + SplitTo>(_: &mut S) -> Result<Self, PeerAddressReadError> {
        Err(PeerAddressReadError::UnknownMember)
    }
}

impl PeerAddressTailCodec for Sum0 {
    fn write_member(&self, _: u8, _: &mut impl BufMut) {
        match *self {}
    }

    fn read_member<S: Buf + SplitTo>(_: u8, _: &mut S) -> Result<Self, PeerAddressReadError> {
        Err(PeerAddressReadError::UnknownMember)
    }
}

/// The family byte of an IPv4 address.
const IPV4: u8 = 4;

/// The family byte of an IPv6 address.
const IPV6: u8 = 6;

/// The bytes of a socket address: a family byte, the IP address, the port,
/// and for IPv6 the flow information and the scope ID, all in network order.
///
/// The IPv6 scope ID is kept because a UDP link keeps it: link-local
/// addresses on different interfaces are different peers, and an address
/// must read back equal.
impl PeerAddressCodec for SocketAddr {
    fn write_peer(&self, dst: &mut impl BufMut) {
        match self {
            SocketAddr::V4(address) => {
                dst.put_u8(IPV4);
                dst.put_slice(&address.ip().octets());
                dst.put_u16(address.port());
            }
            SocketAddr::V6(address) => {
                dst.put_u8(IPV6);
                dst.put_slice(&address.ip().octets());
                dst.put_u16(address.port());
                dst.put_u32(address.flowinfo());
                dst.put_u32(address.scope_id());
            }
        }
    }

    fn read_peer<S: Buf + SplitTo>(src: &mut S) -> Result<Self, PeerAddressReadError> {
        if !src.has_remaining() {
            return Err(PeerAddressReadError::Incomplete);
        }
        match src.get_u8() {
            IPV4 => {
                if src.remaining() < 4 + 2 {
                    return Err(PeerAddressReadError::Incomplete);
                }
                let mut octets = [0; 4];
                src.copy_to_slice(&mut octets);
                let port = src.get_u16();
                Ok(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(octets),
                    port,
                )))
            }
            IPV6 => {
                if src.remaining() < 16 + 2 + 4 + 4 {
                    return Err(PeerAddressReadError::Incomplete);
                }
                let mut octets = [0; 16];
                src.copy_to_slice(&mut octets);
                let port = src.get_u16();
                let flowinfo = src.get_u32();
                let scope_id = src.get_u32();
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(octets),
                    port,
                    flowinfo,
                    scope_id,
                )))
            }
            _ => Err(PeerAddressReadError::UnknownFamily),
        }
    }
}

/// [`PeerAddressCodec::read_peer`] found no address in its source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PeerAddressReadError {
    /// The source ended before the address did.
    Incomplete,
    /// The family byte of a socket address is neither IPv4's nor IPv6's.
    UnknownFamily,
    /// The position of a member names no member of the sum, or the type has
    /// no bytes to read.
    UnknownMember,
}

impl fmt::Display for PeerAddressReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Incomplete => "the bytes end before the peer address does",
            Self::UnknownFamily => "the peer address has an unknown address family",
            Self::UnknownMember => "the peer address names no member of its sum",
        })
    }
}

impl core::error::Error for PeerAddressReadError {}

#[cfg(test)]
mod tests {
    use super::*;

    type Sum = Sum2<SocketAddr, SocketAddr>;

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_port_change_keeps_the_network_address_and_an_ip_change_does_not() {
        let a = addr("198.51.100.7:50000");
        assert!(same_network_address(&a, &addr("198.51.100.7:50001")));
        assert!(!same_network_address(&a, &addr("203.0.113.9:50000")));
        assert!(same_network_address(
            &addr("[2001:db8::1]:1"),
            &addr("[2001:db8::1]:2")
        ));
    }

    #[test]
    fn different_members_of_a_sum_differ_in_network_address() {
        let a: Sum = Sum2::V0(addr("198.51.100.7:50000"));
        let b: Sum = Sum2::V1(addr("198.51.100.7:50000"));
        assert!(same_network_address(&a, &a.clone()));
        assert!(!same_network_address(&a, &b));
    }

    #[test]
    fn socket_addresses_and_sums_read_back_what_they_wrote() {
        for text in ["198.51.100.7:50000", "[2001:db8::1]:443", "[fe80::1%3]:443"] {
            let mut bytes = Vec::new();
            addr(text).write_peer(&mut bytes);
            let mut src = &bytes[..];
            assert_eq!(SocketAddr::read_peer(&mut src), Ok(addr(text)));
            assert!(src.is_empty());
        }
        let second: Sum = Sum2::V1(addr("198.51.100.7:50000"));
        let mut bytes = Vec::new();
        second.write_peer(&mut bytes);
        assert_eq!(bytes[0], 1);
        let mut src = &bytes[..];
        let read = Sum::read_peer(&mut src).unwrap();
        assert!(matches!(read, Sum2::V1(a) if a == addr("198.51.100.7:50000")));
        assert!(src.is_empty());

        type Segmented = Sum1<
            SocketAddr,
            Sum7<
                SocketAddr,
                SocketAddr,
                SocketAddr,
                SocketAddr,
                SocketAddr,
                SocketAddr,
                SocketAddr,
            >,
        >;
        let last: Segmented = Sum1::Next(Sum7::V6(addr("198.51.100.7:50000")));
        bytes.clear();
        last.write_peer(&mut bytes);
        assert_eq!(bytes[0], 7);
        let mut src = &bytes[..];
        assert_eq!(Segmented::read_peer(&mut src), Ok(last));
        assert!(src.is_empty());
    }

    #[test]
    fn reading_bad_bytes_fails() {
        let mut bytes = Vec::new();
        addr("198.51.100.7:50000").write_peer(&mut bytes);
        let mut short = &bytes[..bytes.len() - 1];
        assert_eq!(
            SocketAddr::read_peer(&mut short),
            Err(PeerAddressReadError::Incomplete)
        );
        let mut family = &[9u8, 0, 0][..];
        assert_eq!(
            SocketAddr::read_peer(&mut family),
            Err(PeerAddressReadError::UnknownFamily)
        );
        let mut member = &[2u8][..];
        assert_eq!(
            Sum::read_peer(&mut member).map(|_| ()),
            Err(PeerAddressReadError::UnknownMember)
        );
        let mut empty = &[][..];
        assert_eq!(
            Sum::read_peer(&mut empty).map(|_| ()),
            Err(PeerAddressReadError::Incomplete)
        );
    }
}
