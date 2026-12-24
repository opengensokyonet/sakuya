//! What requests come to, and which of them overlap.

use core::cell::{Cell, RefCell};

use super::*;
use crate::network::{InterfaceAddress, InterfaceFacts, Mtu, Update};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn index(index: u32) -> InterfaceIndex {
    InterfaceIndex::new(index).unwrap()
}

/// Two interfaces, each with an address of its own, one they share, and the
/// same link-local address.
fn interfaces() -> Interfaces {
    let mut interfaces = Interfaces::default();
    for (number, own) in [(2, "192.0.2.5"), (3, "198.51.100.5")] {
        interfaces.apply(Update::Interface(
            index(number),
            InterfaceFacts {
                name: format!("eth{number}"),
                mtu: Mtu::of_both(1500),
                loopback: false,
                running: true,
                times_connected: Some(1),
            },
        ));
        for local in [own, "203.0.113.5", "fe80::5"] {
            interfaces.apply(Update::Address {
                interface: index(number),
                address: InterfaceAddress {
                    local: ip(local),
                    prefix: ip(local),
                    prefix_length: 24,
                },
                created: None,
            });
        }
    }
    interfaces
}

fn address(address: &str, interface: Option<u32>) -> UdpBindingScope {
    UdpBindingScope::Address {
        address: ip(address),
        interface: interface.map(|number| InterfaceSelector::Index(index(number))),
    }
}

fn interface(number: u32, versions: IpVersions) -> UdpBindingScope {
    UdpBindingScope::Interface {
        interface: InterfaceSelector::Index(index(number)),
        versions,
    }
}

fn host(versions: IpVersions) -> UdpBindingScope {
    UdpBindingScope::Host { versions }
}

fn covered(scope: &UdpBindingScope) -> Result<Coverage, BindError> {
    cover(&interfaces(), scope)
}

#[test]
fn an_address_is_covered_on_the_one_interface_that_has_it() {
    let coverage = covered(&address("192.0.2.5", None)).unwrap();
    assert_eq!(coverage.interface(), Some(index(2)));
    assert_eq!(
        coverage.socket_address(443),
        "192.0.2.5:443".parse().unwrap()
    );
    let coverage = covered(&address("fe80::5", Some(3))).unwrap();
    assert_eq!(
        coverage.socket_address(443),
        SocketAddrV6::new("fe80::5".parse().unwrap(), 443, 0, 3).into()
    );
}

#[test]
fn a_request_for_what_is_not_there_says_what_is_wrong() {
    for unusable in [
        "0.0.0.0",
        "::",
        "255.255.255.255",
        "224.0.0.1",
        "ff02::1",
        "::ffff:192.0.2.5",
    ] {
        assert!(
            matches!(
                covered(&address(unusable, None)),
                Err(BindError::UnusableAddress { .. })
            ),
            "{unusable}"
        );
    }
    for (scope, wanted) in [
        (address("192.0.2.6", None), "not local"),
        (address("192.0.2.5", Some(3)), "not local"),
        (address("203.0.113.5", None), "interface required"),
        (address("fe80::5", None), "interface required"),
        (address("192.0.2.5", Some(9)), "no interface"),
        (interface(9, IpVersions::Both), "no interface"),
    ] {
        let error = match covered(&scope) {
            Err(BindError::AddressNotLocal { .. }) => "not local",
            Err(BindError::InterfaceRequired { .. }) => "interface required",
            Err(BindError::InterfaceNotFound { .. }) => "no interface",
            _ => "another outcome",
        };
        assert_eq!(error, wanted, "{scope:?}");
    }
}

#[test]
fn requests_overlap_when_they_may_cover_the_same_address() {
    use IpVersions::{Both, V4, V6};
    for (a, b, overlap) in [
        (host(Both), address("192.0.2.5", None), true),
        (host(V6), address("192.0.2.5", None), false),
        (host(V4), host(V6), false),
        (host(V4), host(Both), true),
        (host(V4), interface(2, V4), true),
        (interface(2, V4), interface(2, Both), true),
        (interface(2, V4), interface(2, V6), false),
        (interface(2, Both), interface(3, Both), false),
        (interface(2, V4), address("192.0.2.5", None), true),
        // The address can come to be on the other interface.
        (interface(3, V4), address("192.0.2.5", None), true),
        (interface(2, V6), address("fe80::5", Some(2)), true),
        (interface(3, V6), address("fe80::5", Some(2)), false),
        (
            address("fe80::5", Some(2)),
            address("fe80::5", Some(3)),
            false,
        ),
        (
            address("203.0.113.5", Some(2)),
            address("203.0.113.5", Some(3)),
            true,
        ),
        (
            address("192.0.2.5", None),
            address("198.51.100.5", None),
            false,
        ),
    ] {
        let (first, second) = (covered(&a).unwrap(), covered(&b).unwrap());
        assert_eq!(first.overlaps(&second), overlap, "{a:?} and {b:?}");
        assert_eq!(second.overlaps(&first), overlap, "{b:?} and {a:?}");
    }
}

/// Sockets on a port, which is free again once they are dropped.
struct OnPort<'a> {
    port: u16,
    open: &'a RefCell<Vec<u16>>,
}

impl Drop for OnPort<'_> {
    fn drop(&mut self) {
        self.open.borrow_mut().retain(|port| *port != self.port);
    }
}

#[test]
fn a_binding_on_any_port_gets_none_of_an_overlapping_one() {
    let other = BindingId::new();
    let open = RefCell::new(Vec::new());
    // The system chooses the lowest free port, and does not know of the other
    // binding on the first two.
    let choose = |port| {
        assert_eq!(port, 0);
        let port = (5001..).find(|port| !open.borrow().contains(port)).unwrap();
        open.borrow_mut().push(port);
        Ok((port, OnPort { port, open: &open }))
    };
    let overlapping = |port| (port <= 5002).then(|| other.clone());
    let (port, sockets) = open_apart(0, overlapping, choose).unwrap();
    assert_eq!((port, sockets.port), (5003, 5003));
    // The others are closed.
    assert_eq!(*open.borrow(), [5003]);
}

#[test]
fn a_binding_with_an_overlapping_one_on_every_port_is_refused() {
    let other = BindingId::new();
    let opened = Cell::new(0);
    let choose = |_| {
        opened.set(opened.get() + 1);
        Ok((5000 + opened.get(), ()))
    };
    let result = open_apart(0, |_| Some(other.clone()), choose);
    let last = 5000 + opened.get();
    assert!(
        matches!(&result, Err(BindError::Overlap { binding, port }) if *binding == other && *port == last),
        "{result:?}"
    );
    assert_eq!(usize::from(opened.get()), PORT_ATTEMPTS);
}

#[test]
fn a_given_port_of_an_overlapping_binding_is_not_opened() {
    let other = BindingId::new();
    let overlapping = |port| (port == 5001).then(|| other.clone());
    let refused = open_apart(5001, overlapping, |_| -> Result<(u16, ()), BindError> {
        unreachable!("the port is not opened")
    });
    assert!(matches!(
        refused,
        Err(BindError::Overlap { port: 5001, .. })
    ));
    let opened = open_apart(5002, overlapping, |port| Ok((port, ())));
    assert_eq!(opened.unwrap().0, 5002);
}
