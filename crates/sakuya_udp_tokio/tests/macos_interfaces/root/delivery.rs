//! Which binding and link a datagram belongs to, and where it leaves.

use core::{net::SocketAddr, time::Duration};
use std::net::UdpSocket;

use sakuya_link::{AcceptingLinkBinding, Link};
use sakuya_udp_tokio::{
    BindError, IpVersions, LinkEndedError, SendDatagramError, UdpBindingRequest,
};

use crate::{
    harness::{
        Interface, address_on, arrives, as_root, bind, connect, driver, end_of, exchange, lasts,
        named, parsed, refused, run, send, sockets_on, try_as_root, try_send, within,
        without_length,
    },
    host::{Host, unused_number},
};

/// `EHOSTUNREACH`.
const NO_ROUTE: i32 = 65;

/// Two interfaces with a host behind each.
fn two_interfaces() -> (Interface, Interface, Host, Host) {
    let first = Interface::first(&["10.77.0.1/24", "fd77::1/64"]);
    let second = Interface::second(&["10.78.0.1/24", "fd78::1/64"]);
    let behind_first = Host::new(&first, &["10.77.0.2", "fd77::2"]);
    let behind_second = Host::new(&second, &["10.78.0.2", "fd78::2"]);
    (first, second, behind_first, behind_second)
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn what_arrives_on_another_interface_is_for_the_whole_host_alone() {
    run(async {
        let (first, second, mut behind_first, mut behind_second) = two_interfaces();
        let driver = driver();
        for (own, peer, other_peer) in [
            ("10.77.0.1", "10.77.0.2", "10.78.0.2"),
            ("fd77::1", "fd77::2", "fd78::2"),
        ] {
            let whole = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
            let request = UdpBindingRequest::interface(named(&first), IpVersions::Both, 0);
            let alone = bind(&driver, &request);

            let link = arrives(&whole, &mut behind_second, other_peer, own).await;

            // The same way to the binding of the interface, and then one that it
            // takes, which comes to the same socket after it.
            let number = unused_number();
            behind_second.send(
                SocketAddr::new(parsed(other_peer), number),
                SocketAddr::new(parsed(own), alone.local_address().port()),
                "elsewhere",
            );
            std::thread::sleep(Duration::from_millis(500));
            let _ = exchange(&alone, &mut behind_first, peer, own).await;
            lasts("a link from another interface", alone.accept()).await;

            // The link is on the interface that has the address.
            second.disconnect();
            second.connect();
            lasts("the link, whose interface has its address", link.ended()).await;
            first.disconnect();
            first.connect();
            let disconnected = LinkEndedError::Disconnected {
                interface: first.index(),
            };
            assert_eq!(end_of(&link).await, disconnected);
            // The system may check the IPv6 addresses again.
            for (interface, own) in [
                (&first, "10.77.0.1"),
                (&first, "fd77::1"),
                (&second, "10.78.0.1"),
                (&second, "fd78::1"),
            ] {
                interface.wait_for(own);
            }
        }
    });
}

/// A route to a network, which is removed when the test is done.
struct Route(&'static str);

impl Route {
    fn new(network: &'static str, gateway: &str) -> Self {
        as_root("/sbin/route", &format!("-n add {network} {gateway}"));
        Self(network)
    }
}

impl Drop for Route {
    fn drop(&mut self) {
        if let Err(error) = try_as_root("/sbin/route", &format!("-n delete {}", self.0)) {
            println!("{error}");
        }
    }
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn a_link_sends_through_the_interface_of_its_address_or_not_at_all() {
    run(async {
        let (first, second, mut behind_first, mut behind_second) = two_interfaces();
        // Documentation addresses, which only a host behind the first leads to.
        let _routes = [
            Route::new("-net 203.0.113.0/24", "10.77.0.2"),
            Route::new("-inet6 -net 2001:db8:9::/48", "fd77::2"),
        ];
        let driver = driver();
        for (on_first, on_second, peer) in [
            ("10.77.0.1", "10.78.0.1", "203.0.113.9"),
            ("fd77::1", "fd78::1", "2001:db8:9::9"),
        ] {
            let peer = SocketAddr::new(parsed(peer), unused_number());
            let binding = bind(&driver, &address_on(on_first, &first, 0));
            let arriving = format!("arriving-{}", peer.port());
            send(&connect(&binding, peer).await, &arriving).await;
            assert_eq!(behind_first.receives(&arriving).to, peer);

            let astray = format!("astray-{}", peer.port());
            for request in [
                address_on(on_second, &second, 0),
                UdpBindingRequest::interface(named(&second), IpVersions::Both, 0),
            ] {
                let binding = bind(&driver, &request);
                let link = connect(&binding, peer).await;
                assert_eq!(link.id().local.ip(), parsed(on_second), "{request:?}");
                match try_send(&link, astray.as_bytes()).await {
                    Err(SendDatagramError::Refused { source })
                        if source.raw_os_error() == Some(NO_ROUTE) => {}
                    sent => panic!("{request:?} to {peer}: {sent:?}"),
                }
            }
            std::thread::sleep(Duration::from_millis(500));
            assert!(!behind_first.has_received(&astray));
            assert!(!behind_second.has_received(&astray));
        }
    });
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn a_link_with_this_host_at_its_link_local_address_is_on_the_interface_of_that() {
    run(async {
        let own = "fe80::77";
        let lan = Interface::first(&["fe80::77/64"]);
        let driver = driver();
        for request in [
            address_on(own, &lan, 0),
            UdpBindingRequest::interface(named(&lan), IpVersions::V6, 0),
            UdpBindingRequest::host(IpVersions::Both, 0),
        ] {
            let binding = bind(&driver, &request);
            let local = lan.at(own, binding.local_address().port());
            let program = UdpSocket::bind(lan.at(own, 0)).unwrap();
            program
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let peer = program.local_addr().unwrap();
            println!("{request:?}: from {peer:?} to {local:?}");
            program.send_to(b"question", local).unwrap();
            let link = within("a link from this host", binding.accept())
                .await
                .unwrap();
            // The numbers of the interfaces are part of these.
            assert_eq!(link.id().local, local, "{request:?}");
            assert_eq!(link.id().peer, lan.at(own, peer.port()), "{request:?}");
            send(&link, "answer").await;
            let mut buffer = [0; 100];
            let (length, from) = program
                .recv_from(&mut buffer)
                .unwrap_or_else(|error| panic!("{request:?}: no answer: {error}"));
            assert_eq!((&buffer[..length], from), (&b"answer"[..], local));
        }
    });
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn each_of_two_addresses_of_an_interface_is_answered_from() {
    run(async {
        // The second of each version is a service address, without a network.
        let lan = Interface::first(&["10.77.0.1/24", "10.99.0.1/32", "fd77::1/64", "fd99::1/128"]);
        let mut host = Host::new(&lan, &["10.77.0.2", "fd77::2"]);
        let driver = driver();
        for (peer, own) in [
            ("10.77.0.2", ["10.77.0.1", "10.99.0.1"]),
            ("fd77::2", ["fd77::1", "fd99::1"]),
        ] {
            for request in [
                UdpBindingRequest::interface(named(&lan), IpVersions::Both, 0),
                UdpBindingRequest::host(IpVersions::Both, 0),
            ] {
                let binding = bind(&driver, &request);
                for own in own {
                    let _ = exchange(&binding, &mut host, peer, own).await;
                }
            }
            for own in own {
                let binding = bind(&driver, &address_on(own, &lan, 0));
                let _ = exchange(&binding, &mut host, peer, own).await;
            }
        }
    });
}

/// An address that two interfaces have has one socket, whichever of them a binding
/// is of.
async fn has_one_socket(address: &str, versions: IpVersions) {
    let own = without_length(address);
    let first = Interface::first(&[address]);
    let second = Interface::second(&[address]);
    let driver = driver();
    let error = refused(&driver, &UdpBindingRequest::address(parsed(own), 0));
    assert!(
        matches!(error, BindError::InterfaceRequired { .. }),
        "{error:?}"
    );

    let on = |interface, port| UdpBindingRequest::interface(named(interface), versions, port);
    let of_first = bind(&driver, &on(&first, 0));
    let port = of_first.local_address().port();
    let error = refused(&driver, &on(&second, port));
    assert!(matches!(error, BindError::PortInUse { .. }), "{error:?}");
    drop(of_first);
    drop(bind(&driver, &on(&second, port)));

    let whole = bind(&driver, &UdpBindingRequest::host(versions, port));
    let sockets = sockets_on(port);
    let there = sockets.iter().filter(|ip| **ip == parsed(own)).count();
    assert_eq!(there, 1, "{sockets:?}");
    drop(whole);
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn an_ipv4_address_of_two_interfaces_has_one_socket() {
    run(has_one_socket("10.80.0.1/24", IpVersions::V4));
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn an_ipv6_address_of_two_interfaces_has_one_socket() {
    run(has_one_socket("fd80::1/64", IpVersions::V6));
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn a_link_local_address_of_two_interfaces_has_a_socket_on_each() {
    run(async {
        let own = "fe80::77";
        let first = Interface::first(&["fe80::77/64"]);
        let second = Interface::second(&["fe80::77/64"]);
        let mut behind_first = Host::new(&first, &["fe80::2"]);
        let mut behind_second = Host::new(&second, &["fe80::2"]);
        let driver = driver();
        let on_first = bind(&driver, &address_on(own, &first, 0));
        let port = on_first.local_address().port();
        let on_second = bind(&driver, &address_on(own, &second, port));
        for (binding, interface, host) in [
            (&on_first, &first, &mut behind_first),
            (&on_second, &second, &mut behind_second),
        ] {
            let link = exchange(binding, host, "fe80::2", own).await;
            assert_eq!(link.id().local, interface.at(own, port));
        }
    });
}
