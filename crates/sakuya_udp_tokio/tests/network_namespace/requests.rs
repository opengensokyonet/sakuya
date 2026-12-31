//! Which requests for a binding are refused.

use core::net::{SocketAddr, SocketAddrV6};

use sakuya_link::{ConnectingLinkBinding, Link, LinkBinding};
use sakuya_udp_tokio::{BindError, ConnectError, IpVersions, UdpBindingRequest};

use crate::harness::{
    Interface, address, address_on, bind, connect, driver, named, refused, run, takes, within,
};

#[test]
#[ignore = "needs a network namespace of its own"]
fn requests_are_refused_with_what_is_wrong() {
    run(async {
        let link_local = "fe80::5";
        let first = Interface::dummy("first", &["192.0.2.5/24", "203.0.113.5/32", "fe80::5/64"]);
        let second = Interface::dummy("second", &["203.0.113.5/32", "fe80::5/64"]);
        let driver = driver();
        assert!(matches!(
            refused(&driver, &address("192.0.2.77", 0)),
            BindError::AddressNotLocal { .. }
        ));
        for ambiguous in ["203.0.113.5", link_local] {
            assert!(matches!(
                refused(&driver, &address(ambiguous, 0)),
                BindError::InterfaceRequired { .. }
            ));
        }

        // The same link-local address and port on two interfaces.
        let on_first = bind(&driver, &address_on(link_local, "first", 0));
        let port = on_first.local_address().port();
        let on_second = bind(&driver, &address_on(link_local, "second", port));
        for (binding, interface) in [(&on_first, &first), (&on_second, &second)] {
            let local = SocketAddrV6::new(
                link_local.parse().unwrap(),
                port,
                0,
                interface.index().get(),
            );
            assert_eq!(binding.local_address(), local.into());
            let link = connect(binding, "[fe80::9]:9").await;
            assert_eq!(link.id().local, local.into());
            let SocketAddr::V6(peer) = link.id().peer else {
                panic!("the peer is an IPv6 one");
            };
            assert_eq!(peer.scope_id(), interface.index().get());
            assert!(takes(&link, 100).await);
        }
        let elsewhere = SocketAddrV6::new("fe80::9".parse().unwrap(), 9, 0, second.index().get());
        assert!(matches!(
            within(on_first.connect(elsewhere.into())).await,
            Err(ConnectError::Unreachable { .. })
        ));

        // The same port on two interfaces, each with all of its addresses.
        let whole = |name| UdpBindingRequest::interface(named(name), IpVersions::Both, 4433);
        let interface = bind(&driver, &whole("first"));
        let _other = bind(&driver, &whole("second"));
        let BindError::Overlap {
            binding,
            port: 4433,
        } = refused(&driver, &address("192.0.2.5", 4433))
        else {
            panic!("the address is covered already");
        };
        assert_eq!(&binding, interface.id());

        // A binding that has ended has its port until its links are gone.
        let link = connect(&interface, "192.0.2.9:9").await;
        interface.end();
        drop(interface);
        let again = refused(&driver, &whole("first"));
        assert!(matches!(again, BindError::Overlap { .. }));
        drop(link);
        drop(bind(&driver, &whole("first")));

        // A socket that is not of this driver.
        let taken = std::net::UdpSocket::bind("192.0.2.5:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        for request in [
            address("192.0.2.5", port),
            UdpBindingRequest::host(IpVersions::V4, port),
        ] {
            assert!(matches!(
                refused(&driver, &request),
                BindError::PortInUse { .. }
            ));
        }
    });
}
