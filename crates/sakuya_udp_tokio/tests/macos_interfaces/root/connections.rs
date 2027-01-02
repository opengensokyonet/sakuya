//! Interfaces that lose their connection, are taken down, or are gone.

use core::{net::SocketAddr, time::Duration};

use sakuya_link::{Link, LinkBinding};
use sakuya_udp_tokio::{BindingEndedError, IpVersions, LinkEndedError, UdpBindingRequest};

use crate::{
    harness::{
        Driver, Interface, address_on, bind, connect, driver, end_of, exchange, goes_on, lasts,
        named, opens_after, parsed, run, send, within,
    },
    host::Host,
};

/// The addresses of the interface that a test changes.
const CHANGED: [&str; 2] = ["10.77.0.1/24", "fd77::1/64"];

/// Of each IP version: an address of that interface and one of a host behind it, and
/// one of a host behind the other interface.
const ENDS: [(&str, &str, &str); 2] = [
    ("10.77.0.1", "10.77.0.2", "10.78.0.2"),
    ("fd77::1", "fd77::2", "fd78::2"),
];

/// The hosts are done with before the interfaces they are behind.
struct Interfaces {
    host: Host,
    _other_host: Host,
    changed: Interface,
    _other: Interface,
}

impl Interfaces {
    fn new() -> Self {
        let changed = Interface::first(&CHANGED);
        let other = Interface::second(&["10.78.0.1/24", "fd78::1/64"]);
        Self {
            host: Host::new(&changed, &["10.77.0.2", "fd77::2"]),
            _other_host: Host::new(&other, &["10.78.0.2", "fd78::2"]),
            changed,
            _other: other,
        }
    }
}

fn port_9(ip: &str) -> SocketAddr {
    SocketAddr::new(parsed(ip), 9)
}

/// Has the interface lose its connection by `interruption`, with nobody looking
/// before it has the next: that ends the links on it, of bindings of `requests`, and
/// nothing else.
async fn only_links_there_end(
    driver: &Driver,
    interfaces: &mut Interfaces,
    (own, peer, elsewhere): (&str, &str, &str),
    requests: &[UdpBindingRequest],
    interruption: fn(&Interface),
) {
    let Interfaces { changed, host, .. } = interfaces;
    let bindings: Vec<_> = requests
        .iter()
        .map(|request| bind(driver, request))
        .collect();
    let whole = bind(driver, &UdpBindingRequest::host(IpVersions::Both, 0));
    let mut links = Vec::new();
    for binding in bindings.iter().chain([&whole]) {
        links.push(connect(binding, port_9(peer)).await);
        links.push(exchange(binding, host, peer, own).await);
    }
    let on_other = connect(&whole, port_9(elsewhere)).await;
    let disconnected = LinkEndedError::Disconnected {
        interface: changed.index(),
    };

    interruption(changed);
    for link in &links {
        assert_eq!(link.id().local.ip(), parsed(own));
        assert_eq!(end_of(link).await, disconnected, "{:?}", link.id());
    }
    lasts("the link on another interface", on_other.ended()).await;
    send(&on_other, "still").await;
    for binding in bindings.iter().chain([&whole]) {
        goes_on(binding).await;
    }

    // The system may check the IPv6 addresses again.
    changed.wait_for(own);
    for binding in bindings.iter().chain([&whole]) {
        opens_after(|| (), binding, own, Duration::from_secs(5)).await;
        let again = exchange(binding, host, peer, own).await;
        lasts("a link made afterwards", again.ended()).await;
    }
}

fn interface_alone(interface: &Interface) -> UdpBindingRequest {
    UdpBindingRequest::interface(named(interface), IpVersions::Both, 0)
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn a_connection_that_is_back_before_anybody_looks_ends_the_links_on_it_alone() {
    run(async {
        let mut interfaces = Interfaces::new();
        let driver = driver();
        for ends in ENDS {
            let requests = [
                address_on(ends.0, &interfaces.changed, 0),
                interface_alone(&interfaces.changed),
            ];
            let interruption = |interface: &Interface| {
                interface.disconnect();
                interface.connect();
            };
            only_links_there_end(&driver, &mut interfaces, ends, &requests, interruption).await;
        }
    });
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn an_interface_taken_down_and_up_ends_the_links_on_it_alone() {
    run(async {
        let mut interfaces = Interfaces::new();
        let driver = driver();
        for ends in ENDS {
            let single = address_on(ends.0, &interfaces.changed, 0);
            let mut requests = vec![interface_alone(&interfaces.changed)];
            // The system reports the IPv4 addresses of an interface that is taken
            // down as gone, which ends a binding of one of them.
            let ipv4 = if parsed(ends.0).is_ipv4() {
                Some(bind(&driver, &single))
            } else {
                requests.push(single);
                None
            };
            let interruption = |interface: &Interface| {
                interface.set("down");
                interface.set("up");
            };
            only_links_there_end(&driver, &mut interfaces, ends, &requests, interruption).await;
            if let Some(ipv4) = ipv4 {
                let end = within("the end of the binding of an address", ipv4.ended()).await;
                let address = parsed(ends.0);
                assert_eq!(end, BindingEndedError::AddressGone { address });
            }
        }
    });
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn an_interface_that_is_there_again_before_anybody_looks_was_gone() {
    run(async {
        let mut interfaces = Interfaces::new();
        let driver = driver();
        let Interfaces { changed, host, .. } = &mut interfaces;
        let index = changed.index();
        let alone = bind(&driver, &interface_alone(changed));
        let whole = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let mut on_alone = Vec::new();
        let mut on_whole = Vec::new();
        let mut on_other = Vec::new();
        for (own, peer, elsewhere) in ENDS {
            on_alone.push(exchange(&alone, host, peer, own).await);
            on_whole.push(exchange(&whole, host, peer, own).await);
            on_other.push(connect(&whole, port_9(elsewhere)).await);
        }

        changed.destroy();
        changed.create(&CHANGED);
        println!("the number was {index} and is {}", changed.index());
        let gone = BindingEndedError::InterfaceGone { interface: index };
        let ended = within("the end of the binding of the interface", alone.ended()).await;
        assert_eq!(ended, gone);
        for link in &on_alone {
            let ended = end_of(link).await;
            assert_eq!(
                ended,
                LinkEndedError::BindingEnded {
                    source: gone.clone()
                }
            );
        }
        for link in &on_whole {
            let ended = end_of(link).await;
            assert_eq!(ended, LinkEndedError::Disconnected { interface: index });
        }
        for link in &on_other {
            lasts("the link on another interface", link.ended()).await;
            send(link, "still").await;
        }
        goes_on(&whole).await;

        let alone = bind(&driver, &interface_alone(changed));
        for (own, peer, _) in ENDS {
            for binding in [&alone, &whole] {
                opens_after(|| (), binding, own, Duration::from_secs(5)).await;
                let _ = exchange(binding, host, peer, own).await;
            }
        }
    });
}
