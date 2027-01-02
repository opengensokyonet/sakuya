//! Addresses that come and go.

use core::time::Duration;

use sakuya_link::{Link, LinkBinding};
use sakuya_udp_tokio::{BindingEndedError, IpVersions, LinkEndedError, UdpBindingRequest};

use crate::{
    harness::{
        Interface, address_on, bind, driver, end_of, exchange, goes_on, lasts, opens_after, parsed,
        run, sockets_on, within, without_length,
    },
    host::Host,
};

/// How long it may take until a binding has a socket at a new address. The system
/// checks an IPv6 one for duplicates first, which takes it up to two seconds, and
/// the binding tries again every second.
const OPENS_WITHIN: Duration = Duration::from_secs(5);

/// Addresses that a test adds, and one of a host in the prefix of each.
const COMING: [(&str, &str); 4] = [
    ("10.79.0.1/24", "10.79.0.2"),
    // Of the network of the address that is there: the routing socket does not
    // tell of it.
    ("10.77.0.5/24", "10.77.0.2"),
    ("fd79::1/64", "fd79::2"),
    ("fe80::77/64", "fe80::2"),
];

/// An address that is there all the time, and one of a host in its prefix.
const STAYING: (&str, &str) = ("10.77.0.1", "10.77.0.2");

fn interface() -> (Interface, Host) {
    let lan = Interface::first(&["10.77.0.1/24"]);
    let host = Host::new(&lan, &["10.77.0.2", "10.79.0.2", "fd79::2", "fe80::2"]);
    (lan, host)
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn a_new_address_gets_a_socket_from_a_wait_alone_and_receives() {
    run(async {
        let (lan, mut host) = interface();
        let whole = bind(&driver(), &UdpBindingRequest::host(IpVersions::Both, 0));
        let port = whole.local_address().port();
        for (address, peer) in COMING {
            let own = without_length(address);
            assert!(!sockets_on(port).contains(&parsed(own)));
            opens_after(|| lan.add(address), &whole, own, OPENS_WITHIN).await;
            let _ = exchange(&whole, &mut host, peer, own).await;
        }
    });
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn an_address_that_leaves_ends_its_binding_and_elsewhere_its_links() {
    run(leaves_and_comes_back(true));
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn an_address_that_is_back_before_anybody_looks_was_gone() {
    run(leaves_and_comes_back(false));
}

/// Takes each address away and adds it again; `seen_away` says whether anybody looks
/// in between.
async fn leaves_and_comes_back(seen_away: bool) {
    let (lan, mut host) = interface();
    for (address, _) in COMING {
        lan.add(address);
    }
    for (address, _) in COMING {
        lan.wait_for(without_length(address));
    }
    let driver = driver();
    for (address, peer) in COMING {
        let own = without_length(address);
        let single = bind(&driver, &address_on(own, &lan, 0));
        let whole = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let on_single = exchange(&single, &mut host, peer, own).await;
        let on_whole = exchange(&whole, &mut host, peer, own).await;
        let stays = exchange(&whole, &mut host, STAYING.1, STAYING.0).await;

        lan.remove(address);
        if !seen_away {
            lan.add(address);
        }
        let gone = BindingEndedError::AddressGone {
            address: parsed(own),
        };
        let what = format!("the end of the binding of {own}");
        assert_eq!(within(&what, single.ended()).await, gone);
        assert_eq!(
            end_of(&on_single).await,
            LinkEndedError::BindingEnded { source: gone }
        );
        assert_eq!(
            end_of(&on_whole).await,
            LinkEndedError::AddressGone {
                address: parsed(own)
            }
        );
        lasts("the link of another address", stays.ended()).await;
        goes_on(&whole).await;
        drop((single, on_single, on_whole));

        let comes_back = || {
            if seen_away {
                let sockets = sockets_on(whole.local_address().port());
                assert!(!sockets.contains(&parsed(own)), "{sockets:?}");
                lan.add(address);
            }
        };
        opens_after(comes_back, &whole, own, OPENS_WITHIN).await;
        let _ = exchange(&whole, &mut host, peer, own).await;
        let _ = exchange(&whole, &mut host, STAYING.1, STAYING.0).await;
        lan.wait_for(own);
        let again = bind(&driver, &address_on(own, &lan, 0));
        let _ = exchange(&again, &mut host, peer, own).await;
    }
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn an_ipv6_address_that_another_interface_has_too_leaves_its_own() {
    run(async {
        let (address, own) = ("fd80::1/64", "fd80::1");
        for first_leaves in [true, false] {
            let first = Interface::first(&[address]);
            let second = Interface::second(&[address]);
            let (leaves, stays) = if first_leaves {
                (&first, &second)
            } else {
                (&second, &first)
            };
            let driver = driver();
            let binding = bind(&driver, &address_on(own, leaves, 0));
            leaves.remove(address);
            let gone = BindingEndedError::AddressGone {
                address: parsed(own),
            };
            let what = format!("the end of the binding on {}", leaves.name);
            assert_eq!(within(&what, binding.ended()).await, gone);
            // The system still checks the address there for duplicates.
            stays.wait_for(own);
            goes_on(&bind(&driver, &address_on(own, stays, 0))).await;
        }
    });
}
