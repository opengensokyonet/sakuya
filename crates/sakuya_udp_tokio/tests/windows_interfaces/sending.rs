//! Which interface a link sends through, and where it cannot send.

use sakuya_link::Link;
use sakuya_udp_tokio::{IpVersions, UdpBindingRequest};

use crate::{
    harness::{
        address_on, bind, connect, driver, exchange, is_refused, lasts, link_goes_on, named, run,
        send,
    },
    interface::{Interface, parsed, until, without_length},
};

/// The addresses of the two interfaces, one of each IP version.
const FIRST: [&str; 2] = ["10.98.1.1/24", "fd98:1::1/64"];
const SECOND: [&str; 2] = ["10.98.2.1/24", "fd98:2::1/64"];

/// How many datagrams are sent, so many that the few packets the system sends of its
/// own do not matter.
const DATAGRAMS: u64 = 100;

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn nothing_leaves_through_another_interface_that_alone_has_a_route() {
    run(async {
        let first = Interface::first(&FIRST);
        let second = Interface::second(&SECOND);
        for (prefix, neighbour) in [
            ("203.0.113.0/24", "10.98.2.9"),
            ("fd98:63::/64", "fd98:2::9"),
        ] {
            second.add_neighbour(neighbour);
            second.add_route(prefix, neighbour);
        }
        let driver = driver();
        let whole = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let alone = UdpBindingRequest::interface(named(&first), IpVersions::Both, 0);
        let alone = bind(&driver, &alone);
        for (own, peer) in FIRST
            .map(without_length)
            .into_iter()
            .zip(["203.0.113.1:9", "[fd98:63::1]:9"])
        {
            let peer = peer.parse().expect("it is an address with a port");
            let single = bind(&driver, &address_on(own, &first, 0));
            let before = second.packets_sent();
            for binding in [&single, &alone] {
                let link = connect(binding, peer).await;
                assert_eq!(link.id().local.ip(), parsed(own));
                for _ in 0..DATAGRAMS {
                    is_refused(&link).await;
                }
                println!("to {peer} from {own}: {}", is_refused(&link).await);
                link_goes_on(&exchange(binding, first.at(own)).await).await;
            }
            // One that may use the other interface does.
            let link = connect(&whole, peer).await;
            for _ in 0..DATAGRAMS {
                send(&link, "through the other").await;
            }
            // Those refused were sent before, so they are counted by then too.
            let mut sent = 0;
            until("the packets of the other link are counted", || {
                sent = second.packets_sent() - before;
                sent >= DATAGRAMS
            });
            println!("{} sent {sent} packets", second.name);
            assert!(sent < 2 * DATAGRAMS, "{sent} for {DATAGRAMS} datagrams");
        }
    });
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn an_address_of_one_interface_does_not_reach_those_of_others_of_the_host() {
    run(async {
        let first = Interface::first(&FIRST);
        let second = Interface::second(&SECOND);
        let driver = driver();
        let whole = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let port = whole.local_address().port();
        let alone = UdpBindingRequest::interface(named(&first), IpVersions::Both, 0);
        let alone = bind(&driver, &alone);
        let loopback = ["127.0.0.1", "::1"];
        for ((own, on_second), loopback) in FIRST.into_iter().zip(SECOND).zip(loopback) {
            let own = without_length(own);
            let single = bind(&driver, &address_on(own, &first, 0));
            for peer in [without_length(on_second), loopback] {
                let mut peer = second.at(peer);
                // The binding of the host has a socket there.
                peer.set_port(port);
                for binding in [&single, &alone] {
                    let link = connect(binding, peer).await;
                    assert_eq!(link.id().local.ip(), parsed(own));
                    println!("to {peer} from {own}: {}", is_refused(&link).await);
                    is_refused(&link).await;
                    let what = format!("the link {:?}", link.id());
                    lasts(&what, link.ended()).await;
                    let _ = exchange(binding, first.at(own)).await;
                }
                // That of the host sends from the peer's own address.
                peer.set_port(9);
                let beside = connect(&whole, peer).await;
                assert_eq!(beside.id().local.ip(), peer.ip());
                send(&beside, "to itself").await;
            }
        }
    });
}
