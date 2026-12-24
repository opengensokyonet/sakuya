//! The size limit of a link, which follows the MTU of its interface.

use core::{net::SocketAddr, pin::pin};

use sakuya_link::Link;
use sakuya_udp_tokio::{IpVersions, UdpBindingRequest};
use sakuya_udp_windows::IpVersion;

use crate::{
    harness::{bind, connect, driver, poll_once, run, takes, within},
    interface::{Interface, parsed},
};

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn the_size_limit_follows_the_mtu_once_something_shows_the_change() {
    run(async {
        let lan = Interface::first(&["10.98.1.1/24", "fd98:1::1/64"]);
        let whole = bind(&driver(), &UdpBindingRequest::host(IpVersions::Both, 0));
        for (version, peer, headers, another) in [
            (IpVersion::V4, "10.98.1.9", 28, "10.98.1.77/24"),
            (IpVersion::V6, "fd98:1::9", 48, "fd98:1::77/64"),
        ] {
            lan.add_neighbour(peer);
            let at_port = |port| SocketAddr::new(parsed(peer), port);
            let link = connect(&whole, at_port(9)).await;
            let (full, reduced) = (1500 - headers, 1400 - headers);
            assert_eq!(link.max_datagram_size(), Ok(full), "at first");
            assert!(takes(&link, full).await, "{full} bytes at first");

            // The system says nothing of a smaller MTU until it refuses something.
            // One wait has begun, and one is only made.
            let mut waiting = pin!(link.max_datagram_size_changed());
            let unpolled = link.max_datagram_size_changed();
            assert!(poll_once(waiting.as_mut()).is_pending());
            lan.set_mtu(version, 1400);
            assert!(!takes(&link, full).await, "{full} bytes after the change");
            assert_eq!(link.max_datagram_size(), Ok(reduced), "after a refusal");
            within("a change to the smaller limit", waiting).await;
            within("a change to the smaller limit", unpolled).await;
            assert!(takes(&link, reduced).await, "{reduced} bytes");
            // Its refusal lowers the limit of a link of its own.
            let probe = connect(&whole, at_port(10)).await;
            assert!(!takes(&probe, reduced + 1).await, "one byte more");

            // Nor of a larger one, which something else has to show.
            let waiting = link.max_datagram_size_changed();
            lan.set_mtu(version, 1500);
            lan.add(another);
            within("a change to the larger limit", waiting).await;
            assert_eq!(link.max_datagram_size(), Ok(full), "after another change");
            assert!(takes(&link, full).await, "{full} bytes at the end");
        }
    });
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn the_mtu_of_one_ip_version_does_not_limit_the_links_of_the_other() {
    run(async {
        let lan = Interface::first(&["10.98.1.1/24", "fd98:1::1/64"]);
        lan.set_mtu(IpVersion::V4, 1200);
        let whole = bind(&driver(), &UdpBindingRequest::host(IpVersions::Both, 0));
        for (peer, limit) in [("10.98.1.9", 1200 - 28), ("fd98:1::9", 1500 - 48)] {
            lan.add_neighbour(peer);
            let link = connect(&whole, SocketAddr::new(parsed(peer), 9)).await;
            assert_eq!(link.max_datagram_size(), Ok(limit), "{peer}");
            assert!(takes(&link, limit).await, "{limit} bytes to {peer}");
        }
    });
}
