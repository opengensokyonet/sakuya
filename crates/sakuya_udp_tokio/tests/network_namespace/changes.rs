//! What bindings and links tell of changes of interfaces and addresses.

use core::{
    net::{IpAddr, SocketAddr},
    pin::pin,
    time::Duration,
};

use sakuya_link::{ConnectingLinkBinding, EcnMarking, Link, LinkBinding, OutgoingDatagram};
use sakuya_udp_tokio::{
    BindError, BindingEndedError, ConnectError, IpVersions, LinkEndedError, SendDatagramError,
    UdpBindingRequest,
};

use crate::harness::{
    Interface, Undo, address, bind, connect, disconnected, driver, ip, limit, named, poll_once,
    refused, run, settle, takes, within,
};

#[test]
#[ignore = "needs a network namespace of its own"]
fn the_size_limit_is_what_the_interface_takes_and_follows_its_mtu() {
    run(async {
        let tunnel = Interface::dummy("tunnel", &["192.0.2.5/24", "2001:db8::5/64"]);
        tunnel.set("mtu 1420");
        let binding = bind(&driver(), &UdpBindingRequest::host(IpVersions::Both, 0));
        let v4 = connect(&binding, "192.0.2.9:9").await;
        let v6 = connect(&binding, "[2001:db8::9]:9").await;
        assert_eq!(limit(&v4).await, 1420 - 28);
        assert_eq!(limit(&v6).await, 1420 - 48);

        // A wait made before the change reports it.
        let mut waiting = pin!(v4.max_datagram_size_changed());
        let unpolled = v6.max_datagram_size_changed();
        assert!(poll_once(waiting.as_mut()).is_pending());
        tunnel.set("mtu 1500");
        within(waiting).await;
        within(unpolled).await;
        assert_eq!(limit(&v4).await, 1500 - 28);
        assert_eq!(limit(&v6).await, 1500 - 48);

        // Reading follows a change without any wait for one. An MTU below what
        // QUIC needs is reported as it is.
        tunnel.set("mtu 1280");
        settle().await;
        assert_eq!(limit(&v6).await, 1280 - 48);
        tunnel.set("mtu 1200");
        settle().await;
        assert_eq!(limit(&v4).await, 1200 - 28);
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn the_size_limit_is_below_what_the_system_refused_until_the_interfaces_change() {
    run(async {
        let lan = Interface::dummy("lan", &["192.0.2.5/24", "2001:db8::5/64"]);
        let binding = bind(&driver(), &UdpBindingRequest::host(IpVersions::Both, 0));
        let _undone = [Undo("xfrm policy flush"), Undo("xfrm state flush")];
        for (own, peer, headers) in [
            ("192.0.2.5", "192.0.2.9", 28),
            ("2001:db8::5", "2001:db8::9", 48),
        ] {
            let to = SocketAddr::new(peer.parse().unwrap(), 9).to_string();
            let link = connect(&binding, &to).await;
            let largest = 1500 - headers;
            assert_eq!(limit(&link).await, largest);
            // IPsec adds to each packet, and the MTU does not tell.
            ip(&format!(
                "xfrm state add src {own} dst {peer} proto esp spi 0x100 mode transport \
                 auth hmac(sha256) 0x{} enc cbc(aes) 0x{}",
                "22".repeat(32),
                "11".repeat(16)
            ));
            ip(&format!(
                "xfrm policy add src {own} dst {peer} dir out \
                 tmpl src {own} dst {peer} proto esp mode transport"
            ));

            // Each refusal lowers it, and tells those who wait.
            let mut limits = vec![largest];
            let sent = loop {
                let now = *limits.last().unwrap();
                let mut changed = Box::pin(link.max_datagram_size_changed());
                assert!(poll_once(changed.as_mut()).is_pending());
                let payload = vec![0; now];
                let batch = [OutgoingDatagram {
                    payload: &payload,
                    ecn: EcnMarking::NotEct,
                }; 3];
                match within(link.send(&batch)).await {
                    Ok(_) => break now,
                    Err(error) => {
                        assert!(
                            matches!(error, SendDatagramError::Refused { .. }),
                            "{error}"
                        );
                    }
                }
                within(changed).await;
                let lowered = link.max_datagram_size().unwrap();
                assert!(lowered < now);
                limits.push(lowered);
            };
            assert!(sent < largest - 20 && sent > 1300, "{sent}");
            assert!(limits.len() < 10, "{limits:?}");
            assert!(takes(&link, sent).await);
            assert_eq!(link.max_datagram_size(), Ok(sent));

            // Without IPsec it is known only when something changes.
            ip("xfrm policy flush");
            ip("xfrm state flush");
            assert_eq!(link.max_datagram_size(), Ok(sent));
            lan.set("mtu 1400");
            settle().await;
            assert_eq!(limit(&link).await, 1400 - headers);
            lan.set("mtu 1500");
            settle().await;
            assert_eq!(limit(&link).await, largest);
        }
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_link_is_of_use_again_after_what_ipsec_goes_through_was_narrow() {
    run(async {
        let _lan = Interface::dummy("lan", &["192.0.2.5/24"]);
        ip("route add 198.51.100.0/24 dev lan");
        let _undone = [Undo("xfrm policy flush"), Undo("xfrm state flush")];
        ip(&format!(
            "xfrm state add src 192.0.2.5 dst 203.0.113.9 proto esp spi 0x100 mode tunnel \
             auth hmac(sha256) 0x{} enc cbc(aes) 0x{}",
            "22".repeat(32),
            "11".repeat(16)
        ));
        ip("xfrm policy add src 192.0.2.5 dst 198.51.100.9 dir out \
            tmpl src 192.0.2.5 dst 203.0.113.9 proto esp mode tunnel");
        ip("route add 203.0.113.9 dev lan mtu 1220");
        let binding = bind(&driver(), &UdpBindingRequest::host(IpVersions::Both, 0));
        let link = connect(&binding, "198.51.100.9:9").await;
        for size in [1472, 1300, 1200, 1200] {
            assert!(!takes(&link, size).await, "{size}");
        }
        assert_eq!(link.max_datagram_size(), Ok(1200));
        ip("route replace 203.0.113.9 dev lan");
        assert_eq!(link.max_datagram_size(), Ok(1200));
        assert!(takes(&link, 1200).await);
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn the_size_limit_is_right_after_more_reports_than_the_socket_holds() {
    run(async {
        let _tunnel = Interface::dummy("tunnel", &["192.0.2.5/24"]);
        let binding = bind(&driver(), &address("192.0.2.5", 0));
        let link = connect(&binding, "192.0.2.9:9").await;
        assert_eq!(limit(&link).await, 1500 - 28);
        // Nothing is read meanwhile: the reports go past the receive buffer
        // of the socket they are read from, and the last ones are lost.
        let mut batch = String::new();
        for round in 0..2000 {
            batch.push_str(&format!("link set tunnel mtu {}\n", 1300 + round % 100));
        }
        batch.push_str("link set tunnel mtu 1460\n");
        let file = std::env::temp_dir().join(format!("sakuya-reports-{}", std::process::id()));
        std::fs::write(&file, batch).unwrap();
        ip(&format!("-batch {}", file.display()));
        std::fs::remove_file(&file).unwrap();
        settle().await;
        assert_eq!(limit(&link).await, 1460 - 28);
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_wait_that_is_not_polled_again_keeps_nothing_from_the_others() {
    run(async {
        let lan = Interface::dummy("lan", &["192.0.2.5/24"]);
        let binding = bind(&driver(), &address("192.0.2.5", 0));
        let link = connect(&binding, "192.0.2.9:9").await;
        let mut stalled = pin!(link.max_datagram_size_changed());
        assert!(poll_once(stalled.as_mut()).is_pending());
        let other = tokio::spawn(link.max_datagram_size_changed());
        settle().await;
        lan.set("mtu 1420");
        within(other).await.unwrap();
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_disconnected_interface_ends_its_links_and_not_the_binding() {
    run(async {
        let lan = Interface::pair("lan", "cable", &["192.0.2.5/24"]);
        let other = Interface::dummy("other", &["198.51.100.5/24"]);
        let index = lan.index();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let driver = driver();
        let binding = bind(&driver, &address("192.0.2.5", 0));
        let host = bind(&driver, &UdpBindingRequest::host(IpVersions::V4, 0));
        let link = connect(&binding, "192.0.2.9:9").await;
        let on_lan = connect(&host, "192.0.2.9:9").await;
        let on_other = connect(&host, "198.51.100.9:9").await;
        let mut limit_changed = pin!(link.max_datagram_size_changed());
        assert!(poll_once(limit_changed.as_mut()).is_pending());
        let mut receive = pin!(link.recv());
        assert!(poll_once(receive.as_mut()).is_pending());

        ip("link set cable down");
        assert_eq!(within(link.ended()).await, disconnected(index));
        within(limit_changed).await;
        assert_eq!(within(receive).await.err(), Some(disconnected(index)));
        assert_eq!(link.max_datagram_size(), Err(disconnected(index)));
        let batch = [OutgoingDatagram {
            payload: b"late",
            ecn: EcnMarking::NotEct,
        }];
        assert!(matches!(
            within(link.send(&batch)).await,
            Err(SendDatagramError::Ended { source }) if source == disconnected(index)
        ));
        assert!(
            link.connect_beside("192.0.2.7:9".parse().unwrap())
                .is_none()
        );
        // On the other binding too, but only there on that interface.
        assert_eq!(within(on_lan.ended()).await, disconnected(index));
        assert!(poll_once(pin!(on_other.ended())).is_pending());
        assert!(takes(&on_other, 100).await);
        assert!(poll_once(pin!(binding.ended())).is_pending());
        assert!(matches!(
            within(binding.connect("192.0.2.9:9".parse().unwrap())).await,
            Err(ConnectError::NoRoute { source, .. })
                if source.kind() == std::io::ErrorKind::NetworkDown
        ));
        assert!(matches!(
            within(host.connect("192.0.2.9:9".parse().unwrap())).await,
            Err(ConnectError::NoRoute { source, .. })
                if source.kind() == std::io::ErrorKind::NetworkDown
        ));

        ip("link set cable up");
        tokio::time::sleep(Duration::from_millis(300)).await;
        // The same two ends, and another link.
        let again = connect(&binding, "192.0.2.9:9").await;
        assert_eq!(again.id().local, link.id().local);
        assert_ne!(again.id(), link.id());
        assert!(takes(&again, 100).await);
        assert_eq!(within(link.ended()).await, disconnected(index));

        // Down and up again before anything looks.
        ip("link set cable down");
        std::thread::sleep(Duration::from_millis(300));
        ip("link set cable up");
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(within(again.ended()).await, disconnected(index));

        drop(other);
        assert!(within(on_other.ended()).await != disconnected(index));
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn an_address_that_leaves_ends_its_binding_and_elsewhere_its_links() {
    run(async {
        let lan = Interface::dummy("lan", &["192.0.2.5/24", "192.0.2.6/24", "2001:db8::5/64"]);
        let gone: IpAddr = "192.0.2.6".parse().unwrap();
        let driver = driver();
        let binding = bind(&driver, &address("192.0.2.6", 0));
        let host = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let interface = bind(
            &driver,
            &UdpBindingRequest::interface(named("lan"), IpVersions::V4, 0),
        );
        let link = connect(&binding, "192.0.2.9:9").await;
        ip("route add 192.0.2.128/25 dev lan src 192.0.2.6");
        let (from_host, from_interface) = (
            connect(&host, "192.0.2.200:9").await,
            connect(&interface, "192.0.2.200:9").await,
        );
        assert_eq!(from_host.id().local.ip(), gone);
        assert_eq!(from_interface.id().local.ip(), gone);
        let stays = connect(&host, "192.0.2.9:9").await;

        // Gone and back before anything looks.
        lan.remove("192.0.2.6/24");
        lan.add("192.0.2.6/24");
        let ended = BindingEndedError::AddressGone { address: gone };
        assert_eq!(within(binding.ended()).await, ended);
        assert_eq!(
            within(link.ended()).await,
            LinkEndedError::BindingEnded {
                source: ended.clone()
            }
        );
        assert!(matches!(
            within(binding.connect("192.0.2.9:9".parse().unwrap())).await,
            Err(ConnectError::Ended { source }) if source == ended
        ));
        for link in [from_host, from_interface] {
            assert_eq!(
                within(link.ended()).await,
                LinkEndedError::AddressGone { address: gone }
            );
        }
        assert!(poll_once(pin!(stays.ended())).is_pending());
        assert!(poll_once(pin!(host.ended())).is_pending());
        assert!(poll_once(pin!(interface.ended())).is_pending());
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn an_address_is_used_and_its_loss_noticed_from_the_moment_it_is_there() {
    run(async {
        let lan = Interface::dummy("lan", &["192.0.2.5/24", "2001:db8::5/64"]);
        let driver = driver();
        for scope in [
            UdpBindingRequest::host(IpVersions::Both, 0),
            UdpBindingRequest::interface(named("lan"), IpVersions::Both, 0),
        ] {
            let binding = bind(&driver, &scope);
            for (added, peer) in [
                ("198.51.100.5/24", "198.51.100.9:9"),
                ("2001:db8:1::5/64", "[2001:db8:1::9]:9"),
            ] {
                let address: IpAddr = added.split('/').next().unwrap().parse().unwrap();
                settle().await;
                // Nothing lets the runtime see the report before the connect.
                lan.add(added);
                let link = connect(&binding, peer).await;
                assert_eq!(link.id().local.ip(), address);
                lan.remove(added);
                assert_eq!(
                    within(link.ended()).await,
                    LinkEndedError::AddressGone { address },
                    "{scope:?}"
                );
            }
        }
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_binding_of_an_interface_follows_it_through_a_new_name_until_it_is_gone() {
    run(async {
        let lan = Interface::dummy("lan", &["192.0.2.5/24"]);
        let index = lan.index();
        let driver = driver();
        let binding = bind(
            &driver,
            &UdpBindingRequest::interface(named("lan"), IpVersions::Both, 0),
        );
        let bound = binding.interface().unwrap();
        assert_eq!((bound.index, bound.name.as_str()), (index, "lan"));
        lan.set("name renamed");
        // An address that comes later is covered as well.
        ip("address add 192.0.2.6/24 dev renamed");
        settle().await;
        let link = connect(&binding, "192.0.2.9:9").await;
        assert!(takes(&link, 100).await);
        assert!(matches!(
            refused(
                &driver,
                &UdpBindingRequest::interface(named("lan"), IpVersions::Both, 0)
            ),
            BindError::InterfaceNotFound { .. }
        ));

        ip("link del renamed");
        let _another = Interface::dummy("lan", &["192.0.2.5/24"]);
        assert_eq!(
            within(binding.ended()).await,
            BindingEndedError::InterfaceGone { interface: index }
        );
        assert!(matches!(
            within(link.ended()).await,
            LinkEndedError::BindingEnded { .. } | LinkEndedError::Disconnected { .. }
        ));
    });
}
