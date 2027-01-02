//! Ports that another program has.

use core::{net::SocketAddr, time::Duration};
use std::{collections::HashSet, net::UdpSocket, time::Instant};

use sakuya_udp_tokio::{BindError, IpVersions, UdpBindingRequest};

use crate::{
    harness::{
        Interface, address_on, bind, driver, exchange, goes_on, named, opens_after, refused, run,
        without_length,
    },
    host::Host,
};

/// Addresses of an interface, and one of a host in the prefix of each.
const THERE: [(&str, &str, IpVersions); 2] = [
    ("10.77.0.1/24", "10.77.0.2", IpVersions::V4),
    ("fd77::1/64", "fd77::2", IpVersions::V6),
];

fn interface() -> Interface {
    Interface::first(&THERE.map(|(address, ..)| address))
}

fn taken_at(address: SocketAddr) -> UdpSocket {
    UdpSocket::bind(address).unwrap_or_else(|error| panic!("{address}: {error}"))
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn a_given_port_that_is_taken_at_one_address_is_refused() {
    run(async {
        let lan = interface();
        let driver = driver();
        for (address, _, versions) in THERE {
            let own = without_length(address);
            let taken = taken_at(lan.at(own, 0));
            let at = taken.local_addr().unwrap();
            for request in [
                UdpBindingRequest::host(versions, at.port()),
                UdpBindingRequest::interface(named(&lan), versions, at.port()),
                address_on(own, &lan, at.port()),
            ] {
                let error = refused(&driver, &request);
                assert!(
                    matches!(error, BindError::PortInUse { address } if address == at),
                    "{request:?}: {error:?}"
                );
            }
            drop(taken);
            drop(bind(&driver, &UdpBindingRequest::host(versions, at.port())));
        }
    });
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn a_port_the_system_chooses_is_free_at_every_address() {
    run(async {
        let lan = interface();
        let driver = driver();
        for (address, _, versions) in THERE {
            // An eighth of the ports that the system chooses from. The first socket
            // of a binding is on the loopback interface, where they are free, so
            // that none of 40 bindings comes upon one is as good as impossible.
            let own = without_length(address);
            let taken: Vec<_> = (0..2048).map(|_| taken_at(lan.at(own, 0))).collect();
            let ports: HashSet<_> = taken
                .iter()
                .map(|socket| socket.local_addr().unwrap().port())
                .collect();
            println!(
                "{} ports are taken at {own}, from {:?} to {:?}",
                ports.len(),
                ports.iter().min(),
                ports.iter().max()
            );
            for _ in 0..40 {
                let whole = bind(&driver, &UdpBindingRequest::host(versions, 0));
                let port = whole.local_address().port();
                assert!(!ports.contains(&port), "{port} is taken at {own}");
            }
        }
    });
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn a_new_address_where_the_port_is_taken_is_done_without_until_it_is_free() {
    run(async {
        let lan = interface();
        let mut host = Host::new(&lan, &["10.77.0.2", "fd77::2", "10.79.0.2", "fd79::2"]);
        let driver = driver();
        for ((staying, staying_peer, versions), (coming, coming_peer)) in THERE
            .into_iter()
            .zip([("10.79.0.1/24", "10.79.0.2"), ("fd79::1/64", "fd79::2")])
        {
            let whole = bind(&driver, &UdpBindingRequest::host(versions, 0));
            let port = whole.local_address().port();
            let own = without_length(coming);
            lan.add(coming);
            lan.wait_for(own);
            // Nothing has run since that lets the binding open its own.
            let taken = taken_at(lan.at(own, port));

            goes_on(&whole).await;
            let _ = exchange(&whole, &mut host, staying_peer, without_length(staying)).await;
            let freed = Instant::now();
            // It tries every five seconds.
            let limit = Duration::from_secs(6);
            opens_after(|| drop(taken), &whole, own, limit).await;
            println!("{own} is used {:?} after its port is free", freed.elapsed());
            let _ = exchange(&whole, &mut host, coming_peer, own).await;
        }
    });
}
