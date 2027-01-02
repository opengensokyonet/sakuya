//! Ports that another program has.

use core::{net::SocketAddr, time::Duration};
use std::{collections::HashSet, net::UdpSocket, time::Instant};

use sakuya_udp_tokio::{BindError, IpVersions, UdpBindingRequest};

use crate::{
    harness::{address_on, bind, driver, exchange, exchange_within, goes_on, named, refused, run},
    interface::{Interface, without_length},
};

/// Addresses of an interface, one of each IP version.
const THERE: [(&str, IpVersions); 2] = [
    ("10.98.1.1/24", IpVersions::V4),
    ("fd98:1::1/64", IpVersions::V6),
];

fn interface() -> Interface {
    Interface::first(&THERE.map(|(address, _)| address))
}

fn taken_at(address: SocketAddr) -> UdpSocket {
    UdpSocket::bind(address).unwrap_or_else(|error| panic!("{address}: {error}"))
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn a_given_port_that_is_taken_at_one_address_is_refused() {
    run(async {
        let lan = interface();
        let driver = driver();
        for (address, versions) in THERE {
            let own = without_length(address);
            let taken = taken_at(lan.at(own));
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
            let whole = bind(&driver, &UdpBindingRequest::host(versions, at.port()));
            let _ = exchange(&whole, lan.at(own)).await;
        }
    });
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn a_port_the_system_chooses_is_free_at_every_address() {
    run(async {
        let lan = interface();
        let driver = driver();
        for (address, versions) in THERE {
            // An eighth of the ports that the system chooses from. The first socket
            // of a binding is on the loopback interface, where they are free, so
            // that none of 40 bindings comes upon one is as good as impossible.
            let own = without_length(address);
            let taken: Vec<_> = (0..2048).map(|_| taken_at(lan.at(own))).collect();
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
#[ignore = "changes interfaces, which takes an administrator"]
fn a_new_address_where_the_port_is_taken_is_done_without_until_it_is_free() {
    run(async {
        let lan = interface();
        let driver = driver();
        for ((staying, versions), coming) in THERE.into_iter().zip(["10.98.3.1/24", "fd98:3::1/64"])
        {
            let whole = bind(&driver, &UdpBindingRequest::host(versions, 0));
            let mut at = lan.at(without_length(coming));
            lan.add(coming);
            lan.wait_for(without_length(coming));
            // Nothing has run since that lets the binding open its own.
            at.set_port(whole.local_address().port());
            let taken = taken_at(at);

            goes_on(&whole).await;
            let _ = exchange(&whole, lan.at(without_length(staying))).await;
            drop(taken);
            let freed = Instant::now();
            // It tries every five seconds.
            let limit = Duration::from_secs(7);
            let _ = exchange_within(limit, &whole, lan.at(without_length(coming))).await;
            println!("{at} is used {:?} after it is free", freed.elapsed());
        }
    });
}
