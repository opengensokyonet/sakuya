//! Addresses that come and go.

use sakuya_udp_tokio::{BindError, IpVersions, LinkEndedError, UdpBindingRequest};

use crate::{
    harness::{
        OPENS_WITHIN, address_on, bind, driver, end_of, ends_with_its_address, exchange,
        exchange_within, goes_on, link_goes_on, refused, run,
    },
    interface::{Interface, parsed, without_length},
};

/// Addresses that a test adds.
const COMING: [&str; 3] = [
    // In the network of the address that is there.
    "10.98.1.5/24",
    "10.98.3.1/24",
    "fd98:3::1/64",
];

/// An address that is there all the time.
const STAYING: &str = "10.98.1.1";

fn interface() -> Interface {
    Interface::first(&["10.98.1.1/24"])
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn a_new_address_gets_a_socket_from_a_wait_alone_and_receives() {
    run(async {
        let lan = interface();
        let whole = bind(&driver(), &UdpBindingRequest::host(IpVersions::Both, 0));
        for address in COMING {
            let own = without_length(address);
            assert!(lan.address(parsed(own)).is_none(), "{own} is there");
            lan.add(address);
            let _ = exchange_within(OPENS_WITHIN, &whole, lan.at(own)).await;
        }
    });
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn an_address_that_leaves_ends_its_binding_and_elsewhere_its_links() {
    run(leaves_and_comes_back(true));
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn an_address_that_is_back_before_anybody_looks_was_gone() {
    run(leaves_and_comes_back(false));
}

/// Takes each address away and adds it again; `seen_away` says whether anybody looks
/// in between.
async fn leaves_and_comes_back(seen_away: bool) {
    let lan = interface();
    for address in COMING {
        lan.add(address);
    }
    for address in COMING {
        lan.wait_for(without_length(address));
    }
    let driver = driver();
    for address in COMING {
        let own = without_length(address);
        let single = bind(&driver, &address_on(own, &lan, 0));
        let whole = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let on_single = exchange(&single, lan.at(own)).await;
        let on_whole = exchange(&whole, lan.at(own)).await;
        let stays = exchange(&whole, lan.at(STAYING)).await;

        if seen_away {
            lan.remove(address);
        } else {
            lan.replace(address);
        }
        ends_with_its_address(&single, &on_single, parsed(own)).await;
        assert_eq!(
            end_of(&on_whole).await,
            LinkEndedError::AddressGone {
                address: parsed(own)
            }
        );
        link_goes_on(&stays).await;
        goes_on(&whole).await;
        drop((single, on_single, on_whole));

        if seen_away {
            let error = refused(&driver, &address_on(own, &lan, 0));
            assert!(
                matches!(error, BindError::AddressNotLocal { .. }),
                "{own}: {error:?}"
            );
            lan.add(address);
        }
        let _ = exchange_within(OPENS_WITHIN, &whole, lan.at(own)).await;
        let _ = exchange(&whole, lan.at(STAYING)).await;
        lan.wait_for(own);
        let again = bind(&driver, &address_on(own, &lan, 0));
        let _ = exchange(&again, lan.at(own)).await;
    }
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn an_address_with_another_prefix_length_keeps_its_binding_and_links() {
    run(async {
        let lan = interface();
        let driver = driver();
        let single = bind(&driver, &address_on(STAYING, &lan, 0));
        let whole = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let on_single = exchange(&single, lan.at(STAYING)).await;
        let on_whole = exchange(&whole, lan.at(STAYING)).await;
        lan.set_prefix_length(STAYING, 16);
        for link in [&on_single, &on_whole] {
            link_goes_on(link).await;
        }
        goes_on(&single).await;
        goes_on(&whole).await;
    });
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn a_link_at_a_link_local_address_has_the_number_of_its_interface() {
    run(async {
        let lan = interface();
        let ip = lan.link_local();
        let own = lan.at(&ip);
        println!("the link-local address is {own}");
        let driver = driver();
        let single = bind(&driver, &address_on(&ip, &lan, 0));
        let whole = bind(&driver, &UdpBindingRequest::host(IpVersions::V6, 0));
        for binding in [&single, &whole] {
            // This compares the local end of the link with `own`, which has the
            // number.
            let link = exchange(binding, own).await;
            link_goes_on(&link).await;
        }
        let error = refused(&driver, &UdpBindingRequest::address(parsed(&ip), 0));
        assert!(
            matches!(error, BindError::InterfaceRequired { .. }),
            "{ip} without its interface: {error:?}"
        );
    });
}
