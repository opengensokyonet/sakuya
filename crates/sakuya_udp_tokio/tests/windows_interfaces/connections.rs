//! Interfaces that are disabled, lose a version of IP, or are gone.

use futures_util::future::join;
use sakuya_link::{Link, LinkBinding};
use sakuya_udp_tokio::{
    BindError, BindingEndedError, InterfaceIndex, InterfaceSelector, IpVersions, LinkEndedError,
    UdpBindingRequest,
};
use sakuya_udp_windows::IpVersion;

use crate::{
    harness::{
        Binding, Connection, Driver, OPENS_WITHIN, address_on, bind, driver, end_of,
        end_of_binding, ends_with_its_address, exchange, exchange_within, goes_on, link_goes_on,
        named, refused, run, while_running,
    },
    interface::{Interface, parsed, without_length},
};

/// The addresses of the interface that a test changes, one of each IP version.
const CHANGED: [&str; 2] = ["10.98.1.1/24", "fd98:1::1/64"];

/// Those of the other one.
const OTHER: [&str; 2] = ["10.98.2.1/24", "fd98:2::1/64"];

/// Bindings with links on the interface that a test changes, all links made by a
/// datagram that arrived.
struct Scene {
    /// Of each address of the interface, in the order of `CHANGED`.
    singles: Vec<(Binding, Connection)>,
    /// Of the interface.
    alone: Binding,
    whole: Binding,
    on_alone: Vec<Connection>,
    on_whole: Vec<Connection>,
    /// Those of `whole` on the other interface and on the loopback one.
    elsewhere: Vec<Connection>,
}

fn interface_alone(interface: &Interface) -> UdpBindingRequest {
    UdpBindingRequest::interface(named(interface), IpVersions::Both, 0)
}

impl Scene {
    async fn new(driver: &Driver, changed: &Interface, other: &Interface) -> Self {
        let alone = bind(driver, &interface_alone(changed));
        let whole = bind(driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let (mut singles, mut on_alone, mut on_whole) = (Vec::new(), Vec::new(), Vec::new());
        for own in CHANGED.map(without_length) {
            let single = bind(driver, &address_on(own, changed, 0));
            let link = exchange(&single, changed.at(own)).await;
            singles.push((single, link));
            on_alone.push(exchange(&alone, changed.at(own)).await);
            on_whole.push(exchange(&whole, changed.at(own)).await);
        }
        let mut elsewhere = Vec::new();
        for own in OTHER
            .map(without_length)
            .into_iter()
            .chain(["127.0.0.1", "::1"])
        {
            elsewhere.push(exchange(&whole, other.at(own)).await);
        }
        Self {
            singles,
            alone,
            whole,
            on_alone,
            on_whole,
            elsewhere,
        }
    }

    /// Checks that the interface with the number `index` lost its connection: the
    /// links on it of the bindings that cover more than one address have ended, and
    /// nothing else of those bindings.
    async fn only_links_there_ended(&self, index: InterfaceIndex) {
        for link in self.on_alone.iter().chain(&self.on_whole) {
            let end = end_of(link).await;
            let disconnected = LinkEndedError::Disconnected { interface: index };
            assert_eq!(end, disconnected, "{:?}", link.id());
        }
        self.others_go_on().await;
        goes_on(&self.alone).await;
    }

    async fn others_go_on(&self) {
        for link in &self.elsewhere {
            link_goes_on(link).await;
        }
        goes_on(&self.whole).await;
    }

    async fn singles_ended(&self) {
        for ((single, link), own) in self.singles.iter().zip(CHANGED) {
            ends_with_its_address(single, link, parsed(without_length(own))).await;
        }
    }

    /// Checks that the bindings of the interface and of the host work there, and so
    /// does a new one of each address.
    async fn works_again(&self, driver: &Driver, changed: &Interface) {
        for own in CHANGED.map(without_length) {
            for binding in [&self.alone, &self.whole] {
                let link = exchange_within(OPENS_WITHIN, binding, changed.at(own)).await;
                link_goes_on(&link).await;
            }
            changed.wait_for(own);
            let single = bind(driver, &address_on(own, changed, 0));
            let _ = exchange(&single, changed.at(own)).await;
        }
    }
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn a_disabled_interface_ends_its_links_and_the_bindings_of_its_addresses() {
    run(async {
        let changed = Interface::first(&CHANGED);
        let other = Interface::second(&OTHER);
        let driver = driver();
        let scene = Scene::new(&driver, &changed, &other).await;
        let index = changed.index();

        changed.disable();
        scene.only_links_there_ended(index).await;
        scene.singles_ended().await;
        changed.enable();
        scene.works_again(&driver, &changed).await;
        scene.others_go_on().await;
    });
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn an_interface_that_is_enabled_again_before_anybody_looks_was_disabled() {
    run(async {
        let changed = Interface::first(&CHANGED);
        let other = Interface::second(&OTHER);
        let driver = driver();
        let scene = Scene::new(&driver, &changed, &other).await;

        changed.restart();
        for own in CHANGED {
            changed.wait_for(without_length(own));
        }
        scene.only_links_there_ended(changed.index()).await;
        scene.singles_ended().await;
        scene.works_again(&driver, &changed).await;
        scene.others_go_on().await;
    });
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn a_wait_hears_that_its_interface_is_disabled() {
    run(async {
        let changed = Interface::first(&CHANGED);
        let driver = driver();
        let whole = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let own = without_length(CHANGED[0]);
        let link = exchange(&whole, changed.at(own)).await;
        let interface = changed.index();
        let end = while_running(changed.disabling(), "the end of the link", link.ended()).await;
        println!("the link ended: {end:?}");
        // The addresses go first, and the wait may see that alone.
        let address = parsed(own);
        assert!(
            end == LinkEndedError::Disconnected { interface }
                || end == LinkEndedError::AddressGone { address },
            "{end:?}"
        );
        goes_on(&whole).await;
    });
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn an_interface_that_was_disabled_from_the_start_is_found_once_it_is_enabled() {
    run(async {
        let changed = Interface::first(&CHANGED);
        changed.disable();
        let driver = driver();
        let whole = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let error = refused(&driver, &interface_alone(&changed));
        assert!(
            matches!(error, BindError::InterfaceNotFound { .. }),
            "{error:?}"
        );
        changed.enable();
        for own in CHANGED.map(without_length) {
            let _ = exchange_within(OPENS_WITHIN, &whole, changed.at(own)).await;
        }
        let alone = bind(&driver, &interface_alone(&changed));
        for own in CHANGED.map(without_length) {
            let _ = exchange(&alone, changed.at(own)).await;
        }
    });
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn an_interface_is_found_by_the_name_it_has_now() {
    run(async {
        let changed = Interface::first(&CHANGED);
        let driver = driver();
        let called = |name: &str| {
            let selector = InterfaceSelector::Name(name.to_owned());
            UdpBindingRequest::interface(selector, IpVersions::Both, 0)
        };
        let new = "sakuya-test-c";
        changed.while_called(new, || {
            drop(bind(&driver, &called(new)));
            let error = refused(&driver, &called(changed.name));
            assert!(
                matches!(error, BindError::InterfaceNotFound { .. }),
                "{error:?}"
            );
        });
        drop(bind(&driver, &called(changed.name)));
    });
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn an_interface_that_loses_ipv6_ends_its_ipv4_links_too() {
    run(loses(IpVersion::V6));
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn an_interface_that_loses_ipv4_ends_its_ipv6_links_too() {
    run(loses(IpVersion::V4));
}

/// Takes `version` from an interface and gives it back.
async fn loses(version: IpVersion) {
    let changed = Interface::first(&CHANGED);
    let other = Interface::second(&OTHER);
    let driver = driver();
    let mut scene = Scene::new(&driver, &changed, &other).await;
    let (lost, kept) = match version {
        IpVersion::V4 => (0, 1),
        IpVersion::V6 => (1, 0),
    };
    let (lost_ip, kept_ip) = (without_length(CHANGED[lost]), without_length(CHANGED[kept]));

    changed.take_ip(version);
    let interface = changed.index();
    scene.only_links_there_ended(interface).await;
    let (single, link) = &scene.singles[lost];
    ends_with_its_address(single, link, parsed(lost_ip)).await;
    let (single, link) = &scene.singles[kept];
    assert_eq!(
        end_of(link).await,
        LinkEndedError::Disconnected { interface },
        "the link of a binding of {kept_ip}"
    );
    goes_on(single).await;
    for binding in [single, &scene.alone, &scene.whole] {
        let _ = exchange_within(OPENS_WITHIN, binding, changed.at(kept_ip)).await;
    }

    scene.singles.clear();
    changed.give_ip_back(version, CHANGED[lost]);
    scene.works_again(&driver, &changed).await;
    scene.others_go_on().await;
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn an_interface_that_is_gone_ends_its_bindings_also_when_it_is_made_again() {
    run(async {
        let changed = Interface::first(&CHANGED);
        let other = Interface::second(&OTHER);
        let driver = driver();
        let scene = Scene::new(&driver, &changed, &other).await;
        let index = changed.index();
        let gone = BindingEndedError::InterfaceGone { interface: index };

        changed.remove_whole();
        assert_eq!(end_of_binding(&scene.alone).await, gone);
        for link in &scene.on_alone {
            let source = gone.clone();
            assert_eq!(end_of(link).await, LinkEndedError::BindingEnded { source });
        }
        for link in &scene.on_whole {
            let disconnected = LinkEndedError::Disconnected { interface: index };
            assert_eq!(end_of(link).await, disconnected);
        }
        scene.singles_ended().await;
        scene.others_go_on().await;

        changed.make(&CHANGED);
        println!("the number was {index} and is {}", changed.index());
        assert_eq!(end_of_binding(&scene.alone).await, gone);
        let alone = bind(&driver, &interface_alone(&changed));
        for own in CHANGED.map(without_length) {
            for binding in [&alone, &scene.whole] {
                let _ = exchange_within(OPENS_WITHIN, binding, changed.at(own)).await;
            }
        }
        scene.others_go_on().await;
    });
}

#[test]
#[ignore = "changes interfaces, which takes an administrator"]
fn a_wait_hears_that_its_interface_is_gone() {
    run(async {
        let changed = Interface::first(&CHANGED);
        let driver = driver();
        let alone = bind(&driver, &interface_alone(&changed));
        let link = exchange(&alone, changed.at(without_length(CHANGED[0]))).await;
        let interface = changed.index();
        let ends = join(alone.ended(), link.ended());
        let what = "the end of the binding and its link";
        let (binding_end, link_end) = while_running(changed.removing(), what, ends).await;
        println!("the link ended: {link_end:?}");
        assert_eq!(binding_end, BindingEndedError::InterfaceGone { interface });
    });
}
