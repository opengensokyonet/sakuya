//! The table of interfaces, from the changes the system reports.

use super::*;

fn index(index: u32) -> InterfaceIndex {
    InterfaceIndex::new(index).unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn facts(name: &str) -> InterfaceFacts {
    InterfaceFacts {
        name: name.to_owned(),
        mtu: Mtu::of_both(1500),
        loopback: false,
        running: true,
        times_connected: Some(1),
    }
}

fn loopback() -> InterfaceFacts {
    InterfaceFacts {
        loopback: true,
        ..facts("lo")
    }
}

fn address(local: &str, prefix_length: u8) -> InterfaceAddress {
    InterfaceAddress {
        local: ip(local),
        prefix: ip(local),
        prefix_length,
    }
}

fn put(interface: u32, local: &str, prefix_length: u8, created: i64) -> Update {
    Update::Address {
        interface: index(interface),
        address: address(local, prefix_length),
        created: Some(created),
    }
}

/// A loopback interface, and one with an IPv4 and an IPv6 address.
fn everything() -> Vec<Update> {
    vec![
        Update::Interface(index(1), loopback()),
        put(1, "127.0.0.1", 8, 1),
        put(1, "::1", 128, 1),
        Update::Interface(index(2), facts("eth0")),
        put(2, "192.0.2.5", 24, 7),
        put(2, "2001:db8::5", 64, 7),
    ]
}

fn interfaces() -> Interfaces {
    let mut interfaces = Interfaces::default();
    interfaces.adopt(everything());
    interfaces
}

#[test]
fn an_address_is_held_by_its_interface_and_a_loopback_prefix_by_the_loopback_one() {
    let mut interfaces = interfaces();
    assert_eq!(interfaces.holders(ip("192.0.2.5")), [index(2)]);
    assert_eq!(interfaces.holders(ip("::1")), [index(1)]);
    // Only a loopback interface has the rest of its prefix too, on some systems.
    let by_prefix = Vec::from_iter(LOOPBACK_TAKES_ITS_PREFIXES.then_some(index(1)));
    assert_eq!(interfaces.holders(ip("127.0.0.5")), by_prefix);
    assert_eq!(interfaces.holders(ip("192.0.2.6")), []);
    assert_eq!(interfaces.holders(ip("::2")), []);

    interfaces.apply(Update::Interface(index(3), facts("eth1")));
    interfaces.apply(put(3, "192.0.2.5", 32, 9));
    assert_eq!(interfaces.holders(ip("192.0.2.5")), [index(2), index(3)]);
}

#[test]
fn an_interface_is_found_by_its_name_or_number() {
    let interfaces = interfaces();
    let name = |name: &str| InterfaceSelector::Name(name.to_owned());
    assert_eq!(interfaces.find(&name("eth0")), Some(index(2)));
    assert_eq!(interfaces.find(&name("eth1")), None);
    let number = |number| InterfaceSelector::Index(index(number));
    assert_eq!(interfaces.find(&number(2)), Some(index(2)));
    assert_eq!(interfaces.find(&number(3)), None);
}

#[test]
fn a_link_loses_its_connection_when_the_interface_does() {
    let disconnected = InterfaceFacts {
        running: false,
        ..facts("eth0")
    };
    let again = InterfaceFacts {
        times_connected: Some(2),
        ..facts("eth0")
    };
    let mut interfaces = interfaces();
    let first = interfaces.attach(index(2), ip("192.0.2.5")).unwrap();
    assert_eq!(interfaces.lost(&first), None);

    let change = interfaces.apply(Update::Interface(index(2), disconnected.clone()));
    assert_eq!(change, Change::Loss);
    assert_eq!(interfaces.lost(&first), Some(Loss::Connection));

    // A link made meanwhile belongs to the connection that comes next.
    let second = interfaces.attach(index(2), ip("192.0.2.5")).unwrap();
    let change = interfaces.apply(Update::Interface(index(2), again.clone()));
    assert_eq!(change, Change::Facts);
    assert_eq!(interfaces.lost(&first), Some(Loss::Connection));
    assert_eq!(interfaces.lost(&second), None);

    // It lost the connection and got another one before it was reported.
    let unseen = InterfaceFacts {
        times_connected: Some(3),
        ..facts("eth0")
    };
    let change = interfaces.apply(Update::Interface(index(2), unseen));
    assert_eq!(change, Change::Loss);
    assert_eq!(interfaces.lost(&second), Some(Loss::Connection));

    // While it had none, it got one and lost it, or lost that one again.
    let mut interfaces = Interfaces::default();
    interfaces.apply(Update::Interface(index(2), disconnected.clone()));
    let waiting = interfaces.attach(index(2), ip("192.0.2.5")).unwrap();
    let twice = InterfaceFacts {
        times_connected: Some(3),
        ..facts("eth0")
    };
    assert_eq!(
        interfaces.apply(Update::Interface(index(2), twice)),
        Change::Loss
    );
    assert_eq!(interfaces.lost(&waiting), Some(Loss::Connection));
}

#[test]
fn a_change_of_the_mtu_or_name_loses_nothing() {
    let mut interfaces = interfaces();
    let link = interfaces.attach(index(2), ip("192.0.2.5")).unwrap();
    let tie = interfaces.tie_to_interface(index(2)).unwrap();
    let changed = InterfaceFacts {
        mtu: Mtu::of_both(1420),
        ..facts("wan0")
    };
    let update = Update::Interface(index(2), changed.clone());
    assert_eq!(interfaces.apply(update.clone()), Change::Facts);
    assert_eq!(interfaces.apply(update), Change::Nothing);
    assert_eq!(interfaces.get(index(2)), Some(&changed));
    assert_eq!(interfaces.lost(&link), None);
    assert!(interfaces.holds(&tie));
}

#[test]
fn an_address_put_back_is_not_the_one_that_was_there() {
    let mut interfaces = interfaces();
    let local = ip("192.0.2.5");
    let link = interfaces.attach(index(2), local).unwrap();
    let tie = interfaces.tie_to_address(index(2), local).unwrap();
    let gone = Update::AddressGone(index(2), address("192.0.2.5", 24));
    assert_eq!(interfaces.apply(gone.clone()), Change::Loss);
    assert_eq!(interfaces.apply(gone), Change::Nothing);
    assert_eq!(interfaces.apply(put(2, "192.0.2.5", 24, 8)), Change::Facts);
    assert_eq!(interfaces.lost(&link), Some(Loss::Address));
    assert!(!interfaces.holds(&tie));
}

#[test]
fn an_address_on_an_interface_twice_is_there_until_both_are_gone() {
    let mut interfaces = interfaces();
    let link = interfaces.attach(index(2), ip("192.0.2.5")).unwrap();
    interfaces.apply(put(2, "192.0.2.5", 32, 8));
    let gone = |length| Update::AddressGone(index(2), address("192.0.2.5", length));
    assert_eq!(interfaces.apply(gone(24)), Change::Facts);
    assert_eq!(interfaces.lost(&link), None);
    assert_eq!(interfaces.apply(gone(32)), Change::Loss);
    assert_eq!(interfaces.lost(&link), Some(Loss::Address));
}

#[test]
fn an_ipv6_address_with_a_new_other_end_is_the_same_one() {
    let mut interfaces = interfaces();
    let local = ip("2001:db8::5");
    let link = interfaces.attach(index(2), local).unwrap();
    let with_peer = InterfaceAddress {
        prefix: ip("2001:db8::9"),
        ..address("2001:db8::5", 128)
    };
    let update = Update::Address {
        interface: index(2),
        address: with_peer,
        created: Some(7),
    };
    assert_eq!(interfaces.apply(update), Change::Facts);
    assert_eq!(interfaces.lost(&link), None);
    let gone = Update::AddressGone(index(2), with_peer);
    assert_eq!(interfaces.apply(gone), Change::Loss);
    assert_eq!(interfaces.lost(&link), Some(Loss::Address));
}

#[test]
fn an_address_read_again_with_another_prefix_length_is_the_same_one() {
    // Some systems do not say when an address was put there.
    for created in [Some(7), None] {
        let local = ip("192.0.2.5");
        let read = |prefix_length| {
            let address = Update::Address {
                interface: index(2),
                address: address("192.0.2.5", prefix_length),
                created,
            };
            vec![Update::Interface(index(2), facts("eth0")), address]
        };
        let mut interfaces = Interfaces::default();
        interfaces.adopt(read(24));
        let link = interfaces.attach(index(2), local).unwrap();
        let tie = interfaces.tie_to_address(index(2), local).unwrap();
        assert_eq!(interfaces.adopt(read(16)), Change::Facts, "{created:?}");
        assert_eq!(interfaces.lost(&link), None, "{created:?}");
        assert!(interfaces.holds(&tie), "{created:?}");
    }
}

#[test]
fn a_link_on_another_interface_than_its_address_depends_on_both() {
    let mut interfaces = interfaces();
    interfaces.apply(Update::Interface(index(3), facts("bridge0")));
    let local = ip("192.0.2.5");
    let link = interfaces.attach(index(3), local).unwrap();
    interfaces.apply(Update::AddressGone(index(2), address("192.0.2.5", 24)));
    assert_eq!(interfaces.lost(&link), Some(Loss::Address));
    // An address that no interface has cannot leave one.
    let link = interfaces.attach(index(3), local).unwrap();
    assert_eq!(interfaces.lost(&link), None);
    assert_eq!(
        interfaces.apply(Update::InterfaceGone(index(3))),
        Change::Loss
    );
    assert_eq!(interfaces.lost(&link), Some(Loss::Connection));
}

#[test]
fn an_interface_that_came_back_is_another_one() {
    let mut interfaces = interfaces();
    let tie = interfaces.tie_to_interface(index(2)).unwrap();
    interfaces.apply(Update::InterfaceGone(index(2)));
    interfaces.apply(Update::Interface(index(2), facts("eth0")));
    assert!(!interfaces.holds(&tie));
}

#[test]
fn changes_of_an_unknown_interface_change_nothing() {
    let mut interfaces = Interfaces::default();
    let gone = Update::AddressGone(index(7), address("192.0.2.5", 24));
    for update in [
        put(7, "192.0.2.5", 24, 1),
        gone,
        Update::InterfaceGone(index(7)),
    ] {
        assert_eq!(interfaces.apply(update), Change::Nothing);
    }
    assert_eq!(interfaces.holders(ip("192.0.2.5")), []);
}

#[test]
fn a_new_read_keeps_what_stayed_and_finds_what_was_lost() {
    let local = ip("192.0.2.5");
    let with = |change: fn(&mut Vec<Update>)| {
        let mut interfaces = interfaces();
        let link = interfaces.attach(index(2), local).unwrap();
        let mut read = everything();
        change(&mut read);
        let change = interfaces.adopt(read);
        (change, interfaces.lost(&link))
    };
    assert_eq!(with(|_| {}), (Change::Nothing, None));
    let mtu = |read: &mut Vec<Update>| {
        read[3] = Update::Interface(
            index(2),
            InterfaceFacts {
                mtu: Mtu::of_both(1420),
                ..facts("eth0")
            },
        );
    };
    assert_eq!(with(mtu), (Change::Facts, None));
    let more = |read: &mut Vec<Update>| read.push(Update::Interface(index(3), facts("eth1")));
    assert_eq!(with(more), (Change::Facts, None));
    let address_gone = |read: &mut Vec<Update>| drop(read.remove(4));
    assert_eq!(with(address_gone), (Change::Loss, Some(Loss::Address)));
    let address_put_back = |read: &mut Vec<Update>| read[4] = put(2, "192.0.2.5", 24, 8);
    assert_eq!(with(address_put_back), (Change::Loss, Some(Loss::Address)));
    let reconnected = |read: &mut Vec<Update>| {
        read[3] = Update::Interface(
            index(2),
            InterfaceFacts {
                times_connected: Some(2),
                ..facts("eth0")
            },
        );
    };
    assert_eq!(with(reconnected), (Change::Loss, Some(Loss::Connection)));
    let interface_gone = |read: &mut Vec<Update>| read.truncate(3);
    assert_eq!(with(interface_gone), (Change::Loss, Some(Loss::Connection)));
}
