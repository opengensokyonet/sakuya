//! Interfaces made up for tests.

use super::{InterfaceAddress, InterfaceFacts, Interfaces, Mtu, Update};
use crate::request::InterfaceIndex;

pub(crate) fn index(number: u32) -> InterfaceIndex {
    InterfaceIndex::new(number).unwrap()
}

/// An address given with the length of its prefix, like `192.0.2.5/24`.
fn parse(text: &str) -> InterfaceAddress {
    let (local, length) = text.split_once('/').unwrap();
    let local = local.parse().unwrap();
    InterfaceAddress {
        local,
        prefix: local,
        prefix_length: length.parse().unwrap(),
    }
}

/// `address` comes to the interface `number`.
pub(crate) fn comes(number: u32, address: &str) -> Update {
    Update::Address {
        interface: index(number),
        address: parse(address),
        created: None,
    }
}

/// `address` leaves the interface `number`.
pub(crate) fn leaves(number: u32, address: &str) -> Update {
    Update::AddressGone(index(number), parse(address))
}

/// Interfaces that are connected, with their numbers and addresses. Number 1 is
/// the loopback interface.
pub(crate) fn interfaces(all: &[(u32, &[&str])]) -> Interfaces {
    let mut interfaces = Interfaces::default();
    for (number, addresses) in all {
        let facts = InterfaceFacts {
            name: format!("if{number}"),
            mtu: Mtu::of_both(1500),
            loopback: *number == 1,
            running: true,
            times_connected: Some(1),
        };
        interfaces.apply(Update::Interface(index(*number), facts));
        for address in *addresses {
            interfaces.apply(comes(*number, address));
        }
    }
    interfaces
}
