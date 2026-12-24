//! Reads one after the other, of tables made up for the test.

use super::*;
use crate::network::{Change, Interfaces, Tie, fixture::index};

/// Names an adapter for good.
type Id = &'static str;

fn adapter(id: Id, number: u32) -> Adapter<Id> {
    Adapter {
        id,
        index: index(number),
        name: format!("{id} name"),
        loopback: false,
        connected: true,
        times_connected: 1,
    }
}

/// IPv4 on `adapter`.
fn ip_interface(adapter: Id, mtu: u32) -> IpInterface<Id> {
    IpInterface {
        adapter,
        v6: false,
        mtu,
        connected: true,
    }
}

const ADDRESS: &str = "192.0.2.5";

/// [`ADDRESS`] on `adapter`.
fn address(adapter: Id, usable: bool, created: i64) -> Address<Id> {
    Address {
        adapter,
        ip: ADDRESS.parse().unwrap(),
        prefix_length: 24,
        usable,
        created,
    }
}

fn tables(ip_interfaces: Vec<IpInterface<Id>>, addresses: Vec<Address<Id>>) -> Tables<Id> {
    Tables {
        ip_interfaces,
        addresses,
    }
}

/// The reads of one adapter, "one" with the index 2, as the driver takes them in.
#[derive(Default)]
struct Host {
    known: KnownAdapters<Id>,
    interfaces: Interfaces,
}

impl Host {
    /// Takes in a read where the adapter has IP and these addresses.
    fn read(&mut self, addresses: Vec<Address<Id>>) -> Change {
        self.read_with(vec![ip_interface("one", 1500)], addresses)
    }

    fn read_with(&mut self, ip: Vec<IpInterface<Id>>, addresses: Vec<Address<Id>>) -> Change {
        let tables = tables(ip, addresses);
        let there = self.known.to_look_at(&tables).contains("one");
        let adapters = there.then(|| adapter("one", 2)).into_iter().collect();
        let reading = self.known.take_in(adapters, &tables, Instant::now());
        assert!(!reading.index_passed_on);
        self.interfaces.adopt(reading.updates)
    }

    fn address(&self) -> Option<Tie> {
        self.interfaces
            .tie_to_address(index(2), ADDRESS.parse().unwrap())
    }
}

#[test]
fn an_adapter_has_an_mtu_for_each_ip_version() {
    let tables = tables(
        vec![
            ip_interface("one", 1200),
            ip_interface("two", 9000),
            IpInterface {
                v6: true,
                ..ip_interface("one", 1500)
            },
        ],
        vec![address("one", true, 7)],
    );
    let mut known = KnownAdapters::default();
    assert_eq!(known.to_look_at(&tables), HashSet::from(["one", "two"]));
    let reading = known.take_in(vec![adapter("one", 2)], &tables, Instant::now());
    let ip = ADDRESS.parse().unwrap();
    let expected = [
        Update::Interface(
            index(2),
            InterfaceFacts {
                name: "one name".to_owned(),
                mtu: Mtu { v4: 1200, v6: 1500 },
                loopback: false,
                running: true,
                times_connected: Some(1),
            },
        ),
        Update::Address {
            interface: index(2),
            address: InterfaceAddress {
                local: ip,
                prefix: ip,
                prefix_length: 24,
            },
            created: Some(7),
        },
    ];
    assert_eq!(reading.updates, expected);
}

#[test]
fn an_adapter_that_loses_ip_is_disconnected_and_not_gone() {
    let mut host = Host::default();
    host.read(vec![address("one", true, 7)]);
    let tie = host.interfaces.tie_to_interface(index(2)).unwrap();

    assert_eq!(host.read_with(vec![], vec![]), Change::Loss);
    assert!(host.interfaces.holds(&tie));
    let facts = host.interfaces.get(index(2)).unwrap();
    assert!(!facts.running);
    assert_eq!(facts.mtu, Mtu::of_both(LEAST_MTU));

    // It is looked at again although no table names it.
    assert_eq!(host.read_with(vec![], vec![]), Change::Nothing);
    host.read(vec![]);
    assert!(host.interfaces.holds(&tie));
    assert!(host.interfaces.get(index(2)).unwrap().running);
}

#[test]
fn an_adapter_that_is_not_there_any_more_is_gone() {
    let mut known = KnownAdapters::default();
    let with_ip = tables(vec![ip_interface("one", 1500)], vec![]);
    known.take_in(vec![adapter("one", 2)], &with_ip, Instant::now());
    // The table can still have it.
    let with_address = tables(
        vec![ip_interface("one", 1500)],
        vec![address("one", true, 7)],
    );
    assert!(
        known
            .take_in(vec![], &with_address, Instant::now())
            .updates
            .is_empty()
    );
    let nothing = tables(vec![], vec![]);
    assert!(known.to_look_at(&nothing).is_empty());
}

#[test]
fn an_adapter_without_a_connection_is_not_running() {
    let tables = tables(vec![ip_interface("one", 1500)], vec![]);
    let unplugged = Adapter {
        connected: false,
        ..adapter("one", 2)
    };
    let reading = KnownAdapters::default().take_in(vec![unplugged], &tables, Instant::now());
    assert!(matches!(
        &reading.updates[..],
        [Update::Interface(_, facts)] if !facts.running && facts.mtu.v4 == 1500
    ));
}

#[test]
fn an_adapter_is_running_while_one_of_its_ip_versions_is_connected() {
    for (connected, running) in [([true, false], true), ([false, false], false)] {
        let [v4, v6] = connected;
        let ip = [(false, v4), (true, v6)].map(|(v6, connected)| IpInterface {
            v6,
            connected,
            ..ip_interface("one", 1500)
        });
        let tables = tables(ip.into(), vec![]);
        let reading =
            KnownAdapters::default().take_in(vec![adapter("one", 2)], &tables, Instant::now());
        assert!(
            matches!(&reading.updates[..], [Update::Interface(_, facts)] if facts.running == running),
            "{connected:?}: {:?}",
            reading.updates
        );
    }
}

#[test]
fn an_adapter_may_be_leaving_for_a_while_after_it_lost_its_ip() {
    let mut known = KnownAdapters::default();
    let with_ip = tables(vec![ip_interface("one", 1500)], vec![]);
    let without = tables(vec![], vec![]);
    let start = Instant::now();
    let mut may_be_leaving = |tables, seconds| {
        let now = start + Duration::from_secs(seconds);
        let adapters = vec![adapter("one", 2)];
        known.take_in(adapters, tables, now).may_be_leaving
    };
    assert!(!may_be_leaving(&with_ip, 0));
    assert!(may_be_leaving(&without, 5));
    assert!(may_be_leaving(&without, 14));
    // Disabled, it is there for as long as it likes.
    assert!(!may_be_leaving(&without, 15));
    assert!(!may_be_leaving(&without, 100));
    assert!(!may_be_leaving(&with_ip, 101));
    assert!(may_be_leaving(&without, 102));
}

#[test]
fn an_adapter_the_system_cannot_tell_of_stays_as_it_was() {
    let mut known = KnownAdapters::default();
    let tables = tables(vec![ip_interface("one", 1500)], vec![]);
    let first = known.take_in(vec![adapter("one", 2)], &tables, Instant::now());
    // Not only once; and one that was never seen is left out.
    for _ in 0..2 {
        let mut found = Vec::new();
        known.keep(&["one", "two"], &mut found);
        let again = known.take_in(found, &tables, Instant::now());
        assert_eq!(again.updates, first.updates);
    }
}

#[test]
fn an_adapter_the_system_cannot_tell_of_gives_way_to_one_with_its_index() {
    let mut known = KnownAdapters::default();
    let tables = tables(
        vec![ip_interface("one", 1500), ip_interface("two", 1500)],
        vec![],
    );
    known.take_in(vec![adapter("one", 2)], &tables, Instant::now());
    let mut read = || {
        let mut found = vec![adapter("two", 2)];
        known.keep(&["one"], &mut found);
        known.take_in(found, &tables, Instant::now())
    };
    let first = read();
    assert!(first.index_passed_on);
    assert!(first.updates.is_empty());
    let second = read();
    assert!(!second.index_passed_on);
    assert!(matches!(
        &second.updates[..],
        [Update::Interface(_, facts)] if facts.name == "two name"
    ));
}

#[test]
fn an_address_with_another_prefix_length_is_the_same_one() {
    let mut host = Host::default();
    host.read(vec![address("one", true, 7)]);
    let tie = host.address().unwrap();
    let with_length = |prefix_length, created| Address {
        prefix_length,
        ..address("one", true, created)
    };
    assert_eq!(host.read(vec![with_length(16, 7)]), Change::Facts);
    assert!(host.interfaces.holds(&tie));
    // This one was taken away and put back.
    assert_eq!(host.read(vec![with_length(24, 8)]), Change::Loss);
    assert!(!host.interfaces.holds(&tie));
}

#[test]
fn a_new_address_is_there_once_it_can_be_used() {
    let mut host = Host::default();
    host.read(vec![address("one", false, 7)]);
    assert!(host.address().is_none());
    assert_eq!(host.read(vec![address("one", true, 7)]), Change::Facts);
    assert!(host.address().is_some());
}

#[test]
fn an_address_that_was_there_stays_while_it_is_checked_again() {
    let mut host = Host::default();
    host.read(vec![address("one", true, 7)]);
    let tie = host.address().unwrap();
    // More than once: it has to be remembered from a read where it was unusable.
    for _ in 0..2 {
        assert_eq!(host.read(vec![address("one", false, 7)]), Change::Nothing);
        assert!(host.interfaces.holds(&tie));
    }
    assert_eq!(host.read(vec![]), Change::Loss);
    // It is not remembered once it was away.
    host.read(vec![address("one", false, 7)]);
    assert!(host.address().is_none());
}

#[test]
fn an_address_that_was_taken_away_and_put_back_is_another_one() {
    for usable in [false, true] {
        let mut host = Host::default();
        host.read(vec![address("one", true, 7)]);
        let tie = host.address().unwrap();
        assert_eq!(host.read(vec![address("one", usable, 8)]), Change::Loss);
        assert!(!host.interfaces.holds(&tie));
        assert_eq!(host.address().is_some(), usable);
    }
}

#[test]
fn an_adapter_with_the_index_of_another_one_comes_with_the_next_read() {
    let mut known = KnownAdapters::default();
    let mut interfaces = Interfaces::default();
    let of = |id| tables(vec![ip_interface(id, 1500)], vec![address(id, true, 7)]);
    interfaces.adopt(
        known
            .take_in(vec![adapter("one", 2)], &of("one"), Instant::now())
            .updates,
    );
    let old = interfaces.tie_to_interface(index(2)).unwrap();

    let first = known.take_in(vec![adapter("two", 2)], &of("two"), Instant::now());
    assert!(first.index_passed_on);
    assert!(first.updates.is_empty());
    assert_eq!(interfaces.adopt(first.updates), Change::Loss);

    let second = known.take_in(vec![adapter("two", 2)], &of("two"), Instant::now());
    assert!(!second.index_passed_on);
    assert_eq!(interfaces.adopt(second.updates), Change::Facts);
    assert!(!interfaces.holds(&old));
    assert_eq!(interfaces.get(index(2)).unwrap().name, "two name");
    assert!(interfaces.has(index(2), ADDRESS.parse().unwrap()));
}
