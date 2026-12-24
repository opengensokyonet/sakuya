//! What links and addresses last through, as the messages come: each test holds
//! the reports against the table of the interfaces, as the network does.

use super::*;
use crate::network::{
    Attachment, Change, InterfaceFacts, Interfaces, Loss, Mtu,
    fixture::{comes, index},
};

/// The interfaces of a made-up system: the loopback interface, and two more with
/// the names `en2` and `en3`.
struct Host {
    changes: NetworkChanges,
    interfaces: Interfaces,
    /// What a read finds.
    system: Vec<Update>,
}

fn facts(number: u32) -> Update {
    let loopback = number == 1;
    let facts = InterfaceFacts {
        name: format!("{}{number}", if loopback { "lo" } else { "en" }),
        mtu: Mtu::of_both(1500),
        loopback,
        running: true,
        times_connected: None,
    };
    Update::Interface(index(number), facts)
}

fn en(number: u32) -> String {
    format!("en{number}")
}

impl Host {
    fn new() -> Self {
        let mut host = Self {
            changes: NetworkChanges::default(),
            interfaces: Interfaces::default(),
            system: vec![
                facts(1),
                comes(1, "127.0.0.1/8"),
                facts(2),
                comes(2, "192.0.2.5/24"),
                comes(2, "fe80::5/64"),
                facts(3),
                comes(3, "198.51.100.5/24"),
                comes(3, "fe80::5/64"),
            ],
        };
        host.read();
        host
    }

    fn read(&mut self) -> Change {
        let mut read = self.system.clone();
        self.changes.adopt(&mut read);
        self.interfaces.adopt(read)
    }

    /// Takes in what was heard, and gives how many times everything was read.
    fn take_reports(&mut self) -> usize {
        let mut reads = 0;
        while let Some(report) = self.changes.report() {
            match report {
                Report::Updates(updates) => {
                    for update in updates {
                        self.interfaces.apply(update);
                    }
                }
                Report::Missed => {
                    self.read();
                    reads += 1;
                }
            }
        }
        reads
    }

    fn attach(&self, number: u32, local: &str) -> Attachment {
        let local = local.parse().unwrap();
        self.interfaces.attach(index(number), local).unwrap()
    }

    /// Links on the three interfaces.
    fn links(&self) -> [Attachment; 3] {
        [
            self.attach(1, "127.0.0.1"),
            self.attach(2, "192.0.2.5"),
            self.attach(3, "198.51.100.5"),
        ]
    }

    fn lost(&self, links: &[Attachment; 3]) -> [Option<Loss>; 3] {
        links.each_ref().map(|link| self.interfaces.lost(link))
    }

    fn set_running(&mut self, number: u32, running: bool) {
        for update in &mut self.system {
            if let Update::Interface(of, facts) = update
                && *of == index(number)
            {
                facts.running = running;
            }
        }
    }
}

const CONNECTION: Option<Loss> = Some(Loss::Connection);

#[test]
fn a_connection_that_is_back_before_anybody_looks_ends_the_links_on_it_alone() {
    let mut host = Host::new();
    let links = host.links();
    host.changes.hear_event(NetworkEvent::Disconnected(en(2)));
    host.changes.hear_event(NetworkEvent::Connected(en(2)));
    assert_eq!(host.take_reports(), 1);
    assert_eq!(host.lost(&links), [None, CONNECTION, None]);
}

#[test]
fn a_link_made_after_the_connection_was_lost_lasts_when_the_next_one_is_there() {
    let mut host = Host::new();
    host.set_running(2, false);
    host.changes.hear_event(NetworkEvent::Disconnected(en(2)));
    host.take_reports();
    let links = host.links();
    host.set_running(2, true);
    host.changes.hear_event(NetworkEvent::Connected(en(2)));
    assert_eq!(host.take_reports(), 1);
    assert_eq!(host.lost(&links), [None; 3]);
}

#[test]
fn a_connection_lost_again_while_none_was_seen_ends_the_links_made_meanwhile() {
    let mut host = Host::new();
    host.set_running(2, false);
    host.changes.hear_event(NetworkEvent::Disconnected(en(2)));
    host.take_reports();
    let links = host.links();
    host.set_running(2, true);
    for event in [
        NetworkEvent::Connected,
        NetworkEvent::Disconnected,
        NetworkEvent::Connected,
    ] {
        host.changes.hear_event(event(en(2)));
    }
    host.take_reports();
    assert_eq!(host.lost(&links), [None, CONNECTION, None]);
}

#[test]
fn a_connection_without_a_loss_before_it_had_one_nobody_heard_of() {
    let mut host = Host::new();
    let links = host.links();
    host.changes.hear_event(NetworkEvent::Connected(en(3)));
    assert_eq!(host.take_reports(), 1);
    assert_eq!(host.lost(&links), [None, None, CONNECTION]);

    // The next one follows on a loss.
    host.changes.hear_event(NetworkEvent::Disconnected(en(3)));
    host.take_reports();
    let links = host.links();
    host.changes.hear_event(NetworkEvent::Connected(en(3)));
    host.take_reports();
    assert_eq!(host.lost(&links), [None; 3]);

    // The loss counts for one alone.
    host.changes.hear_event(NetworkEvent::Connected(en(3)));
    host.take_reports();
    assert_eq!(host.lost(&links), [None, None, CONNECTION]);
}

#[test]
fn an_interface_that_was_taken_down_lost_its_connection() {
    let mut host = Host::new();
    let links = host.links();
    host.changes
        .hear_route(RouteMessage::InterfaceDown(index(3)));
    assert_eq!(host.take_reports(), 1);
    assert_eq!(host.lost(&links), [None, None, CONNECTION]);
}

#[test]
fn an_interface_that_went_away_is_gone_even_if_a_read_finds_one_of_its_number() {
    let mut host = Host::new();
    let links = host.links();
    host.changes.hear_event(NetworkEvent::InterfaceGone(en(2)));
    match host.changes.report() {
        Some(Report::Updates(updates)) => {
            assert_eq!(updates, [Update::InterfaceGone(index(2))]);
            for update in updates {
                host.interfaces.apply(update);
            }
        }
        _ => panic!("it is reported before the read"),
    }
    assert_eq!(host.interfaces.get(index(2)), None);
    assert_eq!(host.take_reports(), 1);
    assert_eq!(host.lost(&links), [None, CONNECTION, None]);
}

#[test]
fn an_address_that_is_back_before_anybody_looks_was_gone() {
    for (number, local) in [(2, "192.0.2.5"), (3, "fe80::5")] {
        let mut host = Host::new();
        let links = [(2, "192.0.2.5"), (2, "fe80::5"), (3, "fe80::5")];
        let attached = links.map(|(number, local)| host.attach(number, local));
        // Both sockets tell of it, or only the second.
        let ip: IpAddr = local.parse().unwrap();
        if ip.is_ipv4() {
            let gone = RouteMessage::AddressGone(index(number), ip);
            host.changes.hear_route(gone);
        }
        let gone = NetworkEvent::AddressGone(en(number), ip);
        host.changes.hear_event(gone);
        assert_eq!(host.take_reports(), 1);
        let expected = links.map(|link| (link == (number, local)).then_some(Loss::Address));
        assert_eq!(host.lost(&attached), expected, "{local} of {number}");
    }
}

#[test]
fn an_address_that_was_not_read_has_everything_read_again() {
    let mut host = Host::new();
    let links = host.links();
    for (number, local) in [(2, "198.51.100.5"), (9, "192.0.2.5")] {
        let gone = RouteMessage::AddressGone(index(number), local.parse().unwrap());
        host.changes.hear_route(gone);
        assert!(matches!(host.changes.report(), Some(Report::Missed)));
        assert!(host.changes.report().is_none());
    }
    assert_eq!(host.lost(&links), [None; 3]);
}

#[test]
fn an_address_on_an_interface_twice_leaves_once_for_each_message() {
    let mut host = Host::new();
    host.system.push(comes(2, "192.0.2.5/32"));
    host.read();
    let gone = || RouteMessage::AddressGone(index(2), "192.0.2.5".parse().unwrap());
    for left in [1, 0] {
        host.changes.hear_route(gone());
        let Some(Report::Updates(updates)) = host.changes.report() else {
            panic!("it is reported");
        };
        assert_eq!(updates.len(), 1);
        for update in updates {
            host.interfaces.apply(update);
        }
        let local = "192.0.2.5".parse().unwrap();
        assert_eq!(host.interfaces.has(index(2), local), left == 1);
    }
}

#[test]
fn when_messages_may_be_lost_every_connection_but_those_of_loopback_is_in_doubt() {
    let mut host = Host::new();
    let links = host.links();
    host.changes.suspect_all();
    assert_eq!(host.take_reports(), 1);
    assert_eq!(host.lost(&links), [None, CONNECTION, CONNECTION]);
}

#[test]
fn a_loss_heard_before_messages_may_be_lost_does_not_excuse_the_next_connection() {
    let mut host = Host::new();
    host.changes.hear_event(NetworkEvent::Disconnected(en(2)));
    host.changes.suspect_all();
    host.take_reports();
    let links = host.links();
    host.changes.hear_event(NetworkEvent::Connected(en(2)));
    host.take_reports();
    assert_eq!(host.lost(&links), [None, CONNECTION, None]);
}

#[test]
fn every_message_has_everything_read_once_more() {
    let mut host = Host::new();
    assert_eq!(host.take_reports(), 0);
    // Two interfaces that were not there at the last read among them.
    host.changes.hear_event(NetworkEvent::Changed);
    assert_eq!(host.take_reports(), 1);
    host.changes.hear_event(NetworkEvent::Connected(en(8)));
    host.changes.hear_event(NetworkEvent::InterfaceGone(en(9)));
    assert_eq!(host.take_reports(), 1);
    host.changes.hear_route(RouteMessage::Changed);
    assert_eq!(host.take_reports(), 1);
    assert_eq!(host.take_reports(), 0);
}

#[test]
fn the_count_of_an_interface_lasts_from_read_to_read() {
    let mut host = Host::new();
    host.changes.hear_event(NetworkEvent::Disconnected(en(2)));
    host.take_reports();
    host.changes.hear_event(NetworkEvent::Connected(en(2)));
    host.take_reports();
    let links = host.links();
    let facts = host.interfaces.get(index(2)).unwrap();
    assert_eq!(facts.times_connected, Some(LOSS));
    assert_eq!(host.read(), Change::Nothing);
    assert_eq!(host.lost(&links), [None; 3]);
}

#[test]
fn an_interface_is_connected_when_it_is_up_and_runs_or_is_only_known_to_be_up() {
    for (up, running, hears_links, connected) in [
        (true, true, true, true),
        (true, false, true, false),
        (false, true, true, false),
        (true, true, false, true),
        (true, false, false, true),
        (false, true, false, false),
    ] {
        assert_eq!(is_connected(up, running, hears_links), connected);
    }
}
