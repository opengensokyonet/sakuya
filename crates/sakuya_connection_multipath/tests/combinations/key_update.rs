//! Key updates over two paths: one whose first packets reach the server on
//! both at once, that of path one from an address the server has no link path
//! for yet, and one that is answered on a path that was idle.

use core::{num::NonZeroU64, time::Duration};

use bytes::Bytes;
use nitori_io::prelude::*;
use sakuya_connection::v1::aead_usage::KeyUpdateThreshold;
use sakuya_connection_datagram::application::Datagrams as _;
use sakuya_connection_multipath::{application::SetPathStatuses as _, paths::PathStatus};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::role::Role;

use super::{
    Layers,
    fixture::{PATH_ONE, Sent, Wire},
};
use crate::{
    advance_to,
    common::{self, events::Recorded},
    fixtures::{link, poll_now},
    ms,
};

const LEN: usize = 1_000;

/// The highest generation of the keys `sender` sends with that `at`
/// recorded.
fn generation(at: Role, sender: Role) -> u64 {
    common::events::recorded(at)
        .iter()
        .filter_map(|event| match event {
            Recorded::KeyUpdated(change) if change.sender == sender => change.key_phase,
            _ => None,
        })
        .max()
        .unwrap_or(0)
}

/// Whether the 1-RTT packet with `header` has its Key Phase bit set.
fn key_phase(header: &[u8]) -> bool {
    header[0] & 0x04 != 0
}

fn deliver_to_server(wire: &Wire, sent: impl IntoIterator<Item = Sent>) {
    for sent in sent {
        wire.net
            .pair
            .server_routing
            .deliver(sent.datagram, &sent.target);
    }
}

/// Poll the server once; the network takes what it sends over the links in
/// use, and drops what goes to the address path one had before.
fn poll_server(wire: &Wire) {
    let (net, pair) = (&wire.net, &wire.net.pair);
    assert!(
        pair.server_outer
            .poll(&mut *pair.server_driver.borrow_mut())
            .is_pending()
    );
    let links = common::take_sent_markings();
    for ((_, datagram), (over, _)) in common::take_sent().into_iter().zip(links) {
        if over == net.one.1 {
            pair.client_routing.deliver(datagram, &net.one.0);
        } else if over == pair.server_link {
            pair.client_routing.deliver(datagram, &pair.client_link);
        }
    }
}

/// Run `milliseconds`; the datagrams the server and the client received.
fn run(wire: &Wire, layers: &Layers, milliseconds: u64) -> (usize, usize) {
    let mut received = (0, 0);
    for _ in 0..milliseconds {
        advance_to(common::now() + ms(1));
        deliver_to_server(wire, wire.net.poll_client());
        poll_server(wire);
        while poll_now(layers.server.datagram_reader().receive_item_unpin()).is_ready() {
            received.0 += 1;
        }
        while poll_now(layers.client.datagram_reader().receive_item_unpin()).is_ready() {
            received.1 += 1;
        }
    }
    received
}

/// `updater` starts a key update. The client's first packets of the new
/// generation are kept until both paths have some, path one gets a new
/// address, and they reach the server together, those of path one first.
fn one_update_promotes_once(updater: Role) {
    let mut wire = Wire::open_updating(
        8,
        KeyUpdateThreshold {
            after_packets: NonZeroU64::new(200),
        },
    );
    let layers = Layers::of(&wire);
    let before_update = key_phase(
        common::events::sent_headers(Role::Client)
            .last()
            .expect("the client sent packets"),
    );
    let mut kept: Vec<Sent> = Vec::new();
    for _ in 0..400 {
        advance_to(common::now() + ms(1));
        if updater == Role::Client || generation(Role::Server, Role::Server) > 0 {
            layers.send(1..=24, LEN);
        } else {
            layers.server_send(1..=24, LEN);
        }
        let before = common::events::sent_headers(Role::Client).len();
        let sent = wire.net.poll_client();
        let headers = common::events::sent_headers(Role::Client);
        assert_eq!(headers.len() - before, sent.len(), "a packet a datagram");
        for (sent, header) in sent.into_iter().zip(&headers[before..]) {
            if key_phase(header) == before_update {
                deliver_to_server(&wire, [sent]);
            } else {
                kept.push(sent);
            }
        }
        poll_server(&wire);
        if kept.iter().any(|sent| sent.on_path_one) && kept.iter().any(|sent| !sent.on_path_one) {
            break;
        }
    }
    assert_eq!(generation(Role::Server, Role::Client), 0);

    wire.net.one.1 = link();
    let (one, zero): (Vec<_>, Vec<_>) = kept.into_iter().partition(|sent| sent.on_path_one);
    assert!(!one.is_empty() && !zero.is_empty(), "both paths carry some");
    let moved = one.into_iter().map(|sent| Sent {
        target: wire.net.one.1.clone(),
        ..sent
    });
    deliver_to_server(&wire, moved.chain(zero));
    poll_server(&wire);
    assert_eq!(
        (
            generation(Role::Server, Role::Client),
            generation(Role::Server, Role::Server),
        ),
        (1, 1),
        "the generations the server receives and sends with"
    );

    run(&wire, &layers, 500);
    let mark = |mark| Bytes::from(vec![mark; LEN]);
    let to_server = layers
        .client
        .datagram_writer()
        .sync_send_unpin(mark(0xc1), ());
    to_server.expect("the client is live");
    let to_client = layers
        .server
        .datagram_writer()
        .sync_send_unpin(mark(0x5e), ());
    to_client.expect("the server is live");
    assert_eq!(run(&wire, &layers, 200), (1, 1), "both directions go on");
}

#[test]
fn one_update_of_the_client_that_arrives_on_both_paths_promotes_once() {
    one_update_promotes_once(Role::Client);
}

#[test]
fn one_update_of_the_server_answered_on_both_paths_promotes_once() {
    one_update_promotes_once(Role::Server);
}

/// Whether the server discarded the keys of generation 0 it received with.
fn first_receiving_keys_discarded() -> bool {
    receiving_keys_discarded(0) > 0
}

/// How many times the server told that it discarded the keys of
/// `generation` it received with.
fn receiving_keys_discarded(generation: u64) -> usize {
    common::events::recorded(Role::Server)
        .iter()
        .filter(|event| {
            matches!(event, Recorded::KeyDiscarded(change)
                if change.sender == Role::Client && change.key_phase == Some(generation))
        })
        .count()
}

/// How many 1-RTT packets no key of the server opened.
fn not_opened() -> usize {
    common::events::recorded(Role::Server)
        .iter()
        .filter(|event| {
            matches!(event, Recorded::Dropped { reason, .. }
                if reason.contains("PayloadNotOpened"))
        })
        .count()
}

/// `idle` becomes the backup path of both sides, `used` the available one.
fn prefer(wire: &Wire, used: PathId, idle: PathId) {
    let (client, server) = (&wire.net.client, &wire.net.server);
    for (path, status) in [(used, PathStatus::Available), (idle, PathStatus::Backup)] {
        client.set_path_status(path, status).unwrap();
        server.set_path_status(path, status).unwrap();
    }
}

/// Two ends that update the keys after 60 packets, with path one idle.
fn with_path_one_idle() -> (Wire, Layers) {
    let wire = Wire::open_updating(
        8,
        KeyUpdateThreshold {
            after_packets: NonZeroU64::new(60),
        },
    );
    let layers = Layers::of(&wire);
    prefer(&wire, PathId::ZERO, PATH_ONE);
    run(&wire, &layers, 30);
    (wire, layers)
}

/// The client updates the keys on path zero, the only path that delivers to
/// the server here. The path is slow to the server then, so the server keeps
/// the keys before for long.
fn update_while_path_zero_is_slow(wire: &Wire, layers: &Layers) {
    // two datagrams are acknowledged at once
    layers.server_send([0xf0, 0xf1], LEN);
    advance_to(common::now() + ms(1));
    poll_server(wire);
    advance_to(common::now() + ms(1));
    let late = wire.net.poll_client();
    assert!(!late.is_empty(), "the client acknowledges the datagram");
    advance_to(common::now() + ms(800));
    deliver_to_server(wire, late);
    poll_server(wire);
    for _ in 0..400 {
        if generation(Role::Server, Role::Client) == 1 {
            break;
        }
        layers.send(1..=4, LEN);
        for _ in 0..2 {
            advance_to(common::now() + ms(1));
            let sent = wire.net.poll_client();
            deliver_to_server(wire, sent.into_iter().filter(|sent| !sent.on_path_one));
            poll_server(wire);
            received_by_server(layers);
        }
        while poll_now(layers.client.datagram_reader().receive_item_unpin()).is_ready() {}
    }
    assert_eq!(generation(Role::Server, Role::Client), 1);
    assert!(!first_receiving_keys_discarded(), "they are kept for long");
}

/// The datagrams the server received since the last call.
fn received_by_server(layers: &Layers) -> usize {
    let mut received = 0;
    while poll_now(layers.server.datagram_reader().receive_item_unpin()).is_ready() {
        received += 1;
    }
    received
}

// Path zero is slow when the client updates the keys. Then it is fast again,
// and three probe timeouts are short.
#[test]
fn an_update_waits_until_an_idle_path_can_tell_its_answer_from_the_generation_before() {
    let (wire, layers) = with_path_one_idle();
    update_while_path_zero_is_slow(&wire, &layers);
    for mark in 0..25 {
        layers.server_send([mark], LEN);
        run(&wire, &layers, 4);
    }
    advance_to(common::now() + ms(600));
    assert!(!first_receiving_keys_discarded(), "they are kept for long");

    // The server seals enough to update, and does once it can. Nothing the
    // client sends from then on over path zero arrives.
    for _ in 0..400 {
        advance_to(common::now() + ms(50));
        layers.server_send(100..=103, LEN);
        poll_server(&wire);
        if generation(Role::Server, Role::Server) == 2 {
            break;
        }
        deliver_to_server(&wire, wire.net.poll_client());
        while poll_now(layers.client.datagram_reader().receive_item_unpin()).is_ready() {}
    }
    assert_eq!(generation(Role::Server, Role::Server), 2);
    assert_eq!(generation(Role::Server, Role::Client), 1);

    // the client answers on path one alone, which carried nothing since the
    // first update
    prefer(&wire, PATH_ONE, PathId::ZERO);
    let before = not_opened();
    let mut received = 0;
    for _ in 0..50 {
        advance_to(common::now() + ms(1));
        layers.send([0xc1], LEN);
        let sent = wire.net.poll_client();
        if generation(Role::Client, Role::Client) == 2 {
            deliver_to_server(&wire, sent.into_iter().filter(|sent| sent.on_path_one));
        }
        poll_server(&wire);
        while poll_now(layers.server.datagram_reader().receive_item_unpin()).is_ready() {
            received += 1;
        }
    }
    assert_eq!(generation(Role::Server, Role::Client), 2);
    assert!(received > 0);
    assert_eq!(not_opened(), before);
}

/// Path one is idle while the client updates the keys. The client then
/// updates them again, as it may before the server discards those of
/// generation 0, and goes on over path one alone. Returns the first two
/// packets of generation 2 there.
fn a_second_update_on_the_idle_path() -> (Wire, Layers, [Sent; 2]) {
    let (wire, layers) = with_path_one_idle();
    update_while_path_zero_is_slow(&wire, &layers);
    run(&wire, &layers, 20);
    // three probe timeouts of the client, not of the server
    advance_to(common::now() + ms(400));
    for _ in 0..200 {
        advance_to(common::now() + ms(1));
        layers.send(50..=52, LEN);
        let sent = wire.net.poll_client();
        if generation(Role::Client, Role::Client) == 2 {
            break;
        }
        deliver_to_server(&wire, sent.into_iter().filter(|sent| !sent.on_path_one));
        poll_server(&wire);
    }
    assert_eq!(generation(Role::Client, Role::Client), 2);

    prefer(&wire, PATH_ONE, PathId::ZERO);
    let mut on_path_one = Vec::new();
    for _ in 0..50 {
        advance_to(common::now() + ms(1));
        layers.send([0xc1], LEN);
        let sent = wire.net.poll_client();
        on_path_one.extend(sent.into_iter().filter(|sent| sent.on_path_one));
        if on_path_one.len() >= 2 {
            break;
        }
    }
    let mut packets = on_path_one.into_iter();
    let two = [(); 2].map(|()| packets.next().expect("path one carries two packets"));
    assert_eq!(generation(Role::Server, Role::Client), 1);
    assert!(!first_receiving_keys_discarded(), "they are still kept");
    received_by_server(&layers);
    (wire, layers, two)
}

#[test]
fn a_second_update_on_an_idle_path_costs_its_first_packet_only() {
    let (wire, _layers, [first, second]) = a_second_update_on_the_idle_path();
    let before = not_opened();
    deliver_to_server(&wire, [first]);
    poll_server(&wire);
    assert_eq!(not_opened() - before, 1);
    assert_eq!(generation(Role::Server, Role::Client), 1);
    assert!(!first_receiving_keys_discarded(), "they are still kept");
    deliver_to_server(&wire, [second]);
    poll_server(&wire);
    assert_eq!(not_opened() - before, 1);
    assert_eq!(generation(Role::Server, Role::Client), 2);
    // Generation 1 takes the place of generation 0, and goes with its time.
    assert_eq!([0, 1].map(receiving_keys_discarded), [1, 0]);
    advance_to(common::now() + Duration::from_secs(5));
    poll_server(&wire);
    assert_eq!([0, 1].map(receiving_keys_discarded), [1, 1]);
}

// Each forged packet fails authentication. The second would bring the
// generation before back if a failure changed the choice each time.
#[test]
fn forged_packets_on_an_idle_path_do_not_keep_a_second_update_from_opening() {
    let (wire, _layers, [first, second]) = a_second_update_on_the_idle_path();
    let before = not_opened();
    for _ in 0..2 {
        let mut forged = first.datagram.to_vec();
        *forged.last_mut().expect("a packet has bytes") ^= 1;
        let forged = Sent {
            datagram: Bytes::from(forged),
            target: first.target.clone(),
            on_path_one: true,
        };
        deliver_to_server(&wire, [forged]);
        poll_server(&wire);
    }
    assert_eq!(not_opened() - before, 2);
    deliver_to_server(&wire, [first, second]);
    poll_server(&wire);
    assert_eq!(not_opened() - before, 2);
    assert_eq!(generation(Role::Server, Role::Client), 2);
}

#[test]
fn a_delayed_packet_on_an_idle_path_opens_after_an_update_elsewhere() {
    let (wire, layers) = with_path_one_idle();
    prefer(&wire, PATH_ONE, PathId::ZERO);
    let mut delayed = Vec::new();
    for _ in 0..50 {
        advance_to(common::now() + ms(1));
        layers.send([0xde], LEN);
        let sent = wire.net.poll_client();
        let (one, zero): (Vec<_>, Vec<_>) = sent.into_iter().partition(|sent| sent.on_path_one);
        delayed.extend(one);
        deliver_to_server(&wire, zero);
        poll_server(&wire);
        if !delayed.is_empty() {
            break;
        }
    }
    assert!(!delayed.is_empty(), "path one carries a datagram");
    assert_eq!(generation(Role::Client, Role::Client), 0);
    prefer(&wire, PathId::ZERO, PATH_ONE);
    // The client's status frames are not in flight when path zero gets slow.
    run(&wire, &layers, 30);
    assert_eq!(generation(Role::Client, Role::Client), 0);
    update_while_path_zero_is_slow(&wire, &layers);

    received_by_server(&layers);
    let before = not_opened();
    deliver_to_server(&wire, delayed);
    poll_server(&wire);
    assert_eq!(received_by_server(&layers), 1);
    assert_eq!(not_opened(), before);
}
