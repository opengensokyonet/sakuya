//! A regular path that hears nothing from the peer is stalled at its second
//! probe timeout: its stream data, in flight or new, goes on the backup path
//! until a new acknowledgment on the regular path ends the stall.
//!
//! These tests run the client against the real server of the claim-cap
//! fixture with a path one of its own: the network between them drops
//! what the test cuts, and the packets that were delivered are the ones
//! the server received.

use super::{wire::Wire, *};
use core::time::Duration;

/// The ID of the first stream the client opens.
pub(super) fn first_stream() -> StreamId {
    StreamId::new(
        sakuya_wire_v1::stream_id::Initiator::Client,
        sakuya_wire_v1::stream_id::Directionality::Bidirectional,
        0,
    )
    .unwrap()
}

/// The ID of the second stream the client opens.
fn second_stream() -> StreamId {
    StreamId::new(
        sakuya_wire_v1::stream_id::Initiator::Client,
        sakuya_wire_v1::stream_id::Directionality::Bidirectional,
        1,
    )
    .unwrap()
}

/// The ranges of the stream data the server received, from the flights
/// after the `from`th.
fn received(wire: &Wire, from: usize, id: StreamId) -> Vec<(StreamId, Range<u64>)> {
    wire.log[from..]
        .iter()
        .filter(|flight| flight.delivered)
        .flat_map(|flight| flight.stream.clone())
        .filter(|(stream, _)| *stream == id)
        .collect()
}

/// The path one stream of `id` is carried on from the `from`th flight on, as
/// the ranges on path one and on path zero.
fn split(wire: &Wire, from: usize, id: StreamId) -> (Vec<Range<u64>>, Vec<Range<u64>>) {
    let (mut one, mut zero) = (Vec::new(), Vec::new());
    for (flight, ranges) in wire.of_stream(from, id) {
        if flight.on_path_one {
            one.extend(ranges);
        } else {
            zero.extend(ranges);
        }
    }
    (one, zero)
}

/// How long the client waits for the first probe timeout, and when each of
/// the first two probes of path one go out, given the flights from the
/// `from`th on and the instant `sent` the stream data went out:
/// `(first probe, second probe)`. The probes are the instants path one
/// sends after the data.
fn probe_instants(wire: &Wire, from: usize, sent: Duration) -> (Duration, Duration) {
    let mut instants: Vec<Duration> = wire.log[from..]
        .iter()
        .filter(|flight| flight.on_path_one && flight.at > sent)
        .map(|flight| flight.at)
        .collect();
    instants.dedup();
    assert!(instants.len() >= 2, "path one probed less than twice");
    (instants[0], instants[1])
}

/// What the tests below check, once the network cuts path one as
/// `cut_to_server` and `cut_to_client` say: the first stream's 6 000 bytes go
/// on path one alone before; the first probe timeout leaves them with path
/// one; the second moves them to path zero, and the server receives each
/// byte; and after the cut ends, a stream opened later goes on path one alone.
fn stream_moves_to_the_backup_path_and_back(cut_to_server: bool, cut_to_client: bool) {
    const LEN: usize = 6_000;
    let mut wire = Wire::with_path_zero_as_backup();
    let _first = wire.queue_stream(LEN);
    let sent = common::now() + ms(1);
    wire.cut_to_server = cut_to_server;
    wire.cut_to_client = cut_to_client;
    wire.run(300);

    let id = first_stream();
    let all = 0..LEN as u64;
    let (one, zero) = split(&wire, 0, id);
    // Before the cut, nothing went on path zero; the stream's data went on
    // path one.
    let (first, second) = probe_instants(&wire, 0, sent);
    let before_second: Vec<_> = wire
        .of_stream(0, id)
        .into_iter()
        .filter(|(flight, _)| flight.at < second)
        .collect();
    assert!(
        before_second.iter().all(|(flight, _)| flight.on_path_one),
        "stream data left path one before its second probe timeout"
    );
    assert!(!one.is_empty());
    // The first probe timeout sends the oldest data again on path one.
    assert!(
        wire.of_stream(0, id)
            .iter()
            .any(|(flight, _)| flight.on_path_one && flight.at == first),
        "the first probe timeout sent no stream data on path one"
    );
    // The second moves all of it to path zero, in the same instant.
    let moved: Vec<_> = wire
        .of_stream(0, id)
        .into_iter()
        .filter(|(flight, _)| !flight.on_path_one)
        .collect();
    assert_eq!(moved.first().map(|(flight, _)| flight.at), Some(second));
    let on_zero: Vec<_> = zero.iter().map(|range| (id, range.clone())).collect();
    assert_eq!(uncovered(id, &all, &on_zero), [], "{zero:?}");
    // The cut is the one asked for: what the client sent on path one
    // reached the server, or did not.
    assert_eq!(
        cut_to_server,
        wire.log
            .iter()
            .any(|flight| flight.on_path_one && !flight.delivered)
    );
    if !cut_to_server {
        let originals: Vec<_> = wire
            .log
            .iter()
            .filter(|flight| flight.on_path_one && flight.at < second)
            .flat_map(|flight| flight.stream.clone())
            .collect();
        assert_eq!(uncovered(id, &all, &originals), []);
    }
    // The server received every byte, whichever path brought it.
    let got = received(&wire, 0, id);
    assert_eq!(uncovered(id, &all, &got), [], "{got:?}");

    // The network recovers: the next probe on path one gets through, and
    // its acknowledgment ends the stall.
    wire.cut_to_server = false;
    wire.cut_to_client = false;
    wire.run(400);
    let from = wire.log.len();
    let _second = wire.queue_stream(3_000);
    wire.run(100);
    let (one, zero) = split(&wire, from, second_stream());
    assert_eq!(zero, [], "the second stream went on the backup path");
    let on_one: Vec<_> = one
        .iter()
        .map(|range| (second_stream(), range.clone()))
        .collect();
    assert_eq!(uncovered(second_stream(), &(0..3_000), &on_one), []);
    assert!(
        wire.of_stream(from, second_stream())
            .iter()
            .all(|(flight, _)| flight.delivered)
    );
}

// Nothing gets through on path one in either direction.
#[test]
fn a_regular_path_that_hears_nothing_gives_its_stream_data_to_the_backup_path_at_its_second_probe_timeout()
 {
    stream_moves_to_the_backup_path_and_back(true, true);
}

// The client's packets reach the server on path one, but the server's
// answers on it are lost: the client cannot tell, and moves the stream
// data to path zero just the same.
#[test]
fn a_regular_path_whose_acknowledgments_are_lost_gives_its_stream_data_to_the_backup_path_too() {
    stream_moves_to_the_backup_path_and_back(false, true);
}

/// The instants after the first flight at which the client sent anything:
/// the probe timeouts of its paths, which expire together here.
fn expiries(wire: &Wire) -> Vec<Duration> {
    let first = wire.log[0].at;
    let mut instants: Vec<Duration> = wire
        .log
        .iter()
        .map(|flight| flight.at)
        .filter(|at| *at > first)
        .collect();
    instants.dedup();
    instants
}

/// The most bytes in flight and the greatest congestion window the client's
/// recovery layers reported so far: whichever path reported them.
fn in_flight_and_window() -> (usize, usize) {
    let mut most = (0, 0);
    for recorded in common::events::recorded(Role::Client) {
        if let common::events::Recorded::Metrics {
            congestion_window,
            bytes_in_flight,
        } = recorded
        {
            most = (most.0.max(bytes_in_flight), most.1.max(congestion_window));
        }
    }
    most
}

// This pins down what the connection does today, it does not say what it
// should do: both regular paths hear nothing, in either direction. At the
// second probe timeout (and the ones after) of each, the content in flight
// is handed back and sent again, on both paths, as the strategy has every
// active link path carry once none is left that is not stalled (the third
// rank). What goes out is the content that was in flight, and not more of
// it than the paths' windows and the probes each timeout allows; the
// connection stays open. Then path one gets through again: the rest is sent
// on it, and the server receives every byte.
#[test]
fn when_both_regular_paths_hear_nothing_the_data_in_flight_is_sent_again_on_both_and_then_on_the_one_that_recovers()
 {
    const LEN: usize = 16_000;
    let mut wire = Wire::open();
    let _stream = wire.queue_stream(LEN);
    wire.cut_to_server = true;
    wire.cut_to_client = true;
    wire.cut_zero_to_server = true;
    wire.cut_zero_to_client = true;
    wire.run(900);
    let id = first_stream();
    let all = 0..LEN as u64;
    let expiries = expiries(&wire);
    assert!(expiries.len() >= 4, "{expiries:?}");
    let (first_expiry, second_expiry) = (expiries[0], expiries[1]);

    // The first flight is the content in flight; everything sent after it,
    // on either path, is a part of it.
    let at_first = wire.log[0].at;
    let originally: Vec<_> = wire
        .log
        .iter()
        .filter(|flight| flight.at == at_first)
        .collect();
    assert!(
        originally.iter().any(|flight| flight.on_path_one)
            && originally.iter().any(|flight| !flight.on_path_one),
        "the stream went on one path only"
    );
    let originals: Vec<_> = originally
        .iter()
        .flat_map(|flight| flight.stream.clone())
        .collect();
    assert_eq!(uncovered(id, &all, &originals), []);
    let sent_after: Vec<_> = wire
        .log
        .iter()
        .filter(|flight| flight.at > at_first)
        .flat_map(|flight| flight.stream.clone())
        .collect();
    assert!(!sent_after.is_empty());
    assert!(
        sent_after
            .iter()
            .all(|(stream, range)| *stream == id && range.end <= LEN as u64),
        "{sent_after:?}"
    );

    // Nothing is sent again as long as no path has timed out twice, but
    // the first timeout's probes; from the second on, both paths carry
    // stream data at each timeout.
    for expiry in &expiries[1..] {
        for on_path_one in [false, true] {
            assert!(
                wire.log.iter().any(|flight| flight.at == *expiry
                    && flight.on_path_one == on_path_one
                    && !flight.stream.is_empty()),
                "no stream data on path {} at {expiry:?}",
                u8::from(on_path_one)
            );
        }
    }
    // The first timeout of each path sends its probes; the second hands the
    // content in flight back, and more of it goes out than at the first.
    let at = |expiry: Duration| {
        wire.log
            .iter()
            .filter(|flight| flight.at == expiry && !flight.stream.is_empty())
            .count()
    };
    assert!(
        at(first_expiry) <= 4 && at(second_expiry) > at(first_expiry),
        "stream datagrams at the first timeout {}, at the second {}",
        at(first_expiry),
        at(second_expiry)
    );
    // The oldest of what path zero had in flight is sent again from the
    // second timeout on; the rest waits for room, as the windows are full.
    let zero_originals: Vec<_> = originally
        .iter()
        .filter(|flight| !flight.on_path_one)
        .flat_map(|flight| flight.stream.clone())
        .collect();
    let resent: Vec<_> = wire
        .log
        .iter()
        .filter(|flight| flight.at >= second_expiry)
        .flat_map(|flight| flight.stream.clone())
        .collect();
    for (stream, range) in &zero_originals[..2] {
        assert_eq!(uncovered(*stream, range, &resent), [], "{resent:?}");
    }

    // Nothing grows: the bytes in flight stay within the window and what
    // two probe datagrams at each timeout of each path add, and the
    // connection is open.
    let (in_flight, window) = in_flight_and_window();
    let datagram = 1_400;
    assert!(
        in_flight <= window + expiries.len() * 2 * datagram,
        "{in_flight} bytes in flight, window {window}, {} timeouts",
        expiries.len()
    );
    assert!(wire.net.client.path_statuses(PathId::ZERO).is_ok());

    // Path one gets through again; path zero stays cut. The rest of the
    // stream is sent on path one, the server receives each byte, and path
    // zero sends at its timeouts only.
    wire.cut_to_server = false;
    wire.cut_to_client = false;
    let from = wire.log.len();
    for _ in 0..4_000 {
        wire.step();
        if uncovered(id, &all, &received(&wire, 0, id)).is_empty() {
            break;
        }
    }
    assert_eq!(uncovered(id, &all, &received(&wire, 0, id)), []);
    assert!(
        wire.log[from..]
            .iter()
            .filter(|flight| flight.delivered)
            .all(|flight| flight.on_path_one),
        "path zero is cut"
    );
    let mut at_zero_timeouts: Vec<Duration> = wire.log[from..]
        .iter()
        .filter(|flight| !flight.on_path_one && !flight.stream.is_empty())
        .map(|flight| flight.at)
        .collect();
    let datagrams = at_zero_timeouts.len();
    at_zero_timeouts.dedup();
    assert!(
        datagrams <= 2 * at_zero_timeouts.len(),
        "path zero sent {datagrams} datagrams of stream data at {} instants",
        at_zero_timeouts.len()
    );
    assert!(wire.net.client.path_statuses(PathId::ZERO).is_ok());
}
