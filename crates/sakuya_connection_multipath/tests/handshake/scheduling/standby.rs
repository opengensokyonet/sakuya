//! A path either endpoint marked as backup carries no stream data while
//! another path is regular and has room; it still answers what it
//! receives.

use super::*;

/// All the stream data the client queues in the tests below.
const SMALL: usize = 8_000;
const LARGE: usize = 16_000;

fn stream_id_of(packets: &[Carried]) -> StreamId {
    packets
        .iter()
        .find_map(|packet| packet.stream.first().map(|(id, _)| *id))
        .expect("the client sent stream data")
}

// Without a status on either path, both carry stream data.
#[test]
fn without_a_status_both_paths_carry_stream_data() {
    let mut links = TwoLinks::new();
    let _stream = links.queue_stream(LARGE);
    let sent = links.run_acknowledging_path_zero(50);
    assert!(bytes(&stream_on(&sent, false)) > 0, "{sent:?}");
    assert!(bytes(&stream_on(&sent, true)) > 0, "{sent:?}");
}

// This end marks path zero as backup: its stream data goes on path one,
// and the status goes to the peer. Path zero still acknowledges the peer's
// packet on path zero.
#[test]
fn a_path_this_end_marked_as_backup_carries_no_stream_data_beside_a_regular_one() {
    let mut links = TwoLinks::new();
    links
        .handle()
        .set_path_status(PathId::ZERO, PathStatus::Backup)
        .unwrap();
    let _stream = links.queue_stream(SMALL);
    let sent = links.run_acknowledging_path_zero(50);
    assert_eq!(stream_on(&sent, false), []);
    let id = stream_id_of(&sent);
    assert_eq!(extent(&stream_on(&sent, true)), [(id, 0..SMALL as u64)]);
    // The status goes out, and again if the peer's acknowledgment is late.
    let statuses: Vec<_> = sent
        .iter()
        .flat_map(|packet| packet.status.clone())
        .collect();
    assert!(!statuses.is_empty(), "{sent:?}");
    assert!(
        statuses
            .iter()
            .all(|status| *status == (PathId::ZERO, PathStatus::Backup)),
        "{sent:?}"
    );

    let from = sent_count();
    let mut payload = Vec::new();
    ping(&mut payload);
    links.deliver(next_server_packet(), &payload);
    links.run_acknowledging_path_zero(100);
    let later = carried_from(from);
    assert!(
        later
            .iter()
            .any(|packet| !packet.on_path_one && packet.path_acks.contains(&PathId::ZERO)),
        "path zero did not acknowledge the peer's packet: {later:?}"
    );
    assert_eq!(stream_on(&later, false), []);
}

// The peer marks path zero as backup: the same.
#[test]
fn a_path_the_peer_marked_as_backup_carries_no_stream_data_beside_a_regular_one() {
    let mut links = TwoLinks::new();
    let mut payload = Vec::new();
    peer_backup(&mut payload, PathId::ZERO, 0);
    links.deliver(next_server_packet(), &payload);
    assert_eq!(
        links.handle().path_statuses(PathId::ZERO).unwrap().peer,
        Some(PathStatus::Backup)
    );
    let _stream = links.queue_stream(SMALL);
    let sent = links.run_acknowledging_path_zero(50);
    assert_eq!(stream_on(&sent, false), []);
    let id = stream_id_of(&sent);
    assert_eq!(extent(&stream_on(&sent, true)), [(id, 0..SMALL as u64)]);
    assert!(
        sent.iter()
            .any(|packet| !packet.on_path_one && packet.path_acks.contains(&PathId::ZERO)),
        "path zero did not acknowledge the peer's packet: {sent:?}"
    );
}

// Every path marked as backup, by either endpoint: both carry.
#[test]
fn with_every_path_marked_as_backup_both_paths_carry_stream_data() {
    let mut links = TwoLinks::new();
    links
        .handle()
        .set_path_status(PathId::ZERO, PathStatus::Backup)
        .unwrap();
    let mut payload = Vec::new();
    peer_backup(&mut payload, ADDITIONAL_PATH, 0);
    links.deliver(next_server_packet(), &payload);
    let _stream = links.queue_stream(LARGE);
    let sent = links.run_acknowledging_path_zero(50);
    assert!(bytes(&stream_on(&sent, false)) > 0, "{sent:?}");
    assert!(bytes(&stream_on(&sent, true)) > 0, "{sent:?}");
}

/// How long the tests below let path zero send before its window is full
/// and its own acknowledgments are due: well within its probe timeout.
const BEFORE_STALLED: u64 = 20;

/// Path one is marked as backup, and a stream path zero's window cannot
/// take all of is queued: path zero sends what its window lets it, and
/// the rest waits. Nothing is acknowledged.
fn waiting_behind_a_full_window(
    mark: impl FnOnce(&mut TwoLinks),
) -> (TwoLinks, impl Sized, StreamId) {
    let mut links = TwoLinks::new();
    mark(&mut links);
    let stream = links.queue_stream(LARGE);
    let sent = links.run(BEFORE_STALLED);
    assert_eq!(stream_on(&sent, true), []);
    let on_zero = bytes(&stream_on(&sent, false));
    assert!(
        0 < on_zero && on_zero < LARGE as u64,
        "{on_zero} of {LARGE}"
    );
    let id = stream_id_of(&sent);
    (links, stream, id)
}

/// Path one is marked as backup by this end.
fn marked_by_this_end(links: &mut TwoLinks) {
    links
        .handle()
        .set_path_status(ADDITIONAL_PATH, PathStatus::Backup)
        .unwrap();
}

/// Path one is marked as backup by the peer.
fn marked_by_the_peer(links: &mut TwoLinks) {
    let mut payload = Vec::new();
    peer_backup(&mut payload, ADDITIONAL_PATH, 0);
    links.deliver(next_server_packet(), &payload);
}

// The regular path's window is full while the backup path has room: the
// data waits, as the regular path is only limited by congestion, and the
// backup path does not take it. A longer wait is the regular path's stall,
// which the stalled tests have.
#[test]
fn a_backup_path_does_not_take_over_while_the_regular_path_is_only_window_limited() {
    let (links, _stream, _) = waiting_behind_a_full_window(marked_by_this_end);
    let later = links.run(BEFORE_STALLED);
    assert_eq!(stream_on(&later, true), []);
    let (links, _stream, _) = waiting_behind_a_full_window(marked_by_the_peer);
    let later = links.run(BEFORE_STALLED);
    assert_eq!(stream_on(&later, true), []);
}

// This end marks the path available again: the waiting data goes on it in
// the next planning, with no acknowledgment and no time passed. The
// path has no frame to send, and nothing arrived on it.
#[test]
fn a_path_this_end_marks_available_again_takes_the_waiting_stream_data_at_once() {
    let (links, _stream, id) = waiting_behind_a_full_window(marked_by_this_end);
    let from = sent_count();
    links
        .handle()
        .set_path_status(ADDITIONAL_PATH, PathStatus::Available)
        .unwrap();
    links.poll();
    let after = carried_from(from);
    let taken = stream_on(&after, true);
    assert!(bytes(&taken) > 0, "{after:?}");
    assert_eq!(extent(&taken).first().map(|(stream, _)| *stream), Some(id));
}

// The peer marks the path available again, in a packet on path zero: the
// same.
#[test]
fn a_path_the_peer_marks_available_again_takes_the_waiting_stream_data_at_once() {
    let (mut links, _stream, _) = waiting_behind_a_full_window(marked_by_the_peer);
    let from = sent_count();
    let mut payload = Vec::new();
    peer_available(&mut payload, ADDITIONAL_PATH, 1);
    links.deliver(next_server_packet(), &payload);
    let after = carried_from(from);
    assert!(bytes(&stream_on(&after, true)) > 0, "{after:?}");
}

// The peer abandons the regular path: the data it had in flight, and the
// stream data queued later, go on the backup path.
#[test]
fn when_the_peer_abandons_the_regular_path_the_backup_path_carries_its_stream_data() {
    let mut links = TwoLinks::new();
    links
        .handle()
        .set_path_status(PathId::ZERO, PathStatus::Backup)
        .unwrap();
    let _first = links.queue_stream(SMALL);
    let sent = links.run_acknowledging_path_zero(100);
    assert_eq!(stream_on(&sent, false), []);
    let id = stream_id_of(&sent);
    assert_eq!(
        uncovered(id, &(0..SMALL as u64), &stream_on(&sent, true)),
        []
    );

    let from = sent_count();
    let mut payload = Vec::new();
    abandon(&mut payload);
    links.deliver(next_server_packet(), &payload);
    assert!(!links.has_send_side());
    let after = carried_from(from);
    assert_eq!(stream_on(&after, true), []);
    assert_eq!(
        uncovered(id, &(0..SMALL as u64), &stream_on(&after, false)),
        [],
        "{after:?}"
    );

    let from = sent_count();
    let _second = links.queue_stream(SMALL);
    let later = links.run_acknowledging_path_zero(50);
    assert_eq!(carried_from(from), later);
    assert_eq!(stream_on(&later, true), []);
    let fresh: Vec<_> = stream_on(&later, false)
        .into_iter()
        .filter(|(stream, _)| *stream != id)
        .collect();
    let [(second, _), ..] = fresh[..] else {
        panic!("the second stream was not sent: {later:?}")
    };
    assert_eq!(uncovered(second, &(0..SMALL as u64), &fresh), []);
}
