//! What the peer's abandonment of a path hands to the other path, and a
//! status of the path that was not sent before it or that arrived after it
//! or beside it (RFC 10069 §3.4, §4.3).

use super::*;
use sakuya_connection_multipath::{
    application::ReadPathStatusesError,
    paths::{PathIdStatus, PathStatuses},
};

/// What the client reads of the status of path one, as the peer set it and
/// this end did not.
fn peer_set(peer: PathStatus) -> PathStatuses {
    PathStatuses {
        local: None,
        peer: Some(peer),
    }
}

// The client no longer holds path one, so it has no status to read.
fn path_one_not_held(links: &TwoLinks) -> bool {
    matches!(
        links.handle().path_statuses(ADDITIONAL_PATH),
        Err(ReadPathStatusesError::PathNotHeld { source }) if source.path == ADDITIONAL_PATH
    )
}

/// How the client's path table has the ID of path one.
fn path_one_id_status(links: &TwoLinks) -> PathIdStatus {
    links
        .client
        .borrow_mut()
        .operate(
            &sakuya_connection::kind::Open::<ClientChoices, Parts>::at(),
            |view| {
                ViewField::<PathTableOf<ClientChoices>>::field(&view)
                    .paths()
                    .expect("multipath was negotiated")
                    .target(ADDITIONAL_PATH)
            },
        )
        .unwrap()
        .expect("the connection is open")
}

/// The status frames in the packets the client sent from its `from`th on.
fn status_sent_from(from: usize) -> Vec<(PathId, PathStatus)> {
    carried_from(from)
        .into_iter()
        .flat_map(|packet| packet.status)
        .collect()
}

// The peer abandons path one, which carried stream data path zero's full
// window left it, in a packet that also acknowledges what path zero sent.
// In the same planning, with no time passed, path zero sends every byte
// path one had in flight: the retention of path one does not hold them.
// (`settling::an_abandoned_paths_packets_are_settled_once` has that each is
// sent once.)
#[test]
fn the_data_in_flight_on_an_abandoned_path_is_sent_again_in_the_same_planning() {
    let (mut links, _stream) = TwoLinks::path_zero_full();
    let from = sent_count();
    links.drain_path_one();
    let on_one = stream_on(&carried_from(from), true);
    assert!(bytes(&on_one) > 0);
    let id = on_one[0].0;

    let mut payload = path_zero_ack(&mut links.client.borrow_mut());
    abandon(&mut payload);
    let now = common::now();
    let from = sent_count();
    links.deliver(2000, &payload);
    assert_eq!(common::now(), now);
    assert!(!links.has_send_side());
    let after = carried_from(from);
    assert_eq!(stream_on(&after, true), []);
    for (_, range) in &on_one {
        assert_eq!(
            uncovered(id, range, &stream_on(&after, false)),
            [],
            "{range:?} was not sent again at once: {after:?}"
        );
    }
}

// A status was set and not sent yet when the peer abandons the path: its
// frame is not sent, nor sent later, and the path reads no status.
#[test]
fn the_status_of_a_path_abandoned_before_it_was_sent_is_never_sent() {
    let mut links = TwoLinks::new();
    let from = sent_count();
    links
        .handle()
        .set_path_status(ADDITIONAL_PATH, PathStatus::Backup)
        .unwrap();
    let mut payload = Vec::new();
    abandon(&mut payload);
    links.deliver(3000, &payload);
    assert!(!links.has_send_side());
    assert!(path_one_not_held(&links));
    links.run(200);
    let sent = carried_from(from);
    let statuses: Vec<_> = sent
        .iter()
        .flat_map(|packet| packet.status.clone())
        .collect();
    assert_eq!(statuses, [], "{sent:?}");
}

// The peer abandons path one, and a status frame of path one comes after it,
// in a packet of its own: the frame is ignored and is no error, whether
// the path is still held for its abandonment or its ID has ended (§4.3: a
// receiver silently ignores a status for an abandoned path). What the
// client read before the abandonment goes with the path, and no status
// frame of path one is sent.
#[test]
fn a_status_frame_arriving_after_the_peer_abandoned_the_path_is_ignored() {
    let mut links = TwoLinks::new();
    let from = sent_count();
    let mut payload = Vec::new();
    peer_backup(&mut payload, ADDITIONAL_PATH, 0);
    links.deliver(next_server_packet(), &payload);
    assert_eq!(
        links.handle().path_statuses(ADDITIONAL_PATH).unwrap(),
        peer_set(PathStatus::Backup)
    );

    let mut payload = Vec::new();
    abandon(&mut payload);
    links.deliver(next_server_packet(), &payload);
    assert!(!links.has_send_side());
    assert!(path_one_not_held(&links));
    assert_eq!(path_one_id_status(&links), PathIdStatus::Held);

    // A newer status of the path, from the peer that abandoned it.
    let mut payload = Vec::new();
    peer_available(&mut payload, ADDITIONAL_PATH, 1);
    links.deliver(next_server_packet(), &payload);
    assert_client_open(&mut links.client.borrow_mut());
    assert!(path_one_not_held(&links));

    // The same once the path's ID has ended: the peer acknowledges what the
    // client sent on path zero, with the PATH_ABANDON that answers its own.
    let payload = path_zero_ack(&mut links.client.borrow_mut());
    links.deliver(next_server_packet(), &payload);
    links.run(5000);
    assert_eq!(path_one_id_status(&links), PathIdStatus::Ended);
    let mut payload = Vec::new();
    peer_backup(&mut payload, ADDITIONAL_PATH, 2);
    links.deliver(next_server_packet(), &payload);
    assert_client_open(&mut links.client.borrow_mut());
    assert!(path_one_not_held(&links));
    assert_eq!(status_sent_from(from), []);
}

// The peer's status and its abandonment of the path in one packet, in
// either order: the path reads no status afterwards, and the connection
// stays open. A status ahead of the abandonment is read and goes with the
// path; one after it is ignored.
#[test]
fn a_status_frame_and_the_abandonment_of_its_path_in_one_packet_leave_the_path_without_status() {
    type Write = fn(&mut Vec<u8>);
    let orders: [(&str, Write); 2] = [
        ("the status first", |payload| {
            peer_backup(payload, ADDITIONAL_PATH, 0);
            abandon(payload);
        }),
        ("the abandonment first", |payload| {
            abandon(payload);
            peer_backup(payload, ADDITIONAL_PATH, 0);
        }),
    ];
    for (order, write) in orders {
        let mut links = TwoLinks::new();
        let from = sent_count();
        let mut payload = Vec::new();
        write(&mut payload);
        links.deliver(next_server_packet(), &payload);
        assert_client_open(&mut links.client.borrow_mut());
        assert!(!links.has_send_side(), "{order}: path one still sends");
        assert!(path_one_not_held(&links), "{order}");
        assert_eq!(path_one_id_status(&links), PathIdStatus::Held, "{order}");
        // The client answers the abandonment, and nothing of a status of
        // path one goes out.
        links.run(200);
        assert_eq!(status_sent_from(from), [], "{order}");
        assert!(
            sent_from(from)
                .iter()
                .any(|packet| packet.abandons.is_some()),
            "{order}: the client did not answer the abandonment"
        );
    }
}
