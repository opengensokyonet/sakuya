//! CE marks reported for packets of a link path left, once they had been
//! declared lost there: the counts of the ACK frame are not that link path's.

use sakuya_link::EcnMarking;
use sakuya_recovery_v1::ecn::EcnValidationOutcome;
use sakuya_wire_v1::{packet_number::PacketNumber, role::Role};

use super::{
    admission::{path_challenge, ping},
    connection::{ObservedLinkPathRole, Peer},
    ecn::{LateAck, ack_payload, acknowledge, marked_among, send_marked_response, state},
};
use crate::{
    common::{self, TestLinkId, advance_to, events::Recorded, ms},
    fixtures::link,
};

/// The congestion windows each ACK frame left, of the original link path and
/// of the one switched to.
fn windows() -> Vec<[usize; 2]> {
    let windows: Vec<_> = common::events::recorded(Role::Server)
        .into_iter()
        .filter_map(|event| match event {
            Recorded::Metrics {
                congestion_window, ..
            } => Some(congestion_window),
            _ => None,
        })
        .collect();
    let (pairs, rest) = windows.as_chunks::<2>();
    assert!(rest.is_empty(), "each ACK frame settles both");
    pairs.to_vec()
}

/// A server whose peer moved, after the one marked packet outstanding of the
/// original link path was declared lost and then acknowledged.
struct Late {
    peer: Peer,
    original: TestLinkId,
    /// The first marked packet, which validated the original link path.
    first: PacketNumber,
    /// The window of the original link path before the loss, after it, and
    /// after the late acknowledgment.
    windows: [usize; 3],
}

/// The frame `late` says acknowledges the packet late, with `ce` packets
/// reported CE.
fn late_mark(late: LateAck, ce: u8) -> Late {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let new = link();
    let first = send_marked_response(&mut peer, &original);
    advance_to(common::now() + ms(2));
    acknowledge(&mut peer, &original, first, 1, 0);
    peer.sent();
    advance_to(common::now() + ms(2));
    peer.receive(&original, &path_challenge());
    let (marked, count) = marked_among(&peer.sent());
    assert_eq!(count, 1);
    assert_eq!(
        state(&mut peer, &original),
        (EcnValidationOutcome::Capable, 1)
    );
    let before = common::events::last_recovery_metrics(Role::Server)
        .expect("the server recorded its recovery metrics")
        .congestion_window;

    advance_to(common::now() + ms(2));
    peer.receive(&new, &ping());
    assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
    peer.sent();
    let mut largest = marked;
    for _ in 0..5 {
        advance_to(common::now() + ms(2));
        peer.receive(&new, &path_challenge());
        let sent = peer.sent();
        assert!(
            sent.iter()
                .all(|packet| packet.marking == EcnMarking::NotEct)
        );
        largest = marked_among(&sent).0;
    }
    advance_to(common::now() + ms(2));
    common::events::reset();
    let last_but_one = PacketNumber::new(largest.get() - 1).unwrap();
    let after = PacketNumber::new(marked.get() + 1).unwrap();
    let lost_by = match late {
        LateAck::BeforeMarking => ack_payload(last_but_one..=last_but_one, 1, 0),
        LateAck::Alone | LateAck::WithNewMarks => ack_payload(after..=largest, 1, 0),
    };
    if late == LateAck::WithNewMarks {
        peer.receive(&new, &lost_by);
        let mut sent = peer.sent();
        advance_to(common::now() + ms(2));
        peer.receive(&new, &path_challenge());
        sent.extend(peer.sent());
        let (last, count) = marked_among(&sent);
        assert!(count > 0, "the new link path marks");
        advance_to(common::now() + ms(2));
        peer.receive(&new, &ack_payload(first..=last, 2 - ce + count, ce));
    } else {
        let late_ack = ack_payload(first..=largest, 2 - ce, ce);
        peer.receive_together(&new, &[&lost_by, &late_ack]);
    }
    assert!(matches!(
        peer.role(&original),
        Some(ObservedLinkPathRole::Settling(_))
    ));
    let [[lost, _], [after, _]] = windows()[..] else {
        panic!("two ACK frames came: {:?}", windows());
    };
    Late {
        peer,
        original,
        first,
        windows: [before, lost, after],
    }
}

// RFC 9002 §7.3.1: an increase of the CE count is a congestion event. The
// packets arriving after all undoes the one their loss was.
#[test]
fn a_late_ce_mark_keeps_the_window_of_the_link_path_left_reduced() {
    for late in [
        LateAck::BeforeMarking,
        LateAck::Alone,
        LateAck::WithNewMarks,
    ] {
        let [before, lost, after] = late_mark(late, 0).windows;
        assert!(lost < before, "{late:?}");
        assert_eq!(after, before, "{late:?}: the loss was undone");

        let [before, lost, after] = late_mark(late, 1).windows;
        assert!(lost < before, "{late:?}");
        assert_eq!(after, lost, "{late:?}: with a CE mark");
    }
}

// Nothing newly acknowledged: the frame does not make its counts the base of
// later ones, and the next one shows the CE mark again.
#[test]
fn a_late_ce_mark_is_not_counted_again_once_the_link_path_left_is_active_again() {
    let Late {
        mut peer,
        original,
        first,
        windows: [_, lost, _],
    } = late_mark(LateAck::Alone, 1);
    let mut sent = peer.sent();
    advance_to(common::now() + ms(2));
    peer.receive(&original, &ping());
    assert_eq!(peer.role(&original), Some(ObservedLinkPathRole::Active));
    advance_to(common::now() + ms(2));
    peer.receive(&original, &path_challenge());
    sent.extend(peer.sent());
    assert!(
        sent.iter()
            .all(|packet| packet.link == original || packet.marking == EcnMarking::NotEct)
    );
    let (last, count) = marked_among(&sent);
    assert!(count > 0, "the original link path marks again");
    advance_to(common::now() + ms(2));
    common::events::reset();
    peer.receive(&original, &ack_payload(first..=last, 1 + count, 1));
    assert_eq!(
        state(&mut peer, &original),
        (EcnValidationOutcome::Capable, 0)
    );
    let [[window, _]] = windows()[..] else {
        panic!("one ACK frame came: {:?}", windows());
    };
    assert!(window >= lost, "{window} < {lost}");
}
