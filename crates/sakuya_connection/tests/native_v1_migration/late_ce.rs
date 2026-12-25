//! CE marks reported for packets of a link path left, once they had been
//! declared lost there: the counts of the ACK frame are not that link path's.

use std::time::Duration;

use sakuya_link::EcnMarking;
use sakuya_recovery_v1::ecn::EcnValidationOutcome;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    frame::ack::{AckFrame, codec::write_ack_frame},
    packet_number::PacketNumber,
    role::Role,
};

use super::{
    admission::{path_challenge, ping},
    connection::{ObservedLinkPathRole, Peer},
    ecn::{LateAck, ack_payload, acknowledge, marked_among, send_marked_response, state},
    fallback::run_to,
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

/// A server whose peer moved, after the marked packets outstanding of the
/// original link path were declared lost.
struct Lost {
    peer: Peer,
    original: TestLinkId,
    new: TestLinkId,
    /// The first marked packet, the only one acknowledged of the original
    /// link path.
    first: PacketNumber,
    /// Those declared lost.
    marked: Vec<PacketNumber>,
    /// The window of the original link path before the loss and after it.
    before: usize,
    window: usize,
}

/// The original link path is `outcome` once its first marked packet is
/// acknowledged, and sends two more or probes, `apart`, that are not.
fn declared_lost(outcome: EcnValidationOutcome, apart: Duration) -> Lost {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let new = link();
    let first = send_marked_response(&mut peer, &original);
    let validated = outcome == EcnValidationOutcome::Capable;
    if validated {
        advance_to(common::now() + ms(2));
        acknowledge(&mut peer, &original, first, 1, 0);
        peer.sent();
    }
    let mut sent = Vec::new();
    for _ in 0..2 {
        run_to(&mut peer, common::now() + apart);
        peer.receive(&original, &path_challenge());
        sent.extend(peer.sent());
    }
    if !validated {
        let without_counts = AckFrame::from_packet_ranges(
            [first..=first],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap();
        let mut payload = Vec::new();
        write_ack_frame(&mut payload, without_counts);
        peer.receive(&original, &payload);
    }
    assert_eq!(state(&mut peer, &original).0, outcome);
    let marked: Vec<_> = sent
        .iter()
        .filter(|packet| packet.marking == EcnMarking::Ect0)
        .map(|packet| packet.number)
        .collect();
    let before = common::events::last_recovery_metrics(Role::Server)
        .expect("the server recorded its recovery metrics")
        .congestion_window;

    advance_to(common::now() + ms(2));
    peer.receive(&new, &ping());
    assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
    peer.sent();
    let mut largest = first;
    for _ in 0..5 {
        advance_to(common::now() + ms(2));
        peer.receive(&new, &path_challenge());
        largest = marked_among(&peer.sent()).0;
    }
    advance_to(common::now() + ms(2));
    common::events::reset();
    let after = marked.last().unwrap().checked_add(1).unwrap();
    peer.receive(&new, &ack_payload(after..=largest, 1, 0));
    assert_eq!(state(&mut peer, &original).1, 0, "all are declared lost");
    let [[window, _]] = windows()[..] else {
        panic!("one ACK frame came: {:?}", windows());
    };
    Lost {
        peer,
        original,
        new,
        first,
        marked,
        before,
        window,
    }
}

impl Lost {
    /// An ACK frame over `link` for every packet from the first marked one
    /// to `last`, with `ce` of the `marked` marked ones reported CE. The
    /// window of the original link path after it.
    fn acknowledged(&mut self, link: &TestLinkId, last: PacketNumber, marked: u8, ce: u8) -> usize {
        advance_to(common::now() + ms(2));
        common::events::reset();
        self.peer
            .receive(link, &ack_payload(self.first..=last, marked - ce, ce));
        let [[window, _]] = windows()[..] else {
            panic!("one ACK frame came: {:?}", windows());
        };
        window
    }

    /// The packets declared lost arrived after all, all in one frame.
    fn all_acknowledged(&mut self, ce: u8) -> usize {
        let new = self.new.clone();
        let last = *self.marked.last().unwrap();
        let marked = u8::try_from(1 + self.marked.len()).unwrap();
        self.acknowledged(&new, last, marked, ce)
    }
}

// The second frame shows the mark of the first again, on a packet that met
// none: it stands for one packet still, and the next mark is one more.
#[test]
fn a_ce_mark_two_late_frames_show_hides_no_later_one() {
    let mut lost = declared_lost(EcnValidationOutcome::Capable, ms(2));
    let (original, new) = (lost.original.clone(), lost.new.clone());
    let [marked, last] = lost.marked[..] else {
        panic!("two marked packets are lost: {:?}", lost.marked);
    };
    assert!(lost.window < lost.before);
    assert_eq!(lost.acknowledged(&new, marked, 2, 1), lost.window);
    // the others of the loss arrive without a mark, and undo nothing
    assert_eq!(lost.acknowledged(&new, last, 3, 1), lost.window);

    let mut sent = lost.peer.sent();
    advance_to(common::now() + ms(2));
    lost.peer.receive(&original, &ping());
    assert_eq!(
        lost.peer.role(&original),
        Some(ObservedLinkPathRole::Active)
    );
    advance_to(common::now() + ms(2));
    lost.peer.receive(&original, &path_challenge());
    sent.extend(lost.peer.sent());
    let (last, count) = marked_among(&sent);
    assert!(count > 0, "the original link path marks again");
    let window = lost.acknowledged(&original, last, 3 + count, 2);
    assert!(window < lost.window, "{window} >= {}", lost.window);
}

// RFC 9002 §7.1: CE marks are looked at only while the validation holds.
#[test]
fn a_late_ce_mark_does_not_count_for_a_link_path_that_failed_the_validation() {
    let mut lost = declared_lost(EcnValidationOutcome::Failed, ms(2));
    assert!(lost.window < lost.before);
    assert_eq!(lost.all_acknowledged(1), lost.before);
}

#[test]
fn a_late_ce_mark_keeps_the_window_that_persistent_congestion_left() {
    let mut lost = declared_lost(EcnValidationOutcome::Capable, ms(1_000));
    assert_eq!(lost.window, 2 * 1200, "persistent congestion");
    assert_eq!(lost.all_acknowledged(1), lost.window);

    let mut lost = declared_lost(EcnValidationOutcome::Capable, ms(1_000));
    assert_eq!(lost.all_acknowledged(0), lost.before);
}
