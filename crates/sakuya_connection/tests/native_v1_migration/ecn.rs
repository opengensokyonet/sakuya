use std::{ops::RangeInclusive, time::Duration};

use nitori_driver::{driver::ViewField, request::NodeRequest};
use sakuya_connection::{
    kind::LogicalPathRequest,
    share::SoleLogicalPath,
    v1::{ecn::LinkPathEcnState, recovery::LinkPathCongestionState},
};
use sakuya_link::{EcnCodepoint, EcnMarking};
use sakuya_recovery_v1::{ecn::EcnValidationOutcome, packet_number_space::PacketNumberSpaceKind};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    frame::{
        Frame,
        ack::{AckFrame, EcnCounts, codec::write_ack_frame},
    },
    packet_number::PacketNumber,
    role::Role,
};

use super::{
    admission::{path_challenge, ping},
    connection::{ObservedLinkPathRole, Peer, Sent, ServerPath, recovery_at},
};
use crate::{
    common::{self, SendOutcome, TestLinkId, advance_to, ms},
    fixtures::{link, link_to},
};

pub(super) fn response_marking(peer: &mut Peer, link: &TestLinkId) -> EcnMarking {
    peer.receive(link, &path_challenge());
    peer.sent()
        .into_iter()
        .find(|packet| {
            packet.link == *link && packet.frames.iter().any(|frame| {
            matches!(frame, Frame::PathResponse(response) if response.data() == [7; 8])
        })
        })
        .expect("the server answered the challenge")
        .marking
}

#[test]
fn the_active_link_path_marks_and_a_candidates_probes_do_not() {
    let mut peer = Peer::connected();
    common::set_links_mark_ecn(true);
    let original = peer.original.clone();
    let candidate = link();
    assert_eq!(response_marking(&mut peer, &original), EcnMarking::Ect0);
    assert_eq!(response_marking(&mut peer, &candidate), EcnMarking::NotEct);
    assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Candidate));
}

#[test]
fn a_link_that_cannot_mark_sends_not_ect() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    assert_eq!(response_marking(&mut peer, &original), EcnMarking::NotEct);
}

pub(super) fn state(peer: &mut Peer, link: &TestLinkId) -> (EcnValidationOutcome, u64) {
    peer.server
        .operate(&recovery_at(link), |view| {
            let state = ViewField::<LinkPathEcnState<Duration>>::field(&view);
            (state.outcome(), state.marked_outstanding())
        })
        .unwrap()
        .expect("the link has recovery state")
}

pub(super) fn send_marked_response(peer: &mut Peer, original: &TestLinkId) -> PacketNumber {
    common::set_links_mark_ecn(true);
    peer.receive(original, &path_challenge());
    let sent = peer.sent();
    let mut marked = sent
        .iter()
        .filter(|packet| packet.link == *original && packet.marking == EcnMarking::Ect0);
    let packet = marked.next().expect("the active path marked the response");
    assert!(
        marked.next().is_none(),
        "only the challenge response was marked"
    );
    assert!(
        packet
            .frames
            .iter()
            .any(|frame| matches!(frame, Frame::Ping(_)))
    );
    assert_eq!(
        state(peer, original),
        (EcnValidationOutcome::Unvalidated, 1)
    );
    packet.number
}

pub(super) fn acknowledge(
    peer: &mut Peer,
    link: &TestLinkId,
    number: PacketNumber,
    ect0: u8,
    ce: u8,
) {
    acknowledge_range(peer, link, number..=number, ect0, ce);
}

fn acknowledge_range(
    peer: &mut Peer,
    link: &TestLinkId,
    range: RangeInclusive<PacketNumber>,
    ect0: u8,
    ce: u8,
) {
    peer.receive(link, &ack_payload(range, ect0, ce));
}

pub(super) fn ack_payload(range: RangeInclusive<PacketNumber>, ect0: u8, ce: u8) -> Vec<u8> {
    let ack = AckFrame::from_packet_ranges(
        [range],
        VarIntField::shortest(VarInt::ZERO),
        Some(EcnCounts {
            ect0: VarIntField::shortest(VarInt::from(ect0)),
            ect1: VarIntField::shortest(VarInt::ZERO),
            ce: VarIntField::shortest(VarInt::from(ce)),
        }),
    )
    .unwrap();
    let mut payload = Vec::new();
    write_ack_frame(&mut payload, ack);
    payload
}

/// What the server sent over the link it is connected by: the largest packet
/// number, and how many packets were marked.
fn sent_marked(peer: &mut Peer) -> (PacketNumber, u8) {
    marked_among(&peer.sent())
}

pub(super) fn marked_among(sent: &[Sent]) -> (PacketNumber, u8) {
    let largest = sent.iter().map(|packet| packet.number).max();
    let marked = sent
        .iter()
        .filter(|packet| packet.marking == EcnMarking::Ect0);
    (
        largest.expect("the server sent something"),
        u8::try_from(marked.count()).unwrap(),
    )
}

// The link sends a datagram and reports that only later: the peer's ACK
// frame arrives first, and the next one repeats the packet with counts that
// have it already.
#[test]
fn an_ack_frame_before_the_link_reports_the_send_does_not_fail_the_validation() {
    for earlier in [true, false] {
        let mut peer = Peer::connected();
        let original = peer.original.clone();
        let first = send_marked_response(&mut peer, &original);
        if !earlier {
            // nothing marked is outstanding when the next one is sent
            acknowledge(&mut peer, &original, first, 1, 0);
            peer.sent();
        }
        advance_to(common::now() + ms(2));
        common::plan_sends([SendOutcome::Hold(usize::MAX)]);
        peer.receive(&original, &path_challenge());
        assert!(peer.sent().is_empty(), "the link reported nothing yet");
        let held = first.checked_add(1).unwrap();
        acknowledge_range(&mut peer, &original, first..=held, 2, 0);
        assert_eq!(
            state(&mut peer, &original),
            (EcnValidationOutcome::Capable, 0),
            "{earlier}"
        );

        common::release_held_send();
        peer.pending();
        peer.receive(&original, &path_challenge());
        let (largest, marked) = sent_marked(&mut peer);
        assert!(largest > held);
        // The batch includes the marked response already acknowledged.
        assert_eq!(
            state(&mut peer, &original),
            (EcnValidationOutcome::Capable, u64::from(marked) - 1),
            "{earlier}"
        );
        advance_to(common::now() + ms(2));
        acknowledge_range(&mut peer, &original, first..=largest, 1 + marked, 0);
        assert_eq!(
            state(&mut peer, &original),
            (EcnValidationOutcome::Capable, 0),
            "{earlier}"
        );
        // a later packet the counts leave out still fails it
        assert_eq!(response_marking(&mut peer, &original), EcnMarking::Ect0);
        let next = largest.checked_add(1).unwrap();
        advance_to(common::now() + ms(2));
        acknowledge_range(&mut peer, &original, first..=next, 1 + marked, 0);
        assert_eq!(
            state(&mut peer, &original).0,
            EcnValidationOutcome::Failed,
            "{earlier}"
        );
    }
}

#[test]
fn an_early_ack_prevents_all_marked_packets_from_counting_as_lost() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    common::set_links_mark_ecn(true);
    common::watch_next_held_batch();
    common::plan_sends([SendOutcome::Hold(usize::MAX)]);
    peer.receive(&original, &path_challenge());
    assert!(peer.sent().is_empty());
    let early = peer.held_number();
    acknowledge(&mut peer, &original, early, 1, 0);
    common::release_held_send();
    peer.pending();
    let sent = peer.sent();
    assert_eq!(marked_among(&sent), (early, 1));
    assert_eq!(
        state(&mut peer, &original),
        (EcnValidationOutcome::Unvalidated, 0)
    );

    advance_to(common::now() + ms(2));
    let lost = send_marked_response(&mut peer, &original);
    // Reach the packet threshold without acknowledging another marked packet.
    common::set_links_mark_ecn(false);
    for _ in 0..3 {
        advance_to(common::now() + ms(2));
        peer.receive(&original, &path_challenge());
    }
    let (last, marked) = sent_marked(&mut peer);
    assert_eq!(marked, 0);
    assert!(last >= lost.checked_add(3).unwrap());
    advance_to(common::now() + ms(2));
    acknowledge(&mut peer, &original, last, 1, 0);
    assert!(common::events::recorded(Role::Server).iter().any(|event| {
        matches!(event, common::events::Recorded::Lost {
            space: PacketNumberSpaceKind::ApplicationData, number, ..
        } if *number == lost.get())
    }));
    assert_eq!(
        state(&mut peer, &original),
        (EcnValidationOutcome::Unvalidated, 0)
    );
}

// The link gave the datagram up, but it had gone out.
#[test]
fn a_packet_whose_send_result_is_unknown_counts_as_sent() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let first = send_marked_response(&mut peer, &original);
    advance_to(common::now() + ms(2));
    common::plan_sends([SendOutcome::GiveUp]);
    peer.receive(&original, &path_challenge());
    assert!(peer.sent().is_empty());
    // it sends nothing for a while after a refusal
    advance_to(common::now() + ms(30));
    peer.receive(&original, &path_challenge());
    let (largest, marked) = sent_marked(&mut peer);
    assert!(largest > first.checked_add(1).unwrap());
    assert_eq!(state(&mut peer, &original).1, 1 + u64::from(marked));
    advance_to(common::now() + ms(2));
    acknowledge_range(&mut peer, &original, first..=largest, 2 + marked, 0);
    assert_eq!(
        state(&mut peer, &original),
        (EcnValidationOutcome::Capable, 0)
    );
}

/// The congestion window once the peer acknowledged a marked datagram that
/// the link had not reported accepted by then, and a later one; the link did
/// `outcome` with it. `ce` packets were reported CE, in the first of the two
/// ACK frames already. With `earlier`, an earlier marked packet is still
/// outstanding at that frame.
fn window_after_an_early_ack_frame(outcome: SendOutcome, earlier: bool, ce: u8) -> usize {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let first = send_marked_response(&mut peer, &original);
    if !earlier {
        acknowledge(&mut peer, &original, first, 1, 0);
        peer.sent();
    }
    advance_to(common::now() + ms(2));
    common::plan_sends([outcome]);
    peer.receive(&original, &path_challenge());
    assert!(peer.sent().is_empty(), "the link reported nothing yet");
    let early = first.checked_add(1).unwrap();
    acknowledge_range(&mut peer, &original, first..=early, 2 - ce, ce);

    advance_to(common::now() + ms(2));
    common::release_held_send();
    peer.pending();
    // it sends nothing for a while after a refusal
    advance_to(common::now() + ms(30));
    peer.receive(&original, &path_challenge());
    let (largest, marked) = sent_marked(&mut peer);
    assert!(largest > early);
    let accepted = matches!(outcome, SendOutcome::Hold(_));
    let total = 1 + u8::from(!accepted) + marked;
    advance_to(common::now() + ms(2));
    acknowledge_range(&mut peer, &original, first..=largest, total - ce, ce);
    assert_eq!(
        state(&mut peer, &original),
        (EcnValidationOutcome::Capable, 0)
    );
    common::events::last_recovery_metrics(Role::Server)
        .expect("the server recorded its recovery metrics")
        .congestion_window
}

#[test]
fn a_ce_mark_on_a_packet_acknowledged_before_the_link_accepts_it_is_a_congestion_event() {
    for outcome in [
        SendOutcome::Hold(usize::MAX),
        SendOutcome::HoldThenGiveUp,
        SendOutcome::GiveUp,
    ] {
        for earlier in [true, false] {
            let without = window_after_an_early_ack_frame(outcome, earlier, 0);
            let with = window_after_an_early_ack_frame(outcome, earlier, 1);
            assert!(
                with < without,
                "{outcome:?}, {earlier}: with CE: {with}, without CE: {without}"
            );
        }
    }
}

fn switch_while_marked(peer: &mut Peer, original: &TestLinkId, new: &TestLinkId) -> PacketNumber {
    let marked = send_marked_response(peer, original);
    advance_to(common::now() + ms(2));
    peer.receive(new, &ping());
    assert_eq!(peer.role(new), Some(ObservedLinkPathRole::Active));
    assert!(matches!(
        peer.role(original),
        Some(ObservedLinkPathRole::Settling(_))
    ));
    let sent = peer.sent();
    for link in [original, new] {
        let over = sent
            .iter()
            .filter(|packet| packet.link == *link)
            .collect::<Vec<_>>();
        assert!(!over.is_empty(), "the server probed the link");
        assert!(
            over.iter()
                .all(|packet| packet.marking == EcnMarking::NotEct)
        );
    }
    marked
}

#[test]
fn after_a_switch_the_new_active_link_path_holds_and_the_settling_one_marks_nothing() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let new = link();
    switch_while_marked(&mut peer, &original, &new);
}

#[test]
fn once_the_marked_packets_of_the_old_link_path_are_acknowledged_the_new_active_one_marks_again() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let new = link();
    let marked = switch_while_marked(&mut peer, &original, &new);
    advance_to(common::now() + ms(2));
    acknowledge(&mut peer, &new, marked, 1, 0);
    assert_eq!(state(&mut peer, &original).1, 0);
    peer.sent();

    // Give the active link enough received bytes for another response.
    advance_to(common::now() + ms(2));
    assert_eq!(response_marking(&mut peer, &new), EcnMarking::Ect0);
}

/// Switch after the old link path's marked packet was acknowledged. Return
/// the largest packet number sent and the number of new marks.
fn switch_and_mark(peer: &mut Peer, new: &TestLinkId) -> (PacketNumber, u8) {
    peer.sent();
    advance_to(common::now() + ms(2));
    peer.receive(new, &ping());
    assert_eq!(peer.role(new), Some(ObservedLinkPathRole::Active));
    let mut sent = peer.sent();
    advance_to(common::now() + ms(2));
    peer.receive(new, &path_challenge());
    sent.extend(peer.sent());
    let (last, count) = marked_among(&sent);
    assert!(count > 0, "the new link path marks");
    (last, count)
}

#[test]
fn impossible_counts_that_failed_a_link_path_do_not_fail_the_next_one() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let new = link();
    let marked = send_marked_response(&mut peer, &original);
    assert!(marked.get() + 1 < 200);
    advance_to(common::now() + ms(2));
    acknowledge(&mut peer, &original, marked, 1, 200);
    assert_eq!(
        state(&mut peer, &original),
        (EcnValidationOutcome::Failed, 0)
    );

    let (last, count) = switch_and_mark(&mut peer, &new);
    advance_to(common::now() + ms(2));
    acknowledge_range(&mut peer, &new, marked..=last, 1 + count, 0);
    assert_eq!(state(&mut peer, &new), (EcnValidationOutcome::Capable, 0));
}

/// The new link path's window when the CE count stays at the value the
/// peer reported before the switch.
fn window_after_switch(ect0: u8, ce: u8) -> usize {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let new = link();
    let marked = send_marked_response(&mut peer, &original);
    advance_to(common::now() + ms(2));
    if ce == 2 {
        // The network also marked a packet sent Not-ECT.
        assert!(marked.get() >= 1);
        acknowledge_range(&mut peer, &original, PacketNumber::ZERO..=marked, ect0, ce);
    } else {
        acknowledge(&mut peer, &original, marked, ect0, ce);
    }
    let outcome = if ce == 0 {
        EcnValidationOutcome::Capable
    } else {
        EcnValidationOutcome::Failed
    };
    assert_eq!(state(&mut peer, &original), (outcome, 0));

    let (last, count) = switch_and_mark(&mut peer, &new);
    advance_to(common::now() + ms(2));
    acknowledge_range(&mut peer, &new, marked..=last, ect0 + count, ce);
    assert_eq!(state(&mut peer, &new), (EcnValidationOutcome::Capable, 0));
    common::events::last_recovery_metrics(Role::Server)
        .expect("the server recorded its recovery metrics")
        .congestion_window
}

#[test]
fn ce_marks_that_failed_a_link_path_are_no_congestion_event_of_the_next_one() {
    let without_ce = window_after_switch(1, 0);
    assert_eq!(window_after_switch(0, 1), without_ce);
    assert_eq!(window_after_switch(0, 2), without_ce);
}

/// When the ACK frame arrives that acknowledges a marked packet declared lost,
/// of the link path before a switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LateAck {
    /// Before the new link path marked its first, with others newly
    /// acknowledged.
    BeforeMarking,
    /// Then, with nothing newly acknowledged.
    Alone,
    /// With the first marked packets of the new link path.
    WithNewMarks,
}

/// The congestion window of the link path switched to, after a marked packet of
/// the one before it was declared lost, then acknowledged by the frame `late`
/// says with `ce` packets reported CE.
fn window_after_a_late_mark_of_the_link_path_before(late: LateAck, ce: u8) -> usize {
    window_after_marks(late, ce, 0)
}

/// The same, with `own` packets of the new link path reported CE too.
fn window_after_marks(late: LateAck, ce: u8, own: u8) -> usize {
    window_after_late_counts(late, [1 - ce, ce], ce, own)
}

/// The same, with the late frame reporting the counts `late_counts`, of ECT(0)
/// and CE, instead of the true ones.
fn window_after_late_counts(late: LateAck, late_counts: [u8; 2], ce: u8, own: u8) -> usize {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let new = link();
    let marked = switch_while_marked(&mut peer, &original, &new);
    let mut largest = marked;
    for _ in 0..5 {
        advance_to(common::now() + ms(2));
        peer.receive(&new, &path_challenge());
        let sent = peer.sent();
        assert!(
            sent.iter()
                .all(|packet| packet.marking == EcnMarking::NotEct)
        );
        largest = sent
            .iter()
            .map(|packet| packet.number)
            .max()
            .unwrap_or(largest);
    }
    let before = PacketNumber::new(largest.get() - 1).unwrap();
    advance_to(common::now() + ms(2));
    // the first declares it lost, which lets the new link path mark
    let after = PacketNumber::new(marked.get() + 1).unwrap();
    let late_ack = ack_payload(marked..=largest, late_counts[0], late_counts[1]);
    match late {
        LateAck::BeforeMarking => {
            peer.receive_together(&new, &[&ack_payload(before..=before, 0, 0), &late_ack])
        }
        LateAck::Alone => {
            peer.receive_together(&new, &[&ack_payload(after..=largest, 0, 0), &late_ack])
        }
        LateAck::WithNewMarks => {
            peer.receive(&new, &ack_payload(after..=largest, 0, 0));
        }
    };
    assert_eq!(state(&mut peer, &original).1, 0, "it was declared lost");
    let mut sent = peer.sent();

    advance_to(common::now() + ms(2));
    peer.receive(&new, &path_challenge());
    sent.extend(peer.sent());
    let (last, count) = marked_among(&sent);
    assert!(count > 0, "the new link path marks");
    advance_to(common::now() + ms(2));
    acknowledge_range(
        &mut peer,
        &new,
        marked..=last,
        1 - ce + count - own,
        ce + own,
    );
    assert_eq!(state(&mut peer, &new), (EcnValidationOutcome::Capable, 0));
    common::events::last_recovery_metrics(Role::Server)
        .expect("the server recorded its recovery metrics")
        .congestion_window
}

#[test]
fn a_late_ce_mark_of_the_link_path_before_is_no_congestion_event_of_the_new_one() {
    for late in [
        LateAck::BeforeMarking,
        LateAck::Alone,
        LateAck::WithNewMarks,
    ] {
        assert_eq!(
            window_after_a_late_mark_of_the_link_path_before(late, 1),
            window_after_a_late_mark_of_the_link_path_before(late, 0),
            "{late:?}"
        );
    }
}

#[test]
fn a_late_mark_reported_with_impossible_counts_is_still_none_of_the_new_link_path() {
    let window = |ce| window_after_late_counts(LateAck::BeforeMarking, [0, 200], ce, 0);
    assert_eq!(window(1), window(0));
}

/// The congestion window after a marked packet sent before the recovery layer
/// moved to another port was declared lost there, then acknowledged with `ce`
/// packets reported CE.
fn window_after_a_late_mark_from_the_port_before(ce: u8) -> usize {
    let [original, new] = [4433, 4434].map(|port| link_to(([192, 0, 2, 1], port).into()));
    let mut peer = Peer::connected_from(original.clone());
    peer.sent();
    common::set_recovery_kept(true);
    let marked = send_marked_response(&mut peer, &original);
    advance_to(common::now() + ms(2));
    peer.receive(&new, &ping());
    assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
    assert!(peer.recovery(&new), "the layer moved");
    let respond = |peer: &mut Peer, times| {
        let mut sent = peer.sent();
        for _ in 0..times {
            advance_to(common::now() + ms(2));
            peer.receive(&new, &path_challenge());
            sent.extend(peer.sent());
        }
        marked_among(&sent)
    };
    let (largest, moved) = respond(&mut peer, 5);
    assert!(moved > 0, "the layer goes on marking");
    let after = PacketNumber::new(marked.get() + 1).unwrap();
    advance_to(common::now() + ms(2));
    acknowledge_range(&mut peer, &new, after..=largest, moved, 0);
    assert_eq!(state(&mut peer, &new).0, EcnValidationOutcome::Capable);

    let (last, later) = respond(&mut peer, 1);
    assert!(later > 0);
    advance_to(common::now() + ms(2));
    let total = 1 + moved + later;
    acknowledge_range(&mut peer, &new, marked..=last, total - ce, ce);
    assert_eq!(state(&mut peer, &new), (EcnValidationOutcome::Capable, 0));
    common::events::last_recovery_metrics(Role::Server)
        .expect("the server recorded its recovery metrics")
        .congestion_window
}

#[test]
fn a_late_ce_mark_from_before_the_recovery_layer_moved_is_a_congestion_event_of_it() {
    assert!(
        window_after_a_late_mark_from_the_port_before(1)
            < window_after_a_late_mark_from_the_port_before(0)
    );
}

// One mark is that of the late packet; the other can only be of its own.
#[test]
fn a_ce_mark_beyond_those_of_the_link_path_before_is_a_congestion_event_of_the_new_one() {
    assert!(
        window_after_marks(LateAck::WithNewMarks, 1, 1)
            < window_after_marks(LateAck::WithNewMarks, 1, 0)
    );
}

/// The ECN counts, ECT(0), ECT(1) and CE, of the ACK frame for a packet
/// that arrived over `link` with `ecn`.
fn counts_acknowledged(peer: &mut Peer, link: &TestLinkId, ecn: EcnCodepoint) -> Option<[u64; 3]> {
    peer.sent();
    peer.receive_marked(link, &ping(), ecn);
    // past the longest the server delays an ACK frame
    advance_to(common::now() + ms(26));
    peer.pending();
    let sent = peer.sent();
    let ack = sent
        .iter()
        .flat_map(|packet| &packet.frames)
        .rev()
        .find_map(|frame| match frame {
            Frame::Ack(ack) => Some(ack),
            _ => None,
        })
        .expect("the server acknowledged the packet");
    ack.ecn_counts()
        .map(|counts| [counts.ect0, counts.ect1, counts.ce].map(|count| count.get().get()))
}

// The packet number space, not the link path, holds the counts (RFC 9000
// §13.4.1).
#[test]
fn an_ack_keeps_the_ecn_counts_after_a_switch_to_a_link_path_without_markings() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let new = link();
    assert_eq!(
        counts_acknowledged(&mut peer, &original, EcnCodepoint::NotEct),
        None
    );
    assert_eq!(
        counts_acknowledged(&mut peer, &original, EcnCodepoint::Ect0),
        Some([1, 0, 0])
    );
    assert_eq!(
        counts_acknowledged(&mut peer, &new, EcnCodepoint::NotEct),
        Some([1, 0, 0])
    );
    assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
}

fn ecn_acknowledged(ect0: u8, ce: u8) -> (EcnValidationOutcome, usize) {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let marked = send_marked_response(&mut peer, &original);
    // Keep the independent ECN charge of a marked Initial packet. The
    // Application Data ACK must clear only its own space's charge.
    peer.server
        .operate(&recovery_at(&original), |view| {
            ViewField::<LinkPathEcnState<Duration>>::into_field(view)
                .on_accepted(PacketNumberSpaceKind::Initial, EcnMarking::Ect0);
        })
        .unwrap()
        .unwrap();
    assert_eq!(state(&mut peer, &original).1, 2);
    advance_to(common::now() + ms(2));
    acknowledge(&mut peer, &original, marked, ect0, ce);
    let (outcome, outstanding) = state(&mut peer, &original);
    assert_eq!(outstanding, 1);
    let metrics = common::events::last_recovery_metrics(Role::Server)
        .expect("the server recorded its recovery metrics");
    (outcome, metrics.congestion_window)
}

#[test]
fn counts_that_cover_the_marked_packets_an_ack_frame_acknowledges_make_the_link_path_capable() {
    assert_eq!(ecn_acknowledged(1, 0).0, EcnValidationOutcome::Capable);
}

#[test]
fn counts_short_of_the_marked_packets_an_ack_frame_acknowledges_fail_the_validation() {
    assert_eq!(ecn_acknowledged(0, 0).0, EcnValidationOutcome::Failed);
}

#[test]
fn every_marked_packet_an_ack_frame_acknowledges_reported_ce_fails_an_unvalidated_link_path() {
    assert_eq!(ecn_acknowledged(0, 1).0, EcnValidationOutcome::Failed);
}

#[test]
fn an_increase_of_the_ce_count_is_a_congestion_event_of_the_marking_link_path() {
    let without = ecn_acknowledged(1, 0);
    let with = ecn_acknowledged(1, 1);
    assert_eq!(with.0, EcnValidationOutcome::Capable);
    assert!(
        with.1 < without.1,
        "with CE: {with:?}, without CE: {without:?}"
    );
}

pub(super) fn move_recovery(peer: &mut Peer, from: &TestLinkId, to: &TestLinkId) {
    assert!(peer.recovery(from));
    assert!(!peer.recovery(to));
    let path = ServerPath::at(SoleLogicalPath);
    peer.server
        .operate(&path, |view| {
            view.requests.push(NodeRequest::new(
                path.clone(),
                LogicalPathRequest::MoveRecovery {
                    from: from.clone(),
                    to: to.clone(),
                },
            ));
        })
        .unwrap()
        .unwrap();
    assert!(!peer.recovery(from));
    assert!(peer.recovery(to));
}

#[test]
fn a_moved_recovery_layer_keeps_the_datagram_size_probe_that_awaits_its_result() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let candidate = link();
    peer.receive(&candidate, &path_challenge());
    peer.server
        .operate(&recovery_at(&original), |view| {
            let congestion = ViewField::<LinkPathCongestionState<Duration>>::into_field(view);
            congestion.on_pmtu_probe_sealed(1350);
            assert_eq!(congestion.pmtu_probe_awaited(), Some(1350));
        })
        .unwrap()
        .unwrap();

    move_recovery(&mut peer, &original, &candidate);
    peer.server
        .operate(&recovery_at(&candidate), |view| {
            let congestion = ViewField::<LinkPathCongestionState<Duration>>::field(&view);
            assert_eq!(congestion.pmtu_probe_awaited(), Some(1350));
        })
        .unwrap()
        .unwrap();
}

#[test]
fn a_moved_recovery_layer_keeps_its_ecn_state() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let candidate = link();
    let marked = send_marked_response(&mut peer, &original);
    advance_to(common::now() + ms(2));
    assert_eq!(response_marking(&mut peer, &original), EcnMarking::Ect0);
    assert_eq!(
        state(&mut peer, &original),
        (EcnValidationOutcome::Unvalidated, 2)
    );
    advance_to(common::now() + ms(2));
    acknowledge(&mut peer, &original, marked, 0, 0);
    assert_eq!(
        state(&mut peer, &original),
        (EcnValidationOutcome::Failed, 1)
    );
    peer.receive(&candidate, &path_challenge());

    move_recovery(&mut peer, &original, &candidate);
    assert_eq!(
        state(&mut peer, &candidate),
        (EcnValidationOutcome::Failed, 1)
    );
}

#[test]
fn the_marked_packets_of_a_link_path_that_ends_after_its_recovery_layer_moved_are_outstanding_no_more()
 {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let candidate = link();
    send_marked_response(&mut peer, &original);
    peer.receive(&candidate, &path_challenge());

    move_recovery(&mut peer, &original, &candidate);
    assert_eq!(
        state(&mut peer, &candidate),
        (EcnValidationOutcome::Unvalidated, 1)
    );
    common::end_link(&original);
    peer.pending();
    assert_eq!(peer.role(&original), None);
    assert_eq!(
        state(&mut peer, &candidate),
        (EcnValidationOutcome::Unvalidated, 0)
    );
}
