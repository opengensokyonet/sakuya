use std::{ops::RangeInclusive, time::Duration};

use nitori_driver::{driver::ViewField, request::NodeRequest};
use sakuya_connection::{
    kind::LogicalPathRequest,
    share::SoleLogicalPath,
    v1::{ecn::LinkPathEcnState, recovery::LinkPathCongestionState},
};
use sakuya_link::EcnMarking;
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
    connection::{ObservedLinkPathRole, Peer, ServerPath, recovery_at},
};
use crate::{
    common::{self, SendOutcome, TestLinkId, advance_to, ms},
    fixtures::link,
};

fn response_marking(peer: &mut Peer, link: &TestLinkId) -> EcnMarking {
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

fn state(peer: &mut Peer, link: &TestLinkId) -> (EcnValidationOutcome, u64) {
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
    peer.receive(link, &payload);
}

/// What the server sent over the link it is connected by: the largest packet
/// number, and how many packets were marked.
fn sent_marked(peer: &mut Peer) -> (PacketNumber, u8) {
    let sent = peer.sent();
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
        assert_eq!(
            state(&mut peer, &original),
            (EcnValidationOutcome::Capable, u64::from(marked)),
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
