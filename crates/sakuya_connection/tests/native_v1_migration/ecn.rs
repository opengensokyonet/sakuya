use std::time::Duration;

use nitori_driver::{driver::ViewField, request::NodeRequest, structure::KeyAddress};
use sakuya_connection::{
    kind::LogicalPathRequest,
    role::LinkPathRole,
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
    connection::{Peer, ServerPath, ServerRoot, recovery_at},
};
use crate::{
    common::{self, TestLinkId, advance_to, ms},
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
    assert_eq!(peer.role(&candidate), Some(LinkPathRole::Candidate));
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

fn send_marked_response(peer: &mut Peer, original: &TestLinkId) -> PacketNumber {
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

fn acknowledge(peer: &mut Peer, link: &TestLinkId, number: PacketNumber, ect0: u8, ce: u8) {
    let ack = AckFrame::from_packet_ranges(
        [number..=number],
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

fn switch_while_marked(peer: &mut Peer, original: &TestLinkId, new: &TestLinkId) -> PacketNumber {
    let marked = send_marked_response(peer, original);
    advance_to(common::now() + ms(2));
    peer.receive(new, &ping());
    assert_eq!(peer.role(new), Some(LinkPathRole::Active));
    assert!(matches!(
        peer.role(original),
        Some(LinkPathRole::Settling(_))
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

fn move_recovery(peer: &mut Peer, from: &TestLinkId, to: &TestLinkId) {
    assert!(peer.recovery(from));
    assert!(!peer.recovery(to));
    let path = KeyAddress::<ServerRoot, ServerRoot>::child::<ServerPath, _>(SoleLogicalPath);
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
