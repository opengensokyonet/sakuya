//! The link path validated last stays to revert to while the active one is not
//! validated, whatever its own challenge comes to (RFC 9000 §9.3.2).

use std::time::Duration;

use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::{
    kind::LinkEntry,
    v1::{amplification::AddressValidation, link::LinkFacts, migration::SwitchTiming},
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_test_support::connection_driver::ServerChoices;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    connection_id::{NonEmptyCid, StatelessResetToken},
    frame::new_connection_id::{NewConnectionIdFrame, codec::write_new_connection_id_frame},
};

use super::{
    admission::{path_challenge, ping},
    connection::{OTHER_SERVER_IDS, ObservedLinkPathRole, Parts, Peer, ServerRoot},
    minimum::{challenge, moved_and_validated_short, respond},
    port_change::challenged,
    validation_node::has_validation,
};
use crate::{
    common::{self, TestAdmission, TestLinkId, advance_to, ms},
    fixtures::{link, link_to},
};

/// `payload` in a datagram large enough that the anti-amplification limit
/// lets full ones be sent back.
pub(super) fn expanded(mut payload: Vec<u8>) -> Vec<u8> {
    payload.resize(MIN_DATAGRAM_SIZE, 0);
    payload
}

/// Let the time come to `at`, no timer much later than it is set for.
pub(super) fn run_to(peer: &mut Peer, at: Duration) {
    while common::now() < at {
        advance_to((common::now() + ms(20)).min(at));
        peer.pending();
    }
}

fn is_settling(peer: &mut Peer, link: &TestLinkId) -> bool {
    matches!(peer.role(link), Some(ObservedLinkPathRole::Settling(_)))
}

/// The peer's packets come from `link`, which becomes the active link path.
pub(super) fn moves_to(peer: &mut Peer, link: &TestLinkId) {
    peer.receive(link, &expanded(ping()));
    assert_eq!(peer.role(link), Some(ObservedLinkPathRole::Active));
}

/// As [`moves_to`], with a packet to `destination`, another connection ID of
/// the server's than the peer sent to on the link path it leaves. The server
/// needs one of the peer's that it has not used.
pub(super) fn moves_on_purpose(peer: &mut Peer, link: &TestLinkId, destination: &[u8; 8]) {
    peer.receive_to(link, destination, &expanded(ping()));
    assert_eq!(peer.role(link), Some(ObservedLinkPathRole::Active));
}

/// The peer moved away twice, the second time to the link path returned,
/// and answers no challenge: the one of its first link path, the fallback,
/// gave up, that of the active one did not yet.
fn fallback_unanswered_first(
    first: TestLinkId,
    others: [TestLinkId; 2],
) -> (Peer, TestLinkId, TestLinkId) {
    let mut peer = Peer::connected_from(first.clone());
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    let [second, third] = others;
    moves_to(&mut peer, &second);
    let given_up = peer.abandon_at(&first);
    run_to(&mut peer, common::now() + ms(500));
    moves_to(&mut peer, &third);
    assert!(given_up < peer.abandon_at(&third));
    run_to(&mut peer, given_up);
    assert!(!has_validation(&mut peer, &first));
    assert!(
        peer.role(&first).is_some(),
        "the active link path has nothing else to revert to"
    );
    (peer, first, third)
}

fn reverts_after_the_active_one_fails(mut peer: Peer, first: &TestLinkId, active: &TestLinkId) {
    let failed = peer.abandon_at(active);
    run_to(&mut peer, failed);
    assert_eq!(peer.role(active), None);
    assert_eq!(peer.role(first), Some(ObservedLinkPathRole::Active));
    run_to(&mut peer, failed + ms(5_000));
    assert_eq!(peer.role(first), Some(ObservedLinkPathRole::Active));
}

#[test]
fn a_settling_fallback_whose_challenge_gave_up_is_still_reverted_to() {
    let (peer, first, active) = fallback_unanswered_first(link(), [link(), link()]);
    reverts_after_the_active_one_fails(peer, &first, &active);
}

pub(super) fn ports() -> [TestLinkId; 3] {
    [4433, 4434, 4435].map(|port| link_to(([192, 0, 2, 1], port).into()))
}

// Its recovery layer moved to the new port: it is a candidate.
#[test]
fn a_candidate_fallback_whose_challenge_gave_up_is_still_reverted_to() {
    let [first, second, third] = ports();
    let mut peer = Peer::connected_from(first.clone());
    common::set_recovery_kept(true);
    moves_to(&mut peer, &second);
    let given_up = peer.abandon_at(&first);
    run_to(&mut peer, common::now() + ms(500));
    moves_to(&mut peer, &third);
    run_to(&mut peer, given_up);
    assert_eq!(peer.role(&first), Some(ObservedLinkPathRole::Candidate));
    reverts_after_the_active_one_fails(peer, &first, &third);
}

fn both_challenges_give_up_together(first: TestLinkId, second: TestLinkId, kept: bool) {
    let mut peer = Peer::connected_from(first.clone());
    if kept {
        common::set_recovery_kept(true);
    } else {
        common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    }
    moves_to(&mut peer, &second);
    let given_up = peer.abandon_at(&first).max(peer.abandon_at(&second));
    advance_to(given_up);
    peer.pending();
    assert_eq!(peer.role(&second), None);
    assert_eq!(peer.role(&first), Some(ObservedLinkPathRole::Active));
    assert!(peer.recovery(&first));
    run_to(&mut peer, given_up + ms(5_000));
}

#[test]
fn a_fallback_whose_challenge_gives_up_with_that_of_the_active_link_path_is_reverted_to() {
    both_challenges_give_up_together(link(), link(), false);
}

#[test]
fn a_fallback_whose_recovery_layer_moved_gets_it_back_when_both_challenges_give_up() {
    let [first, second, _] = ports();
    both_challenges_give_up_together(first, second, true);
}

// Nothing reverts to it any more, and it is not usable itself.
#[test]
fn a_fallback_whose_challenge_gave_up_ends_once_the_active_link_path_is_validated() {
    let [first, second, third] = ports();
    let mut peer = Peer::connected_from(first.clone());
    common::set_recovery_kept(true);
    moves_to(&mut peer, &second);
    let given_up = peer.abandon_at(&first);
    run_to(&mut peer, common::now() + ms(500));
    peer.sent();
    moves_to(&mut peer, &third);
    let (_, data) = challenge(&peer.sent(), &third);
    run_to(&mut peer, given_up);
    assert_eq!(peer.role(&first), Some(ObservedLinkPathRole::Candidate));
    respond(&mut peer, &third, data);
    assert_eq!(peer.role(&first), None);
    assert_eq!(peer.role(&third), Some(ObservedLinkPathRole::Active));
}

#[test]
fn a_switch_back_to_a_validated_link_path_leaves_its_challenge_unneeded() {
    let first = link();
    let mut peer = Peer::connected_from(first.clone());
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    let second = link();
    moves_to(&mut peer, &second);
    let given_up = peer.abandon_at(&first);
    run_to(&mut peer, common::now() + ms(500));

    moves_to(&mut peer, &first);
    assert!(!has_validation(&mut peer, &first));
    peer.sent();
    run_to(&mut peer, given_up + ms(5_000));
    assert_eq!(peer.role(&first), Some(ObservedLinkPathRole::Active));
    assert_eq!(peer.role(&second), None);
    assert!(!challenged(&peer.sent(), &first));
}

#[test]
fn a_fallback_reverted_to_is_not_closed_for_the_challenge_it_has_not_answered() {
    let first = link();
    let mut peer = Peer::connected_from(first.clone());
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    // the link path the peer moves to was challenged as a candidate before
    let second = link();
    peer.receive(&second, &expanded(path_challenge()));
    assert_eq!(peer.role(&second), Some(ObservedLinkPathRole::Candidate));
    let failed = peer.abandon_at(&second);
    run_to(&mut peer, common::now() + ms(500));
    moves_to(&mut peer, &second);
    let given_up = peer.abandon_at(&first);
    assert!(failed < given_up);

    run_to(&mut peer, failed);
    assert_eq!(peer.role(&second), None);
    assert_eq!(peer.role(&first), Some(ObservedLinkPathRole::Active));
    assert!(!has_validation(&mut peer, &first));
    run_to(&mut peer, given_up + ms(5_000));
    assert_eq!(peer.role(&first), Some(ObservedLinkPathRole::Active));
}

#[test]
fn the_active_link_path_the_peer_comes_back_to_before_a_switch_needs_no_challenge() {
    let first = link();
    let mut peer = Peer::connected_from(first.clone());
    common::set_migration(TestAdmission::Accept, SwitchTiming::AfterValidation);
    let second = link();
    peer.receive(&second, &expanded(ping()));
    assert_eq!(peer.role(&second), Some(ObservedLinkPathRole::Candidate));
    let given_up = peer.abandon_at(&first);

    peer.receive(&first, &ping());
    assert!(!has_validation(&mut peer, &first));
    run_to(&mut peer, given_up + ms(5_000));
    assert_eq!(peer.role(&first), Some(ObservedLinkPathRole::Active));
    assert_eq!(peer.role(&second), None);
}

// The address of the link path it comes back to is validated, but not that
// 1200 bytes reach it.
#[test]
fn a_link_path_left_for_one_not_known_to_carry_1200_bytes_is_reverted_to() {
    let (mut peer, second) = moved_and_validated_short(true);
    let first = peer.original.clone();
    let given_up = peer.abandon_at(&second);
    run_to(&mut peer, common::now() + ms(200));
    peer.receive(&first, &ping());
    assert_eq!(peer.role(&first), Some(ObservedLinkPathRole::Active));
    run_to(&mut peer, common::now() + ms(200));
    peer.receive(&second, &ping());
    assert_eq!(peer.role(&second), Some(ObservedLinkPathRole::Active));
    assert_eq!(peer.abandon_at(&second), given_up);

    run_to(&mut peer, given_up);
    assert_eq!(peer.role(&second), None);
    assert_eq!(peer.role(&first), Some(ObservedLinkPathRole::Active));
    run_to(&mut peer, given_up + ms(5_000));
}

/// The peer moved to a link path whose address is known valid from elsewhere,
/// as when another logical path uses the same link; the link path itself is
/// being validated for the first time. What it is challenged with.
fn moved_to_a_known_address() -> (Peer, TestLinkId, TestLinkId, [u8; 8]) {
    let first = link();
    let mut peer = Peer::connected_from(first.clone());
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    peer.sent();
    let second = link();
    let data = moves_to_a_known_address(&mut peer, &second);
    (peer, first, second, data)
}

/// The peer moves to `second`, whose address is known valid from elsewhere:
/// what it is challenged with.
pub(super) fn moves_to_a_known_address(peer: &mut Peer, second: &TestLinkId) -> [u8; 8] {
    peer.receive(second, &expanded(path_challenge()));
    let entry = KeyAddress::<ServerRoot, ServerRoot>::child::<LinkEntry<ServerChoices, Parts>, _>(
        second.clone(),
    );
    peer.server
        .operate(&entry, |view| {
            ViewField::<LinkFacts>::into_field(view).validation = AddressValidation::Validated;
        })
        .unwrap()
        .unwrap();
    moves_to(peer, second);
    assert!(has_validation(peer, second));
    let (size, data) = challenge(&peer.sent(), second);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    data
}

#[test]
fn the_first_validation_of_a_link_path_goes_on_after_a_switch_to_a_valid_address() {
    let (peer, first, second, _) = moved_to_a_known_address();
    reverts_after_the_active_one_fails(peer, &first, &second);
}

#[test]
fn a_link_path_left_before_its_validation_completed_does_not_replace_the_fallback() {
    let (mut peer, first, second, _) = moved_to_a_known_address();
    run_to(&mut peer, common::now() + ms(500));
    let third = link();
    moves_to(&mut peer, &third);
    assert!(peer.abandon_at(&second) < peer.abandon_at(&third));
    reverts_after_the_active_one_fails(peer, &first, &third);
}

#[test]
fn a_link_path_returned_to_before_its_validation_completed_has_the_fallback_left() {
    let (mut peer, first, second, _) = moved_to_a_known_address();
    run_to(&mut peer, common::now() + ms(200));
    moves_to(&mut peer, &link());
    run_to(&mut peer, common::now() + ms(200));
    moves_to(&mut peer, &second);
    reverts_after_the_active_one_fails(peer, &first, &second);
}

#[test]
fn a_link_path_left_before_1200_bytes_were_known_to_reach_it_does_not_replace_the_fallback() {
    let (mut peer, second) = moved_and_validated_short(true);
    let first = peer.original.clone();
    run_to(&mut peer, common::now() + ms(500));
    let third = link();
    moves_to(&mut peer, &third);
    assert!(peer.abandon_at(&second) < peer.abandon_at(&third));
    reverts_after_the_active_one_fails(peer, &first, &third);
}

/// The peer left the link path `second` and then answers its challenge: that
/// is the one validated last.
fn answered_after_it_was_left(mut peer: Peer, second: &TestLinkId, data: [u8; 8]) {
    run_to(&mut peer, common::now() + ms(100));
    let third = link();
    moves_to(&mut peer, &third);
    respond(&mut peer, second, data);
    assert!(!has_validation(&mut peer, second));
    reverts_after_the_active_one_fails(peer, second, &third);
}

#[test]
fn a_link_path_validated_after_the_peer_left_it_is_reverted_to() {
    let (peer, _, second, data) = moved_to_a_known_address();
    answered_after_it_was_left(peer, &second, data);
}

#[test]
fn a_link_path_whose_address_is_validated_after_the_peer_left_it_is_reverted_to() {
    let mut peer = Peer::connected_from(link());
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    peer.sent();
    let second = link();
    moves_to(&mut peer, &second);
    let (size, data) = challenge(&peer.sent(), &second);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    answered_after_it_was_left(peer, &second, data);
}

/// The peer's packets come from `link`, too small a one for a challenge that
/// shows 1200 bytes to reach it: what it is challenged with.
fn moves_to_short(peer: &mut Peer, link: &TestLinkId) -> [u8; 8] {
    peer.sent();
    peer.receive(link, &ping());
    assert_eq!(peer.role(link), Some(ObservedLinkPathRole::Active));
    let (size, data) = challenge(&peer.sent(), link);
    assert!(size < MIN_DATAGRAM_SIZE);
    data
}

// The fallback is dropped for not having answered; the link path left
// meanwhile is not forgotten with it.
#[test]
fn a_link_path_left_is_reverted_to_after_the_fallback_before_it_did_not_answer() {
    let (mut peer, second) = moved_and_validated_short(false);
    let first = peer.original.clone();
    run_to(&mut peer, common::now() + ms(500));
    let third = link();
    let short = moves_to_short(&mut peer, &third);
    let given_up = peer.abandon_at(&first);
    assert!(given_up < peer.abandon_at(&second));
    assert!(given_up < peer.abandon_at(&third));
    run_to(&mut peer, given_up);
    let (size, data) = challenge(&peer.sent(), &second);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    respond(&mut peer, &third, short);
    assert_eq!(peer.role(&first), None);
    respond(&mut peer, &second, data);
    assert!(!has_validation(&mut peer, &second));
    reverts_after_the_active_one_fails(peer, &second, &third);
}

#[test]
fn a_link_path_answered_from_is_reverted_to_before_a_fallback_that_did_not_answer() {
    let mut peer = Peer::with_live_initial_keys();
    peer.pending();
    let first = peer.original.clone();
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    let second = link();
    let data = moves_to_short(&mut peer, &second);
    let given_up = peer.abandon_at(&first);
    run_to(&mut peer, common::now() + ms(500));
    let third = link();
    moves_to(&mut peer, &third);
    let failed = peer.abandon_at(&third);
    assert!(given_up < failed);
    run_to(&mut peer, given_up - ms(100));
    respond(&mut peer, &second, data);
    assert!(
        has_validation(&mut peer, &second),
        "1200 bytes are not known to reach it"
    );
    assert!(failed < peer.abandon_at(&second));

    run_to(&mut peer, failed);
    assert_eq!(peer.role(&first), None);
    assert_eq!(peer.role(&third), None);
    assert_eq!(peer.role(&second), Some(ObservedLinkPathRole::Active));
}

#[test]
fn a_fallback_whose_first_validation_failed_ends() {
    let (mut peer, first, second, _) = moved_to_a_known_address();
    common::end_link(&first);
    peer.pending();
    run_to(&mut peer, common::now() + ms(500));
    let third = link();
    moves_to(&mut peer, &third);
    let failed = peer.abandon_at(&second);
    assert!(failed < peer.abandon_at(&third));
    run_to(&mut peer, failed);
    assert_eq!(peer.role(&second), None);
    assert_eq!(peer.role(&third), Some(ObservedLinkPathRole::Active));
}

// The link path was never validated itself: the peer coming back to it does
// not make up for its failure.
#[test]
fn a_link_path_whose_first_validation_failed_is_not_kept_for_the_peer_coming_back() {
    let (mut peer, first, second, _) = moved_to_a_known_address();
    common::end_link(&first);
    peer.pending();
    assert_eq!(peer.role(&first), None);
    common::set_migration(TestAdmission::Accept, SwitchTiming::AfterValidation);
    run_to(&mut peer, common::now() + ms(500));
    let third = link();
    peer.receive(&third, &expanded(ping()));
    let failed = peer.abandon_at(&second);
    let given_up = peer.abandon_at(&third);
    assert!(failed < given_up);
    run_to(&mut peer, failed);
    assert_eq!(peer.role(&second), Some(ObservedLinkPathRole::Active));
    peer.receive(&second, &ping());

    advance_to(given_up);
    assert!(peer.poll().is_ready(), "the connection closes silently");
}

/// A NEW_CONNECTION_ID frame of the peer's connection ID numbered `sequence`.
pub(super) fn new_connection_id(sequence: u8) -> Vec<u8> {
    new_connection_id_retiring(sequence, 0)
}

/// As [`new_connection_id`], retiring those numbered below `prior_to`.
pub(super) fn new_connection_id_retiring(sequence: u8, prior_to: u8) -> Vec<u8> {
    let mut payload = Vec::new();
    let frame = NewConnectionIdFrame::new(
        VarIntField::shortest(VarInt::from(sequence)),
        VarIntField::shortest(VarInt::from(prior_to)),
        NonEmptyCid::try_from([sequence; 8].as_slice()).unwrap(),
        StatelessResetToken::from([sequence; 16]),
    )
    .unwrap();
    write_new_connection_id_frame(&mut payload, frame);
    payload
}

/// The peer moved until none of its connection IDs was left: the last link
/// path, returned after the first, could not be challenged until the peer
/// issued another, long after the first was to settle.
fn active_challenged_late() -> (Peer, TestLinkId, TestLinkId) {
    let first = link();
    let mut peer = Peer::connected_from(first.clone());
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    peer.sent();
    let active = OTHER_SERVER_IDS
        .iter()
        .find_map(|destination| {
            let next = link();
            run_to(&mut peer, common::now() + ms(20));
            moves_on_purpose(&mut peer, &next, destination);
            (!challenged(&peer.sent(), &next)).then_some(next)
        })
        .expect("the connection IDs of the peer run out");
    run_to(&mut peer, common::now() + ms(10_000));
    assert!(is_settling(&mut peer, &first), "nothing else to revert to");
    assert_eq!(peer.role(&active), Some(ObservedLinkPathRole::Active));

    peer.receive(&active, &expanded(new_connection_id(7)));
    (peer, first, active)
}

#[test]
fn a_fallback_outlives_its_settling_while_the_active_link_path_waits_to_be_challenged() {
    let (mut peer, first, active) = active_challenged_late();
    assert!(challenged(&peer.sent(), &active));
    reverts_after_the_active_one_fails(peer, &first, &active);
}

#[test]
fn a_fallback_kept_past_its_settling_ends_after_the_active_link_path_is_validated() {
    let (mut peer, first, active) = active_challenged_late();
    let (size, data) = challenge(&peer.sent(), &active);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    respond(&mut peer, &active, data);
    run_to(&mut peer, common::now() + ms(5_000));
    assert_eq!(peer.role(&first), None);
    assert_eq!(peer.role(&active), Some(ObservedLinkPathRole::Active));
}
