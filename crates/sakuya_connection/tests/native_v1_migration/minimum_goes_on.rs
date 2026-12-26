//! The validation that a link path carries 1200 bytes goes on for another
//! period while datagrams of that size are acknowledged over it.

use std::time::Duration;

use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_wire_v1::{
    frame::{Frame, connection_close::CloseErrorCode},
    packet_number::PacketNumber,
    transport_error::TransportErrorCode,
};

use super::{
    admission::path_challenge,
    connection::{ObservedLinkPathRole, Peer, Sent},
    ecn::acknowledge,
    fallback::{expanded, moves_to, run_to},
    minimum::{challenge, moved_and_validated_short, respond},
};
use crate::{
    common::{self, TestLinkId, advance_to, ms},
    fixtures::link,
};

/// The number of the packet of `sent` that challenged `link`.
fn challenged_in(sent: &[Sent], link: &TestLinkId) -> PacketNumber {
    sent.iter()
        .find(|packet| {
            packet.link == *link
                && packet
                    .frames
                    .iter()
                    .any(|frame| matches!(frame, Frame::PathChallenge(_)))
        })
        .expect("the link was challenged")
        .number
}

/// The next challenge of `link` when it is due.
fn next_challenge(peer: &mut Peer, link: &TestLinkId) -> Vec<Sent> {
    advance_to(peer.validation_times(link).0);
    peer.pending();
    let sent = peer.sent();
    assert_eq!(challenge(&sent, link).0, MIN_DATAGRAM_SIZE);
    sent
}

/// Whether `sent` closes the connection with NO_VIABLE_PATH.
fn closes(sent: &[Sent]) -> bool {
    sent.iter()
        .flat_map(|packet| &packet.frames)
        .any(|frame| match frame {
            Frame::ConnectionClose(close) => {
                assert!(
                    matches!(close.error_code(), CloseErrorCode::Transport { code, .. }
                    if code.get() == TransportErrorCode::NO_VIABLE_PATH)
                );
                true
            }
            _ => false,
        })
}

/// Lets the validation of `link` reach the instant it would give up at.
/// Returns that instant and what was sent then.
fn at_the_deadline(peer: &mut Peer, link: &TestLinkId) -> (Duration, Vec<Sent>) {
    let deadline = peer.abandon_at(link);
    advance_to(deadline);
    peer.pending();
    (deadline, peer.sent())
}

#[test]
fn a_candidate_challenge_acknowledged_before_acceptance_extends_minimum_validation() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let candidate = link();
    peer.receive(&candidate, &path_challenge());
    let short = peer.sent();
    let (size, data) = challenge(&short, &candidate);
    assert!(size < MIN_DATAGRAM_SIZE);
    // Settle the active path before waiting for a candidate-only resend.
    let mut client = super::moved_recovery::Acknowledging::default();
    client.arrived(&short);
    peer.receive(&original, &path_challenge());
    client.settle(&mut peer, &original);
    respond(&mut peer, &candidate, data);
    assert_eq!(challenge(&peer.sent(), &candidate).0, MIN_DATAGRAM_SIZE);

    let (resend, deadline) = peer.validation_times(&candidate);
    advance_to(resend - ms(1));
    peer.pending();
    peer.sent();
    advance_to(resend);
    common::watch_next_held_batch();
    common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
    peer.pending();
    assert!(peer.sent().is_empty());
    let next = peer.held_number();
    acknowledge(&mut peer, &original, next, 0, 0);
    common::release_held_send();
    peer.pending();
    let sent = peer.sent();
    assert_eq!(challenged_in(&sent, &candidate), next);
    assert_eq!(challenge(&sent, &candidate).0, MIN_DATAGRAM_SIZE);

    advance_to(deadline);
    peer.pending();
    assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Candidate));
    assert!(peer.abandon_at(&candidate) > deadline);
}

#[test]
fn a_challenge_acknowledged_without_a_response_gives_the_link_path_another_period() {
    let (mut peer, new) = moved_and_validated_short(false);
    let started = common::now();
    let period = peer.abandon_at(&new) - started;
    let sent = next_challenge(&mut peer, &new);
    acknowledge(&mut peer, &new, challenged_in(&sent, &new), 0, 0);
    peer.sent();

    let (deadline, sent) = at_the_deadline(&mut peer, &new);
    assert!(!closes(&sent));
    assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
    let (size, data) = challenge(&sent, &new);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    assert_eq!(peer.abandon_at(&new), deadline + period);

    // its response ends the validation, and nothing gives up later
    respond(&mut peer, &new, data);
    advance_to(deadline + period);
    peer.pending();
    assert!(!closes(&peer.sent()));
    assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
}

#[test]
fn a_packet_without_a_challenge_counts_too() {
    let (mut peer, new) = moved_and_validated_short(false);
    peer.receive(&new, &expanded(path_challenge()));
    let sent = peer.sent();
    let [answer] = &sent[..] else {
        panic!("the server answers the challenge in one packet");
    };
    assert_eq!((&answer.link, answer.size), (&new, MIN_DATAGRAM_SIZE));
    let challenges = |frame: &Frame<_>| matches!(frame, Frame::PathChallenge(_));
    assert!(!answer.frames.iter().any(challenges));
    acknowledge(&mut peer, &new, answer.number, 0, 0);

    let (_, sent) = at_the_deadline(&mut peer, &new);
    assert!(!closes(&sent));
    assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
}

#[test]
fn a_challenge_sent_just_before_the_deadline_is_not_followed_by_another_at_once() {
    let (mut peer, new) = moved_and_validated_short(true);
    let original = peer.original.clone();
    let deadline = peer.abandon_at(&new);
    advance_to(deadline - ms(1));
    peer.pending();
    let sent = peer.sent();
    acknowledge(&mut peer, &new, challenged_in(&sent, &new), 0, 0);
    peer.sent();

    let (_, sent) = at_the_deadline(&mut peer, &new);
    assert!(sent.is_empty());
    let (next, gives_up) = peer.validation_times(&new);
    assert!(deadline < next && next < gives_up);
    // the fallback stays as long all the same
    let Some(ObservedLinkPathRole::Settling(until)) = peer.role(&original) else {
        panic!("the fallback ended before the validation of the active link path");
    };
    assert!(until > gives_up);
    next_challenge(&mut peer, &new);
}

#[test]
fn a_response_to_a_challenge_of_the_period_before_ends_the_validation() {
    let (mut peer, new) = moved_and_validated_short(false);
    let sent = next_challenge(&mut peer, &new);
    let (_, data) = challenge(&sent, &new);
    acknowledge(&mut peer, &new, challenged_in(&sent, &new), 0, 0);
    let (_, sent) = at_the_deadline(&mut peer, &new);
    assert!(!closes(&sent));
    let deadline = peer.abandon_at(&new);

    respond(&mut peer, &new, data);
    advance_to(deadline);
    peer.pending();
    assert!(!closes(&peer.sent()));
    assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
}

#[test]
fn every_period_needs_an_acknowledgment_of_its_own() {
    let (mut peer, new) = moved_and_validated_short(false);
    for _ in 0..3 {
        let sent = next_challenge(&mut peer, &new);
        acknowledge(&mut peer, &new, challenged_in(&sent, &new), 0, 0);
        let (_, sent) = at_the_deadline(&mut peer, &new);
        assert!(!closes(&sent));
        assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
    }
    let (_, sent) = at_the_deadline(&mut peer, &new);
    assert!(closes(&sent), "nothing was acknowledged in the last period");
}

#[test]
fn a_datagram_acknowledged_that_went_over_another_link_path_does_not_count() {
    let (mut peer, new) = moved_and_validated_short(false);
    let original = peer.original.clone();
    let sent = next_challenge(&mut peer, &original);
    // the acknowledgment comes over the new link path all the same
    acknowledge(&mut peer, &new, challenged_in(&sent, &original), 0, 0);
    // the peer is no longer at the old address: nothing is left to return to
    advance_to(peer.abandon_at(&original));
    peer.pending();
    assert_eq!(peer.role(&original), None);
    peer.sent();
    let (_, sent) = at_the_deadline(&mut peer, &new);
    assert!(closes(&sent));
}

#[test]
fn the_fallback_stays_through_the_periods_and_is_returned_to_after_the_last() {
    let (mut peer, new) = moved_and_validated_short(true);
    let original = peer.original.clone();
    let sent = next_challenge(&mut peer, &new);
    acknowledge(&mut peer, &new, challenged_in(&sent, &new), 0, 0);
    let (_, sent) = at_the_deadline(&mut peer, &new);
    assert!(!closes(&sent));
    assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
    let Some(ObservedLinkPathRole::Settling(until)) = peer.role(&original) else {
        panic!("the fallback ended before the validation of the active link path");
    };
    assert!(until > peer.abandon_at(&new));

    let (_, sent) = at_the_deadline(&mut peer, &new);
    assert!(!closes(&sent));
    assert_eq!(peer.role(&original), Some(ObservedLinkPathRole::Active));
    assert_eq!(peer.role(&new), None);
}

#[test]
fn a_link_path_the_peer_left_goes_on_too_and_is_returned_to() {
    let (mut peer, second) = moved_and_validated_short(false);
    let first = peer.original.clone();
    run_to(&mut peer, common::now() + ms(500));
    let third = link();
    moves_to(&mut peer, &third);
    peer.sent();
    // only challenges go over the link path the peer left
    let sent = next_challenge(&mut peer, &second);
    acknowledge(&mut peer, &third, challenged_in(&sent, &second), 0, 0);

    let failed = peer.abandon_at(&third);
    let deadline = peer.abandon_at(&second);
    assert!(deadline < failed);
    run_to(&mut peer, deadline);
    assert_eq!(peer.role(&first), None);
    let goes_on_until = peer.abandon_at(&second);
    assert!(goes_on_until > failed);
    // it stays for the validation of the active link path, not for its own
    let Some(ObservedLinkPathRole::Settling(until)) = peer.role(&second) else {
        panic!("the link path the peer left ended before the active one's validation");
    };
    assert!(until < goes_on_until);
    run_to(&mut peer, failed);
    assert_eq!(peer.role(&third), None);
    assert_eq!(peer.role(&second), Some(ObservedLinkPathRole::Active));
}
