//! The address of a link path left is validated only after that of the
//! active one failed, while a switch waits for another's (RFC 9000 §9.3.2).

use std::time::Duration;

use sakuya_connection::v1::migration::SwitchTiming;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::rtt::RttEstimate;
use sakuya_wire_v1::frame::Frame;

use super::{
    admission::{path_challenge, ping},
    availability::deadline,
    connection::{ObservedLinkPathRole, Peer},
    fallback::{expanded, moves_to, new_connection_id_retiring, run_to},
    minimum::{assert_closed_for_no_viable_path, challenge, respond, retained},
    two_fallbacks::Recovery,
    validation_node::has_validation,
};
use crate::{
    common::{self, TestAdmission, TestLinkId, advance_to, ms},
    fixtures::{link, link_to},
};

/// The peer moved on to a link path that does not answer, over two whose
/// validation gave up before that of this one: no link path is left to
/// revert to. The active one waits, failed, for the one the peer sends from
/// now.
struct Waits {
    peer: Peer,
    /// The estimate of the first link path before the peer moved.
    rtt: RttEstimate,
    /// Left before its address was validated.
    left: TestLinkId,
    /// The challenge of `left`, not answered yet.
    answer: [u8; 8],
    failed: TestLinkId,
    /// Where the peer is now.
    next: TestLinkId,
    /// The challenge of `next`.
    data: [u8; 8],
}

/// `links` are the peer's first link path, one it passes, the one that fails,
/// the one left last and the next one. `left_with` is its packet over the one
/// left last.
fn failed_active(links: [TestLinkId; 5], recovery: Recovery, left_with: Vec<u8>) -> Waits {
    let [first, second, failed, left, next] = links;
    let mut peer = Peer::connected_from(first.clone());
    let rtt = peer.rtt(&first);
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    common::set_recovery_kept(recovery == Recovery::Moves);
    peer.sent();
    peer.receive(&second, &ping());
    let (size, data) = challenge(&peer.sent(), &second);
    assert!(size < MIN_DATAGRAM_SIZE);
    run_to(&mut peer, common::now() + ms(5));
    respond(&mut peer, &second, data);
    run_to(&mut peer, common::now() + ms(100));

    // challenged as a candidate, and so before the one left next
    peer.receive(&failed, &expanded(path_challenge()));
    let failed_at = peer.abandon_at(&failed);
    run_to(&mut peer, common::now() + ms(100));
    peer.sent();
    peer.receive(&left, &left_with);
    assert_eq!(peer.role(&left), Some(ObservedLinkPathRole::Active));
    let (_, answer) = challenge(&peer.sent(), &left);
    run_to(&mut peer, common::now() + ms(100));
    moves_to(&mut peer, &failed);
    assert_eq!(peer.abandon_at(&failed), failed_at);
    for before in [&first, &second] {
        assert!(peer.abandon_at(before) < failed_at);
    }
    assert!(failed_at < peer.abandon_at(&left));

    run_to(&mut peer, common::now() + ms(100));
    common::set_migration(TestAdmission::Accept, SwitchTiming::AfterValidation);
    peer.sent();
    peer.receive(&next, &expanded(ping()));
    let (_, data) = challenge(&peer.sent(), &next);
    run_to(&mut peer, failed_at);
    for ended in [&first, &second] {
        assert_eq!(peer.role(ended), None);
    }
    assert_eq!(peer.role(&failed), Some(ObservedLinkPathRole::Active));
    assert_eq!(peer.role(&next), Some(ObservedLinkPathRole::Candidate));
    Waits {
        peer,
        rtt,
        left,
        answer,
        failed,
        next,
        data,
    }
}

fn failed_active_on_new_networks() -> Waits {
    failed_active(
        [link(), link(), link(), link(), link()],
        Recovery::Stays,
        expanded(ping()),
    )
}

impl Waits {
    /// The peer answers on the link path left last.
    fn left_answers(&mut self) {
        respond(&mut self.peer, &self.left, self.answer);
        assert_eq!(self.peer.role(&self.failed), None);
        assert_eq!(
            self.peer.role(&self.left),
            Some(ObservedLinkPathRole::Active)
        );
        assert!(self.peer.recovery(&self.left));
        assert_eq!(
            self.peer.role(&self.next),
            Some(ObservedLinkPathRole::Candidate)
        );
    }

    /// The peer moves to a link path it switches to at once, and from there
    /// back to the failed one, which is challenged anew. Where it was, and
    /// the challenge there.
    fn comes_back_to_the_failed_one(&mut self) -> (TestLinkId, [u8; 8]) {
        common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
        let through = link();
        let peer = &mut self.peer;
        peer.sent();
        moves_to(peer, &through);
        let (_, data) = challenge(&peer.sent(), &through);
        run_to(peer, common::now() + ms(5));
        moves_to(peer, &self.failed);
        assert!(has_validation(peer, &self.failed));
        (through, data)
    }
}

#[test]
fn a_packet_on_a_failed_address_never_validated_keeps_the_waiting_switch() {
    let mut waits = failed_active_on_new_networks();
    waits.peer.receive(&waits.failed, &ping());
    respond(&mut waits.peer, &waits.next, waits.data);
    assert_eq!(
        waits.peer.role(&waits.next),
        Some(ObservedLinkPathRole::Active)
    );
}

// RFC 9000 §9.3.2: the address validated last is reverted to, also when the
// active one failed before it was.
#[test]
fn a_link_path_validated_after_the_active_one_failed_is_reverted_to() {
    let mut waits = failed_active_on_new_networks();
    waits.left_answers();
    let Waits {
        mut peer,
        left,
        next,
        ..
    } = waits;
    let given_up = peer.abandon_at(&next);
    run_to(&mut peer, given_up);
    assert_eq!(peer.role(&next), None);
    assert_eq!(peer.role(&left), Some(ObservedLinkPathRole::Active));
}

#[test]
fn a_switch_still_waits_after_a_reversion_to_a_link_path_validated_late() {
    let mut waits = failed_active_on_new_networks();
    waits.left_answers();
    let Waits {
        mut peer,
        left,
        next,
        data,
        ..
    } = waits;
    respond(&mut peer, &next, data);
    assert_eq!(peer.role(&next), Some(ObservedLinkPathRole::Active));
    assert!(matches!(
        peer.role(&left),
        Some(ObservedLinkPathRole::Settling(_))
    ));
}

// Its address is validated, and 1200 bytes are not known to reach it yet:
// its own validation goes on.
#[test]
fn a_link_path_validated_late_goes_on_to_be_validated_for_1200_bytes() {
    let mut waits = failed_active(
        [link(), link(), link(), link(), link()],
        Recovery::Stays,
        ping(),
    );
    waits.peer.sent();
    waits.left_answers();
    let Waits {
        mut peer,
        left,
        next,
        ..
    } = waits;
    assert!(has_validation(&mut peer, &left));
    let (size, data) = challenge(&peer.sent(), &left);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    respond(&mut peer, &left, data);
    assert!(!has_validation(&mut peer, &left));
    run_to(&mut peer, common::now() + ms(10_000));
    assert_eq!(peer.role(&next), None);
    assert_eq!(peer.role(&left), Some(ObservedLinkPathRole::Active));
}

#[test]
fn the_recovery_layer_moves_back_to_a_link_path_validated_late() {
    let mut waits = failed_active(
        [4433, 4434, 4435, 4436, 4437].map(|port| link_to(([192, 0, 2, 1], port).into())),
        Recovery::Moves,
        expanded(ping()),
    );
    assert_eq!(waits.peer.rtt(&waits.failed), waits.rtt);
    assert!(!waits.peer.recovery(&waits.left));
    waits.left_answers();
    assert_eq!(waits.peer.rtt(&waits.left), waits.rtt);
    let data = waits.data;
    respond(&mut waits.peer, &waits.next, data);
    assert_eq!(
        waits.peer.role(&waits.next),
        Some(ObservedLinkPathRole::Active)
    );
    assert!(waits.peer.recovery(&waits.next));
}

// Active again, it is challenged anew: it has not failed.
#[test]
fn a_failed_link_path_the_peer_came_back_to_is_not_reverted_from() {
    let mut waits = failed_active_on_new_networks();
    let (through, data) = waits.comes_back_to_the_failed_one();
    respond(&mut waits.peer, &through, data);
    assert_eq!(
        waits.peer.role(&waits.failed),
        Some(ObservedLinkPathRole::Active)
    );
}

#[test]
fn the_other_failing_does_not_close_a_connection_back_on_the_failed_link_path() {
    let mut waits = failed_active_on_new_networks();
    waits.comes_back_to_the_failed_one();
    let given_up = waits.peer.abandon_at(&waits.next);
    assert!(given_up < waits.peer.abandon_at(&waits.failed));
    run_to(&mut waits.peer, given_up);
    assert_eq!(waits.peer.role(&waits.next), None);
    assert_eq!(
        waits.peer.role(&waits.failed),
        Some(ObservedLinkPathRole::Active)
    );
}

// The connection ID both used is retired, and only the active link path has
// the new one.
#[test]
fn a_link_path_validated_late_takes_over_the_connection_id_of_the_one_that_failed() {
    let mut waits = failed_active_on_new_networks();
    let retiring = expanded(new_connection_id_retiring(4, 4));
    waits.peer.receive(&waits.failed, &retiring);
    waits.left_answers();
    waits.peer.sent();
    waits.peer.receive(&waits.left, &path_challenge());
    assert!(
        waits.peer.sent().iter().any(|packet| {
            packet.link == waits.left
                && packet
                    .frames
                    .iter()
                    .any(|frame| matches!(frame, Frame::PathResponse(_)))
        }),
        "it answers"
    );
}

/// Reverted to the link path left last, whose address alone is validated, and
/// the peer now sends from one challenged after that link path was challenged
/// for 1200 bytes.
struct ShortReversion {
    peer: Peer,
    next: TestLinkId,
    /// The challenge of `next`.
    data: [u8; 8],
    /// When the validation of `next` gives up.
    given_up: Duration,
}

fn short_reversion_beside_a_later_switch() -> ShortReversion {
    let mut waits = failed_active(
        [link(), link(), link(), link(), link()],
        Recovery::Stays,
        ping(),
    );
    waits.peer.sent();
    waits.left_answers();
    let Waits {
        mut peer,
        left,
        next: earlier,
        ..
    } = waits;
    let minimum = peer.abandon_at(&left);
    // the link path the peer sent from as the active one failed gives up
    // before the challenge for 1200 bytes does
    let earlier_given_up = peer.abandon_at(&earlier);
    assert!(earlier_given_up < minimum);
    run_to(&mut peer, earlier_given_up);
    assert_eq!(peer.role(&earlier), None);

    let next = link();
    peer.sent();
    peer.receive(&next, &expanded(ping()));
    assert_eq!(peer.role(&next), Some(ObservedLinkPathRole::Candidate));
    let (_, data) = challenge(&peer.sent(), &next);
    let given_up = peer.abandon_at(&next);
    assert!(minimum < given_up);

    run_to(&mut peer, minimum);
    assert_eq!(peer.role(&left), None);
    assert_eq!(peer.role(&next), Some(ObservedLinkPathRole::Candidate));
    assert_eq!(deadline(&mut peer), Some(given_up));
    ShortReversion {
        peer,
        next,
        data,
        given_up,
    }
}

#[test]
fn a_link_path_validated_late_that_cannot_carry_1200_bytes_waits_for_the_next() {
    let ShortReversion {
        mut peer,
        next,
        data,
        given_up,
    } = short_reversion_beside_a_later_switch();
    respond(&mut peer, &next, data);
    assert_eq!(peer.role(&next), Some(ObservedLinkPathRole::Active));
    assert_eq!(deadline(&mut peer), None);
    run_to(&mut peer, given_up + ms(5_000));
    assert_eq!(peer.role(&next), Some(ObservedLinkPathRole::Active));
}

#[test]
fn the_connection_closes_once_the_link_path_waited_for_gives_up() {
    let ShortReversion {
        mut peer, given_up, ..
    } = short_reversion_beside_a_later_switch();
    let retained = retained(&mut peer);
    run_to(&mut peer, given_up - ms(1));
    assert!(retained().is_none());
    advance_to(given_up);
    assert!(peer.poll().is_ready());
    assert_closed_for_no_viable_path(retained());
}
