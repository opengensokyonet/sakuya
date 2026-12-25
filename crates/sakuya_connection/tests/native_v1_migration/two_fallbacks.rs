//! While the active link path is not validated, the connection reverts first
//! to the link path whose address was validated last (RFC 9000 §9.3.2), and
//! from there to the last one also known to carry 1200 bytes.

use std::{slice, time::Duration};

use sakuya_connection::v1::migration::SwitchTiming;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::rtt::{INITIAL_RTT, RttEstimate};
use sakuya_wire_v1::frame::Frame;

use super::{
    admission::{path_challenge, ping},
    connection::{OTHER_SERVER_IDS, ObservedLinkPathRole, Peer, Sent},
    fallback::{
        expanded, moves_on_purpose, moves_to, moves_to_a_known_address, new_connection_id,
        new_connection_id_retiring, ports, run_to,
    },
    minimum::{challenge, respond},
    port_change::challenged,
    validation_node::has_validation,
};
use crate::{
    common::{self, TestAdmission, TestLinkId, advance_to, ms},
    fixtures::link,
};

/// A link path the peer moved to and left again.
struct Left {
    link: TestLinkId,
    /// What it was last challenged with: a link path that is not the peer's
    /// first shows with the answer that it carries 1200 bytes, its address
    /// being validated already.
    data: [u8; 8],
}

/// A peer that moved over several link paths, each left before 1200 bytes
/// were known to reach it, to one that does not answer.
struct Moved {
    peer: Peer,
    first: Left,
    /// The estimate of the first link path before the peer moved.
    rtt: RttEstimate,
    through: Vec<Left>,
    active: TestLinkId,
    /// When the validation of the active link path gives up, sooner than
    /// that of any other.
    failed: Duration,
}

/// Whether the recovery layer follows the peer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Recovery {
    Moves,
    Stays,
}

fn moved(
    first: TestLinkId,
    through: &[TestLinkId],
    active: TestLinkId,
    recovery: Recovery,
) -> Moved {
    let mut moved = before_moving(first.clone(), active, recovery);
    for next in through {
        moved.passes(next);
    }
    moved.leaves();
    for link in through.iter().chain([&first]) {
        assert!(moved.failed < moved.peer.abandon_at(link));
    }
    moved
}

/// The peer is still at `first`, and `active` a candidate.
fn before_moving(first: TestLinkId, active: TestLinkId, recovery: Recovery) -> Moved {
    let mut peer = Peer::connected_from(first.clone());
    let rtt = peer.rtt(&first);
    assert_ne!(rtt, RttEstimate::initial(INITIAL_RTT));
    match recovery {
        Recovery::Moves => common::set_recovery_kept(true),
        Recovery::Stays => common::set_migration(TestAdmission::Accept, SwitchTiming::Now),
    }
    // challenged as a candidate, and so the first to give up
    peer.receive(&active, &expanded(path_challenge()));
    assert_eq!(peer.role(&active), Some(ObservedLinkPathRole::Candidate));
    let failed = peer.abandon_at(&active);
    run_to(&mut peer, common::now() + ms(200));

    Moved {
        first: Left {
            link: first,
            data: [0; 8],
        },
        through: Vec::new(),
        peer,
        rtt,
        active,
        failed,
    }
}

impl Moved {
    /// The peer moves to `link` and answers a challenge too small to show
    /// that 1200 bytes reach it.
    fn passes(&mut self, link: &TestLinkId) {
        self.note_challenges();
        let peer = &mut self.peer;
        peer.receive(link, &ping());
        assert_eq!(peer.role(link), Some(ObservedLinkPathRole::Active));
        let sent = peer.sent();
        if self.through.is_empty() {
            self.first.data = challenge(&sent, &self.first.link).1;
        }
        let (size, data) = challenge(&sent, link);
        assert!(size < MIN_DATAGRAM_SIZE);
        run_to(peer, common::now() + ms(5));
        respond(peer, link, data);
        let (size, data) = challenge(&peer.sent(), link);
        assert_eq!(size, MIN_DATAGRAM_SIZE);
        self.through.push(Left {
            link: link.clone(),
            data,
        });
        run_to(peer, common::now() + ms(100));
    }

    /// The peer moves to the link path that does not answer.
    fn leaves(&mut self) {
        moves_to(&mut self.peer, &self.active);
        assert_eq!(self.peer.abandon_at(&self.active), self.failed);
    }

    /// Takes what the link paths left were challenged with last.
    fn note_challenges(&mut self) {
        let sent = self.peer.sent();
        for left in self.through.iter_mut().chain([&mut self.first]) {
            let last = sent
                .iter()
                .filter(|packet| packet.link == left.link)
                .flat_map(|packet| &packet.frames)
                .filter_map(|frame| match frame {
                    Frame::PathChallenge(challenge) => Some(challenge.data()),
                    _ => None,
                })
                .last();
            left.data = last.unwrap_or(left.data);
        }
    }

    /// The peer answers what the link path was challenged with last.
    fn answers(&mut self, left: usize) {
        self.note_challenges();
        let left = &self.through[left];
        respond(&mut self.peer, &left.link, left.data);
    }

    fn first_answers(&mut self) {
        self.note_challenges();
        respond(&mut self.peer, &self.first.link, self.first.data);
        assert!(!has_validation(&mut self.peer, &self.first.link));
    }

    /// The active link path does not answer: the connection reverts to
    /// `link`.
    fn fails_to(&mut self, link: &TestLinkId) {
        run_to(&mut self.peer, self.failed);
        assert_eq!(self.peer.role(&self.active), None);
        self.is_active(link);
    }

    /// The link path the connection reverted to turns out not to carry 1200
    /// bytes: the connection reverts to `link`.
    fn minimum_fails_to(&mut self, failed: usize, link: &TestLinkId) {
        let failed = self.through[failed].link.clone();
        let at = self.peer.abandon_at(&failed);
        run_to(&mut self.peer, at);
        assert_eq!(self.peer.role(&failed), None);
        self.is_active(link);
    }

    fn is_active(&mut self, link: &TestLinkId) {
        assert_eq!(self.peer.role(link), Some(ObservedLinkPathRole::Active));
        assert!(self.peer.recovery(link));
    }

    fn stays_active(&mut self, link: &TestLinkId) {
        run_to(&mut self.peer, common::now() + ms(10_000));
        self.is_active(link);
    }
}

fn moved_once_through() -> Moved {
    moved(link(), &[link()], link(), Recovery::Stays)
}

fn reverts_twice(mut moved: Moved) {
    let [first, second] = [&moved.first, &moved.through[0]].map(|left| left.link.clone());
    moved.first_answers();
    let given_up = moved.peer.abandon_at(&second);
    moved.fails_to(&second);
    assert_eq!(moved.peer.abandon_at(&second), given_up);
    assert!(moved.peer.role(&first).is_some());
    moved.minimum_fails_to(0, &first);
    assert_eq!(moved.peer.rtt(&first), moved.rtt);
    moved.stays_active(&first);
}

#[test]
fn the_address_validated_last_is_reverted_to_before_the_last_that_carries_1200_bytes() {
    reverts_twice(moved_once_through());
}

#[test]
fn a_recovery_layer_that_moved_twice_moves_back_one_link_path_at_a_time() {
    let [first, second, third] = ports();
    let mut moved = moved(
        first.clone(),
        slice::from_ref(&second),
        third,
        Recovery::Moves,
    );
    assert!(!moved.peer.recovery(&first));
    assert!(!moved.peer.recovery(&second));
    moved.first_answers();
    moved.fails_to(&second);
    assert_eq!(moved.peer.rtt(&second), moved.rtt);
    assert!(!moved.peer.recovery(&first));
    moved.minimum_fails_to(0, &first);
    assert_eq!(moved.peer.rtt(&first), moved.rtt);
    moved.stays_active(&first);
}

#[test]
fn a_recovery_layer_moves_back_when_the_peer_returns_after_a_reversion() {
    let [first, second, third] = ports();
    let mut moved = moved(
        first.clone(),
        slice::from_ref(&second),
        third,
        Recovery::Moves,
    );
    moved.first_answers();
    moved.fails_to(&second);
    moved.peer.receive(&first, &ping());
    moved.is_active(&first);
    assert_eq!(moved.peer.rtt(&first), moved.rtt);
}

#[test]
fn a_link_path_reverted_to_that_carries_1200_bytes_needs_no_other() {
    let mut moved = moved_once_through();
    let [first, second] = [&moved.first, &moved.through[0]].map(|left| left.link.clone());
    moved.first_answers();
    moved.fails_to(&second);
    moved.answers(0);
    moved.stays_active(&second);
    assert_eq!(moved.peer.role(&first), None);
}

#[test]
fn the_link_path_left_first_is_still_challenged_after_a_reversion() {
    let mut moved = moved_once_through();
    let [first, second] = [&moved.first, &moved.through[0]].map(|left| left.link.clone());
    let given_up = moved.peer.abandon_at(&first);
    moved.fails_to(&second);
    assert_eq!(moved.peer.abandon_at(&first), given_up);
    run_to(&mut moved.peer, given_up);
    assert_eq!(moved.peer.role(&first), None);
    moved.is_active(&second);
    // nothing is left once this one does not carry 1200 bytes either
    let failed = moved.peer.abandon_at(&second);
    run_to(&mut moved.peer, failed);
    assert!(matches!(
        moved.peer.role(&second),
        Some(ObservedLinkPathRole::Closing(_))
    ));
}

// The last address validated is another one: this is not needed for that.
#[test]
fn the_link_path_left_first_ends_when_it_does_not_answer_before_the_active_one_fails() {
    let mut moved = moved_once_through();
    let [first, second] = [&moved.first, &moved.through[0]].map(|left| left.link.clone());
    // the peer comes back to the second and leaves it again for a new one
    moved.peer.receive(&second, &ping());
    moved.is_active(&second);
    let third = link();
    run_to(&mut moved.peer, common::now() + ms(100));
    let given_up = moved.peer.abandon_at(&first);
    moves_to(&mut moved.peer, &third);
    assert!(given_up < moved.peer.abandon_at(&third));
    run_to(&mut moved.peer, given_up);
    assert_eq!(moved.peer.role(&first), None);
    assert_eq!(moved.peer.role(&third), Some(ObservedLinkPathRole::Active));
}

#[test]
fn a_packet_over_the_link_path_left_first_switches_back_to_it_after_a_reversion() {
    let mut moved = moved_once_through();
    let [first, second] = [&moved.first, &moved.through[0]].map(|left| left.link.clone());
    moved.fails_to(&second);
    moved.peer.receive(&first, &ping());
    moved.is_active(&first);
    moved.stays_active(&first);
    assert_eq!(moved.peer.role(&second), None);
}

#[test]
fn only_the_address_validated_last_is_kept_beside_the_last_that_carries_1200_bytes() {
    let mut moved = moved(link(), &[link(), link()], link(), Recovery::Stays);
    let first = moved.first.link.clone();
    let [second, third] = [0, 1].map(|index| moved.through[index].link.clone());
    moved.first_answers();
    // it was left before the third, whose address was validated since
    moved.answers(0);
    moved.fails_to(&third);
    moved.minimum_fails_to(1, &first);
    moved.stays_active(&first);
    assert_eq!(moved.peer.role(&second), None);
}

#[test]
fn a_link_path_left_that_carries_1200_bytes_replaces_the_one_left_before_it() {
    let mut moved = before_moving(link(), link(), Recovery::Stays);
    let [second, third] = [link(), link()];
    moved.passes(&second);
    moved.passes(&third);
    moved.first_answers();
    // left last as yet, the third link path being active
    moved.answers(0);
    moved.leaves();
    moved.fails_to(&third);
    moved.minimum_fails_to(1, &second);
    moved.stays_active(&second);
    let first = moved.first.link.clone();
    assert_eq!(moved.peer.role(&first), None);
}

// It was left after the link path that is active again.
#[test]
fn a_link_path_validated_after_a_reversion_replaces_the_one_left_first() {
    let mut moved = before_moving(link(), link(), Recovery::Stays);
    let [second, third] = [link(), link()];
    moved.passes(&second);
    moved.peer.sent();
    moves_to(&mut moved.peer, &third);
    let (size, data) = challenge(&moved.peer.sent(), &third);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    moved.leaves();
    moved.fails_to(&second);
    respond(&mut moved.peer, &third, data);
    moved.minimum_fails_to(0, &third);
    moved.stays_active(&third);
}

#[test]
fn a_link_path_at_an_address_known_from_elsewhere_is_reverted_to_while_it_is_validated() {
    let mut moved = before_moving(link(), link(), Recovery::Stays);
    let first = moved.first.link.clone();
    let second = link();
    moves_to_a_known_address(&mut moved.peer, &second);
    let given_up = moved.peer.abandon_at(&second);
    moved.leaves();
    moved.fails_to(&second);
    // neither answers
    assert_eq!(moved.peer.abandon_at(&second), given_up);
    run_to(&mut moved.peer, given_up);
    assert_eq!(moved.peer.role(&second), None);
    moved.is_active(&first);
    moved.stays_active(&first);
}

#[test]
fn a_recovery_layer_kept_beside_another_address_moves_back_to_the_port_before() {
    let [first, second, _] = ports();
    let mut moved = moved(
        first.clone(),
        slice::from_ref(&second),
        link(),
        Recovery::Moves,
    );
    assert!(moved.peer.recovery(&second), "it settles with its own");
    moved.first_answers();
    moved.fails_to(&second);
    assert_eq!(moved.peer.rtt(&second), moved.rtt);
    moved.minimum_fails_to(0, &first);
    assert_eq!(moved.peer.rtt(&first), moved.rtt);
    moved.stays_active(&first);
}

#[test]
fn validations_that_give_up_together_leave_the_last_link_path_that_carries_1200_bytes() {
    let mut moved = moved_once_through();
    let [first, second] = [&moved.first, &moved.through[0]].map(|left| left.link.clone());
    moved.first_answers();
    let together = moved.peer.abandon_at(&second);
    assert!(moved.failed < together);
    advance_to(together);
    moved.peer.pending();
    assert_eq!(moved.peer.role(&moved.active), None);
    assert_eq!(moved.peer.role(&second), None);
    moved.is_active(&first);
    moved.stays_active(&first);
}

// The peer has no connection ID left for the active link path: it is
// challenged only once the peer issues another.
#[test]
fn both_link_paths_wait_for_the_active_one_to_be_challenged() {
    let mut moved = moved(link(), &[link()], link(), Recovery::Stays);
    let [first, second] = [&moved.first, &moved.through[0]].map(|left| left.link.clone());
    moved.note_challenges();
    // those not used yet
    let [probed @ .., last] = &OTHER_SERVER_IDS;
    for id in probed {
        let other = link();
        let probe = expanded(path_challenge());
        moved.peer.receive_to(&other, id, &probe);
        assert!(challenged(&moved.peer.sent(), &other));
    }
    let active = link();
    moves_on_purpose(&mut moved.peer, &active, last);
    assert!(!challenged(&moved.peer.sent(), &active));
    moved.first_answers();

    let failed = moved.peer.abandon_at(&second);
    run_to(&mut moved.peer, failed - ms(20));
    assert!(moved.peer.role(&first).is_some());
    assert!(moved.peer.role(&second).is_some());
    // the second ends once its own validation gives up
    run_to(&mut moved.peer, common::now() + ms(20_000));
    assert_eq!(moved.peer.role(&second), None);
    assert!(moved.peer.role(&first).is_some());

    moved.peer.receive(&active, &expanded(new_connection_id(7)));
    let failed = moved.peer.abandon_at(&active);
    run_to(&mut moved.peer, failed);
    moved.is_active(&first);
}

/// As [`connection_ids_retired`], after the peer sent to another connection
/// ID over the active link path: it moved there on purpose, and no other link
/// path may use the connection ID used there (RFC 9000 §9.5).
fn connection_ids_retired_after_a_purposeful_move(
    mut moved: Moved,
    sequence: u8,
    kept: bool,
) -> Moved {
    let active = moved.active.clone();
    moves_on_purpose(&mut moved.peer, &active, &OTHER_SERVER_IDS[0]);
    connection_ids_retired(moved, sequence, kept)
}

/// Once `moved` through one link path, the peer retired its connection IDs for the
/// one numbered `sequence`, and the unused one if `kept`. The active link
/// path takes one of those left, and the first the other, if any.
fn connection_ids_retired(mut moved: Moved, sequence: u8, kept: bool) -> Moved {
    moved.first_answers();
    let retired = sequence - u8::from(kept);
    let mut payload = new_connection_id_retiring(sequence, retired);
    payload.extend(path_challenge());
    let first = moved.first.link.clone();
    moved.peer.receive(&first, &expanded(payload));
    assert_eq!(
        moved.peer.role(&moved.active),
        Some(ObservedLinkPathRole::Active)
    );
    moved
}

// It could send nothing, not even the frames the peer answers with more
// connection IDs.
#[test]
fn a_link_path_left_without_a_connection_id_is_not_reverted_to_when_another_has_one() {
    let mut moved = connection_ids_retired_after_a_purposeful_move(moved_once_through(), 4, true);
    let [first, second] = [&moved.first, &moved.through[0]].map(|left| left.link.clone());
    moved.peer.sent();
    moved.fails_to(&first);
    moved.stays_active(&first);
    assert_eq!(moved.peer.role(&second), None);
    let sent = moved.peer.sent();
    assert!(sent.iter().any(|packet| packet.link == first));
    assert!(sent.iter().all(|packet| packet.link != second));
}

// The layer moved by way of the link path passed over, and from there.
#[test]
fn a_link_path_reverted_to_past_another_starts_a_recovery_layer() {
    let [first, second, third] = ports();
    let moved = moved(
        first.clone(),
        slice::from_ref(&second),
        third,
        Recovery::Moves,
    );
    let mut moved = connection_ids_retired_after_a_purposeful_move(moved, 4, true);
    assert!(!moved.peer.recovery(&first));
    moved.fails_to(&first);
    assert_eq!(moved.peer.rtt(&first), RttEstimate::initial(INITIAL_RTT));
    moved.stays_active(&first);
    assert_eq!(moved.peer.role(&second), None);
}

#[test]
fn the_address_validated_last_is_reverted_to_when_no_link_path_has_a_connection_id() {
    let mut moved = connection_ids_retired_after_a_purposeful_move(moved_once_through(), 4, false);
    let second = moved.through[0].link.clone();
    moved.peer.sent();
    moved.fails_to(&second);
    assert!(
        moved.peer.sent().iter().all(|packet| packet.link != second),
        "it has no connection ID"
    );
    moved.peer.receive(&second, &new_connection_id(5));
    assert!(moved.peer.sent().iter().any(|packet| packet.link == second));
}

// Only the peer's address changed: the link path reverted to sends with the
// connection ID of the one that failed (RFC 9000 §9.5).
#[test]
fn a_link_path_reverted_to_takes_over_the_connection_id_of_the_one_that_failed() {
    for kept in [false, true] {
        let mut moved = connection_ids_retired(moved_once_through(), 4, kept);
        let second = moved.through[0].link.clone();
        moved.fails_to(&second);
        moved.peer.sent();
        moved.peer.receive(&second, &path_challenge());
        let sent = moved.peer.sent();
        assert!(
            sent.iter().any(|packet| packet.link == second),
            "it answers"
        );
    }
}

/// The peer moves to `link`, and the switch waits for the answer to a
/// challenge too small to show that 1200 bytes reach it.
fn switches_once_answered(peer: &mut Peer, link: &TestLinkId) -> Vec<Sent> {
    peer.sent();
    peer.receive(link, &ping());
    assert_eq!(peer.role(link), Some(ObservedLinkPathRole::Candidate));
    let sent = peer.sent();
    let (size, data) = challenge(&sent, link);
    assert!(size < MIN_DATAGRAM_SIZE);
    run_to(peer, common::now() + ms(5));
    respond(peer, link, data);
    assert_eq!(peer.role(link), Some(ObservedLinkPathRole::Active));
    sent
}

#[test]
fn a_switch_that_waited_for_the_address_leaves_two_link_paths_to_revert_to() {
    let first = link();
    let mut peer = Peer::connected_from(first.clone());
    common::set_migration(TestAdmission::Accept, SwitchTiming::AfterValidation);
    // its address is validated before the peer moves to the second
    let [second, active] = [link(), link()];
    peer.sent();
    peer.receive(&active, &path_challenge());
    let (_, data) = challenge(&peer.sent(), &active);
    respond(&mut peer, &active, data);
    assert_eq!(peer.role(&active), Some(ObservedLinkPathRole::Candidate));
    let failed = peer.abandon_at(&active);
    run_to(&mut peer, common::now() + ms(100));

    let sent = switches_once_answered(&mut peer, &second);
    respond(&mut peer, &first, challenge(&sent, &first).1);
    let given_up = peer.abandon_at(&second);
    assert!(failed < given_up);
    run_to(&mut peer, common::now() + ms(100));
    moves_to(&mut peer, &active);
    assert_eq!(peer.abandon_at(&active), failed);

    run_to(&mut peer, failed);
    assert_eq!(peer.role(&active), None);
    assert_eq!(peer.role(&second), Some(ObservedLinkPathRole::Active));
    assert_eq!(peer.abandon_at(&second), given_up);
    run_to(&mut peer, given_up);
    assert_eq!(peer.role(&second), None);
    assert_eq!(peer.role(&first), Some(ObservedLinkPathRole::Active));
    run_to(&mut peer, given_up + ms(5_000));
    assert_eq!(peer.role(&first), Some(ObservedLinkPathRole::Active));
}

// Its address was validated before that of the active one, and 1200 bytes
// known to reach it after.
#[test]
fn a_link_path_left_by_a_switch_that_waited_is_reverted_to_once_it_carries_1200_bytes() {
    let first = link();
    let mut peer = Peer::connected_from(first.clone());
    common::set_migration(TestAdmission::Accept, SwitchTiming::AfterValidation);
    let [second, active] = [link(), link()];
    let sent = switches_once_answered(&mut peer, &second);
    let (size, data) = challenge(&peer.sent(), &second);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    respond(&mut peer, &first, challenge(&sent, &first).1);
    run_to(&mut peer, common::now() + ms(100));
    switches_once_answered(&mut peer, &active);
    let failed = peer.abandon_at(&active);
    respond(&mut peer, &second, data);
    assert!(!has_validation(&mut peer, &second));

    run_to(&mut peer, failed);
    assert_eq!(peer.role(&active), None);
    assert_eq!(peer.role(&second), Some(ObservedLinkPathRole::Active));
    // the first answered, and is no fallback any more: it settles
    run_to(&mut peer, failed + ms(5_000));
    assert_eq!(peer.role(&first), None);
    assert_eq!(peer.role(&second), Some(ObservedLinkPathRole::Active));
}

/// The peer moved on to a link path that does not answer, over two whose
/// validation gave up before that of this one: no link path is left to
/// revert to. The active one waits, failed, for the one the peer sends from
/// now, after the peer answered on the link path left last.
struct Waits {
    peer: Peer,
    /// Left before its address was validated, which it was after the active
    /// one had failed.
    left: TestLinkId,
    failed: TestLinkId,
    /// Where the peer is now.
    next: TestLinkId,
    /// The challenge of `next`.
    data: [u8; 8],
}

fn answers_after_the_active_one_failed() -> Waits {
    let first = link();
    let mut peer = Peer::connected_from(first.clone());
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    let [second, failed, left, next] = [link(), link(), link(), link()];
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
    moves_to(&mut peer, &left);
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
    respond(&mut peer, &left, answer);
    Waits {
        peer,
        left,
        failed,
        next,
        data,
    }
}

// RFC 9000 §9.3.2: the address validated last is reverted to, also when the
// active one failed before it was.
#[test]
fn a_link_path_validated_after_the_active_one_failed_is_reverted_to() {
    let Waits {
        mut peer,
        left,
        failed,
        next,
        ..
    } = answers_after_the_active_one_failed();
    assert_eq!(peer.role(&left), Some(ObservedLinkPathRole::Active));
    assert_eq!(peer.role(&failed), None);
    assert_eq!(peer.role(&next), Some(ObservedLinkPathRole::Candidate));

    let given_up = peer.abandon_at(&next);
    run_to(&mut peer, given_up);
    assert_eq!(peer.role(&next), None);
    assert_eq!(peer.role(&left), Some(ObservedLinkPathRole::Active));
}

#[test]
fn a_switch_still_waits_after_a_reversion_to_a_link_path_validated_late() {
    let Waits {
        mut peer,
        left,
        next,
        data,
        ..
    } = answers_after_the_active_one_failed();
    respond(&mut peer, &next, data);
    assert_eq!(peer.role(&next), Some(ObservedLinkPathRole::Active));
    assert!(matches!(
        peer.role(&left),
        Some(ObservedLinkPathRole::Settling(_))
    ));
}
