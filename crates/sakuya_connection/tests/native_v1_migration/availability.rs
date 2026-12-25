//! Losing the last usable path while a candidate is being validated: the
//! default policy waits until the candidate's validation gives up.

use std::time::Duration;

use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::v1::{
    application_handles::connection::ConnectionHandleStateOf, close::LocalCloseCause,
    path_availability::driver::PathAvailabilityOf,
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_test_support::connection_driver::ServerChoices;

use super::{
    admission::{path_challenge, ping},
    connection::{ObservedLinkPathRole, Parts, Peer, ServerRoot},
    minimum::{challenge, respond},
};
use crate::{
    common::{self, TestLinkId, advance_to, ms},
    fixtures::link,
};

// The instant the server waits for a usable path until, if it waits.
pub(super) fn deadline(peer: &mut Peer) -> Option<Duration> {
    peer.server
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |view| ViewField::<PathAvailabilityOf<ServerChoices, Parts>>::field(&view).deadline(),
        )
        .unwrap()
        .expect("the connection is open")
}

// A candidate over a new link, its first challenge sent: the link and the
// data of the challenge.
fn candidate(peer: &mut Peer) -> (TestLinkId, [u8; 8]) {
    let candidate = link();
    peer.receive(&candidate, &path_challenge());
    assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Candidate));
    let (_, data) = challenge(&peer.sent(), &candidate);
    (candidate, data)
}

// The active link ends while a candidate is being validated: by default
// the server waits until the candidate gives up. Return the candidate, its
// challenge's data and the instant it gives up at.
fn link_ended_beside_a_candidate(peer: &mut Peer) -> (TestLinkId, [u8; 8], Duration) {
    let (candidate, data) = candidate(peer);
    let abandon_at = peer.abandon_at(&candidate);
    advance_to(common::now() + ms(1));
    common::end_link(&peer.original.clone());
    peer.pending();
    assert_eq!(deadline(peer), Some(abandon_at));
    (candidate, data, abandon_at)
}

#[test]
fn an_ended_link_waits_for_a_candidate_that_closes_the_connection_when_it_gives_up() {
    let mut peer = Peer::connected();
    let retained = peer
        .server
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            ViewField::<ConnectionHandleStateOf<ServerChoices, Parts>>::into_field(view)
                .retain_after_end()
        })
        .unwrap()
        .expect("the established connection exists");
    let (candidate, _, abandon_at) = link_ended_beside_a_candidate(&mut peer);
    assert_eq!(peer.role(&peer.original.clone()), None);
    advance_to(abandon_at - ms(1));
    peer.pending();
    assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Candidate));
    assert!(retained.closed().is_none());
    advance_to(abandon_at);
    assert!(peer.poll().is_ready());
    let Some(CloseReason::Local(cause)) = retained.closed() else {
        panic!(
            "the connection did not close locally: {:?}",
            retained.closed()
        );
    };
    assert!(
        matches!(*cause, LocalCloseCause::LinkEnded(())),
        "{cause:?}"
    );
}

#[test]
fn an_ended_link_waits_for_a_candidate_that_keeps_the_connection_when_validated() {
    let mut peer = Peer::connected();
    let (candidate, data, abandon_at) = link_ended_beside_a_candidate(&mut peer);
    respond(&mut peer, &candidate, data);
    // The address was validated by a short datagram: the ability to carry
    // 1200 bytes is validated next.
    let (size, data) = challenge(&peer.sent(), &candidate);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    respond(&mut peer, &candidate, data);
    // The peer moves to the validated address.
    peer.receive(&candidate, &ping());
    assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Active));
    assert_eq!(deadline(&mut peer), None);
    advance_to(abandon_at + ms(1));
    peer.pending();
    assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Active));
}

// The active link can no longer carry the minimum datagram while a
// candidate is being validated: the sending call asks the policy too, and
// by default the server waits for the candidate.
#[test]
fn a_ceiling_below_the_minimum_waits_for_a_candidate() {
    let mut peer = Peer::connected();
    let (candidate, _) = candidate(&mut peer);
    let abandon_at = peer.abandon_at(&candidate);
    let original = peer.original.clone();
    common::set_link_ceiling(&original, MIN_DATAGRAM_SIZE - 1);
    common::report_link_ceiling_changed(&original);
    peer.pending();
    assert_eq!(deadline(&mut peer), Some(abandon_at));
    assert_eq!(peer.role(&original), Some(ObservedLinkPathRole::Active));
}

// The validation of the active link path's ability to carry 1200 bytes
// gives up with no fallback while a candidate is being validated: the
// receiving call asks the policy, which by default waits for the candidate,
// and the link path that failed ends without a close.
#[test]
fn a_new_link_path_that_cannot_carry_1200_bytes_waits_for_a_candidate() {
    use sakuya_wire_v1::frame::Frame;

    let (mut peer, new) = super::minimum::moved_and_validated_short(false);
    let original = peer.original.clone();
    let old_abandon = peer.abandon_at(&original);
    let minimum_abandon = peer.abandon_at(&new);
    advance_to(old_abandon);
    peer.pending();
    assert_eq!(peer.role(&original), None);
    peer.sent();
    advance_to(minimum_abandon - ms(1));
    let (candidate, _) = candidate(&mut peer);
    let candidate_abandon = peer.abandon_at(&candidate);
    assert!(candidate_abandon > minimum_abandon);
    advance_to(minimum_abandon);
    peer.pending();
    assert_eq!(deadline(&mut peer), Some(candidate_abandon));
    assert_eq!(peer.role(&new), None);
    assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Candidate));
    assert!(peer.sent().iter().all(|packet| {
        packet
            .frames
            .iter()
            .all(|frame| !matches!(frame, Frame::ConnectionClose(_)))
    }));
}
