use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::v1::{
    self, amplification::AddressValidation,
    application_handles::connection::ConnectionHandleStateOf, close::LocalCloseCause,
    error::ConnectionError, migration::SwitchTiming,
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::rtt::{INITIAL_RTT, RttEstimate};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_test_support::connection_driver::ServerChoices;
use sakuya_wire_v1::{
    frame::{
        Frame, PATH_DATA_LEN,
        connection_close::CloseErrorCode,
        path_response::{PathResponseFrame, codec::write_path_response_frame},
        ping::{PingFrame, codec::write_ping_frame},
    },
    transport_error::TransportErrorCode,
};

use super::{
    admission::{credit, ping},
    availability::deadline,
    connection::{ObservedLinkPathRole, Parts, Peer, Sent, ServerRoot},
    fallback::{expanded, run_to},
};
use crate::{
    common::{self, TestAdmission, TestLinkId, advance_to, ms},
    fixtures::link,
};

pub(super) fn challenge(sent: &[Sent], link: &TestLinkId) -> (usize, [u8; PATH_DATA_LEN]) {
    sent.iter()
        .filter(|packet| &packet.link == link)
        .find_map(|packet| {
            packet.frames.iter().find_map(|frame| {
                if let Frame::PathChallenge(challenge) = frame {
                    Some((packet.size, challenge.data()))
                } else {
                    None
                }
            })
        })
        .expect("the link was challenged")
}

pub(super) fn respond(peer: &mut Peer, link: &TestLinkId, data: [u8; PATH_DATA_LEN]) {
    let mut response = Vec::new();
    write_path_response_frame(&mut response, PathResponseFrame::new(data));
    peer.receive(link, &response);
}

pub(super) fn moved_and_validated_short(answer_old: bool) -> (Peer, TestLinkId) {
    let mut peer = Peer::with_live_initial_keys();
    peer.pending();
    peer.sent();
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    let original = peer.original.clone();
    let new = link();
    let mut ping = Vec::new();
    write_ping_frame(&mut ping, PingFrame);
    advance_to(common::now() + ms(10));
    let bytes = peer.receive(&new, &ping);

    assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
    assert!(matches!(
        peer.role(&original),
        Some(ObservedLinkPathRole::Settling(_))
    ));
    let sent = peer.sent();
    let (size, data) = challenge(&sent, &new);
    assert!(
        size <= 3 * bytes && size < MIN_DATAGRAM_SIZE,
        "short challenge: {size} bytes"
    );
    let (size, old_data) = challenge(&sent, &original);
    assert_eq!(size, MIN_DATAGRAM_SIZE);

    advance_to(common::now() + ms(3));
    respond(&mut peer, &new, data);
    assert_eq!(
        credit(&mut peer, &new),
        Some((AddressValidation::Validated, None))
    );
    if answer_old {
        respond(&mut peer, &original, old_data);
    }
    let (size, new_data) = challenge(&peer.sent(), &new);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    assert_ne!(new_data, data);
    (peer, new)
}

#[test]
fn a_new_link_path_that_cannot_carry_1200_bytes_with_no_fallback_closes_with_no_viable_path() {
    let (mut peer, new) = moved_and_validated_short(false);
    let original = peer.original.clone();
    let retained = retained(&mut peer);

    // The peer saw the small datagram but cannot receive a minimum-sized one
    // on the new link. It is no longer present at the old address.
    let old_abandon = peer.abandon_at(&original);
    let minimum_abandon = peer.abandon_at(&new);
    assert!(old_abandon < minimum_abandon);
    advance_to(old_abandon);
    peer.pending();
    assert_eq!(peer.role(&original), None, "the unanswered fallback ended");
    assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
    peer.sent();

    advance_to(minimum_abandon);
    peer.pending();
    assert!(
        peer.sent().into_iter().any(|packet| {
            packet.link == new
                && packet.frames.iter().any(|frame| {
                    matches!(frame, Frame::ConnectionClose(close)
                if matches!(close.error_code(), CloseErrorCode::Transport { code, .. }
                    if code.get() == TransportErrorCode::NO_VIABLE_PATH))
                })
        }),
        "the active link sent a NO_VIABLE_PATH close"
    );

    let Some(ObservedLinkPathRole::Closing(close_at)) = peer.role(&new) else {
        panic!("the active link did not enter closing");
    };
    assert!(close_at > minimum_abandon);
    advance_to(close_at);
    assert!(peer.poll().is_ready());
    assert_closed_for_no_viable_path(retained());
}

type Closed = Option<CloseReason<v1::CloseCauseOf<ServerChoices, Parts>>>;

/// How the connection closed, to be asked also after it ended.
pub(super) fn retained(peer: &mut Peer) -> impl Fn() -> Closed + use<> {
    let retained = peer
        .server
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            ViewField::<ConnectionHandleStateOf<ServerChoices, Parts>>::into_field(view)
                .retain_after_end()
        })
        .unwrap()
        .expect("the established connection exists");
    move || retained.closed()
}

pub(super) fn assert_closed_for_no_viable_path(reason: Closed) {
    let Some(CloseReason::Local(cause)) = reason else {
        panic!("the connection did not report a local transport close");
    };
    let LocalCloseCause::Connection(error) = &*cause else {
        panic!("the local reason is not a transport error: {cause:?}");
    };
    assert!(matches!(
        sakuya_wire::parts::get::<_, sakuya_wire::parts::In<0>, _>(&error.0),
        Some(ConnectionError::NoViablePath)
    ));
}

#[test]
fn a_new_link_path_that_cannot_carry_1200_bytes_waits_for_the_switch_to_the_next() {
    let (mut peer, new) = moved_and_validated_short(false);
    let original = peer.original.clone();
    let old_abandon = peer.abandon_at(&original);
    let minimum_abandon = peer.abandon_at(&new);
    advance_to(old_abandon);
    peer.pending();
    assert_eq!(peer.role(&original), None, "nothing to revert to");
    peer.sent();

    common::set_migration(TestAdmission::Accept, SwitchTiming::AfterValidation);
    let next = link();
    peer.receive(&next, &expanded(ping()));
    assert_eq!(peer.role(&next), Some(ObservedLinkPathRole::Candidate));
    let (_, data) = challenge(&peer.sent(), &next);
    let given_up = peer.abandon_at(&next);
    assert!(minimum_abandon < given_up);

    advance_to(minimum_abandon);
    peer.pending();
    assert_eq!(deadline(&mut peer), Some(given_up));
    assert_eq!(peer.role(&new), None);
    assert_eq!(peer.role(&next), Some(ObservedLinkPathRole::Candidate));

    respond(&mut peer, &next, data);
    assert_eq!(peer.role(&next), Some(ObservedLinkPathRole::Active));
    assert_eq!(deadline(&mut peer), None);
    run_to(&mut peer, given_up + ms(5_000));
    assert_eq!(peer.role(&next), Some(ObservedLinkPathRole::Active));
}

#[test]
fn a_new_link_path_that_cannot_carry_1200_bytes_reverts_to_the_fallback() {
    let (mut peer, new) = moved_and_validated_short(true);
    let original = peer.original.clone();
    assert!(matches!(
        peer.role(&original),
        Some(ObservedLinkPathRole::Settling(_))
    ));

    advance_to(peer.abandon_at(&new));
    peer.pending();
    assert_eq!(peer.role(&original), Some(ObservedLinkPathRole::Active));
    assert_eq!(peer.role(&new), None);
    assert!(peer.sent().iter().all(|packet| {
        packet
            .frames
            .iter()
            .all(|frame| !matches!(frame, Frame::ConnectionClose(_)))
    }));
}

fn unanswered_active_validation() -> (Peer, TestLinkId) {
    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    let candidate = link();
    peer.receive(&candidate, &ping());
    assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Active));
    assert!(matches!(
        peer.role(&original),
        Some(ObservedLinkPathRole::Settling(_))
    ));
    let sent = peer.sent();
    let (short, _) = challenge(&sent, &candidate);
    let (full, old_data) = challenge(&sent, &original);
    assert!(short < MIN_DATAGRAM_SIZE);
    assert_eq!(full, MIN_DATAGRAM_SIZE);
    advance_to(common::now() + ms(3));
    respond(&mut peer, &original, old_data);
    peer.sent();
    (peer, candidate)
}

#[test]
fn a_switch_to_an_address_not_validated_challenges_both_link_paths() {
    let _ = unanswered_active_validation();
}

fn reverts_at(peer: &mut Peer, failed: &TestLinkId, at: std::time::Duration) {
    let original = peer.original.clone();
    let saved_rtt = peer.rtt(&original);
    assert_ne!(saved_rtt, RttEstimate::initial(INITIAL_RTT));
    let retained = peer
        .server
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            ViewField::<ConnectionHandleStateOf<ServerChoices, Parts>>::into_field(view)
                .retain_after_end()
        })
        .unwrap()
        .expect("the established connection exists");
    advance_to(at);
    assert!(
        peer.poll().is_pending(),
        "the connection ended at {at:?}: {:?}",
        retained.closed()
    );
    assert_eq!(peer.role(failed), None);
    assert_eq!(peer.role(&original), Some(ObservedLinkPathRole::Active));
    assert_eq!(
        credit(peer, &original),
        Some((AddressValidation::Validated, None))
    );
    assert_eq!(peer.rtt(&original), saved_rtt);
}

#[test]
fn a_validation_of_the_active_link_path_that_gives_up_reverts_to_the_settling_fallback() {
    let (mut peer, failed) = unanswered_active_validation();
    let abandon = peer.abandon_at(&failed);
    reverts_at(&mut peer, &failed, abandon);
}

#[test]
fn a_validation_given_up_with_a_late_timer_still_finds_its_fallback() {
    let (mut peer, failed) = unanswered_active_validation();
    let original = peer.original.clone();
    let abandon = peer.abandon_at(&failed);
    // Drive the timers before the jump so both final deadlines expire
    // together after a previously running connection is polled late.
    let retry = peer.validation_times(&failed).0;
    advance_to(retry);
    peer.pending();
    advance_to(abandon - ms(550));
    peer.pending();
    let Some(ObservedLinkPathRole::Settling(expires)) = peer.role(&original) else {
        panic!("the original link provides the settling fallback");
    };
    reverts_at(&mut peer, &failed, abandon.max(expires) + ms(200));
}
