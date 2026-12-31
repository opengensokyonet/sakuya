//! Abandoning the last usable path, and what an abandoned path's packets
//! and frames still do (RFC 10069 §3.4).

use super::*;
use crate::client::{PathLossAnswer, answer_path_loss, take_path_loss_asked};
use core::task::Poll;
use sakuya_connection::v1::{
    events::{CloseTrigger, EventInitiator},
    path_availability::{PathLossReason, driver::PathAvailabilityOf},
};
use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

#[path = "abandonment/closing.rs"]
mod closing;
#[path = "abandonment/closing_send_side_end.rs"]
mod closing_send_side_end;
#[path = "abandonment/peer_limit.rs"]
mod peer_limit;
#[path = "abandonment/reset_tokens.rs"]
mod reset_tokens;
#[path = "abandonment/retention.rs"]
mod retention;
#[path = "abandonment/same_loan.rs"]
mod same_loan;
#[path = "abandonment/settling.rs"]
mod settling;
#[path = "abandonment/unanswered.rs"]
mod unanswered;

// A PATH_ABANDON for `path` with the error code `code`.
fn abandon_path(payload: &mut Vec<u8>, path: PathId, code: TransportErrorCode) {
    write_path_abandon_frame(
        payload,
        PathAbandonFrame::new(VarIntField::shortest(path), VarIntField::shortest(code)),
    );
}

// The client's close reason, if it has one.
fn reason(
    client: &mut Transport<client::ClientDriver>,
) -> Option<CloseReason<v1::CloseCauseOf<ClientChoices, Parts>>> {
    client
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            ViewField::<CloseReasonRecord<v1::CloseCauseOf<ClientChoices, Parts>>>::field(&view)
                .reason()
                .cloned()
        })
        .unwrap()
        .expect("the connection root exists")
}

fn assert_last_path_abandoned(
    reason: Option<CloseReason<v1::CloseCauseOf<ClientChoices, Parts>>>,
    by: EventInitiator,
) {
    let Some(CloseReason::Local(cause)) = &reason else {
        panic!("{reason:?}")
    };
    assert!(
        matches!(
            **cause,
            LocalCloseCause::LastPathAbandoned { initiator, error_code }
                if initiator == by && error_code == APPLICATION_ABANDON_PATH
        ),
        "{cause:?}"
    );
}

fn closed_by_abandonment() -> bool {
    common::events::recorded(Role::Client).contains(&common::events::Recorded::Closed {
        initiator: EventInitiator::Local,
        trigger: CloseTrigger::LastPathAbandoned,
    })
}

// The instant the client waits for a usable path until, if it waits.
fn deadline(client: &mut Transport<client::ClientDriver>) -> Option<Duration> {
    client
        .operate(
            &sakuya_connection::kind::Open::<ClientChoices, Parts>::at(),
            |view| ViewField::<PathAvailabilityOf<ClientChoices, Parts>>::field(&view).deadline(),
        )
        .unwrap()
        .expect("the connection is open")
}

fn asked(reason: PathLossReason, path: PathId) -> client::PathLossAsked {
    client::PathLossAsked {
        reason,
        path: format!("{path:?}"),
        has_link: true,
        has_rtt: true,
        has_pto: true,
        remaining: Vec::new(),
    }
}

// Whether path zero's link path drains.
fn draining(pair: &mut Connected) -> bool {
    use sakuya_connection::send_strategy::LinkPathRoleKind;

    link_role!(pair.client, ClientChoices, PathId::ZERO, &pair.client_link)
        == Some(LinkPathRoleKind::Draining)
}

// Deliver one server packet on path zero and poll the client once.
fn deliver_once(
    pair: &mut Connected,
    number: u32,
    payload: &[u8],
) -> Poll<CloseReason<v1::CloseCauseOf<ClientChoices, Parts>>> {
    let packet = server_packet(&mut pair.server, number, payload);
    pair.client_routing.deliver(packet, &pair.client_link);
    pair.client_outer.poll(&mut pair.client)
}

// Poll each millisecond until the connection ends, sending nothing.
// Return how long it took.
fn ends_silently(pair: &mut Connected, within: Duration) -> Duration {
    let from = sent_count();
    let start = common::now();
    let mut tick = 0;
    loop {
        tick += 1;
        assert!(ms(tick) <= within, "the connection did not end");
        advance_to(start + ms(tick));
        if pair.client_outer.poll(&mut pair.client).is_ready() {
            break;
        }
    }
    assert_eq!(sent_count(), from, "the connection sent while it drained");
    assert!(closed_by_abandonment());
    ms(tick)
}

// The peer abandons the client's only path: by default the connection
// drains, sending nothing, and ends after its close period.
#[test]
fn the_peer_abandoning_the_only_path_drains_the_connection_by_default() {
    let mut pair = pair();
    let mut payload = Vec::new();
    abandon_path(&mut payload, PathId::ZERO, APPLICATION_ABANDON_PATH);
    deliver(&mut pair, 1000, &payload);
    assert_last_path_abandoned(
        reason(&mut pair.client.connection().borrow_mut()),
        EventInitiator::Remote,
    );
    assert_eq!(
        take_path_loss_asked(),
        [asked(PathLossReason::PeerAbandonment, PathId::ZERO)]
    );
    let open = sakuya_connection::kind::Open::<ClientChoices, Parts>::at();
    assert_eq!(pair.client.operate(&open, |_| ()), Ok(None));
    assert!(draining(&mut pair));
    assert!(ends_silently(&mut pair, Duration::from_secs(3)) > ms(1));
}

// A policy answering a silent close ends the connection at once.
#[test]
fn a_silent_close_ends_the_connection_as_the_peer_abandons_the_only_path() {
    use sakuya_connection::v1::application_handles::connection::ConnectionHandleStateOf;

    let mut pair = pair();
    answer_path_loss(PathLossAnswer::CloseSilently);
    let retained = pair
        .client
        .operate(&KeyAddress::<Root, Root>::here(), |view| {
            ViewField::<ConnectionHandleStateOf<ClientChoices, Parts>>::into_field(view)
                .retain_after_end()
        })
        .unwrap()
        .unwrap();
    let from = sent_count();
    let mut payload = Vec::new();
    abandon_path(&mut payload, PathId::ZERO, APPLICATION_ABANDON_PATH);
    assert!(deliver_once(&mut pair, 1000, &payload).is_ready());
    assert_last_path_abandoned(retained.closed(), EventInitiator::Remote);
    assert_eq!(
        take_path_loss_asked(),
        [asked(PathLossReason::PeerAbandonment, PathId::ZERO)]
    );
    assert_eq!(sent_count(), from);
    assert!(closed_by_abandonment());
}

// With path one active on its own link, abandoning path zero leaves a
// usable path: the policy is not asked.
#[test]
fn another_active_path_keeps_the_connection_open() {
    let mut links = TwoLinks::new();
    answer_path_loss(PathLossAnswer::CloseSilently);
    let mut payload = Vec::new();
    abandon_path(&mut payload, PathId::ZERO, APPLICATION_ABANDON_PATH);
    links.deliver(1002, &payload);
    let start = common::now();
    for tick in 1..=100 {
        advance_to(start + ms(tick));
        links.poll();
    }
    let mut client = links.client.borrow_mut();
    assert!(confirmed!(client, ClientChoices, Role::Client));
    assert!(take_path_loss_asked().is_empty());
}

// Request a candidate link path for path one over the extra link, without
// polling.
fn request_candidate(links: &TwoLinks) {
    use sakuya_connection::{
        kind::{ConnectionRequest, LinkPathStart},
        role::LinkPathInitialRole,
    };

    request!(
        links.client.borrow_mut(),
        ConnectionRequest::AddLinkPath {
            path: ADDITIONAL_PATH,
            link: links.extra.clone(),
            start: LinkPathStart {
                link: TestLink(links.extra.clone()),
                role: LinkPathInitialRole::Candidate {
                    activate_on_validation: false,
                },
                peer_switched_local_id: false,
                amplification_prepayment: 0,
                validation: None,
                peer_address_may_change: false,
            },
        }
    );
}

// The instant the validation of path one's link path over the extra link
// gives up at, once its first challenge was sent.
fn candidate_abandon_at(links: &TwoLinks) -> Duration {
    use sakuya_connection::{
        kind::{LinkPath, PathValidation},
        v1::path_validation::PathValidationOf,
    };

    let validation = Path::below(
        ADDITIONAL_PATH,
        KeyAddress::below::<LinkPath<ClientChoices, Parts>, _, _>(
            links.extra.clone(),
            KeyAddress::child::<PathValidation<ClientChoices, Parts>, _>(()),
        ),
    );
    links
        .client
        .borrow_mut()
        .operate(&validation, |view| {
            ViewField::<PathValidationOf<ClientChoices>>::field(&view).abandon_at()
        })
        .unwrap()
        .flatten()
        .expect("the candidate's first challenge was sent")
}

// Ask for the path by ID, as when the request to probe arrives after
// the peer's first packet has already started the link path.
fn assert_taken(links: &TwoLinks, expected: State) {
    use nitori_driver::nitori_hetero::list_pat;
    use sakuya_connection::kind::{LogicalPathAdmissions, Open};
    use sakuya_connection_multipath::paths::claim::ClaimPathError;

    links
        .client
        .borrow_mut()
        .operate(&Open::<ClientChoices, Parts>::at(), |view| {
            let list_pat![table, admissions] = view
                .into_fields::<List![PathTableOf<ClientChoices>, LogicalPathAdmissions<Parts>,]>();
            let paths = table.paths().expect("multipath is negotiated");
            assert_eq!(paths.state(ADDITIONAL_PATH), Some(expected));
            assert_eq!(
                table.claim(ADDITIONAL_PATH, &admissions.paths),
                Err(ClaimPathError::Taken)
            );
        })
        .unwrap()
        .expect("the connection is live");
}

#[test]
fn a_candidate_started_before_the_claim_takes_the_id_without_opening_the_path() {
    let links = TwoLinks::prepared();
    request_candidate(&links);
    links.poll();
    assert_taken(&links, State::Claimed);

    // Giving up on this candidate ends the link path but does not make
    // the logical path available to a later claim.
    advance_to(candidate_abandon_at(&links));
    links.poll();
    assert_taken(&links, State::Claimed);
}

#[test]
fn a_link_path_that_starts_active_opens_the_path_without_a_prior_claim() {
    assert_taken(&TwoLinks::new(), State::Open);
}

// The candidate of path one, as the policy is told of it.
fn candidate(links: &TwoLinks, gives_up_after: Option<Duration>) -> client::RemainingAsked {
    use sakuya_connection::send_strategy::LinkPathRoleKind;

    client::RemainingAsked {
        path: format!("{ADDITIONAL_PATH:?}"),
        link: links.extra.clone(),
        role: LinkPathRoleKind::Candidate,
        path_abandoned: false,
        gives_up_after,
    }
}

// Path one has a candidate link path, its first challenge sent, when the
// peer abandons path zero. Return when that was.
fn abandon_path_zero_beside_a_candidate(links: &mut TwoLinks) -> Duration {
    answer_path_loss(PathLossAnswer::AsDefault);
    request_candidate(links);
    links.poll();
    let at = common::now();
    let mut payload = Vec::new();
    abandon_path(&mut payload, PathId::ZERO, APPLICATION_ABANDON_PATH);
    links.deliver(1002, &payload);
    at
}

// Path one only has a candidate link path, which may still validate: the
// policy is told of it and, by default, waits until it gives up.
#[test]
fn the_policy_is_told_of_a_candidate_and_by_default_waits_for_it() {
    let mut links = TwoLinks::prepared();
    let at = abandon_path_zero_beside_a_candidate(&mut links);
    let abandon_at = candidate_abandon_at(&links);
    let mut expected = asked(PathLossReason::PeerAbandonment, PathId::ZERO);
    expected.remaining = vec![candidate(&links, Some(abandon_at - at))];
    assert_eq!(take_path_loss_asked(), [expected]);
    assert_eq!(deadline(&mut links.client.borrow_mut()), Some(abandon_at));
    let mut client = links.client.borrow_mut();
    assert!(confirmed!(client, ClientChoices, Role::Client));
}

// The candidate gives up before a path becomes usable: the connection ends
// at that instant as for the abandonment, draining, and does not stay
// open until its idle timeout.
#[test]
fn a_candidate_that_gives_up_ends_the_wait_with_the_connection() {
    let mut links = TwoLinks::prepared();
    abandon_path_zero_beside_a_candidate(&mut links);
    let abandon_at = candidate_abandon_at(&links);
    take_path_loss_asked();
    advance_to(abandon_at - ms(1));
    links.poll();
    assert!(reason(&mut links.client.borrow_mut()).is_none());
    advance_to(abandon_at);
    links.poll();
    assert_last_path_abandoned(
        reason(&mut links.client.borrow_mut()),
        EventInitiator::Remote,
    );
    assert!(closed_by_abandonment());
    assert!(take_path_loss_asked().is_empty());
}

// The candidate is requested in the same poll as the peer's PATH_ABANDON
// arrives, before its first challenge is sent: the policy is told when its
// validation would give up were the challenge sent at the decision.
#[test]
fn a_candidate_yet_to_send_its_first_challenge_is_timed_from_the_decision() {
    let mut links = TwoLinks::prepared();
    answer_path_loss(PathLossAnswer::AsDefault);
    common::set_new_path_abandon(Some(ms(700)));
    request_candidate(&links);
    let at = common::now();
    let mut payload = Vec::new();
    abandon_path(&mut payload, PathId::ZERO, APPLICATION_ABANDON_PATH);
    links.deliver(1002, &payload);
    let asked = take_path_loss_asked();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].remaining, [candidate(&links, Some(ms(700)))]);
    assert_eq!(deadline(&mut links.client.borrow_mut()), Some(at + ms(700)));
}

// Path one was abandoned locally and its link path still settles when the
// peer abandons path zero: the policy is told of path one's link path as
// that of an abandoned path, and not of path zero's.
#[test]
fn a_link_path_of_an_abandoned_path_is_told_as_abandoned() {
    use sakuya_connection::send_strategy::LinkPathRoleKind;

    let mut links = TwoLinks::new();
    answer_path_loss(PathLossAnswer::Close);
    links.abandon_path_one();
    links.poll();
    assert!(!links.has_send_side());
    let mut payload = Vec::new();
    abandon_path(&mut payload, PathId::ZERO, APPLICATION_ABANDON_PATH);
    links.deliver(1002, &payload);
    let asked = take_path_loss_asked();
    assert_eq!(asked.len(), 1, "{asked:?}");
    // The link path of path one, opened as an active one, challenged the
    // peer's address when it was built, and no response came: its
    // validation would still give up, though the path is abandoned.
    let [remaining] = &asked[0].remaining[..] else {
        panic!("{asked:?}");
    };
    assert!(remaining.gives_up_after.is_some(), "{asked:?}");
    assert_eq!(
        *remaining,
        client::RemainingAsked {
            path: format!("{ADDITIONAL_PATH:?}"),
            link: links.extra.clone(),
            role: LinkPathRoleKind::Settling,
            path_abandoned: true,
            gives_up_after: remaining.gives_up_after,
        }
    );
}

// The policy waits; at its deadline the connection drains as for a close.
#[test]
fn an_expired_wait_drains_the_connection() {
    let mut pair = pair();
    answer_path_loss(PathLossAnswer::Wait(ms(50)));
    let at = common::now();
    let mut payload = Vec::new();
    abandon_path(&mut payload, PathId::ZERO, APPLICATION_ABANDON_PATH);
    deliver(&mut pair, 1000, &payload);
    assert_eq!(
        deadline(&mut pair.client.connection().borrow_mut()),
        Some(at + ms(50))
    );
    assert!(reason(&mut pair.client.connection().borrow_mut()).is_none());
    advance_to(at + ms(49));
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    assert!(reason(&mut pair.client.connection().borrow_mut()).is_none());
    advance_to(at + ms(50));
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    assert_last_path_abandoned(
        reason(&mut pair.client.connection().borrow_mut()),
        EventInitiator::Remote,
    );
    assert!(draining(&mut pair));
    ends_silently(&mut pair, Duration::from_secs(3));
}

// The policy waits, and path one becomes active on its own link before
// the deadline: the wait ends and the connection stays open.
#[test]
fn a_new_active_path_cancels_the_wait() {
    let mut links = TwoLinks::prepared();
    answer_path_loss(PathLossAnswer::Wait(ms(50)));
    let at = common::now();
    let mut payload = Vec::new();
    abandon_path(&mut payload, PathId::ZERO, APPLICATION_ABANDON_PATH);
    links.deliver(1002, &payload);
    assert_eq!(deadline(&mut links.client.borrow_mut()), Some(at + ms(50)));
    advance_to(at + ms(10));
    links.add_path_one();
    links.poll();
    assert_eq!(deadline(&mut links.client.borrow_mut()), None);
    for tick in 11..=200 {
        advance_to(at + ms(tick));
        links.poll();
    }
    let mut client = links.client.borrow_mut();
    assert!(confirmed!(client, ClientChoices, Role::Client));
    assert_eq!(take_path_loss_asked().len(), 1);
}

// The client abandons its only path itself: the connection drains.
#[test]
fn abandoning_the_only_path_locally_drains_the_connection() {
    use sakuya_connection::kind::ConnectionRequest;

    let mut pair = pair();
    request!(
        pair.client,
        ConnectionRequest::AbandonPath {
            path: PathId::ZERO,
            error: APPLICATION_ABANDON_PATH,
        }
    );
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    assert_last_path_abandoned(
        reason(&mut pair.client.connection().borrow_mut()),
        EventInitiator::Local,
    );
    assert!(draining(&mut pair));
    assert_eq!(
        take_path_loss_asked(),
        [asked(PathLossReason::LocalAbandonment, PathId::ZERO)]
    );
    ends_silently(&mut pair, Duration::from_secs(3));
}

// The datagram carrying the PATH_ABANDON for the only path was sealed
// before the connection started draining: it still goes to the link.
#[test]
fn abandoning_the_only_path_locally_hands_its_frame_to_the_link() {
    use core::marker::PhantomData;
    use nitori_driver::nitori_hetero::sum::Sum2;
    use sakuya_connection::kind::ConnectionRequest;
    use sakuya_wire_multipath::frame::Frame;
    use sakuya_wire_v1::{encryption_level::EncryptionLevel, frame::set::Frames};

    let mut pair = pair();
    common::take_sent();
    common::take_given_up();
    let from = sent_count();
    request!(
        pair.client,
        ConnectionRequest::AbandonPath {
            path: PathId::ZERO,
            error: APPLICATION_ABANDON_PATH,
        }
    );
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    assert!(draining(&mut pair));
    // Whether each 1-RTT packet sent since carries the PATH_ABANDON.
    let sent: Vec<bool> = common::events::sent_details(Role::Client)
        .into_iter()
        .skip(from)
        .filter(|(level, ..)| *level == EncryptionLevel::OneRtt)
        .map(|(_, _, _, payload)| {
            Frames::new(&payload[..], PhantomData::<Parts>).any(|frame| {
                matches!(frame.unwrap(), Sum2::V1(Frame::PathAbandon(abandon))
                    if abandon.path_id().get() == PathId::ZERO)
            })
        })
        .collect();
    assert_eq!(sent.last(), Some(&true), "{sent:?}");
    assert_eq!(common::take_sent().len(), sent.len());
    assert!(common::take_given_up().is_empty());
}

// In the packet carrying PATH_ABANDON for path one, a later disclosure
// for path one that conflicts with one already installed is ignored, as
// for any abandoned path (RFC 10069 §4), though the path's send side ends
// only after the packet.
#[test]
fn id_frames_after_the_abandonment_in_the_same_packet_are_ignored() {
    let mut pair = with_reservation();
    let mut payload = Vec::new();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &payload);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, true, true));
    payload.clear();
    abandon(&mut payload);
    // Sequence zero was 0x51: a different ID for it violates RFC 9000 §19.15.
    disclose(&mut payload, 0, 0x99);
    deliver(&mut pair, 1002, &payload);
    assert_open(&mut pair);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, false, true));
}

// After the peer abandons path zero, its RETIRE_CONNECTION_ID issues no
// new ID for it.
#[test]
fn a_retirement_on_abandoned_path_zero_issues_no_id() {
    use sakuya_connection::v1::connection_ids::PathLocalConnectionIdsOf;
    use sakuya_wire_v1::frame::retire_connection_id::{
        RetireConnectionIdFrame, codec::write_retire_connection_id_frame,
    };

    let next = |links: &TwoLinks| {
        links
            .client
            .borrow_mut()
            .operate(&Path::at(PathId::ZERO), |view| {
                ViewField::<PathLocalConnectionIdsOf<ClientChoices>>::field(&view)
                    .local_strategy()
                    .next_sequence_number()
                    .unwrap()
            })
            .unwrap()
            .expect("path zero is retained")
    };
    let mut links = TwoLinks::new();
    let mut payload = Vec::new();
    abandon_path(&mut payload, PathId::ZERO, APPLICATION_ABANDON_PATH);
    links.deliver(1002, &payload);
    let before = next(&links);
    assert!(before > VarInt::from_u32(1));
    payload.clear();
    write_retire_connection_id_frame(
        &mut payload,
        RetireConnectionIdFrame::new(VarIntField::shortest(VarInt::from_u32(1))),
    );
    links.deliver(1003, &payload);
    assert_eq!(next(&links), before);
    let mut client = links.client.borrow_mut();
    assert!(confirmed!(client, ClientChoices, Role::Client));
}
