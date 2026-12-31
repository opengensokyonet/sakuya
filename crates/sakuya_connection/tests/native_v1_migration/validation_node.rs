use std::rc::Rc;

use sakuya_connection::{
    prelude::CloseConnection,
    v1::{application_handles::connection::ConnectionHandle, migration::SwitchTiming},
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_test_support::connection_driver::ServerChoices;
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::frame::{
    Frame,
    connection_close::{CloseErrorCode, ConnectionCloseFrame, codec::write_connection_close_frame},
};

use super::{
    admission::path_challenge,
    connection::{ObservedLinkPathRole, Peer, validation_at},
    minimum::{challenge, moved_and_validated_short, respond},
};
use crate::{
    common::{self, TestAdmission, TestLinkId, advance_to, ms},
    fixtures::link,
};

pub(super) fn has_validation(peer: &mut Peer, link: &TestLinkId) -> bool {
    peer.server
        .operate(&validation_at(link), |_| ())
        .unwrap()
        .is_some()
}

#[test]
fn initial_active_link_starts_without_path_validation_node() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    assert_eq!(peer.role(&original), Some(ObservedLinkPathRole::Active));
    assert!(
        !has_validation(&mut peer, &original),
        "the initial path's first active link was validated by the handshake"
    );
}

#[test]
fn candidate_creates_path_validation_node_and_destroys_it_after_expanded_response() {
    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    assert!(!has_validation(&mut peer, &original));

    // Switch to a candidate with an already-expanded packet (1200B PING) under SwitchTiming::Now,
    // which keeps the original active link as settling fallback and validates it with an expanded
    // 1200B PATH_CHALLENGE, creating PathValidation dynamically on `original`.
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    let new = link();
    let mut ping = Vec::new();
    sakuya_wire_v1::frame::ping::codec::write_ping_frame(
        &mut ping,
        sakuya_wire_v1::frame::ping::PingFrame,
    );
    ping.resize(MIN_DATAGRAM_SIZE, 0);
    advance_to(common::now() + ms(10));
    peer.receive(&new, &ping);

    assert!(
        has_validation(&mut peer, &original),
        "re-challenging the former active link dynamically builds its PathValidation node"
    );
    assert!(
        has_validation(&mut peer, &new),
        "the new unvalidated link dynamically builds its PathValidation node"
    );

    let sent = peer.sent();
    let (old_size, old_data) = challenge(&sent, &original);
    assert_eq!(old_size, MIN_DATAGRAM_SIZE);

    advance_to(common::now() + ms(3));
    respond(&mut peer, &original, old_data);
    assert!(
        !has_validation(&mut peer, &original),
        "consuming the expanded Validated conclusion ends the PathValidation node"
    );
}

#[test]
fn unexpanded_response_keeps_path_validation_node_until_minimum_supported() {
    let mut peer = Peer::with_live_initial_keys();
    peer.pending();
    peer.sent();
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    let original = peer.original.clone();
    let new = link();
    let mut ping = Vec::new();
    sakuya_wire_v1::frame::ping::codec::write_ping_frame(
        &mut ping,
        sakuya_wire_v1::frame::ping::PingFrame,
    );
    advance_to(common::now() + ms(10));
    let bytes = peer.receive(&new, &ping);

    let sent = peer.sent();
    let (size, data) = challenge(&sent, &new);
    assert!(size <= 3 * bytes && size < MIN_DATAGRAM_SIZE);
    let (old_size, old_data) = challenge(&sent, &original);
    assert_eq!(old_size, MIN_DATAGRAM_SIZE);

    advance_to(common::now() + ms(3));
    respond(&mut peer, &new, data);
    respond(&mut peer, &original, old_data);
    assert!(
        !has_validation(&mut peer, &original),
        "the fallback finished with an expanded response"
    );
    assert!(
        has_validation(&mut peer, &new),
        "after Validated {{ supports_minimum: false }}, PathValidation stays alive for the 1200B probe"
    );

    let (size, min_data) = challenge(&peer.sent(), &new);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    assert_ne!(min_data, data);

    advance_to(common::now() + ms(3));
    respond(&mut peer, &new, min_data);
    assert!(
        !has_validation(&mut peer, &new),
        "after MinimumSupported is consumed, the PathValidation node is destroyed"
    );
}

#[test]
fn candidate_link_builds_path_validation_node_and_emits_challenge() {
    let mut peer = Peer::with_live_initial_keys();
    let candidate = link();
    peer.receive(&candidate, &path_challenge());
    assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Candidate));
    assert!(has_validation(&mut peer, &candidate));
    assert!(peer.sent().iter().any(|packet| {
        packet.link == candidate
            && packet
                .frames
                .iter()
                .any(|frame| matches!(frame, Frame::PathChallenge(_)))
    }));
}

#[test]
fn entering_closing_cleans_up_active_path_validation_node() {
    let (mut peer, new) = moved_and_validated_short(false);
    let original = peer.original.clone();
    assert!(has_validation(&mut peer, &new));
    assert!(has_validation(&mut peer, &original));

    let outer = std::mem::replace(&mut peer.outer, crate::common::Outer::new());
    let sakuya_test_support::driving::SharedStart {
        connection: server,
        mut driver,
    } = peer.server.into_shared();
    let handle = ConnectionHandle::new(Rc::clone(&server)).unwrap();
    handle.close(common::AppClose(1));
    assert!(outer.poll(&mut driver).is_pending());

    let new_has_validation = server
        .borrow_mut()
        .operate(&validation_at(&new), |_| ())
        .unwrap()
        .is_some();
    assert!(
        !new_has_validation,
        "entering Closing removes PathValidation from kept link paths"
    );
    let original_has_validation = server
        .borrow_mut()
        .operate(&validation_at(&original), |_| ())
        .unwrap()
        .is_some();
    assert!(
        !original_has_validation,
        "entering Closing removes PathValidation from settling fallback link paths too"
    );
    let open_alive = server
        .borrow_mut()
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, super::connection::Parts>::at(),
            |_| (),
        )
        .unwrap()
        .is_some();
    assert!(!open_alive, "the server entered Closing");
}

#[test]
fn entering_draining_cleans_up_active_path_validation_node() {
    let (mut peer, new) = moved_and_validated_short(false);
    assert!(has_validation(&mut peer, &new));

    let mut close = Vec::new();
    let frame = ConnectionCloseFrame::new(
        CloseErrorCode::Application {
            code: VarIntField::shortest(VarInt::from_u32(1).into()),
        },
        VarIntWidth::One,
        &b""[..],
    )
    .unwrap();
    write_connection_close_frame(&mut close, frame);
    peer.receive(&new, &close);

    assert!(matches!(
        peer.role(&new),
        Some(ObservedLinkPathRole::Draining(_))
    ));
    assert!(
        !has_validation(&mut peer, &new),
        "entering Draining removes PathValidation from kept link paths"
    );
}

#[test]
fn timeout_failure_destroys_path_validation_and_rechallenge_rebuilds_it() {
    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);

    // First switch to `first_new` via 1200B PING so `original` is challenged as Settling fallback,
    // then let `first_new` stay unvalidated and time out? Wait: switch to `first_new` with
    // unexpanded packet + respond, then switch to `second_new`? Even simpler: probe a candidate
    // and let its validation time out -> PathValidation is destroyed along with the candidate;
    // and re-challenging `original` after a validated switch rebuilds `PathValidation` a second time.
    let candidate = link();
    peer.receive(&candidate, &path_challenge());
    assert!(has_validation(&mut peer, &candidate));

    // Advance past candidate's validation abandon deadline (3 * PTO).
    advance_to(common::now() + ms(10_000));
    assert!(peer.outer.poll(&mut peer.server).is_pending());
    assert!(
        !has_validation(&mut peer, &candidate),
        "timed-out validation failure destroys PathValidation node"
    );
    assert_eq!(peer.role(&candidate), None);

    // Re-challenge `original` twice in sequence: first build -> validate -> destroy -> second build.
    let mut expanded_ping = Vec::new();
    sakuya_wire_v1::frame::ping::codec::write_ping_frame(
        &mut expanded_ping,
        sakuya_wire_v1::frame::ping::PingFrame,
    );
    expanded_ping.resize(MIN_DATAGRAM_SIZE, 0);

    let new1 = link();
    advance_to(common::now() + ms(10));
    peer.receive(&new1, &expanded_ping);
    assert!(has_validation(&mut peer, &original));
    let sent = peer.sent();
    let (_, old_data1) = challenge(&sent, &original);
    let (_, new1_data) = challenge(&sent, &new1);
    advance_to(common::now() + ms(2));
    respond(&mut peer, &original, old_data1);
    assert!(!has_validation(&mut peer, &original));

    // Validate `new1` so it becomes a validated Active link, then migrate to `new2` so `new1`
    // builds a fresh `PathValidation` node.
    advance_to(common::now() + ms(2));
    respond(&mut peer, &new1, new1_data);
    assert!(!has_validation(&mut peer, &new1));

    let new2 = link();
    advance_to(common::now() + ms(10));
    peer.receive(&new2, &expanded_ping);
    assert!(
        has_validation(&mut peer, &new1),
        "re-challenging a previously validated link builds PathValidation again"
    );
}

#[test]
fn end_link_path_cascades_and_destroys_path_validation_node() {
    let mut peer = Peer::with_live_initial_keys();
    let candidate = link();
    peer.receive(&candidate, &path_challenge());
    assert!(has_validation(&mut peer, &candidate));

    let path = super::connection::ServerPath::at(sakuya_connection::share::SoleLogicalPath);
    peer.server
        .test_lend::<_, nitori_driver::need::Requests<
            nitori_driver::request::NodeRequest<
                super::connection::ServerRoot,
                super::connection::ServerPath,
            >,
        >, _>(&nitori_driver::structure::KeyAddress::here(), |requests| {
            requests.push(nitori_driver::request::NodeRequest::new(
                path,
                sakuya_connection::kind::LogicalPathRequest::EndLinkPath(candidate.clone()),
            ));
        })
        .unwrap()
        .unwrap();

    assert!(
        !has_validation(&mut peer, &candidate),
        "EndLinkPath cascades to destroy the LinkPath's PathValidation node"
    );
    assert_eq!(peer.role(&candidate), None);
}
