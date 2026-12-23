//! A peer of which only the port changed: the new link path keeps the recovery
//! layer of the old one (RFC 9000 §9.4).

use std::time::Duration;

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::recovery::LinkPathCongestionState;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::pto::ProbeCount;
use sakuya_wire_v1::frame::Frame;

use super::{
    admission::{path_challenge, ping},
    connection::{ObservedLinkPathRole, Peer, Sent, recovery_at},
    minimum::{challenge, respond},
};
use crate::{
    common::{self, TestLinkId, advance_to, ms},
    fixtures::link_to,
};

/// Ten datagrams of 1200 bytes (RFC 9002 §7.2).
const INITIAL_WINDOW: usize = 10 * MIN_DATAGRAM_SIZE;

/// Run `run` on the congestion state of the recovery layer of `link`.
fn congestion<R>(
    peer: &mut Peer,
    link: &TestLinkId,
    run: impl FnOnce(&mut LinkPathCongestionState<Duration>) -> R,
) -> R {
    peer.server
        .operate(&recovery_at(link), |view| {
            run(ViewField::<LinkPathCongestionState<Duration>>::into_field(
                view,
            ))
        })
        .unwrap()
        .expect("the link path has a recovery layer")
}

fn answered(sent: &[Sent], link: &TestLinkId) -> bool {
    sent.iter().any(|packet| {
        packet.link == *link
            && packet
                .frames
                .iter()
                .any(|frame| matches!(frame, Frame::PathResponse(_)))
    })
}

/// `payload` in a datagram large enough that the anti-amplification limit
/// lets full ones be sent back.
fn padded(mut payload: Vec<u8>) -> Vec<u8> {
    payload.resize(1000, 0);
    payload
}

// What went over the old port fills the window. The challenge of the new one
// does not wait for it; an answer does (RFC 9000 §8.2.2).
#[test]
fn a_new_port_is_challenged_while_what_went_to_the_old_one_fills_the_window() {
    let [old, new] = [4433, 4434].map(|port| link_to(([192, 0, 2, 1], port).into()));
    let mut peer = Peer::connected_from(old.clone());
    common::set_recovery_kept(true);
    congestion(&mut peer, &old, |state| {
        state.add_in_flight(INITIAL_WINDOW - state.bytes_in_flight());
    });

    advance_to(common::now() + ms(10));
    peer.receive(&new, &padded(ping()));
    assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
    assert!(!peer.recovery(&old), "the recovery layer moved");
    let sent = peer.sent();
    let (size, _) = challenge(&sent, &new);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    assert_eq!(
        congestion(&mut peer, &new, |state| state.bytes_in_flight()),
        INITIAL_WINDOW + size
    );

    peer.receive(&new, &padded(path_challenge()));
    assert!(!answered(&peer.sent(), &new), "the window is full");
}

// A small datagram from the new port allows only a short challenge. The full
// one that follows once the address is validated does not wait either.
#[test]
fn a_new_port_is_challenged_at_full_size_after_a_short_challenge_while_the_window_is_full() {
    let [old, new] = [4433, 4434].map(|port| link_to(([192, 0, 2, 1], port).into()));
    let mut peer = Peer::connected_from(old.clone());
    common::set_recovery_kept(true);
    congestion(&mut peer, &old, |state| {
        state.add_in_flight(INITIAL_WINDOW - state.bytes_in_flight());
    });

    advance_to(common::now() + ms(10));
    let received = peer.receive(&new, &ping());
    assert!(!peer.recovery(&old), "the recovery layer moved");
    let (size, data) = challenge(&peer.sent(), &new);
    assert!(
        size <= 3 * received && size < MIN_DATAGRAM_SIZE,
        "short challenge: {size} bytes"
    );

    advance_to(common::now() + ms(3));
    respond(&mut peer, &new, data);
    let (size, full) = challenge(&peer.sent(), &new);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    assert_ne!(full, data);
}

// The permits a probe timeout gave are for what has no other way past the
// window (RFC 9002 §7.5): the challenge has room without one.
#[test]
fn the_challenge_of_a_new_port_leaves_the_permits_of_a_probe_timeout() {
    let [old, new] = [4433, 4434].map(|port| link_to(([192, 0, 2, 1], port).into()));
    let mut peer = Peer::connected_from(old.clone());
    common::set_recovery_kept(true);
    congestion(&mut peer, &old, |state| {
        state.add_in_flight(INITIAL_WINDOW - state.bytes_in_flight());
        state.grant_probe_permits(ProbeCount::One);
    });

    advance_to(common::now() + ms(10));
    peer.receive(&new, &padded(ping()));
    let (size, _) = challenge(&peer.sent(), &new);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    assert_eq!(
        congestion(&mut peer, &new, |state| state.probe_permits()),
        1
    );
}

// The answer is in the datagram of the challenge only because of the permit,
// so it takes the permit, and a second answer waits.
#[test]
fn an_answer_beside_the_challenge_of_a_new_port_takes_a_permit() {
    let [old, new] = [4433, 4434].map(|port| link_to(([192, 0, 2, 1], port).into()));
    let mut peer = Peer::connected_from(old.clone());
    common::set_recovery_kept(true);
    congestion(&mut peer, &old, |state| {
        state.add_in_flight(INITIAL_WINDOW - state.bytes_in_flight());
        state.grant_probe_permits(ProbeCount::One);
    });

    advance_to(common::now() + ms(10));
    let mut payload = ping();
    payload.extend(path_challenge());
    peer.receive(&new, &padded(payload));
    let sent = peer.sent();
    challenge(&sent, &new);
    assert!(answered(&sent, &new));
    assert_eq!(
        congestion(&mut peer, &new, |state| state.probe_permits()),
        0
    );

    peer.receive(&new, &padded(path_challenge()));
    assert!(!answered(&peer.sent(), &new), "the window is full");
}

// The permit the challenge left lets an answer go.
#[test]
fn the_permit_left_by_the_challenge_of_a_new_port_lets_an_answer_go() {
    let [old, new] = [4433, 4434].map(|port| link_to(([192, 0, 2, 1], port).into()));
    let mut peer = Peer::connected_from(old.clone());
    common::set_recovery_kept(true);
    congestion(&mut peer, &old, |state| {
        state.add_in_flight(INITIAL_WINDOW - state.bytes_in_flight());
        state.grant_probe_permits(ProbeCount::One);
    });

    advance_to(common::now() + ms(10));
    peer.receive(&new, &padded(ping()));
    challenge(&peer.sent(), &new);
    peer.receive(&new, &padded(path_challenge()));
    assert!(answered(&peer.sent(), &new));
    assert_eq!(
        congestion(&mut peer, &new, |state| state.probe_permits()),
        0
    );
}

// What was sent since the move fills the window too: the full challenge that
// follows the short one has no other way past it.
#[test]
fn a_challenge_without_room_of_its_own_takes_a_permit() {
    let [old, new] = [4433, 4434].map(|port| link_to(([192, 0, 2, 1], port).into()));
    let mut peer = Peer::connected_from(old);
    common::set_recovery_kept(true);

    advance_to(common::now() + ms(10));
    peer.receive(&new, &ping());
    let (size, data) = challenge(&peer.sent(), &new);
    assert!(size < MIN_DATAGRAM_SIZE, "short challenge: {size} bytes");
    congestion(&mut peer, &new, |state| {
        state.add_in_flight(INITIAL_WINDOW);
        state.grant_probe_permits(ProbeCount::One);
    });

    advance_to(common::now() + ms(3));
    respond(&mut peer, &new, data);
    let (size, _) = challenge(&peer.sent(), &new);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    assert_eq!(
        congestion(&mut peer, &new, |state| state.probe_permits()),
        0
    );
}
