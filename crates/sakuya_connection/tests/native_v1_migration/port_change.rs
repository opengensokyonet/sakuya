//! A peer of which only the port changed: the new link path keeps the recovery
//! layer of the old one (RFC 9000 §9.4).

use std::time::Duration;

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::recovery::LinkPathCongestionState;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::{
    congestion::new_reno::{NewReno, NewRenoConfig},
    pto::ProbeCount,
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    connection_id::{NonEmptyCid, StatelessResetToken},
    frame::{
        Frame,
        new_connection_id::{NewConnectionIdFrame, codec::write_new_connection_id_frame},
    },
    packet_number::PacketNumber,
};

use super::{
    admission::{path_challenge, ping},
    connection::{ObservedLinkPathRole, Peer, Sent, recovery_at},
    ecn::acknowledge,
    minimum::{challenge, respond},
};
use crate::{
    common::{self, SendOutcome, TestLinkId, advance_to, ms},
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

/// The window a PATH_CHALLENGE on `link` has left, of the initial window.
fn challenge_window_left(peer: &mut Peer, link: &TestLinkId) -> usize {
    let controller = NewReno::<Duration>::new(NewRenoConfig::RECOMMENDED, MIN_DATAGRAM_SIZE);
    congestion(peer, link, |state| {
        state.path_challenge_window_left(&controller)
    })
}

/// The peer moves to `port`. The change numbered `change` brings a connection
/// ID to use there once those of the handshake are used up.
fn change_port(peer: &mut Peer, change: u8, port: u16) -> TestLinkId {
    let link = link_to(([192, 0, 2, 1], port).into());
    let mut payload = ping();
    if let Some(retire_prior_to) = change.checked_sub(3).filter(|&prior| prior > 0) {
        let frame = NewConnectionIdFrame::new(
            VarIntField::shortest(VarInt::from(change)),
            VarIntField::shortest(VarInt::from(retire_prior_to)),
            NonEmptyCid::try_from([change; 8].as_slice()).unwrap(),
            StatelessResetToken::from([change; 16]),
        )
        .unwrap();
        write_new_connection_id_frame(&mut payload, frame);
    }
    peer.receive(&link, &padded(payload));
    assert_eq!(peer.role(&link), Some(ObservedLinkPathRole::Active));
    link
}

pub(super) fn challenged(sent: &[Sent], link: &TestLinkId) -> bool {
    sent.iter().any(|packet| {
        packet.link == *link
            && packet
                .frames
                .iter()
                .any(|frame| matches!(frame, Frame::PathChallenge(_)))
    })
}

/// A server whose client is at the first port, with `left` of its window left.
fn with_window_left(left: usize) -> Peer {
    let mut peer = Peer::connected_from(link_to(([192, 0, 2, 1], 4433).into()));
    common::set_recovery_kept(true);
    let old = peer.original.clone();
    congestion(&mut peer, &old, |state| {
        state.add_in_flight(INITIAL_WINDOW - left - state.bytes_in_flight());
    });
    peer
}

/// The peer makes its change of port numbered `change`: the new link path, and
/// the number of the packet that challenges it, if it is challenged at once.
fn next_port(peer: &mut Peer, change: u8) -> (TestLinkId, Option<PacketNumber>) {
    advance_to(common::now() + ms(1));
    let link = change_port(peer, change, 4433 + u16::from(change));
    let number = challenge_number(&peer.sent(), &link);
    (link, number)
}

/// The number of the packet of `sent` that challenges `link`.
fn challenge_number(sent: &[Sent], link: &TestLinkId) -> Option<PacketNumber> {
    sent.iter()
        .find(|packet| challenged(std::slice::from_ref(packet), link))
        .map(|packet| packet.number)
}

/// The bytes in flight at `link`, and the window a PATH_CHALLENGE has left.
fn in_flight_and_challenge_window(peer: &mut Peer, link: &TestLinkId) -> (usize, usize) {
    (
        congestion(peer, link, |state| state.bytes_in_flight()),
        challenge_window_left(peer, link),
    )
}

// A datagram that does not fit what is left of the window goes past it with
// all its bytes; one that fits does not.
#[test]
fn a_challenge_goes_past_the_window_when_its_datagram_does_not_fit_what_is_left() {
    for (left, past) in [(0, 1200), (500, 1200), (1200, 0)] {
        let mut peer = with_window_left(left);
        let (new, number) = next_port(&mut peer, 1);
        assert!(number.is_some(), "{left}");
        assert_eq!(
            in_flight_and_challenge_window(&mut peer, &new),
            (INITIAL_WINDOW - left + 1200, 2400 - past),
            "{left}"
        );
    }
}

// What the new port has back is not counted as what the old one has back.
#[test]
fn a_challenge_acknowledged_gives_its_room_back_while_the_old_port_fills_the_window() {
    let mut peer = with_window_left(0);
    let (new, number) = next_port(&mut peer, 1);
    advance_to(common::now() + ms(2));
    acknowledge(&mut peer, &new, number.expect("challenged"), 0, 0);
    assert_eq!(
        in_flight_and_challenge_window(&mut peer, &new),
        (INITIAL_WINDOW, 2400)
    );
}

#[test]
fn a_challenge_declared_lost_gives_its_room_back() {
    let mut peer = with_window_left(0);
    let (new, number) = next_port(&mut peer, 1);
    let number = number.expect("challenged");
    // packets with only ACK frames follow it
    let mut last = number;
    for _ in 0..8 {
        advance_to(common::now() + ms(1));
        peer.receive(&new, &padded(ping()));
        last = peer
            .sent()
            .iter()
            .map(|packet| packet.number)
            .fold(last, Ord::max);
    }
    assert!(last.get() >= number.get() + 3, "past the packet threshold");
    acknowledge(&mut peer, &new, last, 0, 0);
    assert_eq!(challenge_number(&peer.sent(), &new), None);
    assert_eq!(
        in_flight_and_challenge_window(&mut peer, &new),
        (INITIAL_WINDOW, 2400)
    );
}

// The link holds a challenge while the peer moves on, and takes it or ends.
#[test]
fn a_challenge_the_link_holds_as_the_port_changes_again_gives_its_room_back() {
    for ends in [false, true] {
        let mut peer = with_window_left(0);
        common::plan_sends([SendOutcome::Hold(usize::MAX)]);
        let (held, number) = next_port(&mut peer, 1);
        assert_eq!(number, None, "the link holds it");
        let (new, number) = next_port(&mut peer, 2);
        assert!(number.is_some(), "the second goes past the window too");
        assert_eq!(
            in_flight_and_challenge_window(&mut peer, &new),
            (INITIAL_WINDOW + 2400, 0)
        );
        if ends {
            common::end_link(&held);
            peer.pending();
        } else {
            common::release_held_send();
            peer.pending();
            let number = challenge_number(&peer.sent(), &held).expect("the link took it");
            advance_to(common::now() + ms(2));
            acknowledge(&mut peer, &new, number, 0, 0);
        }
        assert_eq!(
            in_flight_and_challenge_window(&mut peer, &new),
            (INITIAL_WINDOW + 1200, 1200),
            "{ends}"
        );
    }
}

// A peer that keeps changing its port, and acknowledges nothing, gets no more
// than two challenges past the window (RFC 9002 §7).
#[test]
fn challenges_of_port_after_port_go_past_the_window_twice_at_most() {
    let mut peer = with_window_left(0);
    for change in 1..=11 {
        let (new, number) = next_port(&mut peer, change);
        assert_eq!(number.is_some(), change <= 2, "{change}");
        let in_flight = congestion(&mut peer, &new, |state| state.bytes_in_flight());
        assert!(in_flight <= INITIAL_WINDOW + 2400, "{change}: {in_flight}");
    }
}

#[test]
fn a_challenge_that_waits_goes_once_an_earlier_one_is_acknowledged() {
    let mut peer = with_window_left(0);
    let (_, first) = next_port(&mut peer, 1);
    next_port(&mut peer, 2);
    let (new, number) = next_port(&mut peer, 3);
    assert_eq!(number, None, "the challenge waits");
    advance_to(common::now() + ms(1));
    acknowledge(&mut peer, &new, first.expect("challenged"), 0, 0);
    let (size, _) = challenge(&peer.sent(), &new);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
}

// Nothing answers the two challenges past the window, and nothing more
// arrives. The next port is challenged on a permit of the probe timeout (RFC
// 9002 §7.5).
#[test]
fn a_challenge_that_waits_goes_when_the_probe_timeout_expires() {
    let mut peer = with_window_left(0);
    next_port(&mut peer, 1);
    next_port(&mut peer, 2);
    let (new, number) = next_port(&mut peer, 3);
    assert_eq!(number, None, "the challenge waits");
    // an ACK that is due may go before
    let sent = (0..1000)
        .find_map(|_| {
            advance_to(common::now() + ms(1));
            peer.pending();
            let sent = peer.sent();
            challenged(&sent, &new).then_some(sent)
        })
        .expect("the probe timeout expires");
    let (size, _) = challenge(&sent, &new);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
}
