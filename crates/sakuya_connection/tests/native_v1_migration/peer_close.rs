//! A close of the peer in a packet that would also move the connection to
//! another link path: the connection drains and moves no more (RFC 9000
//! §10.2.2).

use std::task::Poll;

use sakuya_connection::v1::migration::SwitchTiming;
use sakuya_stream_v1::connection::CloseReason;

use super::{
    admission::{path_challenge, ping},
    connection::{ObservedLinkPathRole, Peer},
    minimum::challenge,
};
use crate::{
    common::{self, TestAdmission, TestLinkId, advance_to, ms},
    fixtures::link_to,
};

/// A CONNECTION_CLOSE of the transport and one of the application, both with
/// code zero and without a reason phrase (RFC 9000 §19.19).
const CLOSES: [&[u8]; 2] = [&[0x1c, 0, 0, 0], &[0x1d, 0, 0]];

fn address(host: u8, port: u16) -> TestLinkId {
    link_to(([192, 0, 2, host], port).into())
}

/// The server drains on every link path of `links`, sends nothing, and ends
/// with the peer's close.
#[track_caller]
fn drains(peer: &mut Peer, links: &[&TestLinkId]) {
    assert!(peer.sent().is_empty(), "a draining endpoint sends nothing");
    let end = links
        .iter()
        .map(|link| match peer.role(link) {
            Some(ObservedLinkPathRole::Draining(end)) => {
                assert!(!peer.recovery(link), "recovery ends with the close");
                end
            }
            role => panic!("the link path drains, not {role:?}"),
        })
        .max()
        .expect("a link path is left");
    advance_to(end);
    let Poll::Ready(reason) = peer.poll() else {
        panic!("the connection ends once it has drained")
    };
    assert!(matches!(reason, CloseReason::Peer(_)));
    assert!(peer.sent().is_empty());
}

#[test]
fn a_close_that_is_the_first_packet_from_a_new_port_or_host_drains_the_connection() {
    for close in CLOSES {
        for (new, kept) in [(address(1, 4434), true), (address(2, 4433), false)] {
            let old = address(1, 4433);
            let mut peer = Peer::connected_from(old.clone());
            common::set_recovery_kept(kept);
            peer.sent();
            advance_to(common::now() + ms(10));
            peer.receive(&new, close);
            drains(&mut peer, &[&old, &new]);
        }
    }
}

#[test]
fn a_close_from_a_new_port_drains_a_link_path_that_still_settles() {
    for close in CLOSES {
        let first = address(1, 4433);
        let mut peer = Peer::connected_from(first.clone());
        let second = address(2, 4433);
        advance_to(common::now() + ms(10));
        peer.receive(&second, &ping());
        assert!(matches!(
            peer.role(&first),
            Some(ObservedLinkPathRole::Settling(_))
        ));
        assert!(peer.recovery(&first) && peer.recovery(&second));
        peer.sent();

        common::set_recovery_kept(true);
        let third = address(2, 4434);
        advance_to(common::now() + ms(1));
        peer.receive(&third, close);
        drains(&mut peer, &[&first, &second, &third]);
    }
}

// Both arrive before the driver runs again: the move is applied first.
#[test]
fn a_close_right_after_the_packet_that_moved_the_connection_drains_it() {
    for close in CLOSES {
        for (new, kept) in [(address(1, 4434), true), (address(2, 4433), false)] {
            let old = address(1, 4433);
            let mut peer = Peer::connected_from(old.clone());
            common::set_recovery_kept(kept);
            peer.sent();
            advance_to(common::now() + ms(10));
            let moves = peer.packet(5001, &ping());
            let closes = peer.packet(5002, close);
            peer.deliver(moves, &new);
            peer.deliver(closes, &new);
            peer.pending();
            drains(&mut peer, &[&old, &new]);
        }
    }
}

// The policy waits for the validation of the new port, and the packet that
// completes it closes too. Sent before the packet that asked for the switch,
// it does not ask itself.
#[test]
fn a_close_beside_the_response_a_switch_waits_for_drains_the_connection() {
    for (close, number) in CLOSES
        .into_iter()
        .flat_map(|close| [(close, 900), (close, 5000)])
    {
        let [old, new] = [4433, 4434].map(|port| address(1, port));
        let mut peer = Peer::connected_from(old.clone());
        common::set_recovery_kept(true);
        common::set_migration(TestAdmission::Accept, SwitchTiming::AfterValidation);
        advance_to(common::now() + ms(10));
        peer.receive(&new, &ping());
        assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Candidate));
        let (_, data) = challenge(&peer.sent(), &new);

        // PATH_RESPONSE differs from PATH_CHALLENGE in its type only.
        let mut payload = path_challenge();
        payload[0] = 0x1b;
        payload[1..9].copy_from_slice(&data);
        payload.extend_from_slice(close);
        advance_to(common::now() + ms(3));
        let datagram = peer.packet(number, &payload);
        peer.deliver(datagram, &new);
        peer.pending();
        drains(&mut peer, &[&old, &new]);
    }
}
