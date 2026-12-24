//! Link paths that need the only connection ID of the peer left.

use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    connection_id::{NonEmptyCid, StatelessResetToken},
    frame::{
        Frame,
        new_connection_id::{NewConnectionIdFrame, codec::write_new_connection_id_frame},
    },
};

use super::{
    admission::path_challenge,
    connection::{ObservedLinkPathRole, Peer, Sent},
};
use crate::{
    common::{self, TestLinkId, advance_to, ms},
    fixtures::link,
};

/// A NEW_CONNECTION_ID frame numbered `sequence` that retires the connection
/// IDs before `retire_prior_to`.
fn new_connection_id(sequence: u8, retire_prior_to: u8) -> Vec<u8> {
    let mut payload = Vec::new();
    let frame = NewConnectionIdFrame::new(
        VarIntField::shortest(VarInt::from(sequence)),
        VarIntField::shortest(VarInt::from(retire_prior_to)),
        NonEmptyCid::try_from([sequence; 8].as_slice()).unwrap(),
        StatelessResetToken::from([sequence; 16]),
    )
    .unwrap();
    write_new_connection_id_frame(&mut payload, frame);
    payload
}

/// The peer moved to an address that may not be sent more to yet, and a packet
/// over the link path it left retires all the connection IDs but the one that
/// comes with it, and closes the connection.
#[test]
fn a_close_goes_over_another_link_path_with_the_only_connection_id_left() {
    let mut peer = Peer::connected();
    let left = peer.original.clone();
    let active = link();
    peer.receive(&active, &[0x01]);
    assert_eq!(peer.role(&active), Some(ObservedLinkPathRole::Active));
    peer.sent();

    advance_to(common::now() + ms(10));
    // a server that receives HANDSHAKE_DONE closes the connection
    let mut violation = new_connection_id(4, 4);
    violation.push(0x1e);
    peer.receive(&left, &violation);
    assert!(carried(&peer.sent(), &left, |frame| {
        matches!(frame, Frame::ConnectionClose(_))
    }));
}

fn carried(sent: &[Sent], link: &TestLinkId, frame: impl Fn(&Frame<bytes::Bytes>) -> bool) -> bool {
    sent.iter()
        .filter(|packet| packet.link == *link)
        .any(|packet| packet.frames.iter().any(&frame))
}

/// The peer retires all it gave but the connection ID that comes with it,
/// while a candidate has a PATH_RESPONSE to send. The handshake gave the
/// numbers 0 to 3.
#[test]
fn the_active_link_path_gets_the_only_connection_id_left() {
    for candidate_first in [true, false] {
        let mut peer = Peer::connected();
        let active = peer.original.clone();
        let candidate = link();
        peer.receive(&candidate, &path_challenge());
        assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Candidate));
        peer.sent();

        advance_to(common::now() + ms(10));
        let mut arrivals = [
            (&candidate, peer.packet(2001, &path_challenge())),
            (&active, peer.packet(2002, &new_connection_id(4, 4))),
        ];
        if !candidate_first {
            arrivals.reverse();
        }
        for (over, datagram) in arrivals {
            peer.deliver(datagram, over);
        }
        peer.pending();
        let mut sent = peer.sent();
        advance_to(common::now() + ms(30));
        peer.pending();
        sent.extend(peer.sent());
        assert!(
            carried(&sent, &active, |frame| {
                matches!(frame, Frame::RetireConnectionId(_))
            }),
            "candidate first: {candidate_first}"
        );
        assert!(!sent.iter().any(|packet| packet.link == candidate));

        let answered = peer.packet(2003, &new_connection_id(5, 4));
        peer.deliver(answered, &active);
        peer.pending();
        assert!(carried(&peer.sent(), &candidate, |frame| {
            matches!(frame, Frame::PathResponse(_))
        }));
    }
}
