//! A peer whose address changes, with few connection IDs of its own left to
//! send to (RFC 9000 §9.5).

use sakuya_connection::v1::migration::SwitchTiming;
use sakuya_link::{BindingId, LinkId};

use super::{
    admission::{path_challenge, ping},
    connection::{OTHER_SERVER_IDS, ObservedLinkPathRole, Peer},
    fallback::{expanded, moves_on_purpose, moves_to, new_connection_id_retiring, run_to},
    minimum::{challenge, respond},
    port_change::challenged,
};
use crate::{
    common::{self, TestAdmission, TestLinkId, ms},
    fixtures::{CLIENT_DCID, link},
};

/// A peer that retired all its connection IDs but two, the numbers 3 and 4,
/// as many as the least active_connection_id_limit allows.
fn with_two_connection_ids() -> Peer {
    let mut peer = Peer::connected();
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    let first = peer.original.clone();
    peer.receive(&first, &expanded(new_connection_id_retiring(4, 3)));
    peer
}

/// The connection IDs of the peer that the 1-RTT packets over `link` were
/// sent to.
fn sent_to(link: &TestLinkId) -> Vec<Vec<u8>> {
    let mut ids: Vec<_> = common::take_sent()
        .into_iter()
        .zip(common::take_sent_markings())
        .filter(|((_, datagram), (over, _))| over == link && datagram[0] & 0x80 == 0)
        .map(|((_, datagram), _)| datagram[1..9].to_vec())
        .collect();
    ids.dedup();
    ids
}

// A NAT gives the peer one address after another, sooner than the link paths
// it left end.
#[test]
fn a_peer_whose_address_keeps_changing_is_still_sent_to() {
    let mut peer = with_two_connection_ids();
    for _ in 0..5 {
        run_to(&mut peer, common::now() + ms(500));
        peer.sent();
        let next = link();
        moves_to(&mut peer, &next);
        let (_, data) = challenge(&peer.sent(), &next);
        respond(&mut peer, &next, data);
    }
}

#[test]
fn a_change_of_the_peers_address_alone_keeps_the_connection_id_it_is_sent_to() {
    let mut peer = with_two_connection_ids();
    let first = peer.original.clone();
    peer.receive(&first, &ping());
    run_to(&mut peer, common::now() + ms(100));
    let id = sent_to(&first).pop().expect("the peer is acknowledged");
    let next = link();
    moves_to(&mut peer, &next);
    assert_eq!(sent_to(&next), [id]);
}

#[test]
fn a_peer_that_moves_to_another_connection_id_is_sent_to_another_of_its_own() {
    let mut peer = with_two_connection_ids();
    let first = peer.original.clone();
    peer.receive(&first, &ping());
    run_to(&mut peer, common::now() + ms(100));
    let id = sent_to(&first).pop().expect("the peer is acknowledged");
    let second = link();
    moves_on_purpose(&mut peer, &second, &OTHER_SERVER_IDS[0]);
    let other = sent_to(&second);
    assert_eq!(other.len(), 1);
    assert_ne!(other[0], id);

    // it has none left to use at a third address
    let third = link();
    moves_on_purpose(&mut peer, &third, &OTHER_SERVER_IDS[1]);
    assert!(sent_to(&third).is_empty());
}

// RFC 9000 §9.3.3: the peer may be at the address left still, its packets
// copied to the new one by an attacker.
#[test]
fn a_link_path_left_with_the_last_connection_id_is_challenged_as_the_next_one_is() {
    for timing in [SwitchTiming::Now, SwitchTiming::AfterValidation] {
        let mut peer = with_two_connection_ids();
        let first = peer.original.clone();
        peer.receive(&first, &ping());
        run_to(&mut peer, common::now() + ms(100));
        // each of the two is in use at an address
        let second = link();
        moves_on_purpose(&mut peer, &second, &CLIENT_DCID);
        run_to(&mut peer, common::now() + ms(100));
        peer.sent();

        common::set_migration(TestAdmission::Accept, timing);
        let third = link();
        peer.receive_to(&third, &CLIENT_DCID, &expanded(ping()));
        let sent = peer.sent();
        assert!(challenged(&sent, &third), "{timing:?}");
        assert!(challenged(&sent, &second), "{timing:?}");
    }
}

// The connection ID is that of the address probed, not of the active one.
#[test]
fn a_change_of_address_after_the_peer_probed_keeps_the_connection_id_the_probe_was_answered_to() {
    let mut peer = with_two_connection_ids();
    let first = peer.original.clone();
    peer.receive(&first, &ping());
    run_to(&mut peer, common::now() + ms(100));
    let second = link();
    peer.receive_to(&second, &CLIENT_DCID, &expanded(path_challenge()));
    let probed = sent_to(&second);
    assert_eq!(probed.len(), 1);

    let third = link();
    moves_on_purpose(&mut peer, &third, &CLIENT_DCID);
    assert_eq!(sent_to(&third), probed);
}

#[test]
fn a_connection_id_in_use_at_two_addresses_outlives_the_first_to_be_given_up() {
    let mut peer = with_two_connection_ids();
    let first = peer.original.clone();
    peer.receive(&first, &ping());
    run_to(&mut peer, common::now() + ms(100));
    let id = sent_to(&first).pop().expect("the peer is acknowledged");
    let next = link();
    moves_to(&mut peer, &next);
    // the peer never left
    peer.receive(&first, &ping());
    assert_eq!(peer.role(&first), Some(ObservedLinkPathRole::Active));
    run_to(&mut peer, common::now() + ms(10_000));
    assert_eq!(peer.role(&next), None);
    common::take_sent();
    common::take_sent_markings();
    peer.receive(&first, &ping());
    run_to(&mut peer, common::now() + ms(100));
    assert_eq!(sent_to(&first), [id]);
}

// RFC 9000 §9.5 lets a connection ID stay in use only while it is sent to
// from the same local address.
#[test]
fn a_connection_id_is_not_kept_at_another_local_address() {
    let mut peer = with_two_connection_ids();
    let first = peer.original.clone();
    peer.receive(&first, &ping());
    run_to(&mut peer, common::now() + ms(100));
    let id = sent_to(&first).pop().expect("the peer is acknowledged");
    let elsewhere = LinkId::new::<()>(1, common::no_address(), &BindingId::new());
    peer.receive(&elsewhere, &expanded(ping()));
    let other = sent_to(&elsewhere);
    assert_eq!(other.len(), 1);
    assert_ne!(other[0], id);
}
