//! What becomes of the packets of a recovery layer that ends, away from the
//! link path that sent them or with the connection.

use bytes::Bytes;
use kasen_handshake::crypto_stream::CryptoLevel;
use nitori_driver::{driver::ViewField, request::NodeRequest};
use sakuya_connection::{
    kind::{LinkPathRequest, Open, RecoveryStart},
    share::SoleLogicalPath,
    v1::{self, crypto::send::CryptoSender, driver_declarations::PathSendJournalsOf},
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind::ApplicationData, send_journals::SendJournals,
};
use sakuya_test_support::connection_driver::ServerChoices;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    frame::{
        Frame,
        retire_connection_id::{RetireConnectionIdFrame, codec::write_retire_connection_id_frame},
    },
    packet_number::PacketNumber,
};

use super::{
    admission::{path_challenge, ping},
    connection::{ObservedLinkPathRole, Parts, Peer, Sent, ServerPath, link_at},
    ecn::{acknowledge, move_recovery},
    moved_recovery::Acknowledging,
};
use crate::{
    common::{self, SendOutcome, TestLinkId, advance_to, ms},
    fixtures::link,
};

/// The oldest ack-eliciting packet the server sent whose content did not go
/// back and that is neither acknowledged nor declared lost.
fn oldest_unsettled(peer: &mut Peer) -> Option<PacketNumber> {
    peer.server
        .operate(&ServerPath::at(SoleLogicalPath), |mut view| {
            ViewField::<PathSendJournalsOf<ServerChoices, Parts>>::field_mut(&mut view)
                .journals_mut()
                .get_mut(ApplicationData)
                .unwrap()
                .hand_back_oldest_ack_eliciting_content()
                .map(|record| record.number)
        })
        .unwrap()
        .unwrap()
}

/// A connected server with `others` more link paths, everything acknowledged.
fn settled_with(others: usize) -> (Peer, Vec<TestLinkId>) {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let mut client = Acknowledging::default();
    let others: Vec<TestLinkId> = (0..others).map(|_| link()).collect();
    for other in &others {
        peer.receive(other, &path_challenge());
        client.arrived(&peer.sent());
    }
    peer.receive(&original, &path_challenge());
    client.settle(&mut peer, &original);
    (peer, others)
}

/// The peer retires a connection ID, which the server answers with a
/// NEW_CONNECTION_ID frame.
fn retire_a_connection_id(peer: &mut Peer) {
    let mut payload = Vec::new();
    write_retire_connection_id_frame(
        &mut payload,
        RetireConnectionIdFrame::new(VarIntField::shortest(VarInt::from_u32(1))),
    );
    let original = peer.original.clone();
    peer.receive(&original, &payload);
}

/// The sequence numbers of the connection IDs `packet` gives.
fn issued(packet: &Sent) -> Vec<u64> {
    packet
        .frames
        .iter()
        .filter_map(|frame| match frame {
            Frame::NewConnectionId(new) => Some(new.sequence_number().get().get()),
            _ => None,
        })
        .collect()
}

/// The only packet of `sent`, and the connection ID it gives.
fn only_issuing(sent: &[Sent]) -> (PacketNumber, u64) {
    let [packet] = sent else {
        panic!("{} packets instead of one", sent.len());
    };
    let [sequence] = issued(packet)[..] else {
        panic!("the packet gives {:?}", issued(packet));
    };
    (packet.number, sequence)
}

/// Moves the recovery layer of the first link path along `others` and ends the
/// last of them, with the layer. The first link path gets a new layer.
fn ends_away_from_home(peer: &mut Peer, others: &[TestLinkId]) {
    let original = peer.original.clone();
    let mut at = original.clone();
    for other in others {
        move_recovery(peer, &at, other);
        at = other.clone();
    }
    common::end_link(&at);
    peer.pending();
    let home = link_at(&original);
    peer.server
        .operate(&home, |view| {
            view.requests.push(NodeRequest::new(
                home.clone(),
                LinkPathRequest::AddRecovery(RecoveryStart { initial_rtt: None }),
            ));
        })
        .unwrap()
        .unwrap();
}

/// Lets the first link path send and have acknowledged many packets. Whether
/// one of them gives the connection ID `sequence`.
fn is_given_again(peer: &mut Peer, sequence: u64) -> bool {
    let original = peer.original.clone();
    let mut given = false;
    for _ in 0..20 {
        advance_to(common::now() + ms(2));
        peer.receive(&original, &path_challenge());
        for packet in peer.sent() {
            given |= issued(&packet).contains(&sequence);
            acknowledge(peer, &original, packet.number, 0, 0);
        }
    }
    given
}

/// A packet of the first link path is lost, and the recovery layer moves
/// `moves` times and ends.
fn lost_before_the_layer_ends(moves: usize) {
    let (mut peer, others) = settled_with(moves);
    retire_a_connection_id(&mut peer);
    let (lost, sequence) = only_issuing(&peer.sent());
    ends_away_from_home(&mut peer, &others);
    assert!(is_given_again(&mut peer, sequence));
    assert_ne!(oldest_unsettled(&mut peer), Some(lost));
}

#[test]
fn what_was_lost_before_the_layer_moved_is_sent_again_after_the_new_link_path_ends() {
    lost_before_the_layer_ends(1);
}

#[test]
fn what_was_lost_before_the_layer_moved_twice_is_sent_again_after_the_last_ends() {
    lost_before_the_layer_ends(2);
}

#[test]
fn an_early_ack_survives_the_end_of_the_recovery_layer() {
    let (mut peer, others) = settled_with(1);
    let original = peer.original.clone();
    common::watch_next_held_batch();
    common::plan_sends([SendOutcome::Hold(usize::MAX)]);
    retire_a_connection_id(&mut peer);
    assert!(peer.sent().is_empty());
    let next = peer.held_number();
    acknowledge(&mut peer, &original, next, 0, 0);
    ends_away_from_home(&mut peer, &others);
    common::release_held_send();
    peer.pending();
    let (taken, sequence) = only_issuing(&peer.sent());
    assert_eq!(taken, next);
    assert!(!is_given_again(&mut peer, sequence));
}

#[test]
fn an_early_ack_delivers_the_connection_id_when_the_holding_link_ends() {
    use sakuya_connection::{
        connection_id::local::PendingNewConnectionIds, v1::connection_ids::PathLocalConnectionIdsOf,
    };

    let (mut peer, others) = settled_with(1);
    let original = peer.original.clone();
    let active = &others[0];
    let path = ServerPath::at(SoleLogicalPath);
    let sequence = peer
        .server
        .operate(&path, |view| {
            ViewField::<PathLocalConnectionIdsOf<ServerChoices>>::field(&view)
                .local_strategy()
                .next_sequence_number()
                .unwrap()
                .get()
        })
        .unwrap()
        .unwrap();
    common::watch_next_held_batch();
    common::plan_sends([SendOutcome::Hold(usize::MAX)]);
    retire_a_connection_id(&mut peer);
    assert!(peer.sent().is_empty());
    let held = peer.held_number();
    acknowledge(&mut peer, &original, held, 0, 0);

    // Leave the send pending until the sending link path itself is gone.
    super::fallback::moves_to(&mut peer, active);
    assert!(peer.role(&original).is_some());
    assert!(
        peer.sent()
            .iter()
            .all(|packet| packet.link == *active && !issued(packet).contains(&sequence))
    );
    common::end_link(&original);
    peer.pending();
    assert_eq!(peer.role(&original), None);
    advance_to(common::now() + ms(2));
    peer.receive(active, &super::fallback::expanded(path_challenge()));
    let sent = peer.sent();
    assert!(sent.iter().any(|packet| packet.link == *active));
    let repeated: Vec<_> = sent.iter().flat_map(issued).collect();
    assert!(
        !repeated.contains(&sequence),
        "sent ID {sequence} again: {repeated:?}"
    );

    // A later loss report would requeue an ID still in flight. Only delivery
    // protects the active ID against it, even if its packet record is gone.
    peer.server
        .operate(&path, |mut view| {
            let ids = ViewField::<PathLocalConnectionIdsOf<ServerChoices>>::field_mut(&mut view)
                .local_strategy_mut();
            assert!(ids.inner().active().any(|(id, _)| id == sequence));
            ids.on_lost(sequence);
            assert!(ids.peek_pending(sequence).is_none());
        })
        .unwrap()
        .unwrap();
}

/// The link of the first link path takes a datagram only after the recovery
/// layer it was sealed under ended on another link path.
#[test]
fn what_a_link_takes_after_its_recovery_layer_ended_is_sent_again() {
    let (mut peer, others) = settled_with(1);
    let original = peer.original.clone();
    common::plan_sends([SendOutcome::Hold(usize::MAX)]);
    retire_a_connection_id(&mut peer);
    assert!(peer.sent().is_empty(), "the link holds it");

    ends_away_from_home(&mut peer, &others);
    assert!(peer.sent().is_empty(), "the link still holds it");
    common::release_held_send();
    peer.pending();
    let sent = peer.sent();
    let first = sent.first().expect("the link took it");
    assert_eq!(first.link, original);
    let taken = first.number;
    let [sequence] = issued(first)[..] else {
        panic!("the packet gives {:?}", issued(first));
    };
    let at_once = sent[1..]
        .iter()
        .any(|packet| issued(packet).contains(&sequence));
    assert!(at_once || is_given_again(&mut peer, sequence));
    assert_ne!(oldest_unsettled(&mut peer), Some(taken));
}

/// As above, when another link path became the active one meanwhile: it
/// sends the content without waiting for anything else. The datagram has no
/// ACK frame, whose loss would wake every link path by itself.
#[test]
fn what_a_link_takes_after_its_recovery_layer_ended_is_sent_by_the_active_link_path() {
    let (mut peer, others) = settled_with(1);
    let original = peer.original.clone();
    let active = others[0].clone();
    // more than one datagram takes: the ACK frame goes in the first, which
    // the link takes, and the rest in one the link holds
    peer.server
        .operate(&Open::<ServerChoices, Parts>::at(), |mut view| {
            let crypto =
                ViewField::<CryptoSender<v1::CryptoSendBufferOf<ServerChoices>>>::field_mut(
                    &mut view,
                );
            crypto.move_output_to(CryptoLevel::OneRtt);
            let _ = crypto
                .write(Bytes::from_static(&[0; MIN_DATAGRAM_SIZE + 100]))
                .unwrap();
        })
        .unwrap()
        .unwrap();
    common::plan_sends([SendOutcome::Accept(1), SendOutcome::Hold(usize::MAX)]);
    // the second one is acknowledged at once
    for _ in 0..2 {
        peer.receive(&original, &ping());
    }
    let sent = peer.sent();
    let [taken] = &sent[..] else {
        panic!("{} packets instead of one", sent.len());
    };

    move_recovery(&mut peer, &original, &active);
    acknowledge(&mut peer, &active, taken.number, 0, 0);
    // not a probing packet each, so that the peer moves; they also let the
    // server send more to an address that is not validated
    for _ in 0..40 {
        peer.receive(&active, &ping());
    }
    assert_eq!(peer.role(&active), Some(ObservedLinkPathRole::Active));
    let at = link_at(&active);
    peer.server
        .operate(&at, |view| {
            for request in [
                LinkPathRequest::EndRecovery,
                LinkPathRequest::AddRecovery(RecoveryStart { initial_rtt: None }),
            ] {
                view.requests.push(NodeRequest::new(at.clone(), request));
            }
        })
        .unwrap()
        .unwrap();
    peer.pending();
    let before = peer.sent();
    assert!(before.iter().all(|packet| packet.link == active));
    assert!(
        before
            .iter()
            .all(|packet| crypto_offsets(packet).is_empty())
    );

    common::release_held_send();
    peer.pending();
    let sent = peer.sent();
    let (first, later) = sent.split_first().expect("the link took it");
    assert_eq!(first.link, original);
    let [offset] = crypto_offsets(first)[..] else {
        panic!("the packet has CRYPTO at {:?}", crypto_offsets(first));
    };
    assert!(
        !first
            .frames
            .iter()
            .any(|frame| matches!(frame, Frame::Ack(_)))
    );
    assert!(
        later
            .iter()
            .any(|packet| packet.link == active && crypto_offsets(packet).contains(&offset))
    );
}

/// The offsets of the CRYPTO frames of `packet`.
fn crypto_offsets(packet: &Sent) -> Vec<u64> {
    packet
        .frames
        .iter()
        .filter_map(|frame| match frame {
            Frame::Crypto(crypto) => Some(crypto.offset().get().get()),
            _ => None,
        })
        .collect()
}

/// The connection closed while the link held the datagram.
#[test]
fn what_a_link_takes_from_a_closing_connection_is_declared_lost() {
    let (mut peer, _) = settled_with(0);
    let original = peer.original.clone();
    common::plan_sends([SendOutcome::Hold(usize::MAX)]);
    retire_a_connection_id(&mut peer);
    // HANDSHAKE_DONE, which a server must not receive
    peer.receive(&original, &[0x1e]);
    assert!(!peer.recovery(&original));
    assert!(peer.sent().is_empty(), "the link still holds it");
    common::release_held_send();
    peer.pending();
    let sent = peer.sent();
    let first = sent.first().expect("the link took it");
    assert_eq!(issued(first).len(), 1);
    assert_ne!(oldest_unsettled(&mut peer), Some(first.number));
}

/// The recovery layer ends because the connection closes with `frame`: what it
/// watched is dropped, not declared lost.
fn in_flight_at_the_close(frame: &[u8]) {
    let (mut peer, _) = settled_with(0);
    let original = peer.original.clone();
    retire_a_connection_id(&mut peer);
    let (number, _) = only_issuing(&peer.sent());
    peer.receive(&original, frame);
    assert!(!peer.recovery(&original));
    assert_eq!(oldest_unsettled(&mut peer), Some(number));
}

/// HANDSHAKE_DONE, which a server must not receive.
#[test]
fn a_closing_connection_declares_nothing_lost() {
    in_flight_at_the_close(&[0x1e]);
}

/// CONNECTION_CLOSE with no error and no reason.
#[test]
fn a_draining_connection_declares_nothing_lost() {
    in_flight_at_the_close(&[0x1c, 0, 0, 0]);
}
