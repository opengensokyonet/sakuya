//! A recovery layer that moved to another link path settles what was sealed
//! under it before.

use std::time::Duration;

use nitori_driver::{driver::ViewField, request::NodeRequest};
use sakuya_connection::{
    kind::{LinkPathRequest, LogicalPathRequest, RecoveryStart},
    share::SoleLogicalPath,
    v1::recovery::LinkPathCongestionState,
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    frame::ack::{AckFrame, codec::write_ack_frame},
    packet_number::PacketNumber,
};

use super::{
    admission::{path_challenge, ping},
    connection::{ObservedLinkPathRole, Peer, Sent, ServerPath, link_at, recovery_at},
    ecn::{acknowledge, move_recovery},
};
use crate::{
    common::{self, SendOutcome, TestLinkId, advance_to, ms},
    fixtures::{link, link_to},
};

/// The bytes in flight at the recovery layer of `link`, and the size of the
/// datagram size probe that awaits its result.
fn flight(peer: &mut Peer, link: &TestLinkId) -> (usize, Option<usize>) {
    peer.server
        .operate(&recovery_at(link), |view| {
            let state = ViewField::<LinkPathCongestionState<Duration>>::field(&view);
            (state.bytes_in_flight(), state.pmtu_probe_awaited())
        })
        .unwrap()
        .expect("the link path has a recovery layer")
}

/// The size of the datagrams of `sent` that went over `link`.
fn size_over(link: &TestLinkId, sent: &[Sent]) -> usize {
    sent.iter()
        .filter(|packet| packet.link == *link)
        .map(|packet| packet.size)
        .sum()
}

/// The peer acknowledges every packet up to the largest that arrived.
#[derive(Default)]
pub(super) struct Acknowledging(Option<PacketNumber>);

impl Acknowledging {
    /// The sizes of the datagrams that arrived since the last call.
    fn take(&mut self, peer: &mut Peer) -> Vec<usize> {
        let sent = peer.sent();
        self.arrived(&sent);
        sent.iter().map(|packet| packet.size).collect()
    }

    /// The peer received `sent`.
    pub(super) fn arrived(&mut self, sent: &[Sent]) {
        self.0 = sent.iter().map(|packet| packet.number).chain(self.0).max();
    }

    pub(super) fn acknowledge(&self, peer: &mut Peer, over: &TestLinkId) {
        peer.receive(over, &self.ack());
    }

    /// An ACK frame for every packet up to the largest that arrived.
    fn ack(&self) -> Vec<u8> {
        let largest = self.0.expect("a packet arrived");
        let ack = AckFrame::from_packet_ranges(
            [PacketNumber::new(0).unwrap()..=largest],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap();
        let mut payload = Vec::new();
        write_ack_frame(&mut payload, ack);
        payload
    }

    /// Lets the link `over` hold an answer and a datagram size probe in one
    /// batch, of which it takes `count` datagrams when released. Everything
    /// before them arrived and was acknowledged. The size of the probe.
    fn await_probe_held(&mut self, peer: &mut Peer, over: &TestLinkId, count: usize) -> usize {
        for _ in 0..20 {
            advance_to(common::now() + ms(1));
            self.take(peer);
            common::plan_sends([SendOutcome::Hold(count)]);
            // the ACK settles the probe before, which makes room for the next
            let payload = [self.ack(), path_challenge()].concat();
            peer.receive(over, &payload);
            assert!(peer.sent().is_empty(), "the link holds what answers");
            if let Some(probe) = flight(peer, over).1 {
                return probe;
            }
            common::release_held_send();
            peer.pending();
        }
        panic!("the active link path does not probe");
    }

    /// Acknowledge until the server sends nothing more.
    pub(super) fn settle(&mut self, peer: &mut Peer, over: &TestLinkId) {
        for _ in 0..12 {
            advance_to(common::now() + ms(1));
            peer.pending();
            if self.take(peer).is_empty() {
                return;
            }
            self.acknowledge(peer, over);
        }
        panic!("the server keeps sending");
    }
}

fn add_replacement(peer: &mut Peer, original: &TestLinkId) {
    let at = link_at(original);
    peer.server
        .operate(&at, |view| {
            view.requests.push(NodeRequest::new(
                at.clone(),
                LinkPathRequest::AddRecovery(RecoveryStart { initial_rtt: None }),
            ));
        })
        .unwrap()
        .unwrap();
    assert_eq!(flight(peer, original).0, 0);
}

/// Moves the recovery layer of the first link path to another one while the
/// link holds a datagram sealed on the first. `replaced` gives the first a
/// new recovery layer before the link takes the datagram.
fn moved_while_the_link_holds_a_datagram(replaced: bool) {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let candidate = link();
    let mut client = Acknowledging::default();
    peer.receive(&candidate, &path_challenge());
    client.take(&mut peer);
    peer.receive(&original, &path_challenge());
    client.settle(&mut peer, &original);
    assert_eq!(flight(&mut peer, &original).0, 0);

    common::plan_sends([SendOutcome::Hold(usize::MAX)]);
    peer.receive(&original, &path_challenge());
    assert!(peer.sent().is_empty(), "the link holds it");
    let held = flight(&mut peer, &original).0;
    assert!(held > 0);

    move_recovery(&mut peer, &original, &candidate);
    if replaced {
        add_replacement(&mut peer, &original);
    }
    assert_eq!(flight(&mut peer, &candidate).0, held);
    let before = peer.rtt(&candidate);
    let replacement = replaced.then(|| peer.rtt(&original));

    common::release_held_send();
    peer.pending();
    assert!(!client.take(&mut peer).is_empty());
    assert_eq!(flight(&mut peer, &candidate).0, held);
    advance_to(common::now() + ms(7));
    client.acknowledge(&mut peer, &candidate);
    // the ACK made the candidate active, which sends to validate both
    let since = size_over(&candidate, &peer.sent());
    assert_eq!(
        flight(&mut peer, &candidate).0,
        since,
        "every earlier packet was acknowledged"
    );
    assert_ne!(before.latest, ms(7));
    assert_eq!(peer.rtt(&candidate).latest, ms(7));
    if let Some(replacement) = replacement {
        assert_eq!(peer.rtt(&original), replacement, "it sent nothing");
    }
}

#[test]
fn an_ack_of_a_packet_sent_before_the_port_changed_gives_one_rtt_sample() {
    let [original, new] = [4433, 4434].map(|port| link_to(([192, 0, 2, 1], port).into()));
    let mut peer = Peer::connected_from(original.clone());
    peer.sent();
    common::set_recovery_kept(true);
    peer.receive(&original, &path_challenge());
    let number = peer
        .sent()
        .iter()
        .map(|packet| packet.number)
        .max()
        .expect("the server answered the challenge");
    advance_to(common::now() + ms(2));
    peer.receive(&new, &ping());
    assert_eq!(peer.role(&new), Some(ObservedLinkPathRole::Active));
    assert!(!peer.recovery(&original));
    let before = peer.rtt(&new);
    assert_ne!(before.latest, ms(9));

    advance_to(common::now() + ms(7));
    acknowledge(&mut peer, &new, number, 0, 0);
    let sampled = peer.rtt(&new);
    assert_eq!(sampled.latest, ms(9));

    advance_to(common::now() + ms(1));
    acknowledge(&mut peer, &new, number, 0, 0);
    assert_eq!(peer.rtt(&new), sampled, "nothing is newly acknowledged");
}

#[test]
fn a_datagram_the_link_holds_while_its_recovery_layer_moves_leaves_the_bytes_in_flight() {
    moved_while_the_link_holds_a_datagram(false);
}

#[test]
fn a_datagram_is_not_settled_at_the_recovery_layer_that_replaced_its_own() {
    moved_while_the_link_holds_a_datagram(true);
}

#[test]
fn acknowledging_a_moved_probe_leaves_the_replacement_waiting_for_its_own_probe() {
    let mut peer = Peer::connected_over(1452);
    let original = peer.original.clone();
    let candidate = link();
    let mut client = Acknowledging::default();
    peer.receive(&candidate, &path_challenge());
    let probe = client.await_probe_held(&mut peer, &original, usize::MAX);
    assert!(probe > MIN_DATAGRAM_SIZE);
    move_recovery(&mut peer, &original, &candidate);
    assert_eq!(flight(&mut peer, &candidate).1, Some(probe));

    // Leave room above the old probe even if it was near the old ceiling.
    common::set_link_ceiling(&original, 1500);
    add_replacement(&mut peer, &original);
    common::report_link_ceiling_changed(&original);
    common::release_held_send();
    peer.pending();
    let mut sent = peer.sent();
    let number = sent
        .iter()
        .find(|packet| packet.link == original && packet.size == probe)
        .expect("the link accepted the held probe")
        .number;
    peer.receive(&original, &path_challenge());
    sent.extend(peer.sent());
    assert!(
        sent.iter()
            .any(|packet| packet.link == original && packet.size == 1350)
    );
    assert_eq!(flight(&mut peer, &original).1, Some(1350));

    // The replacement still probes halfway from 1200 to 1500. Crediting
    // the old probe to it would make it send a larger one.
    advance_to(common::now() + ms(1));
    acknowledge(&mut peer, &original, number, 0, 0);
    assert_eq!(flight(&mut peer, &candidate).1, None);
    assert_eq!(flight(&mut peer, &original).1, Some(1350));
}

/// The recovery layer sends over its new link path before the link of the old
/// one takes the datagram it holds, which has a smaller packet number: each is
/// acknowledged by its own number.
#[test]
fn a_datagram_taken_after_later_ones_is_acknowledged_by_its_own_number() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let candidate = link();
    let mut client = Acknowledging::default();
    peer.receive(&candidate, &path_challenge());
    client.take(&mut peer);
    peer.receive(&original, &path_challenge());
    client.settle(&mut peer, &original);
    common::plan_sends([SendOutcome::Hold(usize::MAX)]);
    peer.receive(&original, &path_challenge());
    assert!(peer.sent().is_empty(), "the link holds it");
    let held = flight(&mut peer, &original).0;
    move_recovery(&mut peer, &original, &candidate);

    peer.receive(&candidate, &path_challenge());
    let later = peer.sent();
    let [later] = &later[..] else {
        panic!("one answer: {}", later.len());
    };
    assert_eq!(flight(&mut peer, &candidate).0, held + later.size);
    common::release_held_send();
    peer.pending();
    let late = peer.sent();
    let [late] = &late[..] else {
        panic!("one held datagram: {}", late.len());
    };
    assert!(late.number < later.number);

    let mut since = 0;
    for (acknowledged, left) in [(later.number, held), (late.number, 0)] {
        acknowledge(&mut peer, &candidate, acknowledged, 0, 0);
        since += size_over(&candidate, &peer.sent());
        assert_eq!(flight(&mut peer, &candidate).0, left + since);
    }
}

/// The link of the former link path ends while it holds a datagram.
#[test]
fn a_datagram_held_by_a_link_that_ends_after_its_recovery_layer_moved_is_not_in_flight() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let candidate = link();
    let mut client = Acknowledging::default();
    peer.receive(&candidate, &path_challenge());
    client.take(&mut peer);
    peer.receive(&original, &path_challenge());
    client.settle(&mut peer, &original);
    common::plan_sends([SendOutcome::Hold(usize::MAX)]);
    peer.receive(&original, &path_challenge());
    assert!(peer.sent().is_empty(), "the link holds it");
    let held = flight(&mut peer, &original).0;
    move_recovery(&mut peer, &original, &candidate);
    assert_eq!(flight(&mut peer, &candidate).0, held);

    common::end_link(&original);
    peer.pending();
    assert_eq!(peer.role(&original), None);
    let since = size_over(&candidate, &peer.sent());
    assert_eq!(flight(&mut peer, &candidate).0, since);
}

/// The recovery layer returns to its first link path and the other one ends
/// in one step, as after a migration whose validation failed, while the link
/// of the other holds a datagram.
#[test]
fn a_datagram_held_on_a_link_path_that_ends_as_its_recovery_layer_returns_is_not_in_flight() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let candidate = link();
    let mut client = Acknowledging::default();
    peer.receive(&candidate, &path_challenge());
    client.take(&mut peer);
    peer.receive(&original, &path_challenge());
    client.settle(&mut peer, &original);
    move_recovery(&mut peer, &original, &candidate);
    common::plan_sends([SendOutcome::Hold(usize::MAX)]);
    peer.receive(&candidate, &path_challenge());
    assert!(peer.sent().is_empty(), "the link holds it");
    let held = flight(&mut peer, &candidate).0;
    assert!(held > 0);

    let path = ServerPath::at(SoleLogicalPath);
    peer.server
        .operate(&path, |view| {
            for request in [
                LogicalPathRequest::MoveRecovery {
                    from: candidate.clone(),
                    to: original.clone(),
                },
                LogicalPathRequest::EndLinkPath(candidate.clone()),
            ] {
                view.requests.push(NodeRequest::new(path.clone(), request));
            }
        })
        .unwrap()
        .unwrap();
    peer.pending();
    assert_eq!(peer.role(&candidate), None);
    let since = size_over(&original, &peer.sent());
    assert_eq!(flight(&mut peer, &original).0, since);
}

/// The link took the first datagram of a batch, and holds the datagram size
/// probe after it when it ends.
#[test]
fn a_datagram_size_probe_left_with_a_link_that_ends_after_its_recovery_layer_moved_was_not_sent() {
    let mut peer = Peer::connected_over(1452);
    let original = peer.original.clone();
    let candidate = link();
    let mut client = Acknowledging::default();
    peer.receive(&candidate, &path_challenge());
    let probe = client.await_probe_held(&mut peer, &original, 1);
    assert!(probe > MIN_DATAGRAM_SIZE);
    let held = flight(&mut peer, &original).0;
    common::plan_sends([SendOutcome::Hold(usize::MAX)]);
    common::release_held_send();
    peer.pending();
    let taken = peer.sent();
    let [taken] = &taken[..] else {
        panic!("one datagram taken: {}", taken.len());
    };
    assert!(taken.size < probe);
    assert_eq!(flight(&mut peer, &original), (held, Some(probe)));

    move_recovery(&mut peer, &original, &candidate);
    assert_eq!(flight(&mut peer, &candidate), (held, Some(probe)));
    common::end_link(&original);
    peer.pending();
    assert_eq!(peer.role(&original), None);
    let since = size_over(&candidate, &peer.sent());
    assert_eq!(flight(&mut peer, &candidate), (taken.size + since, None));
}

/// The link refused a whole filling: the call waits with the datagram it
/// filled meanwhile, which no link holds.
#[test]
fn a_datagram_left_in_the_pause_after_refusals_when_its_link_ends_is_not_in_flight() {
    let mut peer = Peer::connected_over(1452);
    let original = peer.original.clone();
    let candidate = link();
    let mut client = Acknowledging::default();
    peer.receive(&candidate, &path_challenge());
    // two datagrams in one filling: an answer and a datagram size probe
    client.await_probe_held(&mut peer, &original, usize::MAX);
    // its answer joins the batch once the link refused the first datagram
    peer.receive(&original, &path_challenge());
    common::refuse_every_send();
    common::release_held_send();
    peer.pending();
    assert_eq!(common::take_refused(), 2);
    common::stop_refusing();
    peer.pending();
    assert!(peer.sent().is_empty(), "the call pauses");
    let left = flight(&mut peer, &original).0;
    assert!(left > 0);

    move_recovery(&mut peer, &original, &candidate);
    assert_eq!(flight(&mut peer, &candidate).0, left);
    common::end_link(&original);
    peer.pending();
    assert_eq!(peer.role(&original), None);
    let since = size_over(&candidate, &peer.sent());
    assert_eq!(flight(&mut peer, &candidate).0, since);
}

/// The held datagram fills the congestion window, so nothing goes over the
/// new link path until the old one ends.
#[test]
fn what_a_link_held_when_it_ended_makes_room_for_what_waits() {
    // one answer more than `answers` over the first link path, the last one
    // held by the link; whether that one was sealed
    let blocked_after = |answers: usize| {
        let mut peer = Peer::connected();
        let original = peer.original.clone();
        let candidate = link();
        let mut client = Acknowledging::default();
        peer.receive(&candidate, &path_challenge());
        client.take(&mut peer);
        peer.receive(&original, &path_challenge());
        client.settle(&mut peer, &original);
        for _ in 0..answers {
            peer.receive(&original, &path_challenge());
            advance_to(common::now() + ms(1));
            peer.pending();
            peer.sent();
        }
        let before = flight(&mut peer, &original).0;
        common::plan_sends([SendOutcome::Hold(usize::MAX)]);
        peer.receive(&original, &path_challenge());
        let sealed = flight(&mut peer, &original).0 > before;
        (peer, original, candidate, sealed)
    };
    let fits = (0..100)
        .find(|&answers| !blocked_after(answers).3)
        .expect("the window fills");
    let (mut peer, original, candidate, sealed) = blocked_after(fits - 1);
    assert!(sealed && peer.sent().is_empty(), "the link holds the last");

    move_recovery(&mut peer, &original, &candidate);
    peer.receive(&candidate, &path_challenge());
    assert!(peer.sent().is_empty(), "the window is full");
    common::end_link(&original);
    peer.pending();
    assert!(size_over(&candidate, &peer.sent()) > 0);
}

#[test]
fn a_datagram_size_probe_acknowledged_after_its_recovery_layer_moved_is_settled() {
    let mut peer = Peer::connected_over(1452);
    let original = peer.original.clone();
    let candidate = link();
    let mut client = Acknowledging::default();
    peer.receive(&candidate, &path_challenge());
    let probe = (0..20)
        .find_map(|_| {
            advance_to(common::now() + ms(1));
            peer.receive(&original, &path_challenge());
            client.take(&mut peer);
            let probe = flight(&mut peer, &original).1;
            if probe.is_none() {
                client.acknowledge(&mut peer, &original);
            }
            probe
        })
        .expect("the active link path probes");
    assert!(probe > MIN_DATAGRAM_SIZE);

    move_recovery(&mut peer, &original, &candidate);
    assert_eq!(flight(&mut peer, &candidate).1, Some(probe));
    advance_to(common::now() + ms(1));
    client.acknowledge(&mut peer, &candidate);
    assert_ne!(flight(&mut peer, &candidate).1, Some(probe));
}
