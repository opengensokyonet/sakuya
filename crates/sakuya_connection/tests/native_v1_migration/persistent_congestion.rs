//! Acknowledgments between losses on one link path (RFC 9002 §7.6.2).

use sakuya_connection::v1::migration::SwitchTiming;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::{
    loss::{LossThresholds, loss_delay},
    packet_number_space::PacketNumberSpaceKind::ApplicationData,
    persistent_congestion::persistent_congestion_duration,
};
use sakuya_wire_v1::{frame::Frame, packet_number::PacketNumber, role::Role};

use super::{
    admission::{path_challenge, ping},
    connection::{Peer, Sent},
    ecn::acknowledge,
    fallback::moves_to,
    moved_recovery::Acknowledging,
};
use crate::{
    common::{self, SendOutcome, TestAdmission, TestLinkId, advance_to, events, ms},
    fixtures::link,
};

/// An ack-eliciting answer, possibly sent alongside probe datagrams.
fn answer(peer: &mut Peer) -> Sent {
    peer.receive(&peer.original.clone(), &path_challenge());
    peer.sent()
        .into_iter()
        .find(|packet| {
            packet
                .frames
                .windows(2)
                .any(|pair| matches!(pair, [Frame::PathResponse(_), Frame::Ping(_)]))
        })
        .expect("the server answered with PATH_RESPONSE and PING")
}

/// The server's packets declared lost so far.
fn lost() -> Vec<u64> {
    events::recorded(Role::Server)
        .into_iter()
        .filter_map(|event| match event {
            events::Recorded::Lost {
                space: ApplicationData,
                number,
                ..
            } => Some(number),
            _ => None,
        })
        .collect()
}

/// The server has an RTT sample of 2 ms on its original link path, and
/// nothing in flight.
fn sampled() -> (Peer, TestLinkId) {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let mut client = Acknowledging::default();
    client.arrived(&[answer(&mut peer)]);
    advance_to(common::now() + ms(2));
    client.acknowledge(&mut peer, &original);
    peer.sent();
    assert_eq!(peer.rtt(&original).latest, ms(2));
    (peer, original)
}

/// The link over `over` holds an answer, which the peer acknowledges, and
/// ends with it by `outcome`.
fn answer_acknowledged_while_held(
    peer: &mut Peer,
    over: &TestLinkId,
    outcome: SendOutcome,
) -> PacketNumber {
    common::watch_next_held_batch();
    common::plan_sends([outcome]);
    peer.receive(over, &path_challenge());
    assert!(peer.sent().is_empty());
    let held = peer.held_number();
    acknowledge(peer, over, held, 0, 0);
    common::release_held_send();
    peer.pending();
    held
}

/// The window after losing both answers. The link gives up the packet
/// between them, with or without an acknowledgment from the peer.
fn window_after_losses(early_ack: bool) -> usize {
    let (mut peer, original) = sampled();
    let rtt = peer.rtt(&original);
    let before = events::last_recovery_metrics(Role::Server)
        .unwrap()
        .congestion_window;
    let duration = persistent_congestion_duration(&rtt, ms(1), Some(ms(25)));

    advance_to(common::now() + ms(2));
    let first = answer(&mut peer);
    advance_to(common::now() + ms(2));
    common::watch_next_held_batch();
    common::plan_sends([SendOutcome::HoldThenGiveUp]);
    peer.receive(&original, &path_challenge());
    assert!(peer.sent().is_empty());
    let held = peer.held_number();
    if early_ack {
        acknowledge(&mut peer, &original, held, 0, 0);
    }
    common::release_held_send();
    peer.pending();
    assert_eq!(common::take_given_up().len(), 1);

    // Poll only at the far end of the gap so any PTO probes join the
    // second loss and cannot span the interval on their own.
    advance_to(first.at + ms(1_000));
    let second = answer(&mut peer);
    assert!(first.number < held && held < second.number);
    assert!(second.at - first.at > duration);
    assert_eq!(peer.rtt(&original), rtt);

    // A pure ACK lets the peer advance the largest acknowledged number
    // without a new RTT sample or credit for bytes delivered.
    advance_to(common::now() + ms(2));
    peer.receive_together(&original, &[&ping(), &ping()]);
    let sent = peer.sent();
    let [ack] = sent.as_slice() else {
        panic!("expected one ACK, got {} packets", sent.len());
    };
    assert!(matches!(ack.frames.as_slice(), [Frame::Ack(_)]));
    advance_to(common::now() + loss_delay(&rtt, &LossThresholds::recommended(ms(1)).unwrap()));
    acknowledge(&mut peer, &original, ack.number, 0, 0);
    let lost = lost();
    assert!(
        lost.contains(&first.number.get()) && lost.contains(&second.number.get()),
        "{lost:?}"
    );
    let window = events::last_recovery_metrics(Role::Server)
        .unwrap()
        .congestion_window;
    assert!(
        window < before,
        "loss left the window at {window} of {before}"
    );
    window
}

#[test]
fn an_early_ack_breaks_a_run_of_losses_even_when_the_link_gives_up_the_packet() {
    let minimum = 2 * MIN_DATAGRAM_SIZE;
    assert_eq!(window_after_losses(false), minimum);
    let window = window_after_losses(true);
    assert!(window > minimum, "persistent congestion: {window}");
}

// The packet the link gave up counts for the packet threshold: three later
// packets, itself the last, show the first answer to be lost.
#[test]
fn an_early_ack_of_a_packet_given_up_shows_a_loss_by_the_packet_threshold() {
    let (mut peer, original) = sampled();
    let threshold = loss_delay(
        &peer.rtt(&original),
        &LossThresholds::recommended(ms(1)).unwrap(),
    );
    assert!(threshold > ms(1));
    let sent: Vec<_> = (0..3).map(|_| answer(&mut peer)).collect();
    let held = answer_acknowledged_while_held(&mut peer, &original, SendOutcome::HoldThenGiveUp);
    assert_eq!(common::take_given_up().len(), 1);
    assert!(sent.iter().all(|packet| packet.number < held));
    assert_eq!(sent[0].at, common::now());

    advance_to(common::now() + ms(1));
    peer.pending();
    assert!(lost().contains(&sent[0].number.get()), "{:?}", lost());
    assert!(!lost().contains(&sent[2].number.get()), "{:?}", lost());
}

// The link path the peer left has no probe timeout: only the loss timer
// hands back what was lost there.
#[test]
fn an_early_ack_on_the_new_link_path_shows_the_losses_on_the_one_left() {
    let (mut peer, original) = sampled();
    let left = answer(&mut peer);
    common::set_migration(TestAdmission::Accept, SwitchTiming::Now);
    let second = link();
    moves_to(&mut peer, &second);
    peer.sent();
    let delay = loss_delay(
        &peer.rtt(&original),
        &LossThresholds::recommended(ms(1)).unwrap(),
    );
    let held = answer_acknowledged_while_held(&mut peer, &second, SendOutcome::Hold(usize::MAX));
    assert!(left.number < held);
    assert!(!lost().contains(&left.number.get()), "{:?}", lost());

    advance_to(left.at + delay + ms(1));
    peer.pending();
    assert!(lost().contains(&left.number.get()), "{:?}", lost());
}
