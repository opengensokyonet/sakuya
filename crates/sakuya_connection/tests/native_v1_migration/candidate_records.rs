//! What the records of the packets of a candidate come to: no loss detection
//! ends them, and the peer decides how many there are.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::{
    amplification::AddressValidation, driver_declarations::PathSendJournalsOf,
};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind, send_journals::SendJournals as _,
};
use sakuya_test_support::connection_driver::ServerChoices;
use sakuya_wire_v1::{frame::Frame, packet_number::PacketNumber};

use super::{
    admission::{credit, path_challenge, ping},
    connection::{ObservedLinkPathRole, Parts, Peer, Sent, ServerPath},
    ecn::acknowledge,
    minimum::{challenge, respond},
};
use crate::{
    common::{self, TestLinkId, advance_to, ms},
    fixtures::link,
};

/// The most records a candidate keeps.
const LIMIT: usize = 16;

/// Takes out the records of the packets sent on `link` and not settled; their
/// packet numbers.
fn take_records(peer: &mut Peer, link: &TestLinkId) -> Vec<PacketNumber> {
    peer.server
        .operate(
            &ServerPath::at(sakuya_connection::share::SoleLogicalPath),
            |view| {
                ViewField::<PathSendJournalsOf<ServerChoices, Parts>>::into_field(view)
                    .journals_mut()
                    .get_mut(PacketNumberSpaceKind::ApplicationData)
                    .expect("the connection has 1-RTT keys")
                    .take_link_path(link)
                    .map(|record| record.number)
                    .collect()
            },
        )
        .unwrap()
        .expect("the logical path is there")
}

/// The packet numbers of the responses in `sent` on `link`.
fn responses(sent: &[Sent], link: &TestLinkId) -> Vec<PacketNumber> {
    sent.iter()
        .filter(|packet| packet.link == *link)
        .filter(|packet| {
            packet
                .frames
                .iter()
                .any(|frame| matches!(frame, Frame::PathResponse(_)))
        })
        .map(|packet| packet.number)
        .collect()
}

/// A candidate whose address is validated, which stays one.
fn validated_candidate() -> (Peer, TestLinkId) {
    let mut peer = Peer::connected();
    let candidate = link();
    peer.receive(&candidate, &path_challenge());
    // one short challenge, then one of the full size
    for _ in 0..2 {
        let (_, data) = challenge(&peer.sent(), &candidate);
        respond(&mut peer, &candidate, data);
    }
    peer.sent();
    assert_eq!(
        credit(&mut peer, &candidate),
        Some((AddressValidation::Validated, None))
    );
    assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Candidate));
    (peer, candidate)
}

/// The peer challenges the candidate `times` times and acknowledges nothing;
/// the packet numbers of the answers.
fn challenged(peer: &mut Peer, candidate: &TestLinkId, times: usize) -> Vec<PacketNumber> {
    let mut answers = Vec::new();
    for _ in 0..times {
        advance_to(common::now() + ms(1));
        peer.receive(candidate, &path_challenge());
        answers.extend(responses(&peer.sent(), candidate));
    }
    assert_eq!(answers.len(), times, "each challenge is answered");
    answers
}

#[test]
fn an_early_ack_does_not_displace_an_outstanding_candidate_response() {
    let (mut peer, candidate) = validated_candidate();
    let original = peer.original.clone();
    let answers = challenged(&mut peer, &candidate, LIMIT);
    // Flush any delayed ACK on the active path before holding the response.
    advance_to(common::now() + ms(30));
    peer.pending();
    peer.sent();
    common::watch_next_held_batch();
    common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
    peer.receive(&candidate, &path_challenge());
    assert!(responses(&peer.sent(), &candidate).is_empty());
    let next = peer.held_number();
    acknowledge(&mut peer, &original, next, 0, 0);
    common::release_held_send();
    peer.pending();
    assert_eq!(responses(&peer.sent(), &candidate), [next]);
    assert_eq!(take_records(&mut peer, &candidate), answers);
}

#[test]
fn a_candidate_challenged_without_end_keeps_the_newest_records_only() {
    let (mut peer, candidate) = validated_candidate();
    let answers = challenged(&mut peer, &candidate, 200);
    assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Candidate));
    assert_eq!(
        take_records(&mut peer, &candidate),
        answers[answers.len() - LIMIT..]
    );
}

#[test]
fn an_ack_of_a_packet_whose_record_was_dropped_is_no_error() {
    let (mut peer, candidate) = validated_candidate();
    let original = peer.original.clone();
    let answers = challenged(&mut peer, &candidate, 3 * LIMIT);
    acknowledge(&mut peer, &original, answers[0], 0, 0);
    peer.receive(&original, &path_challenge());
    assert_eq!(responses(&peer.sent(), &original).len(), 1);
}

#[test]
fn a_candidate_that_becomes_active_drops_the_records_of_its_probes() {
    let (mut peer, candidate) = validated_candidate();
    let answers = challenged(&mut peer, &candidate, 5);
    advance_to(common::now() + ms(1));
    peer.receive(&candidate, &ping());
    assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Active));
    // the first packet it sends as the active link path
    peer.receive(&candidate, &path_challenge());
    let sent = responses(&peer.sent(), &candidate);
    assert!(!sent.is_empty());
    // a late ACK of a probe is no error either
    acknowledge(&mut peer, &candidate, answers[0], 0, 0);
    let last = *answers.last().expect("the candidate answered");
    let kept = take_records(&mut peer, &candidate);
    assert!(kept.contains(&sent[0]), "{kept:?}");
    assert!(kept.iter().all(|number| *number > last), "{kept:?}");
}

#[test]
fn a_challenge_whose_record_was_dropped_still_validates_the_address() {
    let mut peer = Peer::connected();
    let candidate = link();
    peer.receive(&candidate, &path_challenge());
    let sent = peer.sent();
    let (_, data) = challenge(&sent, &candidate);
    let number = responses(&sent, &candidate)[0];
    challenged(&mut peer, &candidate, 2 * LIMIT);
    respond(&mut peer, &candidate, data);
    assert_eq!(
        credit(&mut peer, &candidate),
        Some((AddressValidation::Validated, None))
    );
    assert!(!take_records(&mut peer, &candidate).contains(&number));
}
