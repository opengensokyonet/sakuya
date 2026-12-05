use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::{
    kind::LinkEntry,
    role::LinkPathRole,
    v1::{
        amplification::{AddressValidation, AntiAmplification},
        link::LinkFacts,
        migration::SwitchTiming,
    },
};
use sakuya_test_support::connection_driver::ServerChoices;
use sakuya_wire_v1::frame::{
    Frame,
    path_challenge::{PathChallengeFrame, codec::write_path_challenge_frame},
    ping::{PingFrame, codec::write_ping_frame},
};

use super::connection::{Parts, Peer, ServerRoot};
use crate::{
    common::{self, TestAdmission, TestLinkId, advance_to, ms},
    fixtures::link,
};

pub(super) fn path_challenge() -> Vec<u8> {
    let mut payload = Vec::new();
    write_path_challenge_frame(&mut payload, PathChallengeFrame::new([7; 8]));
    payload
}

pub(super) fn ping() -> Vec<u8> {
    let mut payload = Vec::new();
    write_ping_frame(&mut payload, PingFrame);
    payload
}

pub(super) fn credit(
    peer: &mut Peer,
    link: &TestLinkId,
) -> Option<(AddressValidation, Option<u64>)> {
    let entry = KeyAddress::<ServerRoot, ServerRoot>::child::<LinkEntry<ServerChoices, Parts>, _>(
        link.clone(),
    );
    peer.server
        .operate(&entry, |view| {
            let state = ViewField::<LinkFacts>::field(&view).validation;
            (
                state,
                ViewField::<AntiAmplification>::field(&view).credit(state),
            )
        })
        .unwrap()
}

#[test]
fn a_packet_from_a_new_link_builds_a_candidate_whose_entry_counts_the_datagram_once() {
    let mut peer = Peer::with_live_initial_keys();
    let candidate = link();
    common::take_log();
    let mut received = 0;
    let mut sent = 0;
    for _ in 0..2 {
        received += peer.receive(&candidate, &path_challenge());
        sent += peer
            .sent()
            .iter()
            .filter(|packet| packet.link == candidate)
            .map(|packet| packet.size)
            .sum::<usize>();
        assert_eq!(peer.role(&candidate), Some(LinkPathRole::Candidate));
        let Some((AddressValidation::NotValidated, Some(remaining))) =
            credit(&mut peer, &candidate)
        else {
            panic!("the candidate's address remains unvalidated");
        };
        assert_eq!(remaining + sent as u64, 3 * received as u64);
    }
    assert_eq!(
        common::take_log()
            .iter()
            .filter(|entry| entry.starts_with("admit "))
            .count(),
        1
    );
}

#[test]
fn a_dropped_admission_builds_records_and_counts_nothing() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let rejected = link();
    common::set_migration(TestAdmission::Drop, SwitchTiming::Now);
    let mut payload = path_challenge();
    // Make the packet distinguishable even if the active path also has a delayed ACK.
    write_ping_frame(&mut payload, PingFrame);
    let packet = peer.packet(1000, &payload);

    peer.deliver(packet.clone(), &rejected);
    peer.pending();
    assert_eq!(peer.role(&rejected), None);
    assert_eq!(credit(&mut peer, &rejected), None);
    assert!(peer.sent().iter().all(|packet| packet.link != rejected));

    peer.deliver(packet, &original);
    peer.pending();
    assert!(
        peer.sent().iter().any(|packet| {
            packet.link == original
            && packet.frames.iter().any(|frame| {
                matches!(frame, Frame::PathResponse(response) if response.data() == [7; 8])
            })
        }),
        "the original link processed the same packet as new"
    );
}

#[test]
fn an_admission_ends_what_it_names_but_the_active_link_path() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let (second, third) = (link(), link());
    common::set_migration(TestAdmission::AcceptEndingAll, SwitchTiming::Now);

    peer.receive(&second, &path_challenge());
    assert_eq!(peer.role(&original), Some(LinkPathRole::Active));
    assert_eq!(peer.role(&second), Some(LinkPathRole::Candidate));

    peer.receive(&third, &path_challenge());
    assert_eq!(peer.role(&original), Some(LinkPathRole::Active));
    assert_eq!(peer.role(&second), None);
    assert_eq!(credit(&mut peer, &second), None);
    assert_eq!(peer.role(&third), Some(LinkPathRole::Candidate));
}

#[test]
fn a_non_probing_packet_switches_at_once_with_a_new_layer_and_the_active_one_settles() {
    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    let candidate = link();
    peer.receive(&original, &ping());
    advance_to(common::now() + ms(2));
    peer.receive(&candidate, &ping());

    assert!(matches!(peer.role(&original), Some(LinkPathRole::Settling(at)) if at > common::now()));
    assert_eq!(peer.role(&candidate), Some(LinkPathRole::Active));
    assert_eq!(
        credit(&mut peer, &original),
        Some((AddressValidation::Validated, None))
    );
    assert!(matches!(
        credit(&mut peer, &candidate),
        Some((AddressValidation::NotValidated, Some(_)))
    ));
    assert!(peer.recovery(&original));
    assert!(peer.recovery(&candidate));
}

#[test]
fn a_packet_on_the_validated_settling_link_path_switches_back_without_asking() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let candidate = link();
    peer.receive(&candidate, &ping());
    let settling = peer.role(&original);
    assert!(matches!(settling, Some(LinkPathRole::Settling(_))));

    let older = peer.packet(1000, &ping());
    peer.deliver(older, &original);
    peer.pending();
    assert_eq!(peer.role(&original), settling);
    peer.receive(&original, &path_challenge());
    assert_eq!(peer.role(&original), settling);

    common::take_log();
    peer.receive(&original, &ping());
    assert_eq!(peer.role(&original), Some(LinkPathRole::Active));
    assert!(matches!(
        peer.role(&candidate),
        Some(LinkPathRole::Settling(_))
    ));
    assert!(peer.recovery(&original));
    assert!(
        !common::take_log()
            .iter()
            .any(|entry| entry.starts_with("peer moved"))
    );
}

#[test]
fn the_local_strategy_hears_only_of_a_switch_of_connection_ids() {
    use crate::fixtures::{CLIENT_DCID, SERVER_CID};

    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let (second, third) = (link(), link());
    common::take_used_by_peer();
    let payload = path_challenge();
    for (number, destination, link, reported) in [
        (1000, &CLIENT_DCID, &original, Some(&CLIENT_DCID)),
        (1001, &CLIENT_DCID, &original, None),
        (1002, &SERVER_CID, &original, Some(&SERVER_CID)),
        (1003, &SERVER_CID, &original, None),
        (1004, &SERVER_CID, &second, None),
        (1005, &CLIENT_DCID, &second, Some(&CLIENT_DCID)),
        (1006, &CLIENT_DCID, &third, Some(&CLIENT_DCID)),
    ] {
        let datagram = peer.packet_to(number, destination, &payload);
        peer.deliver(datagram, link);
        peer.pending();
        assert_eq!(
            common::take_used_by_peer(),
            reported
                .into_iter()
                .map(|cid| cid.to_vec())
                .collect::<Vec<_>>(),
            "received packet {number}",
        );
    }
    let log = common::take_log();
    let admits = log
        .iter()
        .filter(|entry| entry.starts_with("admit "))
        .collect::<Vec<_>>();
    assert_eq!(admits.len(), 2);
    assert!(admits[0].contains("peer switched false"));
    assert!(admits[1].contains("peer switched true"));
}
