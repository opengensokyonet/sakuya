use std::time::Duration;

use nitori_driver::driver::ViewField;
use sakuya_connection::{
    role::LinkPathRole,
    v1::{amplification::AddressValidation, link::LinkFacts, migration::SwitchTiming},
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_test_support::connection_driver::ServerChoices;
use sakuya_wire_v1::frame::Frame;

use super::{
    admission::{credit, path_challenge, ping},
    connection::{Parts, Peer, Sent},
    minimum::{challenge, respond},
};
use crate::{
    common::{self, TestAdmission, TestLinkId, advance_to, ms},
    fixtures::link,
};

#[test]
fn a_candidate_answers_and_challenges_in_a_probe_the_anti_amplification_limit_holds() {
    let mut peer = Peer::with_live_initial_keys();
    let candidate = link();
    let received = peer.receive(&candidate, &path_challenge());
    let sent = peer.sent();
    assert_eq!(peer.role(&candidate), Some(LinkPathRole::Candidate));
    let probes = sent
        .iter()
        .filter(|packet| packet.link == candidate)
        .collect::<Vec<_>>();
    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0].size, 3 * received);
    assert!(
        probes[0]
            .frames
            .iter()
            .any(|frame| matches!(frame, Frame::PathChallenge(_)))
    );
    assert!(probes[0].frames.iter().any(|frame| {
        matches!(frame, Frame::PathResponse(response) if response.data() == [7; 8])
    }));
    assert!(
        probes[0]
            .frames
            .iter()
            .all(|frame| !matches!(frame, Frame::Ping(_)))
    );
}

#[test]
fn a_path_challenge_is_answered_with_its_data_on_the_link_path_it_arrived_on() {
    use sakuya_wire_v1::frame::path_challenge::{
        PathChallengeFrame, codec::write_path_challenge_frame,
    };

    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    let data = [0x77; 8];
    let mut incoming = Vec::new();
    write_path_challenge_frame(&mut incoming, PathChallengeFrame::new(data));
    peer.receive(&original, &incoming);

    let sent = peer.sent();
    let responses: Vec<_> = sent
        .iter()
        .flat_map(|packet| {
            packet.frames.iter().filter_map(move |frame| match frame {
                Frame::PathResponse(response) => Some((packet, response.data())),
                _ => None,
            })
        })
        .collect();
    assert_eq!(responses.len(), 1, "expected one PATH_RESPONSE");
    let (answer, echoed) = responses[0];
    assert_eq!(echoed, data);
    assert_eq!(answer.link, original);
    assert!(answer.size >= MIN_DATAGRAM_SIZE, "{}", answer.size);
}

#[test]
fn the_active_link_path_follows_its_response_with_a_ping() {
    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    peer.receive(&original, &path_challenge());
    assert!(peer.sent().iter().any(|packet| {
        packet.link == original && packet.frames.windows(2).any(|pair| {
            matches!(pair, [Frame::PathResponse(response), Frame::Ping(_)] if response.data() == [7; 8])
        })
    }));
}

fn short_candidate(peer: &mut Peer, candidate: &TestLinkId) -> [u8; 8] {
    peer.receive(candidate, &path_challenge());
    let (size, data) = challenge(&peer.sent(), candidate);
    assert!(size < MIN_DATAGRAM_SIZE);
    assert_eq!(peer.role(candidate), Some(LinkPathRole::Candidate));
    data
}

#[test]
fn a_response_over_another_link_path_validates_the_candidate_and_lifts_the_limit() {
    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    let candidate = link();
    let data = short_candidate(&mut peer, &candidate);

    respond(&mut peer, &original, data);
    assert_eq!(
        credit(&mut peer, &candidate),
        Some((AddressValidation::Validated, None))
    );
    let (size, _) = challenge(&peer.sent(), &candidate);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
}

#[test]
fn a_challenge_the_limit_held_is_followed_by_one_of_1200_bytes_once_answered() {
    let mut peer = Peer::with_live_initial_keys();
    let candidate = link();
    let data = short_candidate(&mut peer, &candidate);
    respond(&mut peer, &candidate, data);
    let (size, new_data) = challenge(&peer.sent(), &candidate);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    assert_ne!(new_data, data);
}

fn token_on_original(issued: bool) {
    let mut peer = Peer::with_live_initial_keys();
    common::set_new_token_issuing(issued);
    let original = peer.original.clone();
    let candidate = link();
    let previous = common::new_tokens_issued();
    let data = short_candidate(&mut peer, &candidate);
    assert_eq!(common::new_tokens_issued(), previous);

    respond(&mut peer, &original, data);
    let tokens = common::new_tokens_issued();
    let newly_issued = &tokens[previous.len()..];
    assert_eq!(newly_issued.len(), usize::from(issued));

    let sent = peer.sent();
    let advertised = sent
        .into_iter()
        .flat_map(|packet| {
            let original = &original;
            packet.frames.into_iter().filter_map(move |frame| {
                if let Frame::NewToken(token) = frame {
                    assert_eq!(&packet.link, original);
                    Some(token.into_token())
                } else {
                    None
                }
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(advertised, newly_issued);
}

#[test]
fn a_server_gives_a_token_for_each_later_link_path_once_it_is_validated() {
    token_on_original(true);
}

#[test]
fn a_server_whose_issuer_gives_no_token_for_a_validated_link_path_sends_none() {
    token_on_original(false);
}

fn count_challenges(sent: &[Sent], link: &TestLinkId) -> usize {
    sent.iter()
        .filter(|packet| &packet.link == link)
        .flat_map(|packet| &packet.frames)
        .filter(|frame| matches!(frame, Frame::PathChallenge(_)))
        .count()
}

fn challenge_resend_and_abandon(policy: Option<Duration>) {
    let mut peer = Peer::with_live_initial_keys();
    common::set_challenge_resend(policy);
    let candidate = link();
    let mut probe = path_challenge();
    probe.resize(MIN_DATAGRAM_SIZE, 0);
    peer.receive(&candidate, &probe);
    let sent = peer.sent();
    assert_eq!(count_challenges(&sent, &candidate), 1);
    let (_, first_data) = challenge(&sent, &candidate);
    let (resend, abandon) = peer.validation_times(&candidate);
    assert!(
        resend >= common::now() + ms(1_000),
        "the new path uses its PTO"
    );

    advance_to(resend - ms(1));
    peer.pending();
    assert_eq!(count_challenges(&peer.sent(), &candidate), 0);

    advance_to(resend);
    peer.pending();
    let sent = peer.sent();
    assert_eq!(count_challenges(&sent, &candidate), 1);
    let (_, new_data) = challenge(&sent, &candidate);
    assert_ne!(new_data, first_data);

    advance_to(abandon);
    peer.pending();
    assert_eq!(peer.role(&candidate), None);
}

#[test]
fn a_challenge_goes_again_after_the_probe_timeout_and_the_candidate_ends_when_it_gives_up() {
    challenge_resend_and_abandon(None);
}

#[test]
fn a_challenge_goes_again_no_sooner_than_the_probe_timeout_whatever_the_policy_says() {
    challenge_resend_and_abandon(Some(ms(1)));
}

fn awaiting_candidate(peer: &mut Peer, candidate: &TestLinkId) -> (Duration, [u8; 8]) {
    common::set_migration(TestAdmission::Accept, SwitchTiming::AfterValidation);
    peer.receive(candidate, &ping());
    assert_eq!(peer.role(candidate), Some(LinkPathRole::Candidate));
    assert!(!peer.recovery(candidate));
    let sent = peer.sent();
    let (size, data) = challenge(&sent, candidate);
    assert!(size < MIN_DATAGRAM_SIZE);
    let sent_at = sent
        .iter()
        .find(|packet| {
            &packet.link == candidate && packet.frames.iter().any(|frame|
            matches!(frame, Frame::PathChallenge(challenge) if challenge.data() == data))
        })
        .unwrap()
        .at;
    (sent_at, data)
}

fn check_sample(accepted_after: Duration) {
    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    let candidate = link();
    common::set_accepted_after(accepted_after);
    let issued_at = common::now();
    let (accepted_at, data) = awaiting_candidate(&mut peer, &candidate);
    assert_eq!(accepted_at, issued_at + accepted_after);

    advance_to(accepted_at + ms(4));
    respond(&mut peer, &candidate, data);
    assert_eq!(peer.role(&candidate), Some(LinkPathRole::Active));
    assert!(matches!(
        peer.role(&original),
        Some(LinkPathRole::Settling(_))
    ));
    assert_eq!(peer.rtt(&candidate).smoothed, ms(4));
}

#[test]
fn a_switch_that_waits_for_validation_starts_with_the_rtt_of_the_challenge() {
    check_sample(Duration::ZERO);
}

#[test]
fn a_challenge_counts_as_sent_when_the_link_accepted_it() {
    check_sample(ms(2));
}

#[test]
fn a_switch_that_waits_for_validation_waits_no_more_once_the_peer_comes_back() {
    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    let candidate = link();
    let (_, data) = awaiting_candidate(&mut peer, &candidate);
    peer.receive(&original, &ping());
    respond(&mut peer, &candidate, data);
    assert_eq!(peer.role(&original), Some(LinkPathRole::Active));
    assert_eq!(
        credit(&mut peer, &candidate),
        Some((AddressValidation::Validated, None))
    );
    assert!(!peer.recovery(&candidate));
    let (size, expanded) = challenge(&peer.sent(), &candidate);
    assert_eq!(size, MIN_DATAGRAM_SIZE);
    respond(&mut peer, &candidate, expanded);
    peer.sent();

    peer.receive(&candidate, &ping());
    assert_eq!(peer.role(&candidate), Some(LinkPathRole::Active));
    assert!(matches!(
        peer.role(&original),
        Some(LinkPathRole::Settling(_))
    ));
    assert_eq!(count_challenges(&peer.sent(), &candidate), 0);
}

fn awaiting_while_the_active_fails() -> (Peer, TestLinkId, [u8; 8]) {
    let mut peer = Peer::with_live_initial_keys();
    common::set_new_path_abandon(Some(ms(6_000)));
    let original = peer.original.clone();
    let candidate = link();
    let (_, data) = awaiting_candidate(&mut peer, &candidate);
    let active_abandon = peer.abandon_at(&original);
    let candidate_abandon = peer.abandon_at(&candidate);
    assert!(active_abandon < candidate_abandon);
    advance_to(active_abandon);
    peer.pending();
    assert_eq!(peer.role(&original), Some(LinkPathRole::Active));
    assert_eq!(peer.role(&candidate), Some(LinkPathRole::Candidate));
    peer.sent();
    (peer, candidate, data)
}

#[test]
fn an_active_link_path_that_fails_while_a_switch_waits_gives_way_to_the_candidate_validated() {
    let (mut peer, candidate, challenge) = awaiting_while_the_active_fails();
    let original = peer.original.clone();
    advance_to(common::now() + ms(1));
    respond(&mut peer, &candidate, challenge);
    assert_eq!(peer.role(&candidate), Some(LinkPathRole::Active));
    assert!(peer.recovery(&candidate));
    let (_, minimum) = super::minimum::challenge(&peer.sent(), &candidate);
    respond(&mut peer, &candidate, minimum);
    if let Some(LinkPathRole::Settling(expires)) = peer.role(&original) {
        advance_to(expires);
        peer.pending();
    }
    assert_eq!(peer.role(&original), None);
    assert_eq!(peer.role(&candidate), Some(LinkPathRole::Active));
}

#[test]
fn a_switch_that_waits_past_the_active_link_paths_failure_waits_on_when_the_peer_comes_back() {
    let (mut peer, candidate, data) = awaiting_while_the_active_fails();
    let original = peer.original.clone();
    peer.receive(&original, &ping());
    assert_eq!(peer.role(&original), Some(LinkPathRole::Active));
    assert_eq!(peer.role(&candidate), Some(LinkPathRole::Candidate));

    advance_to(common::now() + ms(1));
    respond(&mut peer, &candidate, data);
    assert_eq!(peer.role(&candidate), Some(LinkPathRole::Active));
    assert!(peer.recovery(&candidate));
}

fn assert_silent_validation_failure(peer: &mut Peer, deadline: Duration) {
    use nitori_driver::structure::KeyAddress;
    use sakuya_connection::v1::application_handles::connection::ConnectionHandleStateOf;
    use sakuya_stream_v1::connection::{AbortCause, CloseReason};

    let retained = peer
        .server
        .operate(&KeyAddress::here(), |view| {
            ViewField::<ConnectionHandleStateOf<ServerChoices, Parts>>::into_field(view)
                .retain_after_end()
        })
        .unwrap()
        .unwrap();
    advance_to(deadline);
    assert!(peer.poll().is_ready());
    assert!(matches!(
        retained.closed(),
        Some(CloseReason::Aborted(AbortCause::PathValidationFailed))
    ));
    assert!(
        peer.sent().iter().all(|packet| {
            packet
                .frames
                .iter()
                .all(|frame| !matches!(frame, Frame::ConnectionClose(_)))
        }),
        "the failing validation sent no CONNECTION_CLOSE"
    );
}

#[test]
fn an_active_link_path_that_fails_while_a_switch_waits_closes_silently_once_the_candidate_fails_too()
 {
    let (mut peer, candidate, _) = awaiting_while_the_active_fails();
    let abandon = peer.abandon_at(&candidate);
    assert_silent_validation_failure(&mut peer, abandon);
}

#[test]
fn a_validation_of_the_active_link_path_that_gives_up_with_no_fallback_closes_silently() {
    use super::connection::ServerRoot;
    use nitori_driver::structure::KeyAddress;
    use sakuya_connection::kind::LinkEntry;

    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    let entry = KeyAddress::<ServerRoot, ServerRoot>::child::<LinkEntry<ServerChoices, Parts>, _>(
        original.clone(),
    );
    // Install the established server at an unvalidated address. This models a
    // connection that has 1-RTT keys before its original address is validated.
    peer.server
        .operate(&entry, |view| {
            ViewField::<LinkFacts>::into_field(view).validation = AddressValidation::NotValidated;
        })
        .unwrap()
        .unwrap();
    let new = link();
    peer.receive(&new, &ping());
    assert!(matches!(
        peer.role(&original),
        Some(LinkPathRole::Settling(_))
    ));
    assert_eq!(peer.role(&new), Some(LinkPathRole::Active));
    let sent = peer.sent();
    assert_eq!(count_challenges(&sent, &new), 1);
    let abandon = peer.abandon_at(&new);
    assert_silent_validation_failure(&mut peer, abandon);
}

#[test]
fn multiple_candidates_apply_conclusions_in_one_batch_when_earlier_links_have_none() {
    use sakuya_wire_v1::frame::path_response::{
        PathResponseFrame, codec::write_path_response_frame,
    };

    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    let first = link();
    let second = link();
    let third = link();

    let _ = short_candidate(&mut peer, &first);
    let data_second = short_candidate(&mut peer, &second);
    let data_third = short_candidate(&mut peer, &third);

    // Send both PATH_RESPONSEs in one packet on `original` while `original` and
    // `first` have no conclusions: both `second` and `third` conclude and get
    // 1200-byte minimum challenges while `first` remains a candidate.
    let mut responses = Vec::new();
    write_path_response_frame(&mut responses, PathResponseFrame::new(data_second));
    write_path_response_frame(&mut responses, PathResponseFrame::new(data_third));
    peer.receive(&original, &responses);

    assert_eq!(peer.role(&first), Some(LinkPathRole::Candidate));
    assert_eq!(
        credit(&mut peer, &first),
        Some((AddressValidation::NotValidated, Some(0)))
    );
    assert_eq!(
        credit(&mut peer, &second),
        Some((AddressValidation::Validated, None))
    );
    assert_eq!(
        credit(&mut peer, &third),
        Some((AddressValidation::Validated, None))
    );
    let sent = peer.sent();
    assert_eq!(challenge(&sent, &second).0, MIN_DATAGRAM_SIZE);
    assert_eq!(challenge(&sent, &third).0, MIN_DATAGRAM_SIZE);
}
