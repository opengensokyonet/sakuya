//! On an additional path too, the connection reverts first to the link path
//! whose address was validated last (RFC 9000 §9.3.2), and from there to the
//! last one also known to carry 1200 bytes.

use std::time::Duration;

use sakuya_connection::{
    kind::{LinkPath, LogicalPath, PathValidation, SendSide},
    v1::{
        connection_ids::PathDestinationConnectionIdsOf, driver_declarations::PathValidationOf,
        link::LinkFacts,
    },
};
use sakuya_wire_v1::frame::{
    path_challenge::{PathChallengeFrame, codec::write_path_challenge_frame},
    ping::{PingFrame, codec::write_ping_frame},
};

use super::{
    may_await::{
        active_link_of_additional_path, deliver_path_response, link_validation,
        open_following_additional_path, seal_server_packet, take_challenge_on_link,
        take_challenges,
    },
    may_await_edge::{
        seal_client_packet, server_active_link_of_additional_path,
        server_path_validation_abandon_at,
    },
    *,
};

pub(super) fn probe() -> Vec<u8> {
    let mut payload = Vec::new();
    write_path_challenge_frame(&mut payload, PathChallengeFrame::new(*b"probing_"));
    payload
}

pub(super) fn ping() -> Vec<u8> {
    let mut payload = Vec::new();
    write_ping_frame(&mut payload, PingFrame);
    payload
}

pub(super) fn client_abandon_at(pair: &fixture::ExtConnected, link: &TestLinkId) -> Duration {
    let at = LogicalPath::<ClientChoices, ExtParts>::below(
        ADDITIONAL_PATH,
        KeyAddress::below::<LinkPath<ClientChoices, ExtParts>, _, _>(
            link.clone(),
            KeyAddress::child::<PathValidation<ClientChoices, ExtParts>, _>(()),
        ),
    );
    pair.client
        .borrow_mut()
        .operate(&at, |view| {
            ViewField::<PathValidationOf<ClientChoices>>::field(&view).abandon_at()
        })
        .unwrap()
        .flatten()
        .expect("the link path is being validated")
}

/// Let the time come to `at`, no timer much later than it is set for.
pub(super) fn run_to(at: Duration, poll: impl Fn()) {
    while common::now() < at {
        advance_to((common::now() + ms(20)).min(at));
        poll();
    }
}

#[test]
fn a_client_that_follows_its_peer_has_two_link_paths_to_revert_to() {
    let (mut pair, first, destination) = open_following_additional_path();
    let [second, active] = [link(), link()];
    let mut largest = None;
    // its address is validated before the peer moves to the second
    let packet = seal_server_packet(&mut pair, destination, 1000, &probe());
    pair.client_routing.deliver(packet, &active);
    pair.poll_client();
    let data = take_challenge_on_link(&pair, &active, &mut largest).unwrap();
    deliver_path_response(&mut pair, destination, 1001, &active, data);
    assert_eq!(active_link_of_additional_path(&pair), Some(first.clone()));
    let failed = client_abandon_at(&pair, &active);

    run_to(common::now() + ms(100), || pair.poll_client());
    common::take_sent();
    common::take_sent_markings();
    let packet = seal_server_packet(&mut pair, destination, 1002, &ping());
    pair.client_routing.deliver(packet, &second);
    pair.poll_client();
    assert_eq!(active_link_of_additional_path(&pair), Some(first.clone()));
    let challenges = take_challenges(&pair, &[first.clone(), second.clone()], &mut largest);
    assert_eq!(challenges.len(), 2);
    for link in [&first, &second] {
        assert!(challenges.iter().any(|(over, _)| over == link));
    }
    for (number, (link, data)) in (1003..).zip(challenges) {
        deliver_path_response(&mut pair, destination, number, &link, data);
    }
    assert_eq!(active_link_of_additional_path(&pair), Some(second.clone()));
    let given_up = client_abandon_at(&pair, &second);
    assert!(failed < given_up);

    run_to(common::now() + ms(100), || pair.poll_client());
    let packet = seal_server_packet(&mut pair, destination, 1005, &ping());
    pair.client_routing.deliver(packet, &active);
    pair.poll_client();
    assert_eq!(active_link_of_additional_path(&pair), Some(active.clone()));
    assert_eq!(client_abandon_at(&pair, &active), failed);

    run_to(failed, || pair.poll_client());
    assert_eq!(active_link_of_additional_path(&pair), Some(second.clone()));
    assert_eq!(link_validation(&pair, &active), None);
    assert_eq!(client_abandon_at(&pair, &second), given_up);
    run_to(given_up, || pair.poll_client());
    assert_eq!(active_link_of_additional_path(&pair), Some(first.clone()));
    assert_eq!(link_validation(&pair, &second), None);
    run_to(given_up + ms(5_000), || pair.poll_client());
    assert_eq!(active_link_of_additional_path(&pair), Some(first));
}

#[test]
fn a_server_has_two_link_paths_to_revert_to_on_an_additional_path() {
    let (mut pair, client_first, _) = open_following_additional_path();
    let first = server_active_link_of_additional_path(&pair).unwrap();
    let destination = pair
        .client
        .borrow_mut()
        .operate(
            &SendSide::<ClientChoices, ExtParts>::at(ADDITIONAL_PATH),
            |view| {
                let ids = ViewField::<PathDestinationConnectionIdsOf<ClientChoices>>::field(&view);
                <common::TestDestinationConnectionIds as sakuya_connection::connection_id::DestinationConnectionIdStrategy<
                    TestLinkId,
                    Duration,
                    common::TestResetTokenRegistrar,
                >>::offer(ids.destination(), &client_first)
                .next()
                .unwrap()
                .id
            },
        )
        .unwrap()
        .unwrap();

    let [second, active] = [link(), link()];
    // each is challenged as a candidate, before the peer leaves the first
    let mut give_up = Vec::new();
    for (number, link) in (1000..).zip([&active, &second]) {
        let mut payload = probe();
        payload.resize(1200, 0);
        let packet = seal_client_packet(&mut pair, destination, number, &payload);
        pair.server_routing.deliver(packet, link);
        pair.poll_server();
        give_up.push(server_path_validation_abandon_at(&pair, link).unwrap());
        run_to(common::now() + ms(50), || pair.poll_server());
    }
    let [failed, given_up] = give_up[..] else {
        panic!("two link paths are validated")
    };
    // the address is known valid, as from another path over the same link
    pair.server
        .borrow_mut()
        .operate(
            &KeyAddress::<sakuya_connection::kind::Connection<ServerChoices, ExtParts>, _>::child::<
                LinkEntry<ServerChoices, ExtParts>,
                _,
            >(second.clone()),
            |view| {
                ViewField::<LinkFacts>::into_field(view).validation = AddressValidation::Validated;
            },
        )
        .unwrap()
        .unwrap();
    for (number, link) in (1002..).zip([&second, &active]) {
        let packet = seal_client_packet(&mut pair, destination, number, &ping());
        pair.server_routing.deliver(packet, link);
        pair.poll_server();
        assert_eq!(
            server_active_link_of_additional_path(&pair).as_ref(),
            Some(link)
        );
        run_to(common::now() + ms(50), || pair.poll_server());
    }

    run_to(failed, || pair.poll_server());
    assert_eq!(
        server_active_link_of_additional_path(&pair),
        Some(second.clone())
    );
    assert_eq!(
        server_path_validation_abandon_at(&pair, &second),
        Some(given_up)
    );
    run_to(given_up, || pair.poll_server());
    assert_eq!(
        server_active_link_of_additional_path(&pair),
        Some(first.clone())
    );
    run_to(given_up + ms(5_000), || pair.poll_server());
    assert_eq!(server_active_link_of_additional_path(&pair), Some(first));
}
