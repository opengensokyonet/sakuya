//! On an additional path: a link path left is reverted to when its address is
//! validated only after that of the active one failed (RFC 9000 §9.3.2), and
//! a client that follows its peer lends it the failed one's connection ID.

use sakuya_connection::{
    kind::{Open, SendSide},
    v1::{connection_ids::PathDestinationConnectionIdsOf, migration::SwitchTiming},
};
use sakuya_connection_multipath::paths::{PathIdStatus, PathTableOf};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::frame::path_connection_id::{
    PathNewConnectionIdFrame, codec::write_path_new_connection_id_frame,
};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken},
    frame::path_response::{PathResponseFrame, codec::write_path_response_frame},
};

use super::{
    super::cid,
    may_await::{
        active_link_of_additional_path, deliver_path_response, link_validation,
        open_following_additional_path, seal_server_packet, take_challenges,
        take_server_challenges,
    },
    may_await_edge::{
        seal_client_packet, server_active_link_of_additional_path,
        server_path_validation_abandon_at,
    },
    two_fallbacks::{client_abandon_at, ping, probe, run_to},
    *,
};
use crate::common::TestAdmission;

/// The peer of the server on the additional path, sending to one connection ID
/// over whichever link.
struct Client {
    pair: fixture::ExtConnected,
    destination: ConnectionId,
    next: u32,
}

impl Client {
    fn sends(&mut self, link: &TestLinkId, payload: &[u8]) {
        let packet = seal_client_packet(&mut self.pair, self.destination, self.next, payload);
        self.next += 1;
        self.pair.server_routing.deliver(packet, link);
        self.pair.poll_server();
    }

    /// As [`sends`](Self::sends), in a datagram large enough that the server
    /// can send full ones back.
    fn sends_expanded(&mut self, link: &TestLinkId, mut payload: Vec<u8>) {
        payload.resize(1200, 0);
        self.sends(link, &payload);
    }

    fn answers(&mut self, link: &TestLinkId, data: [u8; 8]) {
        let mut payload = Vec::new();
        write_path_response_frame(&mut payload, PathResponseFrame::new(data));
        self.sends(link, &payload);
    }

    /// What the server has just challenged `link` with.
    fn challenged(&self, link: &TestLinkId) -> [u8; 8] {
        let links = core::slice::from_ref(link);
        take_server_challenges(&self.pair, links, &mut None)
            .pop()
            .expect("the link was challenged")
            .1
    }

    fn active(&self) -> Option<TestLinkId> {
        server_active_link_of_additional_path(&self.pair)
    }

    fn abandon_at(&self, link: &TestLinkId) -> Duration {
        server_path_validation_abandon_at(&self.pair, link).expect("the link path is validated")
    }

    fn run_to(&self, at: Duration) {
        run_to(at, || self.pair.poll_server());
    }

    fn wait(&self) {
        self.run_to(common::now() + ms(100));
    }

    fn path_status(&self) -> PathIdStatus {
        self.pair
            .server
            .borrow_mut()
            .operate(&Open::<ServerChoices, ExtParts>::at(), |view| {
                ViewField::<PathTableOf<ServerChoices>>::field(&view)
                    .paths()
                    .expect("multipath was negotiated")
                    .target(ADDITIONAL_PATH)
            })
            .unwrap()
            .expect("the connection is open")
    }
}

#[test]
fn a_link_path_validated_after_the_active_one_failed_is_reverted_to_on_an_additional_path() {
    let (pair, client_first, _) = open_following_additional_path();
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
    let mut client = Client {
        pair,
        destination,
        next: 1000,
    };
    let [second, failed, left, next] = [link(), link(), link(), link()];
    common::take_sent();
    common::take_sent_markings();

    client.sends(&second, &ping());
    assert_eq!(client.active(), Some(second.clone()));
    let data = client.challenged(&second);
    client.run_to(common::now() + ms(5));
    client.answers(&second, data);
    client.wait();

    // challenged as a candidate, and so before the one left next
    client.sends_expanded(&failed, probe());
    let failed_at = client.abandon_at(&failed);
    client.wait();
    common::take_sent();
    common::take_sent_markings();
    client.sends_expanded(&left, ping());
    assert_eq!(client.active(), Some(left.clone()));
    let answer = client.challenged(&left);
    client.wait();
    client.sends_expanded(&failed, ping());
    assert_eq!(client.active(), Some(failed.clone()));
    assert_eq!(client.abandon_at(&failed), failed_at);
    assert!(client.abandon_at(&second) < failed_at);
    assert!(failed_at < client.abandon_at(&left));

    client.wait();
    common::set_migration(TestAdmission::Accept, SwitchTiming::AfterValidation);
    client.sends_expanded(&next, ping());
    assert_eq!(client.active(), Some(failed.clone()));
    let given_up = client.abandon_at(&next);
    client.run_to(failed_at);
    assert_eq!(
        client.active(),
        Some(failed.clone()),
        "nothing to revert to"
    );

    client.answers(&left, answer);
    assert_eq!(client.active(), Some(left.clone()));
    assert!(matches!(client.path_status(), PathIdStatus::Live(_)));
    client.run_to(given_up);
    assert_eq!(client.active(), Some(left));
    assert!(matches!(client.path_status(), PathIdStatus::Live(_)));
}

/// A PATH_NEW_CONNECTION_ID of the additional path, retiring every connection
/// ID given before it.
fn new_connection_id_retiring_the_others(sequence: u8) -> Vec<u8> {
    let sequence_field = VarIntField::shortest(VarInt::from(sequence));
    let mut payload = Vec::new();
    write_path_new_connection_id_frame(
        &mut payload,
        PathNewConnectionIdFrame::new(
            VarIntField::shortest(ADDITIONAL_PATH),
            sequence_field,
            sequence_field,
            NonEmptyCid::new(cid(&[sequence; 8])).unwrap(),
            StatelessResetToken::new([sequence; 16]),
        )
        .unwrap(),
    );
    payload
}

// A client that follows its peer switches only to a validated address, so what
// it left is there to revert to at once. Only the peer's address changed: it
// sends there with the connection ID of the one that failed (RFC 9000 §9.5).
#[test]
fn a_client_that_follows_its_peer_takes_over_the_connection_id_of_the_one_that_failed() {
    let (mut pair, first, destination) = open_following_additional_path();
    let second = link();
    let mut largest = None;
    common::take_sent();
    common::take_sent_markings();
    let packet = seal_server_packet(&mut pair, destination, 1000, &ping());
    pair.client_routing.deliver(packet, &second);
    pair.poll_client();
    let challenges = take_challenges(&pair, &[first.clone(), second.clone()], &mut largest);
    assert_eq!(challenges.len(), 2);
    for (number, (link, data)) in (1001..).zip(challenges) {
        deliver_path_response(&mut pair, destination, number, &link, data);
    }
    assert_eq!(active_link_of_additional_path(&pair), Some(second.clone()));
    let given_up = client_abandon_at(&pair, &second);

    // the active link path takes the new one, and none is left for the first
    let retiring = new_connection_id_retiring_the_others(20);
    let packet = seal_server_packet(&mut pair, destination, 1003, &retiring);
    pair.client_routing.deliver(packet, &second);
    pair.poll_client();

    run_to(given_up, || pair.poll_client());
    assert_eq!(active_link_of_additional_path(&pair), Some(first.clone()));
    assert_eq!(link_validation(&pair, &second), None);
    common::take_sent();
    common::take_sent_markings();
    let packet = seal_server_packet(&mut pair, destination, 1004, &probe());
    pair.client_routing.deliver(packet, &first);
    pair.poll_client();
    assert!(
        common::take_sent_markings()
            .iter()
            .any(|(over, _)| *over == first),
        "it answers"
    );
}
