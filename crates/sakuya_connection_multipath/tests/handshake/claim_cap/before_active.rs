//! Link paths of an additional path before one of them is active: none keeps
//! the last connection ID of the peer's for itself then, and the first one
//! validated becomes active.

use std::{slice, time::Duration};

use sakuya_connection::{
    connection_id::DestinationConnectionIdStrategy, kind::SendSide,
    v1::connection_ids::PathDestinationConnectionIdsOf,
};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    frame::{
        path_response::{PathResponseFrame, codec::write_path_response_frame},
        ping::{PingFrame, codec::write_ping_frame},
    },
};

use super::{
    may_await::{prepare_additional_path, take_server_challenges},
    may_await_edge::{seal_client_packet, server_active_link_of_additional_path},
    *,
};

/// The connection IDs `$side` of `$pair` can use on a new link path of the
/// additional path.
macro_rules! offered {
    ($pair:ident.$side:ident: $choices:ty) => {{
        let new = link();
        $pair
            .$side
            .borrow_mut()
            .operate(
                &SendSide::<$choices, ExtParts>::at(ADDITIONAL_PATH),
                |view| {
                    let ids = ViewField::<PathDestinationConnectionIdsOf<$choices>>::field(&view);
                    DestinationConnectionIdStrategy::<
                        TestLinkId,
                        Duration,
                        common::TestResetTokenRegistrar,
                    >::offer(ids.destination(), &new)
                    .map(|offered| offered.id)
                    .collect::<Vec<ConnectionId>>()
                },
            )
            .unwrap()
            .unwrap()
    }};
}

// RFC 9000 §9.5: with the peer sending to the same connection ID, only its
// address changed, and the same one can be used at the new address. The link
// path that is validated in the end has one, whichever came first.
#[test]
fn every_address_of_a_peer_that_keeps_to_one_connection_id_is_challenged() {
    let (mut pair, _) = prepare_additional_path();
    let destination = offered!(pair.client: ClientChoices)[0];
    let issued = offered!(pair.server: ServerChoices).len();
    let mut payload = Vec::new();
    write_ping_frame(&mut payload, PingFrame);
    payload.resize(1200, 0);
    let mut largest = None;
    for number in 0..=issued {
        let link = link();
        let packet = seal_client_packet(
            &mut pair,
            destination,
            1000 + u32::try_from(number).unwrap(),
            &payload,
        );
        pair.server_routing.deliver(packet, &link);
        common::take_sent();
        common::take_sent_markings();
        pair.poll_server();
        assert!(
            !take_server_challenges(&pair, slice::from_ref(&link), &mut largest).is_empty(),
            "address {number} of a peer that issued {issued} connection IDs"
        );
        assert_eq!(server_active_link_of_additional_path(&pair), None);
    }
}

// RFC 9000 §9.3 has the peer's latest address decide between two, but with
// none in use yet the one validated first is better than none: the latest
// may never answer.
#[test]
fn the_first_address_validated_is_used_until_a_later_one_is() {
    let (mut pair, _) = prepare_additional_path();
    let destination = offered!(pair.client: ClientChoices)[0];
    let mut payload = Vec::new();
    write_ping_frame(&mut payload, PingFrame);
    payload.resize(1200, 0);
    let mut largest = None;
    let links = [link(), link()];
    let mut challenges = Vec::new();
    for (number, link) in (1000..).zip(&links) {
        let packet = seal_client_packet(&mut pair, destination, number, &payload);
        pair.server_routing.deliver(packet, link);
        common::take_sent();
        common::take_sent_markings();
        pair.poll_server();
        let sent = take_server_challenges(&pair, slice::from_ref(link), &mut largest);
        challenges.push(sent.last().expect("the server challenges the address").1);
    }
    assert_eq!(server_active_link_of_additional_path(&pair), None);

    for (number, (link, data)) in (1002..).zip(links.iter().zip(challenges)) {
        let mut response = Vec::new();
        write_path_response_frame(&mut response, PathResponseFrame::new(data));
        response.resize(1200, 0);
        let packet = seal_client_packet(&mut pair, destination, number, &response);
        pair.server_routing.deliver(packet, link);
        pair.poll_server();
        assert_eq!(
            server_active_link_of_additional_path(&pair).as_ref(),
            Some(link)
        );
    }
}
