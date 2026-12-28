//! A path the client opens may follow the server to another address: the
//! client then takes the server's packets from the new address on that
//! path, validates the address and switches to it. On a path that does not
//! follow, the same packets are dropped.
//!
//! The relay of path one sends the server's packets from its other
//! address, and the client has a link to that address as well, on the same
//! binding, so the packets reach its connection. Path zero is abandoned
//! for path one to carry everything.

use super::*;

/// The client's links to both addresses of a relay of its own, and the
/// relay.
async fn both_links(ends: &Ends) -> (LinkOf<Udp>, LinkOf<Udp>, Relay) {
    let (handle, relay) = ends.relayed_binding().await;
    let near = ends.client_link(&handle, relay.near).await;
    let alt = ends.client_link(&handle, relay.alt).await;
    (near, alt, relay)
}

fn sent_from_alt(relay: &Relay) -> usize {
    relay
        .down()
        .iter()
        .filter(|(_, via)| *via == Via::Alt)
        .count()
}

#[test]
fn clear_path_follows_the_server_validates_and_switches() {
    run(async {
        let ends = Ends::start(paths()).await;
        let (near, _alt, relay) = both_links(&ends).await;
        claim_with_link_path!(
            ends.client_state, ClientChoices, EXTRA, near,
            role: LinkPathInitialRole::Active,
            prepayment: 0,
            validation: None,
            follows_peer: true,
            recovery: true,
        );
        until("path one's address is validated", || {
            client_links(&ends.client_state, EXTRA).iter().any(|link| {
                link.peer == relay.near && link.validation == AddressValidation::Validated
            })
        })
        .await;

        relay.send_from_alt();
        ends.client_conn
            .abandon_path(PathId::ZERO, APPLICATION_ABANDON_PATH);
        ends.exchange().await;
        assert!(sent_from_alt(&relay) > 0);
        assert!(
            relay
                .down()
                .iter()
                .filter(|(_, via)| *via == Via::Alt)
                .all(|(bytes, _)| bytes[0] & 0x40 == 0)
        );
        until("the client switches to the new address", || {
            client_links(&ends.client_state, EXTRA).iter().any(|link| {
                link.peer == relay.alt
                    && link.role == LinkPathRoleKind::Active
                    && link.validation == AddressValidation::Validated
            })
        })
        .await;
        let down = read_down(&ends.client_state, &relay.down());
        assert!(
            down.iter().any(|(read, via)| *via == Via::Alt
                && read.path == EXTRA
                && read.frames.contains(&Seen::PathResponse)),
            "the client validated the new address first: {down:?}"
        );
        ends.exchange().await;
    });
}

#[test]
fn a_path_that_does_not_follow_drops_the_server_from_another_address() {
    run(async {
        let ends = Ends::start(paths()).await;
        let (near, _alt, relay) = both_links(&ends).await;
        let path = ends.client_conn.try_open_path(near).unwrap();
        within("path one is validated", path.validated())
            .await
            .unwrap();

        relay.send_from_alt();
        ends.client_conn
            .abandon_path(PathId::ZERO, APPLICATION_ABANDON_PATH);
        // The request goes over path one and gets no answer the client
        // takes; the server sends again until the test ends.
        let layer = within("client established", ends.client_conn.established())
            .await
            .unwrap();
        let _request = tokio::task::spawn_local(async move { request_and_read_answer!(layer) });
        let layer = within("server established", ends.server_conn.established())
            .await
            .unwrap();
        let _answer = tokio::task::spawn_local(async move { read_request_and_answer!(layer) });
        until(
            "the server sent three datagrams from the other address",
            || sent_from_alt(&relay) >= 3,
        )
        .await;
        assert_eq!(
            client_links(&ends.client_state, EXTRA)
                .iter()
                .map(|link| link.peer)
                .collect::<Vec<_>>(),
            [relay.near],
            "no link path toward the other address"
        );
    });
}
