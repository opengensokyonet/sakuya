//! A server made for an attempt whose first datagram does not open.

use std::sync::Arc;

use sakuya_connection::v1::connection_ids::PeerHandshakeConnectionId;
use sakuya_datagram_routing_v1::{
    claim::queue::DatagramDeliveryQueue as _,
    route::{
        association::{MatchAssociation, PacketForms, RouteMatcher},
        index::RouteIndex as _,
    },
};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid},
    header::VERSION,
};

use super::{
    super::fixtures::{Posting, Target, link_to},
    initial_packets::poll_after,
    *,
};

const PING: &[u8] = &[0x01];

/// The domain of a server that is found by the client's first Destination
/// Connection ID, as other attempts under the same one are.
fn routing() -> (Routing, TestReceiver) {
    let (mut routing, receiver) = Routing::new(&[cid(&SERVER_CID)]);
    let registration = routing.router.index().register(
        RouteMatcher::new(
            MatchAssociation::InitialDcid(NonEmptyCid::new(cid(&CLIENT_DCID)).expect("not empty")),
            PacketForms::ALL,
            VERSION,
        ),
        Arc::new(Posting(receiver.poster())) as Arc<Target>,
    );
    routing._registrations.push(registration);
    (routing, receiver)
}

/// `datagram` with one byte of its first packet's ciphertext altered.
fn altered(datagram: &Bytes) -> Bytes {
    let mut bytes = datagram.to_vec();
    bytes[200] ^= 1;
    Bytes::from(bytes)
}

/// Starts a server on `link` with `flight`, whose datagrams hold
/// `flight_bytes` and do not open. Delivers an Initial packet from another
/// source under the same Destination Connection ID, then the client's own over
/// another link and over `link`, and checks that the server takes the last
/// only.
fn takes_only_the_clients_own(
    flight: FirstFlight<ServerChoices>,
    flight_bytes: usize,
    link: &TestLinkId,
) {
    let keys = PacketKeys::new();
    let (routing, receiver) = routing();
    let mut server = start_server(flight, receiver, &routing, link, 16);
    let outer = Outer::new();
    assert!(outer.poll(&mut server).is_pending());
    assert!(crypto_bytes(&mut server).is_empty());
    assert!(received().is_empty());
    let before = credit(&mut server, link);

    let other = initial(
        cid(&[0xbb; 8]),
        0,
        &crypto(0, b"other"),
        MIN_DATAGRAM_SIZE,
        &keys.client_initial,
    );
    poll_after(&mut server, &outer, &routing, link, other, ms(5));
    assert!(crypto_bytes(&mut server).is_empty());
    assert!(received().is_empty());
    assert_eq!(
        credit(&mut server, link),
        before,
        "another attempt's datagram is not the connection's"
    );

    let again = padded_initial(1, &crypto(0, b"hello"), &keys.client_initial);
    let elsewhere = link_to(([127, 0, 0, 1], 4433).into());
    poll_after(
        &mut server,
        &outer,
        &routing,
        &elsewhere,
        again.clone(),
        ms(6),
    );
    assert!(crypto_bytes(&mut server).is_empty());
    assert!(
        !common::events::recorded(sakuya_wire_v1::role::Role::Server)
            .iter()
            .any(|event| matches!(
                event,
                common::events::Recorded::Dropped { reason, .. } if reason == "NoLinkPath"
            )),
        "a datagram over another link is not taken to be dropped"
    );

    let size = flight_bytes + again.len();
    poll_after(&mut server, &outer, &routing, link, again, ms(7));
    assert_eq!(crypto_bytes(&mut server), b"hello");
    assert_eq!(received(), [(EncryptionLevel::Initial, 1)]);
    assert_initial_ack_and_credit(&mut server, link, size, &keys.server_initial, 1..=1);
}

#[test]
fn the_clients_initial_is_received_after_a_first_datagram_that_did_not_open() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let first = altered(&padded_initial(
        0,
        &crypto(0, b"hello"),
        &keys.client_initial,
    ));
    let size = first.len();
    let link = link();
    takes_only_the_clients_own(
        FirstFlight::Datagrams(vec![arrived(first, &link)]),
        size,
        &link,
    );
}

#[test]
fn the_clients_initial_is_received_after_reading_a_first_datagram_that_did_not_open() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let first = altered(&padded_initial(
        0,
        &crypto(0, b"hello"),
        &keys.client_initial,
    ));
    let size = first.len();
    let link = link();
    let mut state = preread::state();
    // the reading ends without a ClientHello
    let (_routing, mut receiver) = routing();
    assert!(
        Outer::new()
            .poll(&mut pin!(read_first_flight::<ServerChoices, Parts, _, _>(
                &mut state,
                [arrived(first, &link)],
                &mut receiver,
                MessageLimits::default(),
            )))
            .is_pending()
    );
    assert_eq!(state.received_bytes(), size);
    takes_only_the_clients_own(FirstFlight::Read(state), size, &link);
}

/// The Source Connection ID of the first Initial packet that opened.
fn peer(server: &mut Server) -> Option<ConnectionId> {
    server
        .operate(&KeyAddress::<Root, Root>::here(), |view| {
            ViewField::<PeerHandshakeConnectionId>::field(&view).get()
        })
        .unwrap()
        .unwrap()
}

/// An Initial packet from the client that does not open, altered or forged,
/// adds to the anti-amplification limit and to the packets that failed
/// authentication (RFC 9001 §6.6), and leaves nothing else.
#[test]
fn initials_that_do_not_open_leave_only_credit() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let link = link();
    let bad = |number| {
        altered(&padded_initial(
            number,
            &crypto(0, b"other"),
            &keys.client_initial,
        ))
    };
    let (routing, receiver) = routing();
    let mut server = start_server(
        FirstFlight::Datagrams(vec![arrived(bad(0), &link), arrived(bad(1), &link)]),
        receiver,
        &routing,
        &link,
        16,
    );
    let outer = Outer::new();
    assert!(outer.poll(&mut server).is_pending());
    let mut bytes = 2 * MIN_DATAGRAM_SIZE;
    for number in 2..6 {
        poll_after(
            &mut server,
            &outer,
            &routing,
            &link,
            bad(number),
            ms(u64::from(number)),
        );
        bytes += MIN_DATAGRAM_SIZE;
        assert_eq!(credit(&mut server, &link), Some(3 * bytes as u64));
        assert_eq!(peer(&mut server), None);
        assert!(crypto_bytes(&mut server).is_empty());
        assert_eq!((held(&mut server), held_bytes(&mut server)), (0, 0));
        assert!(received().is_empty());
        assert!(common::take_sent().is_empty());
    }

    let good = padded_initial(6, &crypto(0, b"hello"), &keys.client_initial);
    bytes += good.len();
    poll_after(&mut server, &outer, &routing, &link, good, ms(7));
    assert_eq!(peer(&mut server), Some(cid(&CLIENT_CID)));
    assert_eq!(crypto_bytes(&mut server), b"hello");
    assert_initial_ack_and_credit(&mut server, &link, bytes, &keys.server_initial, 6..=6);
}

/// A ClientHello in two datagrams, the first of which does not open: the
/// second is received while the server knows no connection ID of the client's.
#[test]
fn the_rest_of_a_client_hello_is_received_after_a_first_part_that_did_not_open() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let link = link();
    let first = |number| padded_initial(number, &crypto(0, b"hel"), &keys.client_initial);
    let (routing, receiver) = routing();
    let mut server = start_server(
        FirstFlight::Datagrams(vec![arrived(altered(&first(0)), &link)]),
        receiver,
        &routing,
        &link,
        16,
    );
    let outer = Outer::new();
    assert!(outer.poll(&mut server).is_pending());

    let second = padded_initial(1, &crypto(3, b"lo"), &keys.client_initial);
    poll_after(&mut server, &outer, &routing, &link, second, ms(5));
    assert_eq!(peer(&mut server), Some(cid(&CLIENT_CID)));
    assert!(crypto_bytes(&mut server).is_empty());
    assert_eq!(received(), [(EncryptionLevel::Initial, 1)]);

    poll_after(&mut server, &outer, &routing, &link, first(2), ms(7));
    assert_eq!(crypto_bytes(&mut server), b"hello");
}

/// The client's 0-RTT packets are the connection's before any packet opened,
/// and wait for their keys within the limit of what is held.
#[test]
fn early_data_after_a_first_datagram_that_did_not_open_is_held_within_the_limit() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let link = link();
    let hello = |number| padded_initial(number, &crypto(0, b"hello"), &keys.client_initial);
    let (routing, receiver) = routing();
    let mut server = start_server(
        FirstFlight::Datagrams(vec![arrived(altered(&hello(0)), &link)]),
        receiver,
        &routing,
        &link,
        1,
    );
    let outer = Outer::new();
    assert!(outer.poll(&mut server).is_pending());
    assert_eq!(held(&mut server), 0);
    for at in [5, 6] {
        let early = zero_rtt(PING, &keys.client_initial);
        poll_after(&mut server, &outer, &routing, &link, early, ms(at));
        assert_eq!(held(&mut server), 1);
    }

    poll_after(&mut server, &outer, &routing, &link, hello(1), ms(7));
    assert_eq!(crypto_bytes(&mut server), b"hello");
    assert_eq!(held(&mut server), 1);
}

/// The attempt was registered by a 0-RTT packet, and the Initial packet that
/// followed does not open.
#[test]
fn the_clients_initial_is_received_after_early_data_and_an_initial_that_did_not_open() {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let link = link();
    let hello = |number| padded_initial(number, &crypto(0, b"hello"), &keys.client_initial);
    let (routing, receiver) = routing();
    let mut server = start_server(
        FirstFlight::Datagrams(vec![
            arrived(zero_rtt(PING, &keys.client_initial), &link),
            arrived(altered(&hello(0)), &link),
        ]),
        receiver,
        &routing,
        &link,
        16,
    );
    let outer = Outer::new();
    assert!(outer.poll(&mut server).is_pending());
    assert_eq!(peer(&mut server), None);
    assert_eq!(held(&mut server), 1, "the 0-RTT packet waits for its keys");

    poll_after(&mut server, &outer, &routing, &link, hello(1), ms(5));
    assert_eq!(peer(&mut server), Some(cid(&CLIENT_CID)));
    assert_eq!(crypto_bytes(&mut server), b"hello");
    assert_eq!(held(&mut server), 1);
}
