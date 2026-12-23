use sakuya_connection::{prelude::*, send_strategy::AnyActiveLinkPath};
use std::task::Poll;

use bytes::Bytes;
use nitori_sync::{IntoShared, LocalShare};
use sakuya_connection_datagram::{
    ServerReceivedDatagram,
    application::{
        DatagramPayloadSize, DatagramPayloadSizeWatcher, DatagramReader, Datagrams,
        WatchDatagramPayloadSize,
    },
    send::{DatagramSettlement, DatagramState},
};

use crate::{client_role::set_client_role, common, fixtures::poll_now, loopback::handshake};
use sakuya_connection_datagram::DatagramConnectionArgs;

/// The client's strategy ends a datagram's intent when the client's
/// link path changes role: the queues let its destination decide at
/// once, which publishes it again with the same ticket, before any
/// other send; the datagram then reaches the server and is
/// acknowledged.
#[test]
fn a_datagram_intent_the_strategy_ends_is_published_again_at_once() {
    let mut step = 0;
    let mut ticket = None;
    let mut published = (0, 0);
    let mut state = None;
    let mut received = None;
    let mut settled = None;
    handshake(
        |_| DatagramConnectionArgs::default(),
        |run| {
            let (Poll::Ready(Ok(client)), Poll::Ready(Ok(server))) = (
                poll_now(run.client_handle.established()),
                poll_now(run.server_handle.established()),
            ) else {
                return false;
            };
            match step {
                0 => set_client_role(run, Some(common::now() + common::ms(60_000))),
                1 => {
                    common::ending::end_at_next_role_change("DatagramIntent");
                    ticket = Some(
                        client
                            .datagram_writer()
                            .send(Bytes::from_static(b"ping"))
                            .expect("the server announced support"),
                    );
                    published.0 = common::ending::published("DatagramIntent");
                    set_client_role(run, None);
                    // Observe the reaction before the next exchange can acknowledge it.
                    published.1 = common::ending::published("DatagramIntent");
                    state = ticket.as_ref().map(|ticket| ticket.state());
                }
                _ => {}
            }
            step += 1;
            if received.is_none()
                && let Poll::Ready(datagram) = poll_now(server.datagram_reader().recv())
            {
                let datagram: ServerReceivedDatagram = datagram.expect("the layer goes on");
                received = Some(datagram.into_bytes());
            }
            if let Some(ticket) = &mut ticket
                && settled.is_none()
                && let Poll::Ready(settlement) = poll_now(ticket.settled())
            {
                settled = Some(settlement);
            }
            received.is_some() && settled.is_some()
        },
    );
    assert_eq!(
        published,
        (1, 2),
        "published again once, with no other send"
    );
    assert!(
        matches!(state, Some(DatagramState::Waiting | DatagramState::Sent)),
        "the ticket goes on: {state:?}"
    );
    assert_eq!(received, Some(Bytes::from_static(b"ping")));
    assert_eq!(settled, Some(DatagramSettlement::Acknowledged));
    ticket.expect("sent").release();
}

/// A ticket made one that can be cloned: the clones read the same datagram,
/// and dropping one of them does not withdraw it. A writer moved to another
/// thread sends as well, and its ticket settles alike.
#[test]
fn a_shared_ticket_and_a_writer_on_another_thread_settle_their_datagrams() {
    let mut tickets = None;
    let mut apart = None;
    let mut received = Vec::new();
    let mut settled = (None, None);
    handshake(
        |_| DatagramConnectionArgs::default(),
        |run| {
            let (Poll::Ready(Ok(client)), Poll::Ready(Ok(server))) = (
                poll_now(run.client_handle.established()),
                poll_now(run.server_handle.established()),
            ) else {
                return false;
            };
            if tickets.is_none() {
                let ticket = client
                    .datagram_writer()
                    .send(Bytes::from_static(b"shared"))
                    .expect("the server announced support");
                let ticket = IntoShared::<LocalShare>::into_shared(ticket);
                let other = ticket.clone();
                drop(ticket);
                tickets = Some(other);
                let writer = client.datagram_writer();
                let sending = std::thread::spawn(move || {
                    writer
                        .send(Bytes::from_static(b"apart"))
                        .expect("the server announced support")
                });
                apart = Some(sending.join().expect("the writer's thread"));
            }
            while let Poll::Ready(datagram) = poll_now(server.datagram_reader().recv()) {
                let datagram: ServerReceivedDatagram = datagram.expect("the layer goes on");
                received.push(datagram.into_bytes());
            }
            if let Some(ticket) = &mut tickets
                && settled.0.is_none()
                && let Poll::Ready(settlement) = poll_now(ticket.settled())
            {
                settled.0 = Some(settlement);
            }
            if let Some(ticket) = &mut apart
                && settled.1.is_none()
                && let Poll::Ready(settlement) = poll_now(ticket.settled())
            {
                settled.1 = Some(settlement);
            }
            settled.0.is_some() && settled.1.is_some()
        },
    );
    received.sort();
    assert_eq!(
        received,
        [Bytes::from_static(b"apart"), Bytes::from_static(b"shared")],
        "the drop of one clone withdrew nothing"
    );
    assert_eq!(
        settled,
        (
            Some(DatagramSettlement::Acknowledged),
            Some(DatagramSettlement::Acknowledged)
        )
    );
    tickets.expect("sent").release();
    apart.expect("sent").release();
}

/// A writer of the locked queues reaches neither the link paths nor the
/// strategy; the layer it was taken from answers how much its datagrams can hold, and
/// tells of a change, with locked queues as with any others.
#[test]
fn a_layer_with_locked_queues_answers_for_its_writer() {
    handshake(
        |_| DatagramConnectionArgs::default(),
        |run| {
            let Poll::Ready(Ok(server)) = poll_now(run.server_handle.established()) else {
                return false;
            };
            let writer = server.datagram_writer();
            let mut watch = server.watch_datagram_payload_size(AnyActiveLinkPath);
            let size = watch.read().expect("the server's link path carries");
            assert!(writer.datagram_limits().peer >= size);
            assert_eq!(server.datagram_payload_size(&AnyActiveLinkPath), Some(size));
            assert!(poll_now(watch.changed()).is_pending());
            writer
                .send(Bytes::from(vec![0; size]))
                .expect("the client announced support")
                .release();
            true
        },
    );
}
