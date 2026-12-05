use std::{rc::Rc, task::Poll};

use bytes::Bytes;
use sakuya_connection::role::LinkPathRole;
use sakuya_connection_datagram::{
    ServerReceivedDatagram,
    application::{Datagrams, DetachedDatagrams},
    send::{DatagramSettlement, DatagramState, DatagramTicketCredential},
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
                0 => set_client_role(
                    run,
                    LinkPathRole::Settling(common::now() + common::ms(60_000)),
                ),
                1 => {
                    common::ending::end_at_next_role_change("DatagramIntent");
                    ticket = Some(
                        Datagrams::datagram_writer(&client)
                            .send(Bytes::from_static(b"ping"))
                            .expect("the server announced support"),
                    );
                    published.0 = common::ending::published("DatagramIntent");
                    set_client_role(run, LinkPathRole::Active);
                    // Observe the reaction before the next exchange can acknowledge it.
                    published.1 = common::ending::published("DatagramIntent");
                    state = ticket.as_ref().map(|ticket| ticket.state());
                }
                _ => {}
            }
            step += 1;
            if received.is_none()
                && let Poll::Ready(datagram) = poll_now(Datagrams::recv_datagram(&server))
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

/// A ticket turned into one with a shared credential is cloned: the
/// clones read the same datagram, and dropping one of them does not
/// withdraw it. The writer with an independent share sends as well,
/// and its ticket settles alike.
#[test]
fn a_shared_ticket_and_a_detached_writer_settle_their_datagrams() {
    let mut tickets = None;
    let mut detached = None;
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
                    .expect("the server announced support")
                    .into_shared::<Rc<DatagramTicketCredential>>();
                let other = ticket.clone();
                drop(ticket);
                tickets = Some(other);
                detached = Some(
                    client
                        .datagram_writer_detached()
                        .send(Bytes::from_static(b"detached"))
                        .expect("the server announced support"),
                );
            }
            while let Poll::Ready(datagram) = poll_now(Datagrams::recv_datagram(&server)) {
                let datagram: ServerReceivedDatagram = datagram.expect("the layer goes on");
                received.push(datagram.into_bytes());
            }
            if let Some(ticket) = &mut tickets
                && settled.0.is_none()
                && let Poll::Ready(settlement) = poll_now(ticket.settled())
            {
                settled.0 = Some(settlement);
            }
            if let Some(ticket) = &mut detached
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
        [
            Bytes::from_static(b"detached"),
            Bytes::from_static(b"shared")
        ],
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
    detached.expect("sent").release();
}
