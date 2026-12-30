//! The tests of a client and a server whose compositions have the DATAGRAM
//! extension, each announcing a `max_datagram_frame_size` or not; the
//! tests send and receive through the handles of the established layers
//! the connection handles give. The module that declares this one gives
//! the parts of the composition, in its order, and the harness for them.
use crate::poll_datagram;
use nitori_io::calls::SendError;
use nitori_io::prelude::*;
use std::{num::NonZeroUsize, task::Poll};

use bytes::Bytes;
use nitori_sync::{IntoShared, LocalShare};
use sakuya_connection::{
    prelude::*, send_strategy::AnyActiveLinkPath,
    v1::application_handles::established_layer::TryOpenStreamError,
};
use sakuya_connection_datagram::application::{
    DatagramPayloadSize, DatagramSend, Datagrams, DroppedDatagrams, LocalDatagrams,
};
use sakuya_stream_v1::connection::LayerEndedError;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::role::Role;

use sakuya_connection_datagram::{
    self as datagram, DatagramConnectionArgs, DatagramOverflow, DatagramQueueBounds,
    application::SendDatagramError,
    driver::test_queue_constructions,
    send::{DatagramSettlement, DatagramState},
};
use sakuya_wire_datagram::MaxDatagramFrameSize;

use crate::{
    QueueConfig, common,
    fixtures::{Waiting, panicked, poll_now, ready},
    loopback::{Run, handshake},
    panic_planner::panic_before_plan,
};

fn datagram_args(size: u32, receive: DatagramQueueBounds) -> DatagramConnectionArgs<QueueConfig> {
    DatagramConnectionArgs {
        transport_parameters: sakuya_wire::parts::list![
            (size > 0).then(|| MaxDatagramFrameSize::new(VarInt::from_u32(size)))
        ],
        queues: QueueConfig {
            receive,
            ..QueueConfig::default()
        },
        resumed_parameters_policy: Default::default(),
    }
}

/// Run a handshake with each side announcing its maximum DATAGRAM frame size.
fn run_announcing(server: u32, client: u32, done: impl FnMut(&Run) -> bool) -> Run {
    handshake(
        |role| {
            let size = match role {
                Role::Server => server,
                Role::Client => client,
            };
            datagram_args(size, DatagramQueueBounds::default())
        },
        done,
    )
}

#[test]
fn local_frame_size_matches_the_parameter_received_by_the_peer() {
    use nitori_driver::need::Ref;
    use sakuya_connection::v1::{
        application_handles::entry::LayerLoan, parameters::PeerTransportParameters,
    };
    use sakuya_wire::parts::Lookup;
    use sakuya_wire_v1::transport_parameters::TransportParameterSlots;

    type Peer = PeerTransportParameters<TransportParameterSlots<crate::Parts>>;
    let size = |n| MaxDatagramFrameSize::new(VarInt::from_u32(n));
    for expected in [None, Some(size(0)), Some(size(1234))] {
        let before = test_queue_constructions();
        handshake(
            |role| match role {
                Role::Client => DatagramConnectionArgs::recommended(),
                Role::Server => match expected {
                    None => DatagramConnectionArgs::default(),
                    Some(limit) => DatagramConnectionArgs {
                        transport_parameters: sakuya_wire::parts::list![Some(limit)],
                        ..Default::default()
                    },
                },
            },
            |run| {
                let (Poll::Ready(Ok(client)), Poll::Ready(Ok(server))) = (
                    poll_now(run.client_handle.established()),
                    poll_now(run.server_handle.established()),
                ) else {
                    return false;
                };
                assert_eq!(
                    client.local_max_datagram_frame_size().unwrap(),
                    Some(size(65535))
                );
                assert_eq!(server.local_max_datagram_frame_size().unwrap(), expected);
                client.reach().lend_layer::<Ref<Peer>, (), _>(|loan| {
                    let LayerLoan::Live(peer) = loan else {
                        panic!("client layer ended")
                    };
                    let slots = peer.known().expect("server parameters received");
                    assert_eq!(
                        *Lookup::<Option<MaxDatagramFrameSize>, _>::get(slots),
                        expected
                    );
                });
                assert_eq!(test_queue_constructions(), before);
                true
            },
        );
    }
}

/// The client opens a stream and sends a datagram through the same
/// handle of its established layer, and the server accepts the stream
/// and receives the datagram through the same handle of its own: the
/// capabilities find their shares wherever the parts are.
#[test]
fn one_layer_handle_opens_streams_and_exchanges_datagrams() {
    let before = test_queue_constructions();
    let mut sent = false;
    let mut client_stream = None;
    let mut server_stream = None;
    let mut read = Vec::new();
    let mut received = None;
    run_announcing(65535, 65535, |run| {
        let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        if client_stream.is_none() {
            let (mut writer, reader) = client.try_open_bi().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"hello"), ()))
                .expect("the data is written");
            writer.close().expect("the stream ends");
            client_stream = Some((writer, reader));
        }
        let Poll::Ready(Ok(server)) = poll_now(run.server_handle.established()) else {
            return false;
        };
        if server_stream.is_none()
            && let Poll::Ready(stream) = poll_now(server.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if let Some((_, reader)) = &mut server_stream {
            let maximum = NonZeroUsize::new(64).expect("not zero");
            while let Poll::Ready(Ok(Some(nitori_io::ChunkSegment {
                chunk,
                metadata: (),
            }))) = poll_now(reader.read_chunk_unpin(maximum))
            {
                read.extend_from_slice(&chunk);
            }
        }
        // Let both drivers process the stream before either endpoint
        // needs DATAGRAM queues.
        if read != b"hello" {
            return false;
        }
        if !sent {
            assert_eq!(test_queue_constructions(), before);
            client
                .datagram_writer()
                .sync_send_unpin(Bytes::from_static(b"ping"), ())
                .expect("the server announced support");
            assert_eq!(test_queue_constructions(), before + 1);
            sent = true;
        }
        if received.is_none()
            && let Poll::Ready(datagram) = poll_datagram(&mut server.datagram_reader())
        {
            let datagram = datagram.expect("the layer goes on");
            received = Some(datagram.value);
        }
        if received.is_some() {
            assert!(
                poll_now(run.server_handle.closed()).is_pending(),
                "the server stays open"
            );
            assert!(
                poll_now(run.client_handle.closed()).is_pending(),
                "the client stays open"
            );
            return true;
        }
        false
    });
    assert_eq!(test_queue_constructions(), before + 2);
    assert_eq!(read, b"hello");
    assert_eq!(received, Some(Bytes::from_static(b"ping")));
}

/// Over the tests' in-memory link, a client completes the handshake,
/// waits to receive a datagram, and sends one whose ticket waits to be
/// settled; before the datagram is written, a poll of the client's
/// connection panics, the host catches the panic and drops the driver.
/// Both waits are woken: the receive ends with the layer's end, the
/// driver's panic, and the ticket settles as withdrawn as the layer
/// ended.
#[test]
fn a_panic_in_the_clients_poll_ends_the_waits_on_its_datagrams() {
    let mut layer = None;
    let mut receive = None;
    let mut settle = None;
    let run = run_announcing(65535, 65535, |run| {
        if run.client_panicked {
            return true;
        }
        if layer.is_some() {
            return false;
        }
        let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        let reader = client.datagram_reader();
        let mut receiving = Waiting::new(async move {
            let mut reader = reader;
            reader.receive_item_unpin().await
        });
        let mut ticket = client
            .datagram_writer()
            .sync_send_unpin(Bytes::from_static(b"ping"), ())
            .expect("the server announced support");
        assert_eq!(ticket.state(), DatagramState::Waiting);
        let mut settling = Waiting::new(async move {
            let settlement = ticket.settled().await;
            (settlement, ticket)
        });
        assert!(receiving.poll().is_pending(), "the server sent nothing");
        assert!(settling.poll().is_pending(), "the datagram waits");
        panic_before_plan();
        (receive, settle) = (Some(receiving), Some(settling));
        layer = Some(client);
        false
    });
    assert!(run.client_panicked, "the client's poll panicked");
    let (mut receive, mut settle) = (receive.expect("waits"), settle.expect("waits"));
    assert!(receive.wakes() > 0, "the receive is woken");
    assert!(settle.wakes() > 0, "the ticket's wait is woken");
    assert!(matches!(receive.poll(), Poll::Ready(Err(error)) if panicked(error.end())));
    let Poll::Ready((settlement, ticket)) = settle.poll() else {
        panic!("the ticket settles");
    };
    assert_eq!(
        settlement,
        DatagramSettlement::Withdrawn(datagram::send::DatagramWithdrawCause::LayerEnded)
    );
    assert_eq!(
        ticket.state(),
        DatagramState::Withdrawn(datagram::send::DatagramWithdrawCause::LayerEnded)
    );
    drop(ticket);
    let layer = layer.expect("the client's layer");
    for told in ends_of(&layer) {
        assert!(panicked(told.expect("the layer ended").end()));
    }
}

/// How `layer` ended, as opening a stream and sending a datagram on it tell
/// code generic over the handle: the two errors are of one type, with no bound
/// that says so.
fn ends_of<L>(layer: &L) -> [Option<LayerEndedError<L::CloseCause>>; 2]
where
    L: OpenStreams
        + Datagrams<
            SendCapability: DatagramSend<Parameters: Default, Destination: From<AnyActiveLinkPath>>,
        >,
{
    let opened = match layer.try_open_uni() {
        Err(TryOpenStreamError::LayerEnded { source }) => Some(source),
        _ => None,
    };
    let sent = match layer
        .datagram_writer()
        .sync_send_unpin(Bytes::from_static(b"late"), ())
    {
        Err(SendError::Receiver {
            source: SendDatagramError::LayerEnded { source },
        }) => Some(source),
        _ => None,
    };
    [opened, sent]
}

/// A datagram written into a packet whose acknowledgment has not come
/// when the client's poll panics settles as lost: its packet's fate is
/// never known. One more datagram sent after it moves it out of the
/// send queue first, so that it is woken from among those in flight.
#[test]
fn a_panic_in_the_clients_poll_settles_a_datagram_in_flight_as_lost() {
    let mut ticket = None;
    let mut settle = None;
    let mut later = None;
    let run = run_announcing(65535, 65535, |run| {
        if run.client_panicked {
            return true;
        }
        if settle.is_some() {
            return false;
        }
        let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        if ticket.is_none() {
            if !matches!(
                poll_now(run.server_handle.established()),
                Poll::Ready(Ok(_))
            ) {
                return false;
            }
            // Keep the acknowledgment from returning before the next test step.
            run.withhold_server_datagrams();
            ticket = Some(
                client
                    .datagram_writer()
                    .sync_send_unpin(Bytes::from_static(b"ping"), ())
                    .expect("the server announced support"),
            );
        }
        let ticket = ticket.as_mut().expect("the datagram was queued");
        if ticket.state() != DatagramState::Sent {
            return false;
        }
        let mut ticket = core::mem::replace(
            ticket,
            client
                .datagram_writer()
                .sync_send_unpin(Bytes::from_static(b"pong"), ())
                .expect("the server announced support"),
        );
        let mut settling = Waiting::new(async move {
            let settlement = ticket.settled().await;
            (settlement, ticket)
        });
        assert!(settling.poll().is_pending(), "the datagram is in flight");
        panic_before_plan();
        settle = Some(settling);
        later = Some(client);
        false
    });
    assert!(run.client_panicked, "the client's poll panicked");
    let mut settle = settle.expect("a datagram was in flight before an acknowledgment");
    assert!(settle.wakes() > 0, "the ticket's wait is woken");
    let Poll::Ready((settlement, sent)) = settle.poll() else {
        panic!("the ticket settles");
    };
    assert_eq!(settlement, DatagramSettlement::Lost);
    assert_eq!(sent.state(), DatagramState::Lost);
    drop(sent);
    ticket.expect("sent");
    drop(later);
}

/// The server keeps two datagrams received at most and takes no new
/// one beyond them; the client sends three, which the server does not
/// read. Its layer counts the one it dropped. Once the server closes
/// the connection, its layer is gone, and what its queues received
/// stays: it reads the first datagram while the connection closes and
/// the second once the connection ended, and only then the layer's end;
/// the count of what was dropped stays all along.
#[test]
fn what_a_layer_received_is_read_after_it_ended_and_its_drops_still_count() {
    let receive = |role| match role {
        Role::Server => DatagramQueueBounds {
            bytes: 2 * sakuya_connection_datagram::RECEIVE_DATAGRAM_OVERHEAD + 12,
            overflow: DatagramOverflow::RejectNew,
        },
        Role::Client => DatagramQueueBounds::default(),
    };
    let mut sent = false;
    let mut server_layer = None;
    let mut closed = false;
    let mut during_close = None;
    handshake(
        |role| datagram_args(65535, receive(role)),
        |run| {
            if !sent {
                let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
                    return false;
                };
                let mut writer = client.datagram_writer();
                for payload in [&b"one"[..], b"two", b"three"] {
                    writer
                        .sync_send_unpin(Bytes::from_static(payload), ())
                        .expect("the server announced support");
                }
                sent = true;
            }
            if server_layer.is_none()
                && let Poll::Ready(layer) = poll_now(run.server_handle.established())
            {
                server_layer = Some(layer.expect("the server's handshake completed"));
            }
            let Some(server) = &server_layer else {
                return false;
            };
            if !closed {
                if server.dropped_datagrams() == 1 {
                    run.server_handle.close(common::AppClose(7));
                    closed = true;
                }
                return false;
            }
            if during_close.is_none() {
                assert!(
                    matches!(poll_now(server.ended()), Poll::Ready(_)),
                    "the layer ended with the close"
                );
                assert!(!run.server_ended, "the connection closes");
                let Poll::Ready(first) = poll_datagram(&mut server.datagram_reader()) else {
                    panic!("what was received is there at once");
                };
                let first = first.expect("received before the end");
                during_close = Some((first.value, server.dropped_datagrams()));
            }
            run.server_ended
        },
    );
    assert_eq!(
        during_close,
        Some((Bytes::from_static(b"one"), 1)),
        "read while the connection closes"
    );
    let server = server_layer.expect("the server's layer");
    let Poll::Ready(Ok(second)) = poll_datagram(&mut server.datagram_reader()) else {
        panic!("the second is read once the connection ended");
    };
    assert_eq!(second.value, Bytes::from_static(b"two"));
    assert!(matches!(
        poll_datagram(&mut server.datagram_reader()),
        Poll::Ready(Err(_))
    ));
    assert_eq!(server.dropped_datagrams(), 1);
}

/// A ticket made one that can be cloned: the clones read the same datagram,
/// and dropping one of them does not withdraw it. A datagram whose ticket was
/// dropped before it was written is sent too.
#[test]
fn a_shared_ticket_settles_its_datagram_and_dropping_tickets_withdraws_nothing() {
    let mut tickets = None;
    let mut received = Vec::new();
    let mut settled = None;
    run_announcing(65535, 65535, |run| {
        let (Poll::Ready(Ok(client)), Poll::Ready(Ok(server))) = (
            poll_now(run.client_handle.established()),
            poll_now(run.server_handle.established()),
        ) else {
            return false;
        };
        if tickets.is_none() {
            let ticket = client
                .datagram_writer()
                .sync_send_unpin(Bytes::from_static(b"shared"), ())
                .expect("the server announced support");
            let ticket = IntoShared::<LocalShare>::into_shared(ticket);
            let other = ticket.clone();
            drop(ticket);
            tickets = Some(other);
            let dropped = client
                .datagram_writer()
                .sync_send_unpin(Bytes::from_static(b"dropped"), ())
                .expect("the server announced support");
            assert_eq!(dropped.state(), DatagramState::Waiting);
            drop(dropped);
        }
        while let Poll::Ready(datagram) = poll_datagram(&mut server.datagram_reader()) {
            let datagram = datagram.expect("the layer goes on");
            received.push(datagram.value);
        }
        if let Some(ticket) = &mut tickets
            && settled.is_none()
            && let Poll::Ready(settlement) = poll_now(ticket.settled())
        {
            settled = Some(settlement);
        }
        settled.is_some() && received.len() == 2
    });
    received.sort();
    assert_eq!(
        received,
        [
            Bytes::from_static(b"dropped"),
            Bytes::from_static(b"shared")
        ],
        "no drop withdrew a datagram"
    );
    assert_eq!(settled, Some(DatagramSettlement::Acknowledged));
    tickets.expect("sent");
}

#[test]
fn a_client_and_a_server_exchange_datagrams() {
    let mut ticket = None;
    let mut answered = false;
    let mut answer = None;
    let mut settled = None;
    run_announcing(65535, 65535, |run| {
        let (Poll::Ready(Ok(client)), Poll::Ready(Ok(server))) = (
            poll_now(run.client_handle.established()),
            poll_now(run.server_handle.established()),
        ) else {
            return false;
        };
        if ticket.is_none() {
            let mut writer = client.datagram_writer();
            ticket = Some(
                writer
                    .sync_send_unpin(Bytes::from_static(b"ping"), ())
                    .expect("the server announced support"),
            );
        }
        if !answered && let Poll::Ready(received) = poll_datagram(&mut server.datagram_reader()) {
            let received = received.expect("the layer goes on");
            assert!(!received.metadata.received_zero_rtt());
            assert_eq!(received.value, Bytes::from_static(b"ping"));
            server
                .datagram_writer()
                .sync_send_unpin(Bytes::from_static(b"pong"), ())
                .expect("the client announced support");
            answered = true;
        }
        if answer.is_none()
            && let Poll::Ready(received) = poll_datagram(&mut client.datagram_reader())
        {
            answer = Some(received.expect("the layer goes on").value);
        }
        if let Some(ticket) = &mut ticket
            && settled.is_none()
            && let Poll::Ready(settlement) = poll_now(ticket.settled())
        {
            settled = Some(settlement);
        }
        if answer.is_some() && settled.is_some() {
            assert!(
                poll_now(run.server_handle.closed()).is_pending(),
                "the server stays open"
            );
            assert!(
                poll_now(run.client_handle.closed()).is_pending(),
                "the client stays open"
            );
            return true;
        }
        false
    });
    assert_eq!(answer, Some(Bytes::from_static(b"pong")));
    assert_eq!(settled, Some(DatagramSettlement::Acknowledged));
    let ticket = ticket.expect("sent");
    assert_eq!(ticket.state(), DatagramState::Acknowledged);
    drop(ticket);
}

/// A server that announces no `max_datagram_frame_size` takes no
/// DATAGRAM frame: the client's writer refuses to send (RFC 9221 §3).
#[test]
fn nothing_is_sent_to_a_server_that_did_not_announce_support() {
    let mut refused = None;
    run_announcing(0, 65535, |run| {
        let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        let mut writer = client.datagram_writer();
        assert_eq!(client.datagram_payload_size(&AnyActiveLinkPath), Some(0));
        refused = Some(
            writer
                .sync_send_unpin(Bytes::from_static(b"ping"), ())
                .map(drop),
        );
        true
    });
    assert!(
        matches!(
            refused,
            Some(Err(SendError::Receiver {
                source: SendDatagramError::NotSupportedByPeer
            }))
        ),
        "{refused:?}"
    );
}

/// A datagram over the server's limit, counted with a Length field, is
/// refused with the limit (RFC 9221 §3); one at the limit is taken.
#[test]
fn a_datagram_over_the_servers_limit_is_too_large() {
    let mut results = None;
    run_announcing(100, 65535, |run| {
        let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        let mut writer = client.datagram_writer();
        let limits = writer.datagram_limits().unwrap().unwrap();
        assert_eq!(client.datagram_payload_size(&AnyActiveLinkPath), Some(97));
        let at_limit = writer
            .sync_send_unpin(Bytes::from(vec![0; 97]), ())
            .map(drop);
        let over = writer
            .sync_send_unpin(Bytes::from(vec![0; 98]), ())
            .map(drop);
        results = Some((limits.peer, at_limit, over));
        true
    });
    let (limit, at_limit, over) = results.expect("the client's layer was built");
    assert_eq!(limit, 97);
    assert!(at_limit.is_ok(), "{at_limit:?}");
    assert!(
        matches!(
            over,
            Err(SendError::Receiver {
                source: SendDatagramError::TooLarge { limit: 97 }
            })
        ),
        "{over:?}"
    );
}
