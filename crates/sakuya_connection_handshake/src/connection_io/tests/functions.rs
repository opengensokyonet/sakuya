//! The functions of kasen on two connections: the handshakes they complete,
//! and how they end when the connection closes or they fail.

use std::{cell::Cell, num::NonZeroUsize, rc::Rc, sync::Arc, task::Poll};

use bytes::Bytes;
use kasen_handshake::{
    client::{
        ServerTarget,
        checks::encrypted_extensions::EarlyDataOutcome,
        handshake::{ClientAlertError, ServerIdentity},
        ticket::ClientTicketStore as _,
    },
    handshake::HandshakeError,
};
use nitori_crypto::NamedGroup;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::{
    prelude::*,
    v1::{
        application_handles::established_layer::{
            AcceptStreams, EstablishedLayerHandle, OpenStreams,
        },
        close::LocalCloseCause,
        error::ConnectionError,
        handshake::transport::ServerEarlyLayer,
    },
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};
use sakuya_wire::parts::ErrorSum as _;
use sakuya_wire_v1::{encryption_level::EncryptionLevel, role::Role};

use super::{
    super::HandshakeConnectionError,
    fixtures::{
        ClientTickets, SERVER_CID, ServerTickets, TlsClock, cid, client_tickets, h3, poll_now,
        server_tickets, tls_clock,
    },
    host::{
        ClientCause, ClientConfiguration, ClientEnd, FirstRead, Gate, HostClient, Peer,
        ServerCause, ServerEnd, ServerStart, Shared, Task, World, at_signature,
        client_configuration, server_configuration,
    },
};
use crate::common::{self, AppClose};

const EARLY: &[u8] = b"early stream";

/// Which data the client sends before the server answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Early {
    Nothing,
    Stream,
}

struct Tickets {
    clock: TlsClock,
    client: ClientTickets,
    server: ServerTickets,
    /// The server of the next connections.
    start: ServerStart,
}

impl Tickets {
    fn new() -> Self {
        let clock = tls_clock();
        Self {
            client: client_tickets(&clock),
            server: server_tickets(&clock),
            clock,
            start: ServerStart::default(),
        }
    }

    fn client_has_one(&self) -> bool {
        let target = ServerTarget::from_host_name("example.com").unwrap();
        let scope = sakuya_connection::v1::advancing::version_resumption_scope(
            sakuya_wire_v1::header::VERSION,
        );
        let ticket = self.client.take(&target, &scope);
        let has = ticket.is_some();
        if let Some(ticket) = ticket {
            self.client.store(&target, &scope, ticket);
        }
        has
    }

    fn client_config(&self, early: Early) -> ClientConfiguration {
        let mut config = client_configuration(&self.clock, self.client.clone(), 1);
        if early == Early::Stream {
            config.settings.early_data = true;
        }
        config
    }

    /// Runs a connection to the end of both functions.
    fn run(&self, group: NamedGroup, early: Early, outcome: EarlyDataOutcome, resumed: bool) {
        let mut world = World::connect_with(
            self.client_config(early),
            server_configuration(&self.clock, self.server.clone(), group, Arc::default()),
            self.start,
            |client| {
                if early == Early::Stream {
                    send_early(client);
                }
            },
        );
        world.until("the server's function ends", |world| {
            world.server_task.output.is_some()
        });
        assert!(matches!(world.server_task.output, Some(Ok(()))));
        world.until("the client completes", |world| {
            poll_now(world.client.handle.handshake_completed()).is_ready()
        });
        world.until("the client has a ticket", |_| self.client_has_one());

        let Poll::Ready(Ok(facts)) = poll_now(world.client.handle.handshake_completed()) else {
            panic!("the client completed");
        };
        assert_eq!(facts.early_data, outcome);
        assert_eq!(facts.application_protocol, Some(h3()));
        assert_eq!(
            matches!(facts.identity, ServerIdentity::Verified(_)),
            !resumed
        );
        let Poll::Ready(Ok(facts)) = poll_now(world.server.handle.handshake_completed()) else {
            panic!("the server completed");
        };
        assert_eq!(facts.resumed, resumed);
        assert_eq!(facts.selected.target, "web");
        assert_eq!(facts.selected.application_protocol, Some(h3()));
        // The exporter named by the host's types reached both connections.
        assert!(matches!(
            poll_now(world.client.handle.exporter()),
            Poll::Ready(Ok(_))
        ));
        assert!(matches!(
            poll_now(world.server.handle.exporter()),
            Poll::Ready(Ok(_))
        ));
        if early == Early::Stream {
            assert!(sent_zero_rtt(), "the client sent the stream in 0-RTT");
            if outcome == EarlyDataOutcome::Accepted {
                receive_early(&mut world);
            }
        }

        // A client's function reads tickets until the connection closes.
        assert!(world.client_task.output.is_none());
        world.client.handle.close(AppClose(23));
        world.settle();
        assert!(matches!(world.client_task.output, Some(Ok(()))));
    }
}

fn send_early(client: &Peer<HostClient>) {
    let Poll::Ready(Ok(Some(layer))) = poll_now(client.handle.early()) else {
        panic!("the ClientHello offers 0-RTT");
    };
    write_early(&layer);
}

/// Whether the client's connection has sent a 0-RTT packet.
fn sent_zero_rtt() -> bool {
    common::events::recorded(Role::Client).iter().any(|event| {
        matches!(
            event,
            common::events::Recorded::Sent {
                level: EncryptionLevel::ZeroRtt,
                ..
            }
        )
    })
}

fn write_early(layer: &EstablishedLayerHandle<Shared<HostClient>>) {
    let (mut writer, _reader) = layer
        .try_open_bi()
        .expect("the remembered parameters grant streams");
    assert!(matches!(
        poll_now(writer.write_all_unpin(Bytes::from_static(EARLY), ())),
        Poll::Ready(Ok(()))
    ));
    writer.close().expect("the stream closes");
}

fn receive_early(world: &mut World) {
    let Poll::Ready(Ok(layer)) = poll_now(world.server.handle.established()) else {
        panic!("the server completed");
    };
    let Poll::Ready(Ok((_writer, mut reader))) = poll_now(layer.accept_bi()) else {
        panic!("the server accepted the stream");
    };
    let mut received = Vec::new();
    loop {
        match poll_now(reader.read_chunk_unpin(NonZeroUsize::new(64).unwrap())) {
            Poll::Ready(Ok(Some(segment))) => received.extend_from_slice(segment.chunk.as_ref()),
            Poll::Ready(Ok(None)) => break,
            Poll::Ready(Err(error)) => panic!("reading failed: {error:?}"),
            Poll::Pending => world.step(),
        }
    }
    assert_eq!(received, EARLY);
    assert!(reader.received_zero_rtt());
}

#[test]
fn a_full_handshake_completes_and_the_next_one_resumes_with_early_data() {
    let tickets = Tickets::new();
    let group = NamedGroup::X25519;
    tickets.run(group, Early::Nothing, EarlyDataOutcome::NotOffered, false);
    tickets.run(group, Early::Stream, EarlyDataOutcome::Accepted, true);
}

#[test]
fn a_ticket_resumes_without_offering_early_data_by_default() {
    let tickets = Tickets::new();
    let group = NamedGroup::X25519;
    tickets.run(group, Early::Nothing, EarlyDataOutcome::NotOffered, false);
    tickets.run(group, Early::Nothing, EarlyDataOutcome::NotOffered, true);
}

#[test]
fn a_server_without_the_ticket_rejects_early_data() {
    let mut tickets = Tickets::new();
    let group = NamedGroup::X25519;
    tickets.run(group, Early::Nothing, EarlyDataOutcome::NotOffered, false);
    tickets.server = server_tickets(&tickets.clock);
    tickets.run(group, Early::Stream, EarlyDataOutcome::Rejected, false);
}

#[test]
fn a_hello_retry_request_completes_and_rejects_early_data() {
    let tickets = Tickets::new();
    let group = NamedGroup::SECP256R1;
    tickets.run(group, Early::Nothing, EarlyDataOutcome::NotOffered, false);
    tickets.run(group, Early::Stream, EarlyDataOutcome::Rejected, true);
}

#[test]
fn parameters_below_the_remembered_ones_reject_early_data() {
    let mut tickets = Tickets::new();
    let group = NamedGroup::X25519;
    tickets.run(group, Early::Nothing, EarlyDataOutcome::NotOffered, false);
    // The tickets remember 65536.
    tickets.start.max_data = Some(32_768);
    tickets.run(group, Early::Stream, EarlyDataOutcome::Rejected, true);
}

#[test]
fn a_deferred_layer_still_begins_early_for_accepted_early_data() {
    let tickets = Tickets::new();
    let group = NamedGroup::X25519;
    tickets.run(group, Early::Nothing, EarlyDataOutcome::NotOffered, false);
    let mut world = World::connect_with(
        tickets.client_config(Early::Stream),
        server_configuration(
            &tickets.clock,
            tickets.server.clone(),
            group,
            Arc::default(),
        ),
        ServerStart {
            early_layer: ServerEarlyLayer::Defer,
            ..ServerStart::default()
        },
        send_early,
    );
    let held = world.server_alone();
    assert!(poll_now(world.server.handle.handshake_completed()).is_pending());
    assert!(matches!(
        poll_now(world.server.handle.early()),
        Poll::Ready(Ok(Some(_)))
    ));
    world.client.deliver(held);
    world.until("both sides complete", |world| {
        world.server_task.output.is_some()
            && poll_now(world.client.handle.handshake_completed()).is_ready()
    });
    let Poll::Ready(Ok(facts)) = poll_now(world.client.handle.handshake_completed()) else {
        panic!("the client completed");
    };
    assert_eq!(facts.early_data, EarlyDataOutcome::Accepted);
}

/// What the server wrote before it waits for its signature is sent, and its
/// connection goes on meanwhile. The client takes each message as it comes:
/// from EncryptedExtensions on it sends no 0-RTT. The rejected layer ends when
/// the handshake completes.
#[test]
fn a_rejection_reaches_the_client_before_the_server_has_signed() {
    let mut tickets = Tickets::new();
    let group = NamedGroup::X25519;
    tickets.run(group, Early::Nothing, EarlyDataOutcome::NotOffered, false);
    tickets.server = server_tickets(&tickets.clock);
    let gate = Gate::shut();
    let mut early = None;
    let mut world = World::connect_with(
        tickets.client_config(Early::Stream),
        server_configuration(
            &tickets.clock,
            tickets.server.clone(),
            group,
            Arc::clone(&gate),
        ),
        ServerStart::default(),
        |client| {
            let Poll::Ready(Ok(Some(layer))) = poll_now(client.handle.early()) else {
                panic!("the ClientHello offers 0-RTT");
            };
            early = Some(layer);
        },
    );
    let early = early.expect("the client has an early layer");
    assert!(poll_now(early.ended()).is_pending());
    world.until("the server signs", |_| gate.has_waiter());
    world.settle();
    assert!(gate.has_waiter());
    assert!(poll_now(world.client.handle.handshake_completed()).is_pending());
    write_early(&early);
    world.settle();
    assert!(!sent_zero_rtt());
    assert!(poll_now(early.ended()).is_pending());

    gate.open();
    world.until("both sides complete", |world| {
        world.server_task.output.is_some()
            && poll_now(world.client.handle.handshake_completed()).is_ready()
    });
    assert!(matches!(world.server_task.output, Some(Ok(()))));
    assert!(matches!(
        poll_now(early.ended()),
        Poll::Ready(LayerEnd::ZeroRttRejected)
    ));
}

#[test]
fn a_function_handed_to_another_task_reads_the_tickets_there() {
    let tickets = Tickets::new();
    let mut world = World::connect(
        client_configuration(&tickets.clock, tickets.client.clone(), 1),
        server_configuration(
            &tickets.clock,
            tickets.server.clone(),
            NamedGroup::X25519,
            Arc::default(),
        ),
    );
    world.until("the client completes", |world| {
        poll_now(world.client.handle.handshake_completed()).is_ready()
    });
    assert!(!tickets.client_has_one());

    let former = world.client_task.hand_over();
    // The connection keeps no waker of the former task.
    assert_eq!(Arc::strong_count(&former), 1);
    let wakes = former.count();
    world.until("the client has a ticket", |_| tickets.client_has_one());
    assert_eq!(former.count(), wakes, "the former task is left alone");
    assert!(world.client_task.output.is_none());
}

#[test]
fn a_server_completes_with_a_first_message_read_before() {
    let clock = tls_clock();
    let mut world = World::connect_with(
        client_configuration(&clock, client_tickets(&clock), 1),
        server_configuration(
            &clock,
            server_tickets(&clock),
            NamedGroup::X25519,
            Arc::default(),
        ),
        ServerStart {
            first_read: FirstRead::ClientHello,
            ..ServerStart::default()
        },
        |_| (),
    );
    world.until("both sides complete", |world| {
        world.server_task.output.is_some()
            && poll_now(world.client.handle.handshake_completed()).is_ready()
    });
    assert!(matches!(world.server_task.output, Some(Ok(()))));
}

fn world(gate: &Arc<Gate>, early_layer: ServerEarlyLayer) -> World {
    let clock = tls_clock();
    World::connect_with(
        client_configuration(&clock, client_tickets(&clock), 1),
        server_configuration(
            &clock,
            server_tickets(&clock),
            NamedGroup::X25519,
            Arc::clone(gate),
        ),
        ServerStart {
            early_layer,
            ..ServerStart::default()
        },
        |_| (),
    )
}

/// A server that waits for a signature, and a client that waits for it.
fn signing(early_layer: ServerEarlyLayer) -> (World, Arc<Gate>) {
    let gate = Gate::shut();
    let mut world = world(&gate, early_layer);
    world.until("the server signs", |_| gate.has_waiter());
    world.settle();
    assert!(world.client_task.output.is_none());
    assert!(world.server_task.output.is_none());
    (world, gate)
}

fn client_reason(end: &Option<ClientEnd>) -> &CloseReason<ClientCause> {
    let Some(Err(HandshakeError::Transport {
        source: HandshakeConnectionError::Closed { source },
    })) = end
    else {
        panic!("the client did not end with a close reason: {end:?}");
    };
    source.reason()
}

fn server_reason(end: &Option<ServerEnd>) -> &CloseReason<ServerCause> {
    let Some(Err(HandshakeError::Transport {
        source: HandshakeConnectionError::Closed { source },
    })) = end
    else {
        panic!("the server did not end with a close reason: {end:?}");
    };
    source.reason()
}

/// The cause the client's application sees for its close.
fn client_cause(world: &World) -> Arc<ClientCause> {
    let Poll::Ready(CloseReason::Local(cause)) = poll_now(world.client.handle.closed()) else {
        panic!("the client closed the connection");
    };
    cause
}

#[test]
fn a_server_layer_begins_when_the_host_says() {
    for (early_layer, begun) in [
        (ServerEarlyLayer::Enable, true),
        (ServerEarlyLayer::Defer, false),
    ] {
        // The server has the Handshake keys and waits for its signature.
        let (world, _gate) = signing(early_layer);
        let Poll::Ready(Ok(layer)) = poll_now(world.server.handle.early()) else {
            panic!("the server decided about its early layer");
        };
        assert_eq!(layer.is_some(), begun);
    }
}

/// The connection is not borrowed while a service outside it is asked, nor
/// while that answers.
#[test]
fn a_key_may_use_the_connection_while_it_signs() {
    let gate = Gate::shut();
    let mut world = world(&gate, ServerEarlyLayer::Enable);
    let asked = Rc::new(Cell::new(0));
    let (server, count) = (Rc::clone(&world.server.shared), Rc::clone(&asked));
    at_signature(move || {
        assert!(server.try_borrow_mut().is_ok(), "the connection is let go");
        count.set(count.get() + 1);
    });
    world.until("the server signs", |_| gate.has_waiter());
    let before = asked.get();
    assert!(before >= 2, "asked, and polled for the answer");
    gate.open();
    world.until("the server's function ends", |world| {
        world.server_task.output.is_some()
    });
    assert!(matches!(world.server_task.output, Some(Ok(()))));
    assert!(asked.get() > before);
}

#[test]
fn a_connection_closed_before_the_handshake_completes_fails_the_functions() {
    let (mut world, gate) = signing(ServerEarlyLayer::Enable);
    world.client.handle.close(AppClose(7));
    // The client waits for CRYPTO bytes, and is woken without any.
    world.settle();
    let CloseReason::Local(cause) = client_reason(&world.client_task.output) else {
        panic!("the application closed the connection");
    };
    assert!(matches!(**cause, LocalCloseCause::Application(AppClose(7))));

    // The server waits for a signature, which never comes.
    world.until("the server's function ends", |world| {
        world.server_task.output.is_some()
    });
    assert!(gate.has_waiter());
    assert!(matches!(
        server_reason(&world.server_task.output),
        CloseReason::Peer(_)
    ));
}

#[test]
fn a_dropped_driver_fails_the_function() {
    let (mut world, _gate) = signing(ServerEarlyLayer::Enable);
    world.client.drive = None;
    world.settle();
    assert!(matches!(
        client_reason(&world.client_task.output),
        CloseReason::Aborted(AbortCause::DriverDropped)
    ));
}

#[test]
fn a_dropped_function_closes_the_connection() {
    let (mut world, _gate) = signing(ServerEarlyLayer::Enable);
    world.client_task = Task::new(std::future::pending());
    world.client.poll();
    assert!(matches!(
        *client_cause(&world),
        LocalCloseCause::HandshakeAbandoned
    ));
}

#[test]
fn an_alert_closes_the_connection_with_the_failure_the_function_returns() {
    let clock = tls_clock();
    let mut world = World::connect(
        // It does not trust the root of the server's certificate.
        client_configuration(&clock, client_tickets(&clock), 3),
        server_configuration(
            &clock,
            server_tickets(&clock),
            NamedGroup::X25519,
            Arc::default(),
        ),
    );
    world.until("both functions end", |world| {
        world.client_task.output.is_some() && world.server_task.output.is_some()
    });
    let Some(Err(HandshakeError::Alert { source: returned })) = &world.client_task.output else {
        panic!("the client did not reject: {:?}", world.client_task.output);
    };
    assert!(matches!(**returned, ClientAlertError::Certificate { .. }));
    let cause = client_cause(&world);
    let LocalCloseCause::Handshake(HandshakeError::Alert { source: kept }) = &*cause else {
        panic!("the client closed for another reason: {cause:?}");
    };
    assert!(Arc::ptr_eq(returned, kept));
    assert!(matches!(
        server_reason(&world.server_task.output),
        CloseReason::Peer(_)
    ));
}

#[test]
fn an_error_of_the_connection_closes_it_with_the_original_source() {
    let clock = tls_clock();
    let mut world = World::connect_with(
        client_configuration(&clock, client_tickets(&clock), 1),
        server_configuration(
            &clock,
            server_tickets(&clock),
            NamedGroup::X25519,
            Arc::default(),
        ),
        // The client chose another one: TRANSPORT_PARAMETER_ERROR.
        ServerStart {
            original: Some(cid(&SERVER_CID)),
            ..ServerStart::default()
        },
        |_| (),
    );
    world.until("the client's function ends", |world| {
        world.client_task.output.is_some()
    });
    let CloseReason::Local(returned) = client_reason(&world.client_task.output) else {
        panic!("the client found the error");
    };
    let LocalCloseCause::Handshake(HandshakeError::Transport { source }) = &**returned else {
        panic!("the client closed for another reason: {returned:?}");
    };
    // The original error, not a copy or a text.
    assert!(
        matches!(
            source.0.as_error().downcast_ref::<ConnectionError>(),
            Some(ConnectionError::PeerTransportParameters { .. })
        ),
        "{source:?}"
    );
    assert!(Arc::ptr_eq(returned, &client_cause(&world)));
}
