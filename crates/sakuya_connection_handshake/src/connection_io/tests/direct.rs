//! The functions on connections whose hosts hold the drivers and lend them.

use std::{future::poll_fn, rc::Rc, sync::Arc, task::Poll};

use kasen_handshake::{
    client::handshake::ClientHandshakeConfigurationError,
    crypto_stream::CryptoLevel,
    handshake::{HandshakeError, RunHandshakeError},
};
use nitori_crypto::NamedGroup;
use sakuya_connection::{
    prelude::*,
    v1::{
        close::LocalCloseCause,
        crypto::{CryptoReceiveCapacities, HandshakeWindow, OneRttWindow},
        handshake::HandshakeAccessError,
    },
};
use sakuya_stream_v1::connection::CloseReason;

use super::{
    super::{
        DirectHandshake, HandshakeConnectionError, HandshakeIo, ReceiveWindowError,
        ReceiveWindowOperationError,
        operations::{RunClient, RunServer},
    },
    fixtures::{
        TlsClock, client_capacities, client_tickets, poll_now, server_capacities, server_tickets,
        tls_clock,
    },
    host::{
        ClientConfiguration, ClientEnd, Gate, HostClient, HostServer, Peer, ServerConfiguration,
        ServerEnd, ServerStart, Task, World, client_configuration, ran, reset,
        server_configuration, start_client, start_server,
    },
};
use crate::common::AppClose;

fn client_task(
    peer: &Peer<HostClient>,
    io: HandshakeIo<HostClient>,
    config: ClientConfiguration,
) -> Task<ClientEnd> {
    let driver = Rc::clone(&peer.shared);
    let mut handshake = DirectHandshake::new(io, RunClient::new(config));
    Task::new(poll_fn(move |cx| {
        handshake.poll(&mut driver.borrow_mut(), cx).map(ran)
    }))
}

fn server_task(
    peer: &Peer<HostServer>,
    io: HandshakeIo<HostServer>,
    config: ServerConfiguration,
) -> Task<ServerEnd> {
    let driver = Rc::clone(&peer.shared);
    let mut handshake = DirectHandshake::new(io, RunServer::new(config));
    Task::new(poll_fn(move |cx| {
        handshake.poll(&mut driver.borrow_mut(), cx).map(ran)
    }))
}

fn configuration(clock: &TlsClock) -> ClientConfiguration {
    client_configuration(clock, client_tickets(clock), 1)
}

fn connect(gate: Arc<Gate>) -> World {
    reset();
    let clock = tls_clock();
    let (mut client, io) = start_client(client_capacities());
    let mut client_task = client_task(&client, io, configuration(&clock));
    client_task.turn();
    let (server, io) = start_server(server_capacities(), client.poll(), ServerStart::default());
    let config = server_configuration(&clock, server_tickets(&clock), NamedGroup::X25519, gate);
    let server_task = server_task(&server, io, config);
    World {
        client,
        client_task,
        server,
        server_task,
    }
}

#[test]
fn a_handshake_completes_and_ends_with_the_connection() {
    let mut world = connect(Arc::default());
    world.until("both sides complete", |world| {
        world.server_task.output.is_some()
            && poll_now(world.client.handle.handshake_completed()).is_ready()
    });
    assert!(matches!(world.server_task.output, Some(Ok(()))));
    world.settle();
    assert!(world.client_task.output.is_none(), "it reads tickets");
    world.client.handle.close(AppClose(23));
    world.settle();
    assert!(matches!(world.client_task.output, Some(Ok(()))));
}

/// The signature never comes, and nothing else wakes the task.
#[test]
fn a_connection_that_closes_ends_a_function_that_waits_for_a_signature() {
    let gate = Gate::shut();
    let mut world = connect(Arc::clone(&gate));
    world.until("the server signs", |_| gate.has_waiter());
    world.settle();
    assert!(world.server_task.output.is_none());
    world.server.handle.close(AppClose(7));
    world.settle();
    let Some(Err(HandshakeError::Transport {
        source: HandshakeConnectionError::Closed { source },
    })) = &world.server_task.output
    else {
        panic!("the server did not end: {:?}", world.server_task.output);
    };
    let CloseReason::Local(cause) = source.reason() else {
        panic!("the application closed the connection");
    };
    assert!(matches!(**cause, LocalCloseCause::Application(AppClose(7))));
    assert!(gate.has_waiter(), "it still waits for the signature");
}

#[test]
fn a_mistake_gives_the_handshake_and_the_configuration_back() {
    reset();
    let clock = tls_clock();
    let windows = client_capacities();
    let (client, io) = start_client(CryptoReceiveCapacities::client_initial(
        windows.initial_window(),
    ));
    let mut handshake = DirectHandshake::new(io, RunClient::new(configuration(&clock)));
    let Poll::Ready(Err(RunHandshakeError::Configuration { source })) = poll_now(poll_fn(|cx| {
        handshake.poll(&mut client.shared.borrow_mut(), cx)
    })) else {
        panic!("no window for the Handshake level was given");
    };
    assert!(matches!(
        source.source,
        ClientHandshakeConfigurationError::HandshakeWindow {
            source: ReceiveWindowOperationError::Window {
                source: ReceiveWindowError::NotProvided {
                    level: CryptoLevel::Handshake
                }
            }
        }
    ));
    drop(handshake);
    assert!(poll_now(client.handle.closed()).is_pending());

    let mut io = source.io;
    let capacity = |level| windows.capacity(level).expect("a client's level");
    io.set_handshake_window(HandshakeWindow::check(capacity(CryptoLevel::Handshake), 0).unwrap());
    io.set_one_rtt_window(OneRttWindow::check(capacity(CryptoLevel::OneRtt), 0).unwrap());
    let mut client = client;
    let mut task = client_task(&client, io, source.config);
    task.turn();
    assert!(task.output.is_none());
    assert!(!client.poll().is_empty(), "the ClientHello is sent");
}

#[test]
fn a_dropped_handshake_closes_the_connection() {
    let mut world = connect(Gate::shut());
    world.client_task = Task::new(std::future::pending());
    world.client.poll();
    let Poll::Ready(CloseReason::Local(cause)) = poll_now(world.client.handle.closed()) else {
        panic!("the handshake was given up");
    };
    assert!(matches!(*cause, LocalCloseCause::HandshakeAbandoned));
}

/// Its windows are asked for first, before anything is written.
#[test]
fn the_driver_of_another_connection_is_a_mistake_to_correct() {
    reset();
    let clock = tls_clock();
    let (mut client, io) = start_client(client_capacities());
    let (other, _other_io) = start_client(client_capacities());
    let mut handshake = DirectHandshake::new(io, RunClient::new(configuration(&clock)));
    let Poll::Ready(Err(RunHandshakeError::Configuration { source })) = poll_now(poll_fn(|cx| {
        handshake.poll(&mut other.shared.borrow_mut(), cx)
    })) else {
        panic!("the function was given another connection");
    };
    assert!(matches!(
        source.source,
        ClientHandshakeConfigurationError::InitialWindow {
            source: ReceiveWindowOperationError::Access {
                source: HandshakeAccessError::DifferentConnection
            }
        }
    ));
    assert!(poll_now(client.handle.closed()).is_pending());
    assert!(poll_now(other.handle.closed()).is_pending());

    let mut task = client_task(&client, source.io, source.config);
    task.turn();
    assert!(task.output.is_none());
    assert!(!client.poll().is_empty(), "the ClientHello is sent");
}
