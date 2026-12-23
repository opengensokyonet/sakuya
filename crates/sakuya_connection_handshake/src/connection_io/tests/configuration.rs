//! Mistakes of the host that a function finds before it starts. It gives the
//! handshake back, and runs once they are corrected.

use std::{
    sync::Arc,
    task::{Context, Poll, Waker},
};

use kasen_handshake::{
    crypto_stream::CryptoLevel,
    handshake::{HandshakeError, RunHandshakeError},
    message::MessageLimits,
    server::handshake::ServerHandshakeConfigurationError,
};
use nitori_crypto::NamedGroup;
use sakuya_connection::{
    prelude::*,
    v1::{
        crypto::{CryptoReceiveCapacities, HandshakeWindow, InitialWindow},
        handshake::{HandshakeAccessError, transport::Transport as _},
    },
};

use super::{
    super::{
        HandshakeConnectionError, HandshakeIo, ReceiveWindowError, ReceiveWindowOperationError,
        SharedHandshakeIo, SharedHandshakeIoParts,
    },
    fixtures::{
        client_capacities, client_tickets, poll_now, server_capacities, server_tickets, tls_clock,
    },
    host::{
        FirstRead, HostServer, Peer, ServerConfiguration, ServerStart, Shared, World,
        client_configuration, client_task, reset, server_configuration, server_task, start_client,
        start_server,
    },
};

type Mistake = ServerHandshakeConfigurationError<ReceiveWindowOperationError<ReceiveWindowError>>;

type ServerIo = SharedHandshakeIo<Shared<HostServer>>;

/// Starts the server's function, which finds a mistake.
fn mistaken(
    server: &Peer<HostServer>,
    io: ServerIo,
    config: ServerConfiguration,
) -> (ServerIo, ServerConfiguration, Mistake) {
    let Poll::Ready(Err(RunHandshakeError::Configuration { source })) =
        poll_now(kasen_handshake::server::handshake(io, config))
    else {
        panic!("the server has a mistake");
    };
    assert!(poll_now(server.handle.closed()).is_pending());
    (source.io, source.config, source.source)
}

#[test]
fn a_server_completes_once_its_windows_are_corrected() {
    reset();
    let clock = tls_clock();
    let (mut client, io) = start_client(client_capacities());
    let mut client_task = client_task(
        &client,
        io,
        client_configuration(&clock, client_tickets(&clock), 1),
    );
    client_task.turn();
    let first = client.poll();
    let small = InitialWindow::check(4096, 0).unwrap();
    let (mut server, io) = start_server(
        CryptoReceiveCapacities::server_initial(small),
        first,
        ServerStart::default(),
    );
    let config = server_configuration(
        &clock,
        server_tickets(&clock),
        NamedGroup::X25519,
        Arc::default(),
    );

    let io = SharedHandshakeIo::new(io, server.handle.clone());
    let (mut io, config, mistake) = mistaken(&server, io, config);
    assert!(matches!(
        mistake,
        ServerHandshakeConfigurationError::InitialWindow { .. }
    ));
    let needed = MessageLimits::default().server_receive_window(CryptoLevel::Initial);
    let window = InitialWindow::check(needed, needed).unwrap();
    assert_eq!(io.ensure_initial_window(window), Ok(true));
    // The connection goes on beside the host meanwhile.
    client.deliver(server.poll());

    let (mut io, config, mistake) = mistaken(&server, io, config);
    assert!(matches!(
        mistake,
        ServerHandshakeConfigurationError::HandshakeWindow {
            source: ReceiveWindowOperationError::Window {
                source: ReceiveWindowError::NotProvided {
                    level: CryptoLevel::Handshake
                }
            }
        }
    ));
    io.io_mut()
        .set_handshake_window(HandshakeWindow::check(4096, 0).unwrap());

    let server_task = server_task(&server, io.into_parts().io, config);
    let mut world = World {
        client,
        client_task,
        server,
        server_task,
    };
    world.until("both sides complete", |world| {
        world.server_task.output.is_some()
            && poll_now(world.client.handle.handshake_completed()).is_ready()
    });
    assert!(matches!(world.server_task.output, Some(Ok(()))));
}

/// It is not a mistake to correct: the connection takes nothing more, and its
/// driver is still to write the reason.
#[test]
fn a_handshake_given_up_before_the_start_does_not_come_back() {
    reset();
    let clock = tls_clock();
    let (mut server, io) = start_server(server_capacities(), Vec::new(), ServerStart::default());
    let config = server_configuration(
        &clock,
        server_tickets(&clock),
        NamedGroup::X25519,
        Arc::default(),
    );
    let mut handshake = io.into_handshake();
    handshake.abandon();
    let access = SharedHandshakeIo::new(HandshakeIo::new(handshake), server.handle.clone());
    let Poll::Ready(Err(RunHandshakeError::Handshake { source })) =
        poll_now(kasen_handshake::server::handshake(access, config))
    else {
        panic!("the server's handshake was given up");
    };
    assert!(matches!(
        source,
        HandshakeError::Transport {
            source: HandshakeConnectionError::Access {
                source: HandshakeAccessError::Closed
            }
        }
    ));
    assert!(poll_now(server.handle.closed()).is_pending());
    server.poll();
    assert!(poll_now(server.handle.closed()).is_ready());
}

#[test]
fn a_first_message_read_elsewhere_comes_back_before_anything_is_read() {
    reset();
    let clock = tls_clock();
    let (mut client, io) = start_client(client_capacities());
    let mut task = client_task(
        &client,
        io,
        client_configuration(&clock, client_tickets(&clock), 1),
    );
    task.turn();
    let (mut server, io) = start_server(
        server_capacities(),
        client.poll(),
        ServerStart {
            // The type of the message.
            first_read: FirstRead::Bytes(1),
            ..ServerStart::default()
        },
    );
    server.poll();
    let config = server_configuration(
        &clock,
        server_tickets(&clock),
        NamedGroup::X25519,
        Arc::default(),
    );
    let io = SharedHandshakeIo::new(io, server.handle.clone());
    let (io, _, mistake) = mistaken(&server, io, config);
    assert!(matches!(
        mistake,
        ServerHandshakeConfigurationError::FirstMessageReadElsewhere
    ));

    // All but the byte read elsewhere is still there.
    let SharedHandshakeIoParts { mut io, handle } = io.into_parts();
    let mut view = io.with_handle(&handle);
    let mut rest = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    while let Poll::Ready(count) = view
        .interact(|transport| transport.poll_read(&mut cx, &mut rest))
        .unwrap()
    {
        assert!(count > 0);
    }
    let length = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]);
    assert_eq!(rest.len(), 3 + length as usize);
}
