//! What goes wrong once a server's handshake completed. Its function returns
//! `Ok(())`.

use std::{cell::RefCell, rc::Rc, sync::Arc, task::Poll};

use bytes::Bytes;
use kasen_handshake::{
    crypto_stream::CryptoLevel, handshake::HandshakeError,
    message::new_session_ticket::TicketLifetime, server::handshake::TicketIssueError,
};
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    prelude::*,
    v1::{
        application_handles::connection::ConnectionHandle,
        close::{LocalCloseCause, TransportClose as _},
        crypto::CryptoLevelMoveError,
        error::ConnectionError,
        handshake::{
            HandshakeConnection,
            transport::{ReceiveQueueGrowthError, Transport as _},
        },
    },
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::ErrorSum as _;
use sakuya_wire_v1::transport_error::TransportErrorCode;

use super::{
    super::{HandshakeIo, HandshakeView},
    access::{HostAccess, LendHandshake},
    fixtures::{
        RECEIVE_AREA_BYTES, ServerTickets, TlsClock, client_capacities, client_tickets, poll_now,
        server_capacities, server_tickets, tls_clock,
    },
    host::{
        HostClient, ServerConfiguration, ServerStart, Shared, Task, World, client_configuration,
        ran, reset, server_configuration, start_client, start_server,
    },
};

/// Writes more at the Handshake level once the client's Finished is written,
/// before the function moves to the next level.
struct MoreAfterFinished {
    io: HandshakeIo<HostClient>,
    handle: ConnectionHandle<Shared<HostClient>>,
    more: Option<Bytes>,
}

impl LendHandshake for MoreAfterFinished {
    type Composition = HostClient;

    fn lend(&mut self) -> HandshakeView<'_, HostClient> {
        if self.io.is_complete()
            && let Some(mut more) = self.more.take()
        {
            let length = more.len();
            let written = self
                .io
                .with_handle(&self.handle)
                .interact(|transport| transport.write(&mut more))
                .expect("the connection is open")
                .expect("the level is still written to");
            assert_eq!(written, length);
        }
        self.io.with_handle(&self.handle)
    }
}

/// Hands the handshake back when the function drops its access.
struct HandsBack<C: HandshakeConnection> {
    io: Option<HandshakeIo<C>>,
    handle: ConnectionHandle<Shared<C>>,
    back: Rc<RefCell<Option<HandshakeIo<C>>>>,
}

impl<C: HandshakeConnection> LendHandshake for HandsBack<C> {
    type Composition = C;

    fn lend(&mut self) -> HandshakeView<'_, C> {
        let io = self.io.as_mut().expect("it is handed back at the end");
        io.with_handle(&self.handle)
    }
}

impl<C: HandshakeConnection> Drop for HandsBack<C> {
    fn drop(&mut self) {
        *self.back.borrow_mut() = self.io.take();
    }
}

/// RFC 9001 §4.1.3: the server has read all it reads at the Handshake level.
#[test]
fn bytes_after_the_clients_finished_close_the_connection_and_not_the_function() {
    reset();
    let clock = tls_clock();
    let (mut client, io) = start_client(client_capacities());
    let access = HostAccess::new(MoreAfterFinished {
        io,
        handle: client.handle.clone(),
        more: Some(Bytes::from_static(b"more")),
    });
    let config = client_configuration(&clock, client_tickets(&clock), 1);
    let mut client_task =
        Task::new(async move { ran(kasen_handshake::client::handshake(access, config).await) });
    client_task.turn();
    let (server, io) = start_server(server_capacities(), client.poll(), ServerStart::default());
    let back = Rc::default();
    let access = HostAccess::new(HandsBack {
        io: Some(io),
        handle: server.handle.clone(),
        back: Rc::clone(&back),
    });
    let config = configuration(&clock, server_tickets(&clock));
    let server_task =
        Task::new(async move { ran(kasen_handshake::server::handshake(access, config).await) });
    let mut world = World {
        client,
        client_task,
        server,
        server_task,
    };
    world.until("the server's function ends", |world| {
        world.server_task.output.is_some()
    });
    assert!(
        matches!(world.server_task.output, Some(Ok(()))),
        "{:?}",
        world.server_task.output
    );
    assert!(poll_now(world.server.handle.handshake_completed()).is_ready());
    let io = back.take().expect("the function dropped its access");
    assert!(io.is_complete(), "what goes wrong later does not undo it");
    let Poll::Ready(CloseReason::Local(cause)) = poll_now(world.server.handle.closed()) else {
        panic!("the server closed the connection");
    };
    let LocalCloseCause::Handshake(HandshakeError::Transport { source }) = &*cause else {
        panic!("the server closed for another reason: {cause:?}");
    };
    assert_eq!(source.code(), TransportErrorCode::PROTOCOL_VIOLATION);
    assert!(
        matches!(
            source.0.as_error().downcast_ref::<ConnectionError>(),
            Some(ConnectionError::CryptoLevelMove {
                source: CryptoLevelMoveError::UnreadBytes {
                    level: CryptoLevel::Handshake
                }
            })
        ),
        "{source:?}"
    );
}

fn configuration(clock: &TlsClock, tickets: ServerTickets) -> ServerConfiguration {
    server_configuration(clock, tickets, NamedGroup::X25519, Arc::default())
}

#[test]
fn a_ticket_that_cannot_be_issued_is_told_to_the_observer_alone() {
    let clock = tls_clock();
    // It has room for no ticket, and issues one for each connection.
    let full = ServerTickets::new(
        AwsLcBackend,
        Arc::clone(&clock),
        1,
        TicketLifetime::new(3600).unwrap(),
        true,
        0,
    );
    let config = configuration(&clock, full);
    let failures = Arc::clone(&config.ticket_issue_failures);
    let mut world = World::connect(
        client_configuration(&clock, client_tickets(&clock), 1),
        config,
    );
    world.until("both sides complete", |world| {
        world.server_task.output.is_some()
            && poll_now(world.client.handle.handshake_completed()).is_ready()
    });
    assert!(matches!(world.server_task.output, Some(Ok(()))));
    assert!(matches!(
        failures.0.lock().unwrap()[..],
        [TicketIssueError::Seal { .. }]
    ));
    world.settle();
    assert!(poll_now(world.server.handle.closed()).is_pending());
    assert!(poll_now(world.client.handle.closed()).is_pending());
    assert!(world.client_task.output.is_none());
}

/// Tries to enlarge the receiver at the first visit after the handshake
/// completed.
struct GrowsLate<C: HandshakeConnection> {
    io: HandshakeIo<C>,
    handle: ConnectionHandle<Shared<C>>,
    answer: Rc<RefCell<Option<Result<bool, ReceiveQueueGrowthError>>>>,
}

impl<C: HandshakeConnection> LendHandshake for GrowsLate<C> {
    type Composition = C;

    fn lend(&mut self) -> HandshakeView<'_, C> {
        if self.io.is_complete() && self.answer.borrow().is_none() {
            let answer = self
                .io
                .with_handle(&self.handle)
                .interact(|transport| {
                    transport.ensure_receive_queue_byte_capacity(RECEIVE_AREA_BYTES * 2)
                })
                .expect("the connection is open");
            *self.answer.borrow_mut() = Some(answer);
        }
        self.io.with_handle(&self.handle)
    }
}

#[test]
fn the_receiver_does_not_grow_once_the_handshake_completed() {
    reset();
    let clock = tls_clock();
    let answers = [Rc::default(), Rc::default()];
    let (mut client, io) = start_client(client_capacities());
    let access = HostAccess::new(GrowsLate {
        io,
        handle: client.handle.clone(),
        answer: Rc::clone(&answers[0]),
    });
    let config = client_configuration(&clock, client_tickets(&clock), 1);
    let mut client_task =
        Task::new(async move { ran(kasen_handshake::client::handshake(access, config).await) });
    client_task.turn();
    let (server, io) = start_server(server_capacities(), client.poll(), ServerStart::default());
    let access = HostAccess::new(GrowsLate {
        io,
        handle: server.handle.clone(),
        answer: Rc::clone(&answers[1]),
    });
    let config = configuration(&clock, server_tickets(&clock));
    let server_task =
        Task::new(async move { ran(kasen_handshake::server::handshake(access, config).await) });
    let mut world = World {
        client,
        client_task,
        server,
        server_task,
    };
    world.until(
        "both functions visit the connection after completion",
        |_| answers.iter().all(|answer| answer.borrow().is_some()),
    );
    for answer in answers {
        assert!(matches!(
            *answer.borrow(),
            Some(Err(ReceiveQueueGrowthError::HandshakeEnded))
        ));
    }
}
