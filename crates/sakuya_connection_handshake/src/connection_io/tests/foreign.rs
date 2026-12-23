//! A handle or a driver of another connection than the handshake's.
//!
//! While the handshake's own driver is there and its connection open, an
//! operation fails with `DifferentConnection`. Once its own connection has
//! closed, or its driver is gone, the error is its own reason to close. The
//! other connection's reason is never in the error.

use std::{
    cell::Cell,
    rc::Rc,
    task::{Context, Poll, Waker},
};

use kasen_handshake::handshake::HandshakeError;
use sakuya_connection::{
    prelude::*,
    v1::{
        application_handles::connection::ConnectionHandle, close::LocalCloseCause,
        handshake::HandshakeAccessError,
    },
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason};

use super::{
    super::{HandshakeConnectionError, HandshakeIo, HandshakeView, closing::ClosingWait},
    access::{HostAccess, LendHandshake},
    capabilities::{EVERY_REACH, Reach, read, reason, visit, write},
    fixtures::{client_capacities, client_tickets, poll_now, tls_clock},
    host::{
        ClientCause, ClientEnd, HostClient, Peer, Shared, Task, client_configuration, ran, reset,
        start_client,
    },
};
use crate::common::AppClose;

fn assert_closed_by_the_application(reason: &CloseReason<ClientCause>, code: u32) {
    let CloseReason::Local(cause) = reason else {
        panic!("the application closed the connection: {reason:?}");
    };
    assert!(
        matches!(&**cause, LocalCloseCause::Application(AppClose(found)) if *found == code),
        "{cause:?}"
    );
}

/// With another connection's handle, or its driver, each operation fails with
/// `DifferentConnection` while the handshake's own driver is there. The other
/// connection's reason to close is not taken for the handshake's.
#[test]
fn another_connection_that_closed_is_told_apart_while_the_own_driver_runs() {
    for reach in EVERY_REACH {
        reset();
        let (client, mut io) = start_client(client_capacities());
        let (other, _other_io) = start_client(client_capacities());
        other.handle.close(AppClose(3));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(visit(&mut io, &other, reach, |mut view| view.closed()).is_none());
        assert!(
            visit(&mut io, &other, reach, |view| view
                .get_mut()
                .poll_closing(ClosingWait::Closing, &mut cx))
            .is_pending()
        );
        let Poll::Ready(read) = visit(&mut io, &other, reach, |view| read(view, &mut cx)) else {
            panic!("another connection's bytes are not waited for");
        };
        let written = visit(&mut io, &other, reach, write).unwrap_err();
        for error in [read, written] {
            assert!(matches!(
                error,
                HandshakeConnectionError::Access {
                    source: HandshakeAccessError::DifferentConnection
                }
            ));
        }
        assert!(poll_now(client.handle.closed()).is_pending());
    }
}

/// Every way to learn why a view's connection closed, when the view was made
/// with `other`.
fn reasons_seen_with(
    io: &mut HandshakeIo<HostClient>,
    other: &Peer<HostClient>,
    reach: Reach,
) -> [CloseReason<ClientCause>; 4] {
    let mut cx = Context::from_waker(Waker::noop());
    let ended = |poll| match poll {
        Poll::Ready(error) => Some(error),
        Poll::Pending => panic!("the wait ended with the connection"),
    };
    [
        visit(io, other, reach, |mut view| view.closed()),
        visit(io, other, reach, |view| write(view).err()),
        ended(visit(io, other, reach, |view| read(view, &mut cx))),
        ended(visit(io, other, reach, |view| {
            view.get_mut().poll_closing(ClosingWait::Closing, &mut cx)
        })),
    ]
    .map(reason)
}

/// Once the own driver is gone the error is the own reason to close, whichever
/// connection the view was made with.
#[test]
fn a_connection_whose_driver_is_gone_does_not_take_the_reason_of_another() {
    for reach in EVERY_REACH {
        reset();
        let (client, mut io) = start_client(client_capacities());
        let (other, _other_io) = start_client(client_capacities());
        drop(client);
        other.handle.close(AppClose(3));
        for reason in reasons_seen_with(&mut io, &other, reach) {
            assert!(matches!(
                reason,
                CloseReason::Aborted(AbortCause::DriverDropped)
            ));
        }
    }
}

/// Its driver is still there: it has sent, so it stays to answer the peer.
#[test]
fn a_connection_that_closed_does_not_take_the_reason_of_another() {
    for reach in EVERY_REACH {
        reset();
        let (mut client, mut io) = start_client(client_capacities());
        let (other, _other_io) = start_client(client_capacities());
        visit(&mut io, &client, reach, write).unwrap();
        assert!(!client.poll().is_empty());
        client.handle.close(AppClose(9));
        client.poll();
        assert!(client.drive.is_some(), "the driver sent and closes slowly");
        other.handle.close(AppClose(3));
        for reason in reasons_seen_with(&mut io, &other, reach) {
            assert_closed_by_the_application(&reason, 9);
        }
    }
}

/// Reaches the connection with one of two handles, which the host exchanges
/// while a function uses it.
struct Exchanged {
    io: HandshakeIo<HostClient>,
    handles: [ConnectionHandle<Shared<HostClient>>; 2],
    used: Rc<Cell<usize>>,
}

impl LendHandshake for Exchanged {
    type Composition = HostClient;

    fn lend(&mut self) -> HandshakeView<'_, HostClient> {
        self.io.with_handle(&self.handles[self.used.get()])
    }
}

/// Runs a client's function until it waits for the ServerHello, and gives it
/// the handle of another connection, closed with 3, after `between`.
fn exchanged_while_waiting(
    between: impl FnOnce(&mut Peer<HostClient>),
) -> (Peer<HostClient>, ClientEnd) {
    reset();
    let clock = tls_clock();
    let (mut client, io) = start_client(client_capacities());
    let (other, _other_io) = start_client(client_capacities());
    let used = Rc::new(Cell::new(0));
    let access = HostAccess::new(Exchanged {
        io,
        handles: [client.handle.clone(), other.handle.clone()],
        used: Rc::clone(&used),
    });
    let config = client_configuration(&clock, client_tickets(&clock), 1);
    let mut task =
        Task::new(async move { ran(kasen_handshake::client::handshake(access, config).await) });
    task.turn();
    assert!(task.output.is_none());
    assert!(!client.poll().is_empty());
    between(&mut client);
    other.handle.close(AppClose(3));
    used.set(1);
    task.wake();
    let end = task.output.take().expect("the function ends");
    (client, end)
}

#[test]
fn a_function_given_another_connection_fails_and_gives_its_own_up() {
    let (mut client, end) = exchanged_while_waiting(|_| ());
    assert!(
        matches!(
            end,
            Err(HandshakeError::Transport {
                source: HandshakeConnectionError::Access {
                    source: HandshakeAccessError::DifferentConnection
                }
            })
        ),
        "{end:?}"
    );
    client.poll();
    let Poll::Ready(CloseReason::Local(cause)) = poll_now(client.handle.closed()) else {
        panic!("the handshake was given up");
    };
    assert!(matches!(*cause, LocalCloseCause::HandshakeAbandoned));
}

#[test]
fn a_function_whose_connection_closed_returns_its_own_reason() {
    let (_client, end) = exchanged_while_waiting(|client| {
        client.handle.close(AppClose(9));
        client.poll();
        assert!(client.drive.is_some(), "the driver sent and closes slowly");
    });
    let Err(HandshakeError::Transport {
        source: HandshakeConnectionError::Closed { source },
    }) = end
    else {
        panic!("the function did not end with a close reason: {end:?}");
    };
    assert_closed_by_the_application(source.reason(), 9);
}
