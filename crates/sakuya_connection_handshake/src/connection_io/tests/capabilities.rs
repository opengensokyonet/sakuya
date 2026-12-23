//! Each capability by itself, on a connection whose host lends its driver and
//! on a shared one.

use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use kasen_handshake::{
    client::engine::ClientTransport,
    client::handshake::ClientConnection,
    engine::{CryptoLevel, CryptoOutput, HandshakeError, ProtocolViolationError},
    handshake::CryptoReceiveWindow,
    server::handshake::{FirstMessage, FirstMessageSource},
};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_io::{Read, Write};
use sakuya_connection::{
    prelude::*,
    v1::{
        close::LocalCloseCause,
        crypto::{
            CryptoCapacityError, CryptoReceiveCapacities, CryptoWindowError, HandshakeWindow,
            InitialWindow, OneRttWindow,
        },
        handshake::{HandshakeAccessError, HandshakeConnection},
    },
};
use sakuya_stream_v1::connection::CloseReason;

use super::{
    super::{
        ConnectionFamily, HandshakeConnectionError, HandshakeConnectionErrorOf, HandshakeIo,
        HandshakeView, ReceiveWindowError, ReceiveWindowOperationError, closing::ClosingWait,
    },
    fixtures::{Wakes, client_capacities, poll_now, server_capacities},
    host::{
        ClientAlert, ClientCause, HostClient, Peer, ServerStart, reset, start_client, start_server,
    },
};
use crate::common::{AppClose, Outer};

type Client = ConnectionFamily<HostClient>;
type ClientError = HandshakeConnectionErrorOf<HostClient>;

/// How a view reaches its connection.
#[derive(Clone, Copy, Debug)]
pub(super) enum Reach {
    Driver,
    Handle,
}

pub(super) const EVERY_REACH: [Reach; 2] = [Reach::Driver, Reach::Handle];

pub(super) fn visit<C: HandshakeConnection, R>(
    io: &mut HandshakeIo<C>,
    peer: &Peer<C>,
    reach: Reach,
    op: impl for<'v> FnOnce(Pin<&mut HandshakeView<'v, C>>) -> R,
) -> R {
    match reach {
        Reach::Driver => op(Pin::new(&mut io.with_driver(&mut peer.shared.borrow_mut()))),
        Reach::Handle => op(Pin::new(&mut io.with_handle(&peer.handle))),
    }
}

type WindowError = ReceiveWindowOperationError<ReceiveWindowError>;

fn check<C: HandshakeConnection>(
    io: &mut HandshakeIo<C>,
    peer: &Peer<C>,
    reach: Reach,
    level: CryptoLevel,
    required: usize,
) -> Result<(), WindowError> {
    visit(io, peer, reach, |view| {
        ConnectionFamily::<C>::check_receive_window(view, level, required)
    })
}

fn too_small(level: CryptoLevel, capacity: usize, minimum: usize) -> WindowError {
    ReceiveWindowError::from(CryptoWindowError::from(CryptoCapacityError {
        level,
        capacity,
        minimum,
    }))
    .into()
}

pub(super) fn reason(error: Option<ClientError>) -> CloseReason<ClientCause> {
    match error {
        Some(HandshakeConnectionError::Closed { source }) => source.reason().clone(),
        error => panic!("the connection has no reason to close: {error:?}"),
    }
}

pub(super) fn read(
    view: Pin<&mut HandshakeView<'_, HostClient>>,
    cx: &mut Context<'_>,
) -> Poll<ClientError> {
    let mut output = Vec::new();
    <Client as Read>::poll_read(view, cx, &mut output).map(|read| match read {
        Err(error) => error,
        Ok(segment) => panic!("nothing arrived: {segment:?}"),
    })
}

pub(super) fn write(view: Pin<&mut HandshakeView<'_, HostClient>>) -> Result<(), ClientError> {
    let mut input = Bytes::from_static(b"a message");
    match <Client as Write<()>>::poll_write(
        view,
        &mut Context::from_waker(Waker::noop()),
        &mut input,
        &(),
    ) {
        Poll::Ready(written) => {
            written?;
            assert!(input.is_empty());
            Ok(())
        }
        Poll::Pending => panic!("a write does not wait"),
    }
}

#[test]
fn a_window_that_is_not_open_is_the_one_given() {
    for reach in EVERY_REACH {
        reset();
        let initial = InitialWindow::check(5000, 0).unwrap();
        let (client, mut io) = start_client(CryptoReceiveCapacities::client_initial(initial));
        for level in [CryptoLevel::Handshake, CryptoLevel::OneRtt] {
            assert_eq!(
                check(&mut io, &client, reach, level, 6000),
                Err(ReceiveWindowError::NotProvided { level }.into())
            );
        }
        io.set_handshake_window(HandshakeWindow::check(5999, 0).unwrap());
        io.set_one_rtt_window(OneRttWindow::check(5999, 0).unwrap());
        for level in [CryptoLevel::Handshake, CryptoLevel::OneRtt] {
            assert_eq!(
                check(&mut io, &client, reach, level, 6000),
                Err(too_small(level, 5999, 6000))
            );
        }
        io.set_handshake_window(HandshakeWindow::check(6000, 0).unwrap());
        io.set_one_rtt_window(OneRttWindow::check(6000, 0).unwrap());
        for level in [CryptoLevel::Handshake, CryptoLevel::OneRtt] {
            assert_eq!(check(&mut io, &client, reach, level, 6000), Ok(()));
            // The check opened nothing: a larger requirement asks again.
            assert_eq!(
                check(&mut io, &client, reach, level, 6001),
                Err(too_small(level, 6000, 6001))
            );
        }
    }
}

#[test]
fn the_larger_of_the_open_window_and_the_one_given_counts() {
    for reach in EVERY_REACH {
        reset();
        let (client, mut io) = start_client(CryptoReceiveCapacities::client_windows(
            InitialWindow::check(5000, 0).unwrap(),
            HandshakeWindow::check(6000, 0).unwrap(),
            OneRttWindow::check(6000, 0).unwrap(),
        ));
        io.set_handshake_window(HandshakeWindow::check(9000, 0).unwrap());
        io.set_one_rtt_window(OneRttWindow::check(4096, 0).unwrap());
        for (level, larger) in [(CryptoLevel::Handshake, 9000), (CryptoLevel::OneRtt, 6000)] {
            assert_eq!(check(&mut io, &client, reach, level, larger), Ok(()));
            // The check raised nothing: a larger requirement asks again.
            assert_eq!(
                check(&mut io, &client, reach, level, larger + 1),
                Err(too_small(level, larger, larger + 1))
            );
        }
    }
}

#[test]
fn the_initial_window_grows_at_once() {
    for reach in EVERY_REACH {
        reset();
        let initial = InitialWindow::check(5000, 0).unwrap();
        let (client, mut io) = start_client(CryptoReceiveCapacities::client_initial(initial));
        let level = CryptoLevel::Initial;
        assert_eq!(
            check(&mut io, &client, reach, level, 6000),
            Err(too_small(level, 5000, 6000))
        );
        let larger = InitialWindow::check(6000, 0).unwrap();
        for grew in [true, false] {
            assert_eq!(
                visit(&mut io, &client, reach, |view| view
                    .get_mut()
                    .ensure_initial_window(larger)),
                Ok(grew)
            );
        }
        assert_eq!(check(&mut io, &client, reach, level, 6000), Ok(()));
    }
}

#[test]
fn a_server_has_no_window_for_1_rtt_and_reads_its_first_message_itself() {
    for reach in EVERY_REACH {
        reset();
        let (server, mut io) =
            start_server(server_capacities(), Vec::new(), ServerStart::default());
        assert_eq!(
            check(&mut io, &server, reach, CryptoLevel::OneRtt, 0),
            Err(ReceiveWindowError::from(CryptoWindowError::Refused).into())
        );
        visit(&mut io, &server, reach, |mut view| {
            type Server = ConnectionFamily<super::host::HostServer>;
            assert!(!Server::first_message_read_elsewhere(view.as_mut()));
            assert_eq!(Server::take_first_message(view), FirstMessage::NotRead);
        });
    }
}

#[test]
fn another_connection_is_told_and_left_alone() {
    for reach in EVERY_REACH {
        reset();
        let (client, mut io) = start_client(client_capacities());
        let (other, _other_io) = start_client(client_capacities());
        assert_eq!(
            check(&mut io, &other, reach, CryptoLevel::Handshake, 0),
            Err(ReceiveWindowOperationError::Access {
                source: HandshakeAccessError::DifferentConnection
            })
        );
        let error = visit(&mut io, &other, reach, |mut view| {
            assert!(view.closed().is_none());
            write(view).unwrap_err()
        });
        assert!(matches!(
            error,
            HandshakeConnectionError::Access {
                source: HandshakeAccessError::DifferentConnection
            }
        ));
        // Reported by the function, it closes the handshake's own connection.
        visit(&mut io, &other, reach, |view| {
            <Client as ClientConnection<AwsLcBackend, ClientAlert>>::fail(
                view,
                &HandshakeError::Transport { source: error },
            );
        });
        let mut client = client;
        client.poll();
        let CloseReason::Local(cause) =
            reason(visit(&mut io, &other, reach, |mut view| view.closed()))
        else {
            panic!("this endpoint gave its handshake up");
        };
        assert!(matches!(*cause, LocalCloseCause::HandshakeAbandoned));
        assert!(poll_now(other.handle.closed()).is_pending());
    }
}

#[test]
fn a_capability_without_an_error_leaves_it_to_the_next_operation() {
    type Operation = for<'a, 'v> fn(Pin<&'a mut HandshakeView<'v, HostClient>>);
    let operations: [Operation; 3] = [
        |view| assert!(Client::local(view).data().is_empty()),
        |view| {
            assert!(
                <Client as ClientTransport>::resumption_scope(view)
                    .as_bytes()
                    .is_empty()
            )
        },
        |view| Client::move_output_to(view, CryptoLevel::Handshake),
    ];
    for reach in EVERY_REACH {
        for operation in operations {
            reset();
            let (client, mut io) = start_client(client_capacities());
            let (other, _other_io) = start_client(client_capacities());
            visit(&mut io, &other, reach, operation);
            // The next operation reports it, also on the right connection.
            assert!(matches!(
                visit(&mut io, &client, reach, write),
                Err(HandshakeConnectionError::Access {
                    source: HandshakeAccessError::DifferentConnection
                })
            ));
            assert!(visit(&mut io, &client, reach, write).is_ok());
        }
    }
}

#[test]
fn an_operation_out_of_order_does_not_close_the_connection() {
    for reach in EVERY_REACH {
        reset();
        let (client, mut io) = start_client(client_capacities());
        let error = visit(&mut io, &client, reach, |view| {
            <Client as ClientConnection<AwsLcBackend, ClientAlert>>::reject_early_data(view)
        });
        assert!(matches!(error, Err(HandshakeConnectionError::OutOfOrder)));
        assert!(visit(&mut io, &client, reach, |mut view| view.closed()).is_none());
        assert!(poll_now(client.handle.closed()).is_pending());
    }
}

#[test]
fn a_protocol_violation_closes_the_connection_at_once() {
    for reach in EVERY_REACH {
        reset();
        let (client, mut io) = start_client(client_capacities());
        let violation = ProtocolViolationError::PostHandshakeCertificateRequest;
        visit(&mut io, &client, reach, |view| {
            <Client as ClientConnection<AwsLcBackend, ClientAlert>>::fail(
                view,
                &HandshakeError::ProtocolViolation { source: violation },
            );
        });
        let CloseReason::Local(cause) =
            reason(visit(&mut io, &client, reach, |mut view| view.closed()))
        else {
            panic!("this endpoint closed the connection");
        };
        assert!(matches!(
            &*cause,
            LocalCloseCause::Handshake(HandshakeError::ProtocolViolation { source })
                if *source == violation
        ));
    }
}

fn poll_closing(
    view: Pin<&mut HandshakeView<'_, HostClient>>,
    cx: &mut Context<'_>,
) -> Poll<ClientError> {
    <Client as ClientConnection<AwsLcBackend, ClientAlert>>::poll_closing(view, cx)
}

/// A read and a wait beside a service of the function's own, in two tasks.
/// Whichever came last, the close wakes both.
#[test]
fn a_close_wakes_the_task_of_a_read_and_that_of_another_wait() {
    for reach in EVERY_REACH {
        for read_last in [false, true] {
            reset();
            let (mut client, mut io) = start_client(client_capacities());
            let [reading, former, closing] = [Outer::new(), Outer::new(), Outer::new()];
            let wait = |io: &mut HandshakeIo<HostClient>, read_now: bool| {
                if read_now {
                    let mut cx = Context::from_waker(reading.waker());
                    assert!(visit(io, &client, reach, |view| read(view, &mut cx)).is_pending());
                    return;
                }
                for task in [&former, &closing] {
                    let mut cx = Context::from_waker(task.waker());
                    let polled = visit(io, &client, reach, |view| poll_closing(view, &mut cx));
                    assert!(polled.is_pending());
                }
            };
            wait(&mut io, !read_last);
            wait(&mut io, read_last);
            let before = [reading.wakes(), former.wakes(), closing.wakes()];
            client.handle.close(AppClose(5));
            client.poll();
            assert!(reading.wakes() > before[0], "the read is woken");
            assert_eq!(former.wakes(), before[1], "a later task took its place");
            assert!(closing.wakes() > before[2], "the other wait is woken");

            // It stays ready, and every way to ask gives the same reason.
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..2 {
                let Poll::Ready(error) =
                    visit(&mut io, &client, reach, |view| poll_closing(view, &mut cx))
                else {
                    panic!("the connection closed");
                };
                let Poll::Ready(read) = visit(&mut io, &client, reach, |view| read(view, &mut cx))
                else {
                    panic!("a read fails once the connection closed");
                };
                let closed = visit(&mut io, &client, reach, |mut view| view.closed());
                for error in [Some(error), Some(read), closed] {
                    let CloseReason::Local(cause) = reason(error) else {
                        panic!("the application closed the connection");
                    };
                    assert!(matches!(*cause, LocalCloseCause::Application(AppClose(5))));
                }
            }
        }
    }
}

/// What a function that waits for something else is ended by.
#[test]
fn a_stopped_connection_wakes_whoever_asked() {
    for reach in EVERY_REACH {
        reset();
        let (mut client, mut io) = start_client(client_capacities());
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        assert!(
            visit(&mut io, &client, reach, |view| view
                .get_mut()
                .poll_closing(ClosingWait::Closing, &mut cx))
            .is_pending()
        );
        let held = Arc::strong_count(&wakes);
        client.handle.close(AppClose(4));
        client.poll();
        assert!(Arc::strong_count(&wakes) < held, "the wait was woken");
        let Poll::Ready(error) = visit(&mut io, &client, reach, |view| {
            view.get_mut().poll_closing(ClosingWait::Closing, &mut cx)
        }) else {
            panic!("the connection stopped");
        };
        let CloseReason::Local(cause) = reason(Some(error)) else {
            panic!("the application closed the connection");
        };
        assert!(matches!(*cause, LocalCloseCause::Application(AppClose(4))));
        // It closed before the handshake completed: an error for a function.
        assert!(!io.is_complete());
        assert!(!io.into_handshake().is_complete());
    }
}
