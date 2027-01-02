//! Each capability by itself, on a connection whose host lends its driver and
//! on a shared one.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use kasen_handshake::{
    client::handshake::{ClientConnection, ClientTransport},
    crypto_stream::{CryptoLevel, CryptoOutput},
    handshake::{CryptoReceiveWindow, HandshakeError, ProtocolViolationError},
    server::handshake::{FirstMessage, FirstMessageSource},
};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_io::{Read, Write};
use sakuya_connection::{
    prelude::*,
    v1::{
        close::LocalCloseCause,
        crypto::{
            CryptoReceiveCapacities, CryptoWindowError, HandshakeWindow, InitialWindow,
            OneRttWindow,
        },
        handshake::{HandshakeAccessError, HandshakeConnection},
    },
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason};

use super::{
    super::{
        ConnectionFamily, HandshakeConnectionError, HandshakeConnectionErrorOf, HandshakeIo,
        HandshakeView, ReceiveWindowError, ReceiveWindowOperationError,
    },
    fixtures::{Wakes, client_capacities, poll_now, server_capacities},
    host::{
        ClientAlert, ClientCause, HostClient, HostServer, Peer, ServerStart, reset, start_client,
        start_server,
    },
};
use crate::common::{AppClose, Outer};

type Client = ConnectionFamily<HostClient>;
type Server = ConnectionFamily<HostServer>;
type ClientError = HandshakeConnectionErrorOf<HostClient>;

/// How a view reaches its connection.
#[derive(Clone, Copy, Debug)]
pub(super) enum Reach {
    State,
    Entry,
    Handle,
}

pub(super) const EVERY_REACH: [Reach; 3] = [Reach::State, Reach::Entry, Reach::Handle];

pub(super) fn visit<C: HandshakeConnection, R>(
    io: &mut HandshakeIo<C>,
    peer: &Peer<C>,
    reach: Reach,
    op: impl for<'v> FnOnce(Pin<&mut HandshakeView<'v, C>>) -> R,
) -> R {
    match reach {
        Reach::State => op(Pin::new(
            &mut io.with_driver(&mut *peer.shared.borrow_mut()),
        )),
        Reach::Entry => peer
            .shared
            .borrow_mut()
            .with_driver(|entry| op(Pin::new(&mut io.with_driver(entry)))),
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

#[track_caller]
fn assert_too_small(error: WindowError, level: CryptoLevel, capacity: usize, minimum: usize) {
    let WindowError::Window {
        source:
            ReceiveWindowError::Window {
                source: CryptoWindowError::Insufficient { source },
            },
    } = error
    else {
        panic!("expected an insufficient CRYPTO window, got {error:?}");
    };
    assert_eq!(
        (source.level(), source.capacity(), source.minimum()),
        (level, capacity, minimum)
    );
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
            assert_too_small(
                check(&mut io, &client, reach, level, 6000).unwrap_err(),
                level,
                5999,
                6000,
            );
        }
        io.set_handshake_window(HandshakeWindow::check(6000, 0).unwrap());
        io.set_one_rtt_window(OneRttWindow::check(6000, 0).unwrap());
        for level in [CryptoLevel::Handshake, CryptoLevel::OneRtt] {
            assert_eq!(check(&mut io, &client, reach, level, 6000), Ok(()));
            // The check opened nothing: a larger requirement asks again.
            assert_too_small(
                check(&mut io, &client, reach, level, 6001).unwrap_err(),
                level,
                6000,
                6001,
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
            assert_too_small(
                check(&mut io, &client, reach, level, larger + 1).unwrap_err(),
                level,
                larger,
                larger + 1,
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
        assert_too_small(
            check(&mut io, &client, reach, level, 6000).unwrap_err(),
            level,
            5000,
            6000,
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

/// The failure cannot be the reason to close of a connection the view does not
/// reach, so the handshake is given up.
#[test]
fn a_failure_reported_with_another_connection_gives_the_handshake_up() {
    for reach in EVERY_REACH {
        reset();
        let (mut client, mut io) = start_client(client_capacities());
        let (other, _other_io) = start_client(client_capacities());
        visit(&mut io, &other, reach, |view| {
            <Client as ClientConnection<AwsLcBackend, ClientAlert>>::fail(
                view,
                &HandshakeError::ProtocolViolation {
                    source: ProtocolViolationError::PostHandshakeCertificateRequest,
                },
            );
        });
        client.poll();
        let CloseReason::Local(cause) =
            reason(visit(&mut io, &client, reach, |mut view| view.closed()))
        else {
            panic!("this endpoint gave its handshake up");
        };
        assert!(matches!(*cause, LocalCloseCause::HandshakeAbandoned));
        assert!(poll_now(other.handle.closed()).is_pending());
    }
}

/// The host cannot correct a window for a connection that has closed. The
/// function goes on, and its next operation reports the close.
#[test]
fn a_connection_that_closed_has_no_window_to_correct() {
    for reach in EVERY_REACH {
        reset();
        let (client, mut io) = start_client(client_capacities());
        let (other, _other_io) = start_client(client_capacities());
        client.handle.close(AppClose(4));
        for peer in [&client, &other] {
            assert_eq!(
                check(&mut io, peer, reach, CryptoLevel::Handshake, usize::MAX),
                Ok(())
            );
            let CloseReason::Local(cause) = reason(visit(&mut io, peer, reach, write).err()) else {
                panic!("the application closed the connection");
            };
            assert!(matches!(*cause, LocalCloseCause::Application(AppClose(4))));
        }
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

fn closed(view: Pin<&mut HandshakeView<'_, HostClient>>) -> Option<ClientError> {
    <Client as ClientConnection<AwsLcBackend, ClientAlert>>::closed(view)
}

/// A reason to close is there before the driver's next poll, which stops the
/// connection for it. A wait that begins in between is over at once.
#[test]
fn a_wait_for_the_close_is_ready_before_the_driver_stops_the_connection() {
    let mut cx = Context::from_waker(Waker::noop());
    for reach in EVERY_REACH {
        reset();
        let (client, mut io) = start_client(client_capacities());
        client.handle.close(AppClose(5));
        let Poll::Ready(error) = visit(&mut io, &client, reach, |view| poll_closing(view, &mut cx))
        else {
            panic!("the connection has a reason to close");
        };
        for error in [Some(error), visit(&mut io, &client, reach, closed)] {
            let CloseReason::Local(cause) = reason(error) else {
                panic!("the application closed the connection");
            };
            assert!(matches!(*cause, LocalCloseCause::Application(AppClose(5))));
        }

        // The driver is still to write the reason for a handshake given up.
        reset();
        let (client, mut io) = start_client(client_capacities());
        visit(&mut io, &client, reach, |view| {
            <Client as ClientConnection<AwsLcBackend, ClientAlert>>::fail(
                view,
                &HandshakeError::Transport {
                    source: HandshakeConnectionError::OutOfOrder,
                },
            );
        });
        let Poll::Ready(error) = visit(&mut io, &client, reach, |view| poll_closing(view, &mut cx))
        else {
            panic!("the handshake was given up");
        };
        for error in [Some(error), visit(&mut io, &client, reach, closed)] {
            assert!(matches!(
                error,
                Some(HandshakeConnectionError::Access {
                    source: HandshakeAccessError::Closed
                })
            ));
        }
    }
}

/// The driver finds an earlier panic at the next entry, whichever that is.
#[test]
fn a_panic_in_the_driver_is_the_reason_from_the_first_question() {
    let mut cx = Context::from_waker(Waker::noop());
    for reach in EVERY_REACH {
        for wait_first in [false, true] {
            reset();
            let (client, mut io) = start_client(client_capacities());
            let panicked = catch_unwind(AssertUnwindSafe(|| {
                visit(&mut io, &client, reach, |view| {
                    view.get_mut().interact(|_| panic!("an operation panics"))
                })
            }));
            assert!(panicked.is_err());
            let error = if wait_first {
                match visit(&mut io, &client, reach, |view| poll_closing(view, &mut cx)) {
                    Poll::Ready(error) => Some(error),
                    Poll::Pending => None,
                }
            } else {
                visit(&mut io, &client, reach, closed)
            };
            for error in [error, visit(&mut io, &client, reach, closed)] {
                assert!(matches!(
                    reason(error),
                    CloseReason::Aborted(AbortCause::Panicked)
                ));
            }
        }
    }
}

/// A read that is ready does not wait, so its task is not kept: neither in
/// place of one that waits, nor beside another wait.
#[test]
fn a_close_wakes_no_task_whose_read_was_ready() {
    for reach in EVERY_REACH {
        reset();
        let (mut client, mut io) = start_client(client_capacities());
        let [waiting, ready] = [Outer::new(), Outer::new()];
        let mut cx = Context::from_waker(waiting.waker());
        assert!(visit(&mut io, &client, reach, |view| read(view, &mut cx)).is_pending());
        let (other, _other_io) = start_client(client_capacities());
        let mut cx = Context::from_waker(ready.waker());
        let Poll::Ready(error) = visit(&mut io, &other, reach, |view| read(view, &mut cx)) else {
            panic!("a read of another connection fails");
        };
        assert!(matches!(
            error,
            HandshakeConnectionError::Access {
                source: HandshakeAccessError::DifferentConnection
            }
        ));
        let before = [waiting.wakes(), ready.wakes()];
        client.handle.close(AppClose(6));
        client.poll();
        assert!(waiting.wakes() > before[0], "the read that waits is woken");
        assert_eq!(ready.wakes(), before[1]);

        // The server's read waits, and then gets the client's second message.
        reset();
        let (mut client, mut client_io) = start_client(client_capacities());
        assert!(visit(&mut client_io, &client, reach, write).is_ok());
        let first = client.poll();
        let (mut server, mut io) = start_server(server_capacities(), first, ServerStart::default());
        server.poll();
        let [reading, closing] = [Outer::new(), Outer::new()];
        let read = |io: &mut HandshakeIo<HostServer>, server: &Peer<HostServer>| {
            let mut cx = Context::from_waker(reading.waker());
            visit(io, server, reach, |view| {
                <Server as Read>::poll_read(view, &mut cx, &mut Vec::new())
            })
        };
        assert!(matches!(read(&mut io, &server), Poll::Ready(Ok(Some(_)))));
        assert!(read(&mut io, &server).is_pending());
        assert!(visit(&mut client_io, &client, reach, write).is_ok());
        server.deliver(client.poll());
        server.poll();
        assert!(matches!(read(&mut io, &server), Poll::Ready(Ok(Some(_)))));
        let mut cx = Context::from_waker(closing.waker());
        assert!(
            visit(&mut io, &server, reach, |view| view
                .get_mut()
                .poll_closing(&mut cx))
            .is_pending()
        );
        let before = [reading.wakes(), closing.wakes()];
        server.handle.close(AppClose(7));
        server.poll();
        assert_eq!(reading.wakes(), before[0]);
        assert!(
            closing.wakes() > before[1],
            "the wait for the close is woken"
        );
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
                .poll_closing(&mut cx))
            .is_pending()
        );
        let held = Arc::strong_count(&wakes);
        client.handle.close(AppClose(4));
        client.poll();
        assert!(Arc::strong_count(&wakes) < held, "the wait was woken");
        let Poll::Ready(error) = visit(&mut io, &client, reach, |view| {
            view.get_mut().poll_closing(&mut cx)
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
