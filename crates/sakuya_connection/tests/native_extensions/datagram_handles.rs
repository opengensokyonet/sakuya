//! The DATAGRAM capabilities through the shared connection, over the
//! host's line: what is sent through the handle goes out, and what the
//! layer's queues left stays readable once the connection ended, by its
//! close or by a panic (application-handles «数据报句柄的方法», W7).

use std::{
    cell::RefCell,
    panic::{AssertUnwindSafe, catch_unwind, panic_any, resume_unwind},
    pin::pin,
    rc::Rc,
    task::Poll,
};

use bytes::Bytes;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    kind::Connection,
    shared::{DrivenFromOutside, SharedConnection},
    v1::{
        application_handles::connection::ConnectionHandle,
        close::{CloseReasonRecord, LocalCloseCause},
    },
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};

use super::{
    Protocol, ServerChoices, client_engine, common, datagram, fixtures::poll_now, link::Pair,
    server, server_engine, tls_clock, v1,
};
use datagram::{
    application::Datagrams,
    send::{DatagramSettlement, DatagramState, DatagramWithdrawCause},
};

type ServerRoot = Connection<ServerChoices, Protocol>;
type ServerCause = v1::CloseCauseOf<ServerChoices, Protocol>;
type Server<'a> = SharedServer<'a>;

/// The server's driver in the pair, shared with its handles for the length
/// of a test (`SharedServer`); the pair is stepped through it too.
struct SharedServer<'a>(Rc<RefCell<&'a mut Pair>>);

impl Clone for SharedServer<'_> {
    fn clone(&self) -> Self {
        Self(Rc::clone(&self.0))
    }
}

impl SharedConnection for SharedServer<'_> {
    type Driver = ConnectionDriver<server::Q>;

    fn with<R>(&self, op: impl FnOnce(&mut Self::Driver) -> R) -> R {
        op(&mut self.0.borrow_mut().server)
    }
}

impl SharedServer<'_> {
    fn step(&self) {
        self.0.borrow_mut().step();
    }

    fn send_from_client(&self, payload: &'static [u8]) {
        self.0.borrow_mut().send_from_client(payload);
    }

    fn receive_at_client(&self) -> Option<Bytes> {
        self.0.borrow_mut().receive_at_client()
    }
}

/// A pair after its handshake, with the server's driver shared.
fn with_server(test: impl FnOnce(&Server<'_>)) {
    let clock = tls_clock();
    let mut pair = Pair::start(client_engine(&clock, 1), server_engine(&clock));
    pair.complete();
    let server = SharedServer(Rc::new(RefCell::new(&mut pair)));
    test(&server);
}

fn application(reason: &CloseReason<ServerCause>, code: u32) -> bool {
    matches!(
        reason,
        CloseReason::Local(cause)
            if matches!(**cause, LocalCloseCause::Application(common::AppClose(found)) if found == code)
    )
}

/// Deliver two datagrams from the client into the server's queues,
/// without reading them.
fn two_unread_at_server(server: &Server<'_>) {
    server.send_from_client(b"first");
    server.send_from_client(b"second");
    for _ in 0..20 {
        server.step();
    }
}

#[test]
fn a_datagram_sent_through_the_handle_goes_out_and_is_acknowledged() {
    with_server(|server| {
        let handle = ConnectionHandle::<ServerChoices, Protocol, _>::new(server.clone());
        let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
            panic!("the handshake completed");
        };
        let mut ticket = layer
            .datagram_writer()
            .send(Bytes::from_static(b"through the handle"))
            .expect("the client accepts DATAGRAM");

        let mut received = None;
        for _ in 0..link_deadline() {
            server.step();
            received = received.or_else(|| server.receive_at_client());
            if received.is_some() && ticket.state() == DatagramState::Acknowledged {
                break;
            }
        }
        assert_eq!(received.as_deref(), Some(b"through the handle".as_slice()));
        assert_eq!(ticket.state(), DatagramState::Acknowledged);
        assert_eq!(
            poll_now(ticket.settled()),
            Poll::Ready(DatagramSettlement::Acknowledged)
        );

        two_unread_at_server(server);
        let Poll::Ready(Ok(first)) = poll_now(layer.recv_datagram()) else {
            panic!("the server received the client's datagram");
        };
        assert_eq!(first.into_bytes().as_ref(), b"first");
    });
}

#[test]
fn what_the_queues_left_is_read_after_the_connection_closed() {
    with_server(|server| {
        let handle = ConnectionHandle::<ServerChoices, Protocol, _>::new(server.clone());
        let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
            panic!("the handshake completed");
        };
        let ticket = layer
            .datagram_writer()
            .send(Bytes::from_static(b"acknowledged before the close"))
            .expect("the client accepts DATAGRAM");
        two_unread_at_server(server);
        assert_eq!(ticket.state(), DatagramState::Acknowledged);

        handle.close(common::AppClose(3));
        let mut ended = false;
        for _ in 0..100 {
            common::advance_to(common::now() + common::ms(10));
            if server
                .with(|driver| common::Outer::new().poll(driver))
                .is_ready()
            {
                ended = true;
                break;
            }
        }
        assert!(ended, "the closing period ended");

        // Read for the first time once the tree ended.
        for expected in [b"first".as_slice(), b"second"] {
            let Poll::Ready(Ok(datagram)) = poll_now(layer.recv_datagram()) else {
                panic!("what was not read is read after the end");
            };
            assert_eq!(datagram.into_bytes().as_ref(), expected);
        }
        let Poll::Ready(Err(end)) = poll_now(layer.recv_datagram()) else {
            panic!("then the end is reported");
        };
        assert!(matches!(
            end.end(),
            LayerEnd::ConnectionClosed(reason) if application(reason, 3)
        ));
        assert_eq!(ticket.state(), DatagramState::Acknowledged);
    });
}

#[test]
fn what_the_queues_left_is_read_after_a_panic() {
    with_server(|server| {
        let handle = ConnectionHandle::<ServerChoices, Protocol, _>::new(server.clone());
        let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
            panic!("the handshake completed");
        };
        two_unread_at_server(server);
        let mut unsettled = layer
            .datagram_writer()
            .send(Bytes::from_static(b"written, never acknowledged"))
            .expect("the client accepts DATAGRAM");
        // The server writes it into a packet the client never gets.
        common::advance_to(common::now() + common::ms(1));
        assert!(
            server
                .with(|driver| common::Outer::new().poll(driver))
                .is_pending()
        );
        common::take_sent();
        assert_eq!(unsettled.state(), DatagramState::Sent);

        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            server.with(|driver| {
                let _ = driver.operate(&root, |_| panic!("an operation panics"));
            });
        }));
        assert!(unwound.is_err());
        assert!(
            server
                .with(|driver| common::Outer::new().poll(driver))
                .is_ready()
        );

        for expected in [b"first".as_slice(), b"second"] {
            let Poll::Ready(Ok(datagram)) = poll_now(layer.recv_datagram()) else {
                panic!("what was not read is read after the panic");
            };
            assert_eq!(datagram.into_bytes().as_ref(), expected);
        }
        let Poll::Ready(Err(end)) = poll_now(layer.recv_datagram()) else {
            panic!("then the end is reported");
        };
        assert!(matches!(
            end.end(),
            LayerEnd::ConnectionClosed(CloseReason::Aborted(AbortCause::Panicked))
        ));
        // Written into a packet and not settled: lost.
        assert_eq!(
            poll_now(unsettled.settled()),
            Poll::Ready(DatagramSettlement::Lost)
        );
    });
}

/// Queue a ticket without polling the driver again, then register each wait
/// on a separate waker so one wake cannot stand in for another.
fn assert_pending_datagram_waits_end(
    finish: impl FnOnce(&Server<'_>),
    expected: impl Fn(&CloseReason<ServerCause>) -> bool,
) {
    with_server(|server| {
        let handle = ConnectionHandle::<ServerChoices, Protocol, _>::new(server.clone());
        let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
            panic!("the handshake completed");
        };
        let mut ticket = layer
            .datagram_writer()
            .send(Bytes::from_static(b"queued before the end"))
            .expect("the client accepts DATAGRAM");

        let recv_waker = common::Outer::new();
        let settled_waker = common::Outer::new();
        let closed_waker = common::Outer::new();
        let mut recv = pin!(layer.recv_datagram());
        let mut settled = pin!(ticket.settled());
        let mut closed = pin!(handle.closed());
        assert!(recv_waker.poll(&mut recv).is_pending());
        assert!(settled_waker.poll(&mut settled).is_pending());
        assert!(closed_waker.poll(&mut closed).is_pending());
        let recv_before = recv_waker.wakes();
        let settled_before = settled_waker.wakes();
        let closed_before = closed_waker.wakes();

        finish(server);

        assert!(recv_waker.wakes() > recv_before, "receive woke");
        assert!(settled_waker.wakes() > settled_before, "settlement woke");
        assert!(closed_waker.wakes() > closed_before, "close woke");
        let Poll::Ready(Err(error)) = recv_waker.poll(&mut recv) else {
            panic!("the empty queue reports the layer's end");
        };
        assert!(matches!(error.end(), LayerEnd::ConnectionClosed(reason) if expected(reason)));
        assert_eq!(
            settled_waker.poll(&mut settled),
            Poll::Ready(DatagramSettlement::Withdrawn(
                DatagramWithdrawCause::LayerEnded
            ))
        );
        assert!(matches!(closed_waker.poll(&mut closed), Poll::Ready(reason) if expected(&reason)));
    });
}

struct OperationPanic;

fn panic_in_server_operation(server: &Server<'_>, first_reason: Option<CloseReason<ServerCause>>) {
    let root = KeyAddress::<ServerRoot, ServerRoot>::here();
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        server.with(|driver| {
            let _ = driver.operate(&root, |mut view| {
                if let Some(reason) = first_reason {
                    let record = ViewField::<CloseReasonRecord<ServerCause>>::field_mut(&mut view);
                    assert!(record.record(reason).is_some());
                }
                panic_any(OperationPanic);
            });
        });
    }));
    let payload = unwound.expect_err("the operation panicked");
    if !payload.is::<OperationPanic>() {
        resume_unwind(payload);
    }
    assert!(
        server
            .with(|driver| common::Outer::new().poll(driver))
            .is_ready()
    );
}

#[test]
fn pending_datagrams_keep_the_first_reason_when_the_close_reaction_did_not_run() {
    assert_pending_datagram_waits_end(
        |server| panic_in_server_operation(server, Some(CloseReason::IdleTimeout)),
        |reason| matches!(reason, CloseReason::IdleTimeout),
    );
}

#[test]
fn a_panic_wakes_pending_datagram_waits() {
    assert_pending_datagram_waits_end(
        |server| panic_in_server_operation(server, None),
        |reason| matches!(reason, CloseReason::Aborted(AbortCause::Panicked)),
    );
}

#[test]
fn dropping_the_driver_wakes_pending_datagram_waits() {
    assert_pending_datagram_waits_end(
        |server| server.with(DrivenFromOutside::driving_dropped),
        |reason| matches!(reason, CloseReason::Aborted(AbortCause::DriverDropped)),
    );
}

fn link_deadline() -> u64 {
    super::link::DEADLINE_MILLIS
}

#[test]
fn the_closing_period_ends_the_connection() {
    with_server(|server| {
        let handle = ConnectionHandle::<ServerChoices, Protocol, _>::new(server.clone());
        handle.close(common::AppClose(4));
        let start = common::now();
        let mut ended = false;
        for _ in 0..100 {
            common::advance_to(common::now() + common::ms(10));
            if server
                .with(|driver| common::Outer::new().poll(driver))
                .is_ready()
            {
                ended = true;
                break;
            }
        }
        assert!(
            ended,
            "the closing period ended within a second of {start:?}: now {:?}",
            common::now()
        );
    });
}
