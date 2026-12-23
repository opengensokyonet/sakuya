//! The readers of a layer's datagrams, with the queues the binary chose: how
//! often they borrow the connection, what they read once the layer ended, and
//! what a wait given up leaves behind; and when a ticket that waits is woken.

use std::{
    cell::{Cell, RefCell},
    num::NonZeroUsize,
    pin::pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use bytes::Bytes;
use sakuya_connection::{prelude::*, v1::application_handles::connection::ConnectionHandle};
use sakuya_connection_datagram::{
    DatagramConnectionArgs, DatagramOverflow, DatagramQueueBounds,
    application::{DatagramReader, Datagrams},
    send::{DatagramSettlement, DatagramWithdrawCause},
};

use crate::{
    BORROWS_FOR_AN_OPERATION, QueueConfig, fixtures::poll_now, loopback::handshake,
    send_and_release::Counted,
};

/// What `reader` reads of a layer that ended; `None` for the end.
fn read(reader: &impl DatagramReader<Received = Bytes>) -> Option<Bytes> {
    let Poll::Ready(read) = poll_now(reader.recv()) else {
        panic!("the layer ended");
    };
    read.ok()
}

/// A task whose wakers are counted by its [`Arc`].
#[derive(Default)]
struct Task {
    woken: AtomicBool,
}

impl Wake for Task {
    fn wake(self: Arc<Self>) {
        self.woken.store(true, Ordering::Relaxed);
    }
}

/// Taking a reader borrows the connection once; a receive borrows it as the
/// queues' handles do. Clones share the datagrams.
#[test]
fn a_reader_borrows_the_connection_as_its_queues_need() {
    let mut sent = false;
    let mut counted = None;
    let mut received = Vec::new();
    handshake(
        |_| DatagramConnectionArgs::default(),
        |run| {
            let Poll::Ready(Ok(server)) = poll_now(run.server_handle.established()) else {
                return false;
            };
            if !sent {
                for payload in [&b"one"[..], b"two"] {
                    server
                        .datagram_writer()
                        .send_and_release(Bytes::from_static(payload))
                        .expect("the client announced support");
                }
                sent = true;
            }
            let (readers, borrows) = counted.get_or_insert_with(|| {
                let borrows = Rc::new(Cell::new(0));
                let handle = ConnectionHandle::new(Counted {
                    connection: run.client.clone(),
                    borrows: Rc::clone(&borrows),
                });
                let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
                    panic!("the client completes the handshake first");
                };
                borrows.set(0);
                let reader = layer.datagram_reader();
                assert_eq!(borrows.take(), 1);
                let readers = [reader.clone(), reader];
                assert_eq!(borrows.take(), 0);
                (readers, borrows)
            });
            for reader in readers {
                if let Poll::Ready(datagram) = poll_now(reader.recv()) {
                    received.push(datagram.expect("the layer goes on"));
                }
                assert_eq!(borrows.take(), BORROWS_FOR_AN_OPERATION);
            }
            received.len() == 2
        },
    );
    assert_eq!(received, [&b"one"[..], b"two"]);
}

/// Once the layer ended and the connection's tree is gone, a reader taken
/// before and one taken then read what was left, then report the end.
#[test]
fn what_was_left_is_read_by_readers_taken_before_and_after_the_end() {
    let mut sent = false;
    let mut taken = None;
    handshake(
        |_| DatagramConnectionArgs::default(),
        |run| {
            let (Poll::Ready(Ok(client)), Poll::Ready(Ok(server))) = (
                poll_now(run.client_handle.established()),
                poll_now(run.server_handle.established()),
            ) else {
                return false;
            };
            if !sent {
                for payload in [&b"first"[..], b"one", b"two"] {
                    server
                        .datagram_writer()
                        .send_and_release(Bytes::from_static(payload))
                        .expect("the client announced support");
                }
                sent = true;
            }
            let reader = client.datagram_reader();
            let Poll::Ready(first) = poll_now(reader.recv()) else {
                return false;
            };
            assert_eq!(first.expect("the layer goes on"), &b"first"[..]);
            taken = Some((client, reader));
            true
        },
    );
    // the drivers were dropped with the run
    let (client, before) = taken.expect("a datagram came");
    let after = client.datagram_reader();
    assert_eq!(read(&after), Some(Bytes::from_static(b"one")));
    assert_eq!(read(&before), Some(Bytes::from_static(b"two")));
    assert_eq!(read(&after), None);
    assert_eq!(read(&before), None);
}

/// A receive and a ticket's wait given up keep no waker of their task, and
/// neither does one another task took over.
#[test]
fn a_wait_given_up_keeps_no_waker() {
    handshake(
        |_| DatagramConnectionArgs::default(),
        |run| {
            let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
                return false;
            };
            let reader = client.datagram_reader();
            let mut ticket = client
                .datagram_writer()
                .send(Bytes::from_static(b"waits"))
                .expect("the server announced support");
            let tasks = [(); 2].map(|()| Arc::new(Task::default()));
            {
                let mut receive = pin!(reader.recv());
                let mut settled = pin!(ticket.settled());
                for task in &tasks {
                    let waker = Waker::from(Arc::clone(task));
                    let mut cx = Context::from_waker(&waker);
                    assert!(receive.as_mut().poll(&mut cx).is_pending());
                    assert!(settled.as_mut().poll(&mut cx).is_pending());
                }
                assert_eq!(Arc::strong_count(&tasks[0]), 1, "taken over");
                assert_eq!(Arc::strong_count(&tasks[1]), 3, "both wait");
            }
            assert_eq!(Arc::strong_count(&tasks[1]), 1, "given up");
            assert!(tasks.iter().all(|task| !task.woken.load(Ordering::Relaxed)));
            ticket.release();
            true
        },
    );
}

thread_local! {
    /// What a wake of [`Runs`] does, on the thread of the test.
    static ON_WAKE: RefCell<Option<Box<dyn Fn()>>> = const { RefCell::new(None) };
}

struct Runs;

impl Wake for Runs {
    fn wake(self: Arc<Self>) {
        ON_WAKE.with_borrow(|run| run.as_ref().expect("set by the test")());
    }
}

/// A send that drops the oldest datagram to make room wakes who waits for that
/// one with the connection let go.
#[test]
fn a_datagram_dropped_for_a_new_one_wakes_its_ticket_with_the_connection_free() {
    handshake(
        |_| DatagramConnectionArgs {
            queues: QueueConfig {
                send: DatagramQueueBounds {
                    datagrams: NonZeroUsize::MIN,
                    bytes: 1024,
                    overflow: DatagramOverflow::DropOldest,
                },
                ..QueueConfig::default()
            },
            ..DatagramConnectionArgs::default()
        },
        |run| {
            let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
                return false;
            };
            let writer = client.datagram_writer();
            let mut oldest = writer
                .send(Bytes::from_static(b"oldest"))
                .expect("the server announced support");
            let mut settled = pin!(oldest.settled());
            let waker = Waker::from(Arc::new(Runs));
            let mut cx = Context::from_waker(&waker);
            assert!(settled.as_mut().poll(&mut cx).is_pending());
            let free = Rc::new(RefCell::new(Vec::new()));
            ON_WAKE.set(Some(Box::new({
                let (free, connection) = (Rc::clone(&free), run.client.clone());
                move || free.borrow_mut().push(connection.try_borrow_mut().is_ok())
            })));
            let sent = writer.send(Bytes::from_static(b"new"));
            ON_WAKE.set(None);
            assert_eq!(*free.borrow(), [true], "woken once, with it free");
            assert_eq!(
                settled.as_mut().poll(&mut cx),
                Poll::Ready(DatagramSettlement::Withdrawn(
                    DatagramWithdrawCause::DroppedOldest
                ))
            );
            sent.expect("the oldest made room").release();
            true
        },
    );
}
