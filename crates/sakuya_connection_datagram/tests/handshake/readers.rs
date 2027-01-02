//! The readers of a layer's datagrams, with the queues the binary chose: how
//! often they borrow the connection, what they read once the layer ended, and
//! what a wait given up leaves behind; and when a ticket that waits is woken.

use std::{
    cell::{Cell, RefCell},
    pin::pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use bytes::Bytes;
use nitori_call::Receiver;
use nitori_io::{ReceiveItem, prelude::*};
use sakuya_connection::{prelude::*, v1::application_handles::connection::ConnectionHandle};
use sakuya_connection_datagram::{
    DatagramConnectionArgs, DatagramOverflow, DatagramQueueBounds,
    application::Datagrams,
    send::{DatagramSettlement, DatagramWithdrawCause},
};

use crate::{
    BORROWS_FOR_AN_OPERATION, QueueConfig, fixtures::poll_now, loopback::handshake, poll_datagram,
    send_and_release::Counted,
};

/// What `reader` reads of a layer that ended; `None` for the end.
fn read<R>(reader: &mut R) -> Option<Bytes>
where
    R: Receiver<Family = R> + ReceiveItem<Item = Bytes> + Unpin,
{
    let Poll::Ready(read) = poll_datagram(reader) else {
        panic!("the layer ended");
    };
    read.ok().map(|datagram| datagram.value)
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
        |_| DatagramConnectionArgs::recommended(),
        |run| {
            let Poll::Ready(Ok(server)) = poll_now(run.server_handle.established()) else {
                return false;
            };
            if !sent {
                for payload in [&b"one"[..], b"two"] {
                    server
                        .datagram_writer()
                        .sync_send_unpin(Bytes::from_static(payload), ())
                        .expect("the client announced support");
                }
                sent = true;
            }
            let (readers, borrows) = counted.get_or_insert_with(|| {
                let borrows = Rc::new(Cell::new(0));
                let handle = ConnectionHandle::new(Counted {
                    connection: run.client.clone(),
                    borrows: Rc::clone(&borrows),
                })
                .unwrap();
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
                if let Poll::Ready(datagram) = poll_datagram(reader) {
                    received.push(datagram.expect("the layer goes on").value);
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
        |_| DatagramConnectionArgs::recommended(),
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
                        .sync_send_unpin(Bytes::from_static(payload), ())
                        .expect("the client announced support");
                }
                sent = true;
            }
            let mut reader = client.datagram_reader();
            let Poll::Ready(first) = poll_datagram(&mut reader) else {
                return false;
            };
            assert_eq!(first.expect("the layer goes on").value, &b"first"[..]);
            taken = Some((client, reader));
            true
        },
    );
    // the drivers were dropped with the run
    let (client, mut before) = taken.expect("a datagram came");
    let mut after = client.datagram_reader();
    assert_eq!(read(&mut after), Some(Bytes::from_static(b"one")));
    assert_eq!(read(&mut before), Some(Bytes::from_static(b"two")));
    assert_eq!(read(&mut after), None);
    assert_eq!(read(&mut before), None);
}

/// A ticket's wait given up keeps no waker of its task, and a reader keeps
/// that of its latest poll only until it is polled again or dropped; neither
/// keeps one another task took over.
#[test]
fn a_wait_given_up_keeps_no_waker_past_its_reader_or_the_next_poll() {
    handshake(
        |_| DatagramConnectionArgs::recommended(),
        |run| {
            let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
                return false;
            };
            let mut reader = client.datagram_reader();
            let ticket = client
                .datagram_writer()
                .sync_send_unpin(Bytes::from_static(b"waits"), ())
                .expect("the server announced support");
            let tasks = [(); 2].map(|()| Arc::new(Task::default()));
            {
                let mut receive = pin!(reader.receive_item_unpin());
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
            assert_eq!(Arc::strong_count(&tasks[1]), 2, "the reader keeps it");
            assert!(poll_datagram(&mut reader).is_pending());
            assert_eq!(Arc::strong_count(&tasks[1]), 1, "polled again");
            assert!(poll_as(&mut reader, &tasks[1]));
            drop(reader);
            assert_eq!(Arc::strong_count(&tasks[1]), 1, "the reader dropped");
            assert!(tasks.iter().all(|task| !task.woken.load(Ordering::Relaxed)));
            drop(ticket);
            true
        },
    );
}

/// Whether `reader`, polled by `task`, waits.
fn poll_as<R>(reader: &mut R, task: &Arc<Task>) -> bool
where
    R: Receiver<Family = R> + ReceiveItem<Item = Bytes> + Unpin,
{
    let waker = Waker::from(Arc::clone(task));
    let mut cx = Context::from_waker(&waker);
    pin!(reader.receive_item_unpin()).poll(&mut cx).is_pending()
}

/// A reader keeps one waker at most: polled by two tasks in turn, a datagram
/// wakes the latter only; a reader dropped is woken no more.
#[test]
fn a_datagram_wakes_the_latest_task_of_a_reader_only() {
    let tasks = [(); 3].map(|()| Arc::new(Task::default()));
    let mut waiting = None;
    handshake(
        |_| DatagramConnectionArgs::recommended(),
        |run| {
            let (Poll::Ready(Ok(client)), Poll::Ready(Ok(server))) = (
                poll_now(run.client_handle.established()),
                poll_now(run.server_handle.established()),
            ) else {
                return false;
            };
            let Some(reader) = &mut waiting else {
                let mut reader = client.datagram_reader();
                let mut dropped = reader.clone();
                assert!(poll_as(&mut dropped, &tasks[2]));
                assert!(poll_as(&mut reader, &tasks[0]));
                assert!(poll_as(&mut reader, &tasks[1]));
                drop(dropped);
                assert_eq!(tasks.each_ref().map(Arc::strong_count), [1, 2, 1]);
                server
                    .datagram_writer()
                    .sync_send_unpin(Bytes::from_static(b"one"), ())
                    .expect("the client announced support");
                waiting = Some(reader);
                return false;
            };
            if !tasks[1].woken.load(Ordering::Relaxed) {
                return false;
            }
            assert_eq!(read(reader), Some(Bytes::from_static(b"one")));
            true
        },
    );
    let woken = tasks.map(|task| task.woken.load(Ordering::Relaxed));
    assert_eq!(woken, [false, true, false]);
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
                    bytes: sakuya_connection_datagram::SEND_DATAGRAM_OVERHEAD + 16,
                    overflow: DatagramOverflow::DropOldest,
                },
                ..QueueConfig::default()
            },
            ..DatagramConnectionArgs::recommended()
        },
        |run| {
            let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
                return false;
            };
            let mut writer = client.datagram_writer();
            let oldest = writer
                .sync_send_unpin(Bytes::from_static(b"oldest"), ())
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
            let sent = writer.sync_send_unpin(Bytes::from_static(b"new"), ());
            ON_WAKE.set(None);
            assert_eq!(*free.borrow(), [true], "woken once, with it free");
            assert_eq!(
                settled.as_mut().poll(&mut cx),
                Poll::Ready(DatagramSettlement::Withdrawn(
                    DatagramWithdrawCause::DroppedOldest
                ))
            );
            sent.expect("the oldest made room");
            true
        },
    );
}

#[test]
fn closing_wakes_the_payload_watch_with_the_connection_free() {
    use sakuya_connection::send_strategy::AnyActiveLinkPath;
    use sakuya_connection_datagram::application::{
        DatagramPayloadSizeWatcher, WatchDatagramPayloadSize,
    };

    handshake(
        |_| DatagramConnectionArgs::recommended(),
        |run| {
            let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
                return false;
            };
            let watch = client.watch_datagram_payload_size(AnyActiveLinkPath);
            let mut changed = pin!(watch.changed());
            let waker = Waker::from(Arc::new(Runs));
            let mut cx = Context::from_waker(&waker);
            assert!(changed.as_mut().poll(&mut cx).is_pending());
            let free = Rc::new(RefCell::new(Vec::new()));
            ON_WAKE.set(Some(Box::new({
                let (free, connection) = (Rc::clone(&free), run.client.clone());
                move || free.borrow_mut().push(connection.try_borrow_mut().is_ok())
            })));
            run.client_handle.close(crate::common::AppClose(7));
            run.poll_client();
            ON_WAKE.set(None);
            assert_eq!(*free.borrow(), [true]);
            assert!(matches!(
                changed.as_mut().poll(&mut cx),
                Poll::Ready(Err(_))
            ));
            true
        },
    );
}

#[test]
fn reader_and_ticket_clone_and_release_the_executor_after_unlock() {
    use std::task::{RawWaker, RawWakerVTable};

    fn observe(_: *const ()) {
        ON_WAKE.with_borrow(|hook| hook.as_ref().expect("active poll probe")());
    }
    fn duplicate(data: *const ()) -> RawWaker {
        observe(data);
        RawWaker::new(data, &TABLE)
    }
    static TABLE: RawWakerVTable = RawWakerVTable::new(duplicate, observe, observe, observe);

    handshake(
        |_| DatagramConnectionArgs::recommended(),
        |run| {
            let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
                return false;
            };
            let mut reader = client.datagram_reader();
            let ticket = client
                .datagram_writer()
                .sync_send_unpin(Bytes::from_static(b"pending"), ())
                .expect("the server announced support");
            let free = Rc::new(RefCell::new(Vec::new()));
            ON_WAKE.set(Some(Box::new({
                let (free, connection) = (free.clone(), run.client.clone());
                move || free.borrow_mut().push(connection.try_borrow_mut().is_ok())
            })));
            {
                #[allow(unsafe_code)]
                // SAFETY: callbacks ignore data, own no resource and only
                // inspect the calling thread's test hook.
                let task = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &TABLE)) };
                let mut cx = Context::from_waker(&task);
                {
                    let mut receive = pin!(reader.receive_item_unpin());
                    let mut settled = pin!(ticket.settled());
                    for _ in 0..2 {
                        assert!(receive.as_mut().poll(&mut cx).is_pending());
                        assert!(settled.as_mut().poll(&mut cx).is_pending());
                    }
                }
                drop(reader);
                drop(ticket);
            }
            ON_WAKE.set(None);
            // Two registrations on each poll, their four releases and
            // the original task. No driver step could select a waiter.
            assert_eq!(free.borrow().as_slice(), &[true; 9]);
            true
        },
    );
}
