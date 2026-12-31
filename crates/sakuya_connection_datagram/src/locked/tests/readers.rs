//! The readers of the locked queues: each datagram goes to one of them, each
//! waits on its own, on any thread, and the end comes once nothing is left to
//! read.

use nitori_sync::{IntoShared, SyncShare};

use super::*;

fn poll_with<F: Future>(
    future: core::pin::Pin<&mut F>,
    wakes: &Arc<CountingWake>,
) -> Poll<F::Output> {
    let waker = Waker::from(Arc::clone(wakes));
    future.poll(&mut Context::from_waker(&waker))
}

/// Several readers wait at once: each is woken, one datagram goes to one of
/// them, and the other goes on waiting for the next.
#[test]
fn each_reader_waits_on_its_own() {
    let (mut queues, _core, mut handle) = receiving(DatagramQueueBounds::default());
    let mut other = handle.reader.clone();
    let wakes = [(); 2].map(|()| Arc::new(CountingWake::default()));
    let mut first = pin!(handle.reader.receive_item_unpin());
    let mut second = pin!(other.receive_item_unpin());
    assert!(poll_with(first.as_mut(), &wakes[0]).is_pending());
    assert!(poll_with(second.as_mut(), &wakes[1]).is_pending());
    lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(b"one"));
    assert_eq!([wakes[0].count(), wakes[1].count()], [1, 1]);
    assert_eq!(
        poll_with(second.as_mut(), &wakes[1]).map_ok(bytes_of),
        Poll::Ready(Ok(Bytes::from_static(b"one")))
    );
    assert!(poll_with(first.as_mut(), &wakes[0]).is_pending());
    lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(b"two"));
    assert_eq!([wakes[0].count(), wakes[1].count()], [2, 1]);
    assert_eq!(
        poll_with(first.as_mut(), &wakes[0]).map_ok(bytes_of),
        Poll::Ready(Ok(Bytes::from_static(b"two")))
    );
}

/// A receive that was woken and is given up without looking again keeps the
/// datagram from no one: another that waits was woken as well and reads it.
#[test]
fn a_woken_receive_given_up_leaves_its_datagram_to_another() {
    let (mut queues, _core, mut handle) = receiving(DatagramQueueBounds::default());
    let mut other = handle.reader.clone();
    let wakes = [(); 2].map(|()| Arc::new(CountingWake::default()));
    let mut given_up = Box::pin(handle.reader.receive_item_unpin());
    let mut waiting = pin!(other.receive_item_unpin());
    assert!(poll_with(given_up.as_mut(), &wakes[0]).is_pending());
    assert!(poll_with(waiting.as_mut(), &wakes[1]).is_pending());
    lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(b"one"));
    assert_eq!(wakes[0].count(), 1);
    drop(given_up);
    assert_eq!(wakes[1].count(), 1, "the other is woken");
    assert_eq!(
        poll_with(waiting.as_mut(), &wakes[1]).map_ok(bytes_of),
        Poll::Ready(Ok(Bytes::from_static(b"one")))
    );
}

/// A receive given up takes no datagram. Its reader keeps the waker until it
/// is polled again or dropped; the handle's reader reads what comes after.
#[test]
fn a_receive_given_up_takes_nothing() {
    let (mut queues, _core, handle) = receiving(DatagramQueueBounds::default());
    let wakes = Arc::new(CountingWake::default());
    let mut reader = handle.reader.clone();
    assert!(poll_with(pin!(reader.receive_item_unpin()), &wakes).is_pending());
    assert_eq!(Arc::strong_count(&wakes), 2, "the reader keeps it");
    assert!(poll_now(reader.receive_item_unpin()).is_pending());
    assert_eq!(
        Arc::strong_count(&wakes),
        1,
        "polled again, it keeps it no more"
    );
    assert!(poll_with(pin!(reader.receive_item_unpin()), &wakes).is_pending());
    drop(reader);
    assert_eq!(Arc::strong_count(&wakes), 1, "dropped, a reader keeps none");
    lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(b"kept"));
    assert_eq!(wakes.count(), 0);
    assert_eq!(recv(&handle), Poll::Ready(Ok(Bytes::from_static(b"kept"))));
}

/// Readers taken before and after the layer ended share what is left unread;
/// then each reports the end. One of a layer without queues reports it at
/// once.
#[test]
fn a_reader_taken_after_the_end_reads_what_is_left() {
    let (mut queues, _core, handle) = receiving(DatagramQueueBounds::default());
    for data in [&b"one"[..], b"two", b"three"] {
        lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(data));
    }
    lent(&mut queues).layer_ended(&mut Publisher::default(), idle());
    let left = lent(&mut queues).remains();
    drop(queues);
    let mut late: ReaderOf<NoEvents> = LockedDatagramReader::ended(Some(left.left.clone()), idle());
    assert_eq!(
        poll_now(late.receive_item_unpin()).map_ok(bytes_of),
        Poll::Ready(Ok(Bytes::from_static(b"one")))
    );
    assert_eq!(recv(&handle), Poll::Ready(Ok(Bytes::from_static(b"two"))));
    assert_eq!(
        poll_now(late.clone().receive_item_unpin()).map_ok(bytes_of),
        Poll::Ready(Ok(Bytes::from_static(b"three")))
    );
    assert!(
        matches!(poll_now(late.receive_item_unpin()), Poll::Ready(Err(error)) if *error.end() == idle())
    );
    assert!(matches!(recv(&handle), Poll::Ready(Err(error)) if *error.end() == idle()));
    let mut without: ReaderOf<NoEvents> = LockedDatagramReader::ended(None, idle());
    assert!(
        matches!(poll_now(without.receive_item_unpin()), Poll::Ready(Err(error)) if *error.end() == idle())
    );
}

/// Wakes the thread that waits.
struct Unpark(std::thread::Thread);

impl std::task::Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Wait for `future` on this thread, for ten seconds at most.
fn wait_for<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return output;
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(!left.is_zero(), "it did not come within ten seconds");
        std::thread::park_timeout(left);
    }
}

/// The readers, a writer and a shared ticket work on other threads
/// than the connection's: each reader gets one datagram, and each observer hears
/// of the acknowledgment.
#[test]
fn the_handles_work_on_other_threads() {
    let (mut queues, mut core, handle, mut writer) = sending(1200, DatagramQueueBounds::default());
    let ticket = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                writer
                    .sync_send_unpin(Bytes::from_static(b"apart"), ())
                    .expect("taken")
            })
            .join()
            .expect("the writer's thread")
    });
    let ticket = IntoShared::<SyncShare>::into_shared(ticket);
    let mut planner = planner(&mut core);
    let mut read = std::thread::scope(|scope| {
        let readers = [(); 2].map(|()| {
            let mut reader = handle.reader.clone();
            scope.spawn(move || {
                bytes_of(wait_for(reader.receive_item_unpin()).expect("the layer goes on"))
            })
        });
        let copy = ticket.clone();
        let clone_wait = scope.spawn(move || wait_for(copy.settled()));
        let [first, second] =
            [&ticket, &ticket].map(|shared| scope.spawn(move || wait_for(shared.settled())));
        for data in [&b"one"[..], b"two"] {
            lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(data));
        }
        let mut written =
            supply_next(&mut queues, &mut planner, &mut core, || {}).expect("planned");
        lent(&mut queues).on_frame_delivered(datagram_summary(written.summaries.remove(0)));
        for settled in [first, second, clone_wait] {
            assert_eq!(
                settled.join().expect("a ticket's thread"),
                DatagramSettlement::Acknowledged
            );
        }
        readers.map(|reader| reader.join().expect("a reader's thread"))
    });
    read.sort();
    assert_eq!(read, [&b"one"[..], b"two"]);
}
