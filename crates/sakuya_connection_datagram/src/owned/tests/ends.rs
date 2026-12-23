//! The application's handles over an entry to the queues: each operation
//! borrows the layer once, whoever waits is woken and let go outside the
//! borrow, and what the queues left is read once the layer ended.

use core::{future::Future, pin::pin};
use std::sync::{
    Mutex, MutexGuard, Weak,
    atomic::{AtomicUsize, Ordering},
};

use nitori_sync::{IntoShared, IsExclusive, LocalShare, SendShare, SyncShare};

use super::*;
use crate::{
    application::{DatagramReader, DatagramWriter},
    send::holder::TicketHolder,
    shared::DatagramLender,
};

/// A layer whose queues are lent through [`Entry`].
struct Layer {
    /// `None` once the layer ended.
    queues: Option<Queues>,
    publisher: Publisher,
    borrows: usize,
}

/// An entry to a [`Layer`]: borrowing it within a borrow panics.
#[derive(Clone)]
struct Entry(Arc<Mutex<Layer>>);

impl Entry {
    #[track_caller]
    fn borrow(&self) -> MutexGuard<'_, Layer> {
        self.0.try_lock().expect("the layer is not borrowed yet")
    }
}

impl LayerLender for Entry {
    type Set = Queues;
    type Publisher = ();
    type CloseCause = ();

    fn with<R>(
        &self,
        op: impl FnOnce(&mut Queues, &mut ()) -> R,
    ) -> Result<R, LayerEndedError<()>> {
        self.with_publisher(|queues, _| op(queues, &mut ()))
    }
}

impl DatagramLender for Entry {
    type Place = (In<0>, In<0>);
    type Destination = AnyActiveLinkPath;
    type IntentTicket = Ticket;
    type DatagramPublisher<'p> = Publisher;

    fn with_publisher<R>(
        &self,
        op: impl FnOnce(&mut Queues, &mut Publisher) -> R,
    ) -> Result<R, LayerEndedError<()>> {
        let layer = &mut *self.borrow();
        layer.borrows += 1;
        match &mut layer.queues {
            Some(queues) => Ok(op(queues, &mut layer.publisher)),
            None => Err(LayerEndedError::new(idle())),
        }
    }
}

impl Entry {
    fn new(queues: Queues) -> Self {
        Self(Arc::new(Mutex::new(Layer {
            queues: Some(queues),
            publisher: Publisher::default(),
            borrows: 0,
        })))
    }

    fn reader(&self) -> LentDatagramReader<Self, TestSide> {
        let layer = self.borrow();
        let queues = layer.queues.as_ref().expect("the layer goes on");
        <Queues as DatagramQueues<(), TestTypes>>::datagram_reader(queues, self)
    }

    fn writer(&self) -> DatagramWriter<LentDatagramSend<Self>> {
        let layer = self.borrow();
        let queues = layer.queues.as_ref().expect("the layer goes on");
        DatagramWriter::new(<Queues as DatagramQueues<(), TestTypes>>::datagram_send(
            queues, self,
        ))
    }

    /// Act on the queues as the driver does.
    fn drive<R>(&self, op: impl FnOnce(&mut Queues, &mut Publisher) -> R) -> R {
        let layer = &mut *self.borrow();
        op(
            layer.queues.as_mut().expect("the layer goes on"),
            &mut layer.publisher,
        )
    }

    fn receive(&self, data: &[u8]) {
        self.drive(|queues, _| {
            lent(queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(data));
        });
    }

    /// End the layer, which takes its queues with it: what they leave.
    fn end(&self) -> OwnedDatagramQueuesRemains<Bytes> {
        let remains = self.drive(|queues, publisher| {
            lent(queues).layer_ended(publisher, idle());
            lent(queues).remains()
        });
        let queues = self.borrow().queues.take();
        drop(queues);
        remains
    }

    fn take_borrows(&self) -> usize {
        core::mem::take(&mut self.borrow().borrows)
    }
}

/// A waker that tells whether the layer was borrowed when it was woken or
/// dropped.
struct Probe {
    layer: Weak<Mutex<Layer>>,
    seen: Arc<Looks>,
}

#[derive(Default)]
struct Looks {
    wakes: AtomicUsize,
    drops: AtomicUsize,
    within_a_borrow: AtomicUsize,
}

impl Probe {
    fn look(&self, count: &AtomicUsize) {
        count.fetch_add(1, Ordering::Relaxed);
        if let Some(layer) = self.layer.upgrade()
            && layer.try_lock().is_err()
        {
            self.seen.within_a_borrow.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl std::task::Wake for Probe {
    fn wake(self: Arc<Self>) {
        self.look(&self.seen.wakes);
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.look(&self.seen.drops);
    }
}

fn probe(entry: &Entry) -> (Arc<Looks>, Waker) {
    let seen = Arc::new(Looks::default());
    let waker = Waker::from(Arc::new(Probe {
        layer: Arc::downgrade(&entry.0),
        seen: Arc::clone(&seen),
    }));
    (seen, waker)
}

impl Looks {
    /// How often it was woken and dropped, never within a borrow.
    #[track_caller]
    fn outside(&self) -> (usize, usize) {
        assert_eq!(
            self.within_a_borrow.load(Ordering::Relaxed),
            0,
            "a waker ran while the layer was borrowed"
        );
        (
            self.wakes.load(Ordering::Relaxed),
            self.drops.load(Ordering::Relaxed),
        )
    }
}

fn poll_now<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

/// Several readers wait at once: each is woken, one datagram goes to one of
/// them, and the other goes on waiting. Each poll borrows the layer once.
#[test]
fn each_reader_waits_on_its_own() {
    let entry = Entry::new(receiving(DatagramQueueBounds::default()));
    let reader = entry.reader();
    let other = reader.clone();
    let wakes = [(); 2].map(|()| Arc::new(CountingWake::default()));
    let wakers = wakes.each_ref().map(|wakes| Waker::from(Arc::clone(wakes)));
    let mut first = pin!(reader.recv());
    let mut second = pin!(other.recv());
    let mut cx = wakers.each_ref().map(Context::from_waker);
    assert!(first.as_mut().poll(&mut cx[0]).is_pending());
    assert!(second.as_mut().poll(&mut cx[1]).is_pending());
    assert_eq!(entry.take_borrows(), 2);
    entry.receive(b"one");
    assert_eq!([wakes[0].count(), wakes[1].count()], [1, 1]);
    assert_eq!(
        second.as_mut().poll(&mut cx[1]),
        Poll::Ready(Ok(Bytes::from_static(b"one")))
    );
    assert!(first.as_mut().poll(&mut cx[0]).is_pending());
    entry.receive(b"two");
    assert_eq!([wakes[0].count(), wakes[1].count()], [2, 1]);
    assert_eq!(
        first.as_mut().poll(&mut cx[0]),
        Poll::Ready(Ok(Bytes::from_static(b"two")))
    );
}

/// A receive that was woken and is given up without looking again keeps the
/// datagram from no one: another that waits was woken as well and reads it.
#[test]
fn a_woken_receive_given_up_leaves_its_datagram_to_another() {
    let entry = Entry::new(receiving(DatagramQueueBounds::default()));
    let reader = entry.reader();
    let other = reader.clone();
    let wakes = [(); 2].map(|()| Arc::new(CountingWake::default()));
    let wakers = wakes.each_ref().map(|wakes| Waker::from(Arc::clone(wakes)));
    let mut cx = wakers.each_ref().map(Context::from_waker);
    let mut given_up = Box::pin(reader.recv());
    let mut waiting = pin!(other.recv());
    assert!(given_up.as_mut().poll(&mut cx[0]).is_pending());
    assert!(waiting.as_mut().poll(&mut cx[1]).is_pending());
    entry.receive(b"one");
    assert_eq!(wakes[0].count(), 1);
    drop(given_up);
    assert_eq!(wakes[1].count(), 1, "the other is woken");
    assert_eq!(
        waiting.as_mut().poll(&mut cx[1]),
        Poll::Ready(Ok(Bytes::from_static(b"one")))
    );
}

/// A wait given up, by dropping its future or as another task takes it over,
/// drops the task's waker at once, with the layer let go.
#[test]
fn a_wait_given_up_drops_its_waker_outside_the_borrow() {
    let entry = Entry::new(sending(1200, DatagramQueueBounds::default()));
    let reader = entry.reader();
    let mut ticket = entry
        .writer()
        .send(Bytes::from_static(b"waiting"))
        .expect("taken");
    let mut recv = Box::pin(reader.recv());
    let mut settled = Box::pin(ticket.settled());
    let mut waits: Vec<Arc<Looks>> = Vec::new();
    for _ in 0..3 {
        let (seen, waker) = probe(&entry);
        let mut cx = Context::from_waker(&waker);
        assert!(recv.as_mut().poll(&mut cx).is_pending());
        assert!(settled.as_mut().poll(&mut cx).is_pending());
        drop(waker);
        assert_eq!(seen.outside(), (0, 0), "the waits keep the waker");
        if let Some(earlier) = waits.last() {
            assert_eq!(earlier.outside(), (0, 1), "the earlier task is let go");
        }
        waits.push(seen);
    }
    drop((recv, settled));
    for seen in waits {
        assert_eq!(seen.outside(), (0, 1), "nothing keeps the waker");
    }
    entry.receive(b"kept");
    assert_eq!(
        poll_now(reader.recv()),
        Poll::Ready(Ok(Bytes::from_static(b"kept")))
    );
}

/// A datagram sent that drops the oldest wakes who waits for that one once
/// the layer is let go.
#[test]
fn a_datagram_dropped_for_a_new_one_wakes_its_ticket_outside_the_borrow() {
    let entry = Entry::new(sending(1200, bounds(1, 100, DatagramOverflow::DropOldest)));
    let writer = entry.writer();
    let mut oldest = writer.send(Bytes::from_static(b"oldest")).expect("taken");
    let (seen, waker) = probe(&entry);
    let mut settled = pin!(oldest.settled());
    let mut cx = Context::from_waker(&waker);
    assert!(settled.as_mut().poll(&mut cx).is_pending());
    entry.take_borrows();
    writer
        .send_and_release(Bytes::from_static(b"new"))
        .expect("the oldest makes room");
    assert_eq!(entry.take_borrows(), 1);
    assert_eq!(seen.outside().0, 1);
    assert_eq!(
        settled.as_mut().poll(&mut cx),
        Poll::Ready(DatagramSettlement::Withdrawn(
            DatagramWithdrawCause::DroppedOldest
        ))
    );
}

/// A ticket that others share, however it is held.
trait SharedTicket: Clone + IsExclusive {
    fn release_one(self);
    fn stands(&self) -> DatagramState;
}

impl<H: TicketHolder + Clone> SharedTicket for LentDatagramTicket<Entry, H> {
    fn release_one(self) {
        self.release();
    }

    fn stands(&self) -> DatagramState {
        self.state()
    }
}

/// The clones of a ticket hold one datagram: letting one go, also by
/// releasing it, leaves the others. The last one dropped withdraws, and the
/// last one released leaves the datagram to be sent. Once the layer ended,
/// the last one lets go of what its queues left for it.
#[test]
fn the_last_holder_of_a_shared_ticket_decides() {
    fn check<R>()
    where
        LentDatagramTicket<Entry>: IntoShared<R>,
        <LentDatagramTicket<Entry> as IntoShared<R>>::Shared: SharedTicket,
    {
        for (released, ended) in [(false, false), (true, false), (false, true), (true, true)] {
            let entry = Entry::new(sending(1200, DatagramQueueBounds::default()));
            let ticket = entry
                .writer()
                .send(Bytes::from_static(b"shared"))
                .expect("taken");
            let key = ticket.key;
            assert!(ticket.is_exclusive());
            let ticket = IntoShared::<R>::into_shared(ticket);
            let (second, last) = (ticket.clone(), ticket.clone());
            assert!(!last.is_exclusive());
            entry.drive(|_, publisher| drop(seen(publisher)));
            ticket.release_one();
            let left = ended.then(|| entry.end());
            drop(second);
            assert!(last.is_exclusive());
            let stands = last.stands();
            if let Some(left) = &left {
                let withdrawn = DatagramState::Withdrawn(DatagramWithdrawCause::LayerEnded);
                assert_eq!(stands, withdrawn);
                assert_eq!(left.left.ticket(key), Some(withdrawn), "one still holds it");
            } else {
                assert_eq!(stands, DatagramState::Waiting);
                assert_eq!(entry.drive(|_, publisher| seen(publisher)), []);
            }
            if released {
                last.release_one();
            } else {
                drop(last);
            }
            if let Some(left) = left {
                assert_eq!(left.left.ticket(key), None, "nothing holds it");
            } else {
                let withdrawn = (!released).then_some(Seen::Withdrawn(0));
                assert_eq!(
                    entry.drive(|_, publisher| seen(publisher)),
                    Vec::from_iter(withdrawn)
                );
            }
        }
    }

    check::<LocalShare>();
    check::<SendShare>();
    check::<SyncShare>();
}

/// Once the layer ended and took its queues with it, a reader reads what they
/// left, also one taken then, and the tickets read how their datagrams ended.
#[test]
fn what_the_queues_left_is_read_once_the_layer_ended() {
    let entry = Entry::new(sending(1200, DatagramQueueBounds::default()));
    let reader = entry.reader();
    let writer = entry.writer();
    let [mut waits, sent, released] = [&b"waits"[..], b"sent", b"released"]
        .map(|payload| writer.send(Bytes::from_static(payload)).expect("taken"));
    let key = sent.key;
    entry.drive(|queues, publisher| supply::<NotLast>(queues, publisher, key, 100));
    for data in [&b"one"[..], b"two", b"three"] {
        entry.receive(data);
    }
    let left = entry.end();
    let late = <Queues as DatagramQueues<(), TestTypes>>::datagram_reader_after_end(
        &entry,
        Some(&left),
        idle(),
    );
    for (reader, data) in [(&late, "one"), (&reader, "two"), (&late, "three")] {
        assert!(matches!(poll_now(reader.recv()), Poll::Ready(Ok(read)) if read == data));
    }
    for reader in [&late, &reader] {
        assert!(matches!(
            poll_now(reader.recv()),
            Poll::Ready(Err(error)) if *error.end() == idle()
        ));
    }
    let withdrawn = DatagramWithdrawCause::LayerEnded;
    assert_eq!(waits.state(), DatagramState::Withdrawn(withdrawn));
    assert_eq!(
        poll_now(waits.settled()),
        Poll::Ready(DatagramSettlement::Withdrawn(withdrawn))
    );
    assert_eq!(waits.withdraw(), WithdrawReport::Withdrawn);
    assert_eq!(sent.state(), DatagramState::Lost);
    assert_eq!(sent.withdraw(), WithdrawReport::Consumed);
    released.release();
    assert!(matches!(
        writer.send(Bytes::from_static(b"late")),
        Err(SendDatagramError::LayerEnded { source }) if *source.end() == idle()
    ));
    assert_eq!(writer.datagram_limits().peer, 0);

    let without =
        <Queues as DatagramQueues<(), TestTypes>>::datagram_reader_after_end(&entry, None, idle());
    assert!(matches!(poll_now(without.recv()), Poll::Ready(Err(_))));
}

/// Each operation of a ticket borrows the layer once.
#[test]
fn a_ticket_borrows_the_layer_once_for_each_operation() {
    let entry = Entry::new(sending(1200, DatagramQueueBounds::default()));
    let writer = entry.writer();
    let mut ticket = writer.send(Bytes::from_static(b"one")).expect("taken");
    assert_eq!(entry.take_borrows(), 1);
    assert_eq!(ticket.state(), DatagramState::Waiting);
    assert_eq!(entry.take_borrows(), 1);
    assert!(poll_now(ticket.settled()).is_pending());
    assert_eq!(entry.take_borrows(), 1);
    assert_eq!(ticket.withdraw(), WithdrawReport::Withdrawn);
    assert_eq!(entry.take_borrows(), 1);
    drop(writer.send(Bytes::from_static(b"two")).expect("taken"));
    assert_eq!(entry.take_borrows(), 2);
}
