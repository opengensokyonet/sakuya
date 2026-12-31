//! The application's handles over an entry to the queues: each operation
//! borrows the layer once, whoever waits is woken and let go outside the
//! borrow, and what the queues left is read once the layer ended.

use core::{future::Future, pin::pin};
use nitori_io::{Value, calls::SendError, prelude::*};
use std::sync::{
    Mutex, MutexGuard, Weak,
    atomic::{AtomicUsize, Ordering},
};

use nitori_sync::{IntoShared, IsExclusive, LocalShare, SendShare, SyncShare};

use super::*;
use crate::{application::DatagramWriter, send::holder::TicketHolder, shared::DatagramLender};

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
    fn end(&self) -> OwnedDatagramQueuesRemains<()> {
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

/// The next datagram of `reader`, which has one or the end now.
fn read(
    reader: &mut LentDatagramReader<Entry, TestSide>,
) -> Poll<Result<Bytes, LayerEndedError<()>>> {
    poll_now(reader.receive_item_unpin()).map(|received| received.map(bytes_of))
}

/// The bytes of an item received: a datagram reader never ends with `None`.
fn bytes_of(item: Option<Value<Bytes, ()>>) -> Bytes {
    item.expect("a datagram reader never ends").value
}

/// Several readers wait at once: each is woken, one datagram goes to one of
/// them, and the other goes on waiting. Each poll borrows the layer once.
#[test]
fn each_reader_waits_on_its_own() {
    let entry = Entry::new(receiving(DatagramQueueBounds::default()));
    let mut reader = entry.reader();
    let mut other = reader.clone();
    let wakes = [(); 2].map(|()| Arc::new(CountingWake::default()));
    let wakers = wakes.each_ref().map(|wakes| Waker::from(Arc::clone(wakes)));
    let mut first = pin!(reader.receive_item_unpin());
    let mut second = pin!(other.receive_item_unpin());
    let mut cx = wakers.each_ref().map(Context::from_waker);
    assert!(first.as_mut().poll(&mut cx[0]).is_pending());
    assert!(second.as_mut().poll(&mut cx[1]).is_pending());
    assert_eq!(entry.take_borrows(), 2);
    entry.receive(b"one");
    assert_eq!([wakes[0].count(), wakes[1].count()], [1, 1]);
    assert_eq!(
        second.as_mut().poll(&mut cx[1]).map_ok(bytes_of),
        Poll::Ready(Ok(Bytes::from_static(b"one")))
    );
    assert!(first.as_mut().poll(&mut cx[0]).is_pending());
    entry.receive(b"two");
    assert_eq!([wakes[0].count(), wakes[1].count()], [2, 1]);
    assert_eq!(
        first.as_mut().poll(&mut cx[0]).map_ok(bytes_of),
        Poll::Ready(Ok(Bytes::from_static(b"two")))
    );
}

/// A receive that was woken and is given up without looking again keeps the
/// datagram from no one: another that waits was woken as well and reads it.
#[test]
fn a_woken_receive_given_up_leaves_its_datagram_to_another() {
    let entry = Entry::new(receiving(DatagramQueueBounds::default()));
    let mut reader = entry.reader();
    let mut other = reader.clone();
    let wakes = [(); 2].map(|()| Arc::new(CountingWake::default()));
    let wakers = wakes.each_ref().map(|wakes| Waker::from(Arc::clone(wakes)));
    let mut cx = wakers.each_ref().map(Context::from_waker);
    let mut given_up = Box::pin(reader.receive_item_unpin());
    let mut waiting = pin!(other.receive_item_unpin());
    assert!(given_up.as_mut().poll(&mut cx[0]).is_pending());
    assert!(waiting.as_mut().poll(&mut cx[1]).is_pending());
    entry.receive(b"one");
    assert_eq!(wakes[0].count(), 1);
    drop(given_up);
    assert_eq!(wakes[1].count(), 1, "the other is woken");
    assert_eq!(
        waiting.as_mut().poll(&mut cx[1]).map_ok(bytes_of),
        Poll::Ready(Ok(Bytes::from_static(b"one")))
    );
}

/// A waker a wait no longer needs is dropped with the layer let go: that of a
/// ticket's wait as its future is dropped, that of a reader as it is polled
/// again or dropped, and that of either as another task takes the wait over.
#[test]
fn a_wait_given_up_drops_its_waker_outside_the_borrow() {
    let entry = Entry::new(sending(1200, DatagramQueueBounds::default()));
    let mut reader = entry.reader();
    let ticket = entry
        .writer()
        .sync_send_unpin(Bytes::from_static(b"waiting"), ())
        .expect("taken");
    let mut recv = Box::pin(reader.receive_item_unpin());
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
    let latest = waits.pop().expect("three waited");
    for seen in waits {
        assert_eq!(seen.outside(), (0, 1), "nothing keeps the waker");
    }
    assert_eq!(latest.outside(), (0, 0), "the reader keeps the latest");
    assert!(read(&mut reader).is_pending());
    assert_eq!(latest.outside(), (0, 1), "polled again, it lets it go");

    let mut other = reader.clone();
    let (seen, waker) = probe(&entry);
    let mut cx = Context::from_waker(&waker);
    assert!(pin!(other.receive_item_unpin()).poll(&mut cx).is_pending());
    drop(waker);
    drop(other);
    assert_eq!(seen.outside(), (0, 1), "dropped, a reader keeps none");

    entry.receive(b"kept");
    assert_eq!(
        read(&mut reader),
        Poll::Ready(Ok(Bytes::from_static(b"kept")))
    );
}

/// A datagram sent that drops the oldest wakes who waits for that one once
/// the layer is let go.
#[test]
fn a_datagram_dropped_for_a_new_one_wakes_its_ticket_outside_the_borrow() {
    let entry = Entry::new(sending(
        1200,
        bounds(
            crate::SEND_DATAGRAM_OVERHEAD + 32,
            DatagramOverflow::DropOldest,
        ),
    ));
    let mut writer = entry.writer();
    let oldest = writer
        .sync_send_unpin(Bytes::from_static(b"oldest"), ())
        .expect("taken");
    let (seen, waker) = probe(&entry);
    let shared = &oldest;
    let mut settled = pin!(shared.settled());
    let (other, other_waker) = probe(&entry);
    let mut second = pin!(shared.settled());
    assert!(
        second
            .as_mut()
            .poll(&mut Context::from_waker(&other_waker))
            .is_pending()
    );
    let mut cx = Context::from_waker(&waker);
    assert!(settled.as_mut().poll(&mut cx).is_pending());
    entry.take_borrows();
    writer
        .sync_send_unpin(Bytes::from_static(b"new"), ())
        .expect("the oldest makes room");
    // the send, and the drop of its ticket
    assert_eq!(entry.take_borrows(), 2);
    assert_eq!(seen.outside().0, 1);
    assert_eq!(other.outside().0, 1);
    assert_eq!(
        second.as_mut().poll(&mut Context::from_waker(&other_waker)),
        Poll::Ready(DatagramSettlement::Withdrawn(
            DatagramWithdrawCause::DroppedOldest
        ))
    );
    assert_eq!(
        settled.as_mut().poll(&mut cx),
        Poll::Ready(DatagramSettlement::Withdrawn(
            DatagramWithdrawCause::DroppedOldest
        ))
    );
}

/// A ticket that others share, however it is held.
trait SharedTicket: Clone + IsExclusive {
    fn stands(&self) -> DatagramState;
}

impl<H: TicketHolder + Clone> SharedTicket for LentDatagramTicket<Entry, H> {
    fn stands(&self) -> DatagramState {
        self.state()
    }
}

/// The clones of a ticket hold one datagram: dropping one leaves the others,
/// and dropping the last withdraws nothing: the datagram is written, and the
/// queues keep nothing of it then. Once the layer ended, the last one lets go
/// of what its queues left for it.
#[test]
fn dropping_every_holder_of_a_shared_ticket_leaves_the_datagram_to_be_sent() {
    fn check<R>()
    where
        LentDatagramTicket<Entry>: IntoShared<R>,
        <LentDatagramTicket<Entry> as IntoShared<R>>::Shared: SharedTicket,
    {
        for ended in [false, true] {
            let entry = Entry::new(sending(1200, DatagramQueueBounds::default()));
            let ticket = entry
                .writer()
                .sync_send_unpin(Bytes::from_static(b"shared"), ())
                .expect("taken");
            let key = ticket.key;
            assert!(ticket.is_exclusive());
            let ticket = IntoShared::<R>::into_shared(ticket);
            let (second, last) = (ticket.clone(), ticket.clone());
            assert!(!last.is_exclusive());
            entry.drive(|_, publisher| drop(seen(publisher)));
            drop(ticket);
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
            drop(last);
            if let Some(left) = left {
                assert_eq!(left.left.ticket(key), None, "nothing holds it");
            } else {
                entry.drive(|queues, publisher| {
                    assert_eq!(seen(publisher), [], "nothing is withdrawn");
                    let (written, _) = supply::<NotLast>(queues, publisher, key, 1200);
                    assert_eq!(written.bytes.len(), 8, "still sent");
                    assert!(queues.datagrams.is_empty());
                });
            }
        }
    }

    check::<LocalShare>();
    check::<SendShare>();
    check::<SyncShare>();
}

/// A ticket dropped with nothing awaited leaves its datagram to be written,
/// and once it is written the queues keep no record of it.
#[test]
fn a_dropped_ticket_leaves_its_datagram_to_be_written_and_forgotten() {
    let entry = Entry::new(sending(1200, DatagramQueueBounds::default()));
    let ticket = entry
        .writer()
        .sync_send_unpin(Bytes::from_static(b"data"), ())
        .expect("taken");
    let key = ticket.key;
    drop(ticket);
    entry.drive(|queues, publisher| {
        assert!(queues.datagrams.contains_key(&key), "until it is written");
        let (written, _) = supply::<NotLast>(queues, publisher, key, 1200);
        assert_eq!(written.bytes, [0x31, 0x04, b'd', b'a', b't', b'a']);
        assert!(queues.datagrams.is_empty());
        assert_eq!(queues.left.ticket(key), None);
    });
}

/// A ticket dropped while its datagram is in flight leaves no record, and what
/// comes of the packet afterwards does nothing.
#[test]
fn a_ticket_dropped_in_flight_leaves_no_record() {
    let entry = Entry::new(sending(1200, DatagramQueueBounds::default()));
    let ticket = entry
        .writer()
        .sync_send_unpin(Bytes::from_static(b"data"), ())
        .expect("taken");
    let key = ticket.key;
    entry.drive(|queues, publisher| supply::<NotLast>(queues, publisher, key, 1200));
    entry.drive(|queues, _| assert!(queues.datagrams.contains_key(&key), "its ticket asks"));
    drop(ticket);
    entry.drive(|queues, _| {
        assert!(queues.datagrams.is_empty());
        lent(queues).on_frame_lost(DatagramSummary { key });
        lent(queues).on_frame_delivered(DatagramSummary { key });
        assert!(queues.datagrams.is_empty());
        assert_eq!(queues.left.ticket(key), None);
        assert_eq!((queues.waiting, queues.waiting_bytes), (0, 0));
    });
}

/// Once the layer ended and took its queues with it, a reader reads what they
/// left, also one taken then, and the tickets read how their datagrams ended.
#[test]
fn what_the_queues_left_is_read_once_the_layer_ended() {
    let entry = Entry::new(sending(1200, DatagramQueueBounds::default()));
    let mut reader = entry.reader();
    let mut writer = entry.writer();
    let [waits, sent, released] = [&b"waits"[..], b"sent", b"released"].map(|payload| {
        writer
            .sync_send_unpin(Bytes::from_static(payload), ())
            .expect("taken")
    });
    let key = sent.key;
    entry.drive(|queues, publisher| supply::<NotLast>(queues, publisher, key, 100));
    for data in [&b"one"[..], b"two", b"three"] {
        entry.receive(data);
    }
    let left = entry.end();
    let mut late = <Queues as DatagramQueues<(), TestTypes>>::datagram_reader_after_end(
        &entry,
        Some(&left),
        idle(),
    );
    for (taken_late, data) in [(true, "one"), (false, "two"), (true, "three")] {
        let reader = if taken_late { &mut late } else { &mut reader };
        assert!(matches!(read(reader), Poll::Ready(Ok(read)) if read == data));
    }
    for reader in [&mut late, &mut reader] {
        assert!(matches!(
            read(reader),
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
    drop(released);
    assert!(matches!(
        writer.sync_send_unpin(Bytes::from_static(b"late"), ()),
        Err(SendError::Receiver {
            source: SendDatagramError::LayerEnded { source }
        }) if *source.end() == idle()
    ));
    assert_eq!(*writer.datagram_limits().unwrap_err().end(), idle());

    let mut without =
        <Queues as DatagramQueues<(), TestTypes>>::datagram_reader_after_end(&entry, None, idle());
    assert!(matches!(read(&mut without), Poll::Ready(Err(_))));
}

/// Each operation of a ticket borrows the layer once.
#[test]
fn a_ticket_borrows_the_layer_once_for_each_operation() {
    let entry = Entry::new(sending(1200, DatagramQueueBounds::default()));
    let mut writer = entry.writer();
    let ticket = writer
        .sync_send_unpin(Bytes::from_static(b"one"), ())
        .expect("taken");
    assert_eq!(entry.take_borrows(), 1);
    assert_eq!(ticket.state(), DatagramState::Waiting);
    assert_eq!(entry.take_borrows(), 1);
    assert!(poll_now(ticket.settled()).is_pending());
    assert_eq!(entry.take_borrows(), 1);
    assert_eq!(ticket.withdraw(), WithdrawReport::Withdrawn);
    assert_eq!(entry.take_borrows(), 1);
    drop(
        writer
            .sync_send_unpin(Bytes::from_static(b"two"), ())
            .expect("taken"),
    );
    assert_eq!(entry.take_borrows(), 2);
}

#[test]
fn limits_borrow_once_even_when_the_layer_has_ended() {
    let entry = Entry::new(sending(0, DatagramQueueBounds::default()));
    let writer = entry.writer();
    assert_eq!(writer.datagram_limits(), Ok(None));
    assert_eq!(entry.take_borrows(), 1);
    entry.end();
    assert_eq!(writer.datagram_limits(), Err(LayerEndedError::new(idle())));
    assert_eq!(entry.take_borrows(), 1);
}

#[test]
fn a_panic_at_the_loan_exit_releases_the_undelivered_ticket() {
    use super::hooked::Hooked;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    type HookedLayer = Hooked<'static, Rc<RefCell<Layer>>>;

    impl LayerLender for HookedLayer {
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

    impl DatagramLender for HookedLayer {
        type Place = (In<0>, In<0>);
        type Destination = AnyActiveLinkPath;
        type IntentTicket = Ticket;
        type DatagramPublisher<'p> = Publisher;

        fn with_publisher<R>(
            &self,
            op: impl FnOnce(&mut Queues, &mut Publisher) -> R,
        ) -> Result<R, LayerEndedError<()>> {
            nitori_sync::SharedState::with(self, |layer| {
                layer.borrows += 1;
                Ok(op(layer.queues.as_mut().unwrap(), &mut layer.publisher))
            })
        }
    }

    let queues = sending(100, DatagramQueueBounds::default());
    let layer = Rc::new(RefCell::new(Layer {
        queues: Some(queues),
        publisher: Publisher::default(),
        borrows: 0,
    }));
    let entry = Hooked::new(Rc::clone(&layer));
    let mut writer = DatagramWriter::new(LentDatagramSend::new(entry.clone()));
    entry.after_the_next_borrow({
        let layer = Rc::clone(&layer);
        move || {
            let layer = layer.borrow();
            let queues = layer.queues.as_ref().unwrap();
            assert!(queues.datagrams[&DatagramKey::FIRST].held);
            assert_eq!(queues.left.ticket_count(), 1);
            panic!("after publication")
        }
    });
    let panic = catch_unwind(AssertUnwindSafe(|| {
        writer.sync_send_unpin(Bytes::from_static(b"sent"), ())
    }))
    .unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"after publication"));
    entry.unhook();
    assert_eq!(layer.borrow().borrows, 2);
    entry
        .with_publisher(|queues, publisher| {
            let key = DatagramKey::FIRST;
            assert!(!queues.datagrams[&key].held);
            assert_eq!(queues.left.ticket_count(), 0);
            let (written, _) = supply::<NotLast>(queues, publisher, key, 100);
            assert_eq!(written.bytes, b"\x31\x04sent");
            lent(queues).on_frame_delivered(DatagramSummary { key });
            assert!(queues.datagrams.is_empty());
            assert_eq!(queues.left.ticket_count(), 0);
        })
        .unwrap();
}
