//! Whoever waits on the queues is woken with every lock of theirs free, and its
//! waker is dropped so too: a waker may run code of its executor that uses the
//! queues or a ticket at once.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        TryLockError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::Wake,
};

use sakuya_connection::send_strategy::IntentState;
use sakuya_stream_v1::send_options::destination::DestinationFallback;

use super::*;

/// A destination with nothing to fall back to.
#[derive(Debug, Clone, Copy)]
struct Nowhere;

impl SendDestination for Nowhere {
    type Current = Self;

    fn current(&self) -> Self {
        Self
    }

    fn on_unfulfilled(&mut self, _: Unfulfilled) -> DestinationFallback {
        DestinationFallback::Exhausted
    }
}

/// A destination that tells whether the queues it is sent through are locked
/// as it is asked.
#[derive(Clone)]
struct Looking {
    queues: Weak<SharedOf<StrategyTicket, Strategy, Looking>>,
    locked: Arc<AtomicBool>,
}

impl SendDestination for Looking {
    type Current = Self;

    fn current(&self) -> Self {
        let queues = self.queues.upgrade().expect("they are sent through");
        if matches!(queues.state.try_lock(), Err(TryLockError::WouldBlock)) {
            self.locked.store(true, Ordering::SeqCst);
        }
        self.clone()
    }

    fn on_unfulfilled(&mut self, _: Unfulfilled) -> DestinationFallback {
        DestinationFallback::Exhausted
    }
}

/// A strategy that panics as an intent is published, or whose tickets do as
/// they are withdrawn, once it is told.
#[derive(Clone, Default)]
struct Strategy {
    publishing_panics: Arc<AtomicBool>,
    withdrawing_panics: Arc<AtomicBool>,
}

impl HoldWakes for Strategy {
    type Hold = ();

    fn hold_wakes(&self) {}
}

impl<D> SendIntentHandle<DatagramIntent<Urgency>, D> for Strategy {
    type Outcome = StrategyTicket;

    fn publish_to(&self, _: DatagramIntent<Urgency>, _: D) -> StrategyTicket {
        if self.publishing_panics.load(Ordering::SeqCst) {
            panic!("the strategy panics while publishing");
        }
        StrategyTicket(self.clone())
    }
}

struct StrategyTicket(Strategy);

impl IntentTicketWithdraw for StrategyTicket {
    type Report = ();

    fn withdraw(self) {
        if self.0.withdrawing_panics.load(Ordering::SeqCst) {
            panic!("the strategy panics while withdrawing");
        }
    }
}

impl IntentTicketRelease for StrategyTicket {
    fn release(self) {}
}

impl IntentTicketState for StrategyTicket {
    type End = ();

    fn state(&self) -> IntentState<()> {
        IntentState::Waiting
    }
}

/// What the queues share that publish through `H` for the destination `D`, with
/// the tickets `K`.
type SharedOf<K, H, D> = QueuesShare<(), K, TestSide, H, NoEvents, D>;
type Shared = SharedOf<StrategyTicket, Strategy, Nowhere>;
type Ticket = DatagramTicket<StrategyTicket, Nowhere, Urgency>;

/// Queues whose send queue holds one datagram.
fn shared<D>(strategy: Strategy) -> Arc<SharedOf<StrategyTicket, Strategy, D>> {
    shared_with_events(strategy, NoEvents)
}

fn shared_with_events<D, E: SharedEvents>(
    strategy: Strategy,
    events: E,
) -> Arc<QueuesShare<(), StrategyTicket, TestSide, Strategy, E, D>>
where
    E::PartEvents: PartEventSum<DatagramEvent, In<0>>,
{
    let config = LockedDatagramQueuesConfig {
        send: bounds(
            crate::SEND_DATAGRAM_OVERHEAD + 32,
            DatagramOverflow::DropOldest,
        ),
        ..LockedDatagramQueuesConfig::default()
    };
    Arc::new(QueuesShare::new(
        DatagramQueuesFacts {
            peer: MaxDatagramFrameSize::new(VarInt::from_u32(1200)),
        },
        config,
        DatagramEventSink::new::<In<0>>(events),
        strategy,
    ))
}

/// What a [`Probe`] saw.
#[derive(Default)]
pub(super) struct Seen {
    wakes: AtomicUsize,
    /// How often it was woken or dropped while a lock of the queues was held.
    under_a_lock: AtomicUsize,
}

impl Seen {
    /// Its task was woken, and no lock was held whenever its waker ran.
    #[track_caller]
    pub(super) fn assert_woken_outside(&self) {
        assert!(self.wakes.load(Ordering::SeqCst) > 0, "nobody was woken");
        assert_eq!(
            self.under_a_lock.load(Ordering::SeqCst),
            0,
            "a waker ran under a lock of the queues"
        );
    }
}

/// A wait that goes on, with what its [`Probe`] saw.
struct Wait {
    seen: Arc<Seen>,
    _registration: Option<WakerRegistration>,
}

impl Wait {
    /// Its task was woken, and no lock was held whenever its waker ran.
    #[track_caller]
    fn assert_woken_outside(&self) {
        self.seen.assert_woken_outside();
    }
}

/// A waker that tries the locks of the queues, and of one datagram, when it is
/// woken and when it is dropped.
struct Probe<K, H, D> {
    queues: Weak<SharedOf<K, H, D>>,
    datagram: Weak<SendCell<K, D>>,
    seen: Arc<Seen>,
}

impl<K, H, D> Probe<K, H, D> {
    fn look(&self) {
        let queues_free = self
            .queues
            .upgrade()
            .is_none_or(|queues| !matches!(queues.state.try_lock(), Err(TryLockError::WouldBlock)));
        let datagram_free = self
            .datagram
            .upgrade()
            .is_none_or(|cell| cell.locks_are_free());
        if !(queues_free && datagram_free) {
            self.seen.under_a_lock.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl<K, H, D> Wake for Probe<K, H, D> {
    fn wake(self: Arc<Self>) {
        self.seen.wakes.fetch_add(1, Ordering::SeqCst);
        self.look();
    }
}

impl<K, H, D> Drop for Probe<K, H, D> {
    fn drop(&mut self) {
        self.look();
    }
}

pub(super) fn probe<K, H, D>(
    queues: &Arc<SharedOf<K, H, D>>,
    datagram: Weak<SendCell<K, D>>,
) -> (Arc<Seen>, Waker)
where
    SharedOf<K, H, D>: Send + Sync + 'static,
    SendCell<K, D>: Send + Sync + 'static,
{
    let seen = Arc::new(Seen::default());
    let waker = Waker::from(Arc::new(Probe {
        queues: Arc::downgrade(queues),
        datagram,
        seen: Arc::clone(&seen),
    }));
    (seen, waker)
}

/// A read that waits; only the queues keep its waker.
fn waiting_receiver(queues: &Arc<Shared>) -> Wait {
    let (seen, waker) = probe(queues, Weak::new());
    let mut registration = None;
    assert!(queues.poll_receive(&mut registration, &waker).is_pending());
    Wait {
        seen,
        _registration: registration,
    }
}

/// A datagram in the send queue whose ticket waits for it to be settled.
fn waiting_ticket(queues: &Arc<Shared>) -> (Wait, Ticket, DatagramKey) {
    let ticket = queues
        .send(Bytes::from_static(b"waiting"), Urgency::default(), Nowhere)
        .expect("taken");
    let (key, cell) = {
        let state = lock(&queues.state);
        let (key, cell) = state.waiting.last_key_value().expect("in the queue");
        (*key, Arc::downgrade(cell))
    };
    let seen = settle_again(queues, cell);
    (seen, ticket, key)
}

/// Wait for the datagram of `cell` to be settled, as its ticket does; only the
/// datagram keeps the waker.
fn settle_again(queues: &Arc<Shared>, cell: Weak<SendCell<StrategyTicket, Nowhere>>) -> Wait {
    let (seen, waker) = probe(queues, Weak::clone(&cell));
    let cell = cell.upgrade().expect("the ticket holds it");
    let (progress, panicked) = cell.progress();
    let mut registration = None;
    assert!(
        progress
            .poll_settled(&mut registration, &waker, panicked)
            .is_pending()
    );
    Wait {
        seen,
        _registration: registration,
    }
}

/// Write the datagram of `key` into a packet.
fn supply(queues: &Shared, key: DatagramKey) {
    let out = Rc::new(RefCell::new(Written::default()));
    let packet = OpenPacket::<_, ClassOfSource, NotLast>::new(SummaryWriter::new(1500, &out), &())
        .into_source_class::<InFlightClass>(&());
    let _ = queues.supply::<_, _, (In<0>, In<0>)>(key, packet);
    assert!(lock(&queues.state).in_flight.contains_key(&key), "written");
}

#[test]
fn a_datagram_received_wakes_its_receiver_outside_the_locks() {
    let queues = shared(Strategy::default());
    let seen = waiting_receiver(&queues);
    queues.receive(EncryptionLevel::OneRtt, frame(b"received"));
    seen.assert_woken_outside();
}

#[test]
fn writing_and_settling_a_datagram_wake_its_ticket_outside_the_locks() {
    for delivered in [true, false] {
        let queues = shared(Strategy::default());
        let (written, ticket, key) = waiting_ticket(&queues);
        supply(&queues, key);
        written.assert_woken_outside();

        let cell = lock(&queues.state).in_flight[&key].clone();
        let settled = settle_again(&queues, cell);
        queues.settle(key, delivered);
        settled.assert_woken_outside();
        assert!(poll_now(ticket.settled()).is_ready());
    }
}

#[test]
fn a_datagram_dropped_for_a_new_one_wakes_its_ticket_outside_the_locks() {
    let queues = shared(Strategy::default());
    let (seen, ticket, _) = waiting_ticket(&queues);
    let new = queues
        .send(Bytes::from_static(b"new"), Urgency::default(), Nowhere)
        .expect("the oldest makes room");
    seen.assert_woken_outside();
    assert_eq!(
        poll_now(ticket.settled()),
        Poll::Ready(DatagramSettlement::Withdrawn(
            DatagramWithdrawCause::DroppedOldest
        ))
    );
    assert_eq!(new.state(), DatagramState::Waiting);
}

/// The strategy panics for the new datagram, after the oldest was withdrawn for
/// it: who waits on that one is woken all the same.
#[test]
fn a_datagram_dropped_for_one_the_strategy_panics_for_wakes_its_ticket() {
    let strategy = Strategy::default();
    let queues = shared(strategy.clone());
    let (seen, ticket, _) = waiting_ticket(&queues);
    strategy.publishing_panics.store(true, Ordering::SeqCst);
    let sent = catch_unwind(AssertUnwindSafe(|| {
        queues.send(Bytes::from_static(b"new"), Urgency::default(), Nowhere)
    }));
    assert!(sent.is_err());
    seen.assert_woken_outside();
    assert_eq!(
        poll_now(ticket.settled()),
        Poll::Ready(DatagramSettlement::Withdrawn(
            DatagramWithdrawCause::DroppedOldest
        ))
    );

    {
        let state = queues.state.try_lock().unwrap();
        assert_eq!((state.waiting.len(), state.waiting_bytes), (0, 0));
        assert_eq!(state.next_key, DatagramKey::FIRST.next());
    }
    strategy.publishing_panics.store(false, Ordering::SeqCst);
    let new = queues
        .send(Bytes::from_static(b"new"), Urgency::default(), Nowhere)
        .expect("the queue goes on");
    let state = lock(&queues.state);
    assert_eq!(
        (state.waiting.len(), state.waiting_bytes),
        (1, crate::SEND_DATAGRAM_OVERHEAD + 3)
    );
    drop(state);
    assert_eq!(new.state(), DatagramState::Waiting);
}

/// A destination is asked where it sends now with the queues free.
#[test]
fn a_destination_is_asked_outside_the_locks() {
    let queues = shared(Strategy::default());
    let locked = Arc::new(AtomicBool::new(false));
    let destination = Looking {
        queues: Arc::downgrade(&queues),
        locked: Arc::clone(&locked),
    };
    let ticket = queues
        .send(Bytes::from_static(b"new"), Urgency::default(), destination)
        .expect("taken");
    assert!(!locked.load(Ordering::SeqCst));
    drop(ticket);
}

#[test]
fn an_intent_with_nothing_to_fall_back_to_wakes_its_ticket_outside_the_locks() {
    let queues = shared(Strategy::default());
    let (seen, ticket, key) = waiting_ticket(&queues);
    queues.unfulfilled(key, Unfulfilled::Ended);
    seen.assert_woken_outside();
    assert_eq!(
        poll_now(ticket.settled()),
        Poll::Ready(DatagramSettlement::Withdrawn(
            DatagramWithdrawCause::DestinationExhausted
        ))
    );
}

/// What waits to be sent, what is in flight and who waits to receive hear of
/// the layer's end, or of the driver's panic, outside the locks.
#[test]
fn the_end_of_the_layer_wakes_everyone_outside_the_locks() {
    for end in [Shared::end, Shared::driver_panicked] {
        let queues = shared(Strategy::default());
        let (_, in_flight, key) = waiting_ticket(&queues);
        supply(&queues, key);
        let cell = lock(&queues.state).in_flight[&key].clone();
        let lost = settle_again(&queues, cell);
        let (withdrawn, waiting, _) = waiting_ticket(&queues);
        let receiver = waiting_receiver(&queues);

        end(&queues, idle());

        receiver.assert_woken_outside();
        lost.assert_woken_outside();
        withdrawn.assert_woken_outside();
        assert_eq!(
            poll_now(in_flight.settled()),
            Poll::Ready(DatagramSettlement::Lost)
        );
        assert_eq!(
            poll_now(waiting.settled()),
            Poll::Ready(DatagramSettlement::Withdrawn(
                DatagramWithdrawCause::LayerEnded
            ))
        );
    }
}

/// Either eviction wakes the waiter on unwind or the subsequent driver
/// panic notification finds it in the queue.
#[test]
fn a_panic_withdrawing_from_the_strategy_leaves_the_waiter_to_the_panic_notification() {
    let ending: fn(&Shared) = |queues| queues.end(idle());
    let unfulfilled: fn(&Shared) =
        |queues| queues.unfulfilled(DatagramKey::FIRST, Unfulfilled::Ended);
    let sending: fn(&Shared) = |queues| {
        let _ = queues.send(Bytes::from_static(b"new"), Urgency::default(), Nowhere);
    };
    for withdraw in [ending, unfulfilled, sending] {
        let strategy = Strategy::default();
        let queues = shared(strategy.clone());
        let (wait, ticket, _) = waiting_ticket(&queues);
        strategy.withdrawing_panics.store(true, Ordering::SeqCst);
        catch_unwind(AssertUnwindSafe(|| withdraw(&queues)))
            .expect_err("the strategy's panic unwinds");
        queues.driver_panicked(idle());
        assert!(
            wait.seen.wakes.load(Ordering::SeqCst) > 0,
            "the waiter is told of the panic"
        );
        assert!(poll_now(ticket.settled()).is_ready());
    }
}

/// A waker a wait no longer needs is dropped with the locks free: that of a
/// ticket's wait as its future is dropped, that of a reader as it is polled
/// again or dropped, and that of either as another task takes the wait over.
#[test]
fn a_wait_given_up_drops_its_waker_outside_the_locks() {
    let queues = shared(Strategy::default());
    let mut reader = LockedDatagramReader::new(Arc::clone(&queues));
    let ticket = queues
        .send(Bytes::from_static(b"waiting"), Urgency::default(), Nowhere)
        .expect("taken");
    let cell = {
        let state = lock(&queues.state);
        let (_, cell) = state.waiting.last_key_value().expect("in the queue");
        Arc::downgrade(cell)
    };
    let mut recv = Box::pin(reader.receive_item_unpin());
    let mut settled = Box::pin(ticket.settled());
    let mut waits: Vec<Arc<Seen>> = Vec::new();
    for _ in 0..3 {
        let (seen, waker) = probe(&queues, Weak::clone(&cell));
        let mut cx = Context::from_waker(&waker);
        assert!(recv.as_mut().poll(&mut cx).is_pending());
        assert!(settled.as_mut().poll(&mut cx).is_pending());
        drop(waker);
        if let Some(earlier) = waits.last() {
            assert_eq!(Arc::strong_count(earlier), 1, "the earlier task is let go");
        }
        assert_eq!(Arc::strong_count(&seen), 2, "the waits keep the waker");
        waits.push(seen);
    }
    drop((recv, settled));
    let latest = waits.last().expect("three waited");
    assert_eq!(Arc::strong_count(latest), 2, "the reader keeps the latest");
    assert!(poll_now(reader.receive_item_unpin()).is_pending());
    assert_eq!(Arc::strong_count(latest), 1, "polled again, it lets it go");

    let (seen, waker) = probe(&queues, Weak::clone(&cell));
    let mut cx = Context::from_waker(&waker);
    assert!(pin!(reader.receive_item_unpin()).poll(&mut cx).is_pending());
    drop(waker);
    drop(reader);
    waits.push(seen);
    for seen in waits {
        assert_eq!(Arc::strong_count(&seen), 1, "nothing keeps the waker");
        assert_eq!(seen.wakes.load(Ordering::SeqCst), 0);
        assert_eq!(seen.under_a_lock.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn a_strategy_panic_before_the_last_publication_keeps_the_key_and_only_reports_completed_drops() {
    use DataLocation::{Application, Transport};
    let moved = RecordedDatagram::Moved(3, Application, Transport);
    for during_withdrawal in [false, true] {
        let strategy = Strategy::default();
        let events = Recording::default();
        let queues = shared_with_events(strategy.clone(), events.clone());
        let send = || queues.send(Bytes::from_static(b"abc"), Urgency::default(), Nowhere);
        let first = send().unwrap();
        lock(&queues.state).next_key = Some(DatagramKey::LAST);
        let switch = if during_withdrawal {
            &strategy.withdrawing_panics
        } else {
            &strategy.publishing_panics
        };
        switch.store(true, Ordering::SeqCst);
        let panic = catch_unwind(AssertUnwindSafe(send)).unwrap_err();
        let expected = if during_withdrawal {
            "the strategy panics while withdrawing"
        } else {
            "the strategy panics while publishing"
        };
        assert_eq!(panic.downcast_ref::<&str>(), Some(&expected));
        {
            let state = queues.state.try_lock().unwrap();
            assert_eq!((state.waiting.len(), state.waiting_bytes), (0, 0));
            assert_eq!(state.next_key, Some(DatagramKey::LAST));
            assert!(state.tickets.is_empty() && state.in_flight.is_empty());
            assert_eq!(queues.left.ticket_count(), 0);
        }
        assert_eq!(
            first.state(),
            DatagramState::Withdrawn(DatagramWithdrawCause::DroppedOldest)
        );
        let mut expected = vec![moved];
        if !during_withdrawal {
            expected.push(RecordedDatagram::Dropped(3, DatagramDropped::SendQueueFull));
        }
        assert_eq!(events.taken(), expected);
        switch.store(false, Ordering::SeqCst);
        let last = send().unwrap();
        let state = lock(&queues.state);
        assert!(state.waiting.contains_key(&DatagramKey::LAST));
        assert_eq!(state.next_key, None);
        assert_eq!(state.waiting_bytes, crate::SEND_DATAGRAM_OVERHEAD + 3);
        drop(state);
        assert_eq!(last.state(), DatagramState::Waiting);
        assert_eq!(events.taken(), [moved]);
    }
}

#[test]
fn registration_clones_and_releases_raw_tasks_outside_queue_and_progress_locks() {
    use std::task::{RawWaker, RawWakerVTable};

    struct Watch {
        probe: Probe<StrategyTicket, Strategy, Nowhere>,
        clones: AtomicUsize,
        drops: AtomicUsize,
    }
    fn clone(data: *const ()) -> RawWaker {
        #[allow(unsafe_code)]
        // SAFETY: each live raw waker owns one strong reference. Borrow
        // that reference for the probe and create another for the clone.
        let watch = unsafe { &*data.cast::<Watch>() };
        watch.probe.look();
        watch.clones.fetch_add(1, Ordering::SeqCst);
        #[allow(unsafe_code)]
        // SAFETY: the source waker stays live until this call returns.
        unsafe {
            Arc::increment_strong_count(data.cast::<Watch>())
        };
        RawWaker::new(data, &TABLE)
    }
    fn release(data: *const ()) {
        #[allow(unsafe_code)]
        // SAFETY: consume the reference from into_raw or clone exactly once.
        let watch = unsafe { Arc::from_raw(data.cast::<Watch>()) };
        watch.probe.look();
        watch.drops.fetch_add(1, Ordering::SeqCst);
    }
    static TABLE: RawWakerVTable = RawWakerVTable::new(clone, release, |_| {}, release);
    let queues = shared(Strategy::default());
    let _ticket = queues
        .send(Bytes::from_static(b"wait"), Urgency::default(), Nowhere)
        .unwrap();
    let cell = lock(&queues.state).waiting.values().next().unwrap().clone();
    let watch = Arc::new(Watch {
        probe: Probe {
            queues: Arc::downgrade(&queues),
            datagram: Arc::downgrade(&cell),
            seen: Arc::default(),
        },
        clones: AtomicUsize::new(0),
        drops: AtomicUsize::new(0),
    });
    let raw = RawWaker::new(Arc::into_raw(watch.clone()).cast(), &TABLE);
    #[allow(unsafe_code)]
    // SAFETY: the vtable owns one reference per handle and only accesses
    // thread-safe state. No wake is expected during these cancelled waits.
    let task = unsafe { Waker::from_raw(raw) };
    let mut reader = None;
    assert!(queues.poll_receive(&mut reader, &task).is_pending());
    drop(reader);
    let (progress, panicked) = cell.progress();
    let mut ticket = None;
    for _ in 0..2 {
        assert!(
            progress
                .poll_settled(&mut ticket, &task, panicked)
                .is_pending()
        );
        assert!(
            progress
                .poll_settled_alone(&mut Some(panicked.prepare(&task)), panicked)
                .is_pending()
        );
    }
    drop(ticket);
    progress.stop_polling();
    assert_eq!(watch.clones.load(Ordering::SeqCst), 5);
    assert_eq!(watch.drops.load(Ordering::SeqCst), 5);
    assert_eq!(watch.probe.seen.under_a_lock.load(Ordering::SeqCst), 0);
}
