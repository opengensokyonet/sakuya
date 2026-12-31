//! The events of a stream's part, from the change they tell of until they are
//! given ([`EventsDue`]), and the handle they are given through
//! ([`StreamEvents`]).
//!
//! The receiver of the events is the host's and may panic. So a change of a
//! part only records its events, in the part, and they are given once nothing
//! is left to be done that a panic would skip: what was lent is back, the
//! intents are published, a stream that is done is reclaimed. A receiver that
//! panicked is not called again: a handle or a view dropped as that panic
//! unwinds changes its part too, and a second panic would abort the process.
//!
//! The events stay in the part while its lock is let go, and whoever gives
//! those of a later change gives them first: they come in the order of the
//! changes.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use sakuya_wire_v1::stream_id::StreamId;

use super::{OnPanic, PartState};
use crate::v1::events::{EventInitiator, SharedEvents, StreamDataMoved, StreamStateChange};
use crate::v1::streams::delivery::{Queue, Scope};

use std::{collections::VecDeque, sync::Mutex};

// Fixed-size diagnostic records only. A stalled observer loses new events
// beyond this bound, never the prefix that is waiting for publication.
const BACKLOG: usize = 1024;

#[derive(Debug, Default)]
struct Backlog {
    entries: VecDeque<(StreamId, Queued)>,
    draining: bool,
    // Once the direction ends, every outstanding borrow can be the
    // last one to release the front of this queue, on any thread.
    must_drain: bool,
    // When no entry fits, count the enclosing borrows independently.
    full: Arc<AtomicUsize>,
}

struct Receiver<E> {
    receiver: E,
    panicked: AtomicBool,
}

/// The receiver survives reclamation until its last delivery exits.
pub(in crate::v1::streams) struct StreamEvents<E> {
    receiver: Option<Arc<Receiver<E>>>,
    owned: Option<Arc<Mutex<Backlog>>>,
    pub(in crate::v1::streams) batches: Queue<E>,
    hold: fn(&Queue<E>) -> Option<Scope>,
    schedule: fn(&Queue<E>, Batch<E>),
}

pub(in crate::v1::streams) struct Batch<E> {
    receiver: Arc<Receiver<E>>,
    queue: Arc<Mutex<Backlog>>,
    pub(in crate::v1::streams) barrier: Option<Deferred>,
    pub(in crate::v1::streams) full: bool,
    pub(in crate::v1::streams) must_drain: bool,
}

/// Dropped after releasing the direction lock. The first record of each
/// batch stays blocked until the enclosing connection borrow ends too.
pub struct Delivery<E> {
    batch: Option<Batch<E>>,
    batches: Queue<E>,
    schedule: fn(&Queue<E>, Batch<E>),
}
impl<E> Drop for Delivery<E> {
    fn drop(&mut self) {
        if let Some(batch) = self.batch.take() {
            (self.schedule)(&self.batches, batch);
        }
    }
}
impl<E> StreamEvents<E> {
    pub(in crate::v1::streams) fn scope(&self) -> Option<Scope> {
        (self.hold)(&self.batches)
    }
}
impl<E: SharedEvents> StreamEvents<E> {
    pub(in crate::v1::streams) fn new(receiver: E) -> Self
    where
        E: 'static,
    {
        Self {
            receiver: E::ENABLED.then(|| {
                Arc::new(Receiver {
                    receiver,
                    panicked: AtomicBool::new(false),
                })
            }),
            owned: E::ENABLED.then(Default::default),
            batches: Queue::new(),
            hold: Queue::scope,
            schedule: |batches, batch| batches.schedule(Arc::as_ptr(&batch.queue) as usize, batch),
        }
    }

    /// Owned operations may move the events out of the part before giving
    /// them. One delivery queue spans those moves, including reclamation.
    pub(in crate::v1::streams) fn give(&self, id: StreamId, due: &mut EventsDue) {
        if E::ENABLED && !due.pending.is_empty() {
            due.delivery = self.owned.clone();
            drop(self.queue(id, due, usize::MAX));
        }
    }
    pub(in crate::v1::streams) fn give_at_layer_end(&self, id: StreamId, due: &mut EventsDue) {
        if !E::ENABLED || due.pending.is_empty() {
            return;
        }
        due.delivery = self.owned.clone();
        drop(self.enqueue(id, due, due.position()));
    }

    // A layer may disappear during the fill. Keep a drain handle independent
    // of the layer, including for a writer whose lender now refuses entry.
    pub(in crate::v1::streams) fn required_drain(&self) -> Option<Delivery<E>> {
        self.drain(self.owned.clone()?)
    }

    /// The last publication may already be waiting in an outer borrow.
    /// A live exchange can also delay the last transfer until after layer end.
    pub(in crate::v1::streams) fn finish_part(&self, due: &mut EventsDue) -> Option<Delivery<E>> {
        let queue = due.delivery.get_or_insert_default();
        queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .must_drain = true;
        self.drain(queue.clone())
    }

    fn drain(&self, queue: Arc<Mutex<Backlog>>) -> Option<Delivery<E>> {
        Some(Delivery {
            batches: self.batches.clone(),
            schedule: self.schedule,
            batch: Some(Batch {
                receiver: self.receiver.clone()?,
                queue,
                barrier: None,
                full: false,
                must_drain: true,
            }),
        })
    }

    /// Locked parts each keep their own queue. Transfer only the contiguous
    /// ready prefix under the direction lock. No receiver code runs here.
    pub(in crate::v1::streams) fn queue(
        &self,
        id: StreamId,
        due: &mut EventsDue,
        limit: usize,
    ) -> Option<Delivery<E>> {
        if !E::ENABLED || due.pending.is_empty() || due.overflow_waits() {
            return None;
        }
        let count = due
            .pending
            .iter()
            .take(limit)
            .take_while(|entry| entry.ready())
            .count();
        self.enqueue(id, due, count)
    }

    fn enqueue(&self, id: StreamId, due: &mut EventsDue, count: usize) -> Option<Delivery<E>> {
        if count == 0 {
            return None;
        }
        let overflow = due.overflow.clone();
        let entries = due.pending.drain(..count);
        let receiver = self.receiver.as_ref()?;
        let queue = due.delivery.get_or_insert_default();
        let mut backlog = queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let available = BACKLOG - backlog.entries.len();
        if receiver.panicked.load(Ordering::Acquire) {
            return None;
        }
        let barrier = if available == 0 {
            Deferred::add(&backlog.full)
        } else {
            Deferred::new()
        };
        let entries = entries.enumerate().map(|(i, mut e)| {
            if i == 0 {
                e.borrow = Some(barrier.0.clone());
                e.overflow = overflow.clone();
            }
            e
        });
        backlog
            .entries
            .extend(entries.take(available).map(|e| (id, e)));
        Some(Delivery {
            batch: Some(Batch {
                receiver: receiver.clone(),
                queue: queue.clone(),
                barrier: Some(barrier),
                full: available == 0,
                must_drain: false,
            }),
            batches: self.batches.clone(),
            schedule: self.schedule,
        })
    }
}

impl<E: SharedEvents> Batch<E> {
    pub(in crate::v1::streams) fn deliver(self, only_if_final: bool) {
        let Self {
            receiver, queue, ..
        } = self;
        let lock = || {
            queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        {
            let mut backlog = lock();
            if backlog.draining || (only_if_final && !backlog.must_drain) {
                return;
            }
            backlog.draining = true;
        }
        let draining = OnPanic::new((), |()| {
            let mut backlog = lock();
            backlog.draining = false;
            backlog.entries.clear();
        });
        loop {
            let (id, entry) = {
                let mut backlog = lock();
                if backlog.full.load(Ordering::Acquire) != 0
                    || !backlog.entries.front().is_some_and(|(_, e)| e.ready())
                {
                    backlog.draining = false;
                    draining.disarm();
                    return;
                }
                backlog.entries.pop_front().expect("ready front")
            };
            if receiver.call(E::enabled) == Some(true) {
                receiver.call(|sink| match entry.event {
                    EventDue::State { change, trigger } => sink.stream_state(id, change, trigger),
                    EventDue::DataMoved(moved) => sink.stream_data_moved(&moved),
                });
            }
        }
    }
}
impl<E: SharedEvents> Receiver<E> {
    /// What `call` gives of the receiver; `None`, and it is not called, once it
    /// panicked. Looked at before each call, as another thread may be in the
    /// receiver meanwhile: a call that passed its check may still proceed.
    fn call<R>(&self, call: impl FnOnce(&E) -> R) -> Option<R> {
        if self.panicked.load(Ordering::Relaxed) {
            return None;
        }
        let calling = OnPanic::new(&self.panicked, |panicked| {
            panicked.store(true, Ordering::Relaxed);
        });
        let result = call(&self.receiver);
        calling.disarm();
        Some(result)
    }
}

/// An event of a part that is not given yet.
#[derive(Debug, Clone, Copy)]
enum EventDue {
    State {
        change: StreamStateChange,
        trigger: EventInitiator,
    },
    DataMoved(StreamDataMoved),
}

/// Only the first event of a write needs to hold the queue back.
#[derive(Debug)]
struct Queued {
    event: EventDue,
    waiting: Option<Arc<AtomicUsize>>,
    borrow: Option<Arc<AtomicUsize>>,
    overflow: Option<Arc<AtomicUsize>>,
}

impl Queued {
    fn ready(&self) -> bool {
        [&self.waiting, &self.borrow, &self.overflow]
            .into_iter()
            .all(|flag| flag.as_ref().is_none_or(|n| n.load(Ordering::Acquire) == 0))
    }
}

/// Kept across retries. Unwinding releases the queue for the next delivery
/// without calling a second host callback during a panic.
pub struct Deferred(Arc<AtomicUsize>);
impl Deferred {
    fn new() -> Self {
        Self(Arc::new(AtomicUsize::new(1)))
    }
    fn add(count: &Arc<AtomicUsize>) -> Self {
        count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .expect("stream event barrier count exhausted");
        Self(count.clone())
    }
}

impl Drop for Deferred {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// The events of a part that are not given yet, in the order of its changes.
/// None is recorded for a handle that records nothing
/// ([`SharedEvents::ENABLED`]).
#[derive(Debug, Default)]
#[must_use = "the events are given only through `StreamEvents::give`"]
pub(in crate::v1::streams) struct EventsDue {
    pending: Vec<Queued>,
    delivery: Option<Arc<Mutex<Backlog>>>,
    // Even a change omitted from a full diagnostic queue must keep later
    // records from overtaking its registration or publication.
    overflow: Option<Arc<AtomicUsize>>,
}

impl EventsDue {
    pub(in crate::v1::streams) const fn new() -> Self {
        Self {
            pending: Vec::new(),
            delivery: None,
            overflow: None,
        }
    }

    pub(in crate::v1::streams) fn position(&self) -> usize {
        self.pending.len()
    }

    /// Under the part's lock, before another operation can give these events.
    pub(in crate::v1::streams) fn defer_since(&mut self, start: usize) -> Option<Deferred> {
        if start == BACKLOG {
            let count = self.overflow.get_or_insert_default();
            return Some(Deferred::add(count));
        }
        let first = self.pending.get_mut(start)?;
        if first.waiting.is_some() {
            return None;
        }
        let waiting = Arc::new(AtomicUsize::new(1));
        first.waiting = Some(waiting.clone());
        Some(Deferred(waiting))
    }

    fn overflow_waits(&self) -> bool {
        self.overflow
            .as_ref()
            .is_some_and(|n| n.load(Ordering::Acquire) != 0)
    }

    fn push(&mut self, event: EventDue) {
        if self.pending.len() == BACKLOG {
            return;
        }
        self.pending.push(Queued {
            event,
            waiting: None,
            borrow: None,
            overflow: None,
        });
    }

    /// Owned takes events out before reclaiming a stream. Keep any
    /// unfinished write on the part, even across another borrow of the set.
    pub(in crate::v1::streams) fn take_ready(&mut self) -> Self {
        if self.overflow_waits() {
            return Self::new();
        }
        match self.pending.iter().position(|entry| !entry.ready()) {
            Some(count) => Self {
                pending: self.pending.drain(..count).collect(),
                ..Self::new()
            },
            None => core::mem::take(self),
        }
    }

    /// Move the events of `later` behind these.
    pub(in crate::v1::streams) fn append(&mut self, later: &mut Self) {
        later.pending.truncate(BACKLOG - self.pending.len());
        self.pending.append(&mut later.pending);
    }

    /// These, and those of `later` behind them, which it is left without.
    pub(in crate::v1::streams) fn followed_by(mut self, later: &mut Self) -> Self {
        if self.pending.is_empty() {
            return core::mem::take(later);
        }
        self.append(later);
        self
    }

    /// Data of the stream moved as `moved` says.
    pub(super) fn data_moved<E: SharedEvents>(
        &mut self,
        _: &StreamEvents<E>,
        moved: StreamDataMoved,
    ) {
        if E::ENABLED {
            self.push(EventDue::DataMoved(moved));
        }
    }

    fn state<E: SharedEvents>(
        &mut self,
        _: &StreamEvents<E>,
        change: StreamStateChange,
        trigger: EventInitiator,
    ) {
        if E::ENABLED {
            self.push(EventDue::State { change, trigger });
        }
    }
}

/// The part `end` was just made, on the action of `trigger`: it leaves idle
/// for the state it starts in.
pub(in crate::v1::streams) fn part_made<E: SharedEvents, X: PartState>(
    events: &StreamEvents<E>,
    end: &mut X,
    trigger: EventInitiator,
) {
    let change = X::change(None, Some(end.state()));
    end.events_due().state(events, change, trigger);
}

/// The state of `end` before a change, read only when `events` can be
/// recorded.
#[inline(always)]
pub(in crate::v1::streams) fn state_before<E: SharedEvents, X: PartState>(
    _: &StreamEvents<E>,
    end: &X,
) -> Option<X::State> {
    E::ENABLED.then(|| end.state())
}

/// After a change of the part `end`, on the action of `trigger`: its state
/// change, if its state differs from `before`, what [`state_before`] read.
#[inline(always)]
pub(in crate::v1::streams) fn state_after<E: SharedEvents, X: PartState>(
    events: &StreamEvents<E>,
    before: Option<X::State>,
    end: &mut X,
    trigger: EventInitiator,
) {
    if let Some(old) = before {
        let new = end.state();
        if new != old {
            let change = X::change(Some(old), Some(new));
            end.events_due().state(events, change, trigger);
        }
    }
}

/// The part `end` was reclaimed, in the state it is in: its last.
pub(in crate::v1::streams) fn part_reclaimed<E: SharedEvents, X: PartState>(
    events: &StreamEvents<E>,
    end: &mut X,
) {
    let change = X::change(Some(end.state()), None);
    end.events_due()
        .state(events, change, EventInitiator::Local);
}

#[cfg(test)]
mod tests {
    //! The receiver panics on one thread while another gives events: it is
    //! called no more, by the other thread either.

    use std::{
        cell::Cell,
        panic::{AssertUnwindSafe, catch_unwind},
        sync::Barrier,
        thread,
    };

    use sakuya_var_int::VarInt;

    use super::*;
    use crate::v1::events::{DataLocation, NoPartEvents};

    /// What a thread does in the receiver.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Doing {
        Panics,
        /// Lets the other thread go on, and waits for it, as it is asked
        /// whether the events are recorded.
        PausesAsked,
        /// As it is given its first event.
        PausesGiven,
    }

    std::thread_local! {
        static DOING: Cell<Doing> = const { Cell::new(Doing::Panics) };
        /// The events this thread gave.
        static GIVEN: Cell<usize> = const { Cell::new(0) };
    }

    struct Paused(Barrier);

    impl Paused {
        /// Reached twice by each thread: as the pause begins and as it ends.
        fn pause(&self) {
            self.0.wait();
            self.0.wait();
        }
    }

    impl SharedEvents for Paused {
        const ENABLED: bool = true;

        fn enabled(&self) -> bool {
            if DOING.get() == Doing::PausesAsked {
                self.pause();
            }
            true
        }

        fn stream_state(&self, _: StreamId, _: StreamStateChange, _: EventInitiator) {}

        fn stream_data_moved(&self, _: &StreamDataMoved) {
            GIVEN.set(GIVEN.get() + 1);
            match DOING.get() {
                Doing::Panics => panic!("the events' receiver panics"),
                Doing::PausesGiven if GIVEN.get() == 1 => self.pause(),
                Doing::PausesAsked | Doing::PausesGiven => {}
            }
        }

        type PartEvents = NoPartEvents;

        fn part_event(&self, event: NoPartEvents) {
            match event {}
        }
    }

    /// The events another thread gives of two that are due, when the receiver
    /// panics here while that thread pauses as `doing` says.
    fn given_past_a_panic(doing: Doing) -> usize {
        let stream_id = StreamId::from(VarInt::ZERO);
        let events = StreamEvents::new(Paused(Barrier::new(2)));
        let give_two = || {
            let moved = StreamDataMoved {
                stream_id,
                offset: 0,
                length: 1,
                from: DataLocation::Application,
                to: DataLocation::Transport,
                additional_info: None,
            };
            let mut due = EventsDue::new();
            due.data_moved(&events, moved);
            due.data_moved(&events, moved);
            drop(events.queue(stream_id, &mut due, usize::MAX));
        };
        thread::scope(|scope| {
            let other = scope.spawn(|| {
                DOING.set(doing);
                give_two();
                GIVEN.get()
            });
            events.receiver.as_ref().unwrap().receiver.0.wait();
            DOING.set(Doing::Panics);
            assert!(catch_unwind(AssertUnwindSafe(give_two)).is_err());
            events.receiver.as_ref().unwrap().receiver.0.wait();
            other.join().expect("the other thread's calls do not panic")
        })
    }

    #[test]
    fn no_event_is_given_past_a_panic_as_the_receiver_is_asked() {
        assert_eq!(given_past_a_panic(Doing::PausesAsked), 0);
    }

    #[test]
    fn no_event_is_given_past_a_panic_in_the_midst_of_several() {
        assert_eq!(given_past_a_panic(Doing::PausesGiven), 1);
    }

    #[test]
    fn an_omitted_event_still_holds_the_ordering_barrier() {
        let mut due = EventsDue::new();
        let moved = StreamDataMoved {
            stream_id: StreamId::from(VarInt::ZERO),
            offset: 0,
            length: 1,
            from: DataLocation::Application,
            to: DataLocation::Transport,
            additional_info: None,
        };
        for _ in 0..BACKLOG {
            due.push(EventDue::DataMoved(moved));
        }
        let start = due.position();
        due.push(EventDue::DataMoved(moved));
        let first = due.defer_since(start);
        let second = due.defer_since(start);
        drop(first);
        assert_eq!(due.take_ready().position(), 0);
        drop(second);
        assert_eq!(due.take_ready().position(), BACKLOG);
    }

    #[test]
    fn a_stalled_drainer_keeps_order_and_bounds_the_backlog() {
        use std::sync::{Mutex, mpsc};
        use std::time::Duration;
        struct Recording {
            started: mpsc::Sender<()>,
            resume: Mutex<mpsc::Receiver<()>>,
            offsets: Mutex<Vec<u64>>,
        }
        impl SharedEvents for Recording {
            const ENABLED: bool = true;
            type PartEvents = NoPartEvents;
            fn part_event(&self, event: NoPartEvents) {
                match event {}
            }
            fn enabled(&self) -> bool {
                true
            }
            fn stream_state(&self, _: StreamId, _: StreamStateChange, _: EventInitiator) {}
            fn stream_data_moved(&self, data: &StreamDataMoved) {
                if data.offset == 0 {
                    self.started.send(()).unwrap();
                    self.resume
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5))
                        .expect("producer blocked by callback");
                }
                self.offsets.lock().unwrap().push(data.offset);
            }
        }
        let (started, waiting) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let events = StreamEvents::new(Recording {
            started,
            resume: Mutex::new(paused),
            offsets: Mutex::new(vec![]),
        });
        let id = StreamId::from(VarInt::ZERO);
        let mut due = EventsDue::new();
        let queue = |due: &mut EventsDue, offset| {
            due.data_moved(
                &events,
                StreamDataMoved {
                    stream_id: id,
                    offset,
                    length: 1,
                    from: DataLocation::Application,
                    to: DataLocation::Transport,
                    additional_info: None,
                },
            );
            events.queue(id, due, 1)
        };
        thread::scope(|scope| {
            let first = queue(&mut due, 0);
            let drainer = scope.spawn(move || drop(first));
            waiting
                .recv_timeout(Duration::from_secs(5))
                .expect("first callback not reached");
            for offset in 1..=BACKLOG + 10 {
                drop(queue(&mut due, offset as u64));
            }
            assert!(
                events
                    .receiver
                    .as_ref()
                    .unwrap()
                    .receiver
                    .offsets
                    .lock()
                    .unwrap()
                    .is_empty()
            );
            let outer = events.scope();
            drop(queue(&mut due, 2000));
            resume.send(()).unwrap();
            drainer.join().unwrap();
            scope.spawn(|| drop(queue(&mut due, 2001))).join().unwrap();
            assert_eq!(
                *events
                    .receiver
                    .as_ref()
                    .unwrap()
                    .receiver
                    .offsets
                    .lock()
                    .unwrap(),
                [0]
            );
            drop(outer);
        });
        assert_eq!(
            *events
                .receiver
                .as_ref()
                .unwrap()
                .receiver
                .offsets
                .lock()
                .unwrap(),
            (0..=BACKLOG as u64).collect::<Vec<_>>()
        );
    }

    #[derive(Default)]
    struct Counting(AtomicUsize, bool);
    impl SharedEvents for Counting {
        const ENABLED: bool = true;
        type PartEvents = NoPartEvents;
        fn part_event(&self, e: NoPartEvents) {
            match e {}
        }
        fn enabled(&self) -> bool {
            assert!(!self.1, "injected");
            true
        }
        fn stream_state(&self, _: StreamId, _: StreamStateChange, _: EventInitiator) {}
        fn stream_data_moved(&self, _: &StreamDataMoved) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn push(due: &mut EventsDue) {
        due.push(EventDue::DataMoved(StreamDataMoved {
            stream_id: StreamId::from(VarInt::ZERO),
            offset: 0,
            length: 1,
            from: DataLocation::Application,
            to: DataLocation::Transport,
            additional_info: None,
        }));
    }
    #[test]
    fn one_borrow_keeps_one_drain_even_when_full() {
        let events = StreamEvents::new(Counting::default());
        let mut due = EventsDue::new();
        let outer = events.scope();
        for _ in 0..(BACKLOG * 8) {
            push(&mut due);
            events.give(StreamId::from(VarInt::ZERO), &mut due);
            assert_eq!(events.batches.pending_drains(), 1);
        }
        let full = events.owned.as_ref().unwrap().lock().unwrap().full.clone();
        assert_eq!(full.load(Ordering::Acquire), 1);
        drop(outer);
        assert_eq!(full.load(Ordering::Acquire), 0);
        assert_eq!(
            events.receiver.unwrap().receiver.0.load(Ordering::Relaxed),
            BACKLOG
        );
    }

    #[test]
    fn full_pending_keeps_outer_borrow_before_concurrent_successor() {
        let events = StreamEvents::new(Counting::default());
        let id = StreamId::from(VarInt::ZERO);
        let mut due = EventsDue::new();
        let total = &events.receiver.as_ref().unwrap().receiver.0;
        for _ in 0..BACKLOG {
            push(&mut due);
        }
        let outer = events.scope();
        let barrier = due.defer_since(due.position());
        push(&mut due);
        assert!(events.queue(id, &mut due, BACKLOG).is_none());
        drop(barrier);
        drop(events.queue(id, &mut due, BACKLOG));
        thread::scope(|scope| {
            scope.spawn(|| {
                push(&mut due);
                drop(events.queue(id, &mut due, 1));
            });
        });
        assert_eq!(total.load(Ordering::Relaxed), 0);
        drop(outer);
        assert_eq!(total.load(Ordering::Relaxed), BACKLOG);
    }
    #[test]
    fn full_queue_recovers_after_unwind_and_another_receiver_panics() {
        let good = StreamEvents::new(Counting::default());
        let mut bad = StreamEvents::new(Counting(AtomicUsize::default(), true));
        bad.batches = good.batches.clone();
        let id = StreamId::from(VarInt::ZERO);
        let mut due = EventsDue::new();
        let total = &good.receiver.as_ref().unwrap().receiver.0;
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                let _outer = good.scope();
                for _ in 0..BACKLOG {
                    push(&mut due);
                }
                good.give(id, &mut due);
                panic!("borrow unwound");
            }))
            .is_err()
        );
        assert_eq!(total.load(Ordering::Relaxed), 0);
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                let _outer = good.scope();
                push(&mut due);
                bad.give(id, &mut due);
                push(&mut due);
                good.give(id, &mut due);
            }))
            .is_err()
        );
        assert_eq!(total.load(Ordering::Relaxed), BACKLOG);
        push(&mut due);
        good.give(id, &mut due);
        assert_eq!(total.load(Ordering::Relaxed), BACKLOG + 1);
    }
}
