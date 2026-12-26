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
use core::sync::atomic::{AtomicBool, Ordering};

use sakuya_wire_v1::stream_id::StreamId;

use super::{OnPanic, PartState};
use crate::v1::events::{EventInitiator, SharedEvents, StreamDataMoved, StreamStateChange};

/// The handle `E` that the events of a set's streams are given through, and
/// whether its receiver panicked: it is not called any more then.
pub(in crate::v1::streams) struct StreamEvents<E> {
    receiver: E,
    panicked: AtomicBool,
}

impl<E: SharedEvents> StreamEvents<E> {
    pub(in crate::v1::streams) fn new(receiver: E) -> Self {
        Self {
            receiver,
            panicked: AtomicBool::new(false),
        }
    }

    /// Whether the events are recorded.
    #[inline(always)]
    pub(in crate::v1::streams) fn recorded(&self) -> bool {
        E::ENABLED && self.call(E::enabled) == Some(true)
    }

    /// Give the ready prefix. A later change may finish before the write
    /// ahead of it has registered its wait.
    #[inline(always)]
    pub(in crate::v1::streams) fn give(&self, id: StreamId, due: &mut EventsDue) {
        if E::ENABLED && !due.0.is_empty() {
            self.give_each(id, due, due.0.len());
        }
    }

    /// The owned layer cannot be borrowed again to finish an exchange.
    /// Its remaining events all describe changes already made.
    pub(in crate::v1::streams) fn give_at_layer_end(&self, id: StreamId, due: &mut EventsDue) {
        for entry in &mut due.0 {
            entry.waiting = None;
        }
        self.give(id, due);
    }

    /// Give only the first event, if ready.
    pub(in crate::v1::streams) fn give_first(&self, id: StreamId, due: &mut EventsDue) {
        if E::ENABLED && !due.0.is_empty() {
            self.give_each(id, due, 1);
        }
    }

    #[inline(never)]
    fn give_each(&self, id: StreamId, due: &mut EventsDue, limit: usize) {
        let count = due.0[..limit]
            .iter()
            .take_while(|entry| entry.ready())
            .count();
        // Draining drops the rest of this prefix on panic, leaving the
        // unfinished writes and everything behind them in place.
        let events = due.0.drain(..count);
        if count != 0 && self.recorded() {
            for entry in events {
                self.call(|receiver| match entry.event {
                    EventDue::State { change, trigger } => {
                        receiver.stream_state(id, change, trigger);
                    }
                    EventDue::DataMoved(moved) => receiver.stream_data_moved(&moved),
                });
            }
        }
    }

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
    waiting: Option<Arc<AtomicBool>>,
}

impl Queued {
    fn ready(&self) -> bool {
        self.waiting
            .as_ref()
            .is_none_or(|waiting| !waiting.load(Ordering::Acquire))
    }
}

/// Kept across retries. Unwinding releases the queue for the next delivery
/// without calling a second host callback during a panic.
pub struct Deferred(Arc<AtomicBool>);

impl Drop for Deferred {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The events of a part that are not given yet, in the order of its changes.
/// None is recorded for a handle that records nothing
/// ([`SharedEvents::ENABLED`]).
#[derive(Debug, Default)]
#[must_use = "the events are given only through `StreamEvents::give`"]
pub(in crate::v1::streams) struct EventsDue(Vec<Queued>);

impl EventsDue {
    pub(in crate::v1::streams) const fn new() -> Self {
        Self(Vec::new())
    }

    pub(in crate::v1::streams) fn position(&self) -> usize {
        self.0.len()
    }

    /// Under the part's lock, before another operation can give these events.
    pub(in crate::v1::streams) fn defer_since(&mut self, start: usize) -> Option<Deferred> {
        let first = self.0.get_mut(start)?;
        if first.waiting.is_some() {
            return None;
        }
        let waiting = Arc::new(AtomicBool::new(true));
        first.waiting = Some(waiting.clone());
        Some(Deferred(waiting))
    }

    fn push(&mut self, event: EventDue) {
        self.0.push(Queued {
            event,
            waiting: None,
        });
    }

    /// Owned takes events out before reclaiming a stream. Keep any
    /// unfinished write on the part, even across another borrow of the set.
    pub(in crate::v1::streams) fn take_ready(&mut self) -> Self {
        match self.0.iter().position(|entry| !entry.ready()) {
            Some(count) => Self(self.0.drain(..count).collect()),
            None => core::mem::take(self),
        }
    }

    /// Move the events of `later` behind these.
    pub(in crate::v1::streams) fn append(&mut self, later: &mut Self) {
        self.0.append(&mut later.0);
    }

    /// These, and those of `later` behind them, which it is left without.
    pub(in crate::v1::streams) fn followed_by(mut self, later: &mut Self) -> Self {
        if self.0.is_empty() {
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
            events.give(stream_id, &mut due);
        };
        thread::scope(|scope| {
            let other = scope.spawn(|| {
                DOING.set(doing);
                give_two();
                GIVEN.get()
            });
            events.receiver.0.wait();
            DOING.set(Doing::Panics);
            assert!(catch_unwind(AssertUnwindSafe(give_two)).is_err());
            events.receiver.0.wait();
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
}
