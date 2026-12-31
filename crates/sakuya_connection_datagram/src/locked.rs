//! Queues of the established layer whose handles are held apart from the
//! connection: one lock over both bounded queues, which the connection and
//! the application's handles share ([`LockedDatagramQueues`]). Taking a
//! writer or a reader borrows the connection once; using it borrows nothing
//! ([`LockedDatagramSendShare`], [`LockedDatagramReader`],
//! [`DatagramTicket`]).
//!
//! - **Receiving.** A datagram received waits until the application reads
//!   it. The queue bounds payload bytes plus record overhead
//!   ([`DatagramQueueBounds`]). When one more comes, the queue
//!   drops the oldest ones or the new one, as it is configured
//!   ([`DatagramOverflow`]), and counts what it dropped
//!   ([`DroppedDatagrams::dropped_datagrams`](super::application::DroppedDatagrams::dropped_datagrams)). Receiving never
//!   waits for the application (RFC 9221 §5). Each payload is copied
//!   into an allocation of its own.
//! - **Sending.** A datagram waits in the send queue, by its key
//!   ([`DatagramKey`]), from when it is sent until it is written into a
//!   packet or withdrawn; the queue's bounds are counted over those
//!   waiting. When one more is sent, the queue refuses it or withdraws the
//!   oldest ones to make room, as it is configured. A datagram whose ticket
//!   was dropped stays in the queue until it is written, so the
//!   strategy's ticket stays with it; writing any datagram releases that
//!   ticket ([`IntentTicketRelease`]). Every intent is published through the
//!   intake the queues keep, on the driver's side too; the publisher they
//!   are lent is left as it is.
//! - **The end of the layer.** What was received is still read; then
//!   every read reports the end, and so does every send. The datagrams
//!   still waiting are withdrawn, and those in flight are lost. What was
//!   received and not read, the count of what was dropped, and the
//!   progress of the datagrams whose tickets name them by their keys are
//!   shared from the start with the part's record outside the connection's
//!   tree ([`LockedDatagramQueuesRemains`]), where the layer's handle and
//!   those tickets read them after the layer is gone.
//! - **Tickets.** A writer's ticket ([`DatagramTicket`]) holds the datagram
//!   itself; a ticket of a selected owner ([`owner`](super::owner)) finds it
//!   by its key, in a table the queues keep until the datagram is given
//!   back. Both read the
//!   strategy's ticket of the intake, which tells when a datagram waits as
//!   too large for now.
//! - **A panic of the driver.** The end is only marked
//!   ([`DatagramQueues::driver_panicked`]): who waits to receive and the tickets of
//!   the datagrams in the send queue are woken; every send then reports the
//!   end at once, every receive once what was received is read, and those
//!   tickets settle as withdrawn as the layer ended; the tickets of the
//!   datagrams in flight are woken too and settle as lost. Nothing is withdrawn
//!   and the strategy's tickets are left alone.
//!
//! Lock order: the queues' lock comes first; what the queues leave, a
//! datagram's progress and its
//! route are taken one at a time. Publishing an
//! intent takes the send strategy's lock under it. The DATAGRAM frame
//! source writes under the queues' lock: it finds the payload by the key,
//! moves the progress to sent under it, and the datagram leaves the send
//! queue at once; an acknowledgment or a loss finds the progress by the key
//! under it too. A ticket uses a weak reference to this same lock to
//! remove its waiting record and refund its charge before waking anyone.
//! Strategy withdrawals and destination callbacks run without the queue
//! lock. Events are queued in commit order and drained outside the lock.
//! Who waits to receive registers under it.
//!
//! Publishing or withdrawing an intent may wake the driver,
//! which takes that lock to write a datagram: whoever does either holds the
//! strategy's wakes
//! ([`HoldWakes`]) until it let the lock go. The connection may still be
//! borrowed then.
//!
//! Who waits to receive or for a datagram to be settled is woken, and its
//! waker dropped, with all of these locks let go: a waker may run its task at
//! once, which may use the queues or a ticket, or drop one. Until then the
//! waiters stay with their datagram. Eviction keeps the removed cells
//! in a local guard which also wakes their waiters on unwind.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    fmt,
    marker::PhantomData,
    task::{Context, Poll, Waker},
};
use sakuya_wire_v1::frame::write::InFlightClass;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::{Mutex, OnceLock};

use bytes::Bytes;
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    send_options::{
        destination::{AnyActiveLinkPath, SendDestination, Unfulfilled},
        urgency::Urgency,
    },
    waker_registration::{WakerRegistration, WakerRegistry},
};
use sakuya_wire_datagram::{DatagramFrame, MaxDatagramFrameSize};
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use super::{
    DatagramDropped, DatagramEvent, DatagramEventSink, DatagramItem, DatagramLayerRemains,
    DatagramOverflow, DatagramQueueBounds, DatagramQueues, DatagramQueuesFacts, DatagramSide,
    ReceiveStep,
    application::{DatagramFrameLimits, SendDatagramError},
    frame_len_with_length, lock, peer_limits,
    remains::SharedRemains,
    send::{
        DatagramCell, DatagramIntent, DatagramKey, DatagramProgress, DatagramSettlement,
        DatagramState, DatagramSummary, DatagramTicket, DatagramWithdrawCause, DriverPanicFlag,
        GONE, WithdrawReport, write_datagram,
    },
};
use sakuya_connection::{
    feedback::InjectSummary,
    send_strategy::{
        HoldWakes, IntentTicketChanges, IntentTicketRelease, IntentTicketState,
        IntentTicketWithdraw, PublishOutcome, SendIntentHandle, SharedPublishTo,
        SharedSendStrategy,
    },
    v1::{
        application_handles::layer_call::LayerLender,
        events::{DataLocation, NoEvents, SharedEvents},
        send_planning::{
            ComponentIntake, ComponentPublishing, HostSendStrategyTypes, IntakeOf, IntakeTicketOf,
            PlacedIntakeHandle, StrategyDestinationOf, StrategyPublisherForTicket,
            StrategyPublisherOf,
        },
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

mod ends;
mod events;
use events::EventsDue;
#[cfg(test)]
pub(crate) mod tests;

pub use ends::{LockedDatagramReader, LockedDatagramSendShare};

/// What [`LockedDatagramQueues`] is configured with
/// (`LockedDatagramQueuesConfig`): the bounds of each queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct LockedDatagramQueuesConfig {
    /// The bounds of the datagrams received.
    pub receive: DatagramQueueBounds,
    /// The bounds of the datagrams waiting to be sent.
    pub send: DatagramQueueBounds,
}

/// The queues of one established layer, under one lock the connection and
/// the application's handles share (`LockedDatagramQueues`).
///
/// `Lc` is this endpoint's reason for closing, `K` the ticket the send
/// strategy's intake gives back for a datagram's intent, `S` the side,
/// which gives what a datagram received is, `H` the handle of the intake
/// every intent of the queues is published through, on the driver's side
/// too, and `E` the handle the events of the
/// datagrams are given through, by default [`NoEvents`]: a datagram the
/// send queue takes and one a read gives the application move between the
/// application and the transport, and each one a queue drops for its bounds
/// is dropped ([`SharedEvents`]); each is given after releasing the queues' lock.
/// A reentrant or concurrent producer leaves its events for the active
/// observer to drain. A stalled observer can queue one event per possible
/// record in both queues plus one, with a minimum of 1024 events. Beyond
/// that, new diagnostic events are omitted without affecting transport.
/// Datagrams are sent with an [`Urgency`], to the send strategy's destination `D`.
pub struct LockedDatagramQueues<Lc, K, S: DatagramSide, H, E = NoEvents, D = AnyActiveLinkPath> {
    end_wakes: Option<sakuya_connection::shared::DeferredWakes>,
    shared: Arc<QueuesShare<Lc, K, S, H, E, D>>,
}

/// With the queues goes the way to a datagram by its key: its ticket reads
/// from then on what the queues left ([`LockedDatagramQueuesRemains`]). A
/// writer or a reader still held keeps the shared state, but not the
/// datagrams of such tickets.
impl<Lc, K, S: DatagramSide, H, E, D> Drop for LockedDatagramQueues<Lc, K, S, H, E, D> {
    fn drop(&mut self) {
        // dropped once the lock is let go
        let tickets = core::mem::take(&mut lock(&self.shared.state).tickets);
        drop(tickets);
    }
}

/// A datagram to send, as the send queue holds it.
type SendCell<K, D> = DatagramCell<K, D, Urgency>;

/// Datagrams that left the send queue (`WakesIfMoved`): dropping it wakes who
/// waits for each that moved, also while a panic unwinds. Dropped once the
/// queues' lock is let go.
struct WakesIfMoved<'a, K, D>(
    Vec<Arc<SendCell<K, D>>>,
    Option<&'a sakuya_connection::shared::DeferredWakes>,
);

impl<K, D> Drop for WakesIfMoved<'_, K, D> {
    fn drop(&mut self) {
        for cell in self.0.drain(..) {
            cell.take_moved_waiters().deliver(self.1);
        }
    }
}

/// What the queues and their handles share.
struct QueuesShare<Lc, K, S: DatagramSide, H, E, D> {
    config: LockedDatagramQueuesConfig,
    /// The side, which makes what the application reads of a datagram
    /// received.
    side: PhantomData<fn() -> S>,
    /// How the layer ended, once the driver panicked: only marked, with
    /// the queues left as the panic left them. Every send looks at it first,
    /// and every receive once nothing is left to read, under the queues'
    /// lock.
    panic_end: OnceLock<LayerEnd<Lc>>,
    /// Whether the driver panicked, as the cells of the datagrams sent
    /// read it.
    panicked: Arc<DriverPanicFlag>,
    /// Set under the state lock. Keeping the cause here lets a ticket
    /// refer weakly to the queue without depending on the close cause.
    end: OnceLock<LayerEnd<Lc>>,
    state: Arc<Mutex<QueuesState<K, D>>>,
    /// Who waits for a datagram received: registered under the queues' lock,
    /// woken without it.
    receivers: WakerRegistry,
    /// The datagrams received that the application has not read, how many were
    /// dropped, and the progress of each datagram whose ticket names it by its
    /// key.
    left: SharedRemains<Arc<DatagramProgress>>,
    /// The handle the events of the datagrams are given through.
    events: DatagramEventSink<E>,
    /// The handle of the send strategy's intake the datagrams' intents are
    /// published through.
    intake: H,
}

pub(crate) struct QueuesState<K, D, P = Urgency> {
    events: EventsDue,
    /// The largest payload the peer takes; `None` when it takes no
    /// DATAGRAM frames.
    peer_limit: Option<usize>,
    /// The peer's `max_datagram_frame_size`, counted as a frame length.
    peer_frame_limit: usize,
    /// The datagrams waiting to be sent, by their keys: the first is the
    /// oldest. Withdrawal and writing each remove a record immediately.
    waiting: BTreeMap<DatagramKey, Arc<DatagramCell<K, D, P>>>,
    waiting_bytes: usize,
    /// The datagrams written into a packet whose fate is not known yet, or
    /// declared lost, so that a late acknowledgment may come, while their
    /// tickets are held: what an acknowledgment or a loss finds, and what a
    /// panic of the driver wakes the tickets of. Those settled or let go
    /// leave it each time the send queue is resolved.
    in_flight: BTreeMap<DatagramKey, Weak<DatagramCell<K, D, P>>>,
    /// The key the next datagram gets.
    next_key: Option<DatagramKey>,
    /// The datagrams whose tickets name them by their keys, until they are
    /// given back.
    tickets: BTreeMap<DatagramKey, Arc<DatagramCell<K, D, P>>>,
}

impl<K, D, P> QueuesState<K, D, P> {
    /// The caller holds another share until after releasing the state lock.
    pub(crate) fn remove_waiting(&mut self, key: DatagramKey) {
        if let Some(cell) = self.waiting.remove(&key) {
            self.waiting_bytes -= cell.len() + super::SEND_DATAGRAM_OVERHEAD;
        }
    }
}

impl<K, D> QueuesState<K, D> {
    fn give_back(
        &mut self,
        left: &SharedRemains<Arc<DatagramProgress>>,
        key: DatagramKey,
    ) -> Option<Arc<SendCell<K, D>>> {
        self.in_flight.remove(&key);
        left.take_ticket(key);
        self.tickets.remove(&key)
    }
}

/// Until a send returns its key, a panic in an event or wake must release
/// the ticket just as a caller dropping it would. Publication still stands.
struct PendingTicket<'a, K, D> {
    state: &'a Mutex<QueuesState<K, D>>,
    left: &'a SharedRemains<Arc<DatagramProgress>>,
    key: Option<DatagramKey>,
}

impl<K, D> Drop for PendingTicket<'_, K, D> {
    fn drop(&mut self) {
        if let Some(key) = self.key {
            let cell = lock(self.state).give_back(self.left, key);
            drop(cell);
        }
    }
}

/// What the queues of one layer leave once it ended
/// (`LockedDatagramQueuesRemains`), shared with them from the start: the
/// datagrams received that the application has not read, with the side's
/// metadata `M`, how many were dropped because the receive queue was full, and the
/// progress of each datagram whose ticket names it by its key.
pub struct LockedDatagramQueuesRemains<M> {
    left: SharedRemains<Arc<DatagramProgress>>,
    /// Makes the metadata of a datagram received
    /// ([`DatagramSide::metadata`]).
    metadata: fn(EncryptionLevel) -> M,
}

impl<M> fmt::Debug for LockedDatagramQueuesRemains<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedDatagramQueuesRemains")
            .field("received", &self.left.unread())
            .field("dropped", &self.left.dropped())
            .finish_non_exhaustive()
    }
}

/// The progress of each held datagram is read as its ticket reads it once the
/// layer ended.
impl<M> DatagramLayerRemains for LockedDatagramQueuesRemains<M> {
    type Metadata = M;

    fn pop_received(&mut self) -> Option<DatagramItem<M>> {
        self.left.pop_received(self.metadata)
    }

    fn dropped(&self) -> u64 {
        self.left.dropped()
    }

    fn ticket_state(&self, key: DatagramKey) -> Option<DatagramState> {
        let progress = self.left.ticket(key)?;
        Some(
            progress
                .state_after_end()
                .unwrap_or(DatagramState::Withdrawn(DatagramWithdrawCause::LayerEnded)),
        )
    }

    fn ticket_settlement(&self, key: DatagramKey) -> Option<DatagramSettlement> {
        self.ticket_state(key)
            .map(super::send::settlement_after_end)
    }

    fn take_ticket(&mut self, key: DatagramKey) -> Option<WithdrawReport> {
        self.left
            .take_ticket(key)
            .map(|progress| progress.withdraw_report())
    }
}

impl<Lc, K, S: DatagramSide, H, E, D> fmt::Debug for LockedDatagramQueues<Lc, K, S, H, E, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedDatagramQueues")
            .field("config", &self.shared.config)
            .finish_non_exhaustive()
    }
}

impl<Lc, K, S, H, E, D> QueuesShare<Lc, K, S, H, E, D>
where
    K: IntentTicketWithdraw,
    S: DatagramSide,
    D: SendDestination<Current = D>,
    H: SendIntentHandle<DatagramIntent<Urgency>, D, Outcome = K> + HoldWakes,
    E: SharedEvents,
{
    /// A datagram of `level` and `frame` arrived: kept, or dropped as the
    /// receive queue's bounds say. Once the layer ended, it is not taken.
    fn receive(&self, level: EncryptionLevel, frame: DatagramFrame<&[u8]>) {
        let bounds = self.config.receive;
        let data = frame.into_data();
        let mut state = lock(&self.state);
        if self.panic_end.get().is_some() || self.end.get().is_some() {
            return;
        }
        let kept = loop {
            let step = self.left.receive(&bounds, level, data);
            let length = match step {
                ReceiveStep::Kept => break true,
                ReceiveStep::DroppedOldest(oldest) => oldest,
                ReceiveStep::DroppedNew => data.len(),
            };
            state.events.push::<E>(DatagramEvent::Dropped {
                length,
                dropped: DatagramDropped::ReceiveQueueFull,
            });
            if matches!(step, ReceiveStep::DroppedNew) {
                break false;
            }
        };
        drop(state);
        // A synchronous reader must see the drops before it reports a
        // move. A panicking observer must not strand a waiting reader.
        struct WakeReaders<'a>(&'a WakerRegistry);
        impl Drop for WakeReaders<'_> {
            fn drop(&mut self) {
                self.0.wake_all();
            }
        }
        let _wake = kept.then(|| WakeReaders(&self.receivers));
        self.drain_events();
    }

    /// The next datagram received, or the layer's end once none is left;
    /// `Pending` with `waker` kept in `registration`, which is empty before.
    fn poll_receive(
        &self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
    ) -> Poll<Result<DatagramItem<S::Metadata>, LayerEndedError<Lc>>> {
        debug_assert!(
            registration.is_none(),
            "an earlier wait is dropped once nothing is locked"
        );
        let mut task = Some(self.panicked.prepare(waker));
        let mut state = lock(&self.state);
        if let Some(datagram) = self.left.pop_received(S::metadata) {
            state.events.push::<E>(DatagramEvent::DataMoved {
                length: datagram.value.len(),
                from: DataLocation::Transport,
                to: DataLocation::Application,
            });
            drop(state);
            self.drain_events();
            return Poll::Ready(Ok(datagram));
        }
        match self.panic_end.get().or(self.end.get()) {
            Some(end) => Poll::Ready(Err(LayerEndedError::new(end.clone()))),
            None => {
                *registration = self.receivers.register_prepared(&mut task);
                Poll::Pending
            }
        }
    }

    /// The layer ended as `end`: the waiting datagrams are withdrawn, those
    /// in flight are lost, as nothing settles them after, and who waits for
    /// one received hears of it.
    #[cfg(test)]
    fn end(&self, end: LayerEnd<Lc>) {
        self.end_with_wakes(end, None);
    }

    fn end_with_wakes(
        &self,
        end: LayerEnd<Lc>,
        wakes: Option<&sakuya_connection::shared::DeferredWakes>,
    ) {
        let _hold = self.intake.hold_wakes();
        let mut moved = WakesIfMoved(Vec::new(), wakes);
        let waiting = {
            let mut state = lock(&self.state);
            if self.end.set(end).is_err() {
                return;
            }
            let waiting = core::mem::take(&mut state.waiting);
            state.waiting_bytes = 0;
            for cell in waiting.values() {
                cell.mark_withdrawn(DatagramWithdrawCause::LayerEnded);
                moved.0.push(Arc::clone(cell));
            }
            for cell in core::mem::take(&mut state.in_flight)
                .into_values()
                .filter_map(|weak| weak.upgrade())
            {
                cell.settle(false);
                moved.0.push(cell);
            }
            waiting
        };
        // One panicking policy must not strand the remaining withdrawals.
        let mut failure = None;
        for cell in waiting.into_values() {
            if let Err(panic) = catch_unwind(AssertUnwindSafe(|| cell.withdraw_from_strategy())) {
                failure.get_or_insert(panic);
            }
        }
        if let Some(wakes) = wakes {
            self.receivers.wake_all_with(|task| wakes.wake(task));
        } else {
            self.receivers.wake_all();
        }
        drop(moved);
        if let Some(panic) = failure {
            resume_unwind(panic);
        }
    }

    /// Take `payload` into the send queue, publishing its intent through
    /// the intake, with `parameters`, to `destination`; its ticket holds the
    /// datagram itself.
    fn send(
        &self,
        payload: Bytes,
        parameters: Urgency,
        destination: D,
    ) -> Result<DatagramTicket<K, D, Urgency>, SendDatagramError<Lc>> {
        self.send_cell(payload, parameters, destination, |_, _| {})
            .map(DatagramTicket::new)
    }

    /// Take `payload` into the send queue as [`send`](Self::send) does,
    /// and keep it in the table of the tickets that name it by its key: its
    /// key.
    fn send_held(
        &self,
        payload: Bytes,
        parameters: Urgency,
        destination: D,
    ) -> Result<DatagramKey, SendDatagramError<Lc>> {
        let mut pending = PendingTicket {
            state: &self.state,
            left: &self.left,
            key: None,
        };
        let cell = self.send_cell(payload, parameters, destination, |state, cell| {
            pending.key = Some(cell.key());
            self.left
                .keep_ticket(cell.key(), Arc::clone(cell.progress().0));
            state.tickets.insert(cell.key(), Arc::clone(cell));
        })?;
        pending.key = None;
        Ok(cell.key())
    }

    /// Take `payload` into the send queue, publishing its intent through the
    /// intake, with `parameters`, to `destination`: the datagram's cell, with
    /// the next key of the queues.
    fn send_cell(
        &self,
        payload: Bytes,
        parameters: Urgency,
        destination: D,
        taken: impl FnOnce(&mut QueuesState<K, D>, &Arc<SendCell<K, D>>),
    ) -> Result<Arc<SendCell<K, D>>, SendDatagramError<Lc>> {
        let _hold = self.intake.hold_wakes();
        // the application's code, which may use the queues
        let current = destination.current();
        let len = payload.len();
        let bounds = self.config.send;
        // Each unlocked withdrawal can change both the available budget
        // and the next key. Check the entire admission again on return.
        let result = catch_unwind(AssertUnwindSafe(|| {
            loop {
                let mut state = lock(&self.state);
                if let Some(end) = self.panic_end.get().or(self.end.get()) {
                    return Err(LayerEndedError::new(end.clone()).into());
                }
                let Some(limit) = state.peer_limit else {
                    return Err(SendDatagramError::NotSupportedByPeer);
                };
                if frame_len_with_length(len) > state.peer_frame_limit {
                    return Err(SendDatagramError::TooLarge { limit });
                }
                let key = state.next_key.ok_or(SendDatagramError::QueueFull)?;
                let charge = bounds
                    .charge(len, super::SEND_DATAGRAM_OVERHEAD)
                    .ok_or(SendDatagramError::QueueFull)?;
                if !bounds.fits(state.waiting_bytes, charge) {
                    if bounds.overflow == DatagramOverflow::RejectNew {
                        return Err(SendDatagramError::QueueFull);
                    }
                    // A single record fits, so there must be an older one.
                    let (_, oldest) = state.waiting.pop_first().expect("charged waiting datagram");
                    state.waiting_bytes -= oldest.len() + super::SEND_DATAGRAM_OVERHEAD;
                    oldest.mark_withdrawn(DatagramWithdrawCause::DroppedOldest);
                    let position = state.events.reserve::<E>();
                    drop(state);
                    let withdrawn =
                        catch_unwind(AssertUnwindSafe(|| oldest.withdraw_from_strategy()));
                    lock(&self.state).events.finish(
                        position,
                        withdrawn.is_ok().then_some(DatagramEvent::Dropped {
                            length: oldest.len(),
                            dropped: DatagramDropped::SendQueueFull,
                        }),
                    );
                    oldest.wake_if_moved();
                    if let Err(panic) = withdrawn {
                        resume_unwind(panic);
                    }
                    continue;
                }
                let ticket = match catch_unwind(AssertUnwindSafe(|| {
                    self.intake
                        .publish_to(DatagramIntent::new(key, len, parameters), current)
                })) {
                    Ok(ticket) => ticket,
                    Err(panic) => {
                        drop(state);
                        resume_unwind(panic);
                    }
                };
                let cell = DatagramCell::new(
                    key,
                    payload,
                    parameters,
                    ticket,
                    destination,
                    Arc::clone(&self.panicked),
                    Arc::downgrade(&self.state),
                );
                state.next_key = key.next();
                state.waiting_bytes += charge;
                state.waiting.insert(key, Arc::clone(&cell));
                state.in_flight.retain(|_, cell| cell.strong_count() != 0);
                taken(&mut state, &cell);
                state.events.push::<E>(DatagramEvent::DataMoved {
                    length: len,
                    from: DataLocation::Application,
                    to: DataLocation::Transport,
                });
                return Ok(cell);
            }
        }));
        self.drain_events();
        result.unwrap_or_else(|panic| resume_unwind(panic))
    }

    /// Write the datagram of `key`, if it waits and its frame fits: it
    /// leaves the send queue for the datagrams in flight. The strategy's
    /// ticket is released then: dropped, it would withdraw the intent, which
    /// wakes the planners for a change that is none.
    fn supply<W, Q, Idx>(
        &self,
        key: DatagramKey,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        K: IntentTicketRelease,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DatagramSummary, Idx>,
        Q: PacketPosition,
    {
        let mut state = lock(&self.state);
        let Some(cell) = state.waiting.get(&key).cloned() else {
            return Supplied::Open(packet);
        };
        let (supplied, written) = write_datagram(
            cell.payload().clone(),
            packet,
            DatagramSummary { key },
            || cell.start_writing(),
        );
        if written || !cell.is_waiting() {
            state.remove_waiting(key);
        }
        if written {
            state.in_flight.insert(key, Arc::downgrade(&cell));
        }
        drop(state);
        cell.wake_if_moved();
        if written {
            cell.release_to_strategy();
        }
        supplied
    }

    /// The packet the datagram of `key` was written into was acknowledged,
    /// or, if `delivered` is false, declared lost.
    fn settle(&self, key: DatagramKey, delivered: bool) {
        let mut state = lock(&self.state);
        let Some(cell) = state.in_flight.get(&key).and_then(Weak::upgrade) else {
            state.in_flight.remove(&key);
            return;
        };
        cell.settle(delivered);
        if !cell.awaits_acknowledgment() {
            state.in_flight.remove(&key);
        }
        drop(state);
        cell.wake_if_moved();
    }

    /// The intent of the datagram of `key` was not fulfilled for `cause`:
    /// its destination falls back at once, through the intake.
    fn unfulfilled(&self, key: DatagramKey, cause: Unfulfilled) {
        let _hold = self.intake.hold_wakes();
        let cell = lock(&self.state).waiting.get(&key).cloned();
        if let Some(cell) = cell {
            cell.resolve_unfulfilled(cause, &self.intake);
        }
    }

    /// The datagram of the held ticket `key`, taken out of the table when
    /// `take` says so.
    fn held_ticket(&self, key: DatagramKey, take: bool) -> Option<Arc<SendCell<K, D>>> {
        let mut state = lock(&self.state);
        if take {
            state.give_back(&self.left, key)
        } else {
            state.tickets.get(&key).cloned()
        }
    }

    /// What the queues leave once the layer ended, which they share from the
    /// start.
    fn remains(&self) -> LockedDatagramQueuesRemains<S::Metadata> {
        LockedDatagramQueuesRemains {
            left: self.left.clone(),
            metadata: S::metadata,
        }
    }

    fn limits(&self) -> Result<Option<DatagramFrameLimits>, LayerEndedError<Lc>> {
        let state = lock(&self.state);
        if let Some(end) = self.panic_end.get().or(self.end.get()) {
            return Err(LayerEndedError::new(end.clone()));
        }
        Ok(state.peer_limit.map(DatagramFrameLimits::from_peer))
    }
}

/// The kind of [`LockedDatagramQueues`].
#[derive(Debug)]
pub struct LockedDatagramQueuesFamily;

impl super::DatagramQueuesFamily for LockedDatagramQueuesFamily {
    type Config = LockedDatagramQueuesConfig;
    type Remains<S: DatagramSide> = LockedDatagramQueuesRemains<S::Metadata>;
    type Queues<Lc, I: HostSendStrategyTypes, S: DatagramSide, E: SharedEvents + Clone + 'static>
        = LockedDatagramQueues<
        Lc,
        <Self as ComponentPublishing<I, DatagramIntent<Urgency>>>::Ticket,
        S,
        <Self as ComponentPublishing<I, DatagramIntent<Urgency>>>::Intake,
        E,
        StrategyDestinationOf<I>,
    >
    where
        Self: ComponentPublishing<I, DatagramIntent<Urgency>>;
}

/// The queues' handles are held apart from the connection, on the
/// application's threads: they publish through an intake of their own, on
/// the driver's side too, and keep the intake's tickets either way. Their
/// kind gives the strategy types whose strategy gives intakes.
impl<I> ComponentPublishing<I, DatagramIntent<Urgency>> for LockedDatagramQueuesFamily
where
    I: HostSendStrategyTypes,
    I::Strategy: SharedSendStrategy<I>,
    IntakeOf<I>: PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>>,
{
    type Ticket = IntakeTicketOf<I, DatagramIntent<Urgency>, StrategyDestinationOf<I>>;
    type Intake = PlacedIntakeHandle<
        IntakeOf<I>,
        DatagramIntent<Urgency>,
        StrategyDestinationOf<I>,
        Self::Ticket,
    >;
}

/// The intake is the core's, with the place of the datagram intents fixed.
impl<I, Idx> ComponentIntake<I, DatagramIntent<Urgency>, Idx> for LockedDatagramQueuesFamily
where
    I: HostSendStrategyTypes,
    I::Strategy: SharedSendStrategy<I>,
    IntakeOf<I>: SharedPublishTo<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Idx>,
{
    fn intake(strategy: &mut I::Strategy) -> Self::Intake {
        PlacedIntakeHandle::new::<Idx>(strategy.intake())
    }
}

/// The queues ignore the publisher they are lent: they publish through the
/// intake they keep, and their tickets, the intake's, tell by themselves
/// whether a datagram waits as too large for now.
impl<Lc, I, K, S, H, E> DatagramQueues<Lc, I>
    for LockedDatagramQueues<Lc, K, S, H, E, StrategyDestinationOf<I>>
where
    I: HostSendStrategyTypes,
    StrategyDestinationOf<I>: SendDestination<Current = StrategyDestinationOf<I>> + Clone,
    K: IntentTicketWithdraw + IntentTicketRelease + IntentTicketState,
    S: DatagramSide,
    H: SendIntentHandle<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = K> + HoldWakes,
    E: SharedEvents,
{
    type Config = LockedDatagramQueuesConfig;
    type Send<A: LayerLender<Set = Self, CloseCause = Lc>> =
        LockedDatagramSendShare<Lc, K, S, H, E, StrategyDestinationOf<I>>;
    type Reader<A: LayerLender<Set = Self, CloseCause = Lc>> =
        LockedDatagramReader<Lc, K, S, H, E, StrategyDestinationOf<I>>;
    type Ticket<A: LayerLender<Set = Self, CloseCause = Lc>> =
        DatagramTicket<K, StrategyDestinationOf<I>, Urgency>;
    type Events = E;
    type Intake = H;
    type Remains = LockedDatagramQueuesRemains<S::Metadata>;
    type Metadata = S::Metadata;

    fn new(
        facts: DatagramQueuesFacts,
        config: LockedDatagramQueuesConfig,
        events: DatagramEventSink<E>,
        intake: H,
    ) -> Self {
        Self {
            end_wakes: None,
            shared: Arc::new(QueuesShare::new(facts, config, events, intake)),
        }
    }

    fn defer_end_wakes(&mut self, wakes: sakuya_connection::shared::DeferredWakes) {
        let share = Arc::get_mut(&mut self.shared).expect("new queues");
        Arc::get_mut(&mut share.panicked)
            .expect("no tickets yet")
            .wakes = Some(wakes.clone());
        self.end_wakes = Some(wakes);
    }

    /// It keeps the queues' shared state, not the entry.
    fn datagram_send<A>(&self, _: &A) -> Self::Send<A>
    where
        A: LayerLender<Set = Self, CloseCause = Lc>,
    {
        LockedDatagramSendShare::new(Arc::clone(&self.shared))
    }

    fn datagram_send_after_end<A>(_: &A, end: LayerEnd<Lc>) -> Self::Send<A>
    where
        A: LayerLender<Set = Self, CloseCause = Lc>,
    {
        LockedDatagramSendShare::ended(end)
    }

    /// It keeps the queues' shared state, not the entry.
    fn datagram_reader<A>(&self, _: &A) -> Self::Reader<A>
    where
        A: LayerLender<Set = Self, CloseCause = Lc>,
    {
        LockedDatagramReader::new(Arc::clone(&self.shared))
    }

    fn datagram_reader_after_end<A>(
        _: &A,
        left: Option<&Self::Remains>,
        end: LayerEnd<Lc>,
    ) -> Self::Reader<A>
    where
        A: LayerLender<Set = Self, CloseCause = Lc>,
    {
        LockedDatagramReader::ended(left.map(|left| left.left.clone()), end)
    }

    fn on_datagram_frame(&mut self, level: EncryptionLevel, frame: DatagramFrame<&[u8]>) {
        self.shared.receive(level, frame);
    }

    /// Under the queues' lock.
    fn peer_transport_parameters_known(&mut self, peer: MaxDatagramFrameSize) {
        let mut state = lock(&self.shared.state);
        if self.shared.panic_end.get().is_none() && self.shared.end.get().is_none() {
            (state.peer_limit, state.peer_frame_limit) = peer_limits(peer);
        }
    }

    /// The intents are withdrawn as their tickets, the intake's, go.
    fn layer_ended<Ij, Kp>(&mut self, _: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>) {
        self.shared.end_with_wakes(end, self.end_wakes.as_ref());
    }

    /// The end is marked in what the queues share with their handles, and
    /// who waits is woken; nothing is withdrawn.
    fn driver_panicked(&mut self, end: LayerEnd<Lc>) {
        self.shared.driver_panicked(end);
    }

    fn remains(&self) -> LockedDatagramQueuesRemains<S::Metadata> {
        self.shared.remains()
    }

    /// Under the queues' lock.
    fn supply_datagram<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        key: DatagramKey,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DatagramSummary, Idx>,
        Q: PacketPosition,
    {
        self.shared.supply::<W, Q, Idx>(key, packet)
    }

    fn on_frame_delivered(&mut self, summary: DatagramSummary) {
        self.shared.settle(summary.key, true);
    }

    fn on_frame_lost(&mut self, summary: DatagramSummary) {
        self.shared.settle(summary.key, false);
    }

    /// Published again through the intake.
    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        key: DatagramKey,
        cause: Unfulfilled,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
    {
        self.shared.unfulfilled(key, cause);
    }

    /// Published through the intake.
    fn send_held<Ij, Kp, Pub>(
        &mut self,
        _: &mut Pub,
        payload: Bytes,
        parameters: &Urgency,
        destination: &StrategyDestinationOf<I>,
    ) -> Result<DatagramKey, SendDatagramError<Lc>>
    where
        StrategyPublisherOf<I>:
            PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>,
        Pub: StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
    {
        self.shared
            .send_held(payload, *parameters, destination.clone())
    }

    fn poll_receive(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
    ) -> Poll<Result<DatagramItem<S::Metadata>, LayerEndedError<Lc>>> {
        self.shared.poll_receive(registration, waker)
    }

    fn limits(&self) -> Result<Option<DatagramFrameLimits>, LayerEndedError<Lc>> {
        self.shared.limits()
    }

    fn dropped_datagrams(&self) -> u64 {
        self.shared.left.dropped()
    }

    /// The intake's ticket tells whether it waits as too large; the
    /// publisher is not asked.
    fn ticket_state<Kp, Pub>(&self, _: &Pub, key: DatagramKey) -> DatagramState
    where
        StrategyPublisherOf<I>:
            PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>,
        Pub: PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>
            + IntentTicketChanges<Kp>,
    {
        let gone = || DatagramState::Withdrawn(GONE);
        match self.shared.held_ticket(key, false) {
            // invariant: only a holder withdraws for itself, and it gives
            // the datagram back as it does
            Some(cell) => cell.state().unwrap_or_else(gone),
            None => gone(),
        }
    }

    fn poll_ticket_settled(
        &mut self,
        key: DatagramKey,
        cx: &mut Context<'_>,
    ) -> Poll<DatagramSettlement> {
        let mut task = Some(self.shared.panicked.prepare(cx.waker()));
        match self.shared.held_ticket(key, false) {
            Some(cell) => {
                let (progress, panicked) = cell.progress();
                progress.poll_settled_alone(&mut task, panicked)
            }
            None => Poll::Ready(DatagramSettlement::Withdrawn(GONE)),
        }
    }

    fn withdraw_held<Ij, Kp, Pub>(&mut self, _: &mut Pub, key: DatagramKey) -> WithdrawReport
    where
        StrategyPublisherOf<I>:
            PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>,
        Pub: StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
    {
        match self.shared.held_ticket(key, true) {
            Some(cell) => cell.withdraw_for_holder(),
            None => WithdrawReport::Withdrawn,
        }
    }

    fn release_held(&mut self, key: DatagramKey) {
        if let Some(cell) = self.shared.held_ticket(key, true) {
            cell.progress().0.stop_polling();
        }
    }
}

impl<Lc, K, S: DatagramSide, H, E, D> QueuesShare<Lc, K, S, H, E, D> {
    fn new(
        facts: DatagramQueuesFacts,
        config: LockedDatagramQueuesConfig,
        events: DatagramEventSink<E>,
        intake: H,
    ) -> Self {
        let (peer_limit, peer_frame_limit) = peer_limits(facts.peer);
        Self {
            left: SharedRemains::new(config.receive.bytes),
            config,
            side: PhantomData,
            panic_end: OnceLock::new(),
            panicked: Arc::default(),
            end: OnceLock::new(),
            state: Arc::new(Mutex::new(QueuesState {
                events: EventsDue::new(&config),
                peer_limit,
                peer_frame_limit,
                waiting: BTreeMap::new(),
                waiting_bytes: 0,
                in_flight: BTreeMap::new(),
                next_key: Some(DatagramKey::FIRST),
                tickets: BTreeMap::new(),
            })),
            receivers: WakerRegistry::default(),
            events,
            intake,
        }
    }

    /// The driver panicked: mark the end in what the queues share with
    /// their handles and wake who waits to receive and who waits for a
    /// datagram in the send queue, or one in flight, to settle; nothing is
    /// withdrawn.
    fn driver_panicked(&self, end: LayerEnd<Lc>) {
        let waiting: Vec<_> = {
            let state = lock(&self.state);
            let end = self.end.get().cloned().unwrap_or(end);
            if self.panic_end.set(end).is_err() {
                return;
            }
            self.panicked.set();
            let in_flight = state.in_flight.values().filter_map(Weak::upgrade);
            state.waiting.values().cloned().chain(in_flight).collect()
        };
        self.receivers.wake_all();
        for cell in waiting {
            cell.wake_settled_waiters();
        }
    }
}
