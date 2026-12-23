//! Queues of the established layer that also give a share of their send
//! queue held apart from the connection: one lock over both bounded queues,
//! which the connection and the application's handles share
//! ([`LockedDatagramQueues`]).
//!
//! - **Receiving.** A datagram received waits until the application reads
//!   it; the queue holds at most so many datagrams and so many bytes of
//!   payload ([`DatagramQueueBounds`]). When one more comes, the queue
//!   drops the oldest ones or the new one, as it is configured
//!   ([`DatagramOverflow`]), and counts what it dropped
//!   ([`DroppedDatagrams::dropped_datagrams`](super::application::DroppedDatagrams::dropped_datagrams)). Receiving never
//!   waits for the application (RFC 9221 §5). The bytes are counted by
//!   payload: a datagram may keep the buffer of its whole packet.
//! - **Sending.** A datagram waits in the send queue, by its key
//!   ([`DatagramKey`]), from when it is sent until it is written into a
//!   packet or withdrawn; the queue's bounds are counted over those
//!   waiting. When one more is sent, the queue refuses it or withdraws the
//!   oldest ones to make room, as it is configured. A datagram whose ticket
//!   was released stays in the queue until it is written, so the
//!   strategy's ticket stays with it. Every intent is published through the
//!   intake the queues keep, on the driver's side too; the publisher they
//!   are lent is left as it is.
//! - **The end of the layer.** What was received is still read; then
//!   every read reports the end, and so does every send. The datagrams
//!   still waiting are withdrawn, and those in flight are lost. What was
//!   received and not read, the count of what was dropped, and the
//!   progress of the datagrams whose tickets are held through the shared
//!   connection are shared from the start with the part's record outside the
//!   connection's tree ([`LockedDatagramQueuesRemains`]), where the layer's
//!   handle and those tickets read them after the layer is gone.
//! - **Tickets.** A ticket held through the shared connection
//!   ([`SharedDatagramTicket`](super::shared::SharedDatagramTicket)) finds
//!   its datagram by its key, in a table the queues keep until the ticket's
//!   credential comes back; one held apart from the connection
//!   ([`DatagramTicket`]) holds the datagram itself. Both read the
//!   strategy's ticket of the intake, which tells when a datagram waits as
//!   too large for now.
//! - **A panic of the driver.** The end is only marked
//!   ([`DatagramQueues::driver_panicked`]): who waits to receive and the tickets of
//!   the datagrams in the send queue are woken; every receive and send then
//!   reports the end at once, also before what was received, and those
//!   tickets settle as withdrawn as the layer ended; the tickets of the
//!   datagrams in flight are woken too and settle as lost. Nothing is withdrawn
//!   and the strategy's tickets are left alone.
//!
//! Lock order: the queues' lock comes first; what the queues leave, a
//! datagram's progress and its
//! route are taken under it, one at a time, and publishing or withdrawing an
//! intent takes the send strategy's lock under it. The DATAGRAM frame
//! source writes under the queues' lock: it finds the payload by the key,
//! moves the progress to sent under it, and the datagram leaves the send
//! queue at once; an acknowledgment or a loss finds the progress by the key
//! under it too. A ticket apart from the connection withdraws through the
//! progress and the route alone, and the queue counts the datagram as gone
//! the next time it looks. The events of the datagrams are given under the
//! queues' lock.
//!
//! Who waits to receive or for a datagram to be settled is woken, and its
//! waker dropped, with all of these locks let go: a waker may run its task at
//! once, which may use the queues or a ticket, or drop one. Until then the
//! waiters of a datagram stay with it, and the datagram in the queues, so that
//! they are still found if the driver panics in between.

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
use std::sync::{Mutex, OnceLock};

use bytes::{Buf, Bytes};
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    send_options::{
        destination::{AnyActiveLinkPath, SendDestination, Unfulfilled},
        urgency::Urgency,
    },
};
use sakuya_wire::parts::In;
use sakuya_wire_datagram::{DatagramFrame, MaxDatagramFrameSize};
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use super::{
    DATAGRAM_AUTH, DatagramChoices, DatagramDropped, DatagramEvent, DatagramEventSink,
    DatagramLayerRemains, DatagramOverflow, DatagramQueueBounds, DatagramQueues,
    DatagramQueuesFacts, DatagramQueuesFamilyOf, DatagramQueuesOf, DatagramSide, Part, ReceiveStep,
    application::{
        DatagramFrameLimits, DatagramSend, DatagramWriter, DetachedDatagrams, SendDatagramError,
    },
    driver::DriverDatagramQueuesOf,
    frame_len_with_length, lock, peer_limits,
    remains::SharedRemains,
    send::{
        DatagramCell, DatagramIntent, DatagramKey, DatagramProgress, DatagramSettlement,
        DatagramState, DatagramSummary, DatagramTicket, DatagramTicketCredential,
        DatagramWithdrawCause, DriverPanicFlag, WithdrawReport, held_datagram_gone, write_datagram,
    },
    shared::DatagramAccess,
};
use nitori_driver::{
    driver::Lend,
    need::Mut,
    nitori_hetero::{List, list, list_pat},
};
use sakuya_connection::{
    connection_driver::ConnectionComposition,
    error::ConnectionErrorsOf,
    feedback::InjectSummary,
    kind,
    part::PartPosition,
    send_strategy::{
        IntentTicketChanges, IntentTicketState, IntentTicketWithdraw, PublishOutcome,
        SendIntentHandle, SharedPublishTo, SharedSendStrategy,
    },
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            connection::{keep_waker, wake_all},
            entry::LayerLoan,
            established_layer::EstablishedLayerHandle,
        },
        events::{DataLocation, NoEvents, SharedEvents},
        send::SendTypes,
        send_planning::{
            ComponentIntake, ComponentPublishing, HostSendStrategyTypes, IntakeOf, IntakeTicketOf,
            PlacedIntakeHandle, PublisherOf, SendDestinationOf, StrategyDestinationOf,
            StrategyPublisherForTicket, StrategyPublisherOf,
        },
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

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
/// is dropped ([`SharedEvents`]); each is given under the queues' lock.
/// Datagrams are sent with an [`Urgency`], to the send strategy's destination `D`.
pub struct LockedDatagramQueues<Lc, K, S: DatagramSide, H, E = NoEvents, D = AnyActiveLinkPath> {
    shared: Arc<QueuesShare<Lc, K, S, H, E, D>>,
}

/// A datagram to send, as the send queue holds it.
type SendCell<K, D> = DatagramCell<K, D, Urgency>;

/// What the queues and their handles share.
struct QueuesShare<Lc, K, S: DatagramSide, H, E, D> {
    config: LockedDatagramQueuesConfig,
    /// The side, which makes what the application reads of a datagram
    /// received.
    side: PhantomData<fn() -> S>,
    /// How the layer ended, once the driver panicked: only marked, with
    /// the queues left as the panic left them. Every receive and send looks
    /// at it first, under the queues' lock.
    panic_end: OnceLock<LayerEnd<Lc>>,
    /// Whether the driver panicked, as the cells of the datagrams sent
    /// read it.
    panicked: Arc<DriverPanicFlag>,
    state: Mutex<QueuesState<Lc, K, D>>,
    /// The datagrams received that the application has not read, how many were
    /// dropped, and the progress of each datagram whose ticket is held through
    /// the shared connection.
    left: SharedRemains<Arc<DatagramProgress>>,
    /// The handle the events of the datagrams are given through.
    events: DatagramEventSink<E>,
    /// The handle of the send strategy's intake the datagrams' intents are
    /// published through.
    intake: H,
}

struct QueuesState<Lc, K, D> {
    /// The largest payload the peer takes; `None` when it takes no
    /// DATAGRAM frames.
    peer_limit: Option<usize>,
    /// The peer's `max_datagram_frame_size`, counted as a frame length.
    peer_frame_limit: usize,
    /// Who waits for a datagram received.
    receivers: Vec<Waker>,
    /// The datagrams waiting to be sent, by their keys: the first is the
    /// oldest. Those withdrawn apart from the queues leave it the next
    /// time the queue looks.
    waiting: BTreeMap<DatagramKey, Arc<SendCell<K, D>>>,
    waiting_bytes: usize,
    /// The datagrams written into a packet whose fate is not known yet, or
    /// declared lost, so that a late acknowledgment may come, while their
    /// tickets are held: what an acknowledgment or a loss finds, and what a
    /// panic of the driver wakes the tickets of. Those settled or let go
    /// leave it each time the send queue is resolved.
    in_flight: BTreeMap<DatagramKey, Weak<SendCell<K, D>>>,
    /// The key the next datagram gets.
    next_key: DatagramKey,
    /// How the layer ended, once it did.
    end: Option<LayerEnd<Lc>>,
    /// The datagrams whose tickets are held through the shared connection,
    /// by their keys, until the tickets' credentials come back.
    tickets: BTreeMap<DatagramKey, Arc<SendCell<K, D>>>,
}

/// What the queues of one layer leave once it ended
/// (`LockedDatagramQueuesRemains`), shared with them from the start: the
/// datagrams received that the application has not read, of the side's type
/// `R`, how many were dropped because the receive queue was full, and the
/// progress of each datagram whose ticket is held through the shared
/// connection.
pub struct LockedDatagramQueuesRemains<R> {
    left: SharedRemains<Arc<DatagramProgress>>,
    /// Makes what the application reads of a datagram received
    /// ([`DatagramSide::received`]).
    read: fn(EncryptionLevel, Bytes) -> R,
}

impl<R> fmt::Debug for LockedDatagramQueuesRemains<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedDatagramQueuesRemains")
            .field("received", &self.left.unread())
            .field("dropped", &self.left.dropped())
            .finish_non_exhaustive()
    }
}

/// The progress of each held datagram is read as its ticket reads it once the
/// layer ended.
impl<R> DatagramLayerRemains for LockedDatagramQueuesRemains<R> {
    type Received = R;

    fn pop_received(&mut self) -> Option<R> {
        self.left.pop_received(self.read)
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
    H: SendIntentHandle<DatagramIntent<Urgency>, D, Outcome = K>,
    E: SharedEvents,
{
    /// A datagram of `level` and `frame` arrived: kept, or dropped as the
    /// receive queue's bounds say.
    fn receive(&self, level: EncryptionLevel, frame: DatagramFrame<&[u8]>) {
        let bounds = self.config.receive;
        let data = frame.into_data();
        let mut state = lock(&self.state);
        if state.end.is_some() {
            return;
        }
        loop {
            match self.left.receive(&bounds, level, data) {
                ReceiveStep::Kept => break,
                ReceiveStep::DroppedOldest(oldest) => {
                    self.dropped(oldest, DatagramDropped::ReceiveQueueFull);
                }
                ReceiveStep::DroppedNew => {
                    self.dropped(data.len(), DatagramDropped::ReceiveQueueFull);
                    return;
                }
            }
        }
        let mut receivers = core::mem::take(&mut state.receivers);
        drop(state);
        wake_all(&mut receivers);
    }

    /// The next datagram received, or the layer's end once none is left.
    fn poll_receive(&self, cx: &mut Context<'_>) -> Poll<Result<S::Received, LayerEndedError<Lc>>> {
        let mut state = lock(&self.state);
        if let Some(end) = self.panic_end.get() {
            return Poll::Ready(Err(LayerEndedError::new(end.clone())));
        }
        if let Some(datagram) = self.left.pop_received(S::received) {
            if let Some(events) = self.events() {
                let len = datagram.remaining();
                events.give(DatagramEvent::DataMoved {
                    length: len,
                    from: DataLocation::Transport,
                    to: DataLocation::Application,
                });
            }
            return Poll::Ready(Ok(datagram));
        }
        match &state.end {
            Some(end) => Poll::Ready(Err(LayerEndedError::new(end.clone()))),
            None => {
                keep_waker(&mut state.receivers, cx.waker());
                Poll::Pending
            }
        }
    }

    /// The layer ended as `end`: the waiting datagrams are withdrawn, those
    /// in flight are lost, as nothing settles them after, and who waits for
    /// one received hears of it.
    fn end(&self, end: LayerEnd<Lc>) {
        // dropped once the lock is let go, as each may be the last to hold
        // its datagram
        let mut lost = Vec::new();
        let mut receivers = {
            let mut state = lock(&self.state);
            if state.end.is_some() {
                return;
            }
            state.end = Some(end);
            for cell in state.waiting.values() {
                cell.withdraw(DatagramWithdrawCause::LayerEnded);
            }
            state.waiting_bytes = 0;
            for cell in state.in_flight.values().filter_map(Weak::upgrade) {
                cell.settle(false);
                lost.push(cell);
            }
            core::mem::take(&mut state.receivers)
        };
        wake_all(&mut receivers);
        // Each leaves the queues only as its waiters are woken: a panic on the
        // way, as one withdrawing from the strategy above, leaves the others
        // to the notification of the driver's panic.
        while let Some(cell) = self.pop_ended() {
            cell.wake_if_moved();
        }
    }

    /// Take the next datagram out of the queues of a layer that ended.
    fn pop_ended(&self) -> Option<Arc<SendCell<K, D>>> {
        let mut state = lock(&self.state);
        if let Some((_, cell)) = state.waiting.pop_first() {
            return Some(cell);
        }
        while let Some((_, cell)) = state.in_flight.pop_first() {
            if let Some(cell) = cell.upgrade() {
                return Some(cell);
            }
        }
        None
    }

    /// Take `payload` into the send queue, publishing its intent through
    /// the intake, with `parameters`, to `destination`; its ticket holds it
    /// apart from the connection.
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
    /// and keep it in the table of the tickets held through the shared
    /// connection: its key.
    fn send_held(
        &self,
        payload: Bytes,
        parameters: Urgency,
        destination: D,
    ) -> Result<DatagramKey, SendDatagramError<Lc>> {
        self.send_cell(payload, parameters, destination, |state, cell| {
            self.left
                .keep_ticket(cell.key(), Arc::clone(cell.progress().0));
            state.tickets.insert(cell.key(), Arc::clone(cell));
        })
        .map(|cell| cell.key())
    }

    /// Take `payload` into the send queue as [`send`](Self::send) does, for
    /// no ticket: the queues alone hold it, as after its ticket was released.
    fn send_and_release(
        &self,
        payload: Bytes,
        parameters: Urgency,
        destination: D,
    ) -> Result<(), SendDatagramError<Lc>> {
        self.send_cell(payload, parameters, destination, |_, _| {})
            .map(drop)
    }

    /// Take `payload` into the send queue, publishing its intent through the
    /// intake, with `parameters`, to `destination`: the datagram's cell, with
    /// the next key of the queues. `taken` is given it under the queues' lock.
    fn send_cell(
        &self,
        payload: Bytes,
        parameters: Urgency,
        destination: D,
        taken: impl FnOnce(&mut QueuesState<Lc, K, D>, &Arc<SendCell<K, D>>),
    ) -> Result<Arc<SendCell<K, D>>, SendDatagramError<Lc>> {
        // dropped once the lock is let go
        let mut let_go = Vec::new();
        let mut guard = lock(&self.state);
        let state = &mut *guard;
        let Some(limit) = state.peer_limit else {
            return Err(SendDatagramError::NotSupportedByPeer);
        };
        let len = payload.len();
        if frame_len_with_length(len) > state.peer_frame_limit {
            return Err(SendDatagramError::TooLarge { limit });
        }
        let bounds = self.config.send;
        if let Some(end) = self.panic_end.get().or(state.end.as_ref()) {
            return Err(LayerEndedError::new(end.clone()).into());
        }
        if len > bounds.bytes {
            // larger than the whole queue: no room can be made for it
            return Err(SendDatagramError::QueueFull);
        }
        Self::resolve_waiting(state, &mut let_go);
        // The oldest that make room stay in the queue until the new one is
        // published, so that who waits on them is still found if the strategy
        // panics.
        let mut dropped = 0;
        let mut waiting_bytes = state.waiting_bytes;
        let mut waiting = state.waiting.values();
        while waiting.len() >= bounds.datagrams.get()
            || waiting_bytes.saturating_add(len) > bounds.bytes
        {
            let oldest = match bounds.overflow {
                DatagramOverflow::DropOldest => waiting.next(),
                DatagramOverflow::RejectNew => None,
            };
            let Some(oldest) = oldest else {
                return Err(SendDatagramError::QueueFull);
            };
            dropped += 1;
            waiting_bytes -= oldest.len();
            self.dropped(oldest.len(), DatagramDropped::SendQueueFull);
            // withdrawn by its holder meanwhile, it leaves the queue all
            // the same
            oldest.withdraw(DatagramWithdrawCause::DroppedOldest);
        }
        let key = state.next_key;
        state.next_key = key.next();
        let ticket = self.intake.publish_to(
            DatagramIntent::new(key, len, parameters),
            destination.current(),
        );
        let cell = DatagramCell::new(
            key,
            payload,
            parameters,
            ticket,
            destination,
            Arc::clone(&self.panicked),
        );
        let_go.extend((0..dropped).filter_map(|_| Some(state.waiting.pop_first()?.1)));
        state.waiting_bytes = waiting_bytes + len;
        state.waiting.insert(key, Arc::clone(&cell));
        taken(state, &cell);
        if let Some(events) = self.events() {
            events.give(DatagramEvent::DataMoved {
                length: len,
                from: DataLocation::Application,
                to: DataLocation::Transport,
            });
        }
        drop(guard);
        for cell in let_go {
            cell.wake_if_moved();
        }
        Ok(cell)
    }

    /// What was withdrawn apart from the queues leaves the send queue of
    /// `state`, and what was settled or let go leaves the datagrams in
    /// flight. A datagram that nothing else holds any more goes to `let_go`,
    /// as who waited on it is dropped with it.
    fn resolve_waiting(state: &mut QueuesState<Lc, K, D>, let_go: &mut Vec<Arc<SendCell<K, D>>>) {
        state.in_flight.retain(|_, cell| {
            let Some(cell) = cell.upgrade() else {
                return false;
            };
            let awaits = cell.awaits_acknowledgment();
            // its ticket may have gone meanwhile
            if let Some(last) = Arc::into_inner(cell) {
                let_go.push(Arc::new(last));
            }
            awaits
        });
        let mut gone = 0;
        state.waiting.retain(|_, cell| {
            let waiting = cell.is_waiting();
            if !waiting {
                gone += cell.len();
                let_go.push(Arc::clone(cell));
            }
            waiting
        });
        state.waiting_bytes -= gone;
    }

    /// Write the datagram of `key`, if it waits and its frame fits: it
    /// leaves the send queue for the datagrams in flight.
    fn supply<W, Q, Idx>(
        &self,
        key: DatagramKey,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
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
            state.waiting.remove(&key);
            state.waiting_bytes -= cell.len();
        }
        if written {
            state.in_flight.insert(key, Arc::downgrade(&cell));
        }
        drop(state);
        cell.wake_if_moved();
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
        let mut state = lock(&self.state);
        let Some(cell) = state.waiting.get(&key).cloned() else {
            return;
        };
        cell.resolve_unfulfilled(cause, &self.intake);
        if !cell.is_waiting() {
            state.waiting.remove(&key);
            state.waiting_bytes -= cell.len();
        }
        drop(state);
        cell.wake_if_moved();
    }

    /// The datagram of the held ticket `key`, taken out of the table when
    /// `take` says so.
    fn held_ticket(&self, key: DatagramKey, take: bool) -> Option<Arc<SendCell<K, D>>> {
        let mut state = lock(&self.state);
        if take {
            self.left.take_ticket(key);
            state.tickets.remove(&key)
        } else {
            state.tickets.get(&key).cloned()
        }
    }

    /// What the queues leave once the layer ended, which they share from the
    /// start.
    fn remains(&self) -> LockedDatagramQueuesRemains<S::Received> {
        LockedDatagramQueuesRemains {
            left: self.left.clone(),
            read: S::received,
        }
    }

    /// The handle for the events of the datagrams, when they are recorded.
    #[inline(always)]
    fn events(&self) -> Option<&DatagramEventSink<E>> {
        self.events.enabled().then_some(&self.events)
    }

    /// A datagram of `length` bytes of payload was dropped as `dropped`
    /// says; under the queues' lock.
    fn dropped(&self, length: usize, dropped: DatagramDropped) {
        if let Some(events) = self.events() {
            events.give(DatagramEvent::Dropped { length, dropped });
        }
    }

    fn limits(&self) -> DatagramFrameLimits {
        let peer = lock(&self.state).peer_limit.unwrap_or(0);
        DatagramFrameLimits {
            guaranteed: peer.min(super::GUARANTEED_PAYLOAD),
            peer,
        }
    }
}

/// The kind of [`LockedDatagramQueues`].
#[derive(Debug)]
pub struct LockedDatagramQueuesFamily;

impl super::DatagramQueuesFamily for LockedDatagramQueuesFamily {
    type Config = LockedDatagramQueuesConfig;
    type Remains<S: DatagramSide> = LockedDatagramQueuesRemains<S::Received>;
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

/// The queues' capabilities can be held apart from the connection, on the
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
    K: IntentTicketWithdraw + IntentTicketState,
    S: DatagramSide,
    H: SendIntentHandle<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = K>,
    E: SharedEvents,
{
    type Config = LockedDatagramQueuesConfig;
    type Handle = LockedDatagramQueuesHandle<Lc, K, S, H, E, StrategyDestinationOf<I>>;
    type Events = E;
    type Intake = H;
    type Remains = LockedDatagramQueuesRemains<S::Received>;
    type Received = S::Received;

    fn new(
        facts: DatagramQueuesFacts,
        config: LockedDatagramQueuesConfig,
        events: DatagramEventSink<E>,
        intake: H,
    ) -> Self {
        let (peer_limit, peer_frame_limit) = peer_limits(facts.peer);
        Self {
            shared: Arc::new(QueuesShare {
                left: SharedRemains::new(config.receive.bytes),
                config,
                side: PhantomData,
                panic_end: OnceLock::new(),
                panicked: Arc::default(),
                state: Mutex::new(QueuesState {
                    peer_limit,
                    peer_frame_limit,
                    receivers: Vec::new(),
                    waiting: BTreeMap::new(),
                    waiting_bytes: 0,
                    in_flight: BTreeMap::new(),
                    next_key: DatagramKey::FIRST,
                    end: None,
                    tickets: BTreeMap::new(),
                }),
                events,
                intake,
            }),
        }
    }

    fn handle(&self) -> LockedDatagramQueuesHandle<Lc, K, S, H, E, StrategyDestinationOf<I>> {
        LockedDatagramQueuesHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    fn on_datagram_frame(&mut self, level: EncryptionLevel, frame: DatagramFrame<&[u8]>) {
        self.shared.receive(level, frame);
    }

    /// Under the queues' lock.
    fn peer_transport_parameters_known(&mut self, peer: MaxDatagramFrameSize) {
        let mut state = lock(&self.shared.state);
        if state.end.is_none() {
            (state.peer_limit, state.peer_frame_limit) = peer_limits(peer);
        }
    }

    /// The intents are withdrawn as their tickets, the intake's, go.
    fn layer_ended<Ij, Kp>(&mut self, _: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>) {
        self.shared.end(end);
    }

    /// The end is marked in what the queues share with their handles, and
    /// who waits is woken; nothing is withdrawn.
    fn driver_panicked(&mut self, end: LayerEnd<Lc>) {
        self.shared.driver_panicked(end);
    }

    fn remains(&self) -> LockedDatagramQueuesRemains<S::Received> {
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

    /// Published through the intake.
    fn send_and_release<Ij, Kp, Pub>(
        &mut self,
        _: &mut Pub,
        payload: Bytes,
        parameters: &Urgency,
        destination: &StrategyDestinationOf<I>,
    ) -> Result<(), SendDatagramError<Lc>>
    where
        StrategyPublisherOf<I>:
            PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>,
        Pub: StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
    {
        self.shared
            .send_and_release(payload, *parameters, destination.clone())
    }

    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<S::Received, LayerEndedError<Lc>>> {
        self.shared.poll_receive(cx)
    }

    fn limits(&self) -> DatagramFrameLimits {
        self.shared.limits()
    }

    fn dropped_datagrams(&self) -> u64 {
        self.shared.left.dropped()
    }

    /// The intake's ticket tells whether it waits as too large; the
    /// publisher is not asked.
    fn ticket_state<Kp, Pub>(&self, _: &Pub, held: &DatagramTicketCredential) -> DatagramState
    where
        StrategyPublisherOf<I>:
            PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>,
        Pub: PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>
            + IntentTicketChanges<Kp>,
    {
        let gone = || DatagramState::Withdrawn(held_datagram_gone(held.key()));
        match self.shared.held_ticket(held.key(), false) {
            // invariant: only a holder withdraws for itself, and it hands
            // its credential back as it does
            Some(cell) => cell.state().unwrap_or_else(gone),
            None => gone(),
        }
    }

    fn poll_ticket_settled(
        &mut self,
        held: &DatagramTicketCredential,
        cx: &mut Context<'_>,
    ) -> Poll<DatagramSettlement> {
        match self.shared.held_ticket(held.key(), false) {
            Some(cell) => {
                let (progress, panicked) = cell.progress();
                progress.poll_settled(cx, panicked)
            }
            None => Poll::Ready(DatagramSettlement::Withdrawn(held_datagram_gone(
                held.key(),
            ))),
        }
    }

    fn withdraw_held<Ij, Kp, Pub>(
        &mut self,
        _: &mut Pub,
        held: &DatagramTicketCredential,
    ) -> WithdrawReport
    where
        StrategyPublisherOf<I>:
            PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>,
        Pub: StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
    {
        match self.shared.held_ticket(held.key(), true) {
            Some(cell) => cell.withdraw_for_holder(),
            None => {
                held_datagram_gone(held.key());
                WithdrawReport::Withdrawn
            }
        }
    }

    fn release_held(&mut self, held: &DatagramTicketCredential) {
        if self.shared.held_ticket(held.key(), true).is_none() {
            held_datagram_gone(held.key());
        }
    }
}

/// The handle of a [`LockedDatagramQueues`] (`LockedDatagramQueuesHandle`):
/// it shares the queues' state. The capability of the established layer's
/// handle takes it from the queues it is lent. A clone is the same handle.
pub struct LockedDatagramQueuesHandle<
    Lc,
    K,
    S: DatagramSide,
    H,
    E = NoEvents,
    D = AnyActiveLinkPath,
> {
    shared: Arc<QueuesShare<Lc, K, S, H, E, D>>,
}

impl<Lc, K, S: DatagramSide, H, E, D> Clone for LockedDatagramQueuesHandle<Lc, K, S, H, E, D> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<Lc, K, S: DatagramSide, H, E, D> QueuesShare<Lc, K, S, H, E, D> {
    /// The driver panicked: mark the end in what the queues share with
    /// their handles and wake who waits to receive and who waits for a
    /// datagram in the send queue, or one in flight, to settle; nothing is
    /// withdrawn.
    fn driver_panicked(&self, end: LayerEnd<Lc>) {
        let shared = self;
        let (mut receivers, waiting) = {
            let mut state = lock(&shared.state);
            let end = state.end.clone().unwrap_or(end);
            if shared.panic_end.set(end).is_err() {
                return;
            }
            shared.panicked.set();
            let receivers = core::mem::take(&mut state.receivers);
            let in_flight = state.in_flight.values().filter_map(Weak::upgrade);
            let waiting: Vec<_> = state.waiting.values().cloned().chain(in_flight).collect();
            (receivers, waiting)
        };
        wake_all(&mut receivers);
        for cell in waiting {
            cell.wake_settled_waiters();
        }
    }
}

impl<Lc, K, S: DatagramSide, H, E, D> fmt::Debug for LockedDatagramQueuesHandle<Lc, K, S, H, E, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedDatagramQueuesHandle")
            .finish_non_exhaustive()
    }
}

impl<Lc, K, S: DatagramSide, H, E, D> LockedDatagramQueuesHandle<Lc, K, S, H, E, D> {
    /// How many datagrams received were dropped because the receive queue
    /// was full; it only grows.
    pub fn dropped_datagrams(&self) -> u64 {
        self.shared.left.dropped()
    }
}

/// What a writer with an independent share of the send queue borrows of
/// the established layer when it is taken: the queues, whose handle has
/// their shared state.
#[doc(hidden)]
pub type DetachedQueuesNeeds<T, L> = List![Mut<DriverDatagramQueuesOf<T, L>>];

type ChoicesOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;

/// The capability of the locked queues with an independent share of the
/// send queue: the writer lends the layer once, when it is taken, and holds
/// the queues' shared state, where the handle of the intake they publish
/// through is, from then on, apart from the connection; one taken once the
/// layer ended reports the end.
/// `I` is as for [`Datagrams`](super::application::Datagrams).
impl<S, Ix, K, D, H, E> DetachedDatagrams<(Ix, In<0>)> for EstablishedLayerHandle<S>
where
    S: SharedConnection<Composition: DatagramAccess>,
    <S::Composition as ConnectionComposition>::Driver: Lend<
            kind::Established<ChoicesOf<S>, ProtocolOf<S>>,
            DetachedQueuesNeeds<ChoicesOf<S>, ProtocolOf<S>>,
        >,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + PartPosition<Part, Index = Ix>
        + 'static,
    Ix: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>: crate::DatagramQueuesFamily<Placement = crate::control::InTree>
        + ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    K: IntentTicketWithdraw + IntentTicketState,
    D: DatagramSide,
    E: SharedEvents,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            Handle = LockedDatagramQueuesHandle<
                CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
                K,
                D,
                H,
                E,
                SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
            >,
        > + 'static,
    SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>:
        SendDestination<Current = SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>> + Clone,
    H: SendIntentHandle<
            DatagramIntent<Urgency>,
            SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
            Outcome = K,
        >,
{
    type SendShare = LockedDatagramSendShare<
        CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
        K,
        D,
        H,
        E,
        SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
    >;

    fn datagram_writer_detached(&self) -> DatagramWriter<Self::SendShare> {
        let queue = self
            .reach()
            .lend_layer_with::<DetachedQueuesNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
                list![DATAGRAM_AUTH],
                (),
                |loan| match loan {
                    LayerLoan::Live(list_pat![queues]) => {
                        SendQueueReach::Queues(queues.queues_mut().handle().shared)
                    }
                    LayerLoan::Ended(ended) => SendQueueReach::Ended(ended.end),
                },
            );
        DatagramWriter::new(LockedDatagramSendShare { queue })
    }
}

/// This side's share of the send queue of a [`LockedDatagramQueues`]
/// (`LockedDatagramSendShare`), whose intents are published through the
/// handle `H` the queues keep; one taken once its layer ended reports the
/// end.
pub struct LockedDatagramSendShare<Lc, K, S: DatagramSide, H, E = NoEvents, D = AnyActiveLinkPath> {
    queue: SendQueueReach<Lc, K, S, H, E, D>,
}

/// What a share of the send queue reaches.
enum SendQueueReach<Lc, K, S: DatagramSide, H, E, D> {
    /// The queues' shared state.
    Queues(Arc<QueuesShare<Lc, K, S, H, E, D>>),
    /// Nothing: the layer had ended when the share was taken.
    Ended(LayerEnd<Lc>),
}

impl<Lc, K, S: DatagramSide, H, E, D> Clone for LockedDatagramSendShare<Lc, K, S, H, E, D> {
    fn clone(&self) -> Self {
        let queue = match &self.queue {
            SendQueueReach::Queues(shared) => SendQueueReach::Queues(Arc::clone(shared)),
            SendQueueReach::Ended(end) => SendQueueReach::Ended(end.clone()),
        };
        Self { queue }
    }
}

impl<Lc, K, S: DatagramSide, H, E, D> fmt::Debug for LockedDatagramSendShare<Lc, K, S, H, E, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedDatagramSendShare")
            .finish_non_exhaustive()
    }
}

/// Datagrams are sent with an urgency, to the send strategy's destination `D`.
impl<Lc, K, S, H, E, D> DatagramSend for LockedDatagramSendShare<Lc, K, S, H, E, D>
where
    K: IntentTicketWithdraw,
    S: DatagramSide,
    E: SharedEvents,
    D: SendDestination<Current = D> + Clone,
    H: SendIntentHandle<DatagramIntent<Urgency>, D, Outcome = K>,
{
    type Parameters = Urgency;
    type Destination = D;
    type CloseCause = Lc;
    type Ticket = DatagramTicket<K, D, Urgency>;

    fn send_with(
        &self,
        payload: Bytes,
        parameters: &Urgency,
        destination: &D,
    ) -> Result<Self::Ticket, SendDatagramError<Lc>> {
        match &self.queue {
            SendQueueReach::Queues(shared) => {
                shared.send(payload, *parameters, destination.clone())
            }
            SendQueueReach::Ended(end) => Err(LayerEndedError::new(end.clone()).into()),
        }
    }

    fn send_and_release_with(
        &self,
        payload: Bytes,
        parameters: &Urgency,
        destination: &D,
    ) -> Result<(), SendDatagramError<Lc>> {
        match &self.queue {
            SendQueueReach::Queues(shared) => {
                shared.send_and_release(payload, *parameters, destination.clone())
            }
            SendQueueReach::Ended(end) => Err(LayerEndedError::new(end.clone()).into()),
        }
    }

    /// Nothing fits once the layer ended.
    fn datagram_limits(&self) -> DatagramFrameLimits {
        match &self.queue {
            SendQueueReach::Queues(shared) => shared.limits(),
            SendQueueReach::Ended(_) => DatagramFrameLimits {
                guaranteed: 0,
                peer: 0,
            },
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
