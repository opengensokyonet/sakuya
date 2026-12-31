//! The default queues of the established layer: both bounded queues held
//! directly by the queues, which are lent to whoever acts on them
//! ([`OwnedDatagramQueues`]), and the application's handles, which keep the
//! entry to the layer and borrow the connection for each operation
//! ([`LentDatagramSend`], [`LentDatagramReader`], [`LentDatagramTicket`]).
//!
//! The queues keep what [`LockedDatagramQueues`](super::locked::LockedDatagramQueues)
//! keeps under its lock, who waits for a datagram, the datagrams sent and
//! the end of the layer, as plain values:
//! whoever acts on them has them to themselves, the driver's side with a
//! frame received, a supply, an acknowledgment or a loss, the
//! application's with an operation of a handle. Each of them is lent the
//! send strategy's publisher, publishes every intent through it
//! ([`PlacedPublisher`]), and the queues keep its key tickets
//! ([`PublishedTicketOf`]); whoever lent the publisher hands on what
//! changed there.
//!
//! What is still read once the layer ended is shared with the part's record
//! outside the connection's tree, under a small lock of its own
//! ([`OwnedDatagramQueuesRemains`]): the datagrams received, the count of
//! those dropped, and what the held tickets would read had the layer ended.
//!
//! - **Receiving.** As for the locked queues: a datagram received waits
//!   until the application reads it, within the bounds of the receive
//!   queue ([`DatagramQueueBounds`]), and what the queue drops is counted.
//! - **Sending.** Each datagram sent has one record, by its key
//!   ([`DatagramKey`]): its payload, its parameters and destination, the
//!   strategy's ticket while it waits, where it stands, and whether its
//!   ticket is held. The send queue's bounds are counted over the datagrams
//!   that wait. A record held by a ticket stays until the ticket gives it
//!   back; one not held goes once the datagram is written into a packet or
//!   withdrawn.
//! - **The end of the layer.** What was received is still read; then every
//!   read and send reports the end. The datagrams that wait are withdrawn
//!   as the layer ended, their intents withdrawn through the publisher the
//!   end is lent, and those in flight are lost.
//! - **A panic of the driver.** The end is only marked
//!   ([`DatagramQueues::driver_panicked`]): who waits to receive and who
//!   waits for a ticket to settle is woken; every send then reports the end
//!   at once, every receive once what was received is read, a ticket of a
//!   datagram that waits reads it as
//!   withdrawn as the layer ended, one in flight as lost. Nothing is
//!   withdrawn and the strategy's tickets are left alone.

mod ends;
#[cfg(test)]
mod tests;

pub use ends::{LentDatagramReader, LentDatagramSend, LentDatagramTicket};

use alloc::collections::BTreeMap;
use core::{
    fmt,
    marker::PhantomData,
    task::{Context, Poll, Waker},
};
use sakuya_wire_v1::frame::write::InFlightClass;

use bytes::Bytes;
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    send_options::{
        destination::{AnyActiveLinkPath, DestinationFallback, SendDestination, Unfulfilled},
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
    frame_len_with_length, peer_limits,
    remains::SharedRemains,
    send::{
        DatagramIntent, DatagramKey, DatagramSettlement, DatagramState, DatagramSummary,
        DatagramWithdrawCause, GONE, ProgressState, SettledWakes, WithdrawReport, Withdrawal,
        settlement_after_end, withdraw_report_after_end, write_datagram,
    },
};
use sakuya_connection::{
    feedback::InjectSummary,
    send_strategy::{
        IntentPublisher, IntentTicketChanges, PlacedPublisher, PublishOutcome, PublishTo,
        SendIntent,
    },
    v1::{
        application_handles::layer_call::LayerLender,
        events::{DataLocation, NoEvents, SharedEvents},
        send_planning::{
            ComponentIntake, ComponentPublishing, HostSendStrategyTypes, PublishedTicketOf,
            StrategyDestinationOf, StrategyPublisherForTicket, StrategyPublisherOf,
        },
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

/// What [`OwnedDatagramQueues`] is configured with
/// (`OwnedDatagramQueuesConfig`): the bounds of each queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OwnedDatagramQueuesConfig {
    /// The bounds of the datagrams received.
    pub receive: DatagramQueueBounds,
    /// The bounds of the datagrams waiting to be sent.
    pub send: DatagramQueueBounds,
}

/// The default queues of the established layer: both queues held directly,
/// reached only by borrowing the connection; see the [module
/// documentation](self).
///
/// `Lc` is this endpoint's reason for closing, `K` the ticket of a
/// datagram's intent, which the send strategy's publisher gives, `S` the
/// side, which gives what a datagram received is, and `E` the handle the
/// events of the datagrams are given through, by default [`NoEvents`], as
/// for the locked queues. Datagrams are sent with an [`Urgency`], to the
/// send strategy's destination `D`.
pub struct OwnedDatagramQueues<Lc, K, S: DatagramSide, E = NoEvents, D = AnyActiveLinkPath> {
    end_wakes: Option<sakuya_connection::shared::DeferredWakes>,
    /// The largest payload the peer takes; `None` when it takes no
    /// DATAGRAM frames.
    peer_limit: Option<usize>,
    /// The peer's `max_datagram_frame_size`, counted as a frame length.
    peer_frame_limit: usize,
    config: OwnedDatagramQueuesConfig,
    /// The side, which makes what the application reads of a datagram
    /// received.
    side: PhantomData<fn() -> S>,
    /// The handle the events of the datagrams are given through.
    events: DatagramEventSink<E>,
    /// The datagrams received that the application has not read, how many were
    /// dropped, and what each held ticket reads once the layer ended.
    left: SharedRemains<DatagramState>,
    /// Who waits for a datagram received.
    receivers: WakerRegistry,
    /// One record for each datagram sent that is still kept, by its key.
    datagrams: BTreeMap<DatagramKey, OwnedDatagram<K, D>>,
    /// How many of them wait to be sent, and their total byte charge.
    waiting: usize,
    waiting_bytes: usize,
    /// The key the next datagram gets.
    next_key: Option<DatagramKey>,
    phase: Phase<Lc>,
}

/// The default queues of the established layer.
pub type DefaultDatagramQueues<Lc, K, S, E = NoEvents, D = AnyActiveLinkPath> =
    OwnedDatagramQueues<Lc, K, S, E, D>;

/// Whether the layer runs, ended, or ended as the driver panicked.
#[derive(Debug)]
enum Phase<Lc> {
    /// It runs.
    Running,
    /// It ended as told.
    Ended(LayerEnd<Lc>),
    /// The driver panicked: only marked, with the rest left as the panic
    /// left it.
    Panicked(LayerEnd<Lc>),
}

/// One datagram sent, as the queues keep it (`OwnedDatagram`), sent to the
/// destination `D`.
struct OwnedDatagram<K, D> {
    payload: Bytes,
    parameters: Urgency,
    destination: D,
    /// The strategy's ticket of its intent, while it waits.
    ticket: Option<K>,
    progress: ProgressState,
    /// Whether a ticket that names it by its key holds it.
    held: bool,
}

impl<K, D> OwnedDatagram<K, D> {
    /// The intent of the datagram of `key`.
    fn intent(&self, key: DatagramKey) -> DatagramIntent<Urgency> {
        DatagramIntent::new(key, self.payload.len(), self.parameters)
    }

    /// What its ticket reads once the layer ended goes into `left`, if a
    /// ticket holds it. Then who waits for it to be settled is taken out, if
    /// it moved: dropping what comes back wakes them. Called after every
    /// change of its progress: a waker that panics finds both told.
    fn leave(&mut self, key: DatagramKey, left: &SharedRemains<DatagramState>) -> SettledWakes {
        if self.held
            && let Some(state) = self.progress.state(true)
        {
            left.keep_ticket(key, state);
        }
        self.progress.take_waiters_if_moved()
    }

    /// Whether the queues forget it: no ticket holds it, and it no longer
    /// waits to be sent. Nobody hears what becomes of its packet.
    fn forgotten(&self) -> bool {
        !self.held && !self.progress.is_waiting()
    }

    /// Commit the withdrawal locally. Give the strategy its ticket back
    /// only after updating the queue and the holder's retained state.
    fn withdraw(&mut self, withdrawal: Withdrawal) -> Option<K> {
        if !self.progress.is_waiting() {
            return None;
        }
        self.progress.withdraw(withdrawal);
        self.ticket.take()
    }

    /// The intent of the datagram of `key` was not fulfilled for `cause`:
    /// the strategy ended its ticket, which goes through `publish`; while
    /// the destination degrades, it is published again to what it gives,
    /// and once it has nothing left, the datagram is withdrawn. Whether it
    /// still waits.
    fn unfulfilled<H>(&mut self, key: DatagramKey, cause: Unfulfilled, publish: &mut H) -> bool
    where
        D: SendDestination,
        H: IntentPublisher<DatagramIntent<Urgency>, D::Current, Ticket = K>,
    {
        if !self.progress.is_waiting() {
            return false;
        }
        if let Some(ended) = self.ticket.take() {
            // the strategy ended it: withdrawing it changes nothing more
            publish.withdraw(ended);
        }
        match self.destination.on_unfulfilled(cause) {
            DestinationFallback::Degraded => {
                let intent = self.intent(key);
                self.ticket = Some(publish.publish_to(intent, self.destination.current()));
                true
            }
            DestinationFallback::Exhausted => {
                self.progress.withdraw(Withdrawal::Cause(
                    DatagramWithdrawCause::DestinationExhausted,
                ));
                false
            }
        }
    }
}

/// What the queues of one layer leave once it ended
/// (`OwnedDatagramQueuesRemains`), shared with them from the start: the
/// datagrams received that the application has not read, with the side's
/// metadata `M`, how many were dropped because the receive queue was full, and what
/// each ticket that names its datagram by the key reads.
pub struct OwnedDatagramQueuesRemains<M> {
    left: SharedRemains<DatagramState>,
    /// Makes the metadata of a datagram received
    /// ([`DatagramSide::metadata`]).
    metadata: fn(EncryptionLevel) -> M,
}

impl<M> fmt::Debug for OwnedDatagramQueuesRemains<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedDatagramQueuesRemains")
            .field("received", &self.left.unread())
            .field("dropped", &self.left.dropped())
            .finish_non_exhaustive()
    }
}

/// What each held ticket reads is as the layer's end leaves it.
impl<M> DatagramLayerRemains for OwnedDatagramQueuesRemains<M> {
    type Metadata = M;

    fn pop_received(&mut self) -> Option<DatagramItem<M>> {
        self.left.pop_received(self.metadata)
    }

    fn dropped(&self) -> u64 {
        self.left.dropped()
    }

    fn ticket_state(&self, key: DatagramKey) -> Option<DatagramState> {
        self.left.ticket(key)
    }

    fn ticket_settlement(&self, key: DatagramKey) -> Option<DatagramSettlement> {
        self.ticket_state(key).map(settlement_after_end)
    }

    fn take_ticket(&mut self, key: DatagramKey) -> Option<WithdrawReport> {
        self.left.take_ticket(key).map(withdraw_report_after_end)
    }
}

/// The kind of [`OwnedDatagramQueues`].
#[derive(Debug)]
pub struct OwnedDatagramQueuesFamily;

impl super::DatagramQueuesFamily for OwnedDatagramQueuesFamily {
    type Config = OwnedDatagramQueuesConfig;
    type Remains<S: DatagramSide> = OwnedDatagramQueuesRemains<S::Metadata>;
    type Queues<Lc, I: HostSendStrategyTypes, S: DatagramSide, E: SharedEvents + Clone + 'static>
        = OwnedDatagramQueues<
        Lc,
        <Self as ComponentPublishing<I, DatagramIntent<Urgency>>>::Ticket,
        S,
        E,
        StrategyDestinationOf<I>,
    >
    where
        Self: ComponentPublishing<I, DatagramIntent<Urgency>>;
}

/// The queues are reached only by borrowing the connection: they publish
/// through the strategy's publisher they are lent, and keep that
/// publisher's tickets, for any strategy types.
impl<I> ComponentPublishing<I, DatagramIntent<Urgency>> for OwnedDatagramQueuesFamily
where
    I: HostSendStrategyTypes,
    StrategyPublisherOf<I>: PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>>,
{
    type Ticket = PublishedTicketOf<I, DatagramIntent<Urgency>, StrategyDestinationOf<I>>;
    type Intake = ();
}

/// They ask the core for nothing; `Idx` is where the publisher takes the
/// datagram intents.
impl<I, Idx> ComponentIntake<I, DatagramIntent<Urgency>, Idx> for OwnedDatagramQueuesFamily
where
    I: HostSendStrategyTypes,
    DatagramIntent<Urgency>: SendIntent,
    StrategyPublisherOf<I>: PublishTo<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Idx>,
{
    fn intake(_: &mut I::Strategy) -> Self::Intake {}
}

impl<Lc, K, S: DatagramSide, E, D> fmt::Debug for OwnedDatagramQueues<Lc, K, S, E, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedDatagramQueues")
            .field("config", &self.config)
            .field("datagrams", &self.datagrams.len())
            .finish_non_exhaustive()
    }
}

/// Everything the queues do, over whatever they publish through, `H`: the
/// strategy's publisher placed for the datagram intents when they are lent
/// one ([`DatagramQueues`]), or anything else that publishes them.
impl<Lc, K, S, E, D> OwnedDatagramQueues<Lc, K, S, E, D>
where
    S: DatagramSide,
    E: SharedEvents,
{
    /// The queues of a layer, as [`DatagramQueues::new`] makes them.
    fn made(
        facts: DatagramQueuesFacts,
        config: OwnedDatagramQueuesConfig,
        events: DatagramEventSink<E>,
    ) -> Self {
        let (peer_limit, peer_frame_limit) = peer_limits(facts.peer);
        Self {
            end_wakes: None,
            peer_limit,
            peer_frame_limit,
            left: SharedRemains::new(config.receive.bytes),
            config,
            side: PhantomData,
            events,
            receivers: WakerRegistry::default(),
            datagrams: BTreeMap::new(),
            waiting: 0,
            waiting_bytes: 0,
            next_key: Some(DatagramKey::FIRST),
            phase: Phase::Running,
        }
    }

    /// The handle for the events of the datagrams, when they are recorded.
    #[inline(always)]
    fn events(&self) -> Option<&DatagramEventSink<E>> {
        self.events.enabled().then_some(&self.events)
    }

    /// A datagram of `length` bytes of payload was dropped as `dropped`
    /// says.
    fn dropped(&self, length: usize, dropped: DatagramDropped) {
        if let Some(events) = self.events() {
            events.give(DatagramEvent::Dropped { length, dropped });
        }
    }

    /// Whether the driver panicked.
    fn panicked(&self) -> bool {
        matches!(self.phase, Phase::Panicked(_))
    }

    /// The datagram of `key` no longer waits: it leaves the count of those
    /// that wait, and is forgotten if nothing holds it.
    fn left_waiting(&mut self, key: DatagramKey) {
        let Some(datagram) = self.datagrams.get(&key) else {
            return;
        };
        self.waiting -= 1;
        self.waiting_bytes -= datagram.payload.len() + super::SEND_DATAGRAM_OVERHEAD;
        self.forget_if_done(key);
    }

    /// Forget the datagram of `key` if nothing holds it and it no longer
    /// waits.
    fn forget_if_done(&mut self, key: DatagramKey) {
        if self
            .datagrams
            .get(&key)
            .is_some_and(OwnedDatagram::forgotten)
        {
            self.datagrams.remove(&key);
        }
    }

    /// The record of the datagram of `key`, while a ticket holds it.
    fn held(&self, key: DatagramKey) -> Option<&OwnedDatagram<K, D>> {
        self.datagrams.get(&key).filter(|datagram| datagram.held)
    }

    /// As [`held`](Self::held), to change it.
    fn held_mut(&mut self, key: DatagramKey) -> Option<&mut OwnedDatagram<K, D>> {
        self.datagrams
            .get_mut(&key)
            .filter(|datagram| datagram.held)
    }

    // ---- receiving ----

    /// A datagram of `level` and `frame` arrived: kept, or dropped as the
    /// receive queue's bounds say. Once the layer ended, it is not taken.
    fn receive(&mut self, level: EncryptionLevel, frame: DatagramFrame<&[u8]>) {
        if !matches!(self.phase, Phase::Running) {
            return;
        }
        let bounds = self.config.receive;
        let data = frame.into_data();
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
        self.receivers.wake_all();
    }

    /// The next datagram received, or the layer's end once none is left;
    /// `Pending` with `waker` kept in `registration`, which is empty before.
    fn poll_receive_now(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: &mut Option<Waker>,
    ) -> Poll<Result<DatagramItem<S::Metadata>, LayerEndedError<Lc>>> {
        debug_assert!(
            registration.is_none(),
            "an earlier wait is dropped once nothing is borrowed"
        );
        if let Some(datagram) = self.left.pop_received(S::metadata) {
            if let Some(events) = self.events() {
                let len = datagram.value.len();
                events.give(DatagramEvent::DataMoved {
                    length: len,
                    from: DataLocation::Transport,
                    to: DataLocation::Application,
                });
            }
            return Poll::Ready(Ok(datagram));
        }
        match &self.phase {
            Phase::Ended(end) | Phase::Panicked(end) => {
                Poll::Ready(Err(LayerEndedError::new(end.clone())))
            }
            Phase::Running => {
                self.protect(waker);
                *registration = self.receivers.register_prepared(waker);
                Poll::Pending
            }
        }
    }

    fn protect(&self, task: &mut Option<Waker>) {
        if let Some(wakes) = &self.end_wakes {
            *task = task.take().map(|task| wakes.wrap(task));
        }
    }

    // ---- sending ----

    /// Take `payload` into the send queue, publishing its intent through
    /// `publish` with `parameters` to `destination`: its key, held
    /// by a ticket. Who waited for one dropped to make room goes to `wakes`.
    fn send_through<H>(
        &mut self,
        publish: &mut H,
        payload: Bytes,
        parameters: Urgency,
        destination: D,
        wakes: &mut SettledWakes,
    ) -> Result<DatagramKey, SendDatagramError<Lc>>
    where
        D: SendDestination<Current = D>,
        H: IntentPublisher<DatagramIntent<Urgency>, D, Ticket = K>,
    {
        if let Phase::Ended(end) | Phase::Panicked(end) = &self.phase {
            return Err(LayerEndedError::new(end.clone()).into());
        }
        let Some(limit) = self.peer_limit else {
            return Err(SendDatagramError::NotSupportedByPeer);
        };
        let len = payload.len();
        if frame_len_with_length(len) > self.peer_frame_limit {
            return Err(SendDatagramError::TooLarge { limit });
        }
        let key = self.next_key.ok_or(SendDatagramError::QueueFull)?;
        let bounds = self.config.send;
        let charge = bounds
            .charge(len, super::SEND_DATAGRAM_OVERHEAD)
            .ok_or(SendDatagramError::QueueFull)?;
        while !bounds.fits(self.waiting_bytes, charge) {
            if bounds.overflow == DatagramOverflow::RejectNew {
                return Err(SendDatagramError::QueueFull);
            }
            let oldest = self
                .datagrams
                .iter_mut()
                .find(|(_, datagram)| datagram.progress.is_waiting());
            let Some((&key, oldest)) = oldest else {
                // invariant: the count is of the records that wait
                debug_assert!(false, "{} datagrams counted as waiting", self.waiting);
                return Err(SendDatagramError::QueueFull);
            };
            let ticket = oldest.withdraw(Withdrawal::Cause(DatagramWithdrawCause::DroppedOldest));
            wakes.append(oldest.leave(key, &self.left));
            let dropped = oldest.payload.len();
            self.left_waiting(key);
            if let Some(ticket) = ticket {
                publish.withdraw(ticket);
            }
            self.dropped(dropped, DatagramDropped::SendQueueFull);
        }
        let ticket = publish.publish_to(
            DatagramIntent::new(key, len, parameters),
            destination.current(),
        );
        self.next_key = key.next();
        let datagram = OwnedDatagram {
            payload,
            parameters,
            destination,
            ticket: Some(ticket),
            progress: ProgressState::new(),
            held: false,
        };
        let datagram = self.datagrams.entry(key).or_insert(datagram);
        self.waiting += 1;
        self.waiting_bytes += charge;
        if self.events.enabled() {
            self.events.give(DatagramEvent::DataMoved {
                length: len,
                from: DataLocation::Application,
                to: DataLocation::Transport,
            });
        }
        // On a callback panic the published datagram still waits, but
        // nobody has received a ticket to release.
        datagram.held = true;
        drop(datagram.leave(key, &self.left));
        Ok(key)
    }

    /// Write the datagram of `key`, if it waits and its frame fits; its
    /// ticket goes through `publish` as written.
    fn supply_through<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        key: DatagramKey,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<DatagramIntent<Urgency>, D, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DatagramSummary, Idx>,
        Q: PacketPosition,
    {
        let Some(datagram) = self.datagrams.get_mut(&key) else {
            return Supplied::Open(packet);
        };
        let progress = &mut datagram.progress;
        let (supplied, written) = write_datagram(
            datagram.payload.clone(),
            packet,
            DatagramSummary { key },
            || progress.start_writing(),
        );
        if written {
            // the plan that wrote it consumes its intent
            let ticket = datagram.ticket.take();
            let _wakes = datagram.leave(key, &self.left);
            self.left_waiting(key);
            if let Some(ticket) = ticket {
                publish.release_written(ticket);
            }
        }
        supplied
    }

    /// The packet the datagram of `key` was written into was acknowledged,
    /// or, if `delivered` is false, declared lost.
    fn settle(&mut self, key: DatagramKey, delivered: bool) {
        let Some(datagram) = self.datagrams.get_mut(&key) else {
            return;
        };
        datagram.progress.settle(delivered);
        drop(datagram.leave(key, &self.left));
        self.forget_if_done(key);
    }

    /// The intent of the datagram of `key` was not fulfilled for `cause`;
    /// its destination decides now.
    fn on_intent_unfulfilled_through<H>(
        &mut self,
        publish: &mut H,
        key: DatagramKey,
        cause: Unfulfilled,
    ) where
        D: SendDestination<Current = D>,
        H: IntentPublisher<DatagramIntent<Urgency>, D, Ticket = K>,
    {
        let Some(datagram) = self.datagrams.get_mut(&key) else {
            return;
        };
        let waited = datagram.progress.is_waiting();
        if !datagram.unfulfilled(key, cause, publish) && waited {
            drop(datagram.leave(key, &self.left));
            self.left_waiting(key);
        }
    }

    // ---- the holders that name a datagram by its key ----

    /// Where the datagram of `key` stands for its holder; one that waits is
    /// too large for now when `too_large` says so of its ticket.
    fn held_state(&self, key: DatagramKey, too_large: impl FnOnce(&K) -> bool) -> DatagramState {
        let Some(datagram) = self.held(key) else {
            return DatagramState::Withdrawn(GONE);
        };
        match datagram.progress.state(self.panicked()) {
            Some(DatagramState::Waiting) if datagram.ticket.as_ref().is_some_and(too_large) => {
                DatagramState::WaitingTooLarge
            }
            Some(state) => state,
            // invariant: a holder withdraws only as it gives the datagram
            // back
            None => DatagramState::Withdrawn(GONE),
        }
    }

    /// The settlement of the datagram of `key`, or `Pending` with `waker`
    /// kept in `registration`, which is empty before.
    fn poll_held_settled(
        &mut self,
        key: DatagramKey,
        registration: &mut Option<WakerRegistration>,
        waker: &mut Option<Waker>,
    ) -> Poll<DatagramSettlement> {
        self.protect(waker);
        let panicked = self.panicked();
        match self.held_mut(key) {
            Some(datagram) => datagram
                .progress
                .poll_settled(registration, waker, panicked),
            None => Poll::Ready(DatagramSettlement::Withdrawn(GONE)),
        }
    }

    /// The holder of the datagram of `key` gives it back and withdraws it
    /// through `publish`: what withdrawing reports. Once the driver panicked,
    /// only what that would report, with nothing withdrawn. Who waited for it
    /// goes to `wakes`.
    fn withdraw_held_through<H>(
        &mut self,
        publish: &mut H,
        key: DatagramKey,
        wakes: &mut SettledWakes,
    ) -> WithdrawReport
    where
        H: IntentPublisher<DatagramIntent<Urgency>, D, Ticket = K>,
    {
        let panicked = self.panicked();
        let Some(datagram) = self
            .datagrams
            .get_mut(&key)
            .filter(|datagram| datagram.held)
        else {
            return WithdrawReport::Withdrawn;
        };
        datagram.held = false;
        self.left.take_ticket(key);
        let report = datagram.progress.withdraw_report();
        if !panicked && datagram.progress.is_waiting() {
            let ticket = datagram.withdraw(Withdrawal::Holder);
            wakes.append(datagram.leave(key, &self.left));
            self.left_waiting(key);
            if let Some(ticket) = ticket {
                publish.withdraw(ticket);
            }
        } else {
            self.forget_if_done(key);
        }
        report
    }

    /// The holder of the datagram of `key` gives it back without withdrawing
    /// it.
    fn release_held_now(&mut self, key: DatagramKey) {
        if let Some(datagram) = self.held_mut(key) {
            datagram.held = false;
            drop(datagram.progress.stop_polling());
            self.left.take_ticket(key);
            self.forget_if_done(key);
        }
    }

    // ---- the end ----

    /// The peer's `max_datagram_frame_size` of this handshake, `peer`:
    /// what a datagram sent from now on is held to.
    fn peer_transport_parameters_known_now(&mut self, peer: MaxDatagramFrameSize) {
        if !matches!(self.phase, Phase::Running) {
            return;
        }
        (self.peer_limit, self.peer_frame_limit) = peer_limits(peer);
    }

    /// The layer ended as `end`: the datagrams that wait are withdrawn as
    /// it ended, their intents through `publish`, those in flight are lost,
    /// and who waits hears of it.
    fn layer_ended_now<H>(&mut self, publish: &mut H, end: LayerEnd<Lc>)
    where
        H: IntentPublisher<DatagramIntent<Urgency>, D, Ticket = K>,
    {
        if !matches!(self.phase, Phase::Running) {
            return;
        }
        self.phase = Phase::Ended(end);
        if let Some(wakes) = &self.end_wakes {
            wakes.broadcast(core::mem::take(&mut self.receivers));
        } else {
            self.receivers.wake_all();
        }
        for (&key, datagram) in &mut self.datagrams {
            if datagram.progress.is_waiting() {
                self.waiting -= 1;
                self.waiting_bytes -= datagram.payload.len() + super::SEND_DATAGRAM_OVERHEAD;
            }
            let ticket = datagram.withdraw(Withdrawal::Cause(DatagramWithdrawCause::LayerEnded));
            // nothing settles a packet in flight after the layer's end
            datagram.progress.settle(false);
            datagram
                .leave(key, &self.left)
                .deliver(self.end_wakes.as_ref());
            if let Some(ticket) = ticket {
                publish.withdraw(ticket);
            }
        }
        debug_assert_eq!((self.waiting, self.waiting_bytes), (0, 0));
        self.datagrams.retain(|_, datagram| !datagram.forgotten());
    }

    /// The driver panicked: only mark the end and wake who waits.
    fn driver_panicked_now(&mut self, end: LayerEnd<Lc>) {
        let end = match &self.phase {
            Phase::Running => end,
            // The layer end may have been recorded before settlement panicked.
            Phase::Ended(recorded) => recorded.clone(),
            Phase::Panicked(_) => return,
        };
        self.phase = Phase::Panicked(end);
        self.receivers.wake_all();
        for datagram in self.datagrams.values_mut() {
            datagram.progress.wake_waiters();
        }
    }

    /// What the queues leave once the layer ended, which they share from the
    /// start.
    fn remains_now(&self) -> OwnedDatagramQueuesRemains<S::Metadata> {
        OwnedDatagramQueuesRemains {
            left: self.left.clone(),
            metadata: S::metadata,
        }
    }

    fn limits_now(&self) -> Result<Option<DatagramFrameLimits>, LayerEndedError<Lc>> {
        match &self.phase {
            Phase::Running => Ok(self.peer_limit.map(DatagramFrameLimits::from_peer)),
            Phase::Ended(end) | Phase::Panicked(end) => Err(LayerEndedError::new(end.clone())),
        }
    }
}

/// The publisher `publish` placed for the datagram intents at `Ij`.
fn placed<R, Ij>(publish: &mut R) -> PlacedPublisher<'_, R, DatagramIntent<Urgency>, Ij> {
    PlacedPublisher::new(publish)
}

/// Everything the queues publish goes through the strategy's publisher
/// they are lent, placed for the datagram intents at `Ij`; the tickets they
/// keep are the publisher's, which the publisher tells too large for now.
impl<Lc, I, S, E> DatagramQueues<Lc, I>
    for OwnedDatagramQueues<
        Lc,
        PublishedTicketOf<I, DatagramIntent<Urgency>, StrategyDestinationOf<I>>,
        S,
        E,
        StrategyDestinationOf<I>,
    >
where
    I: HostSendStrategyTypes,
    StrategyDestinationOf<I>: SendDestination<Current = StrategyDestinationOf<I>> + Clone,
    StrategyPublisherOf<I>: PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>>,
    S: DatagramSide,
    E: SharedEvents,
{
    type Config = OwnedDatagramQueuesConfig;
    type Send<A: LayerLender<Set = Self, CloseCause = Lc>> = LentDatagramSend<A>;
    type Reader<A: LayerLender<Set = Self, CloseCause = Lc>> = LentDatagramReader<A, S>;
    type Ticket<A: LayerLender<Set = Self, CloseCause = Lc>> = LentDatagramTicket<A>;
    type Events = E;
    type Remains = OwnedDatagramQueuesRemains<S::Metadata>;
    type Intake = ();
    type Metadata = S::Metadata;

    fn new(
        facts: DatagramQueuesFacts,
        config: OwnedDatagramQueuesConfig,
        events: DatagramEventSink<E>,
        (): (),
    ) -> Self {
        Self::made(facts, config, events)
    }

    fn defer_end_wakes(&mut self, wakes: sakuya_connection::shared::DeferredWakes) {
        self.end_wakes = Some(wakes);
    }

    fn datagram_send<A>(&self, lender: &A) -> LentDatagramSend<A>
    where
        A: LayerLender<Set = Self, CloseCause = Lc>,
    {
        LentDatagramSend::new(lender.clone())
    }

    /// The entry tells of the end.
    fn datagram_send_after_end<A>(lender: &A, _: LayerEnd<Lc>) -> LentDatagramSend<A>
    where
        A: LayerLender<Set = Self, CloseCause = Lc>,
    {
        LentDatagramSend::new(lender.clone())
    }

    fn datagram_reader<A>(&self, lender: &A) -> LentDatagramReader<A, S>
    where
        A: LayerLender<Set = Self, CloseCause = Lc>,
    {
        LentDatagramReader::new(lender.clone(), Some(self.left.clone()))
    }

    /// The entry tells of the end.
    fn datagram_reader_after_end<A>(
        lender: &A,
        left: Option<&Self::Remains>,
        _: LayerEnd<Lc>,
    ) -> LentDatagramReader<A, S>
    where
        A: LayerLender<Set = Self, CloseCause = Lc>,
    {
        LentDatagramReader::new(lender.clone(), left.map(|left| left.left.clone()))
    }

    fn on_datagram_frame(&mut self, level: EncryptionLevel, frame: DatagramFrame<&[u8]>) {
        self.receive(level, frame);
    }

    fn peer_transport_parameters_known(&mut self, peer: MaxDatagramFrameSize) {
        self.peer_transport_parameters_known_now(peer);
    }

    fn layer_ended<Ij, Kp>(&mut self, publish: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>)
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
    {
        self.layer_ended_now(&mut placed::<_, Ij>(publish), end);
    }

    fn driver_panicked(&mut self, end: LayerEnd<Lc>) {
        self.driver_panicked_now(end);
    }

    fn remains(&self) -> OwnedDatagramQueuesRemains<S::Metadata> {
        self.remains_now()
    }

    fn supply_datagram<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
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
        self.supply_through::<_, W, Q, Idx>(&mut placed::<_, Ij>(publish), key, packet)
    }

    fn on_frame_delivered(&mut self, summary: DatagramSummary) {
        self.settle(summary.key, true);
    }

    fn on_frame_lost(&mut self, summary: DatagramSummary) {
        self.settle(summary.key, false);
    }

    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        key: DatagramKey,
        cause: Unfulfilled,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
    {
        self.on_intent_unfulfilled_through(&mut placed::<_, Ij>(publish), key, cause);
    }

    fn send_held<Ij, Kp, Pub>(
        &mut self,
        publish: &mut Pub,
        payload: Bytes,
        parameters: &Urgency,
        destination: &StrategyDestinationOf<I>,
    ) -> Result<DatagramKey, SendDatagramError<Lc>>
    where
        StrategyPublisherOf<I>:
            PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>,
        Pub: StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
    {
        self.send_through(
            &mut placed::<_, Ij>(publish),
            payload,
            *parameters,
            destination.clone(),
            &mut SettledWakes::default(),
        )
    }

    fn poll_receive(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
    ) -> Poll<Result<DatagramItem<S::Metadata>, LayerEndedError<Lc>>> {
        self.poll_receive_now(registration, &mut Some(waker.clone()))
    }

    fn limits(&self) -> Result<Option<DatagramFrameLimits>, LayerEndedError<Lc>> {
        self.limits_now()
    }

    fn dropped_datagrams(&self) -> u64 {
        self.left.dropped()
    }

    /// The publisher tells whether the datagram's key ticket waits as too
    /// large.
    fn ticket_state<Kp, Pub>(&self, publish: &Pub, key: DatagramKey) -> DatagramState
    where
        StrategyPublisherOf<I>:
            PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>,
        Pub: PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>
            + IntentTicketChanges<Kp>,
    {
        self.held_state(key, |ticket| publish.waits_too_large(ticket))
    }

    fn poll_ticket_settled(
        &mut self,
        key: DatagramKey,
        cx: &mut Context<'_>,
    ) -> Poll<DatagramSettlement> {
        let mut task = Some(cx.waker().clone());
        self.protect(&mut task);
        let panicked = self.panicked();
        match self.held_mut(key) {
            Some(datagram) => {
                let (settled, earlier) = datagram.progress.poll_settled_alone(&mut task, panicked);
                drop(earlier);
                settled
            }
            None => Poll::Ready(DatagramSettlement::Withdrawn(GONE)),
        }
    }

    fn withdraw_held<Ij, Kp, Pub>(&mut self, publish: &mut Pub, key: DatagramKey) -> WithdrawReport
    where
        StrategyPublisherOf<I>:
            PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>,
        Pub: StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
    {
        self.withdraw_held_through(
            &mut placed::<_, Ij>(publish),
            key,
            &mut SettledWakes::default(),
        )
    }

    fn release_held(&mut self, key: DatagramKey) {
        self.release_held_now(key);
    }
}
