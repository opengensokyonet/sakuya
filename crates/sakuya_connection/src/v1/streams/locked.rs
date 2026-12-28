//! The default stream set, whose capabilities can also be held apart from
//! the connection: the streams under one lock, each part of a stream under a
//! lock of its own ([`LockedStreamSet`]).
//!
//! One lock, the set's, holds the streams' identity
//! ([`StreamIdLedger`](sakuya_stream_v1::stream_id_ledger::StreamIdLedger)),
//! the table of the sending parts and the table of the receiving parts, the
//! queues of the tasks that wait to open a stream or to accept one, the end
//! of the layer, and what the connection sends about
//! the streams' identity and its own send credit: the MAX_STREAMS and
//! STREAMS_BLOCKED frames of each directionality and the DATA_BLOCKED
//! frame, with the tickets of their intents. Each part of each stream is
//! under a lock of its own ([`LockedStreamEnd`]), together with the tickets
//! of the intents of its frames: one operation on the part has it to
//! itself. The connection's receive flow controller is under a third kind of
//! lock, with the ticket of the MAX_DATA intent, as the application's reads
//! update it too; the connection's send flow controller and the send buffer
//! budget are shared by the sending parts and count without a lock, and
//! each keeps the wakers registered with it under a lock of its own.
//!
//! The order of the locks: the set's lock and a part's lock are never held
//! together: a part is found or made under the set's lock, the set's lock is
//! let go, and then the part's lock is taken. The lock of the receive flow
//! controller is taken under a receiving part's lock or under none, and
//! takes none. The locks of the registered wakers are taken under a sending
//! part's lock, the set's or none, and take none; a waker is dropped after
//! they are let go. Publishing, resizing and withdrawing an intent take only
//! the send strategy's locks for it, which take none of these. So a frame of
//! one stream waits neither for a write on another stream nor for a read.
//!
//! What is published may wake the driver, whose waker may run it at once, and
//! it takes these locks. So whoever brings intents to what is due under one
//! holds the strategy's wakes ([`HoldWakes`]) until it let the lock go. The
//! connection may still be borrowed then.
//!
//! The application's side keeps the same order ([`application`]): a write
//! or a read takes the part's lock, and a read the receive flow
//! controller's under it; a write held back by the connection's credit or
//! the send buffer budget registers its waker there under the part's lock,
//! which keeps the registration, and lets that lock go before it takes the
//! set's, to have DATA_BLOCKED sent. Opening a stream makes its parts under
//! the set's lock without taking theirs, as a frame that creates a stream
//! does; accepting takes the set's lock only. Whoever waits keeps its waker
//! under the lock of what it waits on: to open or accept, the set's; to
//! write or read, the part's. Whoever takes a lock only takes such a waker
//! out under it, and wakes or drops it once it let the lock go, as a waker
//! may use the same stream at once.
//!
//! Whoever changes a part, or the state under the set's lock or the
//! receive flow controller's, brings the intents of what it holds to what
//! is due now before it lets the lock go (`sync_intents`): an intent is
//! published when something is due and none is there, resized when the
//! room it needs changed, published again when its parameters changed, and
//! withdrawn when nothing is due any more. The frames of the streams, the
//! acknowledgments and losses of their packets, the peer's frames and the
//! application's operations all go through it. A stream's data and FIN have
//! one intent for its one destination; the other frames, one each.
//!
//! The publisher, the receiver of the events and the input of a write are
//! the host's or the application's, and may panic. So a change does what it
//! has to in this order: the change itself, the intents, the reclaim if the
//! stream is done, and last its events, which it had recorded in the part
//! (`EventsDue`). An operation that goes on after the change, or that made the
//! stream before it, gives them once it did the rest. As such a panic
//! unwinds, what needs neither the publisher nor the receiver is still done:
//! whether the part is done is recorded, the stream is reclaimed, and who
//! waits is woken. The publisher is called only for what was written before a
//! write whose input panics, which would not be sent otherwise. What else is
//! due then is published the next time the intents under the same lock are
//! brought to what is due.
//!
//! When the driver panicked, the layer's end is only marked in what the
//! set shares with its handles ([`StreamSet::driver_panicked`]): the wakers
//! kept under the set's lock and each part's lock are woken, and every
//! operation of the application looks at the mark first, under the lock it
//! keeps its waker under, and reports the end without changing anything.
//! The streams' state machines and the intents' tickets stay as the panic
//! left them.
//!
//! The streams of a type the peer opens below one a frame names are opened
//! with it (RFC 9000 §3.2), but the frame makes the parts of the stream it
//! names only; each of the others gets its parts with its own first frame, or
//! when it is accepted, whichever is first. The application accepts the
//! streams of a type in the order of their IDs, the order they open in,
//! whether or not a frame named them. A late frame of a stream
//! whose state was reclaimed is ignored.
//!
//! A stream is reclaimed once each part it has is done: its sending part is
//! in "Data Recvd" or "Reset Recvd", and its receiving part owes the
//! protocol nothing more and its reader got its last result, or was dropped
//! ([`StreamReceiver::is_terminal`](sakuya_stream_sets::receive::StreamReceiver::is_terminal));
//! a unidirectional stream has
//! one part only. Whoever changes a part — the driver's side with a frame,
//! a supply, an acknowledgment or a loss, the application's with an
//! operation or by dropping its handle — records under the part's lock
//! whether it is done, in a mark beside the lock that only turns from false
//! to true; with the part's lock let go, it takes the set's lock and, if
//! the marks of every part of the stream are set, takes the parts out of
//! the tables and records the reclaim with the ledger, which makes a
//! MAX_STREAMS due for a stream of the peer (RFC 9000 §4.6). The set's
//! lock only reads the marks, so it still takes no part's lock. The
//! handles of a reclaimed stream keep their parts, which hold only their
//! last result. The end of the layer is told to the sending parts in the
//! table only, so an operation on one that is done looks for it under the
//! set's lock first. Nothing is reclaimed once the layer ended or the driver
//! panicked.
//!
//! A part held through the shared connection, by a capability that finds
//! it by the stream's ID whenever it acts, is reclaimed as any other once
//! it is done, but its last result stays for its holder: a second mark
//! beside its lock says it is held, set when the part is handed out, under
//! the set's lock, and cleared once the capability gives the part back. A
//! part reclaimed while it is held leaves its table for a table of the held
//! parts, where such a capability finds it until then.
//!
//! The events of the streams keep the same order. A part's state is read
//! under its own lock before and after each change, and its change recorded
//! there; that a part was made is recorded before anyone else has it. They are
//! transferred to a single drainer under that lock. Delivery waits for
//! the lock and the enclosing borrow to end. A reclaimed part stays until
//! its last event is transferred. Whoever gets the part's lock first,
//! the reclaimer or the driver ending the layer, queues that event.

use sakuya_stream_sets::resets::StreamResets;
use sakuya_wire_v1::frame::write::InFlightClass;
use std::{
    fmt,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    connection_receive_flow::ConnectionReceiveFlowController,
    connection_send_credit::{
        AtomicConnectionCreditReservation, AtomicConnectionSendFlowController,
        ConnectionSendFlowController,
    },
    send::flow_control::SharedSendBufferBudget,
    send_buffer::{StreamSendBuffer, offset_map::OffsetMapStreamSendBuffer},
    send_options::{
        destination::{AnyActiveLinkPath, Unfulfilled},
        urgency::{SendUrgency, Urgency},
    },
    stream_id_ledger::{IdentifiedStream, ReceivingPartFrameType, SendingPartFrameType},
};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    encryption_level::EncryptionLevel,
    frame::{
        data_blocked::DataBlockedFrame, max_data::MaxDataFrame,
        max_stream_data::MaxStreamDataFrame, max_streams::MaxStreamsFrame,
        reset_stream::ResetStreamFrame, stop_sending::StopSendingFrame, stream::StreamFrame,
        stream_data_blocked::StreamDataBlockedFrame, streams_blocked::StreamsBlockedFrame,
    },
    stream_id::{Directionality, StreamId},
};
use snafu::ResultExt;

use super::feedback::{self, StreamFeedbackHost};
use super::set_state::{
    ConnectionIntents, ConnectionReceive, DataIntentSync, MarkerOf, OnPanic, PartDone, PartState,
    ReaderWakes, ReceivingEnd, SendingEnd, SetState, StreamEvents, WriterWakes, new_receiving_end,
    new_sending_end, part_made, part_reclaimed, state_after, state_before, wake_waiting,
};
use super::{
    FlowControlParameters, ReceivingPartFrameSnafu, ResetStreamSnafu, SendBufferLimit,
    SendingPartFrameSnafu, StreamSet, StreamSetFacts, StreamSetFrameErrorOf, StreamSnafu,
    native_set::peer_reset_support::PeerResetSupport,
    send::{
        DataBlockedSummary, MaxDataSummary, MaxStreamDataSummary, MaxStreamsSummary,
        ResetStreamSummary, StopSendingSummary, StreamDataBlockedSummary, StreamIntent,
        StreamIntentKey, StreamSetFrameSummary, StreamSummary, StreamsBlockedSummary,
    },
};
use crate::{
    feedback::InjectSummary,
    send_strategy::{
        HoldWakes, IntentPublisher, IntentTicketWithdraw, PublishOutcome, SharedPublishTo,
        SharedSendStrategy,
    },
    v1::{
        events::{EventInitiator, NoEvents, SharedEvents},
        send_planning::{
            ComponentIntake, ComponentPublishing, HostSendStrategyTypes, IntakeOf, IntakeTicketOf,
            PlacedIntakeHandle, StrategyPublisherOf,
        },
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

pub mod application;
mod held_ends;
#[cfg(test)]
pub(super) mod tests;

/// The sending part of a stream as the set's table and its users share it.
type SendingPart<Lc, K, Rs, P> = Arc<LockedStreamEnd<SendingEnd<Lc, K, Rs, P>>>;

/// The receiving part of a stream as the set's table and its users share
/// it.
type ReceivingPart<Lc, K, Rs, P> = Arc<LockedStreamEnd<ReceivingEnd<Lc, K, Rs, P>>>;

/// What `mutex` holds, whether or not a holder panicked: a holder panics
/// only on a broken invariant of its own, and the state is taken as it was
/// left.
fn lock<X>(mutex: &Mutex<X>) -> MutexGuard<'_, X> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The default stream set: the streams under one lock, each part of a
/// stream under a lock of its own; see the [module documentation](self).
///
/// `Lc` is the type of this endpoint's reason for closing, `K` the ticket
/// of a stream intent, `H` the handle of the send strategy's intake it
/// publishes its intents through, which gives `K`, `Rs` how its streams are reset
/// ([`StreamResets`]), and `P` the parameters application data is sent
/// with, by default an [`Urgency`]; all data goes to [`AnyActiveLinkPath`].
/// Of the peer's resets it takes RESET_STREAM, and the reset frame of the
/// reset kind besides it, such as RESET_STREAM_AT where its streams reset
/// reliably ([`StreamSet::on_reset_frame`]).
///
/// `E` is the handle the events of its streams are given through, by
/// default [`NoEvents`]: a part's state when it is made, each change of
/// its state, and its last state when it is reclaimed, and the data the
/// application writes and reads (see [`SharedEvents`]). Each is given under
/// the lock of the part it is of alone, once nothing else of the operation is
/// left to do under a lock: those of a part just made, or of a stream just
/// reclaimed, once the set's lock is let go.
pub struct LockedStreamSet<Lc, K, H, Rs: StreamResets, P = Urgency, E = NoEvents> {
    shared: Arc<StreamSetShare<Lc, K, H, Rs, P, E>>,
    /// A clone of the handle in `shared`, for the driver's side to publish
    /// through without cloning it each time.
    intake: H,
}

impl<Lc, K, H, Rs: StreamResets, P, E> LockedStreamSet<Lc, K, H, Rs, P, E> {
    pub(super) fn use_writer_queue(&mut self, queue: crate::shared::writer_wakes::Queue) {
        // Installed immediately after construction, before any share exists.
        Arc::get_mut(&mut self.shared)
            .expect("new stream set")
            .writers = queue;
    }
}

/// The kind of [`LockedStreamSet`] whose data is sent with the parameters
/// `P`, by default an [`Urgency`].
pub struct LockedStreamSetFamily<P = Urgency>(core::marker::PhantomData<fn() -> P>);

impl<P> fmt::Debug for LockedStreamSetFamily<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LockedStreamSetFamily")
    }
}

impl<P> super::StreamSetFamily for LockedStreamSetFamily<P>
where
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    OffsetMapStreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>:
        StreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>,
{
    type Config = LockedStreamSetConfig;
    type SendParameters = P;
    type Set<Lc, I: HostSendStrategyTypes, X: StreamResets, E: SharedEvents + Clone + 'static>
        = LockedStreamSet<
        Lc,
        <Self as ComponentPublishing<I, StreamIntent<P>>>::Ticket,
        <Self as ComponentPublishing<I, StreamIntent<P>>>::Intake,
        X,
        P,
        E,
    >
    where
        Self: ComponentPublishing<I, StreamIntent<P>>;
}

/// The set's capabilities can be held apart from the connection, on the
/// application's threads: it publishes through an intake of its own, on
/// the driver's side too, and keeps the intake's tickets either way. Its
/// kind gives the strategy types whose strategy gives intakes.
impl<I, P> ComponentPublishing<I, StreamIntent<P>> for LockedStreamSetFamily<P>
where
    I: HostSendStrategyTypes,
    I::Strategy: SharedSendStrategy<I>,
    IntakeOf<I>: PublishOutcome<StreamIntent<P>, AnyActiveLinkPath>,
{
    type Ticket = IntakeTicketOf<I, StreamIntent<P>>;
    type Intake = PlacedIntakeHandle<IntakeOf<I>, StreamIntent<P>, AnyActiveLinkPath, Self::Ticket>;
}

/// The intake is the core's, with the place of the stream intents fixed.
impl<I, P, Idx> ComponentIntake<I, StreamIntent<P>, Idx> for LockedStreamSetFamily<P>
where
    I: HostSendStrategyTypes,
    I::Strategy: SharedSendStrategy<I>,
    IntakeOf<I>: SharedPublishTo<StreamIntent<P>, AnyActiveLinkPath, Idx>,
{
    fn intake(strategy: &mut I::Strategy) -> Self::Intake {
        PlacedIntakeHandle::new::<Idx>(strategy.intake())
    }
}

impl<Lc, K, H, Rs: StreamResets, P, E> StreamSetShare<Lc, K, H, Rs, P, E> {
    /// The driver panicked: mark the end in what the set shares with its
    /// handles and wake who waits to open, accept, write or read; the
    /// wakers are taken out of the set's lock and each part's lock, one lock
    /// at a time. Outstanding FIN delivery records are released too.
    fn driver_panicked(&self, end: LayerEnd<Lc>) {
        let shared = self;
        if shared.panic_end.set(end).is_err() {
            return;
        }
        let (waiting, senders, receivers, pending_senders, pending_receivers) = {
            let mut set = lock(&shared.set);
            (
                set.take_waiting(),
                set.senders.values().cloned().collect::<Vec<_>>(),
                set.receivers
                    .values()
                    .chain(set.held_receivers.values())
                    .cloned()
                    .collect::<Vec<_>>(),
                core::mem::take(&mut set.undelivered_senders),
                core::mem::take(&mut set.undelivered_receivers),
            )
        };
        drop((pending_senders, pending_receivers));
        wake_waiting(&self.writers, waiting);
        for sender in senders {
            let mut wakes = WriterWakes::default();
            sender.lock().driver_panicked(&mut wakes);
            wakes.settle(
                &shared.send_buffer_budget,
                &shared.connection_send,
                &shared.writers,
            );
        }
        for receiver in receivers {
            let readers = receiver.lock().take_every_waiter();
            readers.notify(&self.writers);
        }
        shared.send_buffer_budget.wake_all();
    }
}

impl<Lc, K, H, Rs: StreamResets, P, E> StreamSetShare<Lc, K, H, Rs, P, E> {
    /// How the layer ended, if the driver panicked.
    fn panic_end(&self) -> Option<&LayerEnd<Lc>> {
        self.panic_end.get()
    }

    /// What the peer allows the resets of the set, under the set's lock,
    /// which is let go before it is used: what its parameters of this
    /// handshake allow once they are known, before that what the set was
    /// made on allows, or the layer's end once the layer ended.
    fn peer_reset_support_or_ended(&self) -> Result<Rs::PeerSupport, LayerEndedError<Lc>> {
        let set = lock(&self.set);
        if let Some(end) = &set.end {
            return Err(LayerEndedError::new(end.clone()));
        }
        Ok(set.peer_reset_support)
    }
}

/// Under the set's lock.
impl<Lc, K, H, Rs: StreamResets, P, E> super::credit::StreamLimits
    for LockedStreamSet<Lc, K, H, Rs, P, E>
{
    fn can_open(&self, dir: Directionality) -> bool {
        let set = &lock(&self.shared.set);
        set.ledger.local_opened(dir) < set.ledger.local_limit(dir).get()
    }
    fn peer_limit(&self, dir: Directionality) -> sakuya_wire_v1::stream_count::StreamCount {
        lock(&self.shared.set).ledger.peer_limit(dir)
    }
    fn observe(
        &mut self,
        dir: Directionality,
        waker: &core::task::Waker,
    ) -> Option<sakuya_stream_v1::waker_registration::WakerRegistration> {
        lock(&self.shared.set).observe(dir, waker, &self.shared.writers)
    }
}

impl<Lc, K, H, Rs: StreamResets, P, E> PeerResetSupport for LockedStreamSet<Lc, K, H, Rs, P, E> {
    type Support = Rs::PeerSupport;

    fn peer_reset_support(&self) -> Rs::PeerSupport {
        lock(&self.shared.set).peer_reset_support
    }
}

impl<Lc, K, H, Rs: StreamResets, P, E> fmt::Debug for LockedStreamSet<Lc, K, H, Rs, P, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedStreamSet").finish_non_exhaustive()
    }
}

/// What [`LockedStreamSet`] is configured with: the error codes of the
/// resets and STOP_SENDING frames the default policies of its streams send
/// by themselves (each `0` by default), and the connection-wide limit on
/// the bytes written and not yet acknowledged (one that follows the
/// congestion window by default).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LockedStreamSetConfig {
    /// The code a stream resets with when the application gives up its
    /// stream writer.
    pub send_abandon_code: ApplicationErrorCode,
    /// The code a stream resets with when data has no destination left to
    /// fall back to. Not used yet: the data of this set's streams may go over
    /// any active link path, which leaves it a destination always.
    pub destination_exhausted_code: ApplicationErrorCode,
    /// The code a stream asks the peer to stop sending with when the
    /// application drops its stream reader.
    pub receive_abandon_code: ApplicationErrorCode,
    /// The most bytes written and not yet acknowledged across all streams.
    ///
    /// Defaults to [`SendBufferLimit::CongestionScaled`] with its defaults.
    pub send_buffer_limit: SendBufferLimit,
}

/// One part of one stream, under a lock of its own; `X` is the sending or
/// the receiving part, with the tickets of the intents of its frames.
///
/// Beside the lock it keeps whether the part was found done — its protocol
/// duties over and the application's last result taken or given up — which
/// only turns from false to true: whoever changes the part records it under
/// the part's lock, and the set reads it under the set's lock without
/// taking the part's. It also keeps whether the part is held through the
/// shared connection: such a part, once reclaimed, is kept for its holder
/// until the holder gives it back.
pub struct LockedStreamEnd<X> {
    end: Mutex<X>,
    done: AtomicBool,
    held: AtomicBool,
}

impl<X> LockedStreamEnd<X> {
    fn new(end: X) -> Self {
        Self {
            end: Mutex::new(end),
            done: AtomicBool::new(false),
            held: AtomicBool::new(false),
        }
    }

    /// The part is held through the shared connection from now on: set
    /// under the set's lock, before the part is handed out.
    fn hold(&self) {
        self.held.store(true, Ordering::Release);
    }

    /// The holder gave the part back: it is not kept once reclaimed.
    fn let_go(&self) {
        self.held.store(false, Ordering::Release);
    }

    /// Whether the part is held through the shared connection.
    fn is_held(&self) -> bool {
        self.held.load(Ordering::Acquire)
    }

    /// The part, for one operation. Taken under no lock of the set; the
    /// lock of the connection's receive flow controller may be taken under
    /// it.
    pub fn lock(&self) -> MutexGuard<'_, X> {
        lock(&self.end)
    }

    /// Whether the part was found done; read without the part's lock.
    fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    /// Record whether the part is done, `end` being what its lock holds:
    /// called under that lock after a change, before the lock is let go.
    fn note_done(&self, end: &X)
    where
        X: PartDone,
    {
        if end.is_done() {
            self.done.store(true, Ordering::Release);
        }
    }
}

impl<X> fmt::Debug for LockedStreamEnd<X> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedStreamEnd").finish_non_exhaustive()
    }
}

// ---- the set ----

/// What the set and its handles share, with the handle `H` of the
/// strategy's intake everything of the set publishes through.
struct StreamSetShare<Lc, K, H, Rs: StreamResets, P, E> {
    /// How the layer ended, once the driver panicked: only marked, with
    /// the state under the locks left as the panic left it. Every operation
    /// of the application looks at it first, under the lock its waker is
    /// kept under.
    panic_end: OnceLock<LayerEnd<Lc>>,
    // Published under the set lock. A direction can take a snapshot without
    // reversing the set -> direction lock order.
    reset_support: Mutex<Rs::PeerSupport>,
    reset_revision: AtomicUsize,
    set: Mutex<SetStateOf<Lc, K, Rs, P>>,
    connection_receive: Mutex<ConnectionReceive<K, P>>,
    /// Whether the peer said it is blocked at the connection's limit in
    /// effect; changed under the lock of `connection_receive`, and read by
    /// small reads, which do not take it.
    peer_blocked: AtomicBool,
    connection_send: Arc<AtomicConnectionSendFlowController>,
    send_buffer_budget: SharedSendBufferBudget,
    writers: crate::shared::writer_wakes::Queue,
    facts: StreamSetFacts<Rs::PeerSupport>,
    config: LockedStreamSetConfig,
    /// The handle the events of the streams are given through.
    events: StreamEvents<E>,
    /// The handle of the strategy's intake the set's intents are published
    /// through, from the driver's side and the application's alike; cloned
    /// by whoever publishes.
    intake: H,
}

/// What the set's lock holds.
type SetStateOf<Lc, K, Rs, P> = SetState<
    Lc,
    K,
    P,
    SendingPart<Lc, K, Rs, P>,
    ReceivingPart<Lc, K, Rs, P>,
    <Rs as StreamResets>::PeerSupport,
>;

impl<Lc, K, Rs: StreamResets, P> SetStateOf<Lc, K, Rs, P> {
    /// The parts of the stream `id` that are in the tables.
    fn parts_of(&self, id: StreamId) -> StreamParts<Lc, K, Rs, P> {
        (
            self.senders.get(&id).cloned(),
            self.receivers.get(&id).cloned(),
        )
    }

    /// Reclaim the stream `id` if each part it has is done: its parts
    /// leave the tables and the ledger records the reclaim, which lets the
    /// peer open one more stream of the type when the stream is the peer's;
    /// a part held through the shared connection goes into the table of the
    /// held parts. Whether a part is done is read from the mark beside its lock
    /// ([`LockedStreamEnd::is_done`]), without taking the lock. Nothing is
    /// reclaimed once the layer ended, nor a stream reclaimed already.
    /// The parts taken out of the tables, if it was reclaimed now.
    fn reclaim_if_done<E: SharedEvents>(
        &mut self,
        id: StreamId,
    ) -> Option<StreamParts<Lc, K, Rs, P>> {
        if self.end.is_some() {
            return None;
        }
        let sending = self.senders.get(&id);
        let receiving = self.receivers.get(&id);
        // invariant: a stream gets every part it has when it is created, and
        // the parts leave the tables together
        debug_assert!(
            id.directionality() == Directionality::Unidirectional
                || sending.is_some() == receiving.is_some(),
            "a bidirectional stream {id} has one part in the tables"
        );
        if sending.is_none() && receiving.is_none() {
            // reclaimed already, by whoever saw both parts done first
            return None;
        }
        if !sending.is_none_or(|part| part.is_done())
            || !receiving.is_none_or(|part| part.is_done())
        {
            return None;
        }
        let parts = (self.senders.remove(&id), self.receivers.remove(&id));
        // Publication can panic before the caller queues either event.
        if let Some(part) = &parts.0 {
            if part.is_held() {
                self.held_senders.insert(id, Arc::clone(part));
            }
            if E::ENABLED {
                self.undelivered_senders.insert(id, Arc::clone(part));
            }
        }
        if let Some(part) = &parts.1 {
            if part.is_held() {
                self.held_receivers.insert(id, Arc::clone(part));
            }
            if E::ENABLED {
                self.undelivered_receivers.insert(id, Arc::clone(part));
            }
        }
        let reclaimed = self.ledger.reclaim(id);
        // invariant: a stream in the tables was opened and created, and is
        // reclaimed only here, when it leaves them
        debug_assert!(
            reclaimed.is_ok(),
            "stream {id} is reclaimed once: {reclaimed:?}"
        );
        Some(parts)
    }
}

/// Whose change of a receiving part it is, which says what follows it
/// (`StreamSetShare::change_receiving_end`).
#[derive(Debug, Clone, Copy)]
enum ReceivingChange {
    /// The last reader is gone and the intake could not defer wakes.
    Unpublished,
    /// The driver's side: a frame reports what it released itself, and nothing
    /// else releases anything.
    Driver,
    /// As [`Driver`](Self::Driver), by the frame that created the stream: the
    /// events stay in the part, for whoever gives those of the parts made
    /// ([`give_events_of_creating_frame`](StreamSetShare::give_events_of_creating_frame)).
    Creating,
    /// An operation of the reader: what it released is reported.
    Reader,
    /// The last reader gives the part up, which releases what it held.
    GivesUp,
}

/// Report to `connection` what the stream of `end` released.
fn report_release<Lc, K, Rs: StreamResets, P: Clone + PartialEq>(
    end: &mut ReceivingEnd<Lc, K, Rs, P>,
    connection: &mut ConnectionReceive<K, P>,
) {
    let released = end.receiver.report_release(&mut connection.flow);
    // invariant: every stream of the set accounts its data with the set's
    // one controller
    debug_assert!(
        released.is_ok(),
        "a stream releases what it accounted: {released:?}"
    );
    end.note_reported();
}

/// The parts of a stream: the sending part, unless the peer opened it
/// unidirectional; the receiving part, unless this side opened it
/// unidirectional.
type StreamParts<Lc, K, Rs, P> = (
    Option<SendingPart<Lc, K, Rs, P>>,
    Option<ReceivingPart<Lc, K, Rs, P>>,
);

/// The part a frame of the peer is for.
struct FramePart<Part, Made> {
    part: Part,
    /// The parts of the stream if the frame created it, whose events are given
    /// once the frame is taken.
    made: Option<Made>,
}

/// The sending part a frame of the peer is for.
type FrameSendingPart<Lc, K, Rs, P> =
    FramePart<SendingPart<Lc, K, Rs, P>, StreamParts<Lc, K, Rs, P>>;

/// The receiving part a frame of the peer is for.
type FrameReceivingPart<Lc, K, Rs, P> =
    FramePart<ReceivingPart<Lc, K, Rs, P>, StreamParts<Lc, K, Rs, P>>;

impl<Lc, K, H, Rs: StreamResets, P, E> StreamSetShare<Lc, K, H, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes,
    E: SharedEvents,
{
    /// Make the parts of `id`, a stream the peer opened, as a frame just
    /// created it or as it is accepted before any frame named it. A
    /// bidirectional stream gets both parts, a unidirectional one its
    /// receiving part. Each part made is an event of the peer's, for the
    /// caller to give once it let the set's lock go
    /// ([`give_events_of_made`](Self::give_events_of_made)).
    fn create_peer_stream(&self, set: &mut SetStateOf<Lc, K, Rs, P>, id: StreamId) {
        let mut receiving = new_receiving_end(&self.facts, id, self.config.receive_abandon_code);
        part_made(&self.events, &mut receiving, EventInitiator::Remote);
        set.receivers
            .insert(id, Arc::new(LockedStreamEnd::new(receiving)));
        if id.directionality() == Directionality::Bidirectional {
            let mut sending = new_sending_end(
                &self.facts,
                &set.granted_by_peer,
                set.peer_reset_support,
                id,
                self.config.send_abandon_code,
                self.config.destination_exhausted_code,
                &self.connection_send,
                &self.send_buffer_budget,
            );
            sending.reset_support = (
                self.reset_revision.load(Ordering::Relaxed),
                set.peer_reset_support,
            );
            part_made(&self.events, &mut sending, EventInitiator::Remote);
            set.senders
                .insert(id, Arc::new(LockedStreamEnd::new(sending)));
        }
    }

    /// The receiving part of `id` for a frame of `frame_type`, once the
    /// frame passed the checks of the streams' identity: made if the frame
    /// creates the stream; `None` when the frame is to be ignored, as the
    /// stream was reclaimed or the layer ended.
    #[allow(clippy::type_complexity)] // a part of four type parameters
    fn receiving_part(
        &self,
        id: StreamId,
        frame_type: ReceivingPartFrameType,
    ) -> Result<Option<FrameReceivingPart<Lc, K, Rs, P>>, StreamSetFrameErrorOf<Rs>> {
        // before the lock, which a panic then lets go before they are woken
        let mut accepting = OnPanic::new(Vec::new(), |tasks| wake_waiting(&self.writers, tasks));
        let mut set = lock(&self.set);
        if set.end.is_some() {
            return Ok(None);
        }
        let (stream, waiting) = set
            .identify(id, |ledger| ledger.on_receiving_part_frame(id, frame_type))
            .context(ReceivingPartFrameSnafu)?;
        *accepting.held() = waiting;
        let created = matches!(stream, IdentifiedStream::Created);
        match stream {
            IdentifiedStream::Created => self.create_peer_stream(&mut set, id),
            IdentifiedStream::Existing => {}
            IdentifiedStream::Reclaimed => return Ok(None),
        }
        let part = set.receivers.get(&id).cloned();
        let made = (E::ENABLED && created).then(|| set.parts_of(id));
        drop(set);
        wake_waiting(&self.writers, accepting.disarm());
        // invariant: a stream gets its parts when it is created or accepted,
        // and leaves the tables only when it is reclaimed
        debug_assert!(part.is_some(), "stream {id} has no receiving part");
        Ok(part.map(|part| FramePart { part, made }))
    }

    /// The sending part of `id` for a frame of `frame_type`, as
    /// [`receiving_part`](Self::receiving_part) finds the receiving part.
    #[allow(clippy::type_complexity)] // a part of four type parameters
    fn sending_part(
        &self,
        id: StreamId,
        frame_type: SendingPartFrameType,
    ) -> Result<Option<FrameSendingPart<Lc, K, Rs, P>>, StreamSetFrameErrorOf<Rs>> {
        // before the lock, which a panic then lets go before they are woken
        let mut accepting = OnPanic::new(Vec::new(), |tasks| wake_waiting(&self.writers, tasks));
        let mut set = lock(&self.set);
        if set.end.is_some() {
            return Ok(None);
        }
        let (stream, waiting) = set
            .identify(id, |ledger| ledger.on_sending_part_frame(id, frame_type))
            .context(SendingPartFrameSnafu)?;
        *accepting.held() = waiting;
        let created = matches!(stream, IdentifiedStream::Created);
        match stream {
            // a bidirectional stream of the peer, opened by a frame for its
            // sending part (RFC 9000 §3.2, §19.5, §19.10)
            IdentifiedStream::Created => self.create_peer_stream(&mut set, id),
            IdentifiedStream::Existing => {}
            IdentifiedStream::Reclaimed => return Ok(None),
        }
        let part = set.senders.get(&id).cloned();
        let made = (E::ENABLED && created).then(|| set.parts_of(id));
        drop(set);
        wake_waiting(&self.writers, accepting.disarm());
        // invariant: as for the receiving part
        debug_assert!(part.is_some(), "stream {id} has no sending part");
        Ok(part.map(|part| FramePart { part, made }))
    }

    /// The sending part of `id` that a frame source writes or takes back
    /// the frames of: `None` once it left the table.
    fn sender_of(&self, id: StreamId) -> Option<SendingPart<Lc, K, Rs, P>> {
        lock(&self.set).senders.get(&id).cloned()
    }

    /// The receiving part of `id`, as [`sender_of`](Self::sender_of).
    fn receiver_of(&self, id: StreamId) -> Option<ReceivingPart<Lc, K, Rs, P>> {
        lock(&self.set).receivers.get(&id).cloned()
    }

    /// The sending part of `id` for its holder through the shared
    /// connection: in its table, or in the table of the held parts once it
    /// was reclaimed; with `forget`, it leaves the latter.
    pub(super) fn held_sender_of(
        &self,
        id: StreamId,
        forget: bool,
    ) -> Option<SendingPart<Lc, K, Rs, P>> {
        let mut set = lock(&self.set);
        if let Some(part) = set.senders.get(&id) {
            return Some(Arc::clone(part));
        }
        if forget {
            set.held_senders.remove(&id)
        } else {
            set.held_senders.get(&id).cloned()
        }
    }

    /// The receiving part of `id` for its holder, as
    /// [`held_sender_of`](Self::held_sender_of).
    pub(super) fn held_receiver_of(
        &self,
        id: StreamId,
        forget: bool,
    ) -> Option<ReceivingPart<Lc, K, Rs, P>> {
        let mut set = lock(&self.set);
        if let Some(part) = set.receivers.get(&id) {
            return Some(Arc::clone(part));
        }
        if forget {
            set.held_receivers.remove(&id)
        } else {
            set.held_receivers.get(&id).cloned()
        }
    }

    /// The sending part of `id` for an operation of its holder through the
    /// shared connection ([`held_sender_of`](Self::held_sender_of)), while
    /// it is held: `None` once the holder gave it back.
    fn held_sending(&self, id: StreamId) -> Option<SendingPart<Lc, K, Rs, P>> {
        self.held_sender_of(id, false).filter(|part| part.is_held())
    }

    /// The receiving part of `id` for an operation of its holder, as
    /// [`held_sending`](Self::held_sending).
    fn held_receiving(&self, id: StreamId) -> Option<ReceivingPart<Lc, K, Rs, P>> {
        self.held_receiver_of(id, false)
            .filter(|part| part.is_held())
    }

    /// Change the sending part of `id` with `change`, on the action of
    /// `trigger`, as [`change_sender`](Self::change_sender) does; nothing
    /// once the part left the table.
    fn with_sender(
        &self,
        id: StreamId,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut H, &mut WriterWakes) -> DataIntentSync,
    ) {
        if let Some(part) = self.sender_of(id) {
            self.change_sender(
                &part,
                id,
                publish,
                trigger,
                |end, publish, data_sync, wakes| *data_sync = change(end, publish, wakes),
            );
        }
    }

    /// Change the receiving part of `id`, as
    /// [`with_sender`](Self::with_sender).
    fn with_receiver(
        &self,
        id: StreamId,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &mut H),
    ) {
        if let Some(part) = self.receiver_of(id) {
            self.change_receiver(&part, id, publish, trigger, change);
        }
    }

    /// Change `part`, the sending part of `id`, with `change`, for the driver's
    /// side ([`change_sending_end`](Self::change_sending_end)).
    fn change_sender<R>(
        &self,
        part: &SendingPart<Lc, K, Rs, P>,
        id: StreamId,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(
            &mut SendingEnd<Lc, K, Rs, P>,
            &mut H,
            &mut DataIntentSync,
            &mut WriterWakes,
        ) -> R,
    ) -> R {
        let _hold = hold_publication(publish);
        self.change_sending_end(part, part.lock(), id, publish, trigger, change)
    }

    /// Change the sending part of `id` with `change`, under the lock of `part`,
    /// which `end` holds, and bring its intents to what is due then; with the
    /// lock let go, reclaim the stream if it is done
    /// ([`reclaim_if_done`](Self::reclaim_if_done)), and wake who the change
    /// has woken. The change of its state is an event on the action of
    /// `trigger`. A change that only lent storage leaves what is due, and
    /// whether the part is done, as it was.
    ///
    /// `change` also gets the publisher to release a written frame's ticket,
    /// the data refresh decision (by default, refresh), and what it has the
    /// writers that wait woken through.
    ///
    /// The events come last, as the [module documentation](self) says, or stay
    /// in the part if `change` notes that the operation goes on. If
    /// `change` or the publisher panics, the rest is done but for the
    /// publishing and the events; only what a loan held that `change` gave
    /// back before it panicked is published.
    fn change_sending_end<R>(
        &self,
        part: &SendingPart<Lc, K, Rs, P>,
        end: MutexGuard<'_, SendingEnd<Lc, K, Rs, P>>,
        id: StreamId,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(
            &mut SendingEnd<Lc, K, Rs, P>,
            &mut H,
            &mut DataIntentSync,
            &mut WriterWakes,
        ) -> R,
    ) -> R {
        let settle = |wakes: &mut WriterWakes| {
            wakes.settle(
                &self.send_buffer_budget,
                &self.connection_send,
                &self.writers,
            );
        };
        let before = state_before(&self.events, &*end);
        let mut wakes = WriterWakes::default();
        // Declared before the cleanup so a panicking withdrawal cannot
        // release the terminal change until after reclaim and settlement.
        let mut deferred = None;
        // If a drop has to publish, release the hold only after unlocking.
        let _hold;
        let unwinding = std::thread::panicking();
        let mut cleanup_hold = None;
        let mut changed = OnPanic::new((end, publish, &mut wakes), |(mut end, publish, wakes)| {
            end.after_change(wakes);
            if wakes.publish_prefix {
                // A prefix was committed before the input or policy panicked.
                // A return already in unwind skipped its entry hold.
                if unwinding {
                    cleanup_hold = hold_publication(publish);
                }
                if !unwinding || cleanup_hold.is_some() {
                    end.sync_intents_after(publish, DataIntentSync::Refresh);
                }
            }
            part.note_done(&end);
            // the lock goes first: a waker runs the code of its task
            drop(end);
            #[cfg(test)]
            if let Some(before) = super::frame_release_tests::BEFORE_RECLAIM.take() {
                before();
            }
            self.reclaim_unpublished(part, id, false);
            settle(wakes);
        });
        let (end, publish, wakes) = changed.held();
        let end = &mut **end;
        let start = end.events_due().position();
        let mut data_sync = DataIntentSync::Refresh;
        // Only the first change after a refresh needs the snapshot lock.
        // Take it under the direction lock, never the set lock.
        if end.reset_support.0 != self.reset_revision.load(Ordering::Acquire) {
            let snapshot = {
                let current = lock(&self.reset_support);
                (self.reset_revision.load(Ordering::Relaxed), *current)
            };
            Rs::set_peer_support(&mut end.sender.composition_mut().termination, snapshot.1);
            end.reset_support = snapshot;
        }
        let result = change(end, publish, &mut data_sync, wakes);
        wakes.publish_prefix = false;
        end.after_change(wakes);
        state_after(&self.events, before, end, trigger);
        let done = !wakes.only_lent && end.is_done();
        if E::ENABLED && done {
            deferred = end.events_due().defer_since(start);
        }
        if !wakes.only_lent {
            if !unwinding {
                end.sync_intents_after(*publish, data_sync);
            } else if end.data.is_none()
                && end.sends()
                && ((end.reset.is_none() && end.reset_due().is_some())
                    || (end.blocked.is_none() && end.sender.stream_data_blocked_limit().is_some())
                    || end.fin_due().is_some()
                    || end.sender.next_segment(&AnyActiveLinkPath).is_some())
            {
                _hold = hold_publication(*publish);
                if _hold.is_some() {
                    end.sync_intents_after(*publish, data_sync);
                }
            }
            part.note_done(end);
        }
        let delivery = (!done && !wakes.goes_on && !unwinding)
            .then(|| self.events.queue(id, end.events_due(), usize::MAX));
        let (end, publish, wakes) = changed.disarm();
        drop(end);
        if done {
            let unsettled = OnPanic::new(wakes, settle);
            let reclaimed = if unwinding {
                self.reclaim_unpublished(part, id, false);
                None
            } else {
                self.reclaim_if_done(id, false, publish)
            };
            settle(unsettled.disarm());
            drop(deferred);
            if E::ENABLED && !unwinding {
                self.give_sender(part.lock());
                self.finish_reclaim(id, reclaimed);
            }
        } else {
            settle(wakes);
        }
        drop(delivery);
        result
    }

    /// Change `part`, the receiving part of `id`, with `change`, for the
    /// driver's side ([`change_receiving_end`](Self::change_receiving_end)).
    fn change_receiver<R>(
        &self,
        part: &ReceivingPart<Lc, K, Rs, P>,
        id: StreamId,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &mut H) -> R,
    ) -> R {
        let _hold = hold_publication(publish);
        let Ok(result) = self.change_receiving_end(
            part,
            part.lock(),
            id,
            publish,
            trigger,
            ReceivingChange::Driver,
            |end, publish, _| Ok::<_, !>(change(end, publish)),
        );
        result
    }

    /// Take a frame of the peer for `found`, the receiving part of `id`, with
    /// `take`, given the part and, under its lock, the receive flow
    /// controller: bring the MAX_DATA intent, as what the part released with
    /// the frame may make one due, and the part's intents to what is due,
    /// have the readers woken, and take the change of its state for the
    /// peer's ([`change_receiving_end`](Self::change_receiving_end)). A frame
    /// the part refuses changes nothing more. The events of the parts the frame
    /// made come then, whether or not it was refused.
    fn take_receiving_frame<Er>(
        &self,
        found: &FrameReceivingPart<Lc, K, Rs, P>,
        id: StreamId,
        publish: &mut H,
        take: impl FnOnce(
            &mut ReceivingEnd<Lc, K, Rs, P>,
            &mut ConnectionReceiveFlowController,
        ) -> Result<(), Er>,
    ) -> Result<(), Er> {
        let _hold = hold_publication(publish);
        let FramePart { part, made } = found;
        let of = match made {
            Some(_) => ReceivingChange::Creating,
            None => ReceivingChange::Driver,
        };
        let taken = self.change_receiving_end(
            part,
            part.lock(),
            id,
            publish,
            EventInitiator::Remote,
            of,
            |end, publish, readers| {
                let mut connection = lock(&self.connection_receive);
                take(end, &mut connection.flow)?;
                end.note_reported();
                *readers = end.take_frame_readers();
                connection.sync_intents(publish);
                Ok(())
            },
        );
        self.give_events_of_creating_frame(id, made.as_ref());
        taken
    }

    /// Take a frame of the peer for `found`, the sending part of `id`, with
    /// `take` ([`change_sender`](Self::change_sender)). The events of the parts
    /// the frame made come last.
    fn take_sending_frame(
        &self,
        found: &FrameSendingPart<Lc, K, Rs, P>,
        id: StreamId,
        publish: &mut H,
        take: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut WriterWakes),
    ) {
        let FramePart { part, made } = found;
        self.change_sender(
            part,
            id,
            publish,
            EventInitiator::Remote,
            |end, _, _, wakes| {
                wakes.goes_on = made.is_some();
                take(end, wakes);
            },
        );
        self.give_events_of_creating_frame(id, made.as_ref());
    }

    /// Change the receiving part of `id` with `change`, under the lock of
    /// `part`, which `end` holds, as
    /// [`change_sending_end`](Self::change_sending_end) a sending part. After
    /// a change of the application (`of`), what the part released is reported
    /// to the receive flow controller, whose lock is taken under the part's,
    /// and the MAX_DATA intent is brought to what is due before the part's
    /// own.
    ///
    /// `change` also gets the publisher, and what the readers it has woken go
    /// into, which comes empty.
    ///
    /// # Errors
    ///
    /// Those of `change`, which changed nothing then: nothing else is done.
    #[allow(clippy::too_many_arguments)] // the change, and where it goes
    fn change_receiving_end<R, Er>(
        &self,
        part: &ReceivingPart<Lc, K, Rs, P>,
        end: MutexGuard<'_, ReceivingEnd<Lc, K, Rs, P>>,
        id: StreamId,
        publish: &mut H,
        trigger: EventInitiator,
        of: ReceivingChange,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &mut H, &mut ReaderWakes) -> Result<R, Er>,
    ) -> Result<R, Er> {
        let gives_up = matches!(of, ReceivingChange::GivesUp | ReceivingChange::Unpublished);
        let releases = gives_up || matches!(of, ReceivingChange::Reader);
        let before = state_before(&self.events, &*end);
        // before the lock, which is let go first
        let mut woken = ReaderWakes::default();
        let mut readers = OnPanic::new(&mut woken, |woken| {
            core::mem::take(woken).notify(&self.writers)
        });
        let mut changed = OnPanic::new(end, |mut end| {
            if releases {
                report_release(&mut end, &mut lock(&self.connection_receive));
            }
            part.note_done(&end);
            drop(end);
            self.reclaim_unpublished(part, id, gives_up);
        });
        let end = &mut **changed.held();
        let result = match change(end, publish, readers.held()) {
            Ok(result) => result,
            Err(error) => {
                drop(changed.disarm());
                return Err(error);
            }
        };
        state_after(&self.events, before, end, trigger);
        // A failed hold cannot safely publish under the direction lock.
        // The cleanup guards still report credit, reclaim and notify.
        if matches!(of, ReceivingChange::Unpublished) {
            return Ok(result);
        }
        if releases {
            let mut connection = lock(&self.connection_receive);
            report_release(end, &mut connection);
            connection.sync_intents(publish);
        }
        end.sync_intents(id, publish);
        part.note_done(end);
        let done = part.is_done();
        let delivery =
            (!done && !matches!(of, ReceivingChange::Creating) && !std::thread::panicking())
                .then(|| self.events.queue(id, end.events_due(), usize::MAX));
        drop(changed.disarm());
        let reclaimed = if done && std::thread::panicking() {
            self.reclaim_unpublished(part, id, gives_up);
            None
        } else {
            done.then(|| self.reclaim_if_done(id, gives_up, publish))
                .flatten()
        };
        readers.disarm();
        woken.notify(&self.writers);
        drop(delivery);
        if done && E::ENABLED {
            if !std::thread::panicking() {
                self.give_receiver(id, part.lock());
            }
            self.finish_reclaim(id, reclaimed);
        }
        Ok(result)
    }

    /// Reclaim the stream `id`, a part of which is done, if each part it has
    /// is; under the set's lock, taken here, and with the MAX_STREAMS it makes
    /// due published. The parts taken out of the tables, if it was reclaimed
    /// now. When the last reader `gives_up` its part, the table of the held
    /// parts keeps it no longer either.
    ///
    /// Called by whoever changed a part of the stream, the driver's side or
    /// the application's, once it let the part's lock go and recorded that
    /// the part is done ([`LockedStreamEnd::note_done`]): the set's lock is
    /// not taken while the changed part is not done, as the stream cannot
    /// be reclaimed then. When both parts of a stream become done, by two
    /// changes that may run at once, whichever of the two takes the set's
    /// lock later finds both done: each part's mark is set before its
    /// changer takes the set's lock, and the set's lock orders the two.
    /// Once the driver panicked, nothing is reclaimed or published: that is
    /// looked at under the set's lock too, as the panic may be marked before
    /// it is taken.
    ///
    /// The parts come back here, to give their last events once the set's lock
    /// is let go ([`finish_reclaim`](Self::finish_reclaim)).
    fn reclaim_if_done(
        &self,
        id: StreamId,
        gives_up: bool,
        publish: &mut H,
    ) -> Option<StreamParts<Lc, K, Rs, P>> {
        if self.panic_end().is_some() {
            return None;
        }
        let _hold = hold_publication(publish);
        // before the lock, which is let go before they are dropped
        let forgotten;
        let reclaimed;
        let mut set = lock(&self.set);
        if self.panic_end().is_some() {
            return None;
        }
        forgotten = gives_up.then(|| set.held_receivers.remove(&id));
        reclaimed = set.reclaim_if_done::<E>(id);
        set.sync_intents(publish);
        drop(set);
        drop(forgotten);
        reclaimed
    }

    /// Reclaim the stream `id` if it is done, `changed` being the part of it
    /// just changed, as a panic of the publisher or of the application's code
    /// unwinds: as [`reclaim_if_done`](Self::reclaim_if_done), but the
    /// publisher, which might panic again, is not called. A MAX_STREAMS made
    /// due here is published the next time the set's intents are brought to
    /// what is due.
    fn reclaim_unpublished<X>(&self, changed: &LockedStreamEnd<X>, id: StreamId, gives_up: bool) {
        if !changed.is_done() || self.panic_end().is_some() {
            return;
        }
        let mut set = lock(&self.set);
        if self.panic_end().is_some() {
            return;
        }
        let forgotten = gives_up.then(|| set.held_receivers.remove(&id));
        let reclaimed = set.reclaim_if_done::<E>(id);
        drop(set);
        drop(forgotten);
        if E::ENABLED {
            self.finish_reclaim(id, reclaimed);
        }
    }

    // ---- the events of the streams ----

    /// The frame that created the stream `id` of the peer, if it `made` its
    /// parts, is taken: give their events, and then those of what it changed.
    fn give_events_of_creating_frame(
        &self,
        id: StreamId,
        made: Option<&StreamParts<Lc, K, Rs, P>>,
    ) {
        let Some(made) = made else {
            return;
        };
        if std::thread::panicking() {
            return;
        }
        self.give_events_of_made(id, EventInitiator::Remote, made);
        if let Some(part) = &made.1 {
            self.give_receiver(id, part.lock());
        }
        if let Some(part) = &made.0 {
            self.give_sender(part.lock());
        }
    }

    /// Give the events of the parts `made` of `id`, just created `by` a side,
    /// under no lock of the set, in the order they were made. What changed a
    /// part since stays in it, for whoever changed it to give.
    fn give_events_of_made(
        &self,
        id: StreamId,
        by: EventInitiator,
        made: &StreamParts<Lc, K, Rs, P>,
    ) {
        if !E::ENABLED || std::thread::panicking() {
            return;
        }
        let give_sending = || {
            if let Some(part) = &made.0 {
                let delivery = self.events.queue(id, part.lock().events_due(), 1);
                drop(delivery);
            }
        };
        if matches!(by, EventInitiator::Local) {
            give_sending();
        }
        if let Some(part) = &made.1 {
            let delivery = self.events.queue(id, part.lock().events_due(), 1);
            drop(delivery);
        }
        if matches!(by, EventInitiator::Remote) {
            give_sending();
        }
    }

    fn give_sender(&self, end: MutexGuard<'_, SendingEnd<Lc, K, Rs, P>>) {
        let id = end.sender.stream_id();
        self.give_part(id, end.last_event_queued, end, |set| {
            set.undelivered_senders.remove(&id)
        });
    }

    fn give_receiver(&self, id: StreamId, end: MutexGuard<'_, ReceivingEnd<Lc, K, Rs, P>>) {
        self.give_part(id, end.last_event_queued, end, |set| {
            set.undelivered_receivers.remove(&id)
        });
    }

    /// Giving drains the ready prefix even if a callback panics. Release
    /// just this part when that prefix included its last event.
    fn give_part<X: PartState>(
        &self,
        id: StreamId,
        last_event_queued: bool,
        mut end: MutexGuard<'_, X>,
        release: impl FnOnce(&mut SetStateOf<Lc, K, Rs, P>) -> Option<Arc<LockedStreamEnd<X>>>,
    ) {
        if std::thread::panicking() {
            return;
        }
        let final_drain = last_event_queued.then(|| self.events.finish_part(end.events_due()));
        if end.events_due().position() == 0 {
            drop(end);
            drop(final_drain);
            return;
        }
        let mut giving = OnPanic::new(end, |mut end| {
            if !last_event_queued || end.events_due().position() != 0 {
                return;
            }
            drop(end);
            let _released = release(&mut lock(&self.set));
        });
        let delivery = self
            .events
            .queue(id, giving.held().events_due(), usize::MAX);
        drop(giving);
        drop(delivery);
        drop(final_drain);
    }

    /// Either the reclaimer or layer end may get here first. Queue each
    /// last state once, behind any events still held by a live exchange.
    fn finish_reclaim(&self, id: StreamId, reclaimed: Option<StreamParts<Lc, K, Rs, P>>) {
        let Some((sending, receiving)) = reclaimed else {
            return;
        };
        if let Some(part) = sending {
            self.finish_sender(&part);
        }
        if let Some(part) = receiving {
            self.finish_receiver(id, &part);
        }
    }

    fn finish_sender(&self, part: &SendingPart<Lc, K, Rs, P>) {
        let mut end = part.lock();
        if !end.last_event_queued {
            part_reclaimed(&self.events, &mut *end);
            end.last_event_queued = true;
        }
        self.give_sender(end);
    }

    fn finish_receiver(&self, id: StreamId, part: &ReceivingPart<Lc, K, Rs, P>) {
        let mut end = part.lock();
        if !end.last_event_queued {
            part_reclaimed(&self.events, &mut *end);
            end.last_event_queued = true;
        }
        self.give_receiver(id, end);
    }

    /// Change what the set's lock holds with `change`, which is given
    /// `publish` too, and bring the connection's intents there to what is
    /// due then.
    fn with_set<R>(
        &self,
        publish: &mut H,
        change: impl FnOnce(&mut SetStateOf<Lc, K, Rs, P>, &mut H) -> R,
    ) -> R {
        let _hold = hold_publication(publish);
        let mut set = lock(&self.set);
        let result = change(&mut set, publish);
        set.sync_intents(publish);
        result
    }

    /// Change what the receive flow controller's lock holds with `change`,
    /// which is given `publish` too, and bring the MAX_DATA intent to what
    /// is due then.
    fn with_connection_receive<R>(
        &self,
        publish: &mut H,
        change: impl FnOnce(&mut ConnectionReceive<K, P>, &mut H) -> R,
    ) -> R {
        let _hold = hold_publication(publish);
        let mut connection = lock(&self.connection_receive);
        let result = change(&mut connection, publish);
        connection.sync_intents(publish);
        result
    }
}

/// `P` is a send parameter the default send buffer orders data by. The
/// peer's frames and the acknowledgments of what this side sent are the
/// peer's actions on a part; what this side writes, the losses it declares
/// and the ends of the strategy's intents are this side's.
///
/// Everything it publishes goes through its intake, `H`; the strategy's
/// publisher it is lent stays as it is.
impl<Lc, K, H, I, Rs: StreamResets, P, E> StreamSet<Lc, I, Rs>
    for LockedStreamSet<Lc, K, H, Rs, P, E>
where
    I: HostSendStrategyTypes,
    K: IntentTicketWithdraw,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents + 'static,
    OffsetMapStreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>:
        StreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>,
{
    type Config = LockedStreamSetConfig;
    type SendParameters = P;
    type Events = E;
    type Intake = H;

    fn new(
        facts: StreamSetFacts<Rs::PeerSupport>,
        config: LockedStreamSetConfig,
        events: E,
        intake: H,
    ) -> Self {
        let set = SetState::new(&facts);
        Self {
            shared: Arc::new(StreamSetShare {
                panic_end: OnceLock::new(),
                reset_support: Mutex::new(facts.peer_reset_support),
                reset_revision: AtomicUsize::new(0),
                set: Mutex::new(set),
                connection_receive: Mutex::new(ConnectionReceive {
                    flow: ConnectionReceiveFlowController::new(
                        facts.granted_to_peer.initial_max_data.get(),
                    ),
                    max_data: None,
                    max_data_lost: false,
                    ended: false,
                }),
                peer_blocked: AtomicBool::new(false),
                connection_send: Arc::new(
                    AtomicConnectionSendFlowController::with_deferred_release_wakes(
                        facts.granted_by_peer.initial_max_data.get(),
                    ),
                ),
                send_buffer_budget: config.send_buffer_limit.budget(),
                writers: Default::default(),
                facts,
                config,
                events: StreamEvents::new(events),
                intake: intake.clone(),
            }),
            intake,
        }
    }

    /// A STREAM frame in a 0-RTT packet marks its stream
    /// ([`StreamReceiver::received_zero_rtt`](sakuya_stream_sets::receive::StreamReceiver::received_zero_rtt))
    /// once the stream took it.
    fn on_stream_frame<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        level: EncryptionLevel,
        frame: StreamFrame<&[u8]>,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let id = frame.stream_id().get();
        let Some(found) = self
            .shared
            .receiving_part(id, ReceivingPartFrameType::Stream)?
        else {
            return Ok(());
        };
        self.shared
            .take_receiving_frame(&found, id, publish, |end, flow| {
                end.receiver
                    .on_stream_frame(frame, flow)
                    .context(StreamSnafu)?;
                if level == EncryptionLevel::ZeroRtt {
                    end.receiver.mark_received_zero_rtt();
                }
                Ok(())
            })
    }

    fn on_reset_stream<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: ResetStreamFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let id = frame.stream_id().get();
        let Some(found) = self
            .shared
            .receiving_part(id, ReceivingPartFrameType::ResetStream)?
        else {
            return Ok(());
        };
        self.shared
            .take_receiving_frame(&found, id, publish, |end, flow| {
                Rs::on_reset_stream(&mut end.receiver, frame, flow).context(ResetStreamSnafu)
            })
    }

    fn on_reset_frame<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: Rs::ResetFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let id = Rs::reset_frame_stream_id(&frame);
        let Some(found) = self
            .shared
            .receiving_part(id, Rs::reset_frame_type(&frame))?
        else {
            return Ok(());
        };
        self.shared
            .take_receiving_frame(&found, id, publish, |end, flow| {
                Rs::on_reset_frame(&mut end.receiver, frame, flow).context(ResetStreamSnafu)
            })
    }

    fn on_stop_sending<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: StopSendingFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let id = frame.stream_id().get();
        if let Some(found) = self
            .shared
            .sending_part(id, SendingPartFrameType::StopSending)?
        {
            self.shared
                .take_sending_frame(&found, id, publish, |end, wakes| {
                    end.with_possible_reset(|sender| {
                        sender.on_stop_sending(frame.application_error_code().get());
                    });
                    end.wake_writers(wakes);
                });
        }
        Ok(())
    }

    /// A larger limit clears the DATA_BLOCKED signal of a lower one.
    fn on_max_data<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: MaxDataFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        self.shared
            .connection_send
            .on_max_data(frame.maximum_data().get());
        let limit = self.shared.connection_send.limit();
        self.shared.with_set(publish, |set, _| {
            set.connection.data_blocked_signal.on_limit_raised(limit);
        });
        Ok(())
    }

    fn on_max_stream_data<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: MaxStreamDataFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let id = frame.stream_id().get();
        if let Some(found) = self
            .shared
            .sending_part(id, SendingPartFrameType::MaxStreamData)?
        {
            self.shared
                .take_sending_frame(&found, id, publish, |end, wakes| {
                    end.raise_stream_limit(frame.maximum_stream_data().get(), wakes);
                });
        }
        Ok(())
    }

    /// A limit that does not grow is ignored (RFC 9000 §19.11). Those who
    /// wait to open are woken once the set's lock is let go.
    fn on_max_streams<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: MaxStreamsFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let mut waiting = OnPanic::new(super::credit::Waiting::default(), |tasks| {
            wake_waiting(&self.shared.writers, tasks)
        });
        self.shared.with_set(publish, |set, _| {
            *waiting.held() = set.on_max_streams(&frame);
        });
        wake_waiting(&self.shared.writers, waiting.disarm());
        Ok(())
    }

    /// Blocked at the limit in effect, the peer is given what was released
    /// since, or what is released next, without waiting for half a window.
    fn on_data_blocked<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: DataBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let shared = &*self.shared;
        shared.with_connection_receive(&mut self.intake, |connection, _| {
            connection.on_data_blocked(&frame);
            if frame.maximum_data().get() == connection.flow.limit() {
                shared.peer_blocked.store(true, Ordering::Relaxed);
            }
        });
        Ok(())
    }

    fn on_stream_data_blocked<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: StreamDataBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let id = frame.stream_id().get();
        if let Some(FramePart { part, made }) = self
            .shared
            .receiving_part(id, ReceivingPartFrameType::StreamDataBlocked)?
        {
            // it changes no state: the one event the part may have is that it
            // was made
            self.shared
                .change_receiver(&part, id, publish, EventInitiator::Remote, |end, _| {
                    end.receiver
                        .on_stream_data_blocked(frame.maximum_stream_data().get());
                });
            self.shared.give_events_of_creating_frame(id, made.as_ref());
        }
        Ok(())
    }

    /// The default policies send nothing for it; it changes nothing. A
    /// limit beyond 2^60 is refused when the frame is read (RFC 9000
    /// §19.14).
    fn on_streams_blocked<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        _: StreamsBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        Ok(())
    }

    /// The end is marked in what the set shares with its handles, and who
    /// waits is woken; nothing else changes.
    fn driver_panicked(&mut self, end: LayerEnd<Lc>) {
        self.shared.driver_panicked(end);
    }

    fn update_congestion_window(&mut self, window: usize) {
        let shared = &self.shared;
        shared
            .config
            .send_buffer_limit
            .follow_congestion_window(&shared.send_buffer_budget, window);
    }

    /// Under the set's lock, then each part's; the limits grow as
    /// MAX_DATA, MAX_STREAM_DATA and MAX_STREAMS make them.
    fn peer_transport_parameters_known<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        granted_by_peer: FlowControlParameters,
        peer_reset_support: Rs::PeerSupport,
    ) {
        let publish = &mut self.intake;
        let shared = &self.shared;
        // Credit is observable as soon as the atomic limit changes. A
        // woken writer can abandon its stream before this call returns.
        {
            // New streams copy the support and revision under this same lock.
            let mut set = lock(&shared.set);
            if set.end.is_some() {
                return;
            }
            let mut current = lock(&shared.reset_support);
            let next = shared
                .reset_revision
                .load(Ordering::Relaxed)
                .checked_add(1)
                .expect("peer parameter revision exhausted");
            set.peer_reset_support = peer_reset_support;
            *current = peer_reset_support;
            shared.reset_revision.store(next, Ordering::Release);
        }
        // before the set's lock is taken: a larger limit wakes the writes
        // that wait for credit
        shared
            .connection_send
            .on_max_data(granted_by_peer.initial_max_data.get());
        let limit = shared.connection_send.limit();
        let mut waiting = OnPanic::new(super::credit::Waiting::default(), |tasks| {
            wake_waiting(&self.shared.writers, tasks)
        });
        let senders = shared.with_set(publish, |set, _| {
            if set.end.is_some() {
                return Vec::new();
            }
            *waiting.held() = set.peer_parameters_known(&granted_by_peer, peer_reset_support);
            set.connection.data_blocked_signal.on_limit_raised(limit);
            set.senders
                .iter()
                .map(|(id, part)| (*id, Arc::clone(part)))
                .collect::<Vec<_>>()
        });
        wake_waiting(&self.shared.writers, waiting.disarm());
        for (id, part) in senders {
            let limit = shared.facts.send_limit(&granted_by_peer, id);
            shared.change_sender(
                &part,
                id,
                publish,
                EventInitiator::Remote,
                |end, _, _, wakes| {
                    end.raise_stream_limit(limit, wakes);
                },
            );
        }
    }

    /// The end is kept first, under the set's lock; each part hears of it
    /// afterwards, under its own lock. Only the first end is kept. The
    /// intents are withdrawn through the set's intake: nothing of the layer
    /// is sent any more.
    fn layer_ended<Ij, Kp>(&mut self, _: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>) {
        let publish = &mut self.intake;
        let _hold = hold_publication(publish);
        let (waiting, mut senders, receivers, pending_senders, pending_receivers) = {
            let mut set = lock(&self.shared.set);
            let Some(waiting) = set.layer_ended(end.clone(), publish) else {
                return;
            };
            (
                waiting,
                set.senders.values().cloned().collect::<Vec<_>>(),
                set.receivers
                    .values()
                    .chain(set.held_receivers.values())
                    .cloned()
                    .collect::<Vec<_>>(),
                core::mem::take(&mut set.undelivered_senders),
                core::mem::take(&mut set.undelivered_receivers),
            )
        };
        wake_waiting(&self.shared.writers, waiting);
        lock(&self.shared.connection_receive).layer_ended(publish);
        // An active part whose writer is gone can have earlier events
        // to give, but it has not been reclaimed.
        let mut drains = Vec::new();
        senders.retain(|sender| {
            let mut wakes = WriterWakes::default();
            let give = {
                let mut part = sender.lock();
                part.layer_ended(end.clone(), publish, &mut wakes);
                if E::ENABLED {
                    drains.extend(self.shared.events.finish_part(part.events_due()));
                }
                E::ENABLED && part.writer_gone && part.events_due().position() != 0
            };
            wakes.settle(
                &self.shared.send_buffer_budget,
                &self.shared.connection_send,
                &self.shared.writers,
            );
            give
        });
        for receiver in receivers {
            let readers = {
                let mut part = receiver.lock();
                let readers = part.layer_ended(end.clone(), publish);
                if E::ENABLED {
                    drains.extend(self.shared.events.finish_part(part.events_due()));
                }
                readers
            };
            readers.notify(&self.shared.writers);
        }
        self.shared.send_buffer_budget.wake_all();
        for sender in senders {
            self.shared.give_sender(sender.lock());
        }
        for part in pending_senders.into_values() {
            self.shared.finish_sender(&part);
        }
        for (id, part) in pending_receivers {
            self.shared.finish_receiver(id, &part);
        }
        drop(drains);
    }

    fn supply_stream<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        urgency: Urgency,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        let Some(part) = self.shared.sender_of(stream_id) else {
            return Supplied::Open(packet);
        };
        self.shared.change_sender(
            &part,
            stream_id,
            publish,
            EventInitiator::Local,
            |end, _, _, _| end.write_stream(urgency, packet),
        )
    }

    fn supply_reset_stream<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<ResetStreamSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        let Some(part) = self.shared.sender_of(stream_id) else {
            return Supplied::Open(packet);
        };
        self.shared.change_sender(
            &part,
            stream_id,
            publish,
            EventInitiator::Local,
            |end, publish, _, _| end.write_reset_stream(publish, packet),
        )
    }

    fn supply_stop_sending<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StopSendingSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        let Some(part) = self.shared.receiver_of(stream_id) else {
            return Supplied::Open(packet);
        };
        self.shared.change_receiver(
            &part,
            stream_id,
            publish,
            EventInitiator::Local,
            |end, publish| end.write_stop_sending(publish, stream_id, packet),
        )
    }

    fn supply_max_data<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxDataSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        let shared = &*self.shared;
        shared.with_connection_receive(publish, |connection, publish| {
            let before = connection.flow.limit();
            let supplied = connection.write_max_data(publish, packet);
            if connection.flow.limit() > before {
                shared.peer_blocked.store(false, Ordering::Relaxed);
            }
            supplied
        })
    }

    fn supply_max_stream_data<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamDataSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        let Some(part) = self.shared.receiver_of(stream_id) else {
            return Supplied::Open(packet);
        };
        self.shared.change_receiver(
            &part,
            stream_id,
            publish,
            EventInitiator::Local,
            |end, publish| end.write_max_stream_data(publish, stream_id, packet),
        )
    }

    fn supply_max_streams<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        directionality: Directionality,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamsSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        self.shared.with_set(publish, |set, publish| {
            set.write_max_streams(publish, directionality, packet)
        })
    }

    fn supply_data_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DataBlockedSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        self.shared.with_set(publish, |set, publish| {
            set.write_data_blocked(publish, packet)
        })
    }

    fn supply_stream_data_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamDataBlockedSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        let Some(part) = self.shared.sender_of(stream_id) else {
            return Supplied::Open(packet);
        };
        self.shared.change_sender(
            &part,
            stream_id,
            publish,
            EventInitiator::Local,
            |end, publish, _, _| end.write_stream_data_blocked(publish, packet),
        )
    }

    fn supply_streams_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        directionality: Directionality,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamsBlockedSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        self.shared.with_set(publish, |set, publish| {
            set.write_streams_blocked(publish, directionality, packet)
        })
    }

    /// The acknowledgment of a STREAM frame's data and FIN, or of a reset
    /// frame, may make the sending part done; the others change
    /// nothing but the STREAM_DATA_BLOCKED signal's record.
    fn on_frame_delivered<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) {
        let mut host = LockedFeedback {
            shared: &self.shared,
            publish: &mut self.intake,
        };
        feedback::on_frame_delivered(&mut host, summary);
    }

    /// What a lost frame carried is sent again as its owner has it now
    /// (RFC 9000 §13.3): a stream's data and FIN while they are not
    /// acknowledged; a RESET_STREAM while the sending part is not done; a
    /// STOP_SENDING while the receiving part still needs it; the limit in
    /// effect of a MAX_DATA, MAX_STREAM_DATA or MAX_STREAMS, which is never
    /// lower than the one lost, while it is still advertised; a BLOCKED
    /// frame while the sender is still blocked at its limit.
    fn on_frame_lost<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) {
        let mut host = LockedFeedback {
            shared: &self.shared,
            publish: &mut self.intake,
        };
        feedback::on_frame_lost(&mut host, summary);
    }

    /// The ticket of the intent is ended and forgotten; a stream's data
    /// lets its destination fall back first. Then what is due is published
    /// again.
    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        key: StreamIntentKey,
        cause: Unfulfilled,
    ) {
        let mut host = LockedFeedback {
            shared: &self.shared,
            publish: &mut self.intake,
        };
        feedback::on_intent_unfulfilled(&mut host, key, cause);
    }
}

struct LockedFeedback<'a, Lc, K, H, Rs: StreamResets, P, E> {
    shared: &'a StreamSetShare<Lc, K, H, Rs, P, E>,
    publish: &'a mut H,
}

impl<Lc, K, H, Rs: StreamResets, P, E> StreamFeedbackHost<Lc, K, Rs, P, H>
    for LockedFeedback<'_, Lc, K, H, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes,
    E: SharedEvents,
{
    fn on_sending_end(
        &mut self,
        id: StreamId,
        trigger: EventInitiator,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut H, &mut WriterWakes) -> DataIntentSync,
    ) {
        self.shared.with_sender(id, self.publish, trigger, change);
    }

    fn on_receiving_end(
        &mut self,
        id: StreamId,
        trigger: EventInitiator,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &mut H),
    ) {
        self.shared.with_receiver(id, self.publish, trigger, change);
    }

    fn on_connection_receive(&mut self, change: impl FnOnce(&mut ConnectionReceive<K, P>, &mut H)) {
        self.shared.with_connection_receive(self.publish, change);
    }

    fn on_connection_frame_lost(&mut self, summary: &StreamSetFrameSummary) {
        let connection_send = &self.shared.connection_send;
        self.shared.with_set(self.publish, |set, _| {
            set.connection_frame_lost(summary, connection_send);
        });
    }

    fn on_connection_intents(&mut self, change: impl FnOnce(&mut ConnectionIntents<K, P>, &mut H)) {
        self.shared.with_set(self.publish, |set, publish| {
            change(&mut set.connection, publish)
        });
    }
}

impl<Lc, K, H, Rs: StreamResets, P, E> super::credit::LayerNotifications
    for LockedStreamSet<Lc, K, H, Rs, P, E>
{
    fn hold_notifications(&self) -> Option<crate::shared::writer_wakes::Hold> {
        Some(self.shared.writers.hold())
    }
}

/// Drop the publisher's hold outside the locks, isolating executor code
/// on either edge when cleanup already has a panic in flight.
fn hold_publication<H: HoldWakes>(publish: &H) -> Option<impl Drop + use<H>> {
    crate::shared::writer_wakes::isolate(|| publish.hold_wakes()).map(|guard| {
        OnPanic::new(guard, |guard| {
            crate::shared::writer_wakes::isolate(|| drop(guard));
        })
    })
}
