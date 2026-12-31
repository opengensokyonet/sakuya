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
/// application writes and reads (see [`SharedEvents`]). Changes are recorded
/// and transferred to a single drainer under the direction's lock. Event
/// callbacks run after all locks are released and the outermost enclosing
/// connection or application borrow has ended.
pub struct LockedStreamSet<Lc, K, H, Rs: StreamResets, P = Urgency, E = NoEvents> {
    shared: Arc<StreamSetShare<Lc, K, H, Rs, P, E>>,
    /// A clone of the handle in `shared`, for the driver's side to publish
    /// through without cloning it each time.
    intake: H,
}

impl<Lc, K, H, Rs: StreamResets, P, E> LockedStreamSet<Lc, K, H, Rs, P, E> {
    #[cfg(test)]
    pub(super) fn event_batches(&self) -> super::delivery::Queue<E> {
        self.shared.events.batches.clone()
    }

    pub(super) fn use_writer_queue(
        &mut self,
        queue: crate::shared::writer_wakes::Queue,
        events: super::delivery::Queue<E>,
    ) {
        // Installed immediately after construction, before any share exists.
        let shared = Arc::get_mut(&mut self.shared).expect("new stream set");
        shared.writers = queue;
        shared.events.batches = events;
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
    // Published before any withdrawal or direction notification. Separate
    // from panic_end so unwind cleanup can still drain outstanding waits.
    normal_end: OnceLock<LayerEnd<Lc>>,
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
    fn event_scope(&self) -> Option<super::delivery::Scope> {
        self.shared.events.scope()
    }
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

mod changes;
mod protocol;
mod reclaim;

mod parts;
