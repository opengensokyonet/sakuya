//! The stream set without locks: the streams held directly by the set, which
//! is lent to whoever acts on it, and reached only through the shared
//! connection ([`OwnedStreamSet`]).
//!
//! The set keeps what [`LockedStreamSet`](super::locked::LockedStreamSet)
//! keeps under its locks, the streams' identity, the tables of the parts,
//! how many of the peer's streams were accepted, the end of the layer, the
//! connection's frames and its receive flow controller, as plain values:
//! whoever acts on the set has it to itself, the driver's side with a frame,
//! a supply, an acknowledgment or a loss, the application's with an
//! operation of a capability through the shared connection. Each of them
//! is lent the send strategy's publisher, publishes every intent through
//! it ([`PlacedPublisher`]), and keeps its key tickets
//! ([`PublishedTicketOf`]); whoever lent the publisher hands on what changed
//! there. The connection's send flow controller is the one the sending
//! parts share by atomic counters, as in the locked set.
//!
//! Whoever changes a part brings the intents of what it changed to what is
//! due now (`sync_intents`), as the locked set does, with the same logic
//! (`set_state`); whoever waits keeps its waker in the
//! part or the set. A write clones the executor's waker only if it waits.
//! Its clone must not reenter the borrowed connection. Waking and dropping
//! the writer's waker wait until the borrow ends.
//!
//! A stream is reclaimed once each part it has is done, by whoever changed
//! the part that made it so; a part held through the shared connection
//! goes into the table of the held parts with its last result, until its
//! holder gives it back. Every part is held so, as nothing else reaches it;
//! once it was given back, the set forgets it, and an operation that names
//! it reports an end of the layer it does not know.
//!
//! When the driver panicked, the layer's end is only marked
//! ([`StreamSet::driver_panicked`]): who waits is woken, and every
//! operation of the application reports the end without changing anything.

pub mod ends;
mod held_ends;
#[cfg(test)]
mod tests;

use alloc::sync::Arc;
use core::{
    fmt,
    marker::PhantomData,
    num::NonZeroUsize,
    task::{Context, Poll, Waker},
};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_wire_v1::frame::write::InFlightClass;

use bytes::{Buf, BufMut, Bytes};
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    connection_receive_flow::ConnectionReceiveFlowController,
    connection_send_credit::{
        AtomicConnectionCreditReservation, AtomicConnectionSendFlowController,
        ConnectionSendFlowController,
    },
    receive::read::ReadOutcome,
    send::{
        flow_control::SharedSendBufferBudget,
        write::{WriteError, WriteOutcome, WriteReport, WriteWait},
    },
    send_buffer::{StreamSendBuffer, offset_map::OffsetMapStreamSendBuffer},
    send_options::{
        destination::{AnyActiveLinkPath, Unfulfilled},
        urgency::{SendUrgency, Urgency},
    },
    stream_id_ledger::{IdentifiedStream, ReceivingPartFrameType, SendingPartFrameType},
};
use sakuya_var_int::VarInt;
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

use super::{
    FlowControlParameters, ReceivingPartFrameSnafu, ResetStreamSnafu, SendBufferLimit,
    SendingPartFrameSnafu, StreamSet, StreamSetFacts, StreamSetFrameErrorOf, StreamSnafu,
    StreamWaiter, StreamWaiterToken,
    feedback::{self, StreamFeedbackHost},
    held_part_gone,
    lending::{LoanExchange, LoanOf},
    native_set::peer_reset_support::PeerResetSupport,
    send::{
        DataBlockedSummary, MaxDataSummary, MaxStreamDataSummary, MaxStreamsSummary,
        ResetStreamSummary, StopSendingSummary, StreamDataBlockedSummary, StreamIntent,
        StreamIntentKey, StreamSetFrameSummary, StreamSummary, StreamsBlockedSummary,
    },
    set_state::{
        ChunkOf, ConnectionIntents, ConnectionReceive, DataIntentSync, EventsDue, MarkerOf,
        OnPanic, PartDone, PartState, ReadErrorOf, ReaderWakes, ReceivingEnd, SendingEnd, SetState,
        SharedWaiting, StreamEvents, WaitSlot, WriteLimitReasonOf, WriterWakes, max_data_frame,
        new_receiving_end, new_sending_end, part_made, part_reclaimed, read_block, read_count,
        state_after, state_before, waits_for_shared, wake_waiting,
    },
};
use crate::{
    feedback::InjectSummary,
    send_strategy::{IntentPublisher, PlacedPublisher, PublishOutcome, PublishTo, SendIntent},
    v1::{
        application_handles::established_layer::TryOpenStreamError,
        events::{EventInitiator, NoEvents, SharedEvents},
        send_planning::{
            ComponentIntake, ComponentPublishing, HostSendStrategyTypes, PublishedTicketOf,
            StrategyPublisherForTicket, StrategyPublisherOf,
        },
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

/// The stream set without locks: the streams held directly by the set,
/// reached only through the shared connection; see the [module
/// documentation](self).
///
/// `Lc` is the type of this endpoint's reason for closing, `K` the ticket
/// of a stream intent, which the send strategy's publisher gives, `Rs` how
/// its streams are reset ([`StreamResets`]), and `P` the parameters
/// application data is sent with, by default an [`Urgency`]; all data goes
/// to [`AnyActiveLinkPath`]. Of the peer's resets it takes RESET_STREAM,
/// and RESET_STREAM_AT where its streams reset reliably (with the package
/// `sakuya_connection_reset_stream_at`).
///
/// `E` is the handle the events of its streams are given through, by
/// default [`NoEvents`], as for the locked set.
pub struct OwnedStreamSet<Lc, K, Rs: StreamResets, P = Urgency, E = NoEvents> {
    set: OwnedSetStateOf<Lc, K, Rs, P>,
    connection_receive: ConnectionReceive<K, P>,
    connection_send: Arc<AtomicConnectionSendFlowController>,
    send_buffer_budget: SharedSendBufferBudget,
    pub(super) writers: crate::shared::writer_wakes::Queue,
    facts: StreamSetFacts<Rs::PeerSupport>,
    config: OwnedStreamSetConfig,
    /// The handle the events of the streams are given through.
    pub(super) events: StreamEvents<E>,
    /// How the layer ended, once the driver panicked: only marked, with
    /// the rest left as the panic left it.
    panic_end: Option<LayerEnd<Lc>>,
}

/// One part of one stream as the set holds it: the sending or the
/// receiving part `X`, and whether it is held through the shared
/// connection, from when it is handed out until its holder gives it back.
struct OwnedStreamEnd<X> {
    end: X,
    held: bool,
}

impl<X> OwnedStreamEnd<X> {
    /// `end`, held from now on.
    fn held(end: X) -> Self {
        Self { end, held: true }
    }
}

/// The sending part of a stream as the set holds it.
type OwnedSending<Lc, K, Rs, P> = OwnedStreamEnd<SendingEnd<Lc, K, Rs, P>>;

/// The receiving part of a stream as the set holds it.
type OwnedReceiving<Lc, K, Rs, P> = OwnedStreamEnd<ReceivingEnd<Lc, K, Rs, P>>;

/// What the set keeps of its streams as a whole.
type OwnedSetStateOf<Lc, K, Rs, P> = SetState<
    Lc,
    K,
    P,
    OwnedSending<Lc, K, Rs, P>,
    OwnedReceiving<Lc, K, Rs, P>,
    <Rs as StreamResets>::PeerSupport,
>;

/// Where an operation finds the part it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Find {
    /// In its table: the driver's side, which takes nothing of a stream
    /// once it was reclaimed.
    Table,
    /// In its table or in the table of the held parts, while it is held:
    /// the holder's operations.
    Held,
}

/// The kind of [`OwnedStreamSet`] whose data is sent with the parameters
/// `P`, by default an [`Urgency`].
pub struct OwnedStreamSetFamily<P = Urgency>(PhantomData<fn() -> P>);

impl<P> fmt::Debug for OwnedStreamSetFamily<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnedStreamSetFamily")
    }
}

impl<P> super::StreamSetFamily for OwnedStreamSetFamily<P>
where
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    OffsetMapStreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>:
        StreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>,
{
    type Config = OwnedStreamSetConfig;
    type SendParameters = P;
    type Set<Lc, I: HostSendStrategyTypes, X: StreamResets, E: SharedEvents + Clone + 'static>
        = OwnedStreamSet<Lc, <Self as ComponentPublishing<I, StreamIntent<P>>>::Ticket, X, P, E>
    where
        Self: ComponentPublishing<I, StreamIntent<P>>;
}

/// The set is held only through the shared connection: it publishes
/// through the strategy's publisher it is lent, and keeps that publisher's
/// tickets, for any strategy types.
impl<I, P> ComponentPublishing<I, StreamIntent<P>> for OwnedStreamSetFamily<P>
where
    I: HostSendStrategyTypes,
    StrategyPublisherOf<I>: PublishOutcome<StreamIntent<P>, AnyActiveLinkPath>,
{
    type Ticket = PublishedTicketOf<I, StreamIntent<P>>;
    type Intake = ();
}

/// It asks the core for nothing; `Idx` is where the publisher takes the
/// stream intents.
impl<I, P, Idx> ComponentIntake<I, StreamIntent<P>, Idx> for OwnedStreamSetFamily<P>
where
    I: HostSendStrategyTypes,
    StreamIntent<P>: SendIntent,
    StrategyPublisherOf<I>: PublishTo<StreamIntent<P>, AnyActiveLinkPath, Idx>,
{
    fn intake(_: &mut I::Strategy) -> Self::Intake {}
}

/// What [`OwnedStreamSet`] is configured with: the error codes of the
/// resets and STOP_SENDING frames the default policies of its streams send
/// by themselves (each `0` by default), and the connection-wide limit on
/// the bytes written and not yet acknowledged (one that follows the
/// congestion window by default).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnedStreamSetConfig {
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

impl<Lc, K, Rs: StreamResets, P, E> fmt::Debug for OwnedStreamSet<Lc, K, Rs, P, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedStreamSet").finish_non_exhaustive()
    }
}

/// The table entry of `id` among `table` and `held`, as `find` says.
fn found<'a, X>(
    table: &'a mut alloc::collections::BTreeMap<StreamId, OwnedStreamEnd<X>>,
    held: &'a mut alloc::collections::BTreeMap<StreamId, OwnedStreamEnd<X>>,
    id: StreamId,
    find: Find,
) -> Option<&'a mut X> {
    match find {
        Find::Table => table.get_mut(&id).map(|part| &mut part.end),
        Find::Held => table
            .get_mut(&id)
            .or_else(|| held.get_mut(&id))
            .filter(|part| part.held)
            .map(|part| &mut part.end),
    }
}

impl<Lc, K, Rs: StreamResets, P, E> super::credit::StreamLimits
    for OwnedStreamSet<Lc, K, Rs, P, E>
{
    fn can_open(&self, dir: Directionality) -> bool {
        let set = &self.set;
        set.ledger.local_opened(dir) < set.ledger.local_limit(dir).get()
    }
    fn peer_limit(&self, dir: Directionality) -> sakuya_wire_v1::stream_count::StreamCount {
        self.set.ledger.peer_limit(dir)
    }
    fn observe(
        &mut self,
        dir: Directionality,
        waker: &core::task::Waker,
    ) -> Option<sakuya_stream_v1::waker_registration::WakerRegistration> {
        self.set.observe(dir, waker, &self.writers)
    }
}

impl<Lc, K, Rs: StreamResets, P, E> PeerResetSupport for OwnedStreamSet<Lc, K, Rs, P, E> {
    type Support = Rs::PeerSupport;

    fn peer_reset_support(&self) -> Rs::PeerSupport {
        self.set.peer_reset_support
    }
}

/// Everything the set does, over whatever it publishes through, `H`: the
/// strategy's publisher placed for the stream intents when it is lent one
/// ([`StreamSet`]), or anything else that publishes them.
impl<Lc, K, Rs: StreamResets, P, E> OwnedStreamSet<Lc, K, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    /// The set of a layer, as [`StreamSet::new`] makes it.
    fn made(facts: StreamSetFacts<Rs::PeerSupport>, config: OwnedStreamSetConfig, events: E) -> Self
    where
        E: 'static,
    {
        Self {
            set: SetState::new(&facts),
            connection_receive: ConnectionReceive {
                flow: ConnectionReceiveFlowController::new(
                    facts.granted_to_peer.initial_max_data.get(),
                ),
                max_data: None,
                max_data_lost: false,
                ended: false,
            },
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
            panic_end: None,
        }
    }

    /// Reclaim the stream `id` if each part it has is done: they leave the
    /// tables, their last states going into `due`, and the ledger records the
    /// reclaim, which lets the peer open one more stream of the type when
    /// the stream is the peer's; a part that is held goes into the table of
    /// the held parts. Then the connection's intents are brought to what is
    /// due. Nothing is reclaimed once the layer ended or the driver
    /// panicked, nor a stream reclaimed already.
    ///
    /// A panic of the publisher before this leaves a stream that is done in the
    /// tables until its next change: whoever lends this set for an operation
    /// that panics gives the connection up.
    fn reclaim_if_done<H>(
        set: &mut OwnedSetStateOf<Lc, K, Rs, P>,
        events: &StreamEvents<E>,
        due: &mut EventsDue,
        panicked: bool,
        id: StreamId,
        publish: &mut H,
    ) where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        if panicked || set.end.is_some() {
            return;
        }
        let sending = set.senders.get(&id);
        let receiving = set.receivers.get(&id);
        // invariant: a stream gets every part it has when it is created, and
        // the parts leave the tables together
        debug_assert!(
            id.directionality() == Directionality::Unidirectional
                || sending.is_some() == receiving.is_some(),
            "a bidirectional stream {id} has one part in the tables"
        );
        if sending.is_none() && receiving.is_none()
            || !sending.is_none_or(|part| part.end.is_done())
            || !receiving.is_none_or(|part| part.end.is_done())
        {
            return;
        }
        if let Some(mut part) = set.senders.remove(&id) {
            part_reclaimed(events, &mut part.end);
            due.append(&mut part.end.events_due().take_ready());
            if part.held {
                set.held_senders.insert(id, part);
            }
        }
        if let Some(mut part) = set.receivers.remove(&id) {
            part_reclaimed(events, &mut part.end);
            due.append(part.end.events_due());
            if part.held {
                set.held_receivers.insert(id, part);
            }
        }
        let reclaimed = set.ledger.reclaim(id);
        // invariant: a stream in the tables was opened and created, and is
        // reclaimed only here, when it leaves them
        debug_assert!(
            reclaimed.is_ok(),
            "stream {id} is reclaimed once: {reclaimed:?}"
        );
        set.sync_intents(publish);
    }

    // ---- the streams' identity ----

    /// Make the parts of `id`, a stream the peer opened, held from now on, as
    /// a frame just created it or as it is accepted before any frame named
    /// it. A bidirectional stream gets both parts, a unidirectional one its
    /// receiving part. Each part made is an event of the peer's, for the
    /// caller to give last ([`give_events_of_made`](Self::give_events_of_made)).
    fn create_peer_stream(&mut self, id: StreamId) {
        let mut receiving = new_receiving_end(&self.facts, id, self.config.receive_abandon_code);
        part_made(&self.events, &mut receiving, EventInitiator::Remote);
        self.set
            .receivers
            .insert(id, OwnedStreamEnd::held(receiving));
        if id.directionality() == Directionality::Bidirectional {
            let mut sending = self.new_sending(id);
            part_made(&self.events, &mut sending, EventInitiator::Remote);
            self.set.senders.insert(id, OwnedStreamEnd::held(sending));
        }
    }

    /// Make the parts of `id`, a stream this side opens, held from now on:
    /// a bidirectional one gets both, a unidirectional one its sending
    /// part. Each part made is an event of this side's, for the caller to give
    /// last.
    fn create_local_stream(&mut self, id: StreamId) {
        let mut sending = self.new_sending(id);
        part_made(&self.events, &mut sending, EventInitiator::Local);
        self.set.senders.insert(id, OwnedStreamEnd::held(sending));
        if id.directionality() == Directionality::Bidirectional {
            let mut receiving =
                new_receiving_end(&self.facts, id, self.config.receive_abandon_code);
            part_made(&self.events, &mut receiving, EventInitiator::Local);
            self.set
                .receivers
                .insert(id, OwnedStreamEnd::held(receiving));
        }
    }

    /// Give the events of the parts of `id`, just made `by` a side, in the order
    /// they were made.
    fn give_events_of_made(&mut self, id: StreamId, by: EventInitiator) {
        let mut due = self.events_of_made(id, by);
        self.events.give(id, &mut due);
    }

    /// Take the events of the parts of `id`, just made `by` a side, in the order
    /// they were made.
    fn events_of_made(&mut self, id: StreamId, by: EventInitiator) -> EventsDue {
        let mut due = EventsDue::new();
        if !E::ENABLED {
            return due;
        }
        let set = &mut self.set;
        let sending = set.senders.get_mut(&id).map(|part| &mut part.end);
        let receiving = set.receivers.get_mut(&id).map(|part| &mut part.end);
        match by {
            EventInitiator::Local => {
                sending
                    .into_iter()
                    .for_each(|end| due.append(end.events_due()));
                receiving
                    .into_iter()
                    .for_each(|end| due.append(end.events_due()));
            }
            EventInitiator::Remote => {
                receiving
                    .into_iter()
                    .for_each(|end| due.append(end.events_due()));
                sending
                    .into_iter()
                    .for_each(|end| due.append(end.events_due()));
            }
        }
        due
    }

    /// The sending part of `id`, as it is made.
    fn new_sending(&self, id: StreamId) -> SendingEnd<Lc, K, Rs, P> {
        new_sending_end(
            &self.facts,
            &self.set.granted_by_peer,
            self.set.peer_reset_support,
            id,
            self.config.send_abandon_code,
            self.config.destination_exhausted_code,
            &self.connection_send,
            &self.send_buffer_budget,
        )
    }

    // ---- the frames written, and what becomes of them ----

    fn supply_stream_through<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        stream_id: StreamId,
        urgency: Urgency,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamSummary, Idx>,
        Q: PacketPosition,
    {
        let mut packet = Some(packet);
        let supplied = self.change_sending(
            stream_id,
            Find::Table,
            publish,
            EventInitiator::Local,
            |end, _, _, _, _| {
                packet
                    .take()
                    .map(|packet| end.write_stream(urgency, packet))
            },
        );
        supplied
            .flatten()
            .or_else(|| packet.map(Supplied::Open))
            .unwrap_or_else(|| unreachable!("the packet is either written into or given back"))
    }

    fn on_frame_delivered_through<H>(&mut self, publish: &mut H, summary: StreamSetFrameSummary)
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let mut host = OwnedFeedback { set: self, publish };
        feedback::on_frame_delivered(&mut host, summary);
    }

    fn on_frame_lost_through<H>(&mut self, publish: &mut H, summary: StreamSetFrameSummary)
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let mut host = OwnedFeedback { set: self, publish };
        feedback::on_frame_lost(&mut host, summary);
    }

    /// The ticket of the intent is withdrawn and forgotten; a
    /// stream's data lets its destination fall back first. Then what is due
    /// is published again.
    fn on_intent_unfulfilled_through<H>(
        &mut self,
        publish: &mut H,
        key: StreamIntentKey,
        cause: Unfulfilled,
    ) where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let mut host = OwnedFeedback { set: self, publish };
        feedback::on_intent_unfulfilled(&mut host, key, cause);
    }
}

struct OwnedFeedback<'a, Lc, K, Rs: StreamResets, P, E, H> {
    set: &'a mut OwnedStreamSet<Lc, K, Rs, P, E>,
    publish: &'a mut H,
}

impl<Lc, K, Rs: StreamResets, P, E, H> StreamFeedbackHost<Lc, K, Rs, P, H>
    for OwnedFeedback<'_, Lc, K, Rs, P, E, H>
where
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
{
    fn on_sending_end(
        &mut self,
        id: StreamId,
        trigger: EventInitiator,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut H, &mut WriterWakes) -> DataIntentSync,
    ) {
        self.set.change_sending(
            id,
            Find::Table,
            self.publish,
            trigger,
            |end, _, publish, data_sync, wakes| *data_sync = change(end, publish, wakes),
        );
    }

    fn on_receiving_end(
        &mut self,
        id: StreamId,
        trigger: EventInitiator,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &mut H),
    ) {
        self.set.change_receiving(
            id,
            Find::Table,
            false,
            self.publish,
            trigger,
            |end, _, publish, _| {
                change(end, publish);
            },
        );
    }

    fn on_connection_receive(&mut self, change: impl FnOnce(&mut ConnectionReceive<K, P>, &mut H)) {
        change(&mut self.set.connection_receive, self.publish);
        self.set.connection_receive.sync_intents(self.publish);
    }

    fn on_connection_frame_lost(&mut self, summary: &StreamSetFrameSummary) {
        self.set
            .set
            .connection_frame_lost(summary, &self.set.connection_send);
        self.set.set.sync_intents(self.publish);
    }

    fn on_connection_intents(&mut self, change: impl FnOnce(&mut ConnectionIntents<K, P>, &mut H)) {
        change(&mut self.set.set.connection, self.publish);
        self.set.set.sync_intents(self.publish);
    }
}

/// The publisher `publish` placed for the stream intents of the parameters
/// `P` at `Ij`.
fn placed<R, P, Ij>(publish: &mut R) -> PlacedPublisher<'_, R, StreamIntent<P>, Ij> {
    PlacedPublisher::new(publish)
}

impl<Lc, K, Rs: StreamResets, P, E> super::credit::LayerNotifications
    for OwnedStreamSet<Lc, K, Rs, P, E>
{
    fn event_scope(&self) -> Option<super::delivery::Scope> {
        self.events.scope()
    }
    fn hold_notifications(&self) -> Option<crate::shared::writer_wakes::Hold> {
        Some(self.writers.hold())
    }
}

mod holders;
mod input;
mod protocol;

mod changes;
