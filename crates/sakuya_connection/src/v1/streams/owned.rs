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
    events: StreamEvents<E>,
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

    // ---- changing a part ----

    /// Change the sending part of `id`, found as `find` says, with
    /// `change`, which also gets the events, publisher, data refresh
    /// decision (by default, refresh), and what it has the writers that wait
    /// woken through. Bring its intents to what is due, reclaim the stream if
    /// it is done, wake who the change has woken, and then give the events,
    /// the state change on the action of `trigger` among them.
    /// `None` when the part is not found.
    ///
    /// The events come last, as their receiver may panic, or stay in the part if
    /// `change` notes that the operation goes on. If `change` or the
    /// publisher panics, the budget is settled and who waits is woken; the
    /// receiver is not called, and the publisher only for what a loan held
    /// that `change` gave back before it panicked.
    fn change_sending<H, R>(
        &mut self,
        id: StreamId,
        find: Find,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(
            &mut SendingEnd<Lc, K, Rs, P>,
            &StreamEvents<E>,
            &mut H,
            &mut DataIntentSync,
            &mut WriterWakes,
        ) -> R,
    ) -> Option<R>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let Self {
            set,
            events,
            panic_end,
            send_buffer_budget,
            connection_send,
            ..
        } = self;
        let end = found(&mut set.senders, &mut set.held_senders, id, find)?;
        let before = state_before(events, end);
        let settle = |wakes: &mut WriterWakes| {
            wakes.settle(send_buffer_budget, connection_send, &self.writers)
        };
        let mut wakes = WriterWakes::default();
        let mut changed = OnPanic::new((end, publish, &mut wakes), |(end, publish, wakes)| {
            end.after_change(wakes);
            if wakes.publish_prefix {
                // A prefix was committed before the input or policy panicked.
                end.sync_intents_after(publish, DataIntentSync::Refresh);
            }
            settle(wakes);
        });
        let (end, publish, wakes) = changed.held();
        let mut data_sync = DataIntentSync::Refresh;
        let result = change(end, events, publish, &mut data_sync, wakes);
        wakes.publish_prefix = false;
        end.after_change(wakes);
        state_after(events, before, *end, trigger);
        let only_lent = wakes.only_lent;
        if std::thread::panicking() {
            // A dropped view or writer cannot acknowledge a frame. Keep
            // the queue here and let the outstanding STREAM ticket bring
            // the driver back, even when abandonment now requires a reset.
            // With no such ticket a new frame still needs publishing.
            if !only_lent && end.data.is_none() && end.sends() {
                end.sync_intents_after(*publish, data_sync);
            }
            let (_, _, wakes) = changed.disarm();
            settle(wakes);
            return Some(result);
        }
        if !only_lent {
            end.sync_intents_after(*publish, data_sync);
        }
        // what the operation goes on to do comes before them
        let mut due = if wakes.goes_on {
            EventsDue::new()
        } else {
            end.events_due().take_ready()
        };
        let (_, publish, wakes) = changed.disarm();
        let unsettled = OnPanic::new(wakes, settle);
        if !only_lent {
            Self::reclaim_if_done(set, events, &mut due, panic_end.is_some(), id, publish);
        }
        settle(unsettled.disarm());
        events.give(id, &mut due);
        Some(result)
    }

    /// Change the receiving part of `id`, as
    /// [`change_sending`](Self::change_sending) the sending part; `change`
    /// is also given what the receive flow controller is kept with. When
    /// `releases`, what the stream released is reported to the controller
    /// before the intents are brought to what is due, the MAX_DATA one
    /// first. The readers `change` has woken go into what it is given last.
    #[allow(clippy::too_many_arguments)] // the change, and where it goes
    fn change_receiving<H, R>(
        &mut self,
        id: StreamId,
        find: Find,
        releases: bool,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(
            &mut ReceivingEnd<Lc, K, Rs, P>,
            &StreamEvents<E>,
            &mut H,
            &mut ReaderWakes,
        ) -> R,
    ) -> Option<R>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let Self {
            set,
            connection_receive,
            events,
            panic_end,
            ..
        } = self;
        let end = found(&mut set.receivers, &mut set.held_receivers, id, find)?;
        let before = state_before(events, end);
        let mut readers = OnPanic::new(ReaderWakes::default(), |taken: ReaderWakes| {
            taken.notify(&self.writers)
        });
        let result = change(end, events, publish, readers.held());
        state_after(events, before, end, trigger);
        if releases {
            let released = end.receiver.report_release(&mut connection_receive.flow);
            // invariant: every stream of the set accounts its data with the
            // set's one controller
            debug_assert!(
                released.is_ok(),
                "a stream releases what it accounted: {released:?}"
            );
            connection_receive.sync_intents(publish);
        }
        end.sync_intents(id, publish);
        let mut due = core::mem::take(end.events_due());
        Self::reclaim_if_done(set, events, &mut due, panic_end.is_some(), id, publish);
        readers.disarm().notify(&self.writers);
        events.give(id, &mut due);
        Some(result)
    }

    /// The panic's end, if the driver panicked, as an operation of the
    /// application reports it.
    fn panicked(&self) -> Result<(), LayerEndedError<Lc>> {
        match &self.panic_end {
            Some(end) => Err(LayerEndedError::new(end.clone())),
            None => Ok(()),
        }
    }

    /// Change the sending part of `held` for an operation of its holder, as
    /// [`change_sending`](Self::change_sending) does, on this side's action.
    /// Once the driver panicked, the end it marked, and nothing changes;
    /// once the part was given back, an end of the layer it does not know.
    fn change_held_sending<H, R>(
        &mut self,
        id: StreamId,
        publish: &mut H,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &StreamEvents<E>, &mut WriterWakes) -> R,
    ) -> Result<R, LayerEndedError<Lc>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.panicked()?;
        self.change_sending(
            id,
            Find::Held,
            publish,
            EventInitiator::Local,
            |end, events, _, _, wakes| change(end, events, wakes),
        )
        .ok_or_else(|| held_part_gone(id))
    }

    /// Change the receiving part of `held` for an operation of its holder,
    /// as [`change_held_sending`](Self::change_held_sending) the sending
    /// part; what the stream released is reported.
    fn change_held_receiving<H, R>(
        &mut self,
        id: StreamId,
        publish: &mut H,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &StreamEvents<E>, &mut ReaderWakes) -> R,
    ) -> Result<R, LayerEndedError<Lc>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.panicked()?;
        self.change_receiving(
            id,
            Find::Held,
            true,
            publish,
            EventInitiator::Local,
            |end, events, _, readers| change(end, events, readers),
        )
        .ok_or_else(|| held_part_gone(id))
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

    /// Whether a frame of `frame_type` for the receiving part of `id`, which
    /// passed the checks of the streams' identity, reaches its part: made
    /// if the frame creates the stream; `None` when the frame is to be ignored,
    /// as the stream was reclaimed or the layer ended. The events of the parts
    /// made come back, to give once the frame is taken, before those of what
    /// it changes.
    fn identify_receiving(
        &mut self,
        id: StreamId,
        frame_type: ReceivingPartFrameType,
    ) -> Result<Option<EventsDue>, StreamSetFrameErrorOf<Rs>> {
        if self.set.end.is_some() {
            return Ok(None);
        }
        let (stream, accepting) = self
            .set
            .identify(id, |ledger| ledger.on_receiving_part_frame(id, frame_type))
            .context(ReceivingPartFrameSnafu)?;
        // making the parts may panic
        let queue = self.writers.clone();
        let accepting = OnPanic::new(accepting, |tasks| wake_waiting(&queue, tasks));
        let created = matches!(stream, IdentifiedStream::Created);
        match stream {
            IdentifiedStream::Created => self.create_peer_stream(id),
            IdentifiedStream::Existing => {}
            IdentifiedStream::Reclaimed => return Ok(None),
        }
        wake_waiting(&self.writers, accepting.disarm());
        let made = if created {
            self.events_of_made(id, EventInitiator::Remote)
        } else {
            EventsDue::new()
        };
        // invariant: a stream gets its parts when it is created or accepted,
        // and leaves the tables only when it is reclaimed
        debug_assert!(
            self.set.receivers.contains_key(&id),
            "stream {id} has no receiving part"
        );
        Ok(Some(made))
    }

    /// Whether a frame of `frame_type` for the sending part of `id` reaches
    /// its part, as [`identify_receiving`](Self::identify_receiving) for the
    /// receiving part.
    fn identify_sending(
        &mut self,
        id: StreamId,
        frame_type: SendingPartFrameType,
    ) -> Result<Option<EventsDue>, StreamSetFrameErrorOf<Rs>> {
        if self.set.end.is_some() {
            return Ok(None);
        }
        let (stream, accepting) = self
            .set
            .identify(id, |ledger| ledger.on_sending_part_frame(id, frame_type))
            .context(SendingPartFrameSnafu)?;
        // making the parts may panic
        let queue = self.writers.clone();
        let accepting = OnPanic::new(accepting, |tasks| wake_waiting(&queue, tasks));
        let created = matches!(stream, IdentifiedStream::Created);
        match stream {
            // a bidirectional stream of the peer, opened by a frame for its
            // sending part (RFC 9000 §3.2, §19.5, §19.10)
            IdentifiedStream::Created => self.create_peer_stream(id),
            IdentifiedStream::Existing => {}
            IdentifiedStream::Reclaimed => return Ok(None),
        }
        wake_waiting(&self.writers, accepting.disarm());
        let made = if created {
            self.events_of_made(id, EventInitiator::Remote)
        } else {
            EventsDue::new()
        };
        // invariant: as for the receiving part
        debug_assert!(
            self.set.senders.contains_key(&id),
            "stream {id} has no sending part"
        );
        Ok(Some(made))
    }

    /// Take a frame of the peer for the receiving part of `id`, which
    /// reached it ([`identify_receiving`](Self::identify_receiving)), with
    /// `take`, given the part and the receive flow controller; then bring
    /// the MAX_DATA intent, as what the part released with the frame may
    /// make one due, and the part's intents to what is due, reclaim the
    /// stream if it is done, wake its readers, and then give the events, those
    /// of the parts the frame `made` first, the change of its state as the
    /// peer's. A frame the part refuses changes nothing more.
    fn take_receiving_frame<H>(
        &mut self,
        id: StreamId,
        mut made: EventsDue,
        publish: &mut H,
        take: impl FnOnce(
            &mut ReceivingEnd<Lc, K, Rs, P>,
            &mut ConnectionReceiveFlowController,
        ) -> Result<(), StreamSetFrameErrorOf<Rs>>,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let Self {
            set,
            connection_receive,
            events,
            panic_end,
            ..
        } = self;
        let Some(part) = set.receivers.get_mut(&id) else {
            return Ok(());
        };
        let end = &mut part.end;
        let before = state_before(events, end);
        if let Err(refused) = take(end, &mut connection_receive.flow) {
            events.give(id, &mut made);
            return Err(refused);
        }
        state_after(events, before, end, EventInitiator::Remote);
        let readers = OnPanic::new(end.take_frame_readers(), |taken: ReaderWakes| {
            taken.notify(&self.writers)
        });
        // what the frame released may make a MAX_DATA due
        connection_receive.sync_intents(publish);
        end.sync_intents(id, publish);
        let mut due = made.followed_by(end.events_due());
        Self::reclaim_if_done(set, events, &mut due, panic_end.is_some(), id, publish);
        readers.disarm().notify(&self.writers);
        events.give(id, &mut due);
        Ok(())
    }

    // ---- the driver's side ----

    fn on_stream_frame_through<H>(
        &mut self,
        publish: &mut H,
        level: EncryptionLevel,
        frame: StreamFrame<&[u8]>,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let id = frame.stream_id().get();
        let Some(made) = self.identify_receiving(id, ReceivingPartFrameType::Stream)? else {
            return Ok(());
        };
        self.take_receiving_frame(id, made, publish, |end, flow| {
            end.receiver
                .on_stream_frame(frame, flow)
                .context(StreamSnafu)?;
            if level == EncryptionLevel::ZeroRtt {
                end.receiver.mark_received_zero_rtt();
            }
            Ok(())
        })
    }

    fn on_reset_stream_through<H>(
        &mut self,
        publish: &mut H,
        frame: ResetStreamFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let id = frame.stream_id().get();
        let Some(made) = self.identify_receiving(id, ReceivingPartFrameType::ResetStream)? else {
            return Ok(());
        };
        self.take_receiving_frame(id, made, publish, |end, flow| {
            Rs::on_reset_stream(&mut end.receiver, frame, flow).context(ResetStreamSnafu)
        })
    }

    fn on_stop_sending_through<H>(
        &mut self,
        publish: &mut H,
        frame: StopSendingFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let id = frame.stream_id().get();
        if let Some(mut made) = self.identify_sending(id, SendingPartFrameType::StopSending)? {
            self.change_sending(
                id,
                Find::Table,
                publish,
                EventInitiator::Remote,
                |end, _, _, _, wakes| {
                    end.with_possible_reset(|sender| {
                        sender.on_stop_sending(frame.application_error_code().get());
                    });
                    end.wake_writers(wakes);
                },
            );
            // the change has none: the part's state follows what is sent
            self.events.give(id, &mut made);
        }
        Ok(())
    }

    /// A larger limit clears the DATA_BLOCKED signal of a lower one.
    fn on_max_data_through<H>(&mut self, publish: &mut H, frame: MaxDataFrame)
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.connection_send.on_max_data(frame.maximum_data().get());
        let limit = self.connection_send.limit();
        self.set
            .connection
            .data_blocked_signal
            .on_limit_raised(limit);
        self.set.sync_intents(publish);
    }

    fn on_max_stream_data_through<H>(
        &mut self,
        publish: &mut H,
        frame: MaxStreamDataFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let id = frame.stream_id().get();
        if let Some(mut made) = self.identify_sending(id, SendingPartFrameType::MaxStreamData)? {
            self.change_sending(
                id,
                Find::Table,
                publish,
                EventInitiator::Remote,
                |end, _, _, _, wakes| {
                    end.raise_stream_limit(frame.maximum_stream_data().get(), wakes);
                },
            );
            // the change has none, as for STOP_SENDING
            self.events.give(id, &mut made);
        }
        Ok(())
    }

    fn on_max_streams_through<H>(&mut self, publish: &mut H, frame: MaxStreamsFrame)
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let waiting = OnPanic::new(self.set.on_max_streams(&frame), |tasks| {
            wake_waiting(&self.writers, tasks)
        });
        self.set.sync_intents(publish);
        wake_waiting(&self.writers, waiting.disarm());
    }

    fn on_stream_data_blocked_through<H>(
        &mut self,
        publish: &mut H,
        frame: StreamDataBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let id = frame.stream_id().get();
        if let Some(mut made) =
            self.identify_receiving(id, ReceivingPartFrameType::StreamDataBlocked)?
        {
            self.change_receiving(
                id,
                Find::Table,
                false,
                publish,
                EventInitiator::Remote,
                |end, _, _, _| {
                    end.receiver
                        .on_stream_data_blocked(frame.maximum_stream_data().get());
                },
            );
            // the change has none: it leaves the part's state as it was
            self.events.give(id, &mut made);
        }
        Ok(())
    }

    fn peer_transport_parameters_known_through<H>(
        &mut self,
        publish: &mut H,
        granted: FlowControlParameters,
        reset_support: Rs::PeerSupport,
    ) where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        if self.set.end.is_some() {
            return;
        }
        let waiting = self.set.peer_parameters_known(&granted, reset_support);
        let queue = self.writers.clone();
        let waiting = OnPanic::new(waiting, |tasks| wake_waiting(&queue, tasks));
        self.on_max_data_through(publish, max_data_frame(granted.initial_max_data.get()));
        let senders: Vec<StreamId> = self.set.senders.keys().copied().collect();
        for id in senders {
            let limit = self.facts.send_limit(&granted, id);
            self.change_sending(
                id,
                Find::Table,
                publish,
                EventInitiator::Remote,
                |end, _, _, _, wakes| {
                    Rs::set_peer_support(
                        &mut end.sender.composition_mut().termination,
                        reset_support,
                    );
                    end.raise_stream_limit(limit, wakes);
                },
            );
        }
        wake_waiting(&self.writers, waiting.disarm());
    }

    fn layer_ended_now<H>(&mut self, publish: &mut H, end: LayerEnd<Lc>)
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let Some(waiting) = self.set.layer_ended(end.clone(), publish) else {
            return;
        };
        // Who waits is collected here while the publisher is still called.
        let queue = self.writers.clone();
        let waiting = OnPanic::new(waiting, |tasks| wake_waiting(&queue, tasks));
        let Self {
            set,
            connection_receive,
            send_buffer_budget,
            connection_send,
            ..
        } = self;
        connection_receive.layer_ended(publish);
        let mut wakes = OnPanic::new(WriterWakes::default(), |mut wakes: WriterWakes| {
            wakes.settle(send_buffer_budget, connection_send, &self.writers);
        });
        for part in set.senders.values_mut() {
            part.end.layer_ended(end.clone(), publish, wakes.held());
        }
        let mut readers = OnPanic::new(ReaderWakes::default(), |taken: ReaderWakes| {
            taken.notify(&self.writers)
        });
        for part in set
            .receivers
            .values_mut()
            .chain(set.held_receivers.values_mut())
        {
            readers
                .held()
                .extend(part.end.layer_ended(end.clone(), publish));
        }
        wakes
            .disarm()
            .settle(send_buffer_budget, connection_send, &self.writers);
        readers.disarm().notify(&self.writers);
        send_buffer_budget.wake_all();
        wake_waiting(&self.writers, waiting.disarm());

        // A writer can still be filling a replacement loan. Even a stream
        // already reclaimed can have its last changes behind the old loan.
        if E::ENABLED {
            for (&id, part) in set.senders.iter_mut().chain(&mut set.held_senders) {
                self.events.give_at_layer_end(id, part.end.events_due());
            }
            // One queue spans both directions, even after all parts were reclaimed.
            drop(self.events.required_drain());
        }
    }

    fn driver_panicked_now(&mut self, end: LayerEnd<Lc>) {
        if self.panic_end.is_some() {
            return;
        }
        self.panic_end = Some(end);
        let waiting = self.set.take_waiting();
        let mut wakes = WriterWakes::default();
        for part in self.set.senders.values_mut() {
            part.end.driver_panicked(&mut wakes);
        }
        let mut readers = ReaderWakes::default();
        for part in self
            .set
            .receivers
            .values_mut()
            .chain(self.set.held_receivers.values_mut())
        {
            readers.extend(part.end.take_every_waiter());
        }
        wake_waiting(&self.writers, waiting);
        wakes.settle(
            &self.send_buffer_budget,
            &self.connection_send,
            &self.writers,
        );
        readers.notify(&self.writers);
        self.send_buffer_budget.wake_all();
    }

    // ---- opening, accepting and handing back ----

    fn open_held_through<H>(
        &mut self,
        publish: &mut H,
        directionality: Directionality,
        waiter: Option<StreamWaiter<'_>>,
    ) -> Result<StreamId, TryOpenStreamError<Lc>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        // once the driver panicked, the set is not changed any more
        if let Some(end) = self.panic_end.as_ref().or(self.set.end.as_ref()) {
            if let Some(waiter) = waiter {
                waiter.forget();
            }
            return Err(LayerEndedError::new(end.clone()).into());
        }
        self.open_next(publish, directionality, waiter)
            .ok_or(TryOpenStreamError::AtLimit)
    }

    /// As [`open_held_through`](Self::open_held_through) while the layer has
    /// not ended; `None` at the limit.
    fn open_next<H>(
        &mut self,
        publish: &mut H,
        directionality: Directionality,
        waiter: Option<StreamWaiter<'_>>,
    ) -> Option<StreamId>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let (opened, let_go) = self.set.open_local(directionality, waiter);
        if let Some(old) = let_go {
            self.writers.release(old);
        }
        if let Some(id) = opened {
            self.create_local_stream(id);
        }
        self.set.sync_intents(publish);

        if let Some(id) = opened {
            self.give_events_of_made(id, EventInitiator::Local);
        }
        opened
    }

    /// The wait `wait` names is given up; the waker of the one to be woken in
    /// its place, if there is one.
    fn withdraw_wait(&mut self, wait: StreamWaiterToken) -> Option<Waker> {
        let cancelled = self.set.cancel_wait(wait);
        if let Some(old) = cancelled.removed {
            self.writers.release(old);
        }
        cancelled.next
    }

    fn poll_accept_now(
        &mut self,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
    ) -> Poll<Result<StreamId, LayerEndedError<Lc>>> {
        if let Some(end) = self.panic_end.as_ref().or(self.set.end.as_ref()) {
            waiter.forget();
            return Poll::Ready(Err(LayerEndedError::new(end.clone())));
        }
        self.accept_next(directionality, waiter).map(Ok)
    }

    /// As [`poll_accept_now`](Self::poll_accept_now) while the layer has not
    /// ended.
    fn accept_next(
        &mut self,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
    ) -> Poll<StreamId> {
        let (accepted, let_go) = self.set.accept_peer(directionality, waiter);
        if let Some(old) = let_go {
            self.writers.release(old);
        }
        let made = accepted.filter(|id| !self.set.receivers.contains_key(id));
        if let Some(id) = made {
            self.create_peer_stream(id);
        }

        if let Some(id) = made {
            self.give_events_of_made(id, EventInitiator::Remote);
        }
        accepted.map_or(Poll::Pending, Poll::Ready)
    }

    /// The holder of the sending part of `id` gave it back:
    /// the writer gives the stream up, the part is no longer held, and the
    /// stream is reclaimed if it is done; a part reclaimed already leaves
    /// the table of the held parts. Once the driver panicked, nothing
    /// changes.
    fn reclaim_writer_through<H>(&mut self, publish: &mut H, id: StreamId)
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        if self.panic_end.is_some() {
            return;
        }
        if let Some(mut part) = self.set.held_senders.remove(&id) {
            let mut wakes = WriterWakes::default();
            let mut giving = OnPanic::new((&mut part.end, &mut wakes), |(end, wakes)| {
                end.after_change(wakes);
                wakes.settle(
                    &self.send_buffer_budget,
                    &self.connection_send,
                    &self.writers,
                );
            });
            let (end, wakes) = giving.held();
            end.give_up(wakes);
            drop(giving);
            if !std::thread::panicking() {
                self.events.give(id, part.end.events_due());
            }
            return;
        }
        // its part may be reclaimed by giving up, and is then not kept
        if let Some(part) = self.set.senders.get_mut(&id) {
            part.held = false;
        }
        self.change_sending(
            id,
            Find::Table,
            publish,
            EventInitiator::Local,
            |end, _, _, _, wakes| end.give_up(wakes),
        );
    }

    /// The holder of the receiving part of `id` gave it back, as
    /// [`reclaim_writer_through`](Self::reclaim_writer_through) for the
    /// sending part.
    fn reclaim_reader_through<H>(&mut self, publish: &mut H, id: StreamId)
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        if self.panic_end.is_some() {
            return;
        }
        if let Some(mut part) = self.set.held_receivers.remove(&id) {
            let mut readers = ReaderWakes::default();
            part.end.give_up(&mut readers);
            readers.notify(&self.writers);
            return;
        }
        // its part may be reclaimed by giving up, and is then not kept
        if let Some(part) = self.set.receivers.get_mut(&id) {
            part.held = false;
        }
        self.change_receiving(
            id,
            Find::Table,
            true,
            publish,
            EventInitiator::Local,
            |end, _, _, readers| end.give_up(readers),
        );
    }

    // ---- the application's operations ----

    /// The writer of `slot`, one of the holders of the sending part of `id`,
    /// is dropped and waits no more. Nothing once the part was given back.
    pub(in crate::v1::streams::owned) fn withdraw_writer(&mut self, id: StreamId, slot: WaitSlot) {
        let mut wakes = WriterWakes::default();
        if let Ok(end) = self.held_sending(id) {
            end.writer_stops_waiting(&mut Some(slot), &mut wakes);
        }
        wakes.settle(
            &self.send_buffer_budget,
            &self.connection_send,
            &self.writers,
        );
    }

    /// The reader of `slot`, one of the holders of the receiving part of `id`,
    /// is dropped and waits no more. Nothing once the part was given back.
    pub(in crate::v1::streams::owned) fn withdraw_reader(&mut self, id: StreamId, slot: WaitSlot) {
        if let Ok(end) = self.held_receiving(id)
            && let Some(old) = end.reader_stops_waiting(&mut Some(slot))
        {
            self.writers.release(old);
        }
    }

    /// The writer of `slot`, which holds `id`, waits for `wait` with `waker`,
    /// as [`SendingEnd::wait_for_shared`].
    fn wait_for_shared(
        &mut self,
        id: StreamId,
        wait: WriteWait,
        slot: &mut Option<WaitSlot>,
        waker: &Waker,
    ) -> Result<SharedWaiting, LayerEndedError<Lc>> {
        self.panicked()?;
        let set = &mut self.set;
        let end = found(&mut set.senders, &mut set.held_senders, id, Find::Held)
            .ok_or_else(|| held_part_gone(id))?;
        let budget = &self.send_buffer_budget;
        let mut wakes = WriterWakes::default();
        let connection = &self.connection_send;
        let mut replacing = OnPanic::new((end, slot, &mut wakes), |(end, slot, wakes)| {
            end.writer_stops_waiting(slot, wakes);
            wakes.settle(budget, connection, &self.writers);
        });
        let mut tasks = super::set_state::SharedTasks::new(&self.writers, waker);
        let (end, slot, pending) = replacing.held();
        let waits = end.wait_for_shared(wait, slot, &mut tasks, connection, budget, pending);
        replacing.disarm();
        wakes.settle(budget, connection, &self.writers);
        Ok(waits)
    }

    /// Writes from `input` into the held part of `id`, waiting in `slot`;
    /// `back`, a loan of [`poll_lend_through`](Self::poll_lend_through), is
    /// given back first, in the same change: what was put there is sent also
    /// when `input`, which is the application's, panics.
    #[allow(clippy::too_many_arguments)] // the write's own, and the publisher
    #[allow(clippy::type_complexity)] // the write's result
    fn poll_write_through<H, B: Buf + ?Sized>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        back: &mut Option<LoanOf<MarkerOf<P>>>,
        input: &mut B,
        marker: &MarkerOf<P>,
    ) -> Poll<Result<WriteReport, WriteError<WriteLimitReasonOf<Rs, P>, Lc>>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.poll_admitted(publish, id, slot, cx, |end, events, slot, waker, wakes| {
            if let Some(loan) = back.take() {
                end.give_loan_back(events, loan, marker, wakes);
            }
            Ok(
                match end.write_from(
                    events,
                    input,
                    marker,
                    slot,
                    super::set_state::LocalTask::Owned(waker),
                    wakes,
                )? {
                    WriteOutcome::Written(report) => Ok(report),
                    WriteOutcome::Wait(wait) => Err(wait),
                },
            )
        })
    }

    /// Lends storage of the held part of `id` into `loan` for a write of
    /// `wanted` bytes, waiting as a write does. What is in it is given back
    /// first ([`SendingEnd::lend_into`]).
    #[allow(clippy::too_many_arguments)] // the write's own, and the publisher
    #[allow(clippy::type_complexity)] // the write's result
    fn poll_lend_through<H>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        loan: &mut LoanExchange<'_, MarkerOf<P>>,
        marker: &MarkerOf<P>,
        wanted: NonZeroUsize,
    ) -> Poll<Result<(), WriteError<WriteLimitReasonOf<Rs, P>, Lc>>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.poll_admitted(publish, id, slot, cx, |end, events, slot, waker, wakes| {
            end.lend_into(
                events,
                loan,
                marker,
                wanted,
                slot,
                super::set_state::LocalTask::Owned(waker),
                wakes,
            )
        })
    }

    fn finish_exchange(&mut self, id: StreamId) {
        let set = &mut self.set;
        if let Some(end) = found(&mut set.senders, &mut set.held_senders, id, Find::Held) {
            self.events.give(id, end.events_due());
        }
    }

    /// Gives `loan` back to the held part of `id`
    /// ([`SendingEnd::give_loan_back`]); nothing is appended once the layer
    /// ended.
    fn give_loan_back_through<H>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        loan: &mut Option<LoanOf<MarkerOf<P>>>,
        marker: &MarkerOf<P>,
    ) where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let _ = self.change_held_sending(id, publish, |part, events, wakes| {
            part.give_loan_back(
                events,
                loan.take().expect("one loan to return"),
                marker,
                wakes,
            );
        });
    }

    /// Has `attempt` make a write into the held part of `id`, with the slot of
    /// its writer and the waker to keep there if it waits, until it is
    /// admitted, fails, or has to wait for what is not there. An attempt that
    /// finds nothing left of what the streams share may have given a loan back
    /// before: the event of that is given once the write waits.
    #[allow(clippy::type_complexity)] // the write's result
    fn poll_admitted<H, R>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        mut attempt: impl FnMut(
            &mut SendingEnd<Lc, K, Rs, P>,
            &StreamEvents<E>,
            &mut Option<WaitSlot>,
            &Waker,
            &mut WriterWakes,
        ) -> Result<
            Result<R, WriteWait>,
            WriteError<WriteLimitReasonOf<Rs, P>, Lc>,
        >,
    ) -> Poll<Result<R, WriteError<WriteLimitReasonOf<Rs, P>, Lc>>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        loop {
            let outcome = self.change_held_sending(id, publish, |end, events, wakes| {
                let outcome = attempt(end, events, slot, cx.waker(), wakes);
                wakes.goes_on = waits_for_shared(&outcome);
                outcome
            });
            let waits = match outcome {
                Ok(Ok(Ok(admitted))) => return Poll::Ready(Ok(admitted)),
                Ok(Err(error)) => return Poll::Ready(Err(error)),
                Ok(Ok(Err(WriteWait::ConnectionCredit))) => {
                    self.wait_for_credit(publish, id, slot, cx.waker())
                }
                Ok(Ok(Err(WriteWait::Admission))) => self.wait_for_room(id, slot, cx.waker()),
                Ok(Ok(Err(_))) => return Poll::Pending,
                Err(ended) => Err(ended),
            };
            let polled = match waits {
                Ok(true) => Poll::Pending,
                Ok(false) => continue,
                Err(ended) => Poll::Ready(Err(ended.into())),
            };
            let set = &mut self.set;
            if E::ENABLED
                && let Some(end) = found(&mut set.senders, &mut set.held_senders, id, Find::Held)
            {
                self.events.give(id, end.events_due());
            }
            return polled;
        }
    }

    /// Has the held part of `id` wait for room in the send buffer budget, with
    /// `waker` in the `slot` of its writer; `false` if there is some again.
    fn wait_for_room(
        &mut self,
        id: StreamId,
        slot: &mut Option<WaitSlot>,
        waker: &Waker,
    ) -> Result<bool, LayerEndedError<Lc>> {
        // registered before looking again, so that room made in between wakes
        // it
        match self.wait_for_shared(id, WriteWait::Admission, slot, waker)? {
            SharedWaiting::Registered => {}
            SharedWaiting::GaveWay => return Ok(true),
            SharedWaiting::Ended => return Ok(false),
        }
        if let Some(marked) = self.panic_end.as_ref().or(self.set.end.as_ref()) {
            return Err(LayerEndedError::new(marked.clone()));
        }
        Ok(!self.send_buffer_budget.has_room())
    }

    /// Has the held part of `id` wait for the connection's credit, as
    /// [`wait_for_room`](Self::wait_for_room) for room, and the peer told of
    /// the limit that holds the write back.
    fn wait_for_credit<H>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        slot: &mut Option<WaitSlot>,
        waker: &Waker,
    ) -> Result<bool, LayerEndedError<Lc>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        // registered before looking again, so that credit given back in between
        // wakes it
        match self.wait_for_shared(id, WriteWait::ConnectionCredit, slot, waker)? {
            SharedWaiting::Registered => {}
            SharedWaiting::GaveWay => return Ok(true),
            SharedWaiting::Ended => return Ok(false),
        }
        let connection = &self.connection_send;
        // DATA_BLOCKED only for the limit that holds the write back, as the
        // locked set does
        if connection.available() > VarInt::ZERO {
            return Ok(false);
        }
        let limit = connection.limit();
        self.set
            .connection
            .data_blocked_signal
            .on_write_blocked(limit);
        self.set.sync_intents(publish);
        Ok(true)
    }

    /// Read the held part of `id` with `read`, which gives what the receiving
    /// part gives; keep the waker of `cx` in `slot` when it has to wait
    /// ([`ReceivingEnd::poll_read_with`]).
    fn poll_held_read<H, R>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        read: impl FnOnce(
            &mut ReceivingEnd<Lc, K, Rs, P>,
        ) -> Result<ReadOutcome<R>, ReadErrorOf<Lc, Rs>>,
    ) -> Poll<Result<ReadOutcome<R>, ReadErrorOf<Lc, Rs>>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let result = self.change_held_receiving(id, publish, |end, events, readers| {
            end.poll_read_with(id, events, slot, cx.waker(), readers, read)
        });
        result.unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
    }

    fn poll_read_into_through<H, O: BufMut + ?Sized>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        destination: &mut O,
    ) -> Poll<Result<usize, ReadErrorOf<Lc, Rs>>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let read = self.poll_held_read(publish, id, slot, cx, |end| {
            end.receiver.read_into(destination)
        });
        read_count(read)
    }

    fn poll_read_chunk_through<H>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkOf>, ReadErrorOf<Lc, Rs>>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let read = self.poll_held_read(publish, id, slot, cx, |end| {
            end.receiver.read_chunk(maximum)
        });
        read_block(read)
    }

    /// The sending part of `id` for an operation of its holder that changes
    /// nothing but the wakers kept: once the driver panicked, the end it
    /// marked; once the part was given back, an end it does not know.
    fn held_sending(
        &mut self,
        id: StreamId,
    ) -> Result<&mut SendingEnd<Lc, K, Rs, P>, LayerEndedError<Lc>> {
        self.panicked()?;
        found(
            &mut self.set.senders,
            &mut self.set.held_senders,
            id,
            Find::Held,
        )
        .ok_or_else(|| held_part_gone(id))
    }

    /// The receiving part of `id` for an operation of its holder that changes
    /// nothing but the wakers kept: once the driver panicked, the end it
    /// marked; once the part was given back, an end it does not know.
    fn held_receiving(
        &mut self,
        id: StreamId,
    ) -> Result<&mut ReceivingEnd<Lc, K, Rs, P>, LayerEndedError<Lc>> {
        self.panicked()?;
        found(
            &mut self.set.receivers,
            &mut self.set.held_receivers,
            id,
            Find::Held,
        )
        .ok_or_else(|| held_part_gone(id))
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

/// `P` is a send parameter the default send buffer orders data by. The
/// peer's frames and the acknowledgments of what this side sent are the
/// peer's actions on a part; what this side writes, the losses it declares
/// and the ends of the strategy's intents are this side's.
///
/// Everything it publishes goes through the strategy's publisher it is
/// lent, placed for the stream intents at `Ij`; the tickets it keeps are
/// the publisher's.
impl<Lc, I, Rs: StreamResets, P, E> StreamSet<Lc, I, Rs>
    for OwnedStreamSet<Lc, PublishedTicketOf<I, StreamIntent<P>>, Rs, P, E>
where
    I: HostSendStrategyTypes,
    StrategyPublisherOf<I>: PublishOutcome<StreamIntent<P>, AnyActiveLinkPath>,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents + 'static,
    OffsetMapStreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>:
        StreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>,
{
    type Config = OwnedStreamSetConfig;
    type SendParameters = P;
    type Events = E;
    type Intake = ();

    fn new(
        facts: StreamSetFacts<Rs::PeerSupport>,
        config: OwnedStreamSetConfig,
        events: E,
        (): (),
    ) -> Self {
        Self::made(facts, config, events)
    }

    /// A STREAM frame in a 0-RTT packet marks its stream once the stream
    /// took it.
    fn on_stream_frame<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        level: EncryptionLevel,
        frame: StreamFrame<&[u8]>,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_stream_frame_through(&mut placed::<_, P, Ij>(publish), level, frame)
    }

    fn on_reset_stream<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: ResetStreamFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_reset_stream_through(&mut placed::<_, P, Ij>(publish), frame)
    }

    fn on_reset_frame<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: Rs::ResetFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        let id = Rs::reset_frame_stream_id(&frame);
        let Some(made) = self.identify_receiving(id, Rs::reset_frame_type(&frame))? else {
            return Ok(());
        };
        self.take_receiving_frame(id, made, &mut placed::<_, P, Ij>(publish), |end, flow| {
            Rs::on_reset_frame(&mut end.receiver, frame, flow).context(ResetStreamSnafu)
        })
    }

    fn on_stop_sending<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: StopSendingFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_stop_sending_through(&mut placed::<_, P, Ij>(publish), frame)
    }

    /// A larger limit clears the DATA_BLOCKED signal of a lower one.
    fn on_max_data<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: MaxDataFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_max_data_through(&mut placed::<_, P, Ij>(publish), frame);
        Ok(())
    }

    fn on_max_stream_data<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: MaxStreamDataFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_max_stream_data_through(&mut placed::<_, P, Ij>(publish), frame)
    }

    /// A limit that does not grow is ignored (RFC 9000 §19.11).
    fn on_max_streams<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: MaxStreamsFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_max_streams_through(&mut placed::<_, P, Ij>(publish), frame);
        Ok(())
    }

    /// Blocked at the limit in effect, the peer is given what was released
    /// since, or what is released next, without waiting for half a window.
    fn on_data_blocked<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: DataBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.connection_receive.on_data_blocked(&frame);
        self.connection_receive
            .sync_intents(&mut placed::<_, P, Ij>(publish));
        Ok(())
    }

    fn on_stream_data_blocked<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: StreamDataBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_stream_data_blocked_through(&mut placed::<_, P, Ij>(publish), frame)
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

    fn peer_transport_parameters_known<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        granted_by_peer: FlowControlParameters,
        peer_reset_support: Rs::PeerSupport,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.peer_transport_parameters_known_through(
            &mut placed::<_, P, Ij>(publish),
            granted_by_peer,
            peer_reset_support,
        );
    }

    /// The end is kept first, and each part hears of it; only the first
    /// end is kept. Every intent is withdrawn: nothing of the layer is sent
    /// any more.
    fn layer_ended<Ij, Kp>(&mut self, publish: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>)
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.layer_ended_now(&mut placed::<_, P, Ij>(publish), end);
    }

    /// The end is marked, and who waits is woken; nothing else changes.
    fn driver_panicked(&mut self, end: LayerEnd<Lc>) {
        self.driver_panicked_now(end);
    }

    fn update_congestion_window(&mut self, window: usize) {
        self.config
            .send_buffer_limit
            .follow_congestion_window(&self.send_buffer_budget, window);
    }

    fn supply_stream<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        urgency: Urgency,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamSummary, Idx>,
        Q: PacketPosition,
    {
        self.supply_stream_through(&mut placed::<_, P, Ij>(publish), stream_id, urgency, packet)
    }

    fn supply_reset_stream<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<ResetStreamSummary, Idx>,
        Q: PacketPosition,
    {
        let mut packet = Some(packet);
        self.change_sending(
            stream_id,
            Find::Table,
            &mut placed::<_, P, Ij>(publish),
            EventInitiator::Local,
            |end, _, publish, _, _| {
                packet
                    .take()
                    .map(|packet| end.write_reset_stream(publish, packet))
            },
        )
        .flatten()
        .or_else(|| packet.map(Supplied::Open))
        .unwrap_or_else(|| unreachable!("the packet is either written into or given back"))
    }

    fn supply_stop_sending<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StopSendingSummary, Idx>,
        Q: PacketPosition,
    {
        let mut packet = Some(packet);
        self.change_receiving(
            stream_id,
            Find::Table,
            false,
            &mut placed::<_, P, Ij>(publish),
            EventInitiator::Local,
            |end, _, publish, _| {
                packet
                    .take()
                    .map(|packet| end.write_stop_sending(publish, stream_id, packet))
            },
        )
        .flatten()
        .or_else(|| packet.map(Supplied::Open))
        .unwrap_or_else(|| unreachable!("the packet is either written into or given back"))
    }

    fn supply_max_data<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxDataSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut placed::<_, P, Ij>(publish);
        let supplied = self.connection_receive.write_max_data(publish, packet);
        self.connection_receive.sync_intents(publish);
        supplied
    }

    fn supply_max_stream_data<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamDataSummary, Idx>,
        Q: PacketPosition,
    {
        let mut packet = Some(packet);
        self.change_receiving(
            stream_id,
            Find::Table,
            false,
            &mut placed::<_, P, Ij>(publish),
            EventInitiator::Local,
            |end, _, publish, _| {
                packet
                    .take()
                    .map(|packet| end.write_max_stream_data(publish, stream_id, packet))
            },
        )
        .flatten()
        .or_else(|| packet.map(Supplied::Open))
        .unwrap_or_else(|| unreachable!("the packet is either written into or given back"))
    }

    fn supply_max_streams<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        directionality: Directionality,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamsSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut placed::<_, P, Ij>(publish);
        let supplied = self.set.write_max_streams(publish, directionality, packet);
        self.set.sync_intents(publish);
        supplied
    }

    fn supply_data_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DataBlockedSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut placed::<_, P, Ij>(publish);
        let supplied = self.set.write_data_blocked(publish, packet);
        self.set.sync_intents(publish);
        supplied
    }

    fn supply_stream_data_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamDataBlockedSummary, Idx>,
        Q: PacketPosition,
    {
        let mut packet = Some(packet);
        self.change_sending(
            stream_id,
            Find::Table,
            &mut placed::<_, P, Ij>(publish),
            EventInitiator::Local,
            |end, _, publish, _, _| {
                packet
                    .take()
                    .map(|packet| end.write_stream_data_blocked(publish, packet))
            },
        )
        .flatten()
        .or_else(|| packet.map(Supplied::Open))
        .unwrap_or_else(|| unreachable!("the packet is either written into or given back"))
    }

    fn supply_streams_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        directionality: Directionality,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamsBlockedSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut placed::<_, P, Ij>(publish);
        let supplied = self
            .set
            .write_streams_blocked(publish, directionality, packet);
        self.set.sync_intents(publish);
        supplied
    }

    /// The acknowledgment of a STREAM frame's data and FIN, or of a reset
    /// frame, may make the sending part done; the others change nothing but
    /// the STREAM_DATA_BLOCKED signal's record.
    fn on_frame_delivered<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_frame_delivered_through(&mut placed::<_, P, Ij>(publish), summary);
    }

    /// What a lost frame carried is sent again as its owner has it now
    /// (RFC 9000 §13.3), as in the locked set.
    fn on_frame_lost<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_frame_lost_through(&mut placed::<_, P, Ij>(publish), summary);
    }

    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        key: StreamIntentKey,
        cause: Unfulfilled,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_intent_unfulfilled_through(&mut placed::<_, P, Ij>(publish), key, cause);
    }
}

impl<Lc, K, Rs: StreamResets, P, E> super::credit::LayerNotifications
    for OwnedStreamSet<Lc, K, Rs, P, E>
{
    fn hold_notifications(&self) -> Option<crate::shared::writer_wakes::Hold> {
        Some(self.writers.hold())
    }
}
