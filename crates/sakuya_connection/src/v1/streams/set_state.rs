//! What both stream sets of version 1 keep, whatever they keep it under:
//! the sending and the receiving part of a stream with the tickets of the
//! intents of their frames ([`SendingEnd`], [`ReceivingEnd`]), the
//! connection's receive flow controller with its MAX_DATA
//! ([`ConnectionReceive`]), and the state of the set as a whole
//! ([`SetState`]), with how each brings its intents to what is due and
//! writes its frames.
//!
//! [`LockedStreamSet`](super::locked::LockedStreamSet) keeps them under
//! its locks, [`OwnedStreamSet`](super::owned::OwnedStreamSet) directly;
//! the logic is written once here, over whatever its intents are published
//! through ([`IntentPublisher`]). What happens around them, where the parts
//! are found and when a stream is reclaimed, is each set's.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    num::NonZeroUsize,
    task::{Poll, Waker},
};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::waker_registration::WaitPlace;
use sakuya_wire_v1::frame::write::{DelimitedFrame, InFlightClass};

use bytes::{Buf, Bytes};
use sakuya_receive_buffer_paged::PagedReceiveBuffer;
use sakuya_stream_sets::receive::StreamReceiver;
use sakuya_stream_sets::send::{StreamSender, lending::LendOutcome};
use sakuya_stream_v1::{
    connection::LayerEnd,
    connection_receive_flow::ConnectionReceiveFlowController,
    connection_send_credit::{
        AtomicConnectionCreditReservation, AtomicConnectionSendFlowController,
        ConnectionSendFlowController, data_blocked::DataBlockedSignal,
    },
    receive::{
        ReceiveStreamState,
        composition::ReceiveComposition,
        flow_control::SlidingWindowAdvertisement,
        read::{LiveReadError as ReadError, ReadOutcome},
        termination::{FollowingTermination, ReceiveTerminationPolicy},
    },
    receive_buffer::{StreamReceiveBuffer, span},
    send::{
        SendEndState, SendStreamState, SendTerminalState, StreamEndFrame,
        composition::SendComposition,
        finish::CloseError,
        flow_control::{BudgetedSendAdmission, SharedSendBufferBudget},
        local_reset::LocalResetTarget,
        termination::SendTerminationPolicy,
        write::{FlushError, WriteError, WriteOutcome, WriteWait},
    },
    send_buffer::offset_map::OffsetMapStreamSendBuffer,
    send_options::{
        SendOptions,
        destination::AnyActiveLinkPath,
        urgency::{SendUrgency, Urgency},
    },
    stream_id_ledger::{IdentifiedStream, InitialMaxStreams, StreamIdLedger},
};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::frame::NoLength;
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    frame::{
        data_blocked::DataBlockedFrame, max_data::MaxDataFrame,
        max_stream_data::MaxStreamDataFrame, max_streams::MaxStreamsFrame,
        stop_sending::StopSendingFrame, stream::StreamFrame,
        stream_data_blocked::StreamDataBlockedFrame, streams_blocked::StreamsBlockedFrame,
    },
    role::Role,
    stream_count::StreamCount,
    stream_id::{Directionality, Initiator, StreamId},
};

use super::{
    FlowControlParameters, StreamSetFacts,
    send::{
        DataBlockedSummary, MaxDataSummary, MaxStreamDataSummary, MaxStreamsSummary,
        ResetStreamSummary, SendingEndedError, StopSendingSummary, StreamDataBlockedSummary,
        StreamIntent, StreamSetFrameSummary, StreamSummary, StreamsBlockedSummary,
        shortest_stream_frame,
    },
    stream_waiters::{StreamWait, StreamWaiter, StreamWaiterToken, StreamWaiters},
};
use crate::{
    feedback::InjectSummary,
    send_strategy::{DatagramLimits, IntentPublisher, SendIntent},
    v1::events::{
        DataLocation, DataMovedAdditionalInfo, SharedEvents, StreamDataMoved, StreamStateChange,
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

use super::lending::{LoanExchange, LoanOf};

mod fin_data;
mod final_size;
use final_size::{ReceiveWait, SendWait};
mod part_events;
pub(super) use part_events::{
    Batch, Deferred, Delivery, EventsDue, StreamEvents, part_made, part_reclaimed, state_after,
    state_before,
};
mod part_waiters;
pub(super) use part_waiters::{OnPanic, ReaderWakes, WriterWakes, wake_waiting};
use part_waiters::{SharedWait, WaitingWriter};
mod wait_slots;
pub(super) use wait_slots::WaitSlot;
use wait_slots::WaitSlots;

/// The marker of the data of the default set: the send parameters `P` to
/// any active link path, the one destination of this set.
pub(super) type MarkerOf<P> = SendOptions<P, AnyActiveLinkPath>;

/// The composition of a sending part of the default set: the default send
/// buffer over [`Bytes`] with the marker of the parameters `P`, the
/// connection-budgeted flow control policy, and the termination policy of
/// the reset kind `Rs`.
pub(super) type SendCompositionOf<Rs, P> = SendComposition<
    OffsetMapStreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>,
    BudgetedSendAdmission,
    <Rs as StreamResets>::SendTermination,
>;

/// The sending part of a stream of the default set: its composition
/// ([`SendCompositionOf`]), sharing the connection's atomic send flow
/// controller, with the resets of the reset kind `Rs`.
pub(super) type SenderOf<Lc, Rs, P> = StreamSender<
    SendCompositionOf<Rs, P>,
    AtomicConnectionSendFlowController,
    Lc,
    <Rs as StreamResets>::Local,
    Bytes,
    MarkerOf<P>,
>;

/// The receiving part of a stream of the default set: the default
/// composition, with the resets of the reset kind `Rs`.
///
/// Uses [`SlidingWindowAdvertisement`] with a fixed window equal to the
/// stream's initial receive window from the local transport parameters; if
/// that initial window is `0`, read progress alone will not expand the stream
/// limit.
pub(super) type ReceiverOf<Lc, Rs> = StreamReceiver<
    ReceiveComposition<PagedReceiveBuffer, SlidingWindowAdvertisement, FollowingTermination>,
    Lc,
    <Rs as StreamResets>::Remote,
>;

/// A non-consuming observation before narrowing the error to a live reader.
pub(super) type RemainderPoll<R, Lc, Rs> = Poll<
    Result<R, sakuya_stream_v1::receive::read::ReadError<!, Lc, <Rs as StreamResets>::Remote>>,
>;

/// The composition of a new sending part of the default set: an empty
/// buffer, the shared send buffer budget, and the codes of the resets its
/// policies send by themselves.
pub(super) fn send_composition<Rs: StreamResets, P>(
    send_abandon_code: ApplicationErrorCode,
    destination_exhausted_code: ApplicationErrorCode,
    budget: &SharedSendBufferBudget,
) -> SendCompositionOf<Rs, P> {
    SendComposition::new(
        OffsetMapStreamSendBuffer::new(),
        BudgetedSendAdmission::new(budget.clone()),
        Rs::send_termination(send_abandon_code, destination_exhausted_code),
    )
}

/// A part of a stream that tells whether it is done: its protocol duties
/// are over and the application has its last result of it, or gave it up.
/// Once done, a part stays done, and none of its frames is due any more.
pub(super) trait PartDone {
    /// Whether the part is done.
    fn is_done(&self) -> bool;
}

/// A part of a stream whose state the events give: its state machine's
/// state (RFC 9000 §3.1, §3.2).
pub(super) trait PartState {
    /// The states of the part.
    type State: Copy + PartialEq;

    /// The state the part is in.
    fn state(&self) -> Self::State;

    /// The change of a part of this kind from `old` to `new`.
    fn change(old: Option<Self::State>, new: Option<Self::State>) -> StreamStateChange;

    /// The events of the part that are not given yet.
    fn events_due(&mut self) -> &mut EventsDue;
}

// ---- the intents a component keeps ----

/// The ticket of an intent, with the intent as it was published or last
/// resized.
pub(super) struct Ticketed<K, P> {
    pub(super) ticket: K,
    pub(super) intent: StreamIntent<P>,
}

// ---- the sending part ----

#[cfg(test)]
thread_local! {
    pub(super) static DATA_DUE_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// What the current change requires of the STREAM ticket. Never retained
/// across changes, even if a callback unwinds before synchronization.
pub(super) enum DataIntentSync {
    Refresh,
    WaitingDataUnchanged,
}

impl DataIntentSync {
    pub(super) fn keeps<P: PartialEq>(&self, intent: &StreamIntent<P>) -> bool {
        // A FIN-only ticket does not describe queued data. Even unchanged
        // parameters can require a new ticket: P only implements PartialEq.
        matches!(self, Self::WaitingDataUnchanged)
            && ready_len_of(intent) > 0
            && same_but_for_room(intent, intent)
    }
}

impl<Lc, K, Rs: StreamResets, P> SendingEnd<Lc, K, Rs, P> {
    /// Have the writers that wait woken, through `wakes`: what they wait for
    /// may have come. They wait for nothing any more.
    pub(super) fn wake_writers(&mut self, wakes: &mut WriterWakes) {
        // most changes find nobody waiting
        if !self.writers.is_empty() {
            wakes.wake_writers(self.writers.take());
        }
    }

    /// Wake writes waiting on this stream's own limit. Writes waiting for
    /// shared credit or buffer space keep their place in the connection
    /// queue. Send progress and STOP observers are selected separately.
    pub(super) fn wake_own_waits(&mut self, wakes: &mut WriterWakes) {
        // most changes find nobody waiting
        if !self.writers.is_empty() {
            wakes.wake_writers(self.writers.take_where(|writer| writer.shared.is_none()));
        }
    }

    /// No more feedback will be delivered once the driver panicked.
    pub(super) fn driver_panicked(&mut self, wakes: &mut WriterWakes) {
        self.fin_data = None;
        self.wake_every_waiter(wakes);
    }

    /// End the sending as the application asks, with `end`, and have the
    /// writers that wait woken, through `wakes`, if that changed how the
    /// sending ends: no write that waits can go on, and an operation that
    /// waits through another share of the stream learns it when it is polled
    /// again.
    pub(super) fn end_locally<E>(
        &mut self,
        wakes: &mut WriterWakes,
        end: impl FnOnce(&mut SenderOf<Lc, Rs, P>) -> Result<(), E>,
    ) -> Result<(), E>
    where
        P: Clone + PartialEq + Default + SendUrgency,
    {
        let before = self.sender.end_state();
        self.with_possible_reset(end)?;
        if self.sender.end_state() != before {
            self.wake_writers(wakes);
        }
        Ok(())
    }
}

impl<Lc, K, Rs: StreamResets, P> ReceivingEnd<Lc, K, Rs, P> {
    pub(super) fn take_readers(&mut self) -> ReaderWakes {
        ReaderWakes::taken_from(&mut self.readers)
    }
}

/// Where a stream's FIN stands: not sent, in flight, lost, or acknowledged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EndFrameDelivery {
    /// Not sent.
    NotSent,
    /// Sent, neither acknowledged nor lost.
    Sent,
    /// Its last packet was lost; it waits to be sent again.
    Lost,
    /// Acknowledged.
    Acknowledged,
}

impl EndFrameDelivery {
    /// Whether it waits to be sent, first or again.
    pub(super) fn waits(self) -> bool {
        matches!(self, Self::NotSent | Self::Lost)
    }

    /// A packet with it was lost: unless it was acknowledged, it waits to be
    /// sent again.
    pub(super) fn lost(&mut self) {
        if *self != Self::Acknowledged {
            *self = Self::Lost;
        }
    }
}

/// The sending part of a stream with the tickets of the intents of its
/// frames: its data and FIN for its one destination, its reset frame and
/// its STREAM_DATA_BLOCKED; and where its FIN and its reset frame stand.
///
/// The reset frame is the one of the target in effect
/// ([`LocalResetTarget::frame`]): RESET_STREAM, or another kind's, such as
/// RESET_STREAM_AT. `reset_written` is the target whose frame was written
/// last, and `reset_frame` where that frame stands. Lowering the reliable
/// size or switching from RESET_STREAM_AT to RESET_STREAM makes a new
/// frame due. Feedback for the previous target does not affect it.
///
/// The writers that wait are woken when what they wait for may have come:
/// room for their writes, or the end of the stream's sending. One held back by
/// what the streams share, the connection's credit or the send buffer budget,
/// is woken for that by a registration there, which it keeps beside its
/// waker. The registrations live here and not with the writer, so that they go
/// with the stream's sending: a peer that never grants credit but ends stream
/// after stream leaves none behind. Each handle has one wait at most
/// ([`WaitSlots`]): that of a write the application drops stays until the
/// handle writes again or is dropped, or the wait ends. Until then, if it is
/// its turn at the send buffer budget, another is woken in its stead only once
/// more room comes back.
///
/// The streams take turns at what they share. Those that wait for the send
/// buffer budget are woken one after another, those that wait for the
/// connection's credit all at once. Whoever is woken first may take all there
/// is, so a stream whose write got nothing waits again at the place it had
/// (`places`), and one whose write got something has its next wait behind all
/// that wait then. A write polled ahead of others that were woken too and are
/// before it gives way to them once ([`give_way`](Self::give_way)), and then
/// takes what is there: a write the application holds and does not poll holds
/// up no other.
/// It is once for each time the handle's write is woken, so a task that polls
/// it again before it returns goes ahead all the same.
pub(super) struct SendingEnd<Lc, K, Rs: StreamResets, P> {
    pub(super) sender: SenderOf<Lc, Rs, P>,
    // Independent writers see one snapshot throughout a direction change.
    pub(super) reset_support: (usize, Rs::PeerSupport),
    /// No writer remains to give a move left on the active part.
    pub(super) writer_gone: bool,
    /// Only draining the queue through the reclaim releases the locked
    /// set's reference. A concurrent write might give an earlier prefix.
    pub(super) last_event_queued: bool,
    pub(super) data: Option<Ticketed<K, P>>,
    pub(super) reset: Option<Ticketed<K, P>>,
    pub(super) blocked: Option<Ticketed<K, P>>,
    pub(super) fin: EndFrameDelivery,
    fin_data: Option<fin_data::FinData>,
    reset_written: Option<Rs::Local>,
    reset_frame: EndFrameDelivery,
    pub(super) writers: WaitSlots<WaitingWriter>,
    send_waits: WaitSlots<SendWait>,
    stop_waits: WaitSlots<Waker>,
    /// Where the stream waits for what the streams share.
    places: SharedPlaces,
    /// The end of the stream's sending the writers were woken for.
    end_told: EndTold,
    pub(super) budget_wake_pending: bool,
    events_due: EventsDue,
}

/// Both executor clones are made before taking the part lock. If the
/// stream ends before registration, release them through the same queue.
pub(super) struct SharedTasks<'a> {
    queue: &'a crate::shared::writer_wakes::Queue,
    prepared: Option<(Waker, crate::shared::writer_wakes::Registration)>,
}

impl<'a> SharedTasks<'a> {
    pub(super) fn new(queue: &'a crate::shared::writer_wakes::Queue, waker: &Waker) -> Self {
        let first = OnPanic::new(waker.clone(), |task| queue.release(task));
        let signal = queue.register(waker.clone());
        Self {
            queue,
            prepared: Some((first.disarm(), signal)),
        }
    }
}

impl Drop for SharedTasks<'_> {
    fn drop(&mut self) {
        if let Some((local, signal)) = self.prepared.take() {
            self.queue.release(local);
            drop(signal);
        }
    }
}

/// Owned borrows a connection but holds no direction lock. Locked
/// retries a stream-credit wait with a waker prepared after unlocking.
pub(super) enum LocalTask<'a> {
    Owned(&'a Waker),
    Locked(&'a mut Option<Waker>),
}

/// What became of a write that has to wait for what the streams of the
/// connection share.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SharedWaiting {
    /// It is registered, and is to look once more whether it has to wait.
    Registered,
    /// It gives way to those before it, and was woken to be polled again.
    GaveWay,
    /// Writing ended, and nothing is registered: the write is to be tried
    /// again, and fails.
    Ended,
}

/// The places a stream has among those that wait for what the streams of the
/// connection share, from when it first waits until a write of it has a result
/// (`SharedPlaces`).
#[derive(Default)]
struct SharedPlaces {
    connection_credit: Option<WaitPlace>,
    admission: Option<WaitPlace>,
}

/// Whether a write that came out as `attempt` goes on to wait for what the
/// streams share, which the part's lock does not cover.
pub(super) fn waits_for_shared<R, X>(attempt: &Result<Result<R, WriteWait>, X>) -> bool {
    matches!(
        attempt,
        Ok(Err(WriteWait::ConnectionCredit | WriteWait::Admission))
    )
}

/// What the writers of a stream were woken for of the end of its sending, each
/// more than the one before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EndTold {
    Nothing,
    /// No write takes data any more: the stream was closed, or the layer ended.
    NoMoreWrites,
    /// The stream was reset.
    Reset,
}

// ---- the receiving part ----

/// The receiving part of a stream with the tickets of the intents of its
/// frames, STOP_SENDING and MAX_STREAM_DATA, whether a lost
/// MAX_STREAM_DATA waits to be sent again, and separate registrations for
/// byte reads and peer observations.
pub(super) struct ReceivingEnd<Lc, K, Rs: StreamResets, P> {
    pub(super) receiver: ReceiverOf<Lc, Rs>,
    /// As for the sender, reclaim and layer end can race to queue it.
    pub(super) last_event_queued: bool,
    pub(super) stop: Option<Ticketed<K, P>>,
    pub(super) max_stream_data: Option<Ticketed<K, P>>,
    pub(super) max_stream_data_lost: bool,
    pub(super) readers: WaitSlots<Waker>,
    observers: WaitSlots<ReceiveWait>,
    lowest: Option<VarInt>,
    /// How far the data was read when the connection last heard what the
    /// stream released; kept by the locked set, whose small reads do not
    /// tell it.
    reported_end: VarInt,
    events_due: EventsDue,
}

// ---- the connection's frames ----

/// What the receive flow controller's lock holds: the controller, the
/// ticket of the MAX_DATA intent, whether a lost MAX_DATA waits to be sent
/// again, and whether the layer ended.
pub(super) struct ConnectionReceive<K, P> {
    pub(super) flow: ConnectionReceiveFlowController,
    pub(super) max_data: Option<Ticketed<K, P>>,
    pub(super) max_data_lost: bool,
    pub(super) ended: bool,
}

/// One value for each directionality.
#[derive(Default)]
pub(super) struct ByDirectionality<X> {
    pub(super) bidirectional: X,
    pub(super) unidirectional: X,
}

impl<X> ByDirectionality<X> {
    pub(super) fn get_mut(&mut self, directionality: Directionality) -> &mut X {
        match directionality {
            Directionality::Bidirectional => &mut self.bidirectional,
            Directionality::Unidirectional => &mut self.unidirectional,
        }
    }

    pub(super) fn get(&self, directionality: Directionality) -> &X {
        match directionality {
            Directionality::Bidirectional => &self.bidirectional,
            Directionality::Unidirectional => &self.unidirectional,
        }
    }
}

pub(super) const DIRECTIONALITIES: [Directionality; 2] = [
    Directionality::Bidirectional,
    Directionality::Unidirectional,
];

/// What the set's lock holds of the connection's frames about the streams'
/// identity and its send credit: the tickets of MAX_STREAMS and
/// STREAMS_BLOCKED of each directionality, whether a lost MAX_STREAMS waits
/// to be sent again, and the DATA_BLOCKED signal with its ticket.
pub(super) struct ConnectionIntents<K, P> {
    pub(super) max_streams: ByDirectionality<Option<Ticketed<K, P>>>,
    pub(super) max_streams_lost: ByDirectionality<bool>,
    pub(super) streams_blocked: ByDirectionality<Option<Ticketed<K, P>>>,
    pub(super) data_blocked_signal: DataBlockedSignal,
    pub(super) data_blocked: Option<Ticketed<K, P>>,
}

impl<K, P> Default for ConnectionIntents<K, P> {
    fn default() -> Self {
        Self {
            max_streams: ByDirectionality {
                bidirectional: None,
                unidirectional: None,
            },
            max_streams_lost: ByDirectionality::default(),
            streams_blocked: ByDirectionality {
                bidirectional: None,
                unidirectional: None,
            },
            data_blocked_signal: DataBlockedSignal::new(),
            data_blocked: None,
        }
    }
}

/// What a set keeps of its streams as a whole (`SetState`), under its lock
/// in a [`LockedStreamSet`](super::locked::LockedStreamSet): the streams'
/// identity, the tables of the parts `S` and `R` of the streams, the queues
/// of the streams to accept, the end of the layer, the connection's frames
/// about the streams' identity and its send credit, and the wakers of those
/// who wait to open or accept.
pub(super) struct SetState<Lc, K, P, S, R, Ps> {
    pub(super) ledger: StreamIdLedger,
    pub(super) senders: BTreeMap<StreamId, S>,
    pub(super) receivers: BTreeMap<StreamId, R>,
    /// The sending parts reclaimed while they were held through the shared
    /// connection, with their last result, until their holders give them
    /// back.
    pub(super) held_senders: BTreeMap<StreamId, S>,
    /// The receiving parts reclaimed while they were held, as the sending.
    pub(super) held_receivers: BTreeMap<StreamId, R>,
    /// The locked set keeps each reclaimed part until its last event
    /// has been given, even if the last application handle is gone.
    pub(super) undelivered_senders: BTreeMap<StreamId, S>,
    pub(super) undelivered_receivers: BTreeMap<StreamId, R>,
    /// How the layer ended, once it did.
    pub(super) end: Option<LayerEnd<Lc>>,
    /// The connection's frames about the streams' identity and its send
    /// credit.
    pub(super) connection: ConnectionIntents<K, P>,
    /// The limits the peer grants this side, which a stream made gets its
    /// send limit from: the facts' at first, the peer's transport
    /// parameters of this handshake once they replace the remembered ones
    /// ([`peer_parameters_known`](Self::peer_parameters_known)).
    pub(super) granted_by_peer: FlowControlParameters,
    /// What the peer allows the resets of the set
    /// ([`StreamResets::PeerSupport`](sakuya_stream_sets::resets::StreamResets::PeerSupport)):
    /// the facts' at first, that of the peer's transport parameters of this
    /// handshake once they replace the remembered ones.
    pub(super) peer_reset_support: Ps,
    /// Broadcast observers never compete for a position in the opener FIFO.
    observers: ByDirectionality<Option<super::credit::Observers>>,
    pub(super) open_waiters: ByDirectionality<StreamWaiters>,
    /// The wakers of those who wait to accept a stream of each
    /// directionality: woken in FIFO order, one for each stream the peer
    /// opens.
    pub(super) accept_waiters: ByDirectionality<StreamWaiters>,
}

// ---- what the application does on a part ----

/// The reason the termination policy of a sending part gives for a write
/// limit.
pub(super) type WriteLimitReasonOf<Rs, P> = <SendCompositionOf<Rs, P> as SendTerminationPolicy<
    <Rs as StreamResets>::Local,
>>::WriteLimitReason;

/// The reason the termination policy of a receiving part gives for a
/// destroyed buffer.
pub(super) type ReceiveTerminationReasonOf<Rs> = <ReceiveComposition<
    PagedReceiveBuffer,
    SlidingWindowAdvertisement,
    FollowingTermination,
> as ReceiveTerminationPolicy<
    <Rs as StreamResets>::Remote,
>>::Reason;

/// The failure of a read of a receiving part.
pub(super) type ReadErrorOf<Lc, Rs> =
    ReadError<ReceiveTerminationReasonOf<Rs>, Lc, <Rs as StreamResets>::Remote>;

/// A block a read of a receiving part gives.
pub(super) type ChunkOf = <ReceiveComposition<
    PagedReceiveBuffer,
    SlidingWindowAdvertisement,
    FollowingTermination,
> as StreamReceiveBuffer>::Chunk;

/// The wakers a wait given up leaves ([`SetState::cancel_wait`]), for the
/// caller to deal with once it let the set's lock go.
#[must_use]
pub(super) struct CancelledWait {
    /// Its own, to be dropped.
    pub(super) removed: Option<Waker>,
    /// That of the next in its queue, to be woken.
    pub(super) next: Option<Waker>,
}

mod transmit;

mod receiving;
pub(super) use receiving::{read_block, read_count};
mod control;
#[cfg(test)]
pub(super) use control::max_streams_frame;
mod writing;
pub(super) use control::max_data_frame;

mod creation;
pub(super) use creation::{
    initial_max_streams, new_receiving_end, new_sending_end, withdraw_connection_intents,
};
mod tickets;
use tickets::ready_len_of;
pub(super) use tickets::{
    forget_ticket, release_ticket, same_but_for_room, sync_ticket, write_frame,
};
