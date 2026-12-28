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
use sakuya_stream_v1::waker_registration::{WaitPlace, WakerRegistration, WakerRegistry};
use sakuya_wire_v1::frame::write::{DelimitedFrame, InFlightClass};

use bytes::{Buf, Bytes};
use sakuya_receive_buffer_paged::PagedReceiveBuffer;
use sakuya_stream_sets::receive::StreamReceiver;
use sakuya_stream_sets::send::{StreamSender, lending::LendOutcome};
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    connection_receive_flow::ConnectionReceiveFlowController,
    connection_send_credit::{
        AtomicConnectionCreditReservation, AtomicConnectionSendFlowController,
        ConnectionSendFlowController, data_blocked::DataBlockedSignal,
    },
    receive::{
        ReceiveStreamState,
        composition::ReceiveComposition,
        flow_control::SlidingWindowAdvertisement,
        read::{ReadError, ReadOutcome},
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
    v1::{
        application_handles::stream::AllAcknowledgedError,
        events::{
            DataLocation, DataMovedAdditionalInfo, SharedEvents, StreamDataMoved, StreamStateChange,
        },
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

use super::lending::{LoanExchange, LoanOf};

mod fin_data;
mod final_size;
use final_size::KeptEndWaits;
mod part_events;
pub(super) use part_events::{
    Deferred, Delivery, EventsDue, StreamEvents, part_made, part_reclaimed, state_after,
    state_before,
};
mod part_waiters;
pub(super) use part_waiters::{OnPanic, ReaderWakes, WriterWakes, wake_waiting};
use part_waiters::{PartWaiters, SharedWait, WaitingWriter};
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

/// Bring the intent kept in `slot` to `wanted`, the intent due now if any:
/// publish one through `publish` where there is none, resize it and set
/// how much one supply could write where only those changed, publish it
/// again where its parameters changed, and withdraw it where nothing is
/// due. `publish` is the set's intake, or the strategy's publisher placed
/// for the stream intents: the logic is the same over either.
pub(super) fn sync_ticket<K, P, H>(
    slot: &mut Option<Ticketed<K, P>>,
    wanted: Option<StreamIntent<P>>,
    publish: &mut H,
) where
    P: Clone + PartialEq,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
{
    crate::shared::writer_wakes::isolate(|| {
        let wanted = match (&mut *slot, wanted) {
            (None, None) => return,
            // most often: changed where it is, as an intent is large to move
            (Some(kept), Some(wanted)) if same_but_for_room(&kept.intent, &wanted) => {
                if kept.intent.min_lengths() != wanted.min_lengths() {
                    publish.resize(&mut kept.ticket, wanted.min_lengths());
                }
                let ready_len = ready_len_of(&wanted);
                if ready_len_of(&kept.intent) != ready_len {
                    publish.set_ready_len(&mut kept.ticket, ready_len);
                }
                kept.intent = wanted;
                return;
            }
            (_, wanted) => wanted,
        };
        if let Some(kept) = slot.take() {
            crate::shared::writer_wakes::isolate(|| publish.withdraw(kept.ticket));
        }
        *slot = wanted.map(|wanted| Ticketed {
            ticket: publish.publish_to(wanted.clone(), AnyActiveLinkPath),
            intent: wanted,
        });
    });
}

/// Whether `kept` and `wanted` are the same intent but for the room they
/// need and, for STREAM, how much one supply could write: the same key
/// and, for STREAM, the same parameters.
pub(super) fn same_but_for_room<P: PartialEq>(
    kept: &StreamIntent<P>,
    wanted: &StreamIntent<P>,
) -> bool {
    match (kept, wanted) {
        (
            StreamIntent::Stream {
                stream_id: kept_id,
                parameters: kept_parameters,
                ..
            },
            StreamIntent::Stream {
                stream_id: wanted_id,
                parameters: wanted_parameters,
                ..
            },
        ) => kept_id == wanted_id && kept_parameters == wanted_parameters,
        _ => kept.key() == wanted.key(),
    }
}

/// How many bytes one supply of `intent` could write: a STREAM's ready
/// length, 0 for the other frames.
fn ready_len_of<P>(intent: &StreamIntent<P>) -> usize {
    match intent {
        StreamIntent::Stream { ready_len, .. } => *ready_len,
        _ => 0,
    }
}

/// Withdraw the intent kept in `slot`, if any, through `publish`: the
/// strategy ended it, and withdrawing what it ended changes nothing more.
pub(super) fn forget_ticket<K, P, H>(slot: &mut Option<Ticketed<K, P>>, publish: &mut H)
where
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
{
    if let Some(kept) = slot.take() {
        crate::shared::writer_wakes::isolate(|| publish.withdraw(kept.ticket));
    }
}

/// The frame of the intent kept in `slot` was written: the plan that gave
/// it consumes the intent, and its ticket goes through `publish` without
/// withdrawing it.
pub(super) fn release_ticket<K, P, H>(slot: &mut Option<Ticketed<K, P>>, publish: &mut H)
where
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
{
    if let Some(kept) = slot.take() {
        publish.release_written(kept.ticket);
    }
}

/// Write `frame` into `packet` with `summary`; whether it fitted.
pub(super) fn write_frame<W, F, S, Q, Idx>(
    packet: &mut OpenPacket<W, InFlightClass, Q>,
    frame: F,
    summary: S,
) -> bool
where
    W: PacketWriting,
    F: DelimitedFrame<Class = InFlightClass>,
    SummaryOf<W>: InjectSummary<S, Idx>,
{
    packet
        .write_frame(frame, <SummaryOf<W>>::inject_summary(summary))
        .is_ok()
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
        wakes.wake_registered(self.acknowledgment_waits.take());
    }

    /// Have those woken, through `wakes`, that wait for something of this
    /// stream alone, its limit or its acknowledgments. The writers that wait
    /// for what the streams share are left where they stand: a larger limit
    /// or an acknowledgment is nothing they wait for, and woken here, before
    /// those of the other streams, they would go ahead of their turn.
    pub(super) fn wake_own_waits(&mut self, wakes: &mut WriterWakes) {
        // most changes find nobody waiting
        if !self.writers.is_empty() {
            wakes.wake_writers(self.writers.take_where(|writer| writer.shared.is_none()));
        }
        wakes.wake_registered(self.acknowledgment_waits.take());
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
    /// The wakers of all readers and reset waiters, to be woken or dropped by
    /// the caller once it let the part's lock go. They wait for nothing any
    /// more.
    pub(super) fn take_readers(&mut self) -> ReaderWakes {
        ReaderWakes::taken_from(&mut self.readers, self.reset_waits.take())
    }

    /// The wakers to wake after a peer frame for this part: always any reader
    /// waiting for data or an end, those waiting for a reset only once
    /// [`StreamReceiver::reset_received`] has a result, and those waiting for
    /// where the stream ends once the frame changed what they wait for.
    pub(super) fn take_frame_readers(&mut self) -> ReaderWakes {
        let reset_waits = self
            .receiver
            .reset_received()
            .is_some()
            .then(|| self.reset_waits.take())
            .flatten();
        let mut wakes = ReaderWakes::taken_from(&mut self.readers, reset_waits);
        self.take_changed_end_waits(&mut wakes);
        wakes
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
    /// Who waits for the stream, or its reliable part, to be acknowledged,
    /// each until its registration is dropped; made with the first of them.
    acknowledgment_waits: Option<WakerRegistry>,
    /// Who waits for the final size, each until its registration is dropped;
    /// made with the first of them.
    final_size_waits: Option<WakerRegistry>,
    /// The waker of the borrowed half of a held stream that waits for it, at
    /// most one.
    borrowed_final_size_wait: PartWaiters,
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
    tasks: Option<(Waker, Waker)>,
}

impl<'a> SharedTasks<'a> {
    pub(super) fn new(queue: &'a crate::shared::writer_wakes::Queue, waker: &Waker) -> Self {
        let first = OnPanic::new(waker.clone(), |task| queue.release(task));
        let second = waker.clone();
        Self {
            queue,
            tasks: Some((first.disarm(), second)),
        }
    }
}

impl Drop for SharedTasks<'_> {
    fn drop(&mut self) {
        if let Some((first, second)) = self.tasks.take() {
            self.queue.release(first);
            self.queue.release(second);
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

impl<Lc, K, Rs: StreamResets, P> SendingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    pub(super) fn new(sender: SenderOf<Lc, Rs, P>) -> Self {
        Self {
            sender,
            reset_support: Default::default(),
            writer_gone: false,
            last_event_queued: false,
            data: None,
            reset: None,
            blocked: None,
            fin: EndFrameDelivery::NotSent,
            fin_data: None,
            reset_written: None,
            reset_frame: EndFrameDelivery::NotSent,
            writers: WaitSlots::new(),
            acknowledgment_waits: None,
            final_size_waits: None,
            borrowed_final_size_wait: PartWaiters::new(),
            end_told: EndTold::Nothing,
            budget_wake_pending: false,
            places: SharedPlaces::default(),
            events_due: EventsDue::new(),
        }
    }

    /// Reconciles the flow-control policy's charged bytes with what the send
    /// buffer keeps, its pieces' overhead included, and what it lent,
    /// recording whether those who wait for it are to be woken
    /// ([`BudgetedSendAdmission::take_pending_wake`]).
    pub(super) fn sync_budget(&mut self) -> bool {
        let composition = self.sender.composition_mut();
        let buffer = &composition.buffer;
        let flow_control = &mut composition.flow_control;
        let released = flow_control.sync_retained_charge(|| {
            let overhead = buffer
                .retained_pieces()
                .checked_mul(SharedSendBufferBudget::PIECE_OVERHEAD)?;
            buffer
                .retained_bytes()
                .checked_add(overhead)?
                .checked_add(self.fin_data.as_ref().map_or(0, fin_data::FinData::charge))
        }) > 0;
        let pending_wake = flow_control.take_pending_wake();
        let wake = released || pending_wake;
        self.budget_wake_pending |= wake;
        wake
    }

    /// Reconciles the budget and returns whether those who wait for it are to be
    /// woken once external locks are dropped.
    fn take_budget_wake(&mut self) -> bool {
        self.sync_budget();
        core::mem::take(&mut self.budget_wake_pending)
    }

    /// After a change of the part, before its intents are brought to what is
    /// due: note in `wakes` whether those who wait for the budget are to be
    /// woken, and once writing ended, have the writes that wait woken, as they
    /// get nothing any more and are to hear of it; once, as those that wait for
    /// the acknowledgments stay. A reset is told anew after a close, whoever
    /// resets the stream: it is what they get now.
    pub(super) fn after_change(&mut self, wakes: &mut WriterWakes) {
        wakes.budget_released |= self.take_budget_wake();
        let end = self.end_to_tell();
        if end > self.end_told {
            self.end_told = end;
            self.wake_writers(wakes);
        }
        self.wake_final_size_waits(wakes);
    }

    /// Whether frames are still sent: the layer has not ended and the part
    /// is not done.
    pub(super) fn sends(&self) -> bool {
        !self.sender.is_connection_closed() && self.sender.terminal_state().is_none()
    }

    /// The final size of a close whose FIN waits to be sent.
    pub(super) fn fin_due(&self) -> Option<VarInt> {
        match self.sender.end_state() {
            SendEndState::Closed { final_size, .. } if self.sends() && self.fin.waits() => {
                Some(final_size)
            }
            SendEndState::Open | SendEndState::Closed { .. } | SendEndState::Reset { .. } => None,
        }
    }

    /// The reset whose frame waits to be sent: its frame was not written,
    /// or was lost, or the target changed since it was.
    pub(super) fn reset_due(&self) -> Option<Rs::Local> {
        match self.sender.end_state() {
            SendEndState::Reset { target, .. }
                if self.sends()
                    && (self.reset_written != Some(target) || self.reset_frame.waits()) =>
            {
                Some(target)
            }
            SendEndState::Open | SendEndState::Closed { .. } | SendEndState::Reset { .. } => None,
        }
    }

    /// The intent of the data and FIN due now: one byte of the next data,
    /// with its parameters, or else the FIN alone.
    pub(super) fn data_due(&self) -> Option<StreamIntent<P>> {
        #[cfg(test)]
        DATA_DUE_CALLS.set(DATA_DUE_CALLS.get() + 1);

        if !self.sends() {
            return None;
        }
        let stream_id = self.sender.stream_id();
        if let Some(next) = self.sender.next_segment(&AnyActiveLinkPath) {
            return Some(StreamIntent::Stream {
                stream_id,
                parameters: next.marker.parameters().clone(),
                ready_len: if std::thread::panicking()
                    || matches!(self.sender.end_state(), SendEndState::Reset { .. })
                {
                    next.len.min(DatagramLimits::MAXIMUM)
                } else {
                    self.sender
                        .ready_len(&AnyActiveLinkPath, DatagramLimits::MAXIMUM)
                },
                min: shortest_stream_frame(stream_id, next.offset, true),
            });
        }
        let final_size = self.fin_due()?;
        Some(StreamIntent::Stream {
            stream_id,
            parameters: P::default(),
            ready_len: 0,
            min: shortest_stream_frame(stream_id, final_size, false),
        })
    }

    /// Bring the intents of this part to what is due now, but for one of data
    /// that `data_sync` keeps; see the [module documentation](self).
    pub(super) fn sync_intents_after<
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    >(
        &mut self,
        publish: &mut H,
        data_sync: DataIntentSync,
    ) {
        let stream_id = self.sender.stream_id();
        let reset = self.reset_due().map(|target| StreamIntent::ResetStream {
            stream_id,
            len: target.frame(stream_id).encoded_len(),
        });
        sync_ticket(&mut self.reset, reset, publish);
        let blocked =
            self.sender
                .stream_data_blocked_limit()
                .map(|limit| StreamIntent::StreamDataBlocked {
                    stream_id,
                    len: stream_data_blocked_frame(stream_id, limit).encoded_len(),
                });
        sync_ticket(&mut self.blocked, blocked, publish);
        // Control frames never consult the application's marker. During
        // unwind the driver can refresh an existing STREAM ticket itself.
        if self.data.as_ref().is_some_and(|slot| {
            std::thread::panicking()
                || (self.sends()
                    && !matches!(self.sender.end_state(), SendEndState::Reset { .. })
                    && data_sync.keeps(&slot.intent))
        }) {
            return;
        }
        crate::shared::writer_wakes::isolate(|| {
            let data = self.data_due();
            if data.is_some() && matches!(self.sender.end_state(), SendEndState::Reset { .. }) {
                // The old run may have been truncated. Never compare its marker.
                forget_ticket(&mut self.data, publish);
            }
            sync_ticket(&mut self.data, data, publish);
        });
    }

    /// Write STREAM frames into `packet`: as much of the next data as fits,
    /// with the FIN when it ends at the final size, or the FIN alone; the
    /// data and the FIN are first exposed before it returns.
    pub(super) fn write_stream<W, Q, Idx>(
        &mut self,
        urgency: Urgency,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamSummary, Idx>,
        Q: PacketPosition,
    {
        if !self.sends() {
            return Supplied::Open(packet);
        }
        let stream_id = self.sender.stream_id();
        let id_field = VarIntField::shortest(stream_id);
        let fin_due = self.fin_due();
        let Some(next) = self.sender.next_segment(&AnyActiveLinkPath) else {
            let Some(final_size) = fin_due.filter(|_| P::default().urgency() == urgency) else {
                return Supplied::Open(packet);
            };
            let (supplied, written) = write_stream_frame(
                packet,
                id_field,
                Bytes::new(),
                Q::LAST,
                StreamSummary {
                    stream_id,
                    offset: final_size,
                    len: 0,
                    fin: true,
                },
            );
            if written {
                self.fin_exposed();
            }
            return supplied;
        };
        if next.marker.parameters().urgency() != urgency {
            return Supplied::Open(packet);
        }
        let mut offset = next.offset;
        loop {
            let offset_field = offset_field(offset);
            let room = packet.remaining();
            let max_len = if Q::LAST {
                StreamFrame::<Bytes, NoLength>::max_data_len(id_field, offset_field, room)
            } else {
                StreamFrame::<Bytes, VarIntWidth>::max_data_len(id_field, offset_field, room)
            };
            let Some(max_len) = max_len.filter(|&len| len > 0) else {
                return Supplied::Open(packet);
            };
            let Some(selected) = self.sender.select(&AnyActiveLinkPath, max_len) else {
                return Supplied::Open(packet);
            };
            let len = selected.bytes.len();
            // invariant: the selected data lies below the written end, a `VarInt`
            let end = VarInt::try_from(selected.offset.get().saturating_add(len as u64))
                .unwrap_or(VarInt::MAX);
            let fin = fin_due == Some(end);
            let summary = StreamSummary {
                stream_id,
                offset: selected.offset,
                len,
                fin,
            };
            // Once the room is full, skip looking up the next segment.
            let following = if len < max_len
                && let Some(StreamIntent::Stream { parameters, .. }) =
                    self.data.as_ref().map(|ticket| &ticket.intent)
            {
                self.sender
                    .next_segment(&AnyActiveLinkPath)
                    .filter(|next| next.marker.parameters() == parameters)
                    .map(|next| next.offset)
            } else {
                None
            };
            // A last-position source may write a delimited frame first if it
            // leaves space for at least one byte of the following segment.
            let close = Q::LAST
                && !following.is_some_and(|next| {
                    room.checked_sub(shortest_stream_frame(stream_id, next, true).as_last)
                        .and_then(|room| {
                            StreamFrame::<Bytes, VarIntWidth>::max_data_len(
                                id_field,
                                offset_field,
                                room,
                            )
                        })
                        .is_some_and(|capacity| len <= capacity)
                });
            let (supplied, written) =
                write_stream_frame(packet, id_field, selected.bytes, close, summary);
            // invariant: the length was measured against the room
            debug_assert!(written, "the data was measured against the room");
            if written {
                if fin {
                    // before the termination policy hears of the data
                    self.fin_exposed();
                }
                let exposed = self.sender.expose_usage_through(end);
                // invariant: the data was written into the stream and selected
                // from it, within its final size
                debug_assert!(exposed.is_ok(), "selected data is exposed: {exposed:?}");
            } else {
                // the data waits again, as if its frame were lost
                let _ = self.sender.on_data_lost(selected.offset..end);
                return supplied;
            }
            match (supplied, following) {
                (Supplied::Open(open), Some(next)) => {
                    packet = open;
                    offset = next;
                }
                (supplied, _) => return supplied,
            }
        }
    }

    /// Write the reset frame of the reset in effect into `packet`, its final
    /// size first exposed if it was not yet.
    pub(super) fn write_reset_stream<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<ResetStreamSummary, Idx>,
    {
        let Some(target) = self.reset_due() else {
            return Supplied::Open(packet);
        };
        let stream_id = self.sender.stream_id();
        let summary = ResetStreamSummary {
            stream_id,
            final_size: target.final_size(),
            reliable_size: target.reliable_size(),
            acknowledged_state: target.acknowledged_state(),
        };
        if write_frame(&mut packet, target.frame(stream_id), summary) {
            if let Some(prepared) = self.sender.prepare_end_frame()
                && matches!(*prepared, StreamEndFrame::Reset(_))
            {
                prepared.expose();
            }
            self.reset_written = Some(target);
            self.reset_frame = EndFrameDelivery::Sent;
            release_ticket(&mut self.reset, publish);
        }
        Supplied::Open(packet)
    }

    /// Write the STREAM_DATA_BLOCKED frame of the limit in effect.
    pub(super) fn write_stream_data_blocked<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamDataBlockedSummary, Idx>,
    {
        let Some(limit) = self.sender.stream_data_blocked_limit() else {
            return Supplied::Open(packet);
        };
        let stream_id = self.sender.stream_id();
        let summary = StreamDataBlockedSummary {
            stream_id,
            maximum_stream_data: limit,
        };
        if write_frame(
            &mut packet,
            stream_data_blocked_frame(stream_id, limit),
            summary,
        ) {
            self.sender.on_stream_data_blocked_sent(limit);
            release_ticket(&mut self.blocked, publish);
        }
        Supplied::Open(packet)
    }

    /// Full delivery of an exposed FIN and all its data also settles
    /// a later RESET_STREAM (RFC 9000 §13.3). A reliable reset still
    /// needs its own frame acknowledged.
    pub(super) fn stream_delivered(&mut self, summary: StreamSummary) -> DataIntentSync {
        let mut data_sync = DataIntentSync::Refresh;
        if let Some(range) = data_range(summary.offset, summary.len) {
            // A late ACK can remove data already waiting for retransmission.
            // Otherwise freeing retained bytes leaves the waiting order,
            // parameters and ready length intact.
            if let Some(data) = &mut self.fin_data {
                data.acknowledge(&range);
            }
            let changed = self.sender.on_data_acknowledged(range);
            if changed.is_empty() && !summary.fin {
                data_sync = DataIntentSync::WaitingDataUnchanged;
            }
        }
        if summary.fin && self.fin != EndFrameDelivery::NotSent {
            self.fin = EndFrameDelivery::Acknowledged;
        }
        self.settle_fin();
        self.reset_settled();
        self.sync_budget();
        data_sync
    }

    /// Feedback counts only for the current target once it has been sent.
    /// RESET_STREAM_AT with a zero Reliable Size and RESET_STREAM can
    /// carry identical sizes but lead to different terminal states
    /// (draft-ietf-quic-reliable-stream-reset §§5.2–5.3).
    fn matches_reset(&self, summary: &ResetStreamSummary) -> bool {
        let SendEndState::Reset { target, .. } = self.sender.end_state() else {
            return false;
        };
        self.reset_written == Some(target)
            && summary.final_size == target.final_size()
            && summary.reliable_size == target.reliable_size()
            && summary.acknowledged_state == target.acknowledged_state()
    }

    pub(super) fn reset_delivered(&mut self, summary: ResetStreamSummary, wakes: &mut WriterWakes) {
        if self.matches_reset(&summary) {
            self.reset_frame = EndFrameDelivery::Acknowledged;
            self.reset_settled();
            self.wake_writers(wakes);
        }
    }

    pub(super) fn reset_lost(&mut self, summary: ResetStreamSummary) {
        if self.matches_reset(&summary) {
            self.reset_frame.lost();
        }
    }

    /// Once the reset frame of the target in effect is acknowledged, the
    /// part reaches the state the target's acknowledgment leads to
    /// ([`LocalResetTarget::acknowledged_state`]): "Reset Recvd" for
    /// RESET_STREAM; for a reset that keeps a reliable size, "Data Recvd"
    /// once every byte below that size is acknowledged too
    /// (draft-ietf-quic-reliable-stream-reset §5.3).
    pub(super) fn reset_settled(&mut self) {
        let SendEndState::Reset { target, .. } = self.sender.end_state() else {
            return;
        };
        if self.reset_written != Some(target) || self.reset_frame != EndFrameDelivery::Acknowledged
        {
            return;
        }
        let state = target.acknowledged_state();
        let reliable_size = target.reliable_size();
        let prefix_acknowledged = self
            .sender
            .composition()
            .buffer
            .retained()
            .all(|(offset, _)| offset >= reliable_size);
        if state == SendTerminalState::ResetRecvd || prefix_acknowledged {
            let _ = self.sender.enter_terminal_state(state);
            self.fin_data = None;
        }
    }

    /// The data and FIN of `summary` were lost: the data waits to be sent
    /// again, and the FIN unless it was acknowledged.
    pub(super) fn stream_lost(&mut self, summary: StreamSummary) {
        if let Some(range) = data_range(summary.offset, summary.len) {
            let _ = self.sender.on_data_lost(range);
        }
        if summary.fin {
            self.fin.lost();
        }
    }
}

/// A sending part is done in "Data Recvd" or "Reset Recvd" (RFC 9000
/// §3.1): what it sent, its FIN or its reset, was acknowledged.
impl<Lc, K, Rs: StreamResets, P> PartDone for SendingEnd<Lc, K, Rs, P> {
    fn is_done(&self) -> bool {
        self.sender.terminal_state().is_some()
    }
}

/// A sending part is in its sender's state.
impl<Lc, K, Rs: StreamResets, P> PartState for SendingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    type State = SendStreamState;

    fn state(&self) -> SendStreamState {
        self.sender.send_state()
    }

    fn change(old: Option<SendStreamState>, new: Option<SendStreamState>) -> StreamStateChange {
        StreamStateChange::Sending { old, new }
    }

    fn events_due(&mut self) -> &mut EventsDue {
        &mut self.events_due
    }
}

/// The STREAM_DATA_BLOCKED frame of `stream_id` at `limit`.
pub(super) fn stream_data_blocked_frame(
    stream_id: StreamId,
    limit: VarInt,
) -> StreamDataBlockedFrame {
    StreamDataBlockedFrame::new(
        VarIntField::shortest(stream_id),
        VarIntField::shortest(limit),
    )
}

/// The Offset field of data at `offset`: none at 0.
pub(super) fn offset_field(offset: VarInt) -> Option<VarIntField<VarInt>> {
    (offset > VarInt::ZERO).then(|| VarIntField::shortest(offset))
}

/// The range of `len` bytes at `offset`, if any.
pub(super) fn data_range(offset: VarInt, len: usize) -> Option<core::ops::Range<VarInt>> {
    let end = VarInt::try_from(offset.get().checked_add(len as u64)?).ok()?;
    (end > offset).then_some(offset..end)
}

/// Write a STREAM frame of `data` at `offset` into `packet`: without a
/// Length field, closing the packet, when it is the last, otherwise with
/// one. Hands back the packet and whether the frame fitted.
pub(super) fn write_stream_frame<W, Q, Idx>(
    packet: OpenPacket<W, InFlightClass, Q>,
    stream_id: VarIntField<StreamId>,
    data: Bytes,
    close: bool,
    summary: StreamSummary,
) -> (Supplied<W, InFlightClass, Q>, bool)
where
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<StreamSummary, Idx>,
    Q: PacketPosition,
{
    let Ok(frame) = StreamFrame::new(stream_id, offset_field(summary.offset), data, summary.fin)
    else {
        return (Supplied::Open(packet), false);
    };
    let mut packet = if close {
        match packet.into_last() {
            Ok(last) => {
                return match last.write_last(
                    frame.into_without_length(),
                    <SummaryOf<W>>::inject_summary(summary),
                ) {
                    Ok(closed) => (Supplied::Closed(closed), true),
                    Err(rejected) => (
                        Supplied::Open(rejected.into_parts().0.into_position()),
                        false,
                    ),
                };
            }
            Err(packet) => packet,
        }
    } else {
        packet
    };
    let width = VarIntWidth::shortest(VarInt::try_from(summary.len).unwrap_or(VarInt::MAX));
    let Ok(frame) = frame.into_with_length(width) else {
        return (Supplied::Open(packet), false);
    };
    let written = write_frame(&mut packet, frame, summary);
    (Supplied::Open(packet), written)
}

// ---- the receiving part ----

/// The receiving part of a stream with the tickets of the intents of its
/// frames, STOP_SENDING and MAX_STREAM_DATA, whether a lost
/// MAX_STREAM_DATA waits to be sent again, the wakers of readers waiting for
/// data or an end, the registered waits for a peer reset without reading, and
/// those for where the stream ends.
pub(super) struct ReceivingEnd<Lc, K, Rs: StreamResets, P> {
    pub(super) receiver: ReceiverOf<Lc, Rs>,
    /// As for the sender, reclaim and layer end can race to queue it.
    pub(super) last_event_queued: bool,
    pub(super) stop: Option<Ticketed<K, P>>,
    pub(super) max_stream_data: Option<Ticketed<K, P>>,
    pub(super) max_stream_data_lost: bool,
    pub(super) readers: WaitSlots<Waker>,
    /// Who waits for the peer's reset or a read failure without reading, each
    /// until its registration is dropped; made with the first of them.
    reset_waits: Option<WakerRegistry>,
    /// How far the data was read when the connection last heard what the
    /// stream released; kept by the locked set, whose small reads do not
    /// tell it.
    reported_end: VarInt,
    /// Who waits for where the stream ends; made with the first of them.
    end_waits: KeptEndWaits,
    events_due: EventsDue,
}

/// Reads of fewer bytes are small, as long as fewer were read since the
/// connection last heard of it.
const SMALL_READ_BELOW: usize = 512;

impl<Lc, K, Rs: StreamResets, P> ReceivingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq,
{
    pub(super) fn new(receiver: ReceiverOf<Lc, Rs>) -> Self {
        Self {
            receiver,
            last_event_queued: false,
            stop: None,
            max_stream_data: None,
            max_stream_data_lost: false,
            readers: WaitSlots::new(),
            reset_waits: None,
            reported_end: VarInt::ZERO,
            end_waits: None,
            events_due: EventsDue::new(),
        }
    }

    /// Whether a read of at most `maximum` bytes may take them and leave the
    /// rest to a later operation: telling the connection what was released,
    /// the intents, and the wakes.
    ///
    /// A small read takes something and leaves data behind: the read that takes
    /// the last of what arrived is never small, so the stream is not done after
    /// one. After a reset no read is small, as one may bring the end somebody
    /// waits for ([`readers_woken_by_read`](Self::readers_woken_by_read)).
    pub(super) fn takes_small_read(&self, maximum: usize) -> bool {
        let parts = self.receiver.parts();
        let read_end = parts.delivered_end();
        let unreported = span(self.reported_end, read_end).saturating_add(maximum);
        maximum > 0
            && unreported < SMALL_READ_BELOW
            && maximum < span(read_end, parts.contiguous_end())
            && self.receiver.remote_reset().is_none()
    }

    /// The connection was just told all that the stream released.
    pub(super) fn note_reported(&mut self) {
        self.reported_end = self.receiver.parts().delivered_end();
    }

    /// The limit to advertise in MAX_STREAM_DATA now: the policy's target,
    /// or the limit in effect when one sent before was lost and the stream
    /// still needs its limit raised (RFC 9000 §13.3).
    pub(super) fn max_stream_data_due(&self) -> Option<VarInt> {
        self.receiver.advertisement().or_else(|| {
            let needed =
                self.receiver.closed().is_none() && self.receiver.parts().final_size().is_none();
            (self.max_stream_data_lost && needed).then(|| self.receiver.opened_limit())
        })
    }

    /// Bring the intents of this part, of the stream `stream_id`, to what is
    /// due now; see the [module documentation](self).
    pub(super) fn sync_intents<
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    >(
        &mut self,
        stream_id: StreamId,
        publish: &mut H,
    ) {
        let stop = self
            .receiver
            .pending_stop()
            .map(|code| StreamIntent::StopSending {
                stream_id,
                len: stop_sending_frame(stream_id, code).encoded_len(),
            });
        sync_ticket(&mut self.stop, stop, publish);
        let max_stream_data = self
            .max_stream_data_due()
            .map(|limit| StreamIntent::MaxStreamData {
                stream_id,
                len: max_stream_data_frame(stream_id, limit).encoded_len(),
            });
        sync_ticket(&mut self.max_stream_data, max_stream_data, publish);
    }

    /// Write the STOP_SENDING frame of the request waiting.
    pub(super) fn write_stop_sending<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        stream_id: StreamId,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StopSendingSummary, Idx>,
    {
        let Some(code) = self.receiver.pending_stop() else {
            return Supplied::Open(packet);
        };
        let summary = StopSendingSummary {
            stream_id,
            application_error_code: code,
        };
        if write_frame(&mut packet, stop_sending_frame(stream_id, code), summary) {
            let _ = self.receiver.on_stop_sent();
            release_ticket(&mut self.stop, publish);
        }
        Supplied::Open(packet)
    }

    /// Write the MAX_STREAM_DATA frame of the limit due; once written, the
    /// limit may be visible to the peer.
    pub(super) fn write_max_stream_data<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        stream_id: StreamId,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamDataSummary, Idx>,
    {
        let Some(limit) = self.max_stream_data_due() else {
            return Supplied::Open(packet);
        };
        let summary = MaxStreamDataSummary {
            stream_id,
            maximum_stream_data: limit,
        };
        if write_frame(
            &mut packet,
            max_stream_data_frame(stream_id, limit),
            summary,
        ) {
            self.receiver.open_limit(limit);
            self.max_stream_data_lost = false;
            release_ticket(&mut self.max_stream_data, publish);
        }
        Supplied::Open(packet)
    }
}

/// A receiving part is done when its receiver is terminal
/// ([`StreamReceiver::is_terminal`]): its reader got its last result or was
/// dropped, and the protocol owes nothing more.
impl<Lc, K, Rs: StreamResets, P> PartDone for ReceivingEnd<Lc, K, Rs, P> {
    fn is_done(&self) -> bool {
        self.receiver.is_terminal()
    }
}

/// A receiving part is in its receiver's state.
impl<Lc, K, Rs: StreamResets, P> PartState for ReceivingEnd<Lc, K, Rs, P> {
    type State = ReceiveStreamState;

    fn state(&self) -> ReceiveStreamState {
        self.receiver.receive_state()
    }

    fn change(
        old: Option<ReceiveStreamState>,
        new: Option<ReceiveStreamState>,
    ) -> StreamStateChange {
        StreamStateChange::Receiving { old, new }
    }

    fn events_due(&mut self) -> &mut EventsDue {
        &mut self.events_due
    }
}

pub(super) fn stop_sending_frame(
    stream_id: StreamId,
    code: ApplicationErrorCode,
) -> StopSendingFrame {
    StopSendingFrame::new(
        VarIntField::shortest(stream_id),
        VarIntField::shortest(code),
    )
}

pub(super) fn max_stream_data_frame(stream_id: StreamId, limit: VarInt) -> MaxStreamDataFrame {
    MaxStreamDataFrame::new(
        VarIntField::shortest(stream_id),
        VarIntField::shortest(limit),
    )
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

impl<K, P> ConnectionReceive<K, P>
where
    P: Clone + PartialEq,
{
    /// The limit to advertise in MAX_DATA now: the sliding target, or the
    /// limit in effect when one sent before was lost (RFC 9000 §13.3).
    pub(super) fn max_data_due(&self) -> Option<VarInt> {
        if self.ended {
            return None;
        }
        self.flow
            .advertisement()
            .or_else(|| self.max_data_lost.then(|| self.flow.limit()))
    }

    /// Bring the MAX_DATA intent to what is due now.
    pub(super) fn sync_intents<
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    >(
        &mut self,
        publish: &mut H,
    ) {
        let wanted = self.max_data_due().map(|limit| StreamIntent::MaxData {
            len: max_data_frame(limit).encoded_len(),
        });
        sync_ticket(&mut self.max_data, wanted, publish);
    }
}

pub(super) fn max_data_frame(limit: VarInt) -> MaxDataFrame {
    MaxDataFrame::new(VarIntField::shortest(limit))
}

pub(super) fn data_blocked_frame(limit: VarInt) -> DataBlockedFrame {
    DataBlockedFrame::new(VarIntField::shortest(limit))
}

pub(super) fn max_streams_frame(
    directionality: Directionality,
    limit: StreamCount,
) -> MaxStreamsFrame {
    MaxStreamsFrame::new(directionality, VarIntField::shortest(limit))
}

pub(super) fn streams_blocked_frame(
    directionality: Directionality,
    limit: StreamCount,
) -> StreamsBlockedFrame {
    StreamsBlockedFrame::new(directionality, VarIntField::shortest(limit))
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

impl<Lc, K, P, S, R, Ps> SetState<Lc, K, P, S, R, Ps>
where
    P: Clone + PartialEq,
{
    /// The MAX_STREAMS limit due now for `directionality`: the target from
    /// the reclaimed streams, or the limit in effect when one sent before
    /// was lost.
    pub(super) fn max_streams_due(&self, directionality: Directionality) -> Option<StreamCount> {
        if self.end.is_some() {
            return None;
        }
        self.ledger.max_streams(directionality).or_else(|| {
            (*self.connection.max_streams_lost.get(directionality))
                .then(|| self.ledger.peer_limit(directionality))
        })
    }

    pub(super) fn streams_blocked_due(
        &self,
        directionality: Directionality,
    ) -> Option<StreamCount> {
        self.end
            .is_none()
            .then(|| self.ledger.streams_blocked(directionality))
            .flatten()
    }

    pub(super) fn data_blocked_due(&self) -> Option<VarInt> {
        self.end
            .is_none()
            .then(|| self.connection.data_blocked_signal.wanted())
            .flatten()
    }

    /// Bring the intents of the connection's frames in the set's state to
    /// what is due now; see the [module documentation](self).
    pub(super) fn sync_intents<
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    >(
        &mut self,
        publish: &mut H,
    ) {
        for directionality in DIRECTIONALITIES {
            let wanted =
                self.max_streams_due(directionality)
                    .map(|limit| StreamIntent::MaxStreams {
                        directionality,
                        len: max_streams_frame(directionality, limit).encoded_len(),
                    });
            sync_ticket(
                self.connection.max_streams.get_mut(directionality),
                wanted,
                publish,
            );
            let wanted = self.streams_blocked_due(directionality).map(|limit| {
                StreamIntent::StreamsBlocked {
                    directionality,
                    len: streams_blocked_frame(directionality, limit).encoded_len(),
                }
            });
            sync_ticket(
                self.connection.streams_blocked.get_mut(directionality),
                wanted,
                publish,
            );
        }
        let wanted = self
            .data_blocked_due()
            .map(|limit| StreamIntent::DataBlocked {
                len: data_blocked_frame(limit).encoded_len(),
            });
        sync_ticket(&mut self.connection.data_blocked, wanted, publish);
    }
}

/// The initiator of the streams an endpoint in `role` opens.
pub(super) fn initiator(role: Role) -> Initiator {
    match role {
        Role::Client => Initiator::Client,
        Role::Server => Initiator::Server,
    }
}

/// The limits of one side's transport parameters, `parameters`, on the
/// streams of each directionality the other side opens, in the ledger's
/// terms.
pub(super) fn initial_max_streams(parameters: &FlowControlParameters) -> InitialMaxStreams {
    InitialMaxStreams {
        bidirectional: parameters.initial_max_streams_bidi.get(),
        unidirectional: parameters.initial_max_streams_uni.get(),
    }
}

impl<S> StreamSetFacts<S> {
    /// Whether this side opens `id`.
    pub(super) fn opens(&self, id: StreamId) -> bool {
        id.initiator() == initiator(self.role)
    }

    /// The window of the receiving part of `id`: what this side's
    /// transport parameters grant a stream of its type (RFC 9000 §18.2).
    /// `initial_max_stream_data_bidi_local` is for the bidirectional
    /// streams this side opens, `_bidi_remote` for those the peer opens,
    /// `_uni` for the unidirectional streams the peer opens.
    ///
    /// Also serves as the fixed sliding window `W` of
    /// [`SlidingWindowAdvertisement`]; when this parameter is `0` (or omitted),
    /// the default fixed-window policy will not advertise larger stream limits
    /// from read progress alone.
    pub(super) fn receive_window(&self, id: StreamId) -> VarInt {
        let granted = &self.granted_to_peer;
        match (id.directionality(), self.opens(id)) {
            (Directionality::Bidirectional, true) => {
                granted.initial_max_stream_data_bidi_local.get()
            }
            (Directionality::Bidirectional, false) => {
                granted.initial_max_stream_data_bidi_remote.get()
            }
            // the peer's: a unidirectional stream of this side has no
            // receiving part
            (Directionality::Unidirectional, _) => granted.initial_max_stream_data_uni.get(),
        }
    }

    /// The limit of the sending part of `id`: what the peer's transport
    /// parameters, `granted`, grant a stream of its type, the side that
    /// sent them being the peer (RFC 9000 §18.2). A bidirectional stream
    /// the peer opens is its `_bidi_local`, one this side opens its
    /// `_bidi_remote`, a unidirectional stream this side opens its `_uni`.
    pub(super) fn send_limit(&self, granted: &FlowControlParameters, id: StreamId) -> VarInt {
        match (id.directionality(), self.opens(id)) {
            (Directionality::Bidirectional, false) => {
                granted.initial_max_stream_data_bidi_local.get()
            }
            (Directionality::Bidirectional, true) => {
                granted.initial_max_stream_data_bidi_remote.get()
            }
            // this side's: a unidirectional stream of the peer has no
            // sending part
            (Directionality::Unidirectional, _) => granted.initial_max_stream_data_uni.get(),
        }
    }
}

/// Withdraw the intents of the connection in the set's state through
/// `publish`: the layer ended, and its intents end with it.
pub(super) fn withdraw_connection_intents<K, P, H>(
    connection: &mut ConnectionIntents<K, P>,
    publish: &mut H,
) where
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
{
    forget_ticket(&mut connection.max_streams.bidirectional, publish);
    forget_ticket(&mut connection.max_streams.unidirectional, publish);
    forget_ticket(&mut connection.streams_blocked.bidirectional, publish);
    forget_ticket(&mut connection.streams_blocked.unidirectional, publish);
    forget_ticket(&mut connection.data_blocked, publish);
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

impl<Lc, K, Rs: StreamResets, P> SendingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    /// The identity check has run, including any implicit opening.
    /// Only growth can change the result of a stream-credit wait.
    pub(super) fn raise_stream_limit(&mut self, limit: VarInt, wakes: &mut WriterWakes) {
        let previous = self.sender.peer_stream_limit();
        self.sender.on_max_stream_data(limit);
        if self.sender.peer_stream_limit() > previous {
            self.wake_own_waits(wakes);
        }
    }

    /// One try of a write of `input` with `marker`: the data it took moves
    /// from the application to the transport, an event for `events`.
    /// Held back by the stream's limit, it keeps `waker` in `slot`, its
    /// handle's, for the MAX_STREAM_DATA, the STOP_SENDING, the end of the
    /// stream through another share or the layer's end that wakes it; held
    /// back by the connection's credit or the send buffer budget, it keeps
    /// nothing, and whoever writes registers it for those and for the end
    /// ([`wait_for_shared`](Self::wait_for_shared)). Once the write took data
    /// or failed, its handle waits no more, and the stream had its turn
    /// ([`write_had_result`](Self::write_had_result)).
    #[allow(clippy::type_complexity)] // the write's result
    pub(super) fn write_from<B: Buf + ?Sized, E: SharedEvents>(
        &mut self,
        events: &StreamEvents<E>,
        input: &mut B,
        marker: &MarkerOf<P>,
        slot: &mut Option<WaitSlot>,
        waker: LocalTask<'_>,
        wakes: &mut WriterWakes,
    ) -> Result<WriteOutcome, WriteError<WriteLimitReasonOf<Rs, P>, Lc>> {
        // The termination policy sees DataAppended after the buffer
        // accepted the prefix. A panic there has no WriteReport.
        let offset = self.sender.written_end();
        let mut writing = OnPanic::new((self, slot, wakes), |(part, slot, wakes)| {
            if part.record_append(events, offset) {
                part.write_had_result(slot, wakes);
                wakes.publish_prefix = true;
            } else {
                part.writer_stops_waiting(slot, wakes);
            }
        });
        let (part, slot, _) = writing.held();
        if slot.is_some()
            && input.has_remaining()
            && let Some(wait) = part.give_way(**slot)
        {
            writing.disarm();
            return Ok(WriteOutcome::Wait(wait));
        }
        let outcome = part.sender.write(input, marker);
        let (part, slot, wakes) = writing.disarm();
        match &outcome {
            Ok(WriteOutcome::Wait(wait)) => part.writer_waits(*wait, slot, waker, wakes),
            Ok(WriteOutcome::Written(report)) if report.new_bytes == VarInt::ZERO => {}
            Ok(WriteOutcome::Written(_)) | Err(_) => part.write_had_result(slot, wakes),
        }
        if E::ENABLED {
            part.record_append(events, offset);
        }
        outcome
    }

    /// Record exactly the committed prefix, including when a policy
    /// unwound after accepting it. Only queue the event here.
    fn record_append<E: SharedEvents>(&mut self, events: &StreamEvents<E>, offset: VarInt) -> bool {
        let end = self.sender.written_end();
        if end <= offset {
            return false;
        }
        self.events_due.data_moved(
            events,
            StreamDataMoved {
                stream_id: self.sender.stream_id(),
                offset: offset.get(),
                length: end.get() - offset.get(),
                from: DataLocation::Application,
                to: DataLocation::Transport,
                additional_info: None,
            },
        );
        true
    }

    /// The writer of `slot` waits for `wait`, with `waker`; what was in the
    /// slot is dropped through `wakes`. If it waits for what the streams
    /// share, [`wait_for_shared`](Self::wait_for_shared) puts it into the slot,
    /// and an earlier registration stays there until then.
    ///
    /// A write that was woken for what the streams share and waits for the
    /// stream's own limit now has no use for it: its registration goes, so the
    /// next stream has its turn at once. The stream keeps its places.
    fn writer_waits(
        &mut self,
        wait: WriteWait,
        slot: &mut Option<WaitSlot>,
        waker: LocalTask<'_>,
        wakes: &mut WriterWakes,
    ) {
        if !matches!(wait, WriteWait::ConnectionCredit | WriteWait::Admission) {
            let mut replacing = OnPanic::new((self, slot, wakes), |(end, slot, wakes)| {
                end.writer_stops_waiting(slot, wakes);
            });
            let waker = match waker {
                LocalTask::Owned(task) => task.clone(),
                LocalTask::Locked(task) => {
                    let Some(task) = task.take() else {
                        // The outer poll protects the slot across the
                        // unlocked clone and the retry.
                        replacing.disarm();
                        return;
                    };
                    task
                }
            };
            let writer = WaitingWriter {
                waker,
                shared: None,
            };
            let (part, slot, wakes) = replacing.held();
            wakes.let_go_writers(part.writers.keep(slot, writer));
            replacing.disarm();
        }
    }

    /// Have a writer wait with `waker`, whatever the state of the stream.
    #[cfg(test)]
    pub(super) fn keep_writer(&mut self, waker: Waker) {
        let writer = WaitingWriter {
            waker,
            shared: None,
        };
        assert!(self.writers.keep(&mut None, writer).is_none());
    }

    /// Whether the writer of `slot` was woken for what the streams share ahead
    /// of others that were woken with it and are before it: then it waits once
    /// more, for what this returns, and [`wait_for_shared`](Self::wait_for_shared)
    /// has it polled again after them. An executor may run the task woken last
    /// first; without this, the stream that had the last turn would have the
    /// next one too.
    fn give_way(&mut self, slot: Option<WaitSlot>) -> Option<WriteWait> {
        // nobody waits here any more once writing ended
        self.writers.get_mut(slot)?.shared.as_mut()?.give_way()
    }

    /// A write of the handle of `slot` has a result: the stream had its turn,
    /// and the writer waits no more. Other writers of the stream that wait stay
    /// at the place it had, so each may have its turn there yet.
    fn write_had_result(&mut self, slot: &mut Option<WaitSlot>, wakes: &mut WriterWakes) {
        self.places = SharedPlaces::default();
        self.writer_stops_waiting(slot, wakes);
    }

    /// The writer of `slot` has a result, or is dropped: it waits no more, and
    /// has no slot any more. What it left is dropped through `wakes`. The
    /// stream keeps its places.
    pub(super) fn writer_stops_waiting(
        &mut self,
        slot: &mut Option<WaitSlot>,
        wakes: &mut WriterWakes,
    ) {
        wakes.let_go_writers(self.writers.withdraw(slot));
    }

    /// One try to lend storage for a write of `wanted` bytes, which waits as
    /// [`write_from`](Self::write_from) does.
    #[allow(clippy::type_complexity)] // the write's result
    fn lend_from(
        &mut self,
        wanted: NonZeroUsize,
        slot: &mut Option<WaitSlot>,
        waker: LocalTask<'_>,
        wakes: &mut WriterWakes,
    ) -> Result<LendOutcome<super::lending::RawLoan>, WriteError<WriteLimitReasonOf<Rs, P>, Lc>>
    {
        if let Some(wait) = self.give_way(*slot) {
            return Ok(LendOutcome::Wait(wait));
        }
        let outcome = self.sender.lend(wanted);
        match &outcome {
            Ok(LendOutcome::Wait(wait)) => self.writer_waits(*wait, slot, waker, wakes),
            Ok(LendOutcome::Lent(_)) => self.write_had_result(slot, wakes),
            Err(_) => self.write_had_result(slot, wakes),
        }
        outcome
    }

    /// Lends into `exchange` for a write of `wanted` bytes, as
    /// [`lend_from`](Self::lend_from) does. What is in it, a loan the part gave
    /// before, is given back first, what was put there appended with `marker`
    /// ([`give_loan_back`](Self::give_loan_back)). It is empty when nothing is
    /// lent.
    #[allow(clippy::too_many_arguments)] // the write's own, and its handle's slot
    #[allow(clippy::type_complexity)] // the write's result
    pub(super) fn lend_into<E: SharedEvents>(
        &mut self,
        events: &StreamEvents<E>,
        exchange: &mut LoanExchange<'_, MarkerOf<P>>,
        marker: &MarkerOf<P>,
        wanted: NonZeroUsize,
        slot: &mut Option<WaitSlot>,
        waker: LocalTask<'_>,
        wakes: &mut WriterWakes,
    ) -> Result<Result<(), WriteWait>, WriteError<WriteLimitReasonOf<Rs, P>, Lc>> {
        let back = exchange.loan.take();
        let only_lends = back.is_none();
        if let Some(back) = back {
            let start = self.events_due.position();
            self.give_loan_back(events, back, marker, wakes);
            if E::ENABLED {
                exchange.deferred = self.events_due.defer_since(start);
            }
        }
        Ok(match self.lend_from(wanted, slot, waker, wakes)? {
            LendOutcome::Lent(lent) => {
                *exchange.loan = Some(LoanOf {
                    raw: lent,
                    markers: None,
                });
                wakes.only_lent = only_lends;
                Ok(())
            }
            LendOutcome::Wait(wait) => Err(wait),
        })
    }

    /// Give `loan` back; what was put into it, appended with `marker`, moves
    /// from the application to the transport, an event for `events`, and so
    /// does the stream's end if a close waited for this loan. The writers that
    /// wait for the stream's limit are woken, through `wakes`: some of what it
    /// held may be free again, and if not, the peer's limit is what holds them
    /// back from now on. Those that wait for what the streams share are woken
    /// as others that do are, if some of it is given back. If giving it back
    /// ended the stream, as the policy may have reset it, all are woken, and
    /// those that wait for the acknowledgments.
    pub(super) fn give_loan_back<E: SharedEvents>(
        &mut self,
        events: &StreamEvents<E>,
        loan: LoanOf<MarkerOf<P>>,
        marker: &MarkerOf<P>,
        wakes: &mut WriterWakes,
    ) {
        let before = self.sender.end_state();
        self.closing(events, |part| {
            let offset = part.sender.written_end();
            let mut returning = OnPanic::new(part, |part| {
                wakes.publish_prefix |= part.record_append(events, offset);
                if part.sender.end_state() != before {
                    wakes.publish_prefix = true;
                    part.wake_writers(wakes);
                } else if part.writers.any(|writer| writer.shared.is_none()) {
                    part.wake_own_waits(wakes);
                }
            });
            let end = returning.held();
            let marker = loan.markers.map_or(
                sakuya_stream_sets::send::lending::ViewMarker::Borrowed(marker),
                sakuya_stream_sets::send::lending::ViewMarker::Prepared,
            );
            let result = end.sender.append_view_loan(loan.raw, marker);
            debug_assert!(!matches!(
                result,
                Err(sakuya_stream_sets::send::lending::LoanReturnError::WrongSender { .. })
            ));
        });
        wakes.publish_prefix = true;
    }

    /// The writer of `slot` waits for `wait`, which the streams of the
    /// connection share: register `waker` with `connection` or `budget`, at
    /// the place the stream has there or else behind all others, and keep the
    /// registration in the slot; what was there is dropped through `wakes`. A
    /// writer that gives way is woken again instead.
    pub(super) fn wait_for_shared(
        &mut self,
        wait: WriteWait,
        slot: &mut Option<WaitSlot>,
        tasks: &mut SharedTasks,
        connection: &AtomicConnectionSendFlowController,
        budget: &SharedSendBufferBudget,
        wakes: &mut WriterWakes,
    ) -> SharedWaiting {
        if self.writing_ended() {
            return SharedWaiting::Ended;
        }
        let (local, task) = tasks.tasks.take().expect("prepared once");
        if let Some(writer) = self.writers.get_mut(*slot)
            && writer.shared.as_mut().is_some_and(SharedWait::gave_way)
        {
            // Keep the place but follow a write that moved to another task.
            wakes.repoll(&mut writer.waker, local, task);
            return SharedWaiting::GaveWay;
        }
        // registered again before the last registration is dropped, so that
        // the writer is registered throughout
        let signal = tasks.queue.register(task);
        let waker = &signal.waker();
        let registration = match wait {
            WriteWait::ConnectionCredit => {
                let place = &mut self.places.connection_credit;
                let registration = match *place {
                    Some(place) => connection.register_credit_waker_at(waker, place),
                    None => connection.register_credit_waker(waker),
                };
                *place = Some(registration.place());
                registration
            }
            WriteWait::Admission => {
                let place = &mut self.places.admission;
                let registration = match *place {
                    Some(place) => budget.register_waker_at(waker, place),
                    None => budget.register_waker(waker),
                };
                *place = Some(registration.place());
                registration
            }
            _ => unreachable!("only shared waits register here"),
        };
        let writer = WaitingWriter {
            waker: local,
            shared: Some(SharedWait::new(wait, registration, signal)),
        };
        wakes.let_go_writers(self.writers.keep(slot, writer));
        SharedWaiting::Registered
    }

    /// What the writers are to hear of the end of the stream's sending.
    fn end_to_tell(&self) -> EndTold {
        if matches!(self.sender.end_state(), SendEndState::Reset { .. }) {
            EndTold::Reset
        } else if self.writing_ended() {
            EndTold::NoMoreWrites
        } else {
            EndTold::Nothing
        }
    }

    /// Whether no write can take data any more, whatever the peer grants.
    fn writing_ended(&self) -> bool {
        self.sender.is_connection_closed()
            || self.sender.is_closing()
            || !matches!(self.sender.end_state(), SendEndState::Open)
    }

    /// Close the stream: its end moves to the transport, an event for
    /// `events`, when the close ends a stream that was open; closing again
    /// moves nothing. While loans are out, the end moves once the last is
    /// given back ([`give_loan_back`](Self::give_loan_back)). The writers
    /// that wait are woken as [`end_locally`](Self::end_locally) and
    /// [`after_change`](Self::after_change) say.
    pub(super) fn close_from<E: SharedEvents>(
        &mut self,
        events: &StreamEvents<E>,
        wakes: &mut WriterWakes,
    ) -> Result<(), CloseError<Lc>> {
        if matches!(self.sender.end_state(), SendEndState::Closed { .. }) {
            return self.sender.close();
        }
        self.closing(events, |part| {
            part.end_locally(wakes, SenderOf::<Lc, Rs, P>::close)
        })
    }

    /// Change the part with `change`, which may commit a close: then the
    /// stream's end moves from the application to the transport, an event for
    /// `events`.
    fn closing<R, E: SharedEvents>(
        &mut self,
        events: &StreamEvents<E>,
        change: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let was_open = E::ENABLED.then(|| matches!(self.sender.end_state(), SendEndState::Open));
        // The last return can commit a close even when its policy panics.
        // Record the FIN after any data queued by the inner return guard.
        let mut closing = OnPanic::new(self, |part| {
            if was_open == Some(true)
                && let SendEndState::Closed { final_size, .. } = part.sender.end_state()
            {
                let moved = StreamDataMoved {
                    stream_id: part.sender.stream_id(),
                    offset: final_size.get(),
                    length: 0,
                    from: DataLocation::Application,
                    to: DataLocation::Transport,
                    additional_info: Some(DataMovedAdditionalInfo::FinSet),
                };
                part.events_due.data_moved(events, moved);
            }
        });
        change(closing.held())
    }

    /// One poll of a wait for every byte and the FIN to be acknowledged:
    /// while they are not, `waker` is registered in `registration`, which
    /// must be empty, for the acknowledgment, the STOP_SENDING, a reset
    /// through another share or the layer's end that wakes it.
    pub(super) fn poll_all_acknowledged(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
    ) -> Poll<Result<(), AllAcknowledgedError<Lc>>> {
        // A reset that keeps a reliable size ends in "Data Recvd" too, once
        // the data below that size is acknowledged; the rest was given up.
        if self.sender.terminal_state() == Some(SendTerminalState::DataRecvd)
            && matches!(self.sender.end_state(), SendEndState::Closed { .. })
        {
            return Poll::Ready(Ok(()));
        }
        // Even after RESET_STREAM is acknowledged, flush retains the
        // original reset cause and checks the layer's end first.
        match self.sender.flush() {
            Err(FlushError::LayerEnded { source }) => return Poll::Ready(Err(source.into())),
            Err(FlushError::Reset { source }) => return Poll::Ready(Err(source.into())),
            Ok(()) => {}
        }
        self.wait_for_acknowledgment(registration, waker);
        Poll::Pending
    }

    /// Have `waker` woken, until `registration` is dropped, when what was
    /// acknowledged or how the sending ends may have changed.
    fn wait_for_acknowledgment(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
    ) {
        debug_assert!(registration.is_none(), "dropped under the part's lock");
        let waits = self.acknowledgment_waits.get_or_insert_default();
        *registration = Some(waits.register(waker));
    }

    /// One poll of a wait for the reliable part of the stream and the frame
    /// that ends it to be acknowledged: the reliable size then, which is the
    /// final size for a normal close and zero for RESET_STREAM. While they are
    /// not, `waker` is registered in `registration`, which must be empty; a
    /// reset that lowers the reliable size wakes it too.
    pub(super) fn poll_reliable_acknowledged(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        if self.sender.terminal_state().is_some() {
            match self.sender.end_state() {
                SendEndState::Closed { final_size, .. } => return Poll::Ready(Ok(final_size)),
                SendEndState::Reset { target, .. } => {
                    return Poll::Ready(Ok(target.reliable_size()));
                }
                // invariant: only a committed end is acknowledged
                SendEndState::Open => debug_assert!(false, "an open stream is not done"),
            }
        }
        if let Err(FlushError::LayerEnded { source }) = self.sender.flush() {
            return Poll::Ready(Err(source));
        }
        self.wait_for_acknowledgment(registration, waker);
        Poll::Pending
    }

    /// Lends the termination policy to `adapt`, while the part is open.
    pub(super) fn adapt_termination<R>(
        &mut self,
        adapt: impl FnOnce(&mut Rs::SendTermination) -> R,
    ) -> Result<R, SendingEndedError<Lc>> {
        match self.sender.flush() {
            Err(FlushError::LayerEnded { source }) => return Err(source.into()),
            Err(FlushError::Reset { source }) => return Err(source.into()),
            Ok(()) => {}
        }
        if self.sender.is_closing() || !matches!(self.sender.end_state(), SendEndState::Open) {
            return Err(SendingEndedError::Closed);
        }
        Ok(adapt(&mut self.sender.composition_mut().termination))
    }

    /// The writer gives the stream up: the sending part hears that its
    /// writer was abandoned, and nobody waits to write any more; the wakers
    /// of those who did are dropped through `wakes`.
    pub(super) fn give_up(&mut self, wakes: &mut WriterWakes) {
        self.writer_gone = true;
        // The policy can unwind while the sender is still open. Nobody
        // owns these waits any more, regardless of the policy's decision.
        wakes.let_go_writers(self.writers.take());
        wakes.let_go(&mut self.borrowed_final_size_wait);
        self.sender.on_writer_abandoned();
        self.sync_budget();
    }
}

impl<Lc, K, Rs: StreamResets, P> ReceivingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq,
{
    /// Read with `read`, which gives what the receiving part of `stream_id`
    /// gives; keep `waker` in `slot`, its handle's, when it has to wait, for
    /// the STREAM or RESET_STREAM frame, or the layer's end, that wakes it. A
    /// ready read clears the slot even when the destination has no room.
    ///
    /// The data read moves from the transport to the application, an event for
    /// `events`; so does the peer's reset the first time a read
    /// gives it, as it leaves the part in a state that keeps it.
    ///
    /// Whom a read that did not have to wait has to wake
    /// ([`readers_woken_by_read`](Self::readers_woken_by_read)), and the waker
    /// that was in the slot, are put into `readers`, which comes empty, for
    /// the caller to wake and drop once it let the part's lock go. Whom to wake
    /// is there also when `read` panics.
    pub(super) fn poll_read_with<E: SharedEvents, R>(
        &mut self,
        stream_id: StreamId,
        events: &StreamEvents<E>,
        slot: &mut Option<WaitSlot>,
        waker: &Waker,
        readers: &mut ReaderWakes,
        read: impl FnOnce(&mut Self) -> Result<ReadOutcome<R>, ReadErrorOf<Lc, Rs>>,
    ) -> Poll<Result<ReadOutcome<R>, ReadErrorOf<Lc, Rs>>> {
        let before = E::ENABLED.then(|| {
            (
                self.receiver.parts().delivered_end(),
                self.receiver.receive_state(),
            )
        });
        // The buffer read into is the application's, which may panic. What was
        // put into it before stays delivered, and may be what somebody waits
        // for.
        let mut reading = OnPanic::new((&mut *self, &mut *readers), |(end, readers)| {
            *readers = end.readers_woken_by_read();
        });
        let result = read(reading.held().0);
        reading.disarm();
        if let Ok(ReadOutcome::Data(_) | ReadOutcome::NoProgress | ReadOutcome::End) = &result {
            *readers = self.readers_woken_by_read();
        }
        if let Some((offset, state)) = before {
            let moved = match &result {
                Ok(ReadOutcome::Data(_)) => {
                    let delivered = self.receiver.parts().delivered_end();
                    Some((delivered.get().saturating_sub(offset.get()), None))
                }
                Err(ReadError::Reset { .. }) if self.receiver.receive_state() != state => {
                    Some((0, Some(DataMovedAdditionalInfo::StreamReset)))
                }
                Ok(_) | Err(_) => None,
            };
            if let Some((length, additional_info)) = moved {
                let moved = StreamDataMoved {
                    stream_id,
                    offset: offset.get(),
                    length,
                    from: DataLocation::Transport,
                    to: DataLocation::Application,
                    additional_info,
                };
                self.events_due.data_moved(events, moved);
            }
        }
        match result {
            Ok(ReadOutcome::Wait) => {
                readers.let_go(self.readers.keep(slot, waker.clone()));
                Poll::Pending
            }
            other => {
                readers.let_go(self.reader_stops_waiting(slot));
                Poll::Ready(other)
            }
        }
    }

    /// The reader of `slot` has a result, or is dropped: it waits no more, and
    /// has no slot any more. Its waker, to be dropped once the part's lock is let
    /// go.
    #[must_use = "a waker is dropped under no lock of the set"]
    pub(super) fn reader_stops_waiting(&mut self, slot: &mut Option<WaitSlot>) -> Option<Waker> {
        self.readers.withdraw(slot)
    }

    /// The peer's reset, or the failure that ended reading
    /// ([`StreamReceiver::reset_received`]); while neither came, `waker` is
    /// registered in `registration`, which must be empty.
    pub(super) fn poll_reset_received(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
    ) -> Poll<ReadErrorOf<Lc, Rs>> {
        debug_assert!(registration.is_none(), "dropped under the part's lock");
        match self.receiver.reset_received() {
            Some(error) => Poll::Ready(error),
            None => {
                let waits = self.reset_waits.get_or_insert_default();
                *registration = Some(waits.register(waker));
                Poll::Pending
            }
        }
    }

    /// The wakers to wake after a read that delivered data, once the part's
    /// lock is let go: those of everyone who waits, if the read took the last
    /// byte the peer owed before its reset, or the last before a local limit.
    /// No frame wakes who waits for that.
    fn readers_woken_by_read(&mut self) -> ReaderWakes {
        if (!self.readers.is_empty() || self.reset_waits.is_some())
            && self.receiver.reset_received().is_some()
        {
            self.take_readers()
        } else {
            ReaderWakes::default()
        }
    }

    /// The reader gives the reading up: the receiving part hears that its
    /// reader was dropped, and nobody waits to read any more. The wakers of
    /// those who did, for the caller to drop once it let the part's lock go.
    pub(super) fn give_up(&mut self, readers: &mut ReaderWakes) {
        self.receiver.reader_dropped();
        readers.discard(self.take_every_waiter());
    }
}

/// What a read into a buffer gave, as nitori_io's `Read` has it: `0` at
/// the end of the stream or for no room.
pub(super) fn read_count<Er>(
    read: Poll<Result<ReadOutcome<NonZeroUsize>, Er>>,
) -> Poll<Result<usize, Er>> {
    read.map_ok(|outcome| match outcome {
        ReadOutcome::Data(copied) => copied.get(),
        ReadOutcome::NoProgress | ReadOutcome::End | ReadOutcome::Wait => 0,
    })
}

/// What a read of a block gave: `None` at the end of the stream.
pub(super) fn read_block<X, Er>(
    read: Poll<Result<ReadOutcome<X>, Er>>,
) -> Poll<Result<Option<X>, Er>> {
    read.map_ok(|outcome| match outcome {
        ReadOutcome::Data(chunk) => Some(chunk),
        // invariant: a block read takes no target that can be full
        ReadOutcome::NoProgress | ReadOutcome::End | ReadOutcome::Wait => None,
    })
}

// ---- making the parts, and the frames of the connection ----

/// The sending part of `id`, a stream of the set of `facts` that the peer
/// grants `granted`, as it is made: the peer's limit for its type, an empty
/// buffer, the codes of the resets its policies send by themselves, and the
/// connection's send flow controller `connection`.
#[allow(clippy::too_many_arguments)]
pub(super) fn new_sending_end<Lc, K, Rs: StreamResets, P>(
    facts: &StreamSetFacts<Rs::PeerSupport>,
    granted: &FlowControlParameters,
    support: Rs::PeerSupport,
    id: StreamId,
    send_abandon_code: ApplicationErrorCode,
    destination_exhausted_code: ApplicationErrorCode,
    connection: &Arc<AtomicConnectionSendFlowController>,
    budget: &SharedSendBufferBudget,
) -> SendingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    let mut composition =
        send_composition::<Rs, P>(send_abandon_code, destination_exhausted_code, budget);
    Rs::set_peer_support(&mut composition.termination, support);
    SendingEnd::new(StreamSender::new(
        id,
        facts.send_limit(granted, id),
        composition,
        Arc::clone(connection),
    ))
}

/// The receiving part of `id`, a stream of the set of `facts`, as it is
/// made: the window this side grants a stream of its type (used both as the
/// initial stream limit and as the fixed sliding window of
/// [`SlidingWindowAdvertisement`]), and the code of the STOP_SENDING its
/// policy sends by itself.
///
/// If the configured initial receive window for `id`'s stream type is `0`, the
/// default [`SlidingWindowAdvertisement`] policy cannot raise the stream limit
/// from read progress alone; raising it in that setup requires raising the
/// limit separately or using a custom receive flow-control policy.
pub(super) fn new_receiving_end<Lc, K, Rs: StreamResets, P>(
    facts: &StreamSetFacts<Rs::PeerSupport>,
    id: StreamId,
    receive_abandon_code: ApplicationErrorCode,
) -> ReceivingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq,
{
    let window = facts.receive_window(id);
    ReceivingEnd::new(StreamReceiver::new(
        ReceiveComposition::new(
            PagedReceiveBuffer::new(),
            SlidingWindowAdvertisement::new(window),
            FollowingTermination::new(receive_abandon_code),
        ),
        window,
    ))
}

impl<Lc, K, Rs: StreamResets, P> SendingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    /// The layer ended as `end`: the sending part hears of it, the
    /// intents of its tickets are withdrawn through `publish`, and the
    /// writers that wait are woken through `wakes`.
    pub(super) fn layer_ended<H>(
        &mut self,
        end: LayerEnd<Lc>,
        publish: &mut H,
        wakes: &mut WriterWakes,
    ) where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.fin_data = None;
        self.sender.on_layer_ended(end);
        self.sync_budget();
        forget_ticket(&mut self.data, publish);
        forget_ticket(&mut self.reset, publish);
        forget_ticket(&mut self.blocked, publish);
        self.wake_every_waiter(wakes);
    }
}

impl<Lc, K, Rs: StreamResets, P> ReceivingEnd<Lc, K, Rs, P> {
    /// The layer ended as `end`: the receiving part hears of it, the
    /// intents of its tickets are withdrawn through `publish`, and the
    /// wakers of the readers that wait are given for the caller to wake once
    /// it let the part's lock go.
    pub(super) fn layer_ended<H>(&mut self, end: LayerEnd<Lc>, publish: &mut H) -> ReaderWakes
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.receiver.layer_ended(end);
        forget_ticket(&mut self.stop, publish);
        forget_ticket(&mut self.max_stream_data, publish);
        self.take_every_waiter()
    }

    /// A MAX_STREAM_DATA of `maximum` was lost: the limit in effect is sent
    /// again while it is no lower (RFC 9000 §13.3).
    pub(super) fn max_stream_data_lost(&mut self, maximum: VarInt) {
        if self.receiver.opened_limit() >= maximum {
            self.max_stream_data_lost = true;
        }
    }
}

impl<K, P> ConnectionReceive<K, P>
where
    P: Clone + PartialEq,
{
    /// Write the MAX_DATA frame of the limit due into `packet`; once
    /// written, the limit is in effect, and its ticket goes through
    /// `publish` as written.
    pub(super) fn write_max_data<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxDataSummary, Idx>,
    {
        let Some(limit) = self.max_data_due() else {
            return Supplied::Open(packet);
        };
        let summary = MaxDataSummary {
            maximum_data: limit,
        };
        if write_frame(&mut packet, max_data_frame(limit), summary) {
            self.flow.raise_limit(limit);
            self.max_data_lost = false;
            release_ticket(&mut self.max_data, publish);
        }
        Supplied::Open(packet)
    }

    /// The peer is blocked at the limit of `frame`, which may make a MAX_DATA
    /// due. One already due keeps its intent, and one already written has
    /// raised the limit, so that a report sent before the peer saw it
    /// changes nothing.
    pub(super) fn on_data_blocked(&mut self, frame: &DataBlockedFrame) {
        self.flow.record_peer_blocked(frame.maximum_data().get());
    }

    /// A MAX_DATA of `maximum` was lost: the limit in effect is sent again
    /// while it is no lower (RFC 9000 §13.3).
    pub(super) fn max_data_lost(&mut self, maximum: VarInt) {
        if self.flow.limit() >= maximum {
            self.max_data_lost = true;
        }
    }

    /// The layer ended: no MAX_DATA is sent any more, and the intent of
    /// its ticket is withdrawn through `publish`.
    pub(super) fn layer_ended<H>(&mut self, publish: &mut H)
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.ended = true;
        forget_ticket(&mut self.max_data, publish);
    }
}

impl<Lc, K, P, S, R, Ps> SetState<Lc, K, P, S, R, Ps>
where
    P: Clone + PartialEq,
{
    /// The set of a ledger of the facts `facts`, with nothing in it.
    pub(super) fn new(facts: &StreamSetFacts<Ps>) -> Self
    where
        Ps: Copy,
    {
        Self {
            ledger: StreamIdLedger::new(
                facts.role,
                initial_max_streams(&facts.granted_by_peer),
                initial_max_streams(&facts.granted_to_peer),
            ),
            senders: BTreeMap::new(),
            receivers: BTreeMap::new(),
            held_senders: BTreeMap::new(),
            held_receivers: BTreeMap::new(),
            undelivered_senders: BTreeMap::new(),
            undelivered_receivers: BTreeMap::new(),
            end: None,
            connection: ConnectionIntents::default(),
            granted_by_peer: facts.granted_by_peer,
            peer_reset_support: facts.peer_reset_support,
            open_waiters: ByDirectionality::default(),
            observers: ByDirectionality::default(),
            accept_waiters: ByDirectionality::default(),
        }
    }

    /// The peer's MAX_STREAMS `frame`: a limit that grows gives up to the
    /// newly granted count of wakers waiting to open a stream of its
    /// directionality in FIFO order, for the caller to wake once it let the
    /// set's lock go, as each takes the lock again to open; one that does
    /// not grow is ignored (RFC 9000 §19.11), as is any once the layer
    /// ended.
    #[must_use]
    pub(super) fn on_max_streams(&mut self, frame: &MaxStreamsFrame) -> super::credit::Waiting {
        let directionality = frame.directionality();
        let old_limit = self.ledger.local_limit(directionality).get();
        if self.end.is_none()
            && self
                .ledger
                .on_max_streams(directionality, frame.maximum_streams().get())
        {
            let new_limit = self.ledger.local_limit(directionality).get();
            let delta = usize::try_from(new_limit.saturating_sub(old_limit)).unwrap_or(usize::MAX);
            let mut waiting = self
                .open_waiters
                .get_mut(directionality)
                .take_up_to(delta)
                .into();
            self.broadcast(directionality, &mut waiting);
            waiting
        } else {
            Default::default()
        }
    }

    /// Check the stream `id` of a frame of the peer with `identify`, the
    /// ledger's check for the part the frame is for. A frame may open several
    /// streams at once (RFC 9000 §3.2): the wakers are of as many of those who
    /// wait to accept one, for the caller to wake once it let the set's lock
    /// go.
    pub(super) fn identify<Er>(
        &mut self,
        id: StreamId,
        identify: impl FnOnce(&mut StreamIdLedger) -> Result<IdentifiedStream, Er>,
    ) -> Result<(IdentifiedStream, Vec<Waker>), Er> {
        let directionality = id.directionality();
        let before = self.ledger.peer_opened(directionality);
        let identified = identify(&mut self.ledger)?;
        let opened = self.ledger.peer_opened(directionality) - before;
        let opened = usize::try_from(opened).unwrap_or(usize::MAX);
        let accepting = self
            .accept_waiters
            .get_mut(directionality)
            .take_up_to(opened);
        Ok((identified, accepting))
    }

    /// Open the next stream of `directionality` of this side; at the peer's
    /// limit, `None`, with `waiter` waiting if one is given. The waker the
    /// registration of `waiter` let go, for the caller to drop once it let
    /// the set's lock go.
    pub(super) fn open_local(
        &mut self,
        directionality: Directionality,
        waiter: Option<StreamWaiter<'_>>,
    ) -> (Option<StreamId>, Option<Waker>) {
        let opened = self.ledger.open_local(directionality).ok();
        let let_go = waiter.and_then(|waiter| {
            if opened.is_some() {
                self.withdraw(waiter)
            } else {
                self.wait(StreamWait::Open, directionality, waiter)
            }
        });
        (opened, let_go)
    }

    /// The next stream of `directionality` the peer opened that was not
    /// accepted yet, in the order they opened; `None`, with `waiter` waiting,
    /// while there is none. The waker is as for
    /// [`open_local`](Self::open_local).
    ///
    /// No frame may have named the stream yet, which opened with a higher one:
    /// the caller makes the parts it lacks.
    pub(super) fn accept_peer(
        &mut self,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
    ) -> (Option<StreamId>, Option<Waker>) {
        match self.ledger.accept_peer(directionality) {
            Some(id) => (Some(id), self.withdraw(waiter)),
            None => (None, self.wait(StreamWait::Accept, directionality, waiter)),
        }
    }

    /// Write the MAX_STREAMS frame of `directionality` with the limit due
    /// into `packet`; once written, the peer may open streams up to it.
    pub(super) fn write_max_streams<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        directionality: Directionality,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamsSummary, Idx>,
    {
        let Some(limit) = self.max_streams_due(directionality) else {
            return Supplied::Open(packet);
        };
        let summary = MaxStreamsSummary {
            directionality,
            maximum_streams: limit,
        };
        if write_frame(
            &mut packet,
            max_streams_frame(directionality, limit),
            summary,
        ) {
            self.ledger.raise_peer_limit(directionality, limit);
            *self.connection.max_streams_lost.get_mut(directionality) = false;
            release_ticket(self.connection.max_streams.get_mut(directionality), publish);
        }
        Supplied::Open(packet)
    }

    /// Write the DATA_BLOCKED frame of the connection's limit into
    /// `packet`.
    pub(super) fn write_data_blocked<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DataBlockedSummary, Idx>,
    {
        let Some(limit) = self.data_blocked_due() else {
            return Supplied::Open(packet);
        };
        let summary = DataBlockedSummary {
            maximum_data: limit,
        };
        if write_frame(&mut packet, data_blocked_frame(limit), summary) {
            self.connection.data_blocked_signal.on_sent(limit);
            release_ticket(&mut self.connection.data_blocked, publish);
        }
        Supplied::Open(packet)
    }

    /// Write the STREAMS_BLOCKED frame of this side's streams of
    /// `directionality` into `packet`.
    pub(super) fn write_streams_blocked<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        directionality: Directionality,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamsBlockedSummary, Idx>,
    {
        let Some(limit) = self.streams_blocked_due(directionality) else {
            return Supplied::Open(packet);
        };
        let summary = StreamsBlockedSummary {
            directionality,
            maximum_streams: limit,
        };
        if write_frame(
            &mut packet,
            streams_blocked_frame(directionality, limit),
            summary,
        ) {
            self.ledger.on_streams_blocked_sent(directionality, limit);
            release_ticket(
                self.connection.streams_blocked.get_mut(directionality),
                publish,
            );
        }
        Supplied::Open(packet)
    }

    /// A frame of the connection's that `summary` describes was lost: what
    /// it carried is sent again as the set has it now (RFC 9000 §13.3). The
    /// frames of a stream's parts are not the set's and change nothing.
    pub(super) fn connection_frame_lost(
        &mut self,
        summary: &StreamSetFrameSummary,
        connection_send: &AtomicConnectionSendFlowController,
    ) {
        match summary {
            StreamSetFrameSummary::MaxStreams(summary) => {
                let directionality = summary.directionality;
                if self.ledger.peer_limit(directionality) >= summary.maximum_streams {
                    *self.connection.max_streams_lost.get_mut(directionality) = true;
                }
            }
            StreamSetFrameSummary::DataBlocked(summary) => {
                let limit = summary.maximum_data;
                let signal = &mut self.connection.data_blocked_signal;
                signal.on_lost(limit);
                // Repeated only while the limit still holds writes back
                // (RFC 9000 §13.3); a loan or a reset may have returned
                // credit without a new limit. A write held back by the same
                // limit later has a frame sent again.
                if signal.wanted() == Some(limit) && connection_send.available() != VarInt::ZERO {
                    *signal = DataBlockedSignal::new();
                }
            }
            StreamSetFrameSummary::StreamsBlocked(summary) => {
                self.ledger
                    .on_streams_blocked_lost(summary.directionality, summary.maximum_streams);
            }
            StreamSetFrameSummary::Stream(_)
            | StreamSetFrameSummary::ResetStream(_)
            | StreamSetFrameSummary::StopSending(_)
            | StreamSetFrameSummary::MaxData(_)
            | StreamSetFrameSummary::MaxStreamData(_)
            | StreamSetFrameSummary::StreamDataBlocked(_) => {}
        }
    }

    /// The layer ended as `end`: it is kept, the connection's intents are
    /// withdrawn through `publish`, and the wakers waiting to open or
    /// accept are returned for the caller to wake outside any locks. Only
    /// the first end is kept: `None` for any after it.
    #[must_use]
    pub(super) fn layer_ended<H>(
        &mut self,
        end: LayerEnd<Lc>,
        publish: &mut H,
    ) -> Option<super::credit::Waiting>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        if self.end.is_some() {
            return None;
        }
        self.end = Some(end);
        withdraw_connection_intents(&mut self.connection, publish);
        Some(self.take_waiting())
    }

    /// The peer's transport parameters of this handshake grant `granted`
    /// and allow the resets `reset_support` in place of those the layer was
    /// made on, as a client's early layer is made on the remembered ones: a
    /// stream made from now on gets its limit from `granted`, and the
    /// limits on the streams this side opens grow to `granted`'s, returning
    /// the wakers to wake outside any locks; a limit does not shrink
    /// (RFC 9000 §7.4.1, §19.11). Every reset from now on goes by
    /// `reset_support`. Nothing once the layer ended.
    #[must_use]
    pub(super) fn peer_parameters_known(
        &mut self,
        granted: &FlowControlParameters,
        reset_support: Ps,
    ) -> super::credit::Waiting {
        if self.end.is_some() {
            return Default::default();
        }
        self.granted_by_peer = *granted;
        self.peer_reset_support = reset_support;
        let limits = initial_max_streams(granted);
        let mut waiting = self.on_max_streams(&max_streams_frame(
            Directionality::Bidirectional,
            limits.bidirectional,
        ));
        waiting.extend(self.on_max_streams(&max_streams_frame(
            Directionality::Unidirectional,
            limits.unidirectional,
        )));
        waiting
    }
}

impl<Lc, K, P, S, R, Ps> SetState<Lc, K, P, S, R, Ps> {
    pub(super) fn observe(
        &mut self,
        dir: Directionality,
        task: &Waker,
        queue: &crate::shared::writer_wakes::Queue,
    ) -> Option<sakuya_stream_v1::waker_registration::WakerRegistration> {
        if self.ledger.local_opened(dir) < self.ledger.local_limit(dir).get() {
            return None;
        }
        let observers = self
            .observers
            .get_mut(dir)
            .get_or_insert_with(|| super::credit::Observers::new(queue.clone()));
        Some(observers.register(task))
    }
    fn broadcast(&mut self, dir: Directionality, waiting: &mut super::credit::Waiting) {
        if let Some(batch) = self.observers.get_mut(dir).take() {
            waiting.broadcasts.push(batch);
        }
    }

    /// Take all wakers waiting to open, observe or accept a stream.
    #[must_use]
    pub(super) fn take_waiting(&mut self) -> super::credit::Waiting {
        let mut waiting = super::credit::Waiting::default();
        for directionality in DIRECTIONALITIES {
            waiting
                .tasks
                .extend(self.open_waiters.get_mut(directionality).take_all());
            waiting
                .tasks
                .extend(self.accept_waiters.get_mut(directionality).take_all());
            self.broadcast(directionality, &mut waiting);
        }
        waiting
    }

    fn waiters(&mut self, wait: StreamWait, directionality: Directionality) -> &mut StreamWaiters {
        match wait {
            StreamWait::Open => &mut self.open_waiters,
            StreamWait::Accept => &mut self.accept_waiters,
        }
        .get_mut(directionality)
    }

    /// Have `waiter` wait for `wait`; the waker it replaced, if any. Its token
    /// is that of this wait, or of none: a registration it names for another
    /// stream type or operation is not withdrawn ([`StreamWaiter::new`]).
    fn wait(
        &mut self,
        wait: StreamWait,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
    ) -> Option<Waker> {
        let StreamWaiter { token, waker } = waiter;
        let kept = token
            .filter(|token| token.wait == wait && token.directionality == directionality)
            .map(|token| token.key);
        let (key, replaced) = self.waiters(wait, directionality).register(kept, waker);
        *token = Some(StreamWaiterToken {
            wait,
            directionality,
            key,
        });
        replaced
    }

    /// `waiter` got what it waited for: its waker, if it still waited.
    fn withdraw(&mut self, waiter: StreamWaiter<'_>) -> Option<Waker> {
        let StreamWaiterToken {
            wait,
            directionality,
            key,
        } = waiter.token.take()?;
        self.waiters(wait, directionality).remove(key)
    }

    /// The wait `token` names is given up. If it was woken already and what
    /// it was woken for is still there, the next in its queue is to be woken
    /// in its place.
    pub(super) fn cancel_wait(&mut self, token: StreamWaiterToken) -> CancelledWait {
        let StreamWaiterToken {
            wait,
            directionality,
            key,
        } = token;
        let removed = self.waiters(wait, directionality).remove(key);
        let passes_on = removed.is_none()
            && self.end.is_none()
            && match wait {
                StreamWait::Open => {
                    self.ledger.local_limit(directionality).get()
                        > self.ledger.local_opened(directionality)
                }
                StreamWait::Accept => self.ledger.has_peer_to_accept(directionality),
            };
        let next = passes_on
            .then(|| self.waiters(wait, directionality).pop_front())
            .flatten();
        CancelledWait { removed, next }
    }
}

/// The wakers a wait given up leaves ([`SetState::cancel_wait`]), for the
/// caller to deal with once it let the set's lock go.
#[must_use]
pub(super) struct CancelledWait {
    /// Its own, to be dropped.
    pub(super) removed: Option<Waker>,
    /// That of the next in its queue, to be woken.
    pub(super) next: Option<Waker>,
}
