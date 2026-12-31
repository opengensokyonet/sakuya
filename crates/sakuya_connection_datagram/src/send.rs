//! Sending datagrams: the intent of each datagram ([`DatagramIntent`]), the
//! DATAGRAM frames that write it ([`DatagramFrames`]), and the ticket the
//! application keeps for it apart from the connection ([`DatagramTicket`]).
//!
//! A datagram's intent carries its key in the queues of its layer
//! ([`DatagramKey`]), its length and its parameters; its payload stays in
//! the queues. The DATAGRAM frame source writes it through the queues of
//! the established layer, which the lend appends to the lineage, lent the
//! send strategy's publisher in the connection node: they find the payload
//! by the key, and only one of writing and withdrawing it takes place
//! (connection-driver «各组件对意愿票据的要求»). The summary of its frame is
//! the key, by which the queues find it again when its packet is
//! acknowledged or lost. A DATAGRAM is not sent again when it is lost
//! (RFC 9221 §5.1): its ticket hears of the loss, and the frame's
//! acknowledgment is its delivery (§5.2). Without the layer nothing is
//! written and nothing taken back: the datagrams ended with it.
//!
//! | Frame | Kind | Item | Summary | Delivered | Lost |
//! | --- | --- | --- | --- | --- | --- |
//! | DATAGRAM | [`DatagramFrames`] | the intent | [`DatagramSummary`]: the datagram's key | the ticket says acknowledged | the ticket says lost; nothing is sent again |

pub mod holder;

use core::{
    fmt,
    future::{Future, poll_fn},
    task::{Poll, Waker},
};
use sakuya_wire_v1::frame::write::{DelimitedFrame, InFlightClass, ToPacketEndFrame};
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};

use bytes::Bytes;
use nitori_sync::{IntoShared, IsExclusive, LocalShare, SatisfiesShare, SendShare, SyncShare};

use sakuya_stream_v1::{
    send_options::{
        destination::{DestinationFallback, SendDestination, Unfulfilled},
        urgency::{SendUrgency, Urgency},
    },
    waker_registration::{WakerRegistration, WakerRegistry},
};
use sakuya_var_int::{VarInt, VarIntWidth};
use sakuya_wire_datagram::DatagramFrame;

use self::holder::{ArcCounted, Exclusive, RcCounted, TicketHolder};
use super::frame_len_with_length;
use crate::{lock, locked::QueuesState};

use sakuya_connection::{
    feedback::InjectSummary,
    frame_source::FrameSourceKind,
    send_strategy::{
        IntentState, IntentTicketRelease, IntentTicketState, IntentTicketWithdraw, MinimumLengths,
        SendIntent, SendIntentHandle,
        ranked::{RankedIntent, SendPriority, SendRank},
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

// ---- the frames written ----

/// Write `payload` as one DATAGRAM frame into `packet`, with `summary`:
/// without a Length field when the packet has the last position, otherwise
/// with one of the shortest width. Nothing is written when the frame does
/// not fit, or when `start`, asked once the frame fits and before it is
/// written, says it may not be; whether it was written comes back too.
pub(super) fn write_datagram<W, Q, Idx>(
    payload: Bytes,
    packet: OpenPacket<W, InFlightClass, Q>,
    summary: DatagramSummary,
    start: impl FnOnce() -> bool,
) -> (Supplied<W, InFlightClass, Q>, bool)
where
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<DatagramSummary, Idx>,
    Q: PacketPosition,
{
    let summary = <SummaryOf<W>>::inject_summary(summary);
    match packet.into_last() {
        Ok(last) => {
            let frame = DatagramFrame::without_length(payload);
            if ToPacketEndFrame::encoded_len(&frame) > last.remaining() || !start() {
                return (Supplied::Open(last.into_position()), false);
            }
            match last.write_last(frame, summary) {
                Ok(closed) => (Supplied::Closed(closed), true),
                Err(rejected) => {
                    debug_assert!(false, "the frame was measured against the room");
                    (
                        Supplied::Open(rejected.into_parts().0.into_position()),
                        false,
                    )
                }
            }
        }
        Err(mut packet) => {
            let width =
                VarIntWidth::shortest(VarInt::try_from(payload.len()).unwrap_or(VarInt::MAX));
            let Ok(frame) = DatagramFrame::with_length(width, payload) else {
                // invariant: the shortest width holds the length
                return (Supplied::Open(packet), false);
            };
            if DelimitedFrame::encoded_len(&frame) > packet.remaining() || !start() {
                return (Supplied::Open(packet), false);
            }
            let written = packet.write_frame(frame, summary);
            debug_assert!(written.is_ok(), "the frame was measured against the room");
            (Supplied::Open(packet), written.is_ok())
        }
    }
}

// ---- intents ----

/// Where one datagram is among those the queues of one layer sent
/// (`DatagramKey`): the queues give each datagram the next one as they take
/// it, and its intent, the summary of its frame and a ticket that keeps the
/// entry to the layer find it by the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DatagramKey(u64);

impl DatagramKey {
    /// The key of the first datagram of a layer's queues.
    pub(crate) const FIRST: Self = Self(0);
    #[cfg(test)]
    pub(crate) const LAST: Self = Self(u64::MAX);

    /// The next key, or `None` once the layer has used every key.
    pub(crate) fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}

/// One datagram is to be sent (`DatagramIntent`): its key in the queues of
/// its layer, the length of its payload and the parameters `P` it is sent
/// with. The payload stays in the queues, which find it by the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DatagramIntent<P> {
    key: DatagramKey,
    len: usize,
    parameters: P,
}

impl<P> nitori_driver::driver::ExternalAuthority for DatagramIntent<P> {
    type Authority = crate::DatagramAuth;
}

impl<P> DatagramIntent<P> {
    /// The intent of the datagram of `key`, of `len` bytes of payload, sent
    /// with `parameters`.
    pub(crate) fn new(key: DatagramKey, len: usize, parameters: P) -> Self {
        Self {
            key,
            len,
            parameters,
        }
    }

    /// The datagram's key in the queues of its layer.
    pub fn key(&self) -> DatagramKey {
        self.key
    }

    /// The length of the datagram's payload.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the datagram has no payload.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The parameters it is sent with.
    pub fn parameters(&self) -> &P {
        &self.parameters
    }
}

impl<P> SendIntent for DatagramIntent<P> {
    type SourceKey = ();
    type Class = InFlightClass;

    fn source_key(&self) {}

    /// The whole payload in one frame: with a Length field of the shortest
    /// width, or without one as the last frame.
    fn min_lengths(&self) -> MinimumLengths {
        MinimumLengths {
            with_length: frame_len_with_length(self.len),
            as_last: 1 + self.len,
        }
    }
}

/// A datagram is application data, by the urgency of its parameters; it
/// does not hold its place. Withdrawing it and writing it are ordered in
/// its queues, not in the strategy: the queues write it only while it
/// waits, and count it as sent from then on, which a withdrawal that came
/// first keeps it from.
impl<P: SendUrgency> RankedIntent for DatagramIntent<P> {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::ApplicationData,
            holds_place: false,
        }
    }

    fn urgency(&self) -> Urgency {
        self.parameters.urgency()
    }
}

// ---- the progress of a datagram ----

/// Why a datagram was withdrawn without its holder asking
/// (`DatagramWithdrawCause`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DatagramWithdrawCause {
    /// The send queue was full and dropped it as the oldest to make room
    /// for a new one ([`DatagramOverflow::DropOldest`](super::DatagramOverflow::DropOldest)).
    DroppedOldest,
    /// Its intent was not fulfilled and its destination had nothing left to
    /// fall back to ([`DestinationFallback::Exhausted`]).
    DestinationExhausted,
    /// The established layer ended before it was sent; how it ended is the
    /// layer's.
    LayerEnded,
}

/// Where a datagram stands (`DatagramState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DatagramState {
    /// Waiting to be sent.
    Waiting,
    /// Waiting to be sent, but none of the active link paths its
    /// destination allows can carry it now, as they are
    /// ([`IntentState::WaitingTooLarge`]): it waits for one that can, and
    /// its holder may withdraw it. Its wait for a settlement goes on.
    WaitingTooLarge,
    /// Withdrawn before it was written into a packet; it will not be.
    Withdrawn(DatagramWithdrawCause),
    /// Written into a packet, which is in flight.
    Sent,
    /// The packet it was written into was acknowledged.
    Acknowledged,
    /// The packet it was written into was declared lost; it is not sent
    /// again (RFC 9221 §5.1). A late acknowledgment of the packet makes it
    /// [`Acknowledged`](Self::Acknowledged).
    Lost,
}

/// How a datagram was settled (`DatagramSettlement`): what
/// [`DatagramTicket::settled`] waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DatagramSettlement {
    /// The packet it was written into was acknowledged.
    Acknowledged,
    /// The packet it was written into was declared lost.
    Lost,
    /// It was withdrawn without being sent: its intent was not fulfilled,
    /// or the queue or the layer's end dropped it.
    Withdrawn(DatagramWithdrawCause),
}

/// What withdrawing a datagram told (`WithdrawReport`): only one of the two
/// takes place, and it does not change afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WithdrawReport {
    /// The datagram was not written into a packet, and it will not be.
    Withdrawn,
    /// The datagram was written into a packet before it could be withdrawn.
    Consumed,
}

/// Where the progress of a datagram stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Waiting to be sent.
    Waiting,
    /// Withdrawn by its holder: no ticket is left to read it.
    WithdrawnByHolder,
    /// Withdrawn without its holder asking.
    Withdrawn(DatagramWithdrawCause),
    /// Written into a packet.
    Sent,
    /// Its packet was acknowledged.
    Acknowledged,
    /// Its packet was declared lost.
    Lost,
}

/// How a datagram is withdrawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Withdrawal {
    /// Its holder asked.
    Holder,
    /// Without its holder asking.
    Cause(DatagramWithdrawCause),
}

/// The progress of one datagram without a lock (`ProgressState`): where it
/// stands, and who waits for it to be settled. The queues that hold their
/// datagrams directly keep it in each datagram's record; a
/// [`DatagramProgress`] keeps it under a lock.
#[derive(Debug)]
pub(super) struct ProgressState {
    stage: Stage,
    /// Who waits for the datagram to be settled, from the first wait on.
    waits: Option<WakerRegistry>,
    /// The wait of the one holder that only polls, and keeps no registration
    /// of its own ([`poll_settled_alone`](Self::poll_settled_alone)).
    polled: Option<WakerRegistration>,
    /// Whether it moved since who waits was last woken.
    moved: bool,
}

impl ProgressState {
    /// The progress of a datagram that waits to be sent.
    pub(super) fn new() -> Self {
        Self {
            stage: Stage::Waiting,
            waits: None,
            polled: None,
            moved: false,
        }
    }

    /// Move from the stage as `next` says. Who waits is woken by
    /// whoever moved it, with
    /// [`take_waiters_if_moved`](Self::take_waiters_if_moved), once it also
    /// changed what else tells where the datagram stands.
    fn advance<R>(&mut self, next: impl FnOnce(Stage) -> (Option<Stage>, R)) -> R {
        let (to, result) = next(self.stage);
        if let Some(to) = to {
            self.stage = to;
            self.moved = true;
        }
        result
    }

    /// Whether the datagram waits to be sent.
    pub(super) fn is_waiting(&self) -> bool {
        self.stage == Stage::Waiting
    }

    /// Whether the datagram was written into a packet whose fate is not
    /// known yet.
    pub(super) fn is_in_flight(&self) -> bool {
        self.stage == Stage::Sent
    }

    /// Whether a late acknowledgment may still come: its packet was
    /// declared lost.
    pub(super) fn is_lost(&self) -> bool {
        self.stage == Stage::Lost
    }

    /// The datagram is about to be written: whether it may. It may only
    /// while it waits, and it counts as sent from then on.
    pub(super) fn start_writing(&mut self) -> bool {
        self.advance(|stage| match stage {
            Stage::Waiting => (Some(Stage::Sent), true),
            _ => (None, false),
        })
    }

    /// The packet the datagram was written into was acknowledged, or, if
    /// `delivered` is false, declared lost. A late acknowledgment of a lost
    /// packet counts too.
    pub(super) fn settle(&mut self, delivered: bool) {
        self.advance(|stage| match (stage, delivered) {
            (Stage::Sent | Stage::Lost, true) => (Some(Stage::Acknowledged), ()),
            (Stage::Sent, false) => (Some(Stage::Lost), ()),
            _ => (None, ()),
        });
    }

    /// The datagram is withdrawn as `withdrawal` says, unless it was
    /// written already.
    pub(super) fn withdraw(&mut self, withdrawal: Withdrawal) -> WithdrawReport {
        self.advance(|stage| match stage {
            Stage::Waiting => (
                Some(match withdrawal {
                    Withdrawal::Holder => Stage::WithdrawnByHolder,
                    Withdrawal::Cause(cause) => Stage::Withdrawn(cause),
                }),
                WithdrawReport::Withdrawn,
            ),
            Stage::WithdrawnByHolder | Stage::Withdrawn(_) => (None, WithdrawReport::Withdrawn),
            Stage::Sent | Stage::Acknowledged | Stage::Lost => (None, WithdrawReport::Consumed),
        })
    }

    /// Take out who waits for the datagram to be settled, to be woken: they
    /// look again, whether or not it moved.
    #[must_use = "whoever waited is woken only once they are"]
    pub(super) fn take_waiters(&mut self) -> SettledWakes {
        self.moved = false;
        SettledWakes(self.waits.take().into_iter().collect())
    }

    /// Take out who waits for the datagram to be settled, to be woken, if it
    /// moved since they were last taken out.
    #[must_use = "whoever waited is woken only once they are"]
    pub(super) fn take_waiters_if_moved(&mut self) -> SettledWakes {
        if self.moved {
            self.take_waiters()
        } else {
            SettledWakes::default()
        }
    }

    /// Wake who waits for the datagram to be settled, without moving it:
    /// they look again.
    pub(super) fn wake_waiters(&mut self) {
        drop(self.take_waiters());
    }

    /// What withdrawing the datagram would report now, without withdrawing
    /// it.
    pub(super) fn withdraw_report(&self) -> WithdrawReport {
        match self.stage {
            Stage::Waiting | Stage::WithdrawnByHolder | Stage::Withdrawn(_) => {
                WithdrawReport::Withdrawn
            }
            Stage::Sent | Stage::Acknowledged | Stage::Lost => WithdrawReport::Consumed,
        }
    }

    /// Where the datagram stands, for a holder of its ticket; `None` once
    /// its holder withdrew it. Once `panicked`, a datagram that waits counts
    /// as withdrawn as the layer ended, and one in flight as lost. Whether
    /// one that waits is too large for now is the strategy's to tell.
    pub(super) fn state(&self, panicked: bool) -> Option<DatagramState> {
        Some(match self.stage {
            Stage::Waiting if panicked => {
                DatagramState::Withdrawn(DatagramWithdrawCause::LayerEnded)
            }
            Stage::Sent if panicked => DatagramState::Lost,
            Stage::Waiting => DatagramState::Waiting,
            Stage::WithdrawnByHolder => return None,
            Stage::Withdrawn(cause) => DatagramState::Withdrawn(cause),
            Stage::Sent => DatagramState::Sent,
            Stage::Acknowledged => DatagramState::Acknowledged,
            Stage::Lost => DatagramState::Lost,
        })
    }

    /// The settlement of the datagram, once there is one; while there is
    /// none, `waker` is kept in `registration`, which is empty before, and
    /// woken when there may be; dropping that withdraws it. Once `panicked`,
    /// a datagram that waits is settled as withdrawn as the layer ended, and
    /// one in flight as lost: its packet's fate is never known, as when the
    /// link path it went on ended before it was settled.
    pub(super) fn poll_settled(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: &mut Option<Waker>,
        panicked: bool,
    ) -> Poll<DatagramSettlement> {
        debug_assert!(
            registration.is_none(),
            "an earlier wait is dropped once nothing is locked"
        );
        match self.stage {
            Stage::Waiting if panicked => Poll::Ready(DatagramSettlement::Withdrawn(
                DatagramWithdrawCause::LayerEnded,
            )),
            Stage::Sent if panicked => Poll::Ready(DatagramSettlement::Lost),
            Stage::Acknowledged => Poll::Ready(DatagramSettlement::Acknowledged),
            Stage::Lost => Poll::Ready(DatagramSettlement::Lost),
            Stage::Withdrawn(cause) => Poll::Ready(DatagramSettlement::Withdrawn(cause)),
            Stage::Waiting | Stage::Sent | Stage::WithdrawnByHolder => {
                let waits = self.waits.get_or_insert_with(WakerRegistry::default);
                *registration = waits.register_prepared(waker);
                Poll::Pending
            }
        }
    }

    /// As [`poll_settled`](Self::poll_settled), for the one holder that only
    /// polls: the wait of its last poll is kept here. The wait of the poll
    /// before comes back too, to be dropped once nothing is locked.
    ///
    /// Once that holder let the datagram go, its wait goes with
    /// [`stop_polling`](Self::stop_polling).
    pub(super) fn poll_settled_alone(
        &mut self,
        waker: &mut Option<Waker>,
        panicked: bool,
    ) -> (Poll<DatagramSettlement>, Option<WakerRegistration>) {
        let mut polled = None;
        let settled = self.poll_settled(&mut polled, waker, panicked);
        let earlier = core::mem::replace(&mut self.polled, polled);
        (settled, earlier)
    }

    /// The one holder that only polls asks no more: its wait, to be dropped
    /// once nothing is locked.
    pub(super) fn stop_polling(&mut self) -> Option<WakerRegistration> {
        self.polled.take()
    }
}

/// Who waited for datagrams to be settled, taken out of them
/// (`SettledWakes`): dropping it wakes them, also while a panic unwinds. An
/// operation of the application drops it once nothing is locked or borrowed.
/// The driver wakes under its own borrow of the connection, as for streams,
/// and so does [`DatagramAccess`](crate::owner::DatagramAccess), which is
/// lent the queues for several operations.
#[derive(Debug, Default)]
#[must_use = "dropping it wakes who waited"]
pub(super) struct SettledWakes(Vec<WakerRegistry>);

impl SettledWakes {
    /// Keep selected settlement waiters outside the connection end hook.
    pub(super) fn deliver(mut self, wakes: Option<&sakuya_connection::shared::DeferredWakes>) {
        if let Some(wakes) = wakes {
            while let Some(batch) = self.0.pop() {
                wakes.broadcast(batch);
            }
        }
        // Standalone queues deliver synchronously in Drop.
    }

    /// Take in who waited in `others`.
    pub(super) fn append(&mut self, mut others: Self) {
        self.0.append(&mut others.0);
    }
}

impl Drop for SettledWakes {
    fn drop(&mut self) {
        while let Some(waits) = self.0.pop() {
            // a waker that panics leaves the others to this one's drop
            let mut others = Self(core::mem::take(&mut self.0));
            waits.wake_all();
            core::mem::swap(&mut self.0, &mut others.0);
        }
    }
}

/// The settlement a datagram whose layer ended reads from `state`, as its
/// layer's queues left it: what the layer's end left open settles as it
/// would at a panic of the driver, as nothing settles it any more.
pub(super) fn settlement_after_end(state: DatagramState) -> DatagramSettlement {
    match state {
        DatagramState::Acknowledged => DatagramSettlement::Acknowledged,
        DatagramState::Withdrawn(cause) => DatagramSettlement::Withdrawn(cause),
        DatagramState::Waiting | DatagramState::WaitingTooLarge => {
            // invariant: the layer's end withdrew what waits
            DatagramSettlement::Withdrawn(DatagramWithdrawCause::LayerEnded)
        }
        // invariant: the layer's end settled what was in flight as lost
        DatagramState::Sent | DatagramState::Lost => DatagramSettlement::Lost,
    }
}

/// What withdrawing a datagram whose layer ended reports, from `state`, as
/// its layer's queues left it.
pub(super) fn withdraw_report_after_end(state: DatagramState) -> WithdrawReport {
    match state {
        DatagramState::Waiting | DatagramState::WaitingTooLarge | DatagramState::Withdrawn(_) => {
            WithdrawReport::Withdrawn
        }
        DatagramState::Sent | DatagramState::Acknowledged | DatagramState::Lost => {
            WithdrawReport::Consumed
        }
    }
}

/// The progress of one datagram under a lock, shared by the queues that
/// lock their state and the datagram's ticket: what orders writing it
/// against withdrawing it, and what its ticket reads and waits on. Its lock
/// is taken under the queues' at most, and takes none.
///
/// Who waits is not woken as the datagram moves: a waker may run its task at
/// once, which may use the queues or the ticket. Whoever moved it wakes them
/// with [`wake_if_moved`](Self::wake_if_moved) once every lock is let go;
/// until then they stay with the progress, where a panic of the driver still
/// finds them.
pub(crate) struct DatagramProgress {
    state: Mutex<ProgressState>,
}

impl fmt::Debug for DatagramProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramProgress")
            .field("stage", &lock(&self.state).stage)
            .finish_non_exhaustive()
    }
}

impl DatagramProgress {
    /// The progress of a datagram that waits to be sent.
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ProgressState::new()),
        })
    }

    /// Whether the datagram waits to be sent.
    pub(crate) fn is_waiting(&self) -> bool {
        lock(&self.state).is_waiting()
    }

    /// Whether the datagram was written into a packet whose fate is not
    /// known yet, or declared lost, so that a late acknowledgment may come.
    fn awaits_acknowledgment(&self) -> bool {
        let state = lock(&self.state);
        state.is_in_flight() || state.is_lost()
    }

    /// The datagram is about to be written: whether it may.
    fn start_writing(&self) -> bool {
        lock(&self.state).start_writing()
    }

    /// The packet the datagram was written into was acknowledged, or
    /// declared lost.
    fn settle(&self, delivered: bool) {
        lock(&self.state).settle(delivered);
    }

    /// The datagram is withdrawn as `withdrawal` says, unless it was
    /// written already.
    pub(crate) fn withdraw(&self, withdrawal: Withdrawal) -> WithdrawReport {
        lock(&self.state).withdraw(withdrawal)
    }

    /// Wake who waits for the datagram to be settled, without moving it.
    /// Called under no lock.
    fn wake_waiters(&self) {
        let waiters = lock(&self.state).take_waiters();
        drop(waiters);
    }

    /// Wake who waits for the datagram to be settled, if it moved since they
    /// were last woken. Called under no lock.
    fn wake_if_moved(&self) {
        drop(self.take_moved_waiters());
    }

    fn take_moved_waiters(&self) -> SettledWakes {
        lock(&self.state).take_waiters_if_moved()
    }

    /// What withdrawing the datagram would report now, without withdrawing
    /// it.
    pub(crate) fn withdraw_report(&self) -> WithdrawReport {
        lock(&self.state).withdraw_report()
    }

    /// Where the datagram stands, for a holder of its ticket; `None` once
    /// its holder withdrew it. Once `panicked` is set, as
    /// [`ProgressState::state`] reads it.
    pub(crate) fn state(&self, panicked: &DriverPanicFlag) -> Option<DatagramState> {
        lock(&self.state).state(panicked.is_set())
    }

    /// Where the datagram stands once its layer ended, for a holder of its
    /// ticket; `None` once its holder withdrew it. One that waited was
    /// withdrawn as the layer ended, and one in flight is lost.
    pub(crate) fn state_after_end(&self) -> Option<DatagramState> {
        lock(&self.state).state(true)
    }

    /// The settlement of the datagram, or `Pending` with `waker` kept in
    /// `registration`; `panicked` is looked at under the same lock.
    pub(crate) fn poll_settled(
        &self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
        panicked: &DriverPanicFlag,
    ) -> Poll<DatagramSettlement> {
        // dropped once the lock is let go
        let earlier = registration.take();
        let mut task = Some(panicked.prepare(waker));
        let settled = lock(&self.state).poll_settled(registration, &mut task, panicked.is_set());
        drop(earlier);
        settled
    }

    /// As [`poll_settled`](Self::poll_settled), for the one holder that only
    /// polls.
    pub(crate) fn poll_settled_alone(
        &self,
        task: &mut Option<Waker>,
        panicked: &DriverPanicFlag,
    ) -> Poll<DatagramSettlement> {
        let (settled, earlier) = lock(&self.state).poll_settled_alone(task, panicked.is_set());
        drop(earlier);
        settled
    }

    /// As [`ProgressState::stop_polling`]; the waker is dropped under no
    /// lock.
    pub(crate) fn stop_polling(&self) {
        let polled = lock(&self.state).stop_polling();
        drop(polled);
    }
}

// ---- the frame source ----

/// The summary of a DATAGRAM frame written into a packet
/// (`DatagramSummary`): the datagram's key, by which the queues of its
/// layer find it when the packet is acknowledged or lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatagramSummary {
    /// The datagram's key.
    pub key: DatagramKey,
}

/// The DATAGRAM frames of the datagrams' intents, as a kind of frame
/// source.
#[derive(Debug)]
pub enum DatagramFrames {}

impl FrameSourceKind for DatagramFrames {
    type Item<'a> = &'a DatagramIntent<Urgency>;
    type Summary<I> = DatagramSummary;
}

/// What a ticket reads of a datagram the queues know nothing of any more:
/// withdrawn as the layer ended.
pub(super) const GONE: DatagramWithdrawCause = DatagramWithdrawCause::LayerEnded;

// ---- the datagram's cell and ticket ----

/// Whether the driver of the queues a datagram went through panicked
/// (`DriverPanicFlag`): set once, by the queues' handle, and read by the
/// tickets of their datagrams, which nothing else tells of the layer's end
/// then.
#[derive(Debug, Default)]
pub(crate) struct DriverPanicFlag {
    panicked: AtomicBool,
    pub(super) wakes: Option<sakuya_connection::shared::DeferredWakes>,
}

impl DriverPanicFlag {
    pub(super) fn prepare(&self, waker: &Waker) -> Waker {
        let task = waker.clone();
        match &self.wakes {
            Some(wakes) => wakes.wrap(task),
            None => task,
        }
    }
    /// The driver panicked.
    pub(crate) fn set(&self) {
        self.panicked.store(true, Ordering::SeqCst);
    }

    /// Whether the driver panicked.
    pub(crate) fn is_set(&self) -> bool {
        self.panicked.load(Ordering::SeqCst)
    }
}

/// A datagram as queues that lock their state and its ticket hold it: its
/// key, payload and parameters `P`, which it is published again from, its
/// progress, the ticket the strategy gave for its intent, until it is
/// withdrawn or the datagram is written, and its destination `D`, and whether the driver of its queues panicked. The
/// strategy's ticket and the destination are under a lock of their own,
/// taken under the queues' lock at most and taking none.
///
/// Whoever moves the datagram wakes who waits on it afterwards, with
/// [`wake_if_moved`](Self::wake_if_moved), once every lock is let go.
pub(crate) struct DatagramCell<K, D, P> {
    key: DatagramKey,
    payload: Bytes,
    parameters: P,
    progress: Arc<DatagramProgress>,
    route: Mutex<Route<K, D>>,
    panicked: Arc<DriverPanicFlag>,
    /// Withdrawal must refund the queue even for a detached ticket.
    queue: Weak<Mutex<QueuesState<K, D, P>>>,
}

/// Where a datagram's intent went: the strategy's ticket, while it holds
/// one, and the destination.
struct Route<K, D> {
    ticket: Option<K>,
    /// Lent out while the driver consults the fallback policy.
    destination: Option<D>,
}

impl<K, D, P> DatagramCell<K, D, P> {
    /// The cell of the datagram of `key`, of `payload` sent with
    /// `parameters`, published for `destination` with the strategy's
    /// `ticket`, through queues whose driver panicked once `panicked` is
    /// set.
    pub(crate) fn new(
        key: DatagramKey,
        payload: Bytes,
        parameters: P,
        ticket: K,
        destination: D,
        panicked: Arc<DriverPanicFlag>,
        queue: Weak<Mutex<QueuesState<K, D, P>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            key,
            payload,
            parameters,
            progress: DatagramProgress::new(),
            route: Mutex::new(Route {
                ticket: Some(ticket),
                destination: Some(destination),
            }),
            panicked,
            queue,
        })
    }

    /// The key assigned as the queues took the datagram.
    pub(crate) fn key(&self) -> DatagramKey {
        self.key
    }

    /// The intent of the datagram.
    pub(crate) fn intent(&self) -> DatagramIntent<P>
    where
        P: Clone,
    {
        DatagramIntent::new(self.key, self.payload.len(), self.parameters.clone())
    }

    /// The datagram's payload.
    pub(crate) fn payload(&self) -> &Bytes {
        &self.payload
    }

    /// Wake who waits for the datagram to be settled, without moving it.
    /// Called under no lock.
    pub(crate) fn wake_settled_waiters(&self) {
        self.progress.wake_waiters();
    }

    /// Wake who waits for the datagram to be settled, if it moved since they
    /// were last woken. Called under no lock.
    pub(crate) fn wake_if_moved(&self) {
        self.progress.wake_if_moved();
    }

    pub(super) fn take_moved_waiters(&self) -> SettledWakes {
        self.progress.take_moved_waiters()
    }

    /// Whether nothing holds a lock of the datagram, also after a holder
    /// panicked.
    #[cfg(test)]
    pub(crate) fn locks_are_free(&self) -> bool {
        fn is_free<X>(mutex: &Mutex<X>) -> bool {
            !matches!(mutex.try_lock(), Err(std::sync::TryLockError::WouldBlock))
        }
        is_free(&self.progress.state) && is_free(&self.route)
    }

    /// The datagram's progress, and whether the driver of its queues
    /// panicked: what its ticket reads.
    pub(crate) fn progress(&self) -> (&Arc<DatagramProgress>, &Arc<DriverPanicFlag>) {
        (&self.progress, &self.panicked)
    }

    /// Where the datagram stands, for a holder of its ticket; `None` once
    /// its holder withdrew it. One that waits is too large for now when
    /// the strategy's ticket says so.
    pub(crate) fn state(&self) -> Option<DatagramState>
    where
        K: IntentTicketState,
    {
        match self.progress.state(&self.panicked)? {
            DatagramState::Waiting => {
                let too_large = lock(&self.route)
                    .ticket
                    .as_ref()
                    .is_some_and(|ticket| matches!(ticket.state(), IntentState::WaitingTooLarge));
                Some(if too_large {
                    DatagramState::WaitingTooLarge
                } else {
                    DatagramState::Waiting
                })
            }
            state => Some(state),
        }
    }

    /// Withdraw the datagram for its holder, and wake who waits on it, under
    /// no lock; once the driver panicked, only what that would report, with
    /// nothing changed and the strategy's ticket left alone.
    pub(crate) fn withdraw_for_holder(&self) -> WithdrawReport
    where
        K: IntentTicketWithdraw,
    {
        self.withdraw_waiting(Withdrawal::Holder)
    }

    /// Only the caller that committed the transition takes the strategy
    /// ticket. A concurrent holder may find the cell already withdrawn.
    fn withdraw_waiting(&self, withdrawal: Withdrawal) -> WithdrawReport
    where
        K: IntentTicketWithdraw,
    {
        {
            let queue = self.queue.upgrade();
            let mut state = queue.as_deref().map(lock);
            if self.panicked.is_set() || !self.progress.is_waiting() {
                return self.progress.withdraw_report();
            }
            if let Some(state) = &mut state {
                state.remove_waiting(self.key);
            }
            self.progress.withdraw(withdrawal);
        }
        let _wake = self.progress.take_moved_waiters();
        self.withdraw_from_strategy();
        WithdrawReport::Withdrawn
    }

    /// The length of the datagram's payload.
    pub(crate) fn len(&self) -> usize {
        self.payload.len()
    }

    /// Whether the datagram waits to be sent.
    pub(crate) fn is_waiting(&self) -> bool {
        self.progress.is_waiting()
    }

    /// Whether the datagram's packet may still be acknowledged, so that
    /// its ticket hears of it: it is in flight, or was declared lost.
    pub(crate) fn awaits_acknowledgment(&self) -> bool {
        self.progress.awaits_acknowledgment()
    }

    /// The datagram is about to be written: whether it may.
    pub(crate) fn start_writing(&self) -> bool {
        self.progress.start_writing()
    }

    /// The datagram's packet was acknowledged, or, if `delivered` is
    /// false, declared lost.
    pub(crate) fn settle(&self, delivered: bool) {
        self.progress.settle(delivered);
    }

    /// Called under the queue lock when removing a waiting cell. The
    /// caller withdraws the strategy ticket after releasing that lock.
    pub(crate) fn mark_withdrawn(&self, cause: DatagramWithdrawCause) {
        self.progress.withdraw(Withdrawal::Cause(cause));
    }

    /// The strategy no longer needs to keep the intent: withdraw its ticket,
    /// outside the lock. Whether the datagram is written is its progress's
    /// to tell, so what the strategy reports does not matter.
    pub(crate) fn withdraw_from_strategy(&self)
    where
        K: IntentTicketWithdraw,
    {
        let ticket = lock(&self.route).ticket.take();
        if let Some(ticket) = ticket {
            let _ = ticket.withdraw();
        }
    }

    /// The datagram was written, and the plan that gave its intent consumes
    /// it: let the strategy's ticket go, outside the lock, without
    /// withdrawing.
    pub(crate) fn release_to_strategy(&self)
    where
        K: IntentTicketRelease,
    {
        let ticket = lock(&self.route).ticket.take();
        if let Some(ticket) = ticket {
            ticket.release();
        }
    }

    /// The datagram's intent was not fulfilled for `cause`: if it still
    /// waits, its destination falls back at once, and it is published again
    /// through `publish` to the destination it gives now if it degraded,
    /// or withdrawn if it has none left. The ticket of the datagram stays
    /// the same.
    pub(crate) fn resolve_unfulfilled<H>(&self, cause: Unfulfilled, publish: &H)
    where
        K: IntentTicketWithdraw,
        D: SendDestination,
        P: Clone,
        H: SendIntentHandle<DatagramIntent<P>, D::Current, Outcome = K>,
    {
        if !self.progress.is_waiting() {
            return;
        }
        // The driver can lend the destination while a holder withdraws
        // this or another cell. Run neither policy under the route lock.
        let Some(mut destination) = lock(&self.route).destination.take() else {
            return;
        };
        let replacement =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                match destination.on_unfulfilled(cause) {
                    DestinationFallback::Degraded if self.is_waiting() => {
                        Some(publish.publish_to(self.intent(), destination.current()))
                    }
                    _ => None,
                }
            }));
        lock(&self.route).destination = Some(destination);
        match replacement {
            Ok(Some(ticket)) => {
                let replaced = lock(&self.route).ticket.replace(ticket);
                drop(replaced);
                if !self.is_waiting() {
                    self.withdraw_from_strategy();
                }
            }
            failure => {
                self.withdraw_waiting(Withdrawal::Cause(
                    DatagramWithdrawCause::DestinationExhausted,
                ));
                if let Err(panic) = failure {
                    std::panic::resume_unwind(panic);
                }
            }
        }
    }
}

/// The ticket of one datagram sent (`DatagramTicket`), held apart from the
/// connection: it tells where the datagram stands and waits for it to be
/// settled. `K` is the ticket of the send strategy, `D` the destination and
/// `P` the parameters the datagram was sent with, `C` how the ticket is held:
/// alone, until [`IntoShared`] makes one that can be cloned.
///
/// Dropping it withdraws nothing: the datagram is still sent. Only a ticket
/// held alone withdraws the datagram ([`withdraw`](Self::withdraw)).
pub struct DatagramTicket<K: IntentTicketWithdraw, D, P, C: TicketHolder = Exclusive> {
    cell: Arc<DatagramCell<K, D, P>>,
    holder: C,
}

impl<K: IntentTicketWithdraw, D, P, C: TicketHolder> fmt::Debug for DatagramTicket<K, D, P, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramTicket")
            .field("key", &self.cell.key)
            .field("progress", &self.cell.progress)
            .finish_non_exhaustive()
    }
}

/// A clone is a ticket of the same datagram.
impl<K: IntentTicketWithdraw, D, P, C: TicketHolder + Clone> Clone for DatagramTicket<K, D, P, C> {
    fn clone(&self) -> Self {
        Self {
            cell: Arc::clone(&self.cell),
            holder: self.holder.clone(),
        }
    }
}

impl<K: IntentTicketWithdraw, D, P> DatagramTicket<K, D, P> {
    /// The ticket of the datagram of `cell`, its only one.
    pub(crate) fn new(cell: Arc<DatagramCell<K, D, P>>) -> Self {
        Self {
            cell,
            holder: Exclusive::default(),
        }
    }

    /// The same ticket, held as `C` says.
    fn held_by<C: TicketHolder + From<Exclusive>>(self) -> DatagramTicket<K, D, P, C> {
        DatagramTicket {
            cell: self.cell,
            holder: C::from(self.holder),
        }
    }

    /// Withdraw the datagram: [`WithdrawReport::Withdrawn`] if it was not
    /// written into a packet, and then it will not be;
    /// [`WithdrawReport::Consumed`] if it was. A datagram withdrawn already,
    /// by its queue or as its destination had nothing left, reports
    /// `Withdrawn` as well. Only a ticket held alone withdraws.
    ///
    /// Once the driver of its queues panicked, it reports as it would, but
    /// changes nothing.
    pub fn withdraw(self) -> WithdrawReport {
        self.cell.withdraw_for_holder()
    }
}

/// The copies stay on one thread.
impl<K: IntentTicketWithdraw, D, P> IntoShared<LocalShare> for DatagramTicket<K, D, P> {
    type Shared = DatagramTicket<K, D, P, RcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

/// Each copy may go to a thread of its own.
impl<K: IntentTicketWithdraw, D, P> IntoShared<SendShare> for DatagramTicket<K, D, P>
where
    DatagramTicket<K, D, P, ArcCounted>: SatisfiesShare<SendShare>,
{
    type Shared = DatagramTicket<K, D, P, ArcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

/// Several threads may use a copy at once.
impl<K: IntentTicketWithdraw, D, P> IntoShared<SyncShare> for DatagramTicket<K, D, P>
where
    DatagramTicket<K, D, P, ArcCounted>: SatisfiesShare<SyncShare>,
{
    type Shared = DatagramTicket<K, D, P, ArcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

impl<K: IntentTicketWithdraw, D, P, C: TicketHolder> IsExclusive for DatagramTicket<K, D, P, C> {
    fn is_exclusive(&self) -> bool {
        self.holder.is_exclusive()
    }
}

impl<K: IntentTicketWithdraw, D, P, C: TicketHolder> DatagramTicket<K, D, P, C> {
    /// Done once the datagram was acknowledged, declared lost, or withdrawn
    /// without its holder asking; called again, the same at once, unless a
    /// late acknowledgment of a lost datagram came between. A datagram that
    /// waits as too large for now goes on waiting. Dropping the future
    /// withdraws the wait: nothing keeps the task's waker.
    ///
    /// Once the driver of its queues panicked, a datagram that waits to be
    /// sent is settled as withdrawn as the layer ended
    /// ([`DatagramWithdrawCause::LayerEnded`]), one in flight as
    /// [`Lost`](DatagramSettlement::Lost), and the wait ends.
    ///
    /// Each call registers an independent wait, even on the same ticket.
    pub fn settled(&self) -> impl Future<Output = DatagramSettlement> + '_ {
        let cell = &self.cell;
        let mut registration = None;
        poll_fn(move |cx| {
            cell.progress
                .poll_settled(&mut registration, cx.waker(), &cell.panicked)
        })
    }
}

/// The strategy's ticket tells whether a datagram that waits is too large
/// for now.
impl<K, D, P, C> DatagramTicket<K, D, P, C>
where
    K: IntentTicketWithdraw + IntentTicketState,
    C: TicketHolder,
{
    /// Where the datagram stands now.
    pub fn state(&self) -> DatagramState {
        // invariant: only `withdraw` withdraws for the holder, and it takes
        // the ticket, the only one
        self.cell
            .state()
            .expect("a ticket that reads the state did not withdraw the datagram")
    }
}

#[cfg(test)]
pub(crate) mod tests;
