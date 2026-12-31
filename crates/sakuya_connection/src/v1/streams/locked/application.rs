//! The application's side of [`LockedStreamSet`](super::LockedStreamSet):
//! the shares of a stream's parts its writers and readers hold apart from
//! the connection ([`LockedStreamSendShare`], [`LockedStreamReceiveShare`]),
//! what an operation on a part reaches, and the operations that open and
//! accept streams with them ([`operations`]).
//!
//! A share holds the part of the stream it is of and the set's shared
//! state, where the handle of the strategy's intake the set publishes
//! through is; for an operation that names a stream by its ID, the set finds
//! the two itself.
//! Both reach the part the same way (`SendingAccess`, `ReceivingAccess`),
//! and every operation is written once for both.
//! Every operation changes the part under its
//! lock and then brings the part's intents to what is due, as the driver's
//! side does; what waits keeps its waker under the same lock. The order of
//! the locks is in the [parent module's documentation](super).
//!
//! Each share can have at most one pending byte read or write. Polling
//! again replaces its waker if the operation still waits. Completion or
//! dropping the share withdraws the wait, except that a successful empty
//! write returns ready and leaves the previous write wait intact. Each
//! clone waits independently.
//!
//! - A write that finds no room in the stream's limit waits for the peer's
//!   MAX_STREAM_DATA; one that finds no connection credit has DATA_BLOCKED
//!   sent and waits for MAX_DATA or for credit another stream gives back.
//! - A read updates the stream's and the connection's released data, and
//!   so their MAX_STREAM_DATA and MAX_DATA; without data it waits for a
//!   STREAM or RESET_STREAM frame of the stream. A small read that leaves
//!   data behind only takes its bytes, and the next read that is not small
//!   does the rest for both.
//! - Opening waits while the peer's limit allows no stream, and has
//!   STREAMS_BLOCKED sent (RFC 9000 §4.6); accepting waits for the peer
//!   to open a stream. Those who wait are woken in the order they began to,
//!   one task for each stream that may be opened or accepted. One that finds
//!   its stream taken by another try waits again, behind the others, and a
//!   wait dropped after its wake passes the wake on.
//! - Everything waiting ends when the layer does, and when the driver
//!   panicked: every operation first looks whether the driver's panic
//!   marked the layer's end, under the lock it keeps its waker under, and
//!   then withdraws its wait and reports that end without changing the
//!   protocol state or intents.
//!
//! Once the last holder of a part drops its share or capability, the
//! part is given up: the writer's tells the sending part its writer was
//! abandoned, the reader's that its reader was dropped; the parts'
//! termination policies decide what follows. A part held through the
//! shared connection is then no longer held, and may be reclaimed. After
//! a driver panic, dropping a share still withdraws its waits but leaves
//! protocol state and send intents unchanged.
//!
//! The events of the streams ([`SharedEvents`]) are given here as on the
//! driver's side: every operation, and dropping a share, gives the change of
//! its part's state as this side's. Changes are recorded under the part's
//! lock and delivered after all locks and enclosing borrows end. A write gives
//! the data it took, a close the end of the stream, and a read the data it
//! gave the application and, the first time, the peer's reset, as moves
//! between the application and the transport; opening a stream gives its
//! parts as made by this side.
//!
//! An operation, or dropping a share, that leaves the part done may
//! reclaim the stream, as the driver's side does (see the [parent module's
//! documentation](super)): the share keeps its part after that, and the
//! part keeps only its last result — a reader returns the same end or
//! error again, a writer reports that the stream was closed or reset.

use crate::v1::application_handles::stream::{
    PeerReceiveResult, PeerReceiveTarget, SendProgress, SendTarget,
};
use alloc::sync::Arc;
use core::{
    future::{self, Future},
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    sync::atomic::Ordering,
    task::{Context, Poll, Waker},
};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::send::local_reset::LocalResetTarget;

use bytes::{Buf, BufMut, BytesMut};
use kasen_handshake::role;
use nitori_io::{ChunkSegment, Read, ReadChunk, ReadSegment};
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    receive::{read::ReadOutcome, stop::StopError},
    send::{
        finish::{CloseError, ResetError},
        write::{FlushError, WriteError, WriteOutcome, WriteReport, WriteWait},
    },
    send_options::{destination::AnyActiveLinkPath, urgency::SendUrgency},
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    stream_id::{Directionality, StreamId},
};

use super::{
    LockedStreamEnd, MutexGuard, ReceivingChange, ReceivingPart, SendingPart, SetStateOf,
    StreamParts, StreamSetShare, lock,
};
use crate::v1::streams::lending::{LentStorageView, LoanExchange, LoanOf, StorageLender};
use crate::v1::streams::send::SendingEndedError;
use crate::v1::streams::set_state::{
    ChunkOf, Deferred, LocalTask, MarkerOf, OnPanic, PartState as _, ReadErrorOf, ReaderWakes,
    ReceivingEnd, SendingEnd, SharedTasks, SharedWaiting, WaitSlot, WriteLimitReasonOf,
    WriterWakes, new_receiving_end, new_sending_end, part_made, read_block, read_count,
    waits_for_shared,
};
use crate::{
    send_strategy::{HoldWakes, IntentPublisher},
    v1::{
        application_handles::{
            capabilities::ConnectionCloseCause,
            stream::{
                AbortReading, CloseStream, LocalSend, PeerReceive, ReadProgress, ResetStream,
                StopStream, StreamSendOptions, StreamWriter,
                holder::{Exclusive, StreamHolder},
            },
        },
        events::{EventInitiator, NoEvents, SharedEvents},
        streams::{StreamWaiter, StreamWaiterToken, send::StreamIntent},
    },
};
use sakuya_stream_v1::connection_send_credit::ConnectionSendFlowController;

#[cfg(test)]
mod tests;

pub mod operations;
mod sharing;

// ---- what one operation on a part reaches ----

enum Publisher<'a, H> {
    Prepared(H),
    Borrowed(&'a mut H),
}
impl<H> Publisher<'_, H> {
    fn get(&mut self) -> &mut H {
        match self {
            Self::Prepared(p) => p,
            Self::Borrowed(p) => p,
        }
    }
}

/// What one operation on a sending part reaches (`SendingAccess`): the
/// part, the set's shared state, and a clone of the handle there that its
/// intents are published through. A share holds the first two; a
/// capability through the shared connection finds them in the layer it is
/// lent. Every operation of a writer is written here once, for both.
pub(super) struct SendingAccess<'a, Lc, K, Rs: StreamResets, P, H, E> {
    part: &'a SendingPart<Lc, K, Rs, P>,
    pub(super) shared: &'a StreamSetShare<Lc, K, H, Rs, P, E>,
    publish: Publisher<'a, H>,
}

/// What one operation on a receiving part reaches (`ReceivingAccess`), as
/// [`SendingAccess`] is for a sending part, with the stream's ID.
pub(super) struct ReceivingAccess<'a, Lc, K, Rs: StreamResets, P, H, E> {
    part: &'a ReceivingPart<Lc, K, Rs, P>,
    stream_id: StreamId,
    shared: &'a StreamSetShare<Lc, K, H, Rs, P, E>,
    publish: Publisher<'a, H>,
}

impl<Lc, K, H: Clone, Rs: StreamResets, P: Clone + PartialEq + Default + SendUrgency, E>
    StreamSetShare<Lc, K, H, Rs, P, E>
where
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes,
    E: SharedEvents,
{
    pub(super) fn withdraw_writer(&self, part: &SendingPart<Lc, K, Rs, P>, slot: WaitSlot) {
        let mut wakes = WriterWakes::default();
        part.lock()
            .writer_stops_waiting(&mut Some(slot), &mut wakes);
        wakes.settle(
            &self.send_buffer_budget,
            &self.connection_send,
            &self.writers,
        );
    }

    fn withdraw_reader(&self, part: &ReceivingPart<Lc, K, Rs, P>, slot: WaitSlot) {
        let old = part.lock().reader_stops_waiting(&mut Some(slot));
        if let Some(old) = old {
            self.writers.release(old);
        }
    }

    pub(super) fn abandon_writer(&self, part: &SendingPart<Lc, K, Rs, P>, publish: &mut H) {
        SendingAccess {
            part,
            shared: self,
            publish: Publisher::Borrowed(publish),
        }
        .give_up(&mut Some(WaitSlot::BORROWED));
    }

    pub(super) fn abandon_reader(
        &self,
        part: &ReceivingPart<Lc, K, Rs, P>,
        stream_id: StreamId,
        publish: &mut H,
    ) {
        ReceivingAccess {
            part,
            shared: self,
            stream_id,
            publish: Publisher::Borrowed(publish),
        }
        .give_up(&mut Some(WaitSlot::BORROWED));
    }

    pub(super) fn write_access<'a>(
        &'a self,
        part: &'a SendingPart<Lc, K, Rs, P>,
        slot: &mut Option<WaitSlot>,
    ) -> SendingAccess<'a, Lc, K, Rs, P, H, E> {
        let preparing = OnPanic::new(slot, |slot| {
            if let Some(old) = slot.take() {
                self.withdraw_writer(part, old);
            }
        });
        let access = self.sending_access(part);
        preparing.disarm();
        access
    }

    /// What an operation on the sending part `part` reaches, publishing
    /// through a clone of the set's intake.
    pub(super) fn sending_access<'a>(
        &'a self,
        part: &'a SendingPart<Lc, K, Rs, P>,
    ) -> SendingAccess<'a, Lc, K, Rs, P, H, E> {
        SendingAccess {
            part,
            shared: self,
            publish: Publisher::Prepared(self.intake.clone()),
        }
    }

    /// What an operation on the receiving part `part` of `stream_id`
    /// reaches, publishing through a clone of the set's intake.
    pub(super) fn receiving_access<'a>(
        &'a self,
        part: &'a ReceivingPart<Lc, K, Rs, P>,
        stream_id: StreamId,
    ) -> ReceivingAccess<'a, Lc, K, Rs, P, H, E> {
        ReceivingAccess {
            part,
            stream_id,
            shared: self,
            publish: Publisher::Prepared(self.intake.clone()),
        }
    }
}

// ---- the shares ----

/// This side's share of a stream's sending part in a [`LockedStreamSet`]
/// (`LockedStreamSendShare`), which a [`StreamWriter`] holds apart from the
/// connection: the part, the set's shared state, with the handle `H` of the
/// strategy's intake its intents are published through, and `C` how the part
/// is held ([`StreamHolder`]).
///
/// It is opened or accepted held alone; [`IntoShared`](nitori_sync::IntoShared) makes one that can be
/// cloned. Once the last holder drops its share, the writer gives the stream
/// up.
///
/// [`LockedStreamSet`]: super::LockedStreamSet
#[must_use = "dropping the last share gives up the sending half"]
pub struct LockedStreamSendShare<
    Lc,
    K,
    Rs: StreamResets,
    P,
    H,
    E = NoEvents,
    C: StreamHolder = Exclusive,
> where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
{
    part: SendingPart<Lc, K, Rs, P>,
    stream_id: StreamId,
    pub(super) shared: Arc<StreamSetShare<Lc, K, H, Rs, P, E>>,
    /// `None` only once it was let go or moved on.
    holder: Option<C>,
    /// Where the part keeps this handle's last pending write.
    write_slot: Option<WaitSlot>,
    // Prepared while acquiring the holder. Drop must never clone an intake.
    abandon: Option<H>,
    send_slot: Option<WaitSlot>,
    stop_slot: Option<WaitSlot>,
}

/// This side's share of a stream's receiving part in a [`LockedStreamSet`]
/// (`LockedStreamReceiveShare`), the reader of the stream, as
/// [`LockedStreamSendShare`] is of a sending part.
///
/// `Ro` is the role of this side, [`role::Client`] or [`role::Server`]: a
/// server's reader also tells whether the stream had data in 0-RTT
/// packets ([`received_zero_rtt`](Self::received_zero_rtt)).
///
/// [`LockedStreamSet`]: super::LockedStreamSet
#[must_use = "dropping the last share gives up the receiving half"]
pub struct LockedStreamReceiveShare<
    Lc,
    K,
    Rs: StreamResets,
    P,
    H,
    Ro,
    E = NoEvents,
    C: StreamHolder = Exclusive,
> where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
{
    part: ReceivingPart<Lc, K, Rs, P>,
    stream_id: StreamId,
    shared: Arc<StreamSetShare<Lc, K, H, Rs, P, E>>,
    holder: Option<C>,
    abandon: Option<H>,
    /// Where the part keeps this handle's last pending read.
    read_slot: Option<WaitSlot>,
    peer_slot: Option<WaitSlot>,
    role: PhantomData<fn() -> Ro>,
}

/// Nothing of a share is pinned.
impl<Lc, K, Rs: StreamResets, P, H, E, C> Unpin for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
}

/// Nothing of a share is pinned.
impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> Unpin
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
}

/// A clone is a writer of the same stream.
impl<Lc, K, Rs: StreamResets, P, H, E, C> Clone for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder + Clone,
{
    fn clone(&self) -> Self {
        Self {
            part: Arc::clone(&self.part),
            stream_id: self.stream_id,
            shared: Arc::clone(&self.shared),
            abandon: self.abandon.clone(),
            holder: self.holder.clone(),
            write_slot: None,
            send_slot: None,
            stop_slot: None,
        }
    }
}

/// A clone is a reader of the same stream.
impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> Clone
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder + Clone,
{
    fn clone(&self) -> Self {
        Self {
            part: Arc::clone(&self.part),
            stream_id: self.stream_id,
            shared: Arc::clone(&self.shared),
            abandon: self.abandon.clone(),
            holder: self.holder.clone(),
            read_slot: None,
            peer_slot: None,
            role: PhantomData,
        }
    }
}

impl<Lc, K, Rs: StreamResets, P, H, E, C> core::fmt::Debug
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LockedStreamSendShare")
            .finish_non_exhaustive()
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> core::fmt::Debug
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LockedStreamReceiveShare")
            .field("stream_id", &self.stream_id)
            .finish_non_exhaustive()
    }
}

// ---- opening and accepting ----

/// A stream opening or accepting finds, with its parts.
type FoundStream<Lc, K, Rs, P> = (StreamId, StreamParts<Lc, K, Rs, P>);

/// Why a stream could not be opened now.
pub(super) enum OpenRefused<Lc> {
    /// The peer's limit allows no more streams of the type.
    AtLimit,
    /// The layer ended.
    Ended(LayerEnd<Lc>),
}

impl<Lc, K, H, Rs: StreamResets, P, E> StreamSetShare<Lc, K, H, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes,
    E: SharedEvents,
{
    /// Make the parts of `id`, a stream this side opens: a bidirectional
    /// one gets both, a unidirectional one its sending part; each is held
    /// through the shared connection if `held` says so. Each part made is
    /// an event of this side's, for the caller to give once it let the set's
    /// lock go.
    fn create_local_stream(
        &self,
        set: &mut SetStateOf<Lc, K, Rs, P>,
        id: StreamId,
        held: bool,
    ) -> StreamParts<Lc, K, Rs, P> {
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
        part_made(&self.events, &mut sending, EventInitiator::Local);
        let sending = Arc::new(LockedStreamEnd::new(sending));
        if held {
            sending.hold();
        }
        set.senders.insert(id, Arc::clone(&sending));
        let receiving = (id.directionality() == Directionality::Bidirectional).then(|| {
            let mut receiving =
                new_receiving_end(&self.facts, id, self.config.receive_abandon_code);
            part_made(&self.events, &mut receiving, EventInitiator::Local);
            let receiving = Arc::new(LockedStreamEnd::new(receiving));
            receiving.hold();
            set.receivers.insert(id, Arc::clone(&receiving));
            receiving
        });
        (Some(sending), receiving)
    }

    /// Open the next stream of `directionality` of this side under the
    /// set's lock, its parts held through the shared connection if `held`
    /// says so; at the limit, have `waiter` wait, if one is given, and
    /// STREAMS_BLOCKED sent, published through `publish`.
    pub(super) fn open_local(
        &self,
        directionality: Directionality,
        publish: &mut H,
        waiter: Option<StreamWaiter<'_>>,
        held: bool,
    ) -> Result<FoundStream<Lc, K, Rs, P>, OpenRefused<Lc>> {
        // Direct held access has no LayerCall to prepare the task.
        let mut prepared = waiter.as_ref().map(|w| {
            OnPanic::new(self.writers.terminal_task(w.waker), |task| {
                self.writers.release(task)
            })
        });
        let waiter = waiter
            .zip(prepared.as_mut())
            .map(|(w, task)| StreamWaiter::new(w.token, task.held()));
        let set = lock(&self.set);
        // once the driver panicked, the set is not changed any more
        if let Some(end) = self.panic_end().or(set.end.as_ref()) {
            if let Some(waiter) = waiter {
                waiter.forget();
            }
            return Err(OpenRefused::Ended(end.clone()));
        }
        self.open_in(set, directionality, publish, waiter, held)
            .ok_or(OpenRefused::AtLimit)
    }

    /// As [`open_local`](Self::open_local), in `set`, whose layer has not
    /// ended; `None` at the limit.
    pub(super) fn open_in(
        &self,
        set: MutexGuard<'_, SetStateOf<Lc, K, Rs, P>>,
        directionality: Directionality,
        publish: &mut H,
        waiter: Option<StreamWaiter<'_>>,
        held: bool,
    ) -> Option<FoundStream<Lc, K, Rs, P>> {
        let _hold = super::hold_publication(publish);
        // declared before the lock, which is then let go first also when what
        // follows panics: dropping a waker runs the code of its task
        let mut release = OnPanic::new(None, |old| {
            if let Some(task) = old {
                self.writers.release(task);
            }
        });
        // let go before the hold, also when what follows panics
        let mut set = set;
        let opened;
        (opened, *release.held()) = set.open_local(directionality, waiter);
        let opened = opened.map(|id| (id, self.create_local_stream(&mut set, id, held)));
        set.sync_intents(publish);
        drop(set);
        drop(release);
        if let Some((id, made)) = &opened {
            self.give_events_of_made(*id, EventInitiator::Local, made);
        }
        opened
    }

    /// The next stream of `directionality` the peer opened, under the
    /// set's lock, with the parts no frame made yet made now, held through
    /// the shared connection from then on if `held` says so; `Pending` with
    /// `waiter` waiting while none is there.
    #[allow(clippy::type_complexity)] // a stream of four type parameters
    pub(super) fn poll_accept(
        &self,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
        held: bool,
    ) -> Poll<Result<FoundStream<Lc, K, Rs, P>, LayerEnd<Lc>>> {
        let mut prepared = OnPanic::new(self.writers.terminal_task(waiter.waker), |task| {
            self.writers.release(task)
        });
        let waiter = StreamWaiter::new(waiter.token, prepared.held());
        let set = lock(&self.set);
        if let Some(end) = self.panic_end().or(set.end.as_ref()) {
            waiter.forget();
            return Poll::Ready(Err(end.clone()));
        }
        self.accept_in(set, directionality, waiter, held).map(Ok)
    }

    /// As [`poll_accept`](Self::poll_accept), in `set`, whose layer has not
    /// ended.
    fn accept_in(
        &self,
        set: MutexGuard<'_, SetStateOf<Lc, K, Rs, P>>,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
        held: bool,
    ) -> Poll<FoundStream<Lc, K, Rs, P>> {
        // declared before the lock, as in `open_in`
        let mut release = OnPanic::new(None, |old| {
            if let Some(task) = old {
                self.writers.release(task);
            }
        });
        let mut set = set;
        let accepted;
        (accepted, *release.held()) = set.accept_peer(directionality, waiter);
        let mut made = false;
        let accepted = accepted.map(|id| {
            if !set.receivers.contains_key(&id) {
                self.create_peer_stream(&mut set, id);
                made = true;
            }
            let parts = set.parts_of(id);
            // under the set's lock, before anyone reclaims it: its
            // receiving part is not done before it is read
            if held && let Some(part) = &parts.0 {
                part.hold();
            }
            if let Some(part) = &parts.1 {
                part.hold();
            }
            (id, parts)
        });
        drop(set);
        drop(release);
        if made && let Some((id, parts)) = &accepted {
            self.give_events_of_made(*id, EventInitiator::Remote, parts);
        }
        accepted.map_or(Poll::Pending, Poll::Ready)
    }
}

impl<Lc, K, H, Rs: StreamResets, P, E> StreamSetShare<Lc, K, H, Rs, P, E> {
    /// The wait `wait` names is given up; the waker of the task to be woken
    /// in its place, if there is one, once no lock is held.
    pub(super) fn cancel_wait(&self, wait: StreamWaiterToken) -> Option<Waker> {
        if self.panic_end().is_some() {
            return None;
        }
        let cancelled = lock(&self.set).cancel_wait(wait);
        if let Some(old) = cancelled.removed {
            self.writers.release(old);
        }
        cancelled.next
    }
}

/// Acquire before locking or claiming either direction.
struct PreparedHandles<H, P> {
    writer: Option<(H, P)>,
    reader: Option<H>,
}

impl<H: Clone, P: Default> PreparedHandles<H, P> {
    fn prepare(intake: &H, direction: Directionality, local: bool) -> Self {
        let both = direction == Directionality::Bidirectional;
        Self {
            writer: (local || both).then(|| (intake.clone(), P::default())),
            reader: (!local || both).then(|| intake.clone()),
        }
    }
}

/// The writer and reader of the parts `parts` of `id`, sharing `shared`.
#[allow(clippy::type_complexity)]
fn handles<Lc, K, Rs: StreamResets, P, H, Ro, E>(
    shared: &Arc<StreamSetShare<Lc, K, H, Rs, P, E>>,
    id: StreamId,
    parts: StreamParts<Lc, K, Rs, P>,
    abandon: PreparedHandles<H, P>,
) -> (
    Option<StreamWriter<LockedStreamSendShare<Lc, K, Rs, P, H, E>>>,
    Option<LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E>>,
)
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
{
    let (sending, receiving) = parts;
    let writer = sending.map(|part| {
        let (publish, parameters) = abandon.writer.expect("prepared writer");
        StreamWriter::with_parameters(
            LockedStreamSendShare {
                part,
                stream_id: id,
                shared: Arc::clone(shared),
                holder: Some(Exclusive::default()),
                write_slot: None,
                abandon: Some(publish),
                send_slot: None,
                stop_slot: None,
            },
            parameters,
        )
    });
    let reader = receiving.map(|part| LockedStreamReceiveShare {
        part,
        stream_id: id,
        shared: Arc::clone(shared),
        holder: Some(Exclusive::default()),
        abandon: abandon.reader,
        read_slot: None,
        peer_slot: None,
        role: PhantomData,
    });
    (writer, reader)
}

/// Opening needs both parts of a bidirectional stream and the sending part
/// of a unidirectional one; the set makes them so.
fn expect_part<X>(part: Option<X>) -> X {
    // invariant: `create_local_stream` makes the sending part of every
    // stream it opens and the receiving part of a bidirectional one, and
    // `poll_accept` makes the parts an accepted stream lacks
    part.unwrap_or_else(|| unreachable!("a stream is opened or accepted with its parts"))
}

/// A writer of the locked set, publishing through `H`.
type WriterOf<Lc, K, Rs, P, H, E> = StreamWriter<LockedStreamSendShare<Lc, K, Rs, P, H, E>>;

/// A reader of the locked set, publishing through `H`, of the side `Ro`.
type ReaderOf<Lc, K, Rs, P, H, Ro, E> = LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E>;

mod handles;
mod reading;
mod sending;
