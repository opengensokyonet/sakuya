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
//! A share has one read or write that waits at most: polled again, it replaces
//! the waker it waits with, whatever task that wakes, and a result or dropping
//! the share withdraws it. A clone waits for itself.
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
//!   then reports that end without changing the part, the set or the
//!   intents.
//!
//! Once the last holder of a part drops its share or capability, the
//! part is given up: the writer's tells the sending part its writer was
//! abandoned, the reader's that its reader was dropped; the parts'
//! termination policies decide what follows. A part held through the
//! shared connection is then no longer held, and may be reclaimed. Once the
//! driver panicked, dropping changes nothing.
//!
//! The events of the streams ([`SharedEvents`]) are given here as on the
//! driver's side: every operation, and dropping a share, gives the change of
//! its part's state as this side's, under the part's lock. A write gives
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

use alloc::sync::Arc;
use core::{
    future::{self, Future, poll_fn},
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    sync::atomic::Ordering,
    task::{Context, Poll, Waker},
};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::waker_registration::WakerRegistration;

use bytes::{Buf, BufMut, BytesMut};
use kasen_handshake::role;
use nitori_io::{ChunkSegment, LentBuffer, LentOutcome, Read, ReadChunk, ReadSegment};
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
    LockedStreamEnd, MutexGuard, ReceivingPart, SendingPart, SetStateOf, StreamSetShare, lock,
};
use crate::v1::streams::lending::{LentStorageView, LoanOf, StorageLender};
use crate::v1::streams::send::SendingEndedError;
use crate::v1::streams::set_state::{
    ChunkOf, ConnectionReceive, MarkerOf, OnPanic, ReadErrorOf, ReaderWakes, ReceivingEnd,
    SendingEnd, WaitSlot, WriteLimitReasonOf, WriterWakes, new_receiving_end, new_sending_end,
    read_block, read_count, recorded,
};
use crate::{
    send_strategy::{HoldWakes, IntentPublisher},
    v1::{
        application_handles::{
            capabilities::ConnectionCloseCause,
            stream::{
                AbortReading, AccountedEnd, AllAcknowledgedError, CloseStream, IsReadingEnded,
                LocalFinalSize, RemoteFinalSize, RemoteTermination, ResetReceived, ResetStream,
                StopStream, StreamWrite, StreamWriter,
                holder::{Exclusive, StreamHolder},
                lending::StreamWriteLent,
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

/// What one operation on a sending part reaches (`SendingAccess`): the
/// part, the set's shared state, and a clone of the handle there that its
/// intents are published through. A share holds the first two; a
/// capability through the shared connection finds them in the layer it is
/// lent. Every operation of a writer is written here once, for both.
pub(super) struct SendingAccess<'a, Lc, K, Rs: StreamResets, P, H, E> {
    part: &'a SendingPart<Lc, K, Rs, P>,
    pub(super) shared: &'a StreamSetShare<Lc, K, H, Rs, P, E>,
    publish: H,
}

impl<'a, Lc, K, Rs: StreamResets, P, H, E> SendingAccess<'a, Lc, K, Rs, P, H, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
{
    /// The layer's end, once the part is done and the layer ended. The part of
    /// a reclaimed stream left the set's table, so it does not hear of the end
    /// itself; the mark of a part that is done never turns back. Takes the
    /// set's lock, and only when the part is done: before the part's.
    fn end_once_done(&self) -> Result<(), LayerEndedError<Lc>> {
        if self.part.is_done() {
            let set = lock(&self.shared.set);
            if let Some(end) = self.shared.panic_end().or(set.end.as_ref()) {
                return Err(LayerEndedError::new(end.clone()));
            }
        }
        Ok(())
    }

    /// What [`with_part`](Self::with_part) does under the part's lock: the
    /// change, the intents and the mark of whether the part is done; the
    /// stream's ID with what `change` came to. What is to be woken once the
    /// stream is reclaimed is left in `wakes`, which come empty.
    fn change_part<'w, R>(
        &mut self,
        wakes: &'w mut WriterWakes,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut WriterWakes) -> R,
    ) -> Result<(R, StreamId), LayerEndedError<Lc>> {
        self.end_once_done()?;
        let (part, shared) = (self.part, self.shared);
        let end = part.lock();
        if let Some(marked) = shared.panic_end() {
            // nothing changed, and what the driver left is not settled
            return Err(LayerEndedError::new(marked.clone()));
        }
        let before = shared.state_before(&*end);
        let publish = &mut self.publish;
        type Locked<'a, 'w, Lc, K, Rs, P> = (
            MutexGuard<'a, SendingEnd<Lc, K, Rs, P>>,
            &'w mut WriterWakes,
        );
        // The lock goes first: a waker runs the code of its task.
        let let_go = |(end, wakes): Locked<'a, 'w, Lc, K, Rs, P>| {
            drop(end);
            wakes.settle(&shared.send_buffer_budget, &shared.connection_send);
        };
        // The publisher and the events' receiver may panic too, and then
        // nobody else is left to wake who waits.
        let mut finish = |changed: Locked<'a, 'w, Lc, K, Rs, P>, before| {
            let mut changed = OnPanic::new(changed, let_go);
            let (end, wakes) = changed.held();
            end.after_change(wakes);
            if !wakes.only_lent {
                end.sync_intents(publish);
                part.note_done(end);
            }
            let id = end.sender.stream_id();
            shared.state_after(id, before, &**end, EventInitiator::Local);
            (id, changed.disarm())
        };
        // The input of a write is the application's code, which may panic, and
        // so may the events' receiver, which is left alone then. What the
        // change did before stays: an earlier write of the same view is in
        // the stream then, and is to be sent. What the write had reserved is
        // given back, for those who wait.
        let mut changed = OnPanic::new((end, wakes), |changed| {
            let (_, changed) = finish(changed, None);
            let_go(changed);
        });
        let (end, wakes) = changed.held();
        let result = change(end, wakes);
        let changed = changed.disarm();
        let (id, (end, _)) = finish(changed, before);
        drop(end);
        Ok((result, id))
    }

    /// With the part's lock let go, reclaim the stream `id` if it is done,
    /// unless the change only lent storage, and then wake whom the change
    /// left in `wakes`.
    fn reclaim_then_settle(&mut self, id: StreamId, wakes: &mut WriterWakes) {
        let shared = self.shared;
        if !wakes.only_lent {
            let unsettled = OnPanic::new(&mut *wakes, |wakes| {
                wakes.settle(&shared.send_buffer_budget, &shared.connection_send);
            });
            shared.reclaim_if_done(self.part, id, &mut self.publish);
            unsettled.disarm();
        }
        wakes.settle(&shared.send_buffer_budget, &shared.connection_send);
    }

    /// Change the part with `change` under its lock, and bring its intents
    /// to what is due then; with the lock let go, reclaim the stream if it
    /// is done (`StreamSetShare::reclaim_if_done`), and then wake whom
    /// `change` had woken through what it is given last, and the driver if
    /// the intents published are what it waits for. Once the driver
    /// panicked, the end it marked, and nothing changes; the same for a part
    /// that is done once the layer ended.
    pub(super) fn with_part<R>(
        &mut self,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut WriterWakes) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        let _hold = self.publish.hold_wakes();
        let mut wakes = WriterWakes::default();
        let (result, id) = self.change_part(&mut wakes, change)?;
        self.reclaim_then_settle(id, &mut wakes);
        Ok(result)
    }

    /// The writer gives the stream up: the sending part hears that its
    /// writer was abandoned, the part is no longer held, and the stream is
    /// reclaimed if it is done. Once the driver panicked, or the layer ended
    /// with the part done, nothing changes.
    pub(super) fn give_up(&mut self) {
        let _hold = self.publish.hold_wakes();
        let mut wakes = WriterWakes::default();
        let Ok(((), id)) = self.change_part(&mut wakes, SendingEnd::give_up) else {
            return;
        };
        self.part.let_go();
        self.reclaim_then_settle(id, &mut wakes);
    }

    /// The writer of `slot`, which is dropped, waits no more. Nothing else of
    /// the part changes.
    fn stop_waiting(&self, slot: WaitSlot) {
        let mut wakes = WriterWakes::default();
        self.part
            .lock()
            .writer_stops_waiting(&mut Some(slot), &mut wakes);
        wakes.settle(
            &self.shared.send_buffer_budget,
            &self.shared.connection_send,
        );
    }

    /// The writer of `slot` waits for `wait` with `waker`, under the part's
    /// lock ([`SendingEnd::wait_for_shared`]). Once the driver panicked it
    /// keeps nothing and waits no more: nobody would take the waker out again.
    fn wait_for_shared(&self, wait: WriteWait, slot: &mut Option<WaitSlot>, waker: &Waker) -> bool {
        let budget = &self.shared.send_buffer_budget;
        let mut wakes = WriterWakes::default();
        let mut end = self.part.lock();
        if self.shared.panic_end().is_some() {
            return false;
        }
        let waits = end.wait_for_shared(
            wait,
            slot,
            waker,
            &self.shared.connection_send,
            budget,
            &mut wakes,
        );
        drop(end);
        wakes.settle(budget, &self.shared.connection_send);
        waits
    }

    /// Writes from `input` into the part, waiting in `slot` as
    /// [`StreamWrite::poll_write`] and the [module documentation](self) say.
    /// `back` is given back first, as [`poll_lend`](Self::poll_lend) does.
    #[allow(clippy::type_complexity)] // the write's result
    pub(super) fn poll_write_after<B: Buf + ?Sized>(
        &mut self,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        mut back: Option<LoanOf>,
        marker: &MarkerOf<P>,
        input: &mut B,
    ) -> Poll<Result<WriteReport, WriteError<WriteLimitReasonOf<Rs, P>, Lc>>> {
        let events = &self.shared.events;
        self.poll_admitted(slot, cx, |end, slot, waker, wakes| {
            if let Some(loan) = back.take() {
                end.give_loan_back(events, loan, marker, wakes);
            }
            Ok(
                match end.write_from(events, input, marker, slot, waker, wakes)? {
                    WriteOutcome::Written(report) => Ok(report),
                    WriteOutcome::Wait(wait) => Err(wait),
                },
            )
        })
    }

    /// Lends storage into `loan` for a write of `wanted` bytes, waiting as a
    /// write does. What is in it is given back first, under the same lock
    /// ([`SendingEnd::lend_into`]).
    #[allow(clippy::type_complexity)] // the write's result
    pub(super) fn poll_lend(
        &mut self,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        loan: &mut Option<LoanOf>,
        marker: &MarkerOf<P>,
        wanted: NonZeroUsize,
    ) -> Poll<Result<(), WriteError<WriteLimitReasonOf<Rs, P>, Lc>>> {
        let events = &self.shared.events;
        self.poll_admitted(slot, cx, |end, slot, waker, wakes| {
            end.lend_into(events, loan, marker, wanted, slot, waker, wakes)
        })
    }

    /// Gives `loan` back to the part ([`SendingEnd::give_loan_back`]). Once
    /// the driver panicked, or the layer ended with the part done, the part
    /// is not changed any more, and nothing is appended.
    pub(super) fn give_loan_back(&mut self, loan: LoanOf, marker: &MarkerOf<P>) {
        let events = &self.shared.events;
        let _ = self.with_part(|part, wakes| part.give_loan_back(events, loan, marker, wakes));
    }

    /// Has `attempt` make a write under the part's lock, with the slot of its
    /// writer and the waker to keep there if it waits, until it is admitted,
    /// fails, or has to wait for what is not there.
    #[allow(clippy::type_complexity)] // the write's result
    fn poll_admitted<R>(
        &mut self,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        mut attempt: impl FnMut(
            &mut SendingEnd<Lc, K, Rs, P>,
            &mut Option<WaitSlot>,
            &Waker,
            &mut WriterWakes,
        ) -> Result<
            Result<R, WriteWait>,
            WriteError<WriteLimitReasonOf<Rs, P>, Lc>,
        >,
    ) -> Poll<Result<R, WriteError<WriteLimitReasonOf<Rs, P>, Lc>>> {
        loop {
            let outcome = self.with_part(|end, wakes| attempt(end, slot, cx.waker(), wakes));
            let outcome = match outcome {
                Ok(outcome) => outcome,
                Err(ended) => return Poll::Ready(Err(ended.into())),
            };
            match outcome {
                Ok(Ok(admitted)) => return Poll::Ready(Ok(admitted)),
                Err(error) => return Poll::Ready(Err(error)),
                Ok(Err(WriteWait::ConnectionCredit)) => {}
                Ok(Err(WriteWait::Admission)) => {
                    let budget = &self.shared.send_buffer_budget;
                    // registered before looking again, so that room made in
                    // between wakes it
                    if !self.wait_for_shared(WriteWait::Admission, slot, cx.waker()) {
                        continue;
                    }
                    if let Some(marked) = self.shared.panic_end() {
                        return Poll::Ready(Err(LayerEndedError::new(marked.clone()).into()));
                    }
                    if let Some(ended) = lock(&self.shared.set).end.as_ref() {
                        return Poll::Ready(Err(LayerEndedError::new(ended.clone()).into()));
                    }
                    if !budget.has_room() {
                        return Poll::Pending;
                    }
                    continue;
                }
                Ok(Err(_)) => return Poll::Pending,
            }
            // registered before looking again, so that credit given back
            // in between wakes it; the part's lock is let go before the
            // set's is taken
            let connection = &self.shared.connection_send;
            if !self.wait_for_shared(WriteWait::ConnectionCredit, slot, cx.waker()) {
                continue;
            }
            // the limit and the credit are looked at under the set's lock,
            // under which the driver clears the signal of a lower limit once
            // it raised the limit: a raise before this leaves credit and
            // nothing is registered, one after it clears what is. A panic of
            // the driver marked after this wakes the writer's waker; once
            // one is marked, the set is not changed any more
            let _hold = self.publish.hold_wakes();
            let mut set = lock(&self.shared.set);
            if let Some(ended) = self.shared.panic_end().or(set.end.as_ref()) {
                return Poll::Ready(Err(LayerEndedError::new(ended.clone()).into()));
            }
            let limit = connection.limit();
            if connection.available() == VarInt::ZERO {
                set.connection.data_blocked_signal.on_write_blocked(limit);
                set.sync_intents(&mut self.publish);
                return Poll::Pending;
            }
        }
    }

    /// See [`CloseStream::close`]: the end moves to the transport when the
    /// close ends a stream that was open; closing again moves nothing.
    pub(super) fn close(&mut self) -> Result<(), CloseError<Lc>> {
        let shared = self.shared;
        self.with_part(|end, wakes| end.close_from(&shared.events, wakes))?
    }

    /// See [`ResetStream::reset`].
    pub(super) fn reset(&mut self, code: ApplicationErrorCode) -> Result<(), ResetError<Lc>> {
        self.with_part(|end, wakes| end.end_locally(wakes, |sender| Rs::reset(sender, code)))?
    }

    /// See [`LockedStreamSendShare::reset_with`].
    pub(super) fn reset_with(
        &mut self,
        request: Rs::ResetRequest,
    ) -> Result<(), Rs::ResetRequestError<Lc>> {
        if let Some(marked) = self.shared.panic_end() {
            return Err(LayerEndedError::new(marked.clone()).into());
        }
        let support = self.shared.peer_reset_support_or_ended()?;
        self.with_part(|end, wakes| {
            end.end_locally(wakes, |sender| Rs::reset_with(sender, support, request))
        })?
    }

    /// See [`LockedStreamSendShare::adapt_termination`].
    pub(super) fn adapt_termination<R>(
        &mut self,
        adapt: impl FnOnce(&mut Rs::SendTermination, Rs::PeerSupport) -> R,
    ) -> Result<R, SendingEndedError<Lc>> {
        if let Some(marked) = self.shared.panic_end() {
            return Err(LayerEndedError::new(marked.clone()).into());
        }
        let support = self.shared.peer_reset_support_or_ended()?;
        self.with_part(|end, _| end.adapt_termination(|policy| adapt(policy, support)))?
    }

    /// See [`CloseStream::flush`]: a view hands its writes over as it is
    /// dropped, so nothing is held back.
    pub(super) fn flush(&mut self) -> Result<(), FlushError<Lc>> {
        self.end_once_done()?;
        let end = self.part.lock();
        match self.shared.panic_end() {
            Some(marked) => Err(LayerEndedError::new(marked.clone()).into()),
            None => end.sender.flush(),
        }
    }

    /// One poll of [`CloseStream::all_acknowledged`], with `registration`
    /// empty.
    pub(super) fn poll_all_acknowledged(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), AllAcknowledgedError<Lc>>> {
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone()).into()));
        }
        end.poll_all_acknowledged(registration, cx.waker())
    }

    /// One poll of [`LocalFinalSize`], with `registration` empty. Once the
    /// layer ended, its end, also for a part that is done.
    pub(super) fn poll_local_final_size(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        self.end_once_done()?;
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        end.poll_local_final_size(registration, cx.waker())
    }

    /// [`poll_local_final_size`](Self::poll_local_final_size) for a holder
    /// that keeps no registration.
    pub(super) fn poll_borrowed_local_final_size(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        self.end_once_done()?;
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        let (polled, earlier) = end.poll_borrowed_local_final_size(cx.waker());
        drop(end);
        drop(earlier);
        polled
    }

    /// One poll of a wait for the reliable part to be acknowledged, with
    /// `registration` empty.
    pub(super) fn poll_reliable_acknowledged(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        end.poll_reliable_acknowledged(registration, cx.waker())
    }
}

/// What one operation on a receiving part reaches (`ReceivingAccess`), as
/// [`SendingAccess`] is for a sending part, with the stream's ID.
pub(super) struct ReceivingAccess<'a, Lc, K, Rs: StreamResets, P, H, E> {
    part: &'a ReceivingPart<Lc, K, Rs, P>,
    stream_id: StreamId,
    shared: &'a StreamSetShare<Lc, K, H, Rs, P, E>,
    publish: H,
}

impl<Lc, K, Rs: StreamResets, P, H, E> ReceivingAccess<'_, Lc, K, Rs, P, H, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
{
    /// Change the part with `change` under its lock; then, with the receive
    /// flow controller's lock taken under it, report what the stream
    /// released, and bring the intents of the connection's receiving and of
    /// the part to what is due. With both locks let go, reclaim the stream
    /// if it is done (`StreamSetShare::reclaim_if_done`). Once the driver
    /// panicked, the end it marked, and nothing changes.
    fn with_part<R>(
        &mut self,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        self.with_locked_part(self.part.lock(), change)
    }

    /// As [`with_part`](Self::with_part), with the part's lock held by `end`,
    /// which is let go before the wakes.
    fn with_locked_part<R>(
        &mut self,
        end: MutexGuard<'_, ReceivingEnd<Lc, K, Rs, P>>,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        let _hold = self.publish.hold_wakes();
        let result = self.change_locked(end, change)?;
        self.shared
            .reclaim_if_done(self.part, self.stream_id, &mut self.publish);
        Ok(result)
    }

    /// What [`with_part`](Self::with_part) does under the part's lock, taken
    /// here.
    fn change_part<R>(
        &mut self,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        self.change_locked(self.part.lock(), change)
    }

    /// Change the part, whose lock `end` holds and lets go: the change, the
    /// report of what was released, the intents, and the mark of whether the
    /// part is done.
    fn change_locked<R>(
        &mut self,
        mut end: MutexGuard<'_, ReceivingEnd<Lc, K, Rs, P>>,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        if let Some(marked) = self.shared.panic_end() {
            return Err(LayerEndedError::new(marked.clone()));
        }
        let before = self.shared.state_before(&*end);
        let result = change(&mut end);
        {
            let mut connection = lock(&self.shared.connection_receive);
            let ConnectionReceive { flow, .. } = &mut *connection;
            let released = end.receiver.report_release(flow);
            // invariant: every stream of the set accounts its data with the
            // set's one controller
            debug_assert!(
                released.is_ok(),
                "a stream releases what it accounted: {released:?}"
            );
            connection.sync_intents(&mut self.publish);
        }
        end.note_reported();
        end.sync_intents(self.stream_id, &mut self.publish);
        self.part.note_done(&end);
        self.shared
            .state_after(self.stream_id, before, &*end, EventInitiator::Local);
        Ok(result)
    }

    /// The reader gives the reading up: the receiving part hears that its
    /// reader was dropped, the part is no longer held, any reclaimed entry
    /// is forgotten, and the stream is reclaimed if it is done. Once the
    /// driver panicked, nothing changes.
    pub(super) fn give_up(&mut self) {
        let _hold = self.publish.hold_wakes();
        // outside the part's lock also when what follows panics
        let mut readers = ReaderWakes::default();
        let Ok(()) = self.change_part(|end| readers = end.give_up()) else {
            return;
        };
        self.shared
            .release_receiver(self.part, self.stream_id, &mut self.publish);
        // dropped under no lock, as a waker may use the stream
        readers.drop_without_waking();
    }

    /// The reader of `slot`, which is dropped, waits no more. Nothing else of
    /// the part changes.
    fn stop_waiting(&self, slot: WaitSlot) {
        let waker = self.part.lock().reader_stops_waiting(&mut Some(slot));
        // under no lock, as a waker may use the stream
        drop(waker);
    }

    /// Read at most `maximum` bytes with `read`, which gives what the
    /// receiving part gives; keep the waker of `cx` in `slot` when it has to
    /// wait ([`ReceivingEnd::poll_read_with`]).
    ///
    /// A small read changes the part alone
    /// ([`ReceivingEnd::takes_small_read`]): the next other operation reports
    /// what it released. While the peer is blocked at the connection's limit,
    /// or the events are recorded, no read is small.
    fn poll_read_with<R>(
        &mut self,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        maximum: usize,
        mut read: impl FnMut(
            &mut ReceivingEnd<Lc, K, Rs, P>,
        ) -> Result<ReadOutcome<R>, ReadErrorOf<Lc, Rs>>,
    ) -> Poll<Result<ReadOutcome<R>, ReadErrorOf<Lc, Rs>>> {
        let (shared, stream_id, part) = (self.shared, self.stream_id, self.part);
        let mut end = part.lock();
        if end.takes_small_read(maximum)
            && !shared.peer_blocked.load(Ordering::Relaxed)
            && recorded(&shared.events).is_none()
            && shared.panic_end().is_none()
            // What gives no data gives the same again below. What does finds
            // the slot empty: whoever waited was taken out as the data came.
            && let Ok(data @ ReadOutcome::Data(_)) = read(&mut end)
        {
            return Poll::Ready(Ok(data));
        }
        // `end` is moved on, so that its lock is let go before this runs
        let mut readers = OnPanic::new(ReaderWakes::default(), ReaderWakes::wake);
        let result = self.with_locked_part(end, |end| {
            let events = &shared.events;
            end.poll_read_with(stream_id, events, slot, cx.waker(), readers.held(), read)
        });
        readers.disarm().wake();
        result.unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
    }

    /// See [`ResetReceived::poll_reset_received`], with `registration` empty.
    pub(super) fn poll_reset_received(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<ReadErrorOf<Lc, Rs>> {
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(LayerEndedError::new(marked.clone()).into());
        }
        end.poll_reset_received(registration, cx.waker())
    }

    /// One poll of [`RemoteFinalSize`], with `registration` empty.
    pub(super) fn poll_remote_final_size(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
        known: Option<RemoteTermination>,
    ) -> Poll<Result<RemoteTermination, LayerEndedError<Lc>>> {
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        end.poll_remote_final_size(registration, cx.waker(), known)
    }

    /// [`poll_remote_final_size`](Self::poll_remote_final_size) for a holder
    /// that keeps no registration.
    pub(super) fn poll_borrowed_remote_final_size(
        &mut self,
        cx: &mut Context<'_>,
        known: Option<RemoteTermination>,
    ) -> Poll<Result<RemoteTermination, LayerEndedError<Lc>>> {
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        let (polled, earlier) = end.poll_borrowed_remote_final_size(cx.waker(), known);
        drop(end);
        drop(earlier);
        polled
    }

    /// [`poll_accounted_beyond`](Self::poll_accounted_beyond) for a holder
    /// that keeps no registration.
    pub(super) fn poll_borrowed_accounted_beyond(
        &mut self,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        let (polled, earlier) = end.poll_borrowed_accounted_beyond(cx.waker(), offset);
        drop(end);
        drop(earlier);
        polled
    }

    /// See [`AccountedEnd::accounted_end`].
    pub(super) fn accounted_end(&self) -> Result<VarInt, LayerEndedError<Lc>> {
        let end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Err(LayerEndedError::new(marked.clone()));
        }
        end.accounted_end()
    }

    /// One poll of [`AccountedEnd::poll_accounted_beyond`], with
    /// `registration` empty.
    pub(super) fn poll_accounted_beyond(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        end.poll_accounted_beyond(registration, cx.waker(), offset)
    }

    /// Read into `destination` and return the number of bytes read: 0 at the
    /// end of the stream or for no room, which the `Read` implementations
    /// report as `None`.
    pub(in crate::v1::streams) fn poll_read_into<O: BufMut + ?Sized>(
        &mut self,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        destination: &mut O,
    ) -> Poll<Result<usize, ReadErrorOf<Lc, Rs>>> {
        let room = destination.remaining_mut();
        read_count(self.poll_read_with(slot, cx, room, |end| end.receiver.read_into(destination)))
    }

    /// Read a block of at most `maximum` bytes; `None` at the end of the
    /// stream.
    pub(in crate::v1::streams) fn poll_read_chunk(
        &mut self,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkOf>, ReadErrorOf<Lc, Rs>>> {
        read_block(self.poll_read_with(slot, cx, maximum.get(), |end| {
            end.receiver.read_chunk(maximum)
        }))
    }

    /// See [`StopStream::stop`].
    pub(super) fn stop(&mut self, code: ApplicationErrorCode) -> Result<(), StopError<Lc>> {
        self.with_part(|end| end.receiver.stop(code))?
    }

    /// See [`AbortReading::abort_reading`].
    pub(super) fn abort_reading(&mut self, code: ApplicationErrorCode) {
        let mut readers = OnPanic::new(ReaderWakes::default(), ReaderWakes::wake);
        // once the driver panicked nothing changes, and nobody is taken out
        let _ = self.with_part(|end| {
            end.receiver.abort_reading(code);
            *readers.held() = end.take_readers();
        });
        readers.disarm().wake();
    }

    /// See [`IsReadingEnded::is_reading_ended`]; once the driver panicked, no
    /// read gives data any more either.
    pub(super) fn is_reading_ended(&self) -> bool {
        self.shared.panic_end().is_some() || self.part.lock().receiver.is_reading_ended()
    }

    /// Whether a STREAM frame of the stream arrived in a 0-RTT packet and
    /// was taken.
    pub(super) fn received_zero_rtt(&self) -> bool {
        self.part.lock().receiver.received_zero_rtt()
    }
}

impl<Lc, K, H: Clone, Rs: StreamResets, P, E> StreamSetShare<Lc, K, H, Rs, P, E> {
    /// What an operation on the sending part `part` reaches, publishing
    /// through a clone of the set's intake.
    pub(super) fn sending_access<'a>(
        &'a self,
        part: &'a SendingPart<Lc, K, Rs, P>,
    ) -> SendingAccess<'a, Lc, K, Rs, P, H, E> {
        SendingAccess {
            part,
            shared: self,
            publish: self.intake.clone(),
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
            publish: self.intake.clone(),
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
    /// Registration of this handle's last pending [`LocalFinalSize`] poll.
    final_size_wait: Option<WakerRegistration>,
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
    /// Where the part keeps this handle's last pending read.
    read_slot: Option<WaitSlot>,
    /// Registration of this handle's last pending [`ResetReceived`] poll.
    reset_wait: Option<WakerRegistration>,
    /// Registration of this handle's last pending [`RemoteFinalSize`] poll.
    final_size_wait: Option<WakerRegistration>,
    /// Registration of this handle's last pending [`AccountedEnd`] poll.
    accounted_wait: Option<WakerRegistration>,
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
            holder: self.holder.clone(),
            write_slot: None,
            final_size_wait: None,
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
            holder: self.holder.clone(),
            read_slot: None,
            reset_wait: None,
            final_size_wait: None,
            accounted_wait: None,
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

impl<Lc, K, Rs: StreamResets, P, H, E, C> LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    /// What its operations reach.
    pub(super) fn access(&self) -> SendingAccess<'_, Lc, K, Rs, P, H, E> {
        self.shared.sending_access(&self.part)
    }

    /// Resets the stream as `request` asks, a request of the reset kind
    /// ([`StreamResets::ResetRequest`]), with what the peer's parameters
    /// allow: those of this handshake once they are known. A part that
    /// adds the request gives the writer its capability through this.
    ///
    /// # Errors
    ///
    /// As [`StreamResets::reset_with`], and the end the driver marked once
    /// it panicked; nothing changes then.
    pub fn reset_with(
        &mut self,
        request: Rs::ResetRequest,
    ) -> Result<(), Rs::ResetRequestError<Lc>> {
        self.access().reset_with(request)
    }

    /// Lends the termination policy of the stream to `adapt`, with what the
    /// peer's parameters allow, while the sending part is open. A part whose
    /// reset kind has a policy that can be told more gives the writer that
    /// capability through this.
    ///
    /// `adapt` runs while the stream's lock is held or the connection is
    /// borrowed. It only changes the policy and returns: it neither uses nor
    /// drops a handle of this connection, of a stream, of datagrams or of the
    /// connection itself, which would deadlock or borrow the connection
    /// twice. Replacing the policy loses what the earlier one was told.
    ///
    /// # Errors
    ///
    /// How the sending ended, if it did; `adapt` is not called then.
    pub fn adapt_termination<R>(
        &mut self,
        adapt: impl FnOnce(&mut Rs::SendTermination, Rs::PeerSupport) -> R,
    ) -> Result<R, SendingEndedError<Lc>> {
        self.access().adapt_termination(adapt)
    }

    /// One poll of a wait for the reliable part of the stream, and the frame
    /// that ends it, to be acknowledged: the reliable size then. While they
    /// are not, the waker of `cx` is registered in `registration`; dropping
    /// that withdraws the wait. A part that adds resets with a reliable size
    /// gives the writer its wait through this.
    ///
    /// # Errors
    ///
    /// How the layer ended, if it did before. Asked after that, it may give
    /// this for a stream that was acknowledged in time, too.
    pub fn poll_reliable_acknowledged(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        // dropped under no lock of the set
        let earlier = registration.take();
        let polled = self.access().poll_reliable_acknowledged(registration, cx);
        drop(earlier);
        polled
    }
}

/// A handle dropped withdraws its waits, and the last holder gives the stream
/// up.
impl<Lc, K, Rs: StreamResets, P, H, E, C> Drop for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    /// Once the driver panicked, nothing is given up: the part is not
    /// changed any more.
    fn drop(&mut self) {
        drop(self.final_size_wait.take());
        if self.holder.take().is_some_and(C::let_go) {
            self.access().give_up();
        } else if let Some(slot) = self.write_slot {
            self.access().stop_waiting(slot);
        }
    }
}

impl<Lc, K, Rs: StreamResets, P, H, E, C> ConnectionCloseCause
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type CloseCause = Lc;
}

/// The sending part's operations, under its lock; see the
/// [module documentation](self).
impl<Lc, K, Rs: StreamResets, P, H, E, C> CloseStream
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Flush<'a>
        = impl Future<Output = Result<(), FlushError<Lc>>> + 'a
    where
        Self: 'a;
    type AllAcknowledged<'a>
        = impl Future<Output = Result<(), AllAcknowledgedError<Lc>>> + 'a
    where
        Self: 'a;

    /// The end moves to the transport when the close ends a stream that
    /// was open; closing again moves nothing.
    fn close(&mut self) -> Result<(), CloseError<Lc>> {
        self.access().close()
    }

    /// A view hands its writes over as it is dropped: nothing is held back,
    /// and it is done at once.
    fn flush(&mut self) -> Self::Flush<'_> {
        future::ready(self.access().flush())
    }

    fn all_acknowledged(&mut self) -> Self::AllAcknowledged<'_> {
        let mut registration = None;
        poll_fn(move |cx| {
            // dropped under no lock of the set
            let earlier = registration.take();
            let polled = self.access().poll_all_acknowledged(&mut registration, cx);
            drop(earlier);
            polled
        })
    }
}

impl<Lc, K, Rs: StreamResets, P, H, E, C> StreamWrite
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Parameters = P;
    type Destination = AnyActiveLinkPath;
    type WriteLimitReason = WriteLimitReasonOf<Rs, P>;
    type WriteView<'v>
        = LentStorageView<'v, Self>
    where
        Self: 'v;

    fn write_view<'v>(&'v mut self, options: &'v MarkerOf<P>) -> LentStorageView<'v, Self> {
        LentStorageView::new(self, options)
    }

    fn poll_write<'v, B: Buf + ?Sized>(
        view: &mut LentStorageView<'v, Self>,
        cx: &mut Context<'_>,
        input: &mut B,
    ) -> Poll<Result<WriteReport, WriteError<WriteLimitReasonOf<Rs, P>, Lc>>>
    where
        Self: 'v,
    {
        view.poll_write(cx, input)
    }
}

/// The part's lock is taken once for each, unless it has to wait.
impl<Lc, K, Rs: StreamResets, P, H, E, C> StorageLender
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn poll_lend(
        &mut self,
        cx: &mut Context<'_>,
        loan: &mut Option<LoanOf>,
        options: &MarkerOf<P>,
        wanted: NonZeroUsize,
    ) -> Poll<Result<(), WriteError<WriteLimitReasonOf<Rs, P>, Lc>>> {
        self.shared.sending_access(&self.part).poll_lend(
            &mut self.write_slot,
            cx,
            loan,
            options,
            wanted,
        )
    }

    fn poll_write_after<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        back: Option<LoanOf>,
        options: &MarkerOf<P>,
        input: &mut B,
    ) -> Poll<Result<WriteReport, WriteError<WriteLimitReasonOf<Rs, P>, Lc>>> {
        self.shared.sending_access(&self.part).poll_write_after(
            &mut self.write_slot,
            cx,
            back,
            options,
            input,
        )
    }

    fn give_back(&mut self, loan: LoanOf, options: &MarkerOf<P>) {
        self.access().give_loan_back(loan, options);
    }
}

/// The sending part lends without its lock: `fill` may use the stream and its
/// connection.
impl<Lc, K, Rs: StreamResets, P, H, E, C> StreamWriteLent
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Buffer<'l> = &'l mut BytesMut;

    fn poll_write_lent<'v, T, A, Fill>(
        view: &mut LentStorageView<'v, Self>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: Fill,
    ) -> Poll<Result<LentOutcome<(), T, A>, WriteError<WriteLimitReasonOf<Rs, P>, Lc>>>
    where
        Self: 'v,
        Fill: for<'l> FnOnce(&mut LentBuffer<&'l mut BytesMut>) -> Result<T, A>,
    {
        view.poll_write_lent(cx, wanted, fill)
    }
}

impl<Lc, K, Rs: StreamResets, P, H, E, C> ResetStream
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn reset(&mut self, code: ApplicationErrorCode) -> Result<(), ResetError<Lc>> {
        self.access().reset(code)
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    /// What its operations reach.
    fn access(&self) -> ReceivingAccess<'_, Lc, K, Rs, P, H, E> {
        self.shared.receiving_access(&self.part, self.stream_id)
    }
}

/// A handle dropped withdraws its waits, and the last holder gives the reading
/// up.
impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> Drop
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    /// Once the driver panicked, nothing is given up: the part is not
    /// changed any more.
    fn drop(&mut self) {
        drop(self.reset_wait.take());
        drop(self.final_size_wait.take());
        drop(self.accounted_wait.take());
        if self.holder.take().is_some_and(C::let_go) {
            self.access().give_up();
        } else if let Some(slot) = self.read_slot {
            self.access().stop_waiting(slot);
        }
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> ConnectionCloseCause
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type CloseCause = Lc;
}

/// The receiving part's STOP, under its lock.
impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> StopStream
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn stop(&mut self, code: ApplicationErrorCode) -> Result<(), StopError<Lc>> {
        self.access().stop(code)
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> AbortReading
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn abort_reading(&mut self, code: ApplicationErrorCode) {
        self.access().abort_reading(code);
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> IsReadingEnded
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn is_reading_ended(&self) -> bool {
        self.access().is_reading_ended()
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> ResetReceived
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Error = ReadErrorOf<Lc, Rs>;

    fn poll_reset_received(&mut self, cx: &mut Context<'_>) -> Poll<Self::Error> {
        // dropped under no lock of the set
        let earlier = self.reset_wait.take();
        let polled = self
            .shared
            .receiving_access(&self.part, self.stream_id)
            .poll_reset_received(&mut self.reset_wait, cx);
        drop(earlier);
        polled
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> RemoteFinalSize
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
        known: Option<RemoteTermination>,
    ) -> Poll<Result<RemoteTermination, LayerEndedError<Lc>>> {
        // dropped under no lock of the set
        let earlier = self.final_size_wait.take();
        let polled = self
            .shared
            .receiving_access(&self.part, self.stream_id)
            .poll_remote_final_size(&mut self.final_size_wait, cx, known);
        drop(earlier);
        polled
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> AccountedEnd
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn accounted_end(&self) -> Result<VarInt, LayerEndedError<Lc>> {
        self.access().accounted_end()
    }

    fn poll_accounted_beyond(
        &mut self,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        // dropped under no lock of the set
        let earlier = self.accounted_wait.take();
        let polled = self
            .shared
            .receiving_access(&self.part, self.stream_id)
            .poll_accounted_beyond(&mut self.accounted_wait, cx, offset);
        drop(earlier);
        polled
    }
}

impl<Lc, K, Rs: StreamResets, P, H, E, C> LocalFinalSize
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        // dropped under no lock of the set
        let earlier = self.final_size_wait.take();
        let polled = self
            .shared
            .sending_access(&self.part)
            .poll_local_final_size(&mut self.final_size_wait, cx);
        drop(earlier);
        polled
    }
}

nitori_call::family_receiver!(
    impl [
        Lc,
        K,
        Rs: StreamResets,
        P: Clone + PartialEq + Default + SendUrgency,
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
        Ro,
        E: SharedEvents,
        C: StreamHolder
    ] for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
);

/// A reader of the locked set reads its receiving part.
impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> Read
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Error = ReadErrorOf<Lc, Rs>;
    type Metadata = ();

    fn poll_read<'visit, Output: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        destination: &mut Output,
    ) -> Poll<Result<Option<ReadSegment<()>>, Self::Error>>
    where
        Self: 'visit,
    {
        let share = host.get_pin_mut().get_mut();
        share
            .shared
            .receiving_access(&share.part, share.stream_id)
            .poll_read_into(&mut share.read_slot, cx, destination)
            .map_ok(|count| {
                NonZeroUsize::new(count).map(|count| ReadSegment {
                    count,
                    metadata: (),
                })
            })
    }
}

/// A reader of the locked set reads blocks of its receiving part, cut at
/// the maximum.
impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> ReadChunk
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Chunk = ChunkOf;

    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkSegment<ChunkOf, ()>>, Self::Error>>
    where
        Self: 'visit,
    {
        let share = host.get_pin_mut().get_mut();
        share
            .shared
            .receiving_access(&share.part, share.stream_id)
            .poll_read_chunk(&mut share.read_slot, cx, maximum)
            .map_ok(|chunk| {
                chunk.map(|chunk| ChunkSegment {
                    chunk,
                    metadata: (),
                })
            })
    }
}

/// A server's reader tells whether the stream had data in 0-RTT packets,
/// which may be replayed (RFC 9001 §9.2); a client receives none
/// (RFC 9001 §5.6), and its reader has no such method:
///
/// ```compile_fail,E0599
/// # use sakuya_connection::v1::{
/// #     streams::locked::application::LockedStreamReceiveShare,
/// # };
/// # use kasen_handshake::role::Client;
/// fn ask<Lc, K, Rs, P, H>(
///     reader: &LockedStreamReceiveShare<Lc, K, Rs, P, H, Client>,
/// ) -> bool
/// where
///     Rs: sakuya_stream_sets::resets::StreamResets,
///     P: Clone + PartialEq + Default + sakuya_stream_v1::send_options::urgency::SendUrgency,
///     H: sakuya_connection::send_strategy::IntentPublisher<
///             sakuya_connection::v1::streams::send::StreamIntent<P>,
///             sakuya_connection::send_strategy::AnyActiveLinkPath,
///             Ticket = K,
///         > + sakuya_connection::send_strategy::HoldWakes
///         + Clone,
/// {
///     reader.received_zero_rtt()
/// }
/// ```
impl<Lc, K, Rs: StreamResets, P, H, E, C>
    LockedStreamReceiveShare<Lc, K, Rs, P, H, role::Server, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    /// Whether a STREAM frame of the stream arrived in a 0-RTT packet and
    /// was taken: data the client sent in 0-RTT, which an attacker may
    /// replay (RFC 9001 §9.2). It is marked by the packet's encryption
    /// level, whenever the frame arrives, and stays once marked; data the
    /// client sent again in 1-RTT packets is not marked. A server that
    /// takes no 0-RTT data receives none there, so it is `false` for every
    /// stream.
    pub fn received_zero_rtt(&self) -> bool {
        self.access().received_zero_rtt()
    }
}

// ---- opening and accepting ----

/// The parts of a stream as opening or accepting finds them: the sending
/// part, unless the peer opened it unidirectional; the receiving part,
/// unless this side opened it unidirectional.
type FoundParts<Lc, K, Rs, P> = (
    Option<SendingPart<Lc, K, Rs, P>>,
    Option<ReceivingPart<Lc, K, Rs, P>>,
);

/// A stream opening or accepting finds, with its parts.
type FoundStream<Lc, K, Rs, P> = (StreamId, FoundParts<Lc, K, Rs, P>);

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
    /// an event of this side's.
    fn create_local_stream(
        &self,
        set: &mut SetStateOf<Lc, K, Rs, P>,
        id: StreamId,
        held: bool,
    ) -> FoundParts<Lc, K, Rs, P> {
        let sending = new_sending_end(
            &self.facts,
            &set.granted_by_peer,
            id,
            self.config.send_abandon_code,
            self.config.destination_exhausted_code,
            &self.connection_send,
            &self.send_buffer_budget,
        );
        self.part_made(id, &sending, EventInitiator::Local);
        let sending = Arc::new(LockedStreamEnd::new(sending));
        if held {
            sending.hold();
        }
        set.senders.insert(id, Arc::clone(&sending));
        let receiving = (id.directionality() == Directionality::Bidirectional).then(|| {
            let receiving = new_receiving_end(&self.facts, id, self.config.receive_abandon_code);
            self.part_made(id, &receiving, EventInitiator::Local);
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
        let _hold = publish.hold_wakes();
        // declared before the lock, which is then let go first also when what
        // follows panics: dropping a waker runs the code of its task
        let let_go;
        // let go before the hold, also when what follows panics
        let mut set = set;
        let opened;
        (opened, let_go) = set.open_local(directionality, waiter);
        let opened = opened.map(|id| (id, self.create_local_stream(&mut set, id, held)));
        set.sync_intents(publish);
        drop(set);
        drop(let_go);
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
        let let_go;
        let mut set = set;
        let accepted;
        (accepted, let_go) = set.accept_peer(directionality, waiter);
        let accepted = accepted.map(|id| {
            if !set.receivers.contains_key(&id) {
                self.create_peer_stream(&mut set, id);
            }
            let parts = (
                set.senders.get(&id).cloned(),
                set.receivers.get(&id).cloned(),
            );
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
        drop(let_go);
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
        drop(cancelled.removed);
        cancelled.next
    }
}

/// The writer and reader of the parts `parts` of `id`, sharing `shared`.
#[allow(clippy::type_complexity)]
fn handles<Lc, K, Rs: StreamResets, P, H, Ro, E>(
    shared: &Arc<StreamSetShare<Lc, K, H, Rs, P, E>>,
    id: StreamId,
    parts: FoundParts<Lc, K, Rs, P>,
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
        StreamWriter::new(LockedStreamSendShare {
            part,
            stream_id: id,
            shared: Arc::clone(shared),
            holder: Some(Exclusive::default()),
            write_slot: None,
            final_size_wait: None,
        })
    });
    let reader = receiving.map(|part| LockedStreamReceiveShare {
        part,
        stream_id: id,
        shared: Arc::clone(shared),
        holder: Some(Exclusive::default()),
        read_slot: None,
        reset_wait: None,
        final_size_wait: None,
        accounted_wait: None,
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
