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
                AbortReading, AccountedEnd, AllAcknowledgedError, CloseStream, IsReadingEnded,
                LocalFinalSize, RemoteFinalSize, RemoteTermination, ResetReceived, ResetStream,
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

    /// Change the part with `change`, which has the writers that wait woken
    /// through what it is given last, as this side's action
    /// (`StreamSetShare::change_sending_end`); the driver is woken last if
    /// the intents published are what it waits for. Once the driver
    /// panicked, the end it marked, and nothing changes; the same for a part
    /// that is done once the layer ended.
    pub(super) fn with_part<R>(
        &mut self,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut WriterWakes) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        self.change_part(false, change)
    }

    /// As [`with_part`](Self::with_part); the last writer `gives_up` the part
    /// with the change, which is no longer held then.
    fn change_part<R>(
        &mut self,
        gives_up: bool,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut WriterWakes) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        if let Some(marked) = self.shared.panic_end() {
            return Err(LayerEndedError::new(marked.clone()));
        }
        // During unwinding the change itself decides whether there is
        // anything to publish, under the same lock as the return.
        let _hold =
            (!std::thread::panicking()).then(|| super::hold_publication(self.publish.get()));
        self.end_once_done()?;
        let (part, shared) = (self.part, self.shared);
        #[cfg(test)]
        if std::thread::panicking()
            && let Some(before) = super::tests::BEFORE_DROP_CHANGE.take()
        {
            before();
        }
        let end = part.lock();
        if let Some(marked) = shared.panic_end() {
            // nothing changed, and what the driver left is not settled
            return Err(LayerEndedError::new(marked.clone()));
        }
        if gives_up {
            // before the part may be found done, so that whoever reclaims the
            // stream does not keep it
            part.let_go();
        }
        let id = end.sender.stream_id();
        Ok(shared.change_sending_end(
            part,
            end,
            id,
            self.publish.get(),
            EventInitiator::Local,
            |end, _, _, wakes| change(end, wakes),
        ))
    }

    /// Settle a dropped view or writer. An outstanding STREAM ticket
    /// brings the driver back to refresh the intents, even if abandonment
    /// replaced the data with a reset. Without one, a newly due frame
    /// may still need its first publication.
    fn drop_from_part(
        &mut self,
        gives_up: bool,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut WriterWakes),
    ) {
        if self.change_part(gives_up, change).is_err()
            && gives_up
            && E::ENABLED
            && self.shared.panic_end().is_none()
            && !std::thread::panicking()
        {
            // A reclaimed part no longer hears of normal layer end.
            // Its last independent writer still holds its event queue.
            self.give_after_write(None);
        }
    }

    /// The writer gives the stream up: the sending part hears that its
    /// writer was abandoned, the part is no longer held, and the stream is
    /// reclaimed if it is done. Once the driver panicked, or the layer ended
    /// with the part done, nothing changes.
    pub(super) fn give_up(&mut self) {
        self.drop_from_part(true, SendingEnd::give_up);
    }

    /// The writer of `slot`, which is dropped, waits no more. Nothing else of
    /// the part changes.
    pub(super) fn stop_waiting(&self, slot: WaitSlot) {
        self.shared.withdraw_writer(self.part, slot);
    }

    /// The writer of `slot` waits for `wait` with `waker`, under the part's
    /// lock ([`SendingEnd::wait_for_shared`]). Once the driver panicked it
    /// keeps nothing and waits no more: nobody would take the waker out again.
    fn wait_for_shared(
        &self,
        wait: WriteWait,
        slot: &mut Option<WaitSlot>,
        waker: &Waker,
    ) -> SharedWaiting {
        // Clone before locking. An unwind during either clone must
        // withdraw the previous wait before another writer can proceed.
        let mut replacing = OnPanic::new(slot, |slot| {
            if let Some(old) = slot.take() {
                self.stop_waiting(old);
            }
        });
        let mut tasks = SharedTasks::new(&self.shared.writers, waker);
        let budget = &self.shared.send_buffer_budget;
        let mut wakes = WriterWakes::default();
        let mut end = self.part.lock();
        if self.shared.panic_end().is_some() {
            // Driver panic owns cleanup of the part it left behind.
            replacing.disarm();
            return SharedWaiting::Ended;
        }
        let waits = end.wait_for_shared(
            wait,
            replacing.held(),
            &mut tasks,
            &self.shared.connection_send,
            budget,
            &mut wakes,
        );
        replacing.disarm();
        drop(end);
        wakes.settle(budget, &self.shared.connection_send, &self.shared.writers);
        waits
    }

    /// Writes from `input` into the part, waiting in `slot` as
    /// [`nitori_io::Write::poll_write`] and the [module documentation](self) say.
    /// `back` is given back first, under the same lock: what was put there is
    /// sent also when `input`, which is the application's, panics.
    #[allow(clippy::type_complexity)] // the write's result
    pub(super) fn poll_write_after<B: Buf + ?Sized>(
        &mut self,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        back: &mut Option<LoanOf<MarkerOf<P>>>,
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
        loan: &mut LoanExchange<'_, MarkerOf<P>>,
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
    pub(super) fn give_loan_back(
        &mut self,
        loan: &mut Option<LoanOf<MarkerOf<P>>>,
        marker: &MarkerOf<P>,
    ) {
        let events = &self.shared.events;
        self.drop_from_part(false, |part, wakes| {
            part.give_loan_back(
                events,
                loan.take().expect("one loan to return"),
                marker,
                wakes,
            )
        });
    }

    /// Has `attempt` make a write under the part's lock, with the slot of its
    /// writer and the waker to keep there if it waits, until it is admitted,
    /// fails, or has to wait for what is not there. An attempt that finds
    /// nothing left of what the streams share may have given a loan back
    /// before: the event of that is given once the write waits.
    #[allow(clippy::type_complexity)] // the write's result
    fn poll_admitted<R>(
        &mut self,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        mut attempt: impl FnMut(
            &mut SendingEnd<Lc, K, Rs, P>,
            &mut Option<WaitSlot>,
            LocalTask<'_>,
            &mut WriterWakes,
        ) -> Result<
            Result<R, WriteWait>,
            WriteError<WriteLimitReasonOf<Rs, P>, Lc>,
        >,
    ) -> Poll<Result<R, WriteError<WriteLimitReasonOf<Rs, P>, Lc>>> {
        let mut deferred = None;
        let mut backlog = false;
        // A second attempt may end or unwind before it needs the clone.
        let queue = &self.shared.writers;
        let mut prepared_task = OnPanic::new(None, |unused| {
            if let Some(task) = unused {
                queue.release(task);
            }
        });
        let local = prepared_task.held();
        // A clone or a retry can unwind before replacing a budget wait.
        // Keep the old slot protected across both, outside the part lock.
        let mut polling = OnPanic::new((self, slot, true), |(access, slot, replacing)| {
            if replacing && let Some(old) = slot.take() {
                access.stop_waiting(old);
            }
        });
        let (access, slot, replacing) = polling.held();
        let polled = loop {
            let prepared = local.is_some();
            let outcome = access.with_part(|end, wakes| {
                let start = end.events_due().position();
                let outcome = attempt(end, slot, LocalTask::Locked(local), wakes);
                // Once installed, this wait must survive a later panic
                // during publication or event delivery.
                *replacing = !prepared && matches!(outcome, Ok(Err(WriteWait::StreamCredit)));
                if waits_for_shared(&outcome) || *replacing {
                    // Leave even the ready prefix until registration and
                    // publication. Other writers must also leave our moves.
                    wakes.goes_on = true;
                    backlog |= start != 0;
                    if E::ENABLED && deferred.is_none() {
                        deferred = end.events_due().defer_since(start);
                    }
                } else if matches!(outcome, Err(WriteError::LayerEnded { .. })) {
                    // A live part can hear of normal layer end before the
                    // write. A refusal must not deliver earlier events.
                    wakes.goes_on = true;
                }
                outcome
            });
            let waits = match outcome {
                Ok(Ok(Ok(admitted))) => break Poll::Ready(Ok(admitted)),
                Ok(Err(error)) => break Poll::Ready(Err(error)),
                Ok(Ok(Err(WriteWait::ConnectionCredit))) => {
                    access.wait_for_credit(slot, cx.waker())
                }
                Ok(Ok(Err(WriteWait::Admission))) => access.wait_for_room(slot, cx.waker()),
                Ok(Ok(Err(_))) if !prepared => {
                    // The stream limit or the end may change during clone.
                    // Retry under the lock before installing this wait.
                    *local = Some(cx.waker().clone());
                    continue;
                }
                Ok(Ok(Err(_))) => break Poll::Pending,
                Err(ended) => break Poll::Ready(Err(ended.into())),
            };
            match waits {
                Ok(true) => break Poll::Pending,
                Ok(false) => continue,
                Err(ended) => break Poll::Ready(Err(ended.into())),
            }
        };
        // Registration can end the write even when it queued no new event.
        if E::ENABLED && (backlog || deferred.is_some()) {
            access.give_after_write(deferred);
        }
        polling.disarm();
        polled
    }

    pub(super) fn finish_exchange(&self, deferred: Deferred) {
        self.give_after_write(Some(deferred));
    }

    fn give_after_write(&self, deferred: Option<Deferred>) {
        let end = self.part.lock();
        drop(deferred);
        self.shared.give_sender(end);
    }

    /// Has the write wait for room in the send buffer budget, with `waker` in
    /// its `slot`; `false` if there is some again.
    fn wait_for_room(
        &self,
        slot: &mut Option<WaitSlot>,
        waker: &Waker,
    ) -> Result<bool, LayerEndedError<Lc>> {
        // registered before looking again, so that room made in between wakes
        // it
        match self.wait_for_shared(WriteWait::Admission, slot, waker) {
            SharedWaiting::Registered => {}
            SharedWaiting::GaveWay => return Ok(true),
            SharedWaiting::Ended => return Ok(false),
        }
        if let Some(marked) = self.shared.panic_end() {
            return Err(LayerEndedError::new(marked.clone()));
        }
        if let Some(ended) = lock(&self.shared.set).end.as_ref() {
            return Err(LayerEndedError::new(ended.clone()));
        }
        Ok(!self.shared.send_buffer_budget.has_room())
    }

    /// Has the write wait for the connection's credit, as
    /// [`wait_for_room`](Self::wait_for_room) for room, and the peer told of
    /// the limit that holds it back.
    fn wait_for_credit(
        &mut self,
        slot: &mut Option<WaitSlot>,
        waker: &Waker,
    ) -> Result<bool, LayerEndedError<Lc>> {
        // registered before looking again, so that credit given back in between
        // wakes it; the part's lock is let go before the set's is taken
        match self.wait_for_shared(WriteWait::ConnectionCredit, slot, waker) {
            SharedWaiting::Registered => {}
            SharedWaiting::GaveWay => return Ok(true),
            SharedWaiting::Ended => return Ok(false),
        }
        // the limit and the credit are looked at under the set's lock,
        // under which the driver clears the signal of a lower limit once
        // it raised the limit: a raise before this leaves credit and
        // nothing is registered, one after it clears what is. A panic of
        // the driver marked after this wakes the writer's waker; once
        // one is marked, the set is not changed any more
        let _hold = super::hold_publication(self.publish.get());
        let mut set = lock(&self.shared.set);
        if let Some(ended) = self.shared.panic_end().or(set.end.as_ref()) {
            return Err(LayerEndedError::new(ended.clone()));
        }
        let connection = &self.shared.connection_send;
        let limit = connection.limit();
        if connection.available() > VarInt::ZERO {
            return Ok(false);
        }
        set.connection.data_blocked_signal.on_write_blocked(limit);
        set.sync_intents(self.publish.get());
        Ok(true)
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
        self.shared.peer_reset_support_or_ended()?;
        self.with_part(|end, wakes| {
            let support = end.reset_support.1;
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
        self.shared.peer_reset_support_or_ended()?;
        self.with_part(|end, _| {
            let support = end.reset_support.1;
            end.adapt_termination(|policy| adapt(policy, support))
        })?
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
        let task = self.shared.writers.terminal_task(cx.waker());
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone()).into()));
        }
        end.poll_all_acknowledged(registration, &task)
    }

    /// One poll of [`LocalFinalSize`], with `registration` empty. Once the
    /// layer ended, its end, also for a part that is done.
    pub(super) fn poll_local_final_size(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        self.end_once_done()?;
        let task = self.shared.writers.terminal_task(cx.waker());
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        end.poll_local_final_size(registration, &task)
    }

    /// [`poll_local_final_size`](Self::poll_local_final_size) for a holder
    /// that keeps no registration.
    pub(super) fn poll_borrowed_local_final_size(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        self.end_once_done()?;
        let task = self.shared.writers.terminal_task(cx.waker());
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        let (polled, earlier) = end.poll_borrowed_local_final_size(&task);
        drop(end);
        for old in earlier {
            self.shared.writers.release(old);
        }
        polled
    }

    /// One poll of a wait for the reliable part to be acknowledged, with
    /// `registration` empty.
    pub(super) fn poll_reliable_acknowledged(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        let task = self.shared.writers.terminal_task(cx.waker());
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        end.poll_reliable_acknowledged(registration, &task)
    }
}

/// What one operation on a receiving part reaches (`ReceivingAccess`), as
/// [`SendingAccess`] is for a sending part, with the stream's ID.
pub(super) struct ReceivingAccess<'a, Lc, K, Rs: StreamResets, P, H, E> {
    part: &'a ReceivingPart<Lc, K, Rs, P>,
    stream_id: StreamId,
    shared: &'a StreamSetShare<Lc, K, H, Rs, P, E>,
    publish: Publisher<'a, H>,
}

impl<Lc, K, Rs: StreamResets, P, H, E> ReceivingAccess<'_, Lc, K, Rs, P, H, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
{
    /// Change the part with `change`, which puts the readers it has woken into
    /// what it is given last, as this side's action
    /// (`StreamSetShare::change_receiving_end`): what the stream released is
    /// reported. Once the driver panicked, the end it marked, and nothing
    /// changes.
    fn with_part<R>(
        &mut self,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &mut ReaderWakes) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        self.with_locked_part(self.part.lock(), ReceivingChange::Reader, change)
    }

    /// As [`with_part`](Self::with_part), with the part's lock held by `end`,
    /// for a change `of` the reader.
    fn with_locked_part<R>(
        &mut self,
        end: MutexGuard<'_, ReceivingEnd<Lc, K, Rs, P>>,
        of: ReceivingChange,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &mut ReaderWakes) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        let _hold = super::hold_publication(self.publish.get());
        if let Some(marked) = self.shared.panic_end() {
            // before the wakes that are held
            drop(end);
            return Err(LayerEndedError::new(marked.clone()));
        }
        if matches!(of, ReceivingChange::GivesUp) {
            // before the part may be found done, so that whoever reclaims the
            // stream does not keep it
            self.part.let_go();
        }
        let Ok(result) = self.shared.change_receiving_end(
            self.part,
            end,
            self.stream_id,
            self.publish.get(),
            EventInitiator::Local,
            if _hold.is_none() && matches!(of, ReceivingChange::GivesUp) {
                ReceivingChange::Unpublished
            } else {
                of
            },
            |end, _, readers| Ok::<_, !>(change(end, readers)),
        );
        Ok(result)
    }

    /// The reader gives the reading up: the receiving part hears that its
    /// reader was dropped, the part is no longer held, any reclaimed entry
    /// is forgotten, and the stream is reclaimed if it is done. Once the
    /// driver panicked, nothing changes.
    pub(super) fn give_up(&mut self) {
        let _ = self.with_locked_part(
            self.part.lock(),
            ReceivingChange::GivesUp,
            ReceivingEnd::give_up,
        );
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
        let task = (maximum != 0).then(|| crate::v1::streams::credit::independent(cx.waker()));
        let mut prepared = OnPanic::new(task, |task| {
            if let Some(task) = task {
                shared.writers.release(task);
            }
        });
        let task = prepared.held().as_ref().unwrap_or(Waker::noop());
        let mut end = part.lock();
        if end.takes_small_read(maximum)
            && !shared.peer_blocked.load(Ordering::Relaxed)
            && !std::thread::panicking()
            && !E::ENABLED
            && shared.panic_end().is_none()
            // What gives no data gives the same again below. What does finds
            // the slot empty: whoever waited was taken out as the data came.
            && let Ok(data @ ReadOutcome::Data(_)) = read(&mut end)
        {
            return Poll::Ready(Ok(data));
        }
        let result = self.with_locked_part(end, ReceivingChange::Reader, |end, readers| {
            let events = &shared.events;
            end.poll_read_with(stream_id, events, slot, task, readers, read)
        });
        result.unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
    }

    /// See [`ResetReceived::poll_reset_received`], with `registration` empty.
    pub(super) fn poll_reset_received(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<ReadErrorOf<Lc, Rs>> {
        let mut prepared = OnPanic::new(
            crate::v1::streams::credit::independent(cx.waker()),
            |task| self.shared.writers.release(task),
        );
        let task = prepared.held();
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(LayerEndedError::new(marked.clone()).into());
        }
        end.poll_reset_received(registration, task)
    }

    /// One poll of [`RemoteFinalSize`], with `registration` empty.
    pub(super) fn poll_remote_final_size(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
        known: Option<RemoteTermination>,
    ) -> Poll<Result<RemoteTermination, LayerEndedError<Lc>>> {
        let mut prepared = OnPanic::new(
            crate::v1::streams::credit::independent(cx.waker()),
            |task| self.shared.writers.release(task),
        );
        let task = prepared.held();
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        end.poll_remote_final_size(registration, task, known)
    }

    /// [`poll_remote_final_size`](Self::poll_remote_final_size) for a holder
    /// that keeps no registration.
    pub(super) fn poll_borrowed_remote_final_size(
        &mut self,
        cx: &mut Context<'_>,
        known: Option<RemoteTermination>,
    ) -> Poll<Result<RemoteTermination, LayerEndedError<Lc>>> {
        let mut prepared = OnPanic::new(
            crate::v1::streams::credit::independent(cx.waker()),
            |task| self.shared.writers.release(task),
        );
        let task = prepared.held();
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        let (polled, earlier) = end.poll_borrowed_remote_final_size(task, known);
        drop(end);
        for old in earlier {
            self.shared.writers.release(old);
        }
        polled
    }

    /// [`poll_accounted_beyond`](Self::poll_accounted_beyond) for a holder
    /// that keeps no registration.
    pub(super) fn poll_borrowed_accounted_beyond(
        &mut self,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        let mut prepared = OnPanic::new(
            crate::v1::streams::credit::independent(cx.waker()),
            |task| self.shared.writers.release(task),
        );
        let task = prepared.held();
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        let (polled, earlier) = end.poll_borrowed_accounted_beyond(task, offset);
        drop(end);
        for old in earlier {
            self.shared.writers.release(old);
        }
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
        let mut prepared = OnPanic::new(
            crate::v1::streams::credit::independent(cx.waker()),
            |task| self.shared.writers.release(task),
        );
        let task = prepared.held();
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.panic_end() {
            return Poll::Ready(Err(LayerEndedError::new(marked.clone())));
        }
        end.poll_accounted_beyond(registration, task, offset)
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
        self.with_part(|end, _| end.receiver.stop(code))?
    }

    /// See [`AbortReading::abort_reading`].
    pub(super) fn abort_reading(&mut self, code: ApplicationErrorCode) {
        // once the driver panicked nothing changes, and nobody is taken out
        let _ = self.with_part(|end, readers| {
            end.receiver.abort_reading(code);
            *readers = end.take_readers();
        });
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
        .give_up();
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
        .give_up();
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
    abandon: Option<H>,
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
            abandon: self.abandon.clone(),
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
            abandon: self.abandon.clone(),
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
        let final_size = self.final_size_wait.take();
        // Withdrawing the other wait can run an executor's destructor.
        // Even on that unwind the holder must return its write turn.
        let _cleanup = OnPanic::new(self, |writer| {
            if writer.holder.take().is_some_and(C::let_go) {
                SendingAccess {
                    part: &writer.part,
                    shared: &writer.shared,
                    publish: Publisher::Prepared(
                        writer.abandon.take().expect("live writer has a publisher"),
                    ),
                }
                .give_up();
            } else if let Some(slot) = writer.write_slot {
                writer.shared.withdraw_writer(&writer.part, slot);
            }
        });
        drop(final_size);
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

impl<Lc, K, Rs: StreamResets, P, H, E, C> StreamSendOptions
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Parameters = P;
    type Destination = AnyActiveLinkPath;
}

impl<Lc, K, Rs: StreamResets, P, H, E, C> nitori_call::ReceiverFamily
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type ReceiverView<'v>
        = LentStorageView<'v, Self>
    where
        Self: 'v;
}
impl<Lc, K, Rs: StreamResets, P, H, E, C> nitori_call::Receiver
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Family = Self;
    fn view<'v>(self: core::pin::Pin<&'v mut Self>) -> LentStorageView<'v, Self>
    where
        Self: 'v,
    {
        LentStorageView::new(self.get_mut())
    }
}
impl<Lc, K, Rs: StreamResets, P, H, E, C>
    nitori_io::Write<sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>>
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Error = WriteError<WriteLimitReasonOf<Rs, P>, Lc>;
    type Report = ();
    fn poll_write<'v, B: Buf + ?Sized>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        options: &sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>,
    ) -> Poll<
        nitori_io::WriteResult<
            Self,
            sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>,
        >,
    >
    where
        Self: 'v,
    {
        host.get_mut()
            .poll_write(cx, input, options)
            .map_ok(|report| {
                NonZeroUsize::new(usize::try_from(report.new_bytes.get()).expect("an input prefix"))
                    .map(|count| nitori_io::WriteSegment { count, report: () })
            })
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
    type Return = H;
    fn prepare_return(&self) -> Option<H> {
        Some(self.shared.intake.clone())
    }
    fn finish_return(
        &mut self,
        loan: &mut Option<LoanOf<MarkerOf<P>>>,
        options: &MarkerOf<P>,
        publish: Option<H>,
    ) {
        SendingAccess {
            shared: &self.shared,
            part: &self.part,
            publish: Publisher::Prepared(publish.expect("prepared before lending")),
        }
        .give_loan_back(loan, options);
    }
    fn poll_lend(
        &mut self,
        cx: &mut Context<'_>,
        loan: &mut LoanExchange<'_, MarkerOf<P>>,
        options: &MarkerOf<P>,
        wanted: NonZeroUsize,
        _retry: &mut Option<Self::Retry>,
    ) -> Poll<Result<(), WriteError<WriteLimitReasonOf<Rs, P>, Lc>>> {
        self.shared
            .write_access(&self.part, &mut self.write_slot)
            .poll_lend(&mut self.write_slot, cx, loan, options, wanted)
    }

    fn withdraw_write(&mut self) {
        if let Some(slot) = self.write_slot.take() {
            self.shared.withdraw_writer(&self.part, slot);
        }
    }

    fn poll_write_after<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        back: &mut Option<LoanOf<MarkerOf<P>>>,
        options: &MarkerOf<P>,
        input: &mut B,
    ) -> Poll<Result<WriteReport, WriteError<WriteLimitReasonOf<Rs, P>, Lc>>> {
        self.shared
            .write_access(&self.part, &mut self.write_slot)
            .poll_write_after(&mut self.write_slot, cx, back, options, input)
    }

    fn finish_exchange(&mut self, deferred: Deferred) {
        self.access().finish_exchange(deferred);
    }

    fn give_back(&mut self, loan: &mut Option<LoanOf<MarkerOf<P>>>, options: &MarkerOf<P>) {
        self.access().give_loan_back(loan, options);
    }
}

/// The sending part lends without its lock: `fill` may use the stream and its
/// connection.
impl<Lc, K, Rs: StreamResets, P, H, E, C>
    nitori_io::WriteLent<sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>>
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Buffer<'l> = &'l mut BytesMut;
    fn poll_write_lent<'v, Value, Abort, Fill>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: Fill,
    ) -> Poll<
        nitori_io::WriteLentResult<
            Self,
            sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>,
            Value,
            Abort,
        >,
    >
    where
        Self: 'v,
        Fill: for<'l> FnOnce(
            &mut nitori_io::LentBuffer<Self::Buffer<'l>>,
        ) -> Result<
            nitori_io::Filled<
                Value,
                sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>,
            >,
            Abort,
        >,
    {
        host.get_mut()
            .poll_write_lent(cx, wanted, fill)
            .map_ok(Some)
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
        let waits = [
            self.reset_wait.take(),
            self.final_size_wait.take(),
            self.accounted_wait.take(),
        ];
        let _cleanup = crate::v1::streams::set_state::OnPanic::new(self, |reader| {
            if reader.holder.take().is_some_and(C::let_go) {
                ReceivingAccess {
                    part: &reader.part,
                    shared: &reader.shared,
                    stream_id: reader.stream_id,
                    publish: Publisher::Prepared(
                        reader.abandon.take().expect("live reader has a publisher"),
                    ),
                }
                .give_up();
            } else if let Some(slot) = reader.read_slot {
                reader.shared.withdraw_reader(&reader.part, slot);
            }
        });
        // Array drop runs the rest even when the first registration unwinds.
        drop(waits);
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
impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> nitori_io::Skip
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Count = usize;
    fn poll_skip<'v, M: nitori_io::Min<usize, Output = usize> + Clone>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<usize>, Self::Error>>
    where
        Self: 'v,
    {
        let Some(maximum) = NonZeroUsize::new(maximum.min(usize::MAX)) else {
            let mut nothing: &mut [u8] = &mut [];
            core::task::ready!(<Self as nitori_io::Read>::poll_read(host, cx, &mut nothing))?;
            return Poll::Ready(Ok(Some(0)));
        };
        <Self as nitori_io::ReadChunk>::poll_read_chunk(host, cx, maximum)
            .map_ok(|chunk| chunk.map(|s| bytes::Buf::remaining(&s.chunk)))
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
            OnPanic::new(crate::v1::streams::credit::independent(w.waker), |task| {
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
        let mut prepared = OnPanic::new(
            crate::v1::streams::credit::independent(waiter.waker),
            |task| self.writers.release(task),
        );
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
                final_size_wait: None,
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
