use super::*;
use crate::v1::application_handles::stream::ObservationPoll;

impl<'a, Lc, K, Rs: StreamResets, P, H, E> SendingAccess<'a, Lc, K, Rs, P, H, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
{
    /// Change the part with `change`, which has the writers that wait woken
    /// through what it is given last, as this side's action
    /// (`StreamSetShare::change_sending_end`); the driver is woken last if
    /// the intents published are what it waits for. Once the driver
    /// panicked, the end it marked, and nothing changes; the same for a part
    /// that is done once the layer ended.
    pub(in crate::v1::streams::locked) fn with_part<R>(
        &mut self,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut WriterWakes) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        self.change_part(false, &mut None, |end, wakes, _| change(end, wakes))
    }

    /// As [`with_part`](Self::with_part); the last writer `gives_up` the part
    /// with the change, which is no longer held then.
    pub(super) fn change_part<R>(
        &mut self,
        gives_up: bool,
        slot: &mut Option<WaitSlot>,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut WriterWakes, &mut Option<WaitSlot>) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        if let Some(marked) = self.shared.panic_end() {
            if let Some(old) = slot.take() {
                self.stop_waiting(old);
            }
            return Err(LayerEndedError::new(marked.clone()));
        }
        // During unwinding the change itself decides whether there is
        // anything to publish, under the same lock as the return.
        let _hold =
            (!std::thread::panicking()).then(|| super::super::hold_publication(self.publish.get()));
        let (part, shared) = (self.part, self.shared);
        #[cfg(test)]
        if std::thread::panicking()
            && let Some(before) = super::super::tests::BEFORE_DROP_CHANGE.take()
        {
            before();
        }
        let mut end = part.lock();
        if let Some(marked) = if gives_up {
            shared.panic_end()
        } else {
            shared.layer_end()
        } {
            // Withdraw under the same lock as the end check. Leave the
            // protocol state and any outstanding publication untouched.
            if slot.is_some() {
                let mut wakes = WriterWakes::default();
                end.writer_stops_waiting(slot, &mut wakes);
                drop(end);
                wakes.settle(
                    &shared.send_buffer_budget,
                    &shared.connection_send,
                    &shared.writers,
                );
            }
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
            |end, _, _, wakes| change(end, wakes, slot),
        ))
    }

    /// Settle a dropped view or writer. An outstanding STREAM ticket
    /// brings the driver back to refresh the intents, even if abandonment
    /// replaced the data with a reset. Without one, a newly due frame
    /// may still need its first publication.
    pub(super) fn drop_from_part(
        &mut self,
        gives_up: bool,
        slot: &mut Option<WaitSlot>,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut WriterWakes),
    ) {
        if self
            .change_part(gives_up, slot, |end, wakes, _| change(end, wakes))
            .is_err()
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
    /// reclaimed if it is done. After a driver panic only the outstanding
    /// write and its shared registrations are withdrawn.
    pub(in crate::v1::streams::locked) fn give_up(&mut self, slot: &mut Option<WaitSlot>) {
        self.drop_from_part(true, slot, SendingEnd::give_up);
    }

    /// The writer of `slot`, which is dropped, waits no more. Nothing else of
    /// the part changes.
    pub(in crate::v1::streams::locked) fn stop_waiting(&self, slot: WaitSlot) {
        self.shared.withdraw_writer(self.part, slot);
    }

    /// The writer of `slot` waits for `wait` with `waker`, under the part's
    /// lock ([`SendingEnd::wait_for_shared`]). Once the driver panicked it
    /// keeps nothing and waits no more: nobody would take the waker out again.
    pub(super) fn wait_for_shared(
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
        let waits = if self.shared.layer_end().is_some() {
            end.writer_stops_waiting(replacing.held(), &mut wakes);
            SharedWaiting::Ended
        } else {
            end.wait_for_shared(
                wait,
                replacing.held(),
                &mut tasks,
                &self.shared.connection_send,
                budget,
                &mut wakes,
            )
        };
        replacing.disarm();
        drop(end);
        wakes.settle(budget, &self.shared.connection_send, &self.shared.writers);
        waits
    }

    /// Writes from `input` into the part, waiting in `slot` as
    /// [`nitori_io::Write::poll_write`] and the [module documentation](super) say.
    /// `back` is given back first, under the same lock: what was put there is
    /// sent also when `input`, which is the application's, panics.
    #[allow(clippy::type_complexity)] // the write's result
    pub(in crate::v1::streams::locked) fn poll_write_after<B: Buf + ?Sized>(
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
    pub(in crate::v1::streams::locked) fn poll_lend(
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
    pub(in crate::v1::streams::locked) fn give_loan_back(
        &mut self,
        loan: &mut Option<LoanOf<MarkerOf<P>>>,
        marker: &MarkerOf<P>,
    ) {
        let events = &self.shared.events;
        self.drop_from_part(false, &mut None, |part, wakes| {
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
    pub(super) fn poll_admitted<R>(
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
            let outcome = access.change_part(false, slot, |end, wakes, slot| {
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
                Err(ended) => {
                    // The layer ended between shared registration and
                    // the unlocked budget or connection-credit recheck.
                    if let Some(old) = slot.take() {
                        access.stop_waiting(old);
                    }
                    break Poll::Ready(Err(ended.into()));
                }
            }
        };
        // Registration can end the write even when it queued no new event.
        if E::ENABLED && (backlog || deferred.is_some()) {
            access.give_after_write(deferred);
        }
        polling.disarm();
        polled
    }

    pub(in crate::v1::streams::locked) fn finish_exchange(&self, deferred: Deferred) {
        self.give_after_write(Some(deferred));
    }

    pub(super) fn give_after_write(&self, deferred: Option<Deferred>) {
        let end = self.part.lock();
        drop(deferred);
        self.shared.give_sender(end);
    }

    /// Has the write wait for room in the send buffer budget, with `waker` in
    /// its `slot`; `false` if there is some again.
    pub(super) fn wait_for_room(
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
        if let Some(marked) = self.shared.layer_end() {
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
    pub(super) fn wait_for_credit(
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
        let _hold = super::super::hold_publication(self.publish.get());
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
    pub(in crate::v1::streams::locked) fn close(&mut self) -> Result<(), CloseError<Lc>> {
        let shared = self.shared;
        self.with_part(|end, wakes| end.close_from(&shared.events, wakes))?
    }

    /// See [`ResetStream::reset`].
    pub(in crate::v1::streams::locked) fn reset(
        &mut self,
        code: ApplicationErrorCode,
    ) -> Result<(), ResetError<Lc>> {
        self.with_part(|end, wakes| end.end_locally(wakes, |sender| Rs::reset(sender, code)))?
    }

    /// See [`LockedStreamSendShare::reset_with`].
    pub(in crate::v1::streams::locked) fn reset_with(
        &mut self,
        request: Rs::ResetRequest,
    ) -> Result<(), Rs::ResetRequestError<Lc>> {
        if let Some(marked) = self.shared.layer_end() {
            return Err(LayerEndedError::new(marked.clone()).into());
        }
        self.shared.peer_reset_support_or_ended()?;
        self.with_part(|end, wakes| {
            let support = end.reset_support.1;
            end.end_locally(wakes, |sender| Rs::reset_with(sender, support, request))
        })?
    }

    /// See [`LockedStreamSendShare::adapt_termination`].
    pub(in crate::v1::streams::locked) fn adapt_termination<R>(
        &mut self,
        adapt: impl FnOnce(&mut Rs::SendTermination, Rs::PeerSupport) -> R,
    ) -> Result<R, SendingEndedError<Lc>> {
        if let Some(marked) = self.shared.layer_end() {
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
    pub(in crate::v1::streams::locked) fn flush(&mut self) -> Result<(), FlushError<Lc>> {
        let end = self.part.lock();
        match self.shared.layer_end() {
            Some(marked) => Err(LayerEndedError::new(marked.clone()).into()),
            None => end.sender.flush(),
        }
    }

    pub(in crate::v1::streams::locked) fn poll_send(
        &mut self,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        target: SendTarget,
    ) -> ObservationPoll<SendProgress<<Rs::Local as LocalResetTarget>::Confirmed>, Lc> {
        let task = self.shared.writers.terminal_task(cx.waker());
        let mut old = None;
        let mut end = self.part.lock();
        let answer = if let Some(marked) = self.shared.layer_end() {
            old = end.withdraw_send(slot);
            Poll::Ready(Err(LayerEndedError::new(marked.clone())))
        } else {
            end.poll_send(slot, &task, target, &mut old)
        };
        drop(end);
        if let Some(old) = old {
            self.shared.writers.release(old);
        }
        answer
    }
    pub(in crate::v1::streams::locked) fn poll_stopped(
        &mut self,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<ApplicationErrorCode>, LayerEndedError<Lc>>> {
        let task = self.shared.writers.terminal_task(cx.waker());
        let mut old = None;
        let mut end = self.part.lock();
        let answer = if let Some(marked) = self.shared.layer_end() {
            old = end.withdraw_stop(slot);
            Poll::Ready(Err(LayerEndedError::new(marked.clone())))
        } else {
            end.poll_stopped(slot, &task, &mut old)
        };
        drop(end);
        if let Some(old) = old {
            self.shared.writers.release(old);
        }
        answer
    }
    pub(in crate::v1::streams::locked) fn withdraw_send_wait(
        &mut self,
        slot: &mut Option<WaitSlot>,
    ) {
        let old = self.part.lock().withdraw_send(slot);
        if let Some(old) = old {
            self.shared.writers.release(old);
        }
    }
    pub(in crate::v1::streams::locked) fn withdraw_stop_wait(
        &mut self,
        slot: &mut Option<WaitSlot>,
    ) {
        let old = self.part.lock().withdraw_stop(slot);
        if let Some(old) = old {
            self.shared.writers.release(old);
        }
    }
}
