use super::*;

impl<Lc, K, Rs: StreamResets, P> SendingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    /// The identity check has run, including any implicit opening.
    /// Only growth can change the result of a stream-credit wait.
    pub(in crate::v1::streams) fn raise_stream_limit(
        &mut self,
        limit: VarInt,
        wakes: &mut WriterWakes,
    ) {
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
    pub(in crate::v1::streams) fn write_from<B: Buf + ?Sized, E: SharedEvents>(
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
    pub(super) fn record_append<E: SharedEvents>(
        &mut self,
        events: &StreamEvents<E>,
        offset: VarInt,
    ) -> bool {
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
    pub(super) fn writer_waits(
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
            if matches!(&waker, LocalTask::Locked(task) if task.is_none()) {
                // The outer poll protects the slot across the unlocked clone
                // and retry. Reserve only once that retry has a task.
                replacing.disarm();
                return;
            }
            let (part, slot, _) = replacing.held();
            let reserved = part.writers.reserve(slot);
            let waker = match waker {
                LocalTask::Owned(task) => task.clone(),
                LocalTask::Locked(task) => task.take().expect("prepared on retry"),
            };
            let writer = WaitingWriter {
                waker,
                shared: None,
            };
            let (part, _, wakes) = replacing.held();
            wakes.let_go_writers(part.writers.keep(reserved, writer));
            replacing.disarm();
        }
    }

    #[cfg(test)]
    pub(in crate::v1::streams) fn exhaust_writer_slots(&mut self) {
        self.writers.exhaust();
    }

    /// Have a writer wait with `waker`, whatever the state of the stream.
    #[cfg(test)]
    pub(in crate::v1::streams) fn keep_writer(&mut self, waker: Waker) {
        let writer = WaitingWriter {
            waker,
            shared: None,
        };
        let reserved = self.writers.reserve(&mut None);
        assert!(self.writers.keep(reserved, writer).is_none());
    }

    /// Whether the writer of `slot` was woken for what the streams share ahead
    /// of others that were woken with it and are before it: then it waits once
    /// more, for what this returns, and [`wait_for_shared`](Self::wait_for_shared)
    /// has it polled again after them. An executor may run the task woken last
    /// first; without this, the stream that had the last turn would have the
    /// next one too.
    pub(super) fn give_way(&mut self, slot: Option<WaitSlot>) -> Option<WriteWait> {
        // nobody waits here any more once writing ended
        self.writers.get_mut(slot)?.shared.as_mut()?.give_way()
    }

    /// A write of the handle of `slot` has a result: the stream had its turn,
    /// and the writer waits no more. Other writers of the stream that wait stay
    /// at the place it had, so each may have its turn there yet.
    pub(super) fn write_had_result(
        &mut self,
        slot: &mut Option<WaitSlot>,
        wakes: &mut WriterWakes,
    ) {
        self.places = SharedPlaces::default();
        self.writer_stops_waiting(slot, wakes);
    }

    /// The writer of `slot` has a result, or is dropped: it waits no more, and
    /// has no slot any more. What it left is dropped through `wakes`. The
    /// stream keeps its places.
    pub(in crate::v1::streams) fn writer_stops_waiting(
        &mut self,
        slot: &mut Option<WaitSlot>,
        wakes: &mut WriterWakes,
    ) {
        wakes.let_go_writers(self.writers.withdraw(slot));
    }

    /// One try to lend storage for a write of `wanted` bytes, which waits as
    /// [`write_from`](Self::write_from) does.
    #[allow(clippy::type_complexity)] // the write's result
    pub(super) fn lend_from(
        &mut self,
        wanted: NonZeroUsize,
        slot: &mut Option<WaitSlot>,
        waker: LocalTask<'_>,
        wakes: &mut WriterWakes,
    ) -> Result<
        LendOutcome<super::super::lending::RawLoan>,
        WriteError<WriteLimitReasonOf<Rs, P>, Lc>,
    > {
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
    pub(in crate::v1::streams) fn lend_into<E: SharedEvents>(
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
    /// ended writing, all blocked writes wake. Confirmation still depends
    /// on the transport reaching a confirmed state.
    pub(in crate::v1::streams) fn give_loan_back<E: SharedEvents>(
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
    pub(in crate::v1::streams) fn wait_for_shared(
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
        let reserved = self.writers.reserve(slot);
        // The outer guard owns both executor references until the registry
        // has allocated its number. Under the lock we clone only the slot.
        let waker = &tasks.prepared.as_ref().expect("prepared once").1.waker();
        if let Some(writer) = self.writers.get_mut(*slot)
            && writer.shared.as_mut().is_some_and(SharedWait::gave_way)
        {
            // Keep the place but follow a write that moved to another task.
            let (local, signal) = tasks.prepared.take().expect("prepared once");
            wakes.repoll(&mut writer.waker, local, signal.waker());
            return SharedWaiting::GaveWay;
        }
        // registered again before the last registration is dropped, so that
        // the writer is registered throughout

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
        let (local, signal) = tasks.prepared.take().expect("prepared once");
        let writer = WaitingWriter {
            waker: local,
            shared: Some(SharedWait::new(wait, registration, signal)),
        };
        wakes.let_go_writers(self.writers.keep(reserved, writer));
        SharedWaiting::Registered
    }

    /// What the writers are to hear of the end of the stream's sending.
    pub(super) fn end_to_tell(&self) -> EndTold {
        if matches!(self.sender.end_state(), SendEndState::Reset { .. }) {
            EndTold::Reset
        } else if self.writing_ended() {
            EndTold::NoMoreWrites
        } else {
            EndTold::Nothing
        }
    }

    /// Whether no write can take data any more, whatever the peer grants.
    pub(super) fn writing_ended(&self) -> bool {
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
    pub(in crate::v1::streams) fn close_from<E: SharedEvents>(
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
    pub(super) fn closing<R, E: SharedEvents>(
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

    /// Lends the termination policy to `adapt`, while the part is open.
    pub(in crate::v1::streams) fn adapt_termination<R>(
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
    pub(in crate::v1::streams) fn give_up(&mut self, wakes: &mut WriterWakes) {
        self.writer_gone = true;
        // The policy can unwind while the sender is still open. Nobody
        // owns these waits any more, regardless of the policy's decision.
        wakes.let_go_writers(self.writers.take());
        self.discard_sender_waits(wakes);
        self.sender.on_writer_abandoned();
        self.sync_budget();
    }
}
