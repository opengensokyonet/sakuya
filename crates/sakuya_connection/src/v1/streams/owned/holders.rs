use super::*;

impl<Lc, K, Rs: StreamResets, P, E> OwnedStreamSet<Lc, K, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    // ---- opening, accepting and handing back ----

    pub(super) fn open_held_through<H>(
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
    pub(super) fn open_next<H>(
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
    pub(super) fn withdraw_wait(&mut self, wait: StreamWaiterToken) -> Option<Waker> {
        let cancelled = self.set.cancel_wait(wait);
        if let Some(old) = cancelled.removed {
            self.writers.release(old);
        }
        cancelled.next
    }

    pub(super) fn poll_accept_now(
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
    pub(super) fn accept_next(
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
    pub(super) fn reclaim_writer_through<H>(&mut self, publish: &mut H, id: StreamId)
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
    pub(super) fn reclaim_reader_through<H>(&mut self, publish: &mut H, id: StreamId)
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
    pub(super) fn wait_for_shared(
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
        let mut tasks = super::super::set_state::SharedTasks::new(&self.writers, waker);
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
    pub(super) fn poll_write_through<H, B: Buf + ?Sized>(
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
                    super::super::set_state::LocalTask::Owned(waker),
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
    pub(super) fn poll_lend_through<H>(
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
                super::super::set_state::LocalTask::Owned(waker),
                wakes,
            )
        })
    }

    pub(super) fn finish_exchange(&mut self, id: StreamId) {
        let set = &mut self.set;
        if let Some(end) = found(&mut set.senders, &mut set.held_senders, id, Find::Held) {
            self.events.give(id, end.events_due());
        }
    }

    /// Gives `loan` back to the held part of `id`
    /// ([`SendingEnd::give_loan_back`]); nothing is appended once the layer
    /// ended.
    pub(super) fn give_loan_back_through<H>(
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
    pub(super) fn poll_admitted<H, R>(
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
    pub(super) fn wait_for_room(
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
    pub(super) fn wait_for_credit<H>(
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
    pub(super) fn poll_held_read<H, R>(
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

    pub(super) fn poll_read_into_through<H, O: BufMut + ?Sized>(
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
        let read = self.poll_held_read(publish, id, slot, cx, |end| end.read_into(destination));
        read_count(read)
    }

    pub(super) fn poll_read_chunk_through<H>(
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
        let read = self.poll_held_read(publish, id, slot, cx, |end| end.read_chunk(maximum));
        read_block(read)
    }

    /// The sending part of `id` for an operation of its holder that changes
    /// nothing but the wakers kept: once the driver panicked, the end it
    /// marked; once the part was given back, an end it does not know.
    pub(super) fn held_sending(
        &mut self,
        id: StreamId,
    ) -> Result<&mut SendingEnd<Lc, K, Rs, P>, LayerEndedError<Lc>> {
        self.panicked()?;
        if let Some(end) = &self.set.end {
            return Err(LayerEndedError::new(end.clone()));
        }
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
    pub(super) fn held_receiving(
        &mut self,
        id: StreamId,
    ) -> Result<&mut ReceivingEnd<Lc, K, Rs, P>, LayerEndedError<Lc>> {
        self.panicked()?;
        if let Some(end) = &self.set.end {
            return Err(LayerEndedError::new(end.clone()));
        }
        found(
            &mut self.set.receivers,
            &mut self.set.held_receivers,
            id,
            Find::Held,
        )
        .ok_or_else(|| held_part_gone(id))
    }
}
