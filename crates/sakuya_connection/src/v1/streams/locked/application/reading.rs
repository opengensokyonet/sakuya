use super::*;
use crate::v1::streams::{
    held_ends::ReadWait,
    set_state::{ReceiverOf, RemainderPoll},
};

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
    pub(super) fn with_part<R>(
        &mut self,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &mut ReaderWakes) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        self.with_locked_part(
            self.part.lock(),
            ReceivingChange::Reader,
            &mut None,
            |end, readers, _| change(end, readers),
        )
    }

    /// As [`with_part`](Self::with_part), with the part's lock held by `end`,
    /// for a change `of` the reader.
    pub(super) fn with_locked_part<R>(
        &mut self,
        mut end: MutexGuard<'_, ReceivingEnd<Lc, K, Rs, P>>,
        of: ReceivingChange,
        slot: &mut Option<WaitSlot>,
        change: impl FnOnce(
            &mut ReceivingEnd<Lc, K, Rs, P>,
            &mut ReaderWakes,
            &mut Option<WaitSlot>,
        ) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        let _hold = super::super::hold_publication(self.publish.get());
        if let Some(marked) = if matches!(of, ReceivingChange::GivesUp) {
            self.shared.panic_end()
        } else {
            self.shared.layer_end()
        } {
            let old = end.reader_stops_waiting(slot);
            drop(end);
            if let Some(old) = old {
                self.shared.writers.release(old);
            }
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
            |end, _, readers| Ok::<_, !>(change(end, readers, slot)),
        );
        Ok(result)
    }

    /// The reader gives the reading up: the receiving part hears that its
    /// reader was dropped, the part is no longer held, any reclaimed entry
    /// is forgotten, and the stream is reclaimed if it is done. Once the
    /// driver panicked, only the outstanding read is withdrawn.
    pub(in crate::v1::streams::locked) fn give_up(&mut self, slot: &mut Option<WaitSlot>) {
        let _ = self.with_locked_part(
            self.part.lock(),
            ReceivingChange::GivesUp,
            slot,
            |end, readers, _| end.give_up(readers),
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
    pub(super) fn poll_read_with<R>(
        &mut self,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        maximum: usize,
        mut read: impl FnMut(
            &mut ReceivingEnd<Lc, K, Rs, P>,
        ) -> Result<ReadOutcome<R>, ReadErrorOf<Lc, Rs>>,
    ) -> Poll<Result<ReadOutcome<R>, ReadErrorOf<Lc, Rs>>> {
        let (shared, stream_id, part) = (self.shared, self.stream_id, self.part);
        let task = (maximum != 0).then(|| shared.writers.terminal_task(cx.waker()));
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
            && shared.layer_end().is_none()
            // What gives no data gives the same again below.
            && let Ok(data @ ReadOutcome::Data(_)) = read(&mut end)
        {
            // A length query may wait even when data is already readable.
            let old = end.reader_stops_waiting(slot);
            drop(end);
            if let Some(old) = old {
                shared.writers.release(old);
            }
            return Poll::Ready(Ok(data));
        }
        let result =
            self.with_locked_part(end, ReceivingChange::Reader, slot, |end, readers, slot| {
                let events = &shared.events;
                end.poll_read_with(stream_id, events, slot, task, readers, read)
            });
        result.unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
    }

    pub(in crate::v1::streams) fn poll_remainder<R>(
        &mut self,
        slot: &mut Option<WaitSlot>,
        wait: &mut ReadWait,
        query: impl FnOnce(&ReceiverOf<Lc, Rs>) -> RemainderPoll<R, Lc, Rs>,
    ) -> Poll<Result<R, ReadErrorOf<Lc, Rs>>> {
        let mut end = self.part.lock();
        if let Some(marked) = self.shared.layer_end() {
            wait.retired = end.reader_stops_waiting(slot);
            return Poll::Ready(Err(LayerEndedError::new(marked.clone()).into()));
        }
        end.poll_remainder(slot, wait, query)
    }

    pub(in crate::v1::streams::locked) fn poll_peer(
        &mut self,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        target: PeerReceiveTarget,
    ) -> Poll<Result<PeerReceiveResult<Rs::Remote>, LayerEndedError<Lc>>> {
        let task = self.shared.writers.terminal_task(cx.waker());
        let mut old = None;
        let mut end = self.part.lock();
        let answer = if let Some(marked) = self.shared.layer_end() {
            old = end.withdraw_peer(slot);
            Poll::Ready(Err(LayerEndedError::new(marked.clone())))
        } else {
            end.poll_peer(slot, &task, target, &mut old)
        };
        drop(end);
        if let Some(old) = old {
            self.shared.writers.release(old);
        }
        answer
    }
    pub(in crate::v1::streams::locked) fn withdraw_peer_wait(
        &mut self,
        slot: &mut Option<WaitSlot>,
    ) {
        let old = self.part.lock().withdraw_peer(slot);
        if let Some(old) = old {
            self.shared.writers.release(old);
        }
    }
    pub(in crate::v1::streams::locked) fn accounted_end(
        &self,
    ) -> Result<VarInt, LayerEndedError<Lc>> {
        let end = self.part.lock();
        if let Some(marked) = self.shared.layer_end() {
            return Err(LayerEndedError::new(marked.clone()));
        }
        end.accounted_end()
    }
    pub(in crate::v1::streams::locked) fn delivered_end(
        &self,
    ) -> Result<VarInt, LayerEndedError<Lc>> {
        let end = self.part.lock();
        if let Some(marked) = self.shared.layer_end() {
            return Err(LayerEndedError::new(marked.clone()));
        }
        end.receiver.delivered_end()
    }
    pub(in crate::v1::streams::locked) fn reading_ended(
        &self,
    ) -> Result<bool, LayerEndedError<Lc>> {
        let end = self.part.lock();
        if let Some(marked) = self.shared.layer_end() {
            return Err(LayerEndedError::new(marked.clone()));
        }
        end.reading_ended()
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
        read_count(self.poll_read_with(slot, cx, room, |end| end.read_into(destination)))
    }

    /// Read a block of at most `maximum` bytes; `None` at the end of the
    /// stream.
    pub(in crate::v1::streams) fn poll_read_chunk(
        &mut self,
        slot: &mut Option<WaitSlot>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkOf>, ReadErrorOf<Lc, Rs>>> {
        read_block(self.poll_read_with(slot, cx, maximum.get(), |end| end.read_chunk(maximum)))
    }

    /// See [`StopStream::stop`].
    pub(in crate::v1::streams::locked) fn stop(
        &mut self,
        code: ApplicationErrorCode,
    ) -> Result<(), StopError<Lc>> {
        self.with_part(|end, _| end.receiver.stop(code))?
    }

    /// See [`AbortReading::abort_reading`].
    pub(in crate::v1::streams::locked) fn abort_reading(&mut self, code: ApplicationErrorCode) {
        // once the driver panicked nothing changes, and nobody is taken out
        let _ = self.with_part(|end, readers| {
            end.receiver.abort_reading(code);
            *readers = end.take_readers();
        });
    }

    /// Whether a STREAM frame of the stream arrived in a 0-RTT packet and
    /// was taken.
    pub(in crate::v1::streams::locked) fn received_zero_rtt(&self) -> bool {
        self.part.lock().receiver.received_zero_rtt()
    }
}
