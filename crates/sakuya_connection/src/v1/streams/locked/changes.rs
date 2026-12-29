use super::*;

impl<Lc, K, H, Rs: StreamResets, P, E> StreamSetShare<Lc, K, H, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes,
    E: SharedEvents,
{
    /// Change the sending part of `id` with `change`, on the action of
    /// `trigger`, as [`change_sender`](Self::change_sender) does; nothing
    /// once the part left the table.
    pub(super) fn with_sender(
        &self,
        id: StreamId,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut H, &mut WriterWakes) -> DataIntentSync,
    ) {
        if let Some(part) = self.sender_of(id) {
            self.change_sender(
                &part,
                id,
                publish,
                trigger,
                |end, publish, data_sync, wakes| *data_sync = change(end, publish, wakes),
            );
        }
    }

    /// Change the receiving part of `id`, as
    /// [`with_sender`](Self::with_sender).
    pub(super) fn with_receiver(
        &self,
        id: StreamId,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &mut H),
    ) {
        if let Some(part) = self.receiver_of(id) {
            self.change_receiver(&part, id, publish, trigger, change);
        }
    }

    /// Change `part`, the sending part of `id`, with `change`, for the driver's
    /// side ([`change_sending_end`](Self::change_sending_end)).
    pub(super) fn change_sender<R>(
        &self,
        part: &SendingPart<Lc, K, Rs, P>,
        id: StreamId,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(
            &mut SendingEnd<Lc, K, Rs, P>,
            &mut H,
            &mut DataIntentSync,
            &mut WriterWakes,
        ) -> R,
    ) -> R {
        let _hold = hold_publication(publish);
        self.change_sending_end(part, part.lock(), id, publish, trigger, change)
    }

    /// Change the sending part of `id` with `change`, under the lock of `part`,
    /// which `end` holds, and bring its intents to what is due then; with the
    /// lock let go, reclaim the stream if it is done
    /// ([`reclaim_if_done`](Self::reclaim_if_done)), and wake who the change
    /// has woken. The change of its state is an event on the action of
    /// `trigger`. A change that only lent storage leaves what is due, and
    /// whether the part is done, as it was.
    ///
    /// `change` also gets the publisher to release a written frame's ticket,
    /// the data refresh decision (by default, refresh), and what it has the
    /// writers that wait woken through.
    ///
    /// The events come last, as the [module documentation](super) says, or stay
    /// in the part if `change` notes that the operation goes on. If
    /// `change` or the publisher panics, the rest is done but for the
    /// publishing and the events; only what a loan held that `change` gave
    /// back before it panicked is published.
    pub(super) fn change_sending_end<R>(
        &self,
        part: &SendingPart<Lc, K, Rs, P>,
        end: MutexGuard<'_, SendingEnd<Lc, K, Rs, P>>,
        id: StreamId,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(
            &mut SendingEnd<Lc, K, Rs, P>,
            &mut H,
            &mut DataIntentSync,
            &mut WriterWakes,
        ) -> R,
    ) -> R {
        let settle = |wakes: &mut WriterWakes| {
            wakes.settle(
                &self.send_buffer_budget,
                &self.connection_send,
                &self.writers,
            );
        };
        let before = state_before(&self.events, &*end);
        let mut wakes = WriterWakes::default();
        // Declared before the cleanup so a panicking withdrawal cannot
        // release the terminal change until after reclaim and settlement.
        let mut deferred = None;
        // If a drop has to publish, release the hold only after unlocking.
        let _hold;
        let unwinding = std::thread::panicking();
        let mut cleanup_hold = None;
        let mut changed = OnPanic::new((end, publish, &mut wakes), |(mut end, publish, wakes)| {
            end.after_change(wakes);
            if wakes.publish_prefix {
                // A prefix was committed before the input or policy panicked.
                // A return already in unwind skipped its entry hold.
                if unwinding {
                    cleanup_hold = hold_publication(publish);
                }
                if !unwinding || cleanup_hold.is_some() {
                    end.sync_intents_after(publish, DataIntentSync::Refresh);
                }
            }
            part.note_done(&end);
            // the lock goes first: a waker runs the code of its task
            drop(end);
            #[cfg(test)]
            if let Some(before) = super::super::frame_release_tests::BEFORE_RECLAIM.take() {
                before();
            }
            self.reclaim_unpublished(part, id, false);
            settle(wakes);
        });
        let (end, publish, wakes) = changed.held();
        let end = &mut **end;
        let start = end.events_due().position();
        let mut data_sync = DataIntentSync::Refresh;
        // Only the first change after a refresh needs the snapshot lock.
        // Take it under the direction lock, never the set lock.
        if end.reset_support.0 != self.reset_revision.load(Ordering::Acquire) {
            let snapshot = {
                let current = lock(&self.reset_support);
                (self.reset_revision.load(Ordering::Relaxed), *current)
            };
            Rs::set_peer_support(&mut end.sender.composition_mut().termination, snapshot.1);
            end.reset_support = snapshot;
        }
        let result = change(end, publish, &mut data_sync, wakes);
        wakes.publish_prefix = false;
        end.after_change(wakes);
        state_after(&self.events, before, end, trigger);
        let done = !wakes.only_lent && end.is_done();
        if E::ENABLED && done {
            deferred = end.events_due().defer_since(start);
        }
        if !wakes.only_lent {
            if !unwinding {
                end.sync_intents_after(*publish, data_sync);
            } else if end.data.is_none()
                && end.sends()
                && ((end.reset.is_none() && end.reset_due().is_some())
                    || (end.blocked.is_none() && end.sender.stream_data_blocked_limit().is_some())
                    || end.fin_due().is_some()
                    || end.sender.next_segment(&AnyActiveLinkPath).is_some())
            {
                _hold = hold_publication(*publish);
                if _hold.is_some() {
                    end.sync_intents_after(*publish, data_sync);
                }
            }
            part.note_done(end);
        }
        let delivery = (!done && !wakes.goes_on && !unwinding)
            .then(|| self.events.queue(id, end.events_due(), usize::MAX));
        let (end, publish, wakes) = changed.disarm();
        drop(end);
        if done {
            let unsettled = OnPanic::new(wakes, settle);
            let reclaimed = if unwinding {
                self.reclaim_unpublished(part, id, false);
                None
            } else {
                self.reclaim_if_done(id, false, publish)
            };
            settle(unsettled.disarm());
            drop(deferred);
            if E::ENABLED && !unwinding {
                self.give_sender(part.lock());
                self.finish_reclaim(id, reclaimed);
            }
        } else {
            settle(wakes);
        }
        drop(delivery);
        result
    }

    /// Change `part`, the receiving part of `id`, with `change`, for the
    /// driver's side ([`change_receiving_end`](Self::change_receiving_end)).
    pub(super) fn change_receiver<R>(
        &self,
        part: &ReceivingPart<Lc, K, Rs, P>,
        id: StreamId,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &mut H) -> R,
    ) -> R {
        let _hold = hold_publication(publish);
        let Ok(result) = self.change_receiving_end(
            part,
            part.lock(),
            id,
            publish,
            trigger,
            ReceivingChange::Driver,
            |end, publish, _| Ok::<_, !>(change(end, publish)),
        );
        result
    }

    /// Take a frame of the peer for `found`, the receiving part of `id`, with
    /// `take`, given the part and, under its lock, the receive flow
    /// controller: bring the MAX_DATA intent, as what the part released with
    /// the frame may make one due, and the part's intents to what is due,
    /// have the readers woken, and take the change of its state for the
    /// peer's ([`change_receiving_end`](Self::change_receiving_end)). A frame
    /// the part refuses changes nothing more. The events of the parts the frame
    /// made come then, whether or not it was refused.
    pub(super) fn take_receiving_frame<Er>(
        &self,
        found: &FrameReceivingPart<Lc, K, Rs, P>,
        id: StreamId,
        publish: &mut H,
        take: impl FnOnce(
            &mut ReceivingEnd<Lc, K, Rs, P>,
            &mut ConnectionReceiveFlowController,
        ) -> Result<(), Er>,
    ) -> Result<(), Er> {
        let _hold = hold_publication(publish);
        let FramePart { part, made } = found;
        let of = match made {
            Some(_) => ReceivingChange::Creating,
            None => ReceivingChange::Driver,
        };
        let taken = self.change_receiving_end(
            part,
            part.lock(),
            id,
            publish,
            EventInitiator::Remote,
            of,
            |end, publish, readers| {
                let mut connection = lock(&self.connection_receive);
                take(end, &mut connection.flow)?;
                end.note_reported();
                *readers = end.take_readers();
                connection.sync_intents(publish);
                Ok(())
            },
        );
        self.give_events_of_creating_frame(id, made.as_ref());
        taken
    }

    /// Take a frame of the peer for `found`, the sending part of `id`, with
    /// `take` ([`change_sender`](Self::change_sender)). The events of the parts
    /// the frame made come last.
    pub(super) fn take_sending_frame(
        &self,
        found: &FrameSendingPart<Lc, K, Rs, P>,
        id: StreamId,
        publish: &mut H,
        take: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut WriterWakes),
    ) {
        let FramePart { part, made } = found;
        self.change_sender(
            part,
            id,
            publish,
            EventInitiator::Remote,
            |end, _, _, wakes| {
                wakes.goes_on = made.is_some();
                take(end, wakes);
            },
        );
        self.give_events_of_creating_frame(id, made.as_ref());
    }

    /// Change the receiving part of `id` with `change`, under the lock of
    /// `part`, which `end` holds, as
    /// [`change_sending_end`](Self::change_sending_end) a sending part. After
    /// a change of the application (`of`), what the part released is reported
    /// to the receive flow controller, whose lock is taken under the part's,
    /// and the MAX_DATA intent is brought to what is due before the part's
    /// own.
    ///
    /// `change` also gets the publisher, and what the readers it has woken go
    /// into, which comes empty.
    ///
    /// # Errors
    ///
    /// Those of `change`, which changed nothing then: nothing else is done.
    #[allow(clippy::too_many_arguments)] // the change, and where it goes
    pub(super) fn change_receiving_end<R, Er>(
        &self,
        part: &ReceivingPart<Lc, K, Rs, P>,
        end: MutexGuard<'_, ReceivingEnd<Lc, K, Rs, P>>,
        id: StreamId,
        publish: &mut H,
        trigger: EventInitiator,
        of: ReceivingChange,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &mut H, &mut ReaderWakes) -> Result<R, Er>,
    ) -> Result<R, Er> {
        let gives_up = matches!(of, ReceivingChange::GivesUp | ReceivingChange::Unpublished);
        let releases = gives_up || matches!(of, ReceivingChange::Reader);
        let before = state_before(&self.events, &*end);
        // before the lock, which is let go first
        let mut woken = ReaderWakes::default();
        let mut readers = OnPanic::new(&mut woken, |woken| {
            core::mem::take(woken).notify(&self.writers)
        });
        let mut changed = OnPanic::new(end, |mut end| {
            if releases {
                report_release(&mut end, &mut lock(&self.connection_receive));
            }
            part.note_done(&end);
            drop(end);
            self.reclaim_unpublished(part, id, gives_up);
        });
        let end = &mut **changed.held();
        let result =
            match end.changing(readers.held(), |end, readers| change(end, publish, readers)) {
                Ok(result) => result,
                Err(error) => {
                    drop(changed.disarm());
                    return Err(error);
                }
            };
        state_after(&self.events, before, end, trigger);
        // A failed hold cannot safely publish under the direction lock.
        // The cleanup guards still report credit, reclaim and notify.
        if matches!(of, ReceivingChange::Unpublished) {
            return Ok(result);
        }
        if releases {
            let mut connection = lock(&self.connection_receive);
            report_release(end, &mut connection);
            connection.sync_intents(publish);
        }
        end.sync_intents(id, publish);
        part.note_done(end);
        let done = part.is_done();
        let delivery =
            (!done && !matches!(of, ReceivingChange::Creating) && !std::thread::panicking())
                .then(|| self.events.queue(id, end.events_due(), usize::MAX));
        drop(changed.disarm());
        let reclaimed = if done && std::thread::panicking() {
            self.reclaim_unpublished(part, id, gives_up);
            None
        } else {
            done.then(|| self.reclaim_if_done(id, gives_up, publish))
                .flatten()
        };
        readers.disarm();
        woken.notify(&self.writers);
        drop(delivery);
        if done && E::ENABLED {
            if !std::thread::panicking() {
                self.give_receiver(id, part.lock());
            }
            self.finish_reclaim(id, reclaimed);
        }
        Ok(result)
    }
}
