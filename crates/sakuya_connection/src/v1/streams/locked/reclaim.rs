use super::*;

impl<Lc, K, H, Rs: StreamResets, P, E> StreamSetShare<Lc, K, H, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes,
    E: SharedEvents,
{
    /// Reclaim the stream `id`, a part of which is done, if each part it has
    /// is; under the set's lock, taken here, and with the MAX_STREAMS it makes
    /// due published. The parts taken out of the tables, if it was reclaimed
    /// now. When the last reader `gives_up` its part, the table of the held
    /// parts keeps it no longer either.
    ///
    /// Called by whoever changed a part of the stream, the driver's side or
    /// the application's, once it let the part's lock go and recorded that
    /// the part is done ([`LockedStreamEnd::note_done`]): the set's lock is
    /// not taken while the changed part is not done, as the stream cannot
    /// be reclaimed then. When both parts of a stream become done, by two
    /// changes that may run at once, whichever of the two takes the set's
    /// lock later finds both done: each part's mark is set before its
    /// changer takes the set's lock, and the set's lock orders the two.
    /// Once the driver panicked, nothing is reclaimed or published: that is
    /// looked at under the set's lock too, as the panic may be marked before
    /// it is taken.
    ///
    /// The parts come back here, to give their last events once the set's lock
    /// is let go ([`finish_reclaim`](Self::finish_reclaim)).
    pub(super) fn reclaim_if_done(
        &self,
        id: StreamId,
        gives_up: bool,
        publish: &mut H,
    ) -> Option<StreamParts<Lc, K, Rs, P>> {
        if self.panic_end().is_some() {
            return None;
        }
        let _hold = hold_publication(publish);
        // before the lock, which is let go before they are dropped
        let forgotten;
        let reclaimed;
        let mut set = lock(&self.set);
        if self.panic_end().is_some() {
            return None;
        }
        forgotten = gives_up.then(|| set.held_receivers.remove(&id));
        reclaimed = set.reclaim_if_done::<E>(id);
        set.sync_intents(publish);
        drop(set);
        drop(forgotten);
        reclaimed
    }

    /// Reclaim the stream `id` if it is done, `changed` being the part of it
    /// just changed, as a panic of the publisher or of the application's code
    /// unwinds: as [`reclaim_if_done`](Self::reclaim_if_done), but the
    /// publisher, which might panic again, is not called. A MAX_STREAMS made
    /// due here is published the next time the set's intents are brought to
    /// what is due.
    pub(super) fn reclaim_unpublished<X>(
        &self,
        changed: &LockedStreamEnd<X>,
        id: StreamId,
        gives_up: bool,
    ) {
        if !changed.is_done() || self.panic_end().is_some() {
            return;
        }
        let mut set = lock(&self.set);
        if self.panic_end().is_some() {
            return;
        }
        let forgotten = gives_up.then(|| set.held_receivers.remove(&id));
        let reclaimed = set.reclaim_if_done::<E>(id);
        drop(set);
        drop(forgotten);
        if E::ENABLED {
            self.finish_reclaim(id, reclaimed);
        }
    }

    // ---- the events of the streams ----

    /// The frame that created the stream `id` of the peer, if it `made` its
    /// parts, is taken: give their events, and then those of what it changed.
    pub(super) fn give_events_of_creating_frame(
        &self,
        id: StreamId,
        made: Option<&StreamParts<Lc, K, Rs, P>>,
    ) {
        let Some(made) = made else {
            return;
        };
        if std::thread::panicking() {
            return;
        }
        self.give_events_of_made(id, EventInitiator::Remote, made);
        if let Some(part) = &made.1 {
            self.give_receiver(id, part.lock());
        }
        if let Some(part) = &made.0 {
            self.give_sender(part.lock());
        }
    }

    /// Give the events of the parts `made` of `id`, just created `by` a side,
    /// under no lock of the set, in the order they were made. What changed a
    /// part since stays in it, for whoever changed it to give.
    pub(super) fn give_events_of_made(
        &self,
        id: StreamId,
        by: EventInitiator,
        made: &StreamParts<Lc, K, Rs, P>,
    ) {
        if !E::ENABLED || std::thread::panicking() {
            return;
        }
        let give_sending = || {
            if let Some(part) = &made.0 {
                let delivery = self.events.queue(id, part.lock().events_due(), 1);
                drop(delivery);
            }
        };
        if matches!(by, EventInitiator::Local) {
            give_sending();
        }
        if let Some(part) = &made.1 {
            let delivery = self.events.queue(id, part.lock().events_due(), 1);
            drop(delivery);
        }
        if matches!(by, EventInitiator::Remote) {
            give_sending();
        }
    }

    pub(super) fn give_sender(&self, end: MutexGuard<'_, SendingEnd<Lc, K, Rs, P>>) {
        let id = end.sender.stream_id();
        self.give_part(id, end.last_event_queued, end, |set| {
            set.undelivered_senders.remove(&id)
        });
    }

    pub(super) fn give_receiver(
        &self,
        id: StreamId,
        end: MutexGuard<'_, ReceivingEnd<Lc, K, Rs, P>>,
    ) {
        self.give_part(id, end.last_event_queued, end, |set| {
            set.undelivered_receivers.remove(&id)
        });
    }

    /// Giving drains the ready prefix even if a callback panics. Release
    /// just this part when that prefix included its last event.
    pub(super) fn give_part<X: PartState>(
        &self,
        id: StreamId,
        last_event_queued: bool,
        mut end: MutexGuard<'_, X>,
        release: impl FnOnce(&mut SetStateOf<Lc, K, Rs, P>) -> Option<Arc<LockedStreamEnd<X>>>,
    ) {
        if std::thread::panicking() {
            return;
        }
        let final_drain = last_event_queued.then(|| self.events.finish_part(end.events_due()));
        if end.events_due().position() == 0 {
            drop(end);
            drop(final_drain);
            return;
        }
        let mut giving = OnPanic::new(end, |mut end| {
            if !last_event_queued || end.events_due().position() != 0 {
                return;
            }
            drop(end);
            let _released = release(&mut lock(&self.set));
        });
        let delivery = self
            .events
            .queue(id, giving.held().events_due(), usize::MAX);
        drop(giving);
        drop(delivery);
        drop(final_drain);
    }

    /// Either the reclaimer or layer end may get here first. Queue each
    /// last state once, behind any events still held by a live exchange.
    pub(super) fn finish_reclaim(
        &self,
        id: StreamId,
        reclaimed: Option<StreamParts<Lc, K, Rs, P>>,
    ) {
        let Some((sending, receiving)) = reclaimed else {
            return;
        };
        if let Some(part) = sending {
            self.finish_sender(&part);
        }
        if let Some(part) = receiving {
            self.finish_receiver(id, &part);
        }
    }

    pub(super) fn finish_sender(&self, part: &SendingPart<Lc, K, Rs, P>) {
        let mut end = part.lock();
        if !end.last_event_queued {
            part_reclaimed(&self.events, &mut *end);
            end.last_event_queued = true;
        }
        self.give_sender(end);
    }

    pub(super) fn finish_receiver(&self, id: StreamId, part: &ReceivingPart<Lc, K, Rs, P>) {
        let mut end = part.lock();
        if !end.last_event_queued {
            part_reclaimed(&self.events, &mut *end);
            end.last_event_queued = true;
        }
        self.give_receiver(id, end);
    }

    /// Change what the set's lock holds with `change`, which is given
    /// `publish` too, and bring the connection's intents there to what is
    /// due then.
    pub(super) fn with_set<R>(
        &self,
        publish: &mut H,
        change: impl FnOnce(&mut SetStateOf<Lc, K, Rs, P>, &mut H) -> R,
    ) -> R {
        let _hold = hold_publication(publish);
        let mut set = lock(&self.set);
        let result = change(&mut set, publish);
        set.sync_intents(publish);
        result
    }

    /// Change what the receive flow controller's lock holds with `change`,
    /// which is given `publish` too, and bring the MAX_DATA intent to what
    /// is due then.
    pub(super) fn with_connection_receive<R>(
        &self,
        publish: &mut H,
        change: impl FnOnce(&mut ConnectionReceive<K, P>, &mut H) -> R,
    ) -> R {
        let _hold = hold_publication(publish);
        let mut connection = lock(&self.connection_receive);
        let result = change(&mut connection, publish);
        connection.sync_intents(publish);
        result
    }
}
