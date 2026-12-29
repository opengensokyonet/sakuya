use super::*;

impl<Lc, K, H, Rs: StreamResets, P, E> StreamSetShare<Lc, K, H, Rs, P, E> {
    /// The driver panicked: mark the end in what the set shares with its
    /// handles and wake who waits to open, accept, write or read; the
    /// wakers are taken out of the set's lock and each part's lock, one lock
    /// at a time. Outstanding FIN delivery records are released too.
    pub(super) fn driver_panicked(&self, end: LayerEnd<Lc>) {
        let shared = self;
        if shared.panic_end.set(end).is_err() {
            return;
        }
        let (waiting, senders, receivers, pending_senders, pending_receivers) = {
            let mut set = lock(&shared.set);
            (
                set.take_waiting(),
                set.senders.values().cloned().collect::<Vec<_>>(),
                set.receivers
                    .values()
                    .chain(set.held_receivers.values())
                    .cloned()
                    .collect::<Vec<_>>(),
                core::mem::take(&mut set.undelivered_senders),
                core::mem::take(&mut set.undelivered_receivers),
            )
        };
        drop((pending_senders, pending_receivers));
        wake_waiting(&self.writers, waiting);
        for sender in senders {
            let mut wakes = WriterWakes::default();
            sender.lock().driver_panicked(&mut wakes);
            wakes.settle(
                &shared.send_buffer_budget,
                &shared.connection_send,
                &shared.writers,
            );
        }
        for receiver in receivers {
            let readers = receiver.lock().take_every_waiter();
            readers.notify(&self.writers);
        }
        shared.send_buffer_budget.wake_all();
    }
}

impl<Lc, K, H, Rs: StreamResets, P, E> StreamSetShare<Lc, K, H, Rs, P, E> {
    // Read under the direction lock, including for already reclaimed halves.
    pub(super) fn layer_end(&self) -> Option<&LayerEnd<Lc>> {
        self.panic_end().or_else(|| self.normal_end.get())
    }

    /// How the layer ended, if the driver panicked.
    pub(super) fn panic_end(&self) -> Option<&LayerEnd<Lc>> {
        self.panic_end.get()
    }

    /// What the peer allows the resets of the set, under the set's lock,
    /// which is let go before it is used: what its parameters of this
    /// handshake allow once they are known, before that what the set was
    /// made on allows, or the layer's end once the layer ended.
    pub(super) fn peer_reset_support_or_ended(
        &self,
    ) -> Result<Rs::PeerSupport, LayerEndedError<Lc>> {
        let set = lock(&self.set);
        if let Some(end) = &set.end {
            return Err(LayerEndedError::new(end.clone()));
        }
        Ok(set.peer_reset_support)
    }
}

/// Under the set's lock.
impl<Lc, K, Rs: StreamResets, P> SetStateOf<Lc, K, Rs, P> {
    /// The parts of the stream `id` that are in the tables.
    pub(super) fn parts_of(&self, id: StreamId) -> StreamParts<Lc, K, Rs, P> {
        (
            self.senders.get(&id).cloned(),
            self.receivers.get(&id).cloned(),
        )
    }

    /// Reclaim the stream `id` if each part it has is done: its parts
    /// leave the tables and the ledger records the reclaim, which lets the
    /// peer open one more stream of the type when the stream is the peer's;
    /// a part held through the shared connection goes into the table of the
    /// held parts. Whether a part is done is read from the mark beside its lock
    /// ([`LockedStreamEnd::is_done`]), without taking the lock. Nothing is
    /// reclaimed once the layer ended, nor a stream reclaimed already.
    /// The parts taken out of the tables, if it was reclaimed now.
    pub(super) fn reclaim_if_done<E: SharedEvents>(
        &mut self,
        id: StreamId,
    ) -> Option<StreamParts<Lc, K, Rs, P>> {
        if self.end.is_some() {
            return None;
        }
        let sending = self.senders.get(&id);
        let receiving = self.receivers.get(&id);
        // invariant: a stream gets every part it has when it is created, and
        // the parts leave the tables together
        debug_assert!(
            id.directionality() == Directionality::Unidirectional
                || sending.is_some() == receiving.is_some(),
            "a bidirectional stream {id} has one part in the tables"
        );
        if sending.is_none() && receiving.is_none() {
            // reclaimed already, by whoever saw both parts done first
            return None;
        }
        if !sending.is_none_or(|part| part.is_done())
            || !receiving.is_none_or(|part| part.is_done())
        {
            return None;
        }
        let parts = (self.senders.remove(&id), self.receivers.remove(&id));
        // Publication can panic before the caller queues either event.
        if let Some(part) = &parts.0 {
            if part.is_held() {
                self.held_senders.insert(id, Arc::clone(part));
            }
            if E::ENABLED {
                self.undelivered_senders.insert(id, Arc::clone(part));
            }
        }
        if let Some(part) = &parts.1 {
            if part.is_held() {
                self.held_receivers.insert(id, Arc::clone(part));
            }
            if E::ENABLED {
                self.undelivered_receivers.insert(id, Arc::clone(part));
            }
        }
        let reclaimed = self.ledger.reclaim(id);
        // invariant: a stream in the tables was opened and created, and is
        // reclaimed only here, when it leaves them
        debug_assert!(
            reclaimed.is_ok(),
            "stream {id} is reclaimed once: {reclaimed:?}"
        );
        Some(parts)
    }
}
impl<Lc, K, H, Rs: StreamResets, P, E> StreamSetShare<Lc, K, H, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes,
    E: SharedEvents,
{
    /// Make the parts of `id`, a stream the peer opened, as a frame just
    /// created it or as it is accepted before any frame named it. A
    /// bidirectional stream gets both parts, a unidirectional one its
    /// receiving part. Each part made is an event of the peer's, for the
    /// caller to give once it let the set's lock go
    /// ([`give_events_of_made`](Self::give_events_of_made)).
    pub(super) fn create_peer_stream(&self, set: &mut SetStateOf<Lc, K, Rs, P>, id: StreamId) {
        let mut receiving = new_receiving_end(&self.facts, id, self.config.receive_abandon_code);
        part_made(&self.events, &mut receiving, EventInitiator::Remote);
        set.receivers
            .insert(id, Arc::new(LockedStreamEnd::new(receiving)));
        if id.directionality() == Directionality::Bidirectional {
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
            part_made(&self.events, &mut sending, EventInitiator::Remote);
            set.senders
                .insert(id, Arc::new(LockedStreamEnd::new(sending)));
        }
    }

    /// The receiving part of `id` for a frame of `frame_type`, once the
    /// frame passed the checks of the streams' identity: made if the frame
    /// creates the stream; `None` when the frame is to be ignored, as the
    /// stream was reclaimed or the layer ended.
    #[allow(clippy::type_complexity)] // a part of four type parameters
    pub(super) fn receiving_part(
        &self,
        id: StreamId,
        frame_type: ReceivingPartFrameType,
    ) -> Result<Option<FrameReceivingPart<Lc, K, Rs, P>>, StreamSetFrameErrorOf<Rs>> {
        // before the lock, which a panic then lets go before they are woken
        let mut accepting = OnPanic::new(Vec::new(), |tasks| wake_waiting(&self.writers, tasks));
        let mut set = lock(&self.set);
        if set.end.is_some() {
            return Ok(None);
        }
        let (stream, waiting) = set
            .identify(id, |ledger| ledger.on_receiving_part_frame(id, frame_type))
            .context(ReceivingPartFrameSnafu)?;
        *accepting.held() = waiting;
        let created = matches!(stream, IdentifiedStream::Created);
        match stream {
            IdentifiedStream::Created => self.create_peer_stream(&mut set, id),
            IdentifiedStream::Existing => {}
            IdentifiedStream::Reclaimed => return Ok(None),
        }
        let part = set.receivers.get(&id).cloned();
        let made = (E::ENABLED && created).then(|| set.parts_of(id));
        drop(set);
        wake_waiting(&self.writers, accepting.disarm());
        // invariant: a stream gets its parts when it is created or accepted,
        // and leaves the tables only when it is reclaimed
        debug_assert!(part.is_some(), "stream {id} has no receiving part");
        Ok(part.map(|part| FramePart { part, made }))
    }

    /// The sending part of `id` for a frame of `frame_type`, as
    /// [`receiving_part`](Self::receiving_part) finds the receiving part.
    #[allow(clippy::type_complexity)] // a part of four type parameters
    pub(super) fn sending_part(
        &self,
        id: StreamId,
        frame_type: SendingPartFrameType,
    ) -> Result<Option<FrameSendingPart<Lc, K, Rs, P>>, StreamSetFrameErrorOf<Rs>> {
        // before the lock, which a panic then lets go before they are woken
        let mut accepting = OnPanic::new(Vec::new(), |tasks| wake_waiting(&self.writers, tasks));
        let mut set = lock(&self.set);
        if set.end.is_some() {
            return Ok(None);
        }
        let (stream, waiting) = set
            .identify(id, |ledger| ledger.on_sending_part_frame(id, frame_type))
            .context(SendingPartFrameSnafu)?;
        *accepting.held() = waiting;
        let created = matches!(stream, IdentifiedStream::Created);
        match stream {
            // a bidirectional stream of the peer, opened by a frame for its
            // sending part (RFC 9000 §3.2, §19.5, §19.10)
            IdentifiedStream::Created => self.create_peer_stream(&mut set, id),
            IdentifiedStream::Existing => {}
            IdentifiedStream::Reclaimed => return Ok(None),
        }
        let part = set.senders.get(&id).cloned();
        let made = (E::ENABLED && created).then(|| set.parts_of(id));
        drop(set);
        wake_waiting(&self.writers, accepting.disarm());
        // invariant: as for the receiving part
        debug_assert!(part.is_some(), "stream {id} has no sending part");
        Ok(part.map(|part| FramePart { part, made }))
    }

    /// The sending part of `id` that a frame source writes or takes back
    /// the frames of: `None` once it left the table.
    pub(super) fn sender_of(&self, id: StreamId) -> Option<SendingPart<Lc, K, Rs, P>> {
        lock(&self.set).senders.get(&id).cloned()
    }

    /// The receiving part of `id`, as [`sender_of`](Self::sender_of).
    pub(super) fn receiver_of(&self, id: StreamId) -> Option<ReceivingPart<Lc, K, Rs, P>> {
        lock(&self.set).receivers.get(&id).cloned()
    }

    /// The sending part of `id` for its holder through the shared
    /// connection: in its table, or in the table of the held parts once it
    /// was reclaimed; with `forget`, it leaves the latter.
    pub(in crate::v1::streams) fn held_sender_of(
        &self,
        id: StreamId,
        forget: bool,
    ) -> Option<SendingPart<Lc, K, Rs, P>> {
        let mut set = lock(&self.set);
        if let Some(part) = set.senders.get(&id) {
            return Some(Arc::clone(part));
        }
        if forget {
            set.held_senders.remove(&id)
        } else {
            set.held_senders.get(&id).cloned()
        }
    }

    /// The receiving part of `id` for its holder, as
    /// [`held_sender_of`](Self::held_sender_of).
    pub(in crate::v1::streams) fn held_receiver_of(
        &self,
        id: StreamId,
        forget: bool,
    ) -> Option<ReceivingPart<Lc, K, Rs, P>> {
        let mut set = lock(&self.set);
        if let Some(part) = set.receivers.get(&id) {
            return Some(Arc::clone(part));
        }
        if forget {
            set.held_receivers.remove(&id)
        } else {
            set.held_receivers.get(&id).cloned()
        }
    }

    /// The sending part of `id` for an operation of its holder through the
    /// shared connection ([`held_sender_of`](Self::held_sender_of)), while
    /// it is held: `None` once the holder gave it back.
    pub(super) fn held_sending(&self, id: StreamId) -> Option<SendingPart<Lc, K, Rs, P>> {
        self.held_sender_of(id, false).filter(|part| part.is_held())
    }

    /// The receiving part of `id` for an operation of its holder, as
    /// [`held_sending`](Self::held_sending).
    pub(super) fn held_receiving(&self, id: StreamId) -> Option<ReceivingPart<Lc, K, Rs, P>> {
        self.held_receiver_of(id, false)
            .filter(|part| part.is_held())
    }
}
