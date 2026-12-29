use super::*;

impl<Lc, K, Rs: StreamResets, P, E> OwnedStreamSet<Lc, K, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    /// Whether a frame of `frame_type` for the receiving part of `id`, which
    /// passed the checks of the streams' identity, reaches its part: made
    /// if the frame creates the stream; `None` when the frame is to be ignored,
    /// as the stream was reclaimed or the layer ended. The events of the parts
    /// made come back, to give once the frame is taken, before those of what
    /// it changes.
    pub(super) fn identify_receiving(
        &mut self,
        id: StreamId,
        frame_type: ReceivingPartFrameType,
    ) -> Result<Option<EventsDue>, StreamSetFrameErrorOf<Rs>> {
        if self.set.end.is_some() {
            return Ok(None);
        }
        let (stream, accepting) = self
            .set
            .identify(id, |ledger| ledger.on_receiving_part_frame(id, frame_type))
            .context(ReceivingPartFrameSnafu)?;
        // making the parts may panic
        let queue = self.writers.clone();
        let accepting = OnPanic::new(accepting, |tasks| wake_waiting(&queue, tasks));
        let created = matches!(stream, IdentifiedStream::Created);
        match stream {
            IdentifiedStream::Created => self.create_peer_stream(id),
            IdentifiedStream::Existing => {}
            IdentifiedStream::Reclaimed => return Ok(None),
        }
        wake_waiting(&self.writers, accepting.disarm());
        let made = if created {
            self.events_of_made(id, EventInitiator::Remote)
        } else {
            EventsDue::new()
        };
        // invariant: a stream gets its parts when it is created or accepted,
        // and leaves the tables only when it is reclaimed
        debug_assert!(
            self.set.receivers.contains_key(&id),
            "stream {id} has no receiving part"
        );
        Ok(Some(made))
    }

    /// Whether a frame of `frame_type` for the sending part of `id` reaches
    /// its part, as [`identify_receiving`](Self::identify_receiving) for the
    /// receiving part.
    pub(super) fn identify_sending(
        &mut self,
        id: StreamId,
        frame_type: SendingPartFrameType,
    ) -> Result<Option<EventsDue>, StreamSetFrameErrorOf<Rs>> {
        if self.set.end.is_some() {
            return Ok(None);
        }
        let (stream, accepting) = self
            .set
            .identify(id, |ledger| ledger.on_sending_part_frame(id, frame_type))
            .context(SendingPartFrameSnafu)?;
        // making the parts may panic
        let queue = self.writers.clone();
        let accepting = OnPanic::new(accepting, |tasks| wake_waiting(&queue, tasks));
        let created = matches!(stream, IdentifiedStream::Created);
        match stream {
            // a bidirectional stream of the peer, opened by a frame for its
            // sending part (RFC 9000 §3.2, §19.5, §19.10)
            IdentifiedStream::Created => self.create_peer_stream(id),
            IdentifiedStream::Existing => {}
            IdentifiedStream::Reclaimed => return Ok(None),
        }
        wake_waiting(&self.writers, accepting.disarm());
        let made = if created {
            self.events_of_made(id, EventInitiator::Remote)
        } else {
            EventsDue::new()
        };
        // invariant: as for the receiving part
        debug_assert!(
            self.set.senders.contains_key(&id),
            "stream {id} has no sending part"
        );
        Ok(Some(made))
    }

    /// Take a frame of the peer for the receiving part of `id`, which
    /// reached it ([`identify_receiving`](Self::identify_receiving)), with
    /// `take`, given the part and the receive flow controller; then bring
    /// the MAX_DATA intent, as what the part released with the frame may
    /// make one due, and the part's intents to what is due, reclaim the
    /// stream if it is done, wake its readers, and then give the events, those
    /// of the parts the frame `made` first, the change of its state as the
    /// peer's. A frame the part refuses changes nothing more.
    pub(super) fn take_receiving_frame<H>(
        &mut self,
        id: StreamId,
        mut made: EventsDue,
        publish: &mut H,
        take: impl FnOnce(
            &mut ReceivingEnd<Lc, K, Rs, P>,
            &mut ConnectionReceiveFlowController,
        ) -> Result<(), StreamSetFrameErrorOf<Rs>>,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let Self {
            set,
            connection_receive,
            events,
            panic_end,
            ..
        } = self;
        let Some(part) = set.receivers.get_mut(&id) else {
            return Ok(());
        };
        let end = &mut part.end;
        let before = state_before(events, end);
        let mut readers = OnPanic::new(ReaderWakes::default(), |taken: ReaderWakes| {
            taken.notify(&self.writers)
        });
        let taken = end.changing(readers.held(), |end, readers| {
            take(end, &mut connection_receive.flow)?;
            *readers = end.take_readers();
            Ok(())
        });
        if let Err(refused) = taken {
            events.give(id, &mut made);
            return Err(refused);
        }
        state_after(events, before, end, EventInitiator::Remote);
        // what the frame released may make a MAX_DATA due
        connection_receive.sync_intents(publish);
        end.sync_intents(id, publish);
        let mut due = made.followed_by(end.events_due());
        Self::reclaim_if_done(set, events, &mut due, panic_end.is_some(), id, publish);
        readers.disarm().notify(&self.writers);
        events.give(id, &mut due);
        Ok(())
    }

    // ---- the driver's side ----

    pub(super) fn on_stream_frame_through<H>(
        &mut self,
        publish: &mut H,
        level: EncryptionLevel,
        frame: StreamFrame<&[u8]>,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let id = frame.stream_id().get();
        let Some(made) = self.identify_receiving(id, ReceivingPartFrameType::Stream)? else {
            return Ok(());
        };
        self.take_receiving_frame(id, made, publish, |end, flow| {
            end.receiver
                .on_stream_frame(frame, flow)
                .context(StreamSnafu)?;
            if level == EncryptionLevel::ZeroRtt {
                end.receiver.mark_received_zero_rtt();
            }
            Ok(())
        })
    }

    pub(super) fn on_reset_stream_through<H>(
        &mut self,
        publish: &mut H,
        frame: ResetStreamFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let id = frame.stream_id().get();
        let Some(made) = self.identify_receiving(id, ReceivingPartFrameType::ResetStream)? else {
            return Ok(());
        };
        self.take_receiving_frame(id, made, publish, |end, flow| {
            Rs::on_reset_stream(&mut end.receiver, frame, flow).context(ResetStreamSnafu)
        })
    }

    pub(super) fn on_stop_sending_through<H>(
        &mut self,
        publish: &mut H,
        frame: StopSendingFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let id = frame.stream_id().get();
        if let Some(mut made) = self.identify_sending(id, SendingPartFrameType::StopSending)? {
            self.change_sending(
                id,
                Find::Table,
                publish,
                EventInitiator::Remote,
                |end, _, _, _, wakes| {
                    end.with_possible_reset(|sender| {
                        sender.on_stop_sending(frame.application_error_code().get());
                    });
                    end.wake_writers(wakes);
                },
            );
            // the change has none: the part's state follows what is sent
            self.events.give(id, &mut made);
        }
        Ok(())
    }

    /// A larger limit clears the DATA_BLOCKED signal of a lower one.
    pub(super) fn on_max_data_through<H>(&mut self, publish: &mut H, frame: MaxDataFrame)
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.connection_send.on_max_data(frame.maximum_data().get());
        let limit = self.connection_send.limit();
        self.set
            .connection
            .data_blocked_signal
            .on_limit_raised(limit);
        self.set.sync_intents(publish);
    }

    pub(super) fn on_max_stream_data_through<H>(
        &mut self,
        publish: &mut H,
        frame: MaxStreamDataFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let id = frame.stream_id().get();
        if let Some(mut made) = self.identify_sending(id, SendingPartFrameType::MaxStreamData)? {
            self.change_sending(
                id,
                Find::Table,
                publish,
                EventInitiator::Remote,
                |end, _, _, _, wakes| {
                    end.raise_stream_limit(frame.maximum_stream_data().get(), wakes);
                },
            );
            // the change has none, as for STOP_SENDING
            self.events.give(id, &mut made);
        }
        Ok(())
    }

    pub(super) fn on_max_streams_through<H>(&mut self, publish: &mut H, frame: MaxStreamsFrame)
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let waiting = OnPanic::new(self.set.on_max_streams(&frame), |tasks| {
            wake_waiting(&self.writers, tasks)
        });
        self.set.sync_intents(publish);
        wake_waiting(&self.writers, waiting.disarm());
    }

    pub(super) fn on_stream_data_blocked_through<H>(
        &mut self,
        publish: &mut H,
        frame: StreamDataBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let id = frame.stream_id().get();
        if let Some(mut made) =
            self.identify_receiving(id, ReceivingPartFrameType::StreamDataBlocked)?
        {
            self.change_receiving(
                id,
                Find::Table,
                false,
                publish,
                EventInitiator::Remote,
                |end, _, _, _| {
                    end.receiver
                        .on_stream_data_blocked(frame.maximum_stream_data().get());
                },
            );
            // the change has none: it leaves the part's state as it was
            self.events.give(id, &mut made);
        }
        Ok(())
    }

    pub(super) fn peer_transport_parameters_known_through<H>(
        &mut self,
        publish: &mut H,
        granted: FlowControlParameters,
        reset_support: Rs::PeerSupport,
    ) where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        if self.set.end.is_some() {
            return;
        }
        let waiting = self.set.peer_parameters_known(&granted, reset_support);
        let queue = self.writers.clone();
        let waiting = OnPanic::new(waiting, |tasks| wake_waiting(&queue, tasks));
        self.on_max_data_through(publish, max_data_frame(granted.initial_max_data.get()));
        let senders: Vec<StreamId> = self.set.senders.keys().copied().collect();
        for id in senders {
            let limit = self.facts.send_limit(&granted, id);
            self.change_sending(
                id,
                Find::Table,
                publish,
                EventInitiator::Remote,
                |end, _, _, _, wakes| {
                    Rs::set_peer_support(
                        &mut end.sender.composition_mut().termination,
                        reset_support,
                    );
                    end.raise_stream_limit(limit, wakes);
                },
            );
        }
        wake_waiting(&self.writers, waiting.disarm());
    }

    pub(super) fn layer_ended_now<H>(&mut self, publish: &mut H, end: LayerEnd<Lc>)
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let Some(waiting) = self.set.layer_ended(end.clone(), publish) else {
            return;
        };
        // Who waits is collected here while the publisher is still called.
        let queue = self.writers.clone();
        let waiting = OnPanic::new(waiting, |tasks| wake_waiting(&queue, tasks));
        let Self {
            set,
            connection_receive,
            send_buffer_budget,
            connection_send,
            ..
        } = self;
        connection_receive.layer_ended(publish);
        let mut wakes = OnPanic::new(WriterWakes::default(), |mut wakes: WriterWakes| {
            wakes.settle(send_buffer_budget, connection_send, &self.writers);
        });
        for part in set.senders.values_mut() {
            part.end.layer_ended(end.clone(), publish, wakes.held());
        }
        let mut readers = OnPanic::new(ReaderWakes::default(), |taken: ReaderWakes| {
            taken.notify(&self.writers)
        });
        for part in set
            .receivers
            .values_mut()
            .chain(set.held_receivers.values_mut())
        {
            readers
                .held()
                .extend(part.end.layer_ended(end.clone(), publish));
        }
        wakes
            .disarm()
            .settle(send_buffer_budget, connection_send, &self.writers);
        readers.disarm().notify(&self.writers);
        send_buffer_budget.wake_all();
        wake_waiting(&self.writers, waiting.disarm());

        // A writer can still be filling a replacement loan. Even a stream
        // already reclaimed can have its last changes behind the old loan.
        if E::ENABLED {
            for (&id, part) in set.senders.iter_mut().chain(&mut set.held_senders) {
                self.events.give_at_layer_end(id, part.end.events_due());
            }
            // One queue spans both directions, even after all parts were reclaimed.
            drop(self.events.required_drain());
        }
    }

    pub(super) fn driver_panicked_now(&mut self, end: LayerEnd<Lc>) {
        if self.panic_end.is_some() {
            return;
        }
        self.panic_end = Some(end);
        let waiting = self.set.take_waiting();
        let mut wakes = WriterWakes::default();
        for part in self.set.senders.values_mut() {
            part.end.driver_panicked(&mut wakes);
        }
        let mut readers = ReaderWakes::default();
        for part in self
            .set
            .receivers
            .values_mut()
            .chain(self.set.held_receivers.values_mut())
        {
            readers.extend(part.end.take_every_waiter());
        }
        wake_waiting(&self.writers, waiting);
        wakes.settle(
            &self.send_buffer_budget,
            &self.connection_send,
            &self.writers,
        );
        readers.notify(&self.writers);
        self.send_buffer_budget.wake_all();
    }
}
