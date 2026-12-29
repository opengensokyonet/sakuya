use super::*;

/// `P` is a send parameter the default send buffer orders data by. The
/// peer's frames and the acknowledgments of what this side sent are the
/// peer's actions on a part; what this side writes, the losses it declares
/// and the ends of the strategy's intents are this side's.
///
/// Everything it publishes goes through its intake, `H`; the strategy's
/// publisher it is lent stays as it is.
impl<Lc, K, H, I, Rs: StreamResets, P, E> StreamSet<Lc, I, Rs>
    for LockedStreamSet<Lc, K, H, Rs, P, E>
where
    I: HostSendStrategyTypes,
    K: IntentTicketWithdraw,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents + 'static,
    OffsetMapStreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>:
        StreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>,
{
    type Config = LockedStreamSetConfig;
    type SendParameters = P;
    type Events = E;
    type Intake = H;

    fn new(
        facts: StreamSetFacts<Rs::PeerSupport>,
        config: LockedStreamSetConfig,
        events: E,
        intake: H,
    ) -> Self {
        let set = SetState::new(&facts);
        Self {
            shared: Arc::new(StreamSetShare {
                panic_end: OnceLock::new(),
                normal_end: OnceLock::new(),
                reset_support: Mutex::new(facts.peer_reset_support),
                reset_revision: AtomicUsize::new(0),
                set: Mutex::new(set),
                connection_receive: Mutex::new(ConnectionReceive {
                    flow: ConnectionReceiveFlowController::new(
                        facts.granted_to_peer.initial_max_data.get(),
                    ),
                    max_data: None,
                    max_data_lost: false,
                    ended: false,
                }),
                peer_blocked: AtomicBool::new(false),
                connection_send: Arc::new(
                    AtomicConnectionSendFlowController::with_deferred_release_wakes(
                        facts.granted_by_peer.initial_max_data.get(),
                    ),
                ),
                send_buffer_budget: config.send_buffer_limit.budget(),
                writers: Default::default(),
                facts,
                config,
                events: StreamEvents::new(events),
                intake: intake.clone(),
            }),
            intake,
        }
    }

    /// A STREAM frame in a 0-RTT packet marks its stream
    /// ([`StreamReceiver::received_zero_rtt`](sakuya_stream_sets::receive::StreamReceiver::received_zero_rtt))
    /// once the stream took it.
    fn on_stream_frame<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        level: EncryptionLevel,
        frame: StreamFrame<&[u8]>,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let id = frame.stream_id().get();
        let Some(found) = self
            .shared
            .receiving_part(id, ReceivingPartFrameType::Stream)?
        else {
            return Ok(());
        };
        self.shared
            .take_receiving_frame(&found, id, publish, |end, flow| {
                end.receiver
                    .on_stream_frame(frame, flow)
                    .context(StreamSnafu)?;
                if level == EncryptionLevel::ZeroRtt {
                    end.receiver.mark_received_zero_rtt();
                }
                Ok(())
            })
    }

    fn on_reset_stream<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: ResetStreamFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let id = frame.stream_id().get();
        let Some(found) = self
            .shared
            .receiving_part(id, ReceivingPartFrameType::ResetStream)?
        else {
            return Ok(());
        };
        self.shared
            .take_receiving_frame(&found, id, publish, |end, flow| {
                Rs::on_reset_stream(&mut end.receiver, frame, flow).context(ResetStreamSnafu)
            })
    }

    fn on_reset_frame<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: Rs::ResetFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let id = Rs::reset_frame_stream_id(&frame);
        let Some(found) = self
            .shared
            .receiving_part(id, Rs::reset_frame_type(&frame))?
        else {
            return Ok(());
        };
        self.shared
            .take_receiving_frame(&found, id, publish, |end, flow| {
                Rs::on_reset_frame(&mut end.receiver, frame, flow).context(ResetStreamSnafu)
            })
    }

    fn on_stop_sending<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: StopSendingFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let id = frame.stream_id().get();
        if let Some(found) = self
            .shared
            .sending_part(id, SendingPartFrameType::StopSending)?
        {
            self.shared
                .take_sending_frame(&found, id, publish, |end, wakes| {
                    end.with_possible_reset(|sender| {
                        sender.on_stop_sending(frame.application_error_code().get());
                    });
                    end.wake_writers(wakes);
                });
        }
        Ok(())
    }

    /// A larger limit clears the DATA_BLOCKED signal of a lower one.
    fn on_max_data<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: MaxDataFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        self.shared
            .connection_send
            .on_max_data(frame.maximum_data().get());
        let limit = self.shared.connection_send.limit();
        self.shared.with_set(publish, |set, _| {
            set.connection.data_blocked_signal.on_limit_raised(limit);
        });
        Ok(())
    }

    fn on_max_stream_data<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: MaxStreamDataFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let id = frame.stream_id().get();
        if let Some(found) = self
            .shared
            .sending_part(id, SendingPartFrameType::MaxStreamData)?
        {
            self.shared
                .take_sending_frame(&found, id, publish, |end, wakes| {
                    end.raise_stream_limit(frame.maximum_stream_data().get(), wakes);
                });
        }
        Ok(())
    }

    /// A limit that does not grow is ignored (RFC 9000 §19.11). Those who
    /// wait to open are woken once the set's lock is let go.
    fn on_max_streams<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: MaxStreamsFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let mut waiting = OnPanic::new(super::super::credit::Waiting::default(), |tasks| {
            wake_waiting(&self.shared.writers, tasks)
        });
        self.shared.with_set(publish, |set, _| {
            *waiting.held() = set.on_max_streams(&frame);
        });
        wake_waiting(&self.shared.writers, waiting.disarm());
        Ok(())
    }

    /// Blocked at the limit in effect, the peer is given what was released
    /// since, or what is released next, without waiting for half a window.
    fn on_data_blocked<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: DataBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let shared = &*self.shared;
        shared.with_connection_receive(&mut self.intake, |connection, _| {
            connection.on_data_blocked(&frame);
            if frame.maximum_data().get() == connection.flow.limit() {
                shared.peer_blocked.store(true, Ordering::Relaxed);
            }
        });
        Ok(())
    }

    fn on_stream_data_blocked<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        frame: StreamDataBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        let publish = &mut self.intake;
        let id = frame.stream_id().get();
        if let Some(FramePart { part, made }) = self
            .shared
            .receiving_part(id, ReceivingPartFrameType::StreamDataBlocked)?
        {
            // it changes no state: the one event the part may have is that it
            // was made
            self.shared
                .change_receiver(&part, id, publish, EventInitiator::Remote, |end, _| {
                    end.receiver
                        .on_stream_data_blocked(frame.maximum_stream_data().get());
                });
            self.shared.give_events_of_creating_frame(id, made.as_ref());
        }
        Ok(())
    }

    /// The default policies send nothing for it; it changes nothing. A
    /// limit beyond 2^60 is refused when the frame is read (RFC 9000
    /// §19.14).
    fn on_streams_blocked<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        _: StreamsBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>> {
        Ok(())
    }

    /// The end is marked in what the set shares with its handles, and who
    /// waits is woken; nothing else changes.
    fn driver_panicked(&mut self, end: LayerEnd<Lc>) {
        self.shared.driver_panicked(end);
    }

    fn update_congestion_window(&mut self, window: usize) {
        let shared = &self.shared;
        shared
            .config
            .send_buffer_limit
            .follow_congestion_window(&shared.send_buffer_budget, window);
    }

    /// Under the set's lock, then each part's; the limits grow as
    /// MAX_DATA, MAX_STREAM_DATA and MAX_STREAMS make them.
    fn peer_transport_parameters_known<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        granted_by_peer: FlowControlParameters,
        peer_reset_support: Rs::PeerSupport,
    ) {
        let publish = &mut self.intake;
        let shared = &self.shared;
        // Credit is observable as soon as the atomic limit changes. A
        // woken writer can abandon its stream before this call returns.
        {
            // New streams copy the support and revision under this same lock.
            let mut set = lock(&shared.set);
            if set.end.is_some() {
                return;
            }
            let mut current = lock(&shared.reset_support);
            let next = shared
                .reset_revision
                .load(Ordering::Relaxed)
                .checked_add(1)
                .expect("peer parameter revision exhausted");
            set.peer_reset_support = peer_reset_support;
            *current = peer_reset_support;
            shared.reset_revision.store(next, Ordering::Release);
        }
        // before the set's lock is taken: a larger limit wakes the writes
        // that wait for credit
        shared
            .connection_send
            .on_max_data(granted_by_peer.initial_max_data.get());
        let limit = shared.connection_send.limit();
        let mut waiting = OnPanic::new(super::super::credit::Waiting::default(), |tasks| {
            wake_waiting(&self.shared.writers, tasks)
        });
        let senders = shared.with_set(publish, |set, _| {
            if set.end.is_some() {
                return Vec::new();
            }
            *waiting.held() = set.peer_parameters_known(&granted_by_peer, peer_reset_support);
            set.connection.data_blocked_signal.on_limit_raised(limit);
            set.senders
                .iter()
                .map(|(id, part)| (*id, Arc::clone(part)))
                .collect::<Vec<_>>()
        });
        wake_waiting(&self.shared.writers, waiting.disarm());
        for (id, part) in senders {
            let limit = shared.facts.send_limit(&granted_by_peer, id);
            shared.change_sender(
                &part,
                id,
                publish,
                EventInitiator::Remote,
                |end, _, _, wakes| {
                    end.raise_stream_limit(limit, wakes);
                },
            );
        }
    }

    /// The end is kept first, under the set's lock; each part hears of it
    /// afterwards, under its own lock. Only the first end is kept. The
    /// intents are withdrawn through the set's intake: nothing of the layer
    /// is sent any more.
    fn layer_ended<Ij, Kp>(&mut self, _: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>) {
        let publish = &mut self.intake;
        let _hold = hold_publication(publish);
        let (waiting, mut senders, receivers, pending_senders, pending_receivers) = {
            let mut set = lock(&self.shared.set);
            if self.shared.normal_end.set(end.clone()).is_err() {
                return;
            }
            let Some(waiting) = set.layer_ended(end.clone(), publish) else {
                return;
            };
            (
                waiting,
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
        wake_waiting(&self.shared.writers, waiting);
        lock(&self.shared.connection_receive).layer_ended(publish);
        // An active part whose writer is gone can have earlier events
        // to give, but it has not been reclaimed.
        let mut drains = Vec::new();
        senders.retain(|sender| {
            let mut wakes = WriterWakes::default();
            let give = {
                let mut part = sender.lock();
                part.layer_ended(end.clone(), publish, &mut wakes);
                if E::ENABLED {
                    drains.extend(self.shared.events.finish_part(part.events_due()));
                }
                E::ENABLED && part.writer_gone && part.events_due().position() != 0
            };
            wakes.settle(
                &self.shared.send_buffer_budget,
                &self.shared.connection_send,
                &self.shared.writers,
            );
            give
        });
        for receiver in receivers {
            let readers = {
                let mut part = receiver.lock();
                let readers = part.layer_ended(end.clone(), publish);
                if E::ENABLED {
                    drains.extend(self.shared.events.finish_part(part.events_due()));
                }
                readers
            };
            readers.notify(&self.shared.writers);
        }
        self.shared.send_buffer_budget.wake_all();
        for sender in senders {
            self.shared.give_sender(sender.lock());
        }
        for part in pending_senders.into_values() {
            self.shared.finish_sender(&part);
        }
        for (id, part) in pending_receivers {
            self.shared.finish_receiver(id, &part);
        }
        drop(drains);
    }

    fn supply_stream<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        urgency: Urgency,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        let Some(part) = self.shared.sender_of(stream_id) else {
            return Supplied::Open(packet);
        };
        self.shared.change_sender(
            &part,
            stream_id,
            publish,
            EventInitiator::Local,
            |end, _, _, _| end.write_stream(urgency, packet),
        )
    }

    fn supply_reset_stream<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<ResetStreamSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        let Some(part) = self.shared.sender_of(stream_id) else {
            return Supplied::Open(packet);
        };
        self.shared.change_sender(
            &part,
            stream_id,
            publish,
            EventInitiator::Local,
            |end, publish, _, _| end.write_reset_stream(publish, packet),
        )
    }

    fn supply_stop_sending<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StopSendingSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        let Some(part) = self.shared.receiver_of(stream_id) else {
            return Supplied::Open(packet);
        };
        self.shared.change_receiver(
            &part,
            stream_id,
            publish,
            EventInitiator::Local,
            |end, publish| end.write_stop_sending(publish, stream_id, packet),
        )
    }

    fn supply_max_data<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxDataSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        let shared = &*self.shared;
        shared.with_connection_receive(publish, |connection, publish| {
            let before = connection.flow.limit();
            let supplied = connection.write_max_data(publish, packet);
            if connection.flow.limit() > before {
                shared.peer_blocked.store(false, Ordering::Relaxed);
            }
            supplied
        })
    }

    fn supply_max_stream_data<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamDataSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        let Some(part) = self.shared.receiver_of(stream_id) else {
            return Supplied::Open(packet);
        };
        self.shared.change_receiver(
            &part,
            stream_id,
            publish,
            EventInitiator::Local,
            |end, publish| end.write_max_stream_data(publish, stream_id, packet),
        )
    }

    fn supply_max_streams<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        directionality: Directionality,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamsSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        self.shared.with_set(publish, |set, publish| {
            set.write_max_streams(publish, directionality, packet)
        })
    }

    fn supply_data_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DataBlockedSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        self.shared.with_set(publish, |set, publish| {
            set.write_data_blocked(publish, packet)
        })
    }

    fn supply_stream_data_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamDataBlockedSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        let Some(part) = self.shared.sender_of(stream_id) else {
            return Supplied::Open(packet);
        };
        self.shared.change_sender(
            &part,
            stream_id,
            publish,
            EventInitiator::Local,
            |end, publish, _, _| end.write_stream_data_blocked(publish, packet),
        )
    }

    fn supply_streams_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        directionality: Directionality,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamsBlockedSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut self.intake;
        self.shared.with_set(publish, |set, publish| {
            set.write_streams_blocked(publish, directionality, packet)
        })
    }

    /// The acknowledgment of a STREAM frame's data and FIN, or of a reset
    /// frame, may make the sending part done; the others change
    /// nothing but the STREAM_DATA_BLOCKED signal's record.
    fn on_frame_delivered<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) {
        let mut host = LockedFeedback {
            shared: &self.shared,
            publish: &mut self.intake,
        };
        feedback::on_frame_delivered(&mut host, summary);
    }

    /// What a lost frame carried is sent again as its owner has it now
    /// (RFC 9000 §13.3): a stream's data and FIN while they are not
    /// acknowledged; a RESET_STREAM while the sending part is not done; a
    /// STOP_SENDING while the receiving part still needs it; the limit in
    /// effect of a MAX_DATA, MAX_STREAM_DATA or MAX_STREAMS, which is never
    /// lower than the one lost, while it is still advertised; a BLOCKED
    /// frame while the sender is still blocked at its limit.
    fn on_frame_lost<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) {
        let mut host = LockedFeedback {
            shared: &self.shared,
            publish: &mut self.intake,
        };
        feedback::on_frame_lost(&mut host, summary);
    }

    /// The ticket of the intent is ended and forgotten; a stream's data
    /// lets its destination fall back first. Then what is due is published
    /// again.
    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        key: StreamIntentKey,
        cause: Unfulfilled,
    ) {
        let mut host = LockedFeedback {
            shared: &self.shared,
            publish: &mut self.intake,
        };
        feedback::on_intent_unfulfilled(&mut host, key, cause);
    }
}
