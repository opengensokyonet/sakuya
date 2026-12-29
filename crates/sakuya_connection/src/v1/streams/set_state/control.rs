use super::*;

impl<K, P> ConnectionReceive<K, P>
where
    P: Clone + PartialEq,
{
    /// The limit to advertise in MAX_DATA now: the sliding target, or the
    /// limit in effect when one sent before was lost (RFC 9000 §13.3).
    pub(in crate::v1::streams) fn max_data_due(&self) -> Option<VarInt> {
        if self.ended {
            return None;
        }
        self.flow
            .advertisement()
            .or_else(|| self.max_data_lost.then(|| self.flow.limit()))
    }

    /// Bring the MAX_DATA intent to what is due now.
    pub(in crate::v1::streams) fn sync_intents<
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    >(
        &mut self,
        publish: &mut H,
    ) {
        let wanted = self.max_data_due().map(|limit| StreamIntent::MaxData {
            len: max_data_frame(limit).encoded_len(),
        });
        sync_ticket(&mut self.max_data, wanted, publish);
    }
}

pub(in crate::v1::streams) fn max_data_frame(limit: VarInt) -> MaxDataFrame {
    MaxDataFrame::new(VarIntField::shortest(limit))
}

pub(in crate::v1::streams) fn data_blocked_frame(limit: VarInt) -> DataBlockedFrame {
    DataBlockedFrame::new(VarIntField::shortest(limit))
}

pub(in crate::v1::streams) fn max_streams_frame(
    directionality: Directionality,
    limit: StreamCount,
) -> MaxStreamsFrame {
    MaxStreamsFrame::new(directionality, VarIntField::shortest(limit))
}

pub(in crate::v1::streams) fn streams_blocked_frame(
    directionality: Directionality,
    limit: StreamCount,
) -> StreamsBlockedFrame {
    StreamsBlockedFrame::new(directionality, VarIntField::shortest(limit))
}

impl<Lc, K, P, S, R, Ps> SetState<Lc, K, P, S, R, Ps>
where
    P: Clone + PartialEq,
{
    /// The MAX_STREAMS limit due now for `directionality`: the target from
    /// the reclaimed streams, or the limit in effect when one sent before
    /// was lost.
    pub(in crate::v1::streams) fn max_streams_due(
        &self,
        directionality: Directionality,
    ) -> Option<StreamCount> {
        if self.end.is_some() {
            return None;
        }
        self.ledger.max_streams(directionality).or_else(|| {
            (*self.connection.max_streams_lost.get(directionality))
                .then(|| self.ledger.peer_limit(directionality))
        })
    }

    pub(in crate::v1::streams) fn streams_blocked_due(
        &self,
        directionality: Directionality,
    ) -> Option<StreamCount> {
        self.end
            .is_none()
            .then(|| self.ledger.streams_blocked(directionality))
            .flatten()
    }

    pub(in crate::v1::streams) fn data_blocked_due(&self) -> Option<VarInt> {
        self.end
            .is_none()
            .then(|| self.connection.data_blocked_signal.wanted())
            .flatten()
    }

    /// Bring the intents of the connection's frames in the set's state to
    /// what is due now; see the [module documentation](super).
    pub(in crate::v1::streams) fn sync_intents<
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    >(
        &mut self,
        publish: &mut H,
    ) {
        for directionality in DIRECTIONALITIES {
            let wanted =
                self.max_streams_due(directionality)
                    .map(|limit| StreamIntent::MaxStreams {
                        directionality,
                        len: max_streams_frame(directionality, limit).encoded_len(),
                    });
            sync_ticket(
                self.connection.max_streams.get_mut(directionality),
                wanted,
                publish,
            );
            let wanted = self.streams_blocked_due(directionality).map(|limit| {
                StreamIntent::StreamsBlocked {
                    directionality,
                    len: streams_blocked_frame(directionality, limit).encoded_len(),
                }
            });
            sync_ticket(
                self.connection.streams_blocked.get_mut(directionality),
                wanted,
                publish,
            );
        }
        let wanted = self
            .data_blocked_due()
            .map(|limit| StreamIntent::DataBlocked {
                len: data_blocked_frame(limit).encoded_len(),
            });
        sync_ticket(&mut self.connection.data_blocked, wanted, publish);
    }
}
impl<K, P> ConnectionReceive<K, P>
where
    P: Clone + PartialEq,
{
    /// Write the MAX_DATA frame of the limit due into `packet`; once
    /// written, the limit is in effect, and its ticket goes through
    /// `publish` as written.
    pub(in crate::v1::streams) fn write_max_data<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxDataSummary, Idx>,
    {
        let Some(limit) = self.max_data_due() else {
            return Supplied::Open(packet);
        };
        let summary = MaxDataSummary {
            maximum_data: limit,
        };
        if write_frame(&mut packet, max_data_frame(limit), summary) {
            self.flow.raise_limit(limit);
            self.max_data_lost = false;
            release_ticket(&mut self.max_data, publish);
        }
        Supplied::Open(packet)
    }

    /// The peer is blocked at the limit of `frame`, which may make a MAX_DATA
    /// due. One already due keeps its intent, and one already written has
    /// raised the limit, so that a report sent before the peer saw it
    /// changes nothing.
    pub(in crate::v1::streams) fn on_data_blocked(&mut self, frame: &DataBlockedFrame) {
        self.flow.record_peer_blocked(frame.maximum_data().get());
    }

    /// A MAX_DATA of `maximum` was lost: the limit in effect is sent again
    /// while it is no lower (RFC 9000 §13.3).
    pub(in crate::v1::streams) fn max_data_lost(&mut self, maximum: VarInt) {
        if self.flow.limit() >= maximum {
            self.max_data_lost = true;
        }
    }

    /// The layer ended: no MAX_DATA is sent any more, and the intent of
    /// its ticket is withdrawn through `publish`.
    pub(in crate::v1::streams) fn layer_ended<H>(&mut self, publish: &mut H)
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.ended = true;
        forget_ticket(&mut self.max_data, publish);
    }
}

impl<Lc, K, P, S, R, Ps> SetState<Lc, K, P, S, R, Ps>
where
    P: Clone + PartialEq,
{
    /// The set of a ledger of the facts `facts`, with nothing in it.
    pub(in crate::v1::streams) fn new(facts: &StreamSetFacts<Ps>) -> Self
    where
        Ps: Copy,
    {
        Self {
            ledger: StreamIdLedger::new(
                facts.role,
                initial_max_streams(&facts.granted_by_peer),
                initial_max_streams(&facts.granted_to_peer),
            ),
            senders: BTreeMap::new(),
            receivers: BTreeMap::new(),
            held_senders: BTreeMap::new(),
            held_receivers: BTreeMap::new(),
            undelivered_senders: BTreeMap::new(),
            undelivered_receivers: BTreeMap::new(),
            end: None,
            connection: ConnectionIntents::default(),
            granted_by_peer: facts.granted_by_peer,
            peer_reset_support: facts.peer_reset_support,
            open_waiters: ByDirectionality::default(),
            observers: ByDirectionality::default(),
            accept_waiters: ByDirectionality::default(),
        }
    }

    /// The peer's MAX_STREAMS `frame`: a limit that grows gives up to the
    /// newly granted count of wakers waiting to open a stream of its
    /// directionality in FIFO order, for the caller to wake once it let the
    /// set's lock go, as each takes the lock again to open; one that does
    /// not grow is ignored (RFC 9000 §19.11), as is any once the layer
    /// ended.
    #[must_use]
    pub(in crate::v1::streams) fn on_max_streams(
        &mut self,
        frame: &MaxStreamsFrame,
    ) -> super::super::credit::Waiting {
        let directionality = frame.directionality();
        let old_limit = self.ledger.local_limit(directionality).get();
        if self.end.is_none()
            && self
                .ledger
                .on_max_streams(directionality, frame.maximum_streams().get())
        {
            let new_limit = self.ledger.local_limit(directionality).get();
            let delta = usize::try_from(new_limit.saturating_sub(old_limit)).unwrap_or(usize::MAX);
            let mut waiting = self
                .open_waiters
                .get_mut(directionality)
                .take_up_to(delta)
                .into();
            self.broadcast(directionality, &mut waiting);
            waiting
        } else {
            Default::default()
        }
    }

    /// Check the stream `id` of a frame of the peer with `identify`, the
    /// ledger's check for the part the frame is for. A frame may open several
    /// streams at once (RFC 9000 §3.2): the wakers are of as many of those who
    /// wait to accept one, for the caller to wake once it let the set's lock
    /// go.
    pub(in crate::v1::streams) fn identify<Er>(
        &mut self,
        id: StreamId,
        identify: impl FnOnce(&mut StreamIdLedger) -> Result<IdentifiedStream, Er>,
    ) -> Result<(IdentifiedStream, Vec<Waker>), Er> {
        let directionality = id.directionality();
        let before = self.ledger.peer_opened(directionality);
        let identified = identify(&mut self.ledger)?;
        let opened = self.ledger.peer_opened(directionality) - before;
        let opened = usize::try_from(opened).unwrap_or(usize::MAX);
        let accepting = self
            .accept_waiters
            .get_mut(directionality)
            .take_up_to(opened);
        Ok((identified, accepting))
    }

    /// Open the next stream of `directionality` of this side; at the peer's
    /// limit, `None`, with `waiter` waiting if one is given. The waker the
    /// registration of `waiter` let go, for the caller to drop once it let
    /// the set's lock go.
    pub(in crate::v1::streams) fn open_local(
        &mut self,
        directionality: Directionality,
        waiter: Option<StreamWaiter<'_>>,
    ) -> (Option<StreamId>, Option<Waker>) {
        let opened = self.ledger.open_local(directionality).ok();
        let let_go = waiter.and_then(|waiter| {
            if opened.is_some() {
                self.withdraw(waiter)
            } else {
                self.wait(StreamWait::Open, directionality, waiter)
            }
        });
        (opened, let_go)
    }

    /// The next stream of `directionality` the peer opened that was not
    /// accepted yet, in the order they opened; `None`, with `waiter` waiting,
    /// while there is none. The waker is as for
    /// [`open_local`](Self::open_local).
    ///
    /// No frame may have named the stream yet, which opened with a higher one:
    /// the caller makes the parts it lacks.
    pub(in crate::v1::streams) fn accept_peer(
        &mut self,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
    ) -> (Option<StreamId>, Option<Waker>) {
        match self.ledger.accept_peer(directionality) {
            Some(id) => (Some(id), self.withdraw(waiter)),
            None => (None, self.wait(StreamWait::Accept, directionality, waiter)),
        }
    }

    /// Write the MAX_STREAMS frame of `directionality` with the limit due
    /// into `packet`; once written, the peer may open streams up to it.
    pub(in crate::v1::streams) fn write_max_streams<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        directionality: Directionality,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamsSummary, Idx>,
    {
        let Some(limit) = self.max_streams_due(directionality) else {
            return Supplied::Open(packet);
        };
        let summary = MaxStreamsSummary {
            directionality,
            maximum_streams: limit,
        };
        if write_frame(
            &mut packet,
            max_streams_frame(directionality, limit),
            summary,
        ) {
            self.ledger.raise_peer_limit(directionality, limit);
            *self.connection.max_streams_lost.get_mut(directionality) = false;
            release_ticket(self.connection.max_streams.get_mut(directionality), publish);
        }
        Supplied::Open(packet)
    }

    /// Write the DATA_BLOCKED frame of the connection's limit into
    /// `packet`.
    pub(in crate::v1::streams) fn write_data_blocked<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DataBlockedSummary, Idx>,
    {
        let Some(limit) = self.data_blocked_due() else {
            return Supplied::Open(packet);
        };
        let summary = DataBlockedSummary {
            maximum_data: limit,
        };
        if write_frame(&mut packet, data_blocked_frame(limit), summary) {
            self.connection.data_blocked_signal.on_sent(limit);
            release_ticket(&mut self.connection.data_blocked, publish);
        }
        Supplied::Open(packet)
    }

    /// Write the STREAMS_BLOCKED frame of this side's streams of
    /// `directionality` into `packet`.
    pub(in crate::v1::streams) fn write_streams_blocked<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        directionality: Directionality,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamsBlockedSummary, Idx>,
    {
        let Some(limit) = self.streams_blocked_due(directionality) else {
            return Supplied::Open(packet);
        };
        let summary = StreamsBlockedSummary {
            directionality,
            maximum_streams: limit,
        };
        if write_frame(
            &mut packet,
            streams_blocked_frame(directionality, limit),
            summary,
        ) {
            self.ledger.on_streams_blocked_sent(directionality, limit);
            release_ticket(
                self.connection.streams_blocked.get_mut(directionality),
                publish,
            );
        }
        Supplied::Open(packet)
    }

    /// A frame of the connection's that `summary` describes was lost: what
    /// it carried is sent again as the set has it now (RFC 9000 §13.3). The
    /// frames of a stream's parts are not the set's and change nothing.
    pub(in crate::v1::streams) fn connection_frame_lost(
        &mut self,
        summary: &StreamSetFrameSummary,
        connection_send: &AtomicConnectionSendFlowController,
    ) {
        match summary {
            StreamSetFrameSummary::MaxStreams(summary) => {
                let directionality = summary.directionality;
                if self.ledger.peer_limit(directionality) >= summary.maximum_streams {
                    *self.connection.max_streams_lost.get_mut(directionality) = true;
                }
            }
            StreamSetFrameSummary::DataBlocked(summary) => {
                let limit = summary.maximum_data;
                let signal = &mut self.connection.data_blocked_signal;
                signal.on_lost(limit);
                // Repeated only while the limit still holds writes back
                // (RFC 9000 §13.3); a loan or a reset may have returned
                // credit without a new limit. A write held back by the same
                // limit later has a frame sent again.
                if signal.wanted() == Some(limit) && connection_send.available() != VarInt::ZERO {
                    *signal = DataBlockedSignal::new();
                }
            }
            StreamSetFrameSummary::StreamsBlocked(summary) => {
                self.ledger
                    .on_streams_blocked_lost(summary.directionality, summary.maximum_streams);
            }
            StreamSetFrameSummary::Stream(_)
            | StreamSetFrameSummary::ResetStream(_)
            | StreamSetFrameSummary::StopSending(_)
            | StreamSetFrameSummary::MaxData(_)
            | StreamSetFrameSummary::MaxStreamData(_)
            | StreamSetFrameSummary::StreamDataBlocked(_) => {}
        }
    }

    /// The layer ended as `end`: it is kept, the connection's intents are
    /// withdrawn through `publish`, and the wakers waiting to open or
    /// accept are returned for the caller to wake outside any locks. Only
    /// the first end is kept: `None` for any after it.
    #[must_use]
    pub(in crate::v1::streams) fn layer_ended<H>(
        &mut self,
        end: LayerEnd<Lc>,
        publish: &mut H,
    ) -> Option<super::super::credit::Waiting>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        if self.end.is_some() {
            return None;
        }
        self.end = Some(end);
        withdraw_connection_intents(&mut self.connection, publish);
        Some(self.take_waiting())
    }

    /// The peer's transport parameters of this handshake grant `granted`
    /// and allow the resets `reset_support` in place of those the layer was
    /// made on, as a client's early layer is made on the remembered ones: a
    /// stream made from now on gets its limit from `granted`, and the
    /// limits on the streams this side opens grow to `granted`'s, returning
    /// the wakers to wake outside any locks; a limit does not shrink
    /// (RFC 9000 §7.4.1, §19.11). Every reset from now on goes by
    /// `reset_support`. Nothing once the layer ended.
    #[must_use]
    pub(in crate::v1::streams) fn peer_parameters_known(
        &mut self,
        granted: &FlowControlParameters,
        reset_support: Ps,
    ) -> super::super::credit::Waiting {
        if self.end.is_some() {
            return Default::default();
        }
        self.granted_by_peer = *granted;
        self.peer_reset_support = reset_support;
        let limits = initial_max_streams(granted);
        let mut waiting = self.on_max_streams(&max_streams_frame(
            Directionality::Bidirectional,
            limits.bidirectional,
        ));
        waiting.extend(self.on_max_streams(&max_streams_frame(
            Directionality::Unidirectional,
            limits.unidirectional,
        )));
        waiting
    }
}

impl<Lc, K, P, S, R, Ps> SetState<Lc, K, P, S, R, Ps> {
    pub(in crate::v1::streams) fn observe(
        &mut self,
        dir: Directionality,
        task: &Waker,
        queue: &crate::shared::writer_wakes::Queue,
    ) -> Option<sakuya_stream_v1::waker_registration::WakerRegistration> {
        if self.ledger.local_opened(dir) < self.ledger.local_limit(dir).get() {
            return None;
        }
        let observers = self
            .observers
            .get_mut(dir)
            .get_or_insert_with(|| super::super::credit::Observers::new(queue.clone()));
        Some(observers.register(task))
    }
    pub(super) fn broadcast(
        &mut self,
        dir: Directionality,
        waiting: &mut super::super::credit::Waiting,
    ) {
        if let Some(batch) = self.observers.get_mut(dir).take() {
            waiting.broadcasts.push(batch);
        }
    }

    /// Take all wakers waiting to open, observe or accept a stream.
    #[must_use]
    pub(in crate::v1::streams) fn take_waiting(&mut self) -> super::super::credit::Waiting {
        let mut waiting = super::super::credit::Waiting::default();
        for directionality in DIRECTIONALITIES {
            waiting
                .tasks
                .extend(self.open_waiters.get_mut(directionality).take_all());
            waiting
                .tasks
                .extend(self.accept_waiters.get_mut(directionality).take_all());
            self.broadcast(directionality, &mut waiting);
        }
        waiting
    }

    pub(super) fn waiters(
        &mut self,
        wait: StreamWait,
        directionality: Directionality,
    ) -> &mut StreamWaiters {
        match wait {
            StreamWait::Open => &mut self.open_waiters,
            StreamWait::Accept => &mut self.accept_waiters,
        }
        .get_mut(directionality)
    }

    /// Have `waiter` wait for `wait`; the waker it replaced, if any. Its token
    /// is that of this wait, or of none: a registration it names for another
    /// stream type or operation is not withdrawn ([`StreamWaiter::new`]).
    pub(super) fn wait(
        &mut self,
        wait: StreamWait,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
    ) -> Option<Waker> {
        let StreamWaiter { token, waker } = waiter;
        let kept = token
            .filter(|token| token.wait == wait && token.directionality == directionality)
            .map(|token| token.key);
        let (key, replaced) = self.waiters(wait, directionality).register(kept, waker);
        *token = Some(StreamWaiterToken {
            wait,
            directionality,
            key,
        });
        replaced
    }

    /// `waiter` got what it waited for: its waker, if it still waited.
    pub(super) fn withdraw(&mut self, waiter: StreamWaiter<'_>) -> Option<Waker> {
        let StreamWaiterToken {
            wait,
            directionality,
            key,
        } = waiter.token.take()?;
        self.waiters(wait, directionality).remove(key)
    }

    /// The wait `token` names is given up. If it was woken already and what
    /// it was woken for is still there, the next in its queue is to be woken
    /// in its place.
    pub(in crate::v1::streams) fn cancel_wait(
        &mut self,
        token: StreamWaiterToken,
    ) -> CancelledWait {
        let StreamWaiterToken {
            wait,
            directionality,
            key,
        } = token;
        let removed = self.waiters(wait, directionality).remove(key);
        let passes_on = removed.is_none()
            && self.end.is_none()
            && match wait {
                StreamWait::Open => {
                    self.ledger.local_limit(directionality).get()
                        > self.ledger.local_opened(directionality)
                }
                StreamWait::Accept => self.ledger.has_peer_to_accept(directionality),
            };
        let next = passes_on
            .then(|| self.waiters(wait, directionality).pop_front())
            .flatten();
        CancelledWait { removed, next }
    }
}
