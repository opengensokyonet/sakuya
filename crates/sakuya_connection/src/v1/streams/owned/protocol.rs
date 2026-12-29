use super::*;

/// `P` is a send parameter the default send buffer orders data by. The
/// peer's frames and the acknowledgments of what this side sent are the
/// peer's actions on a part; what this side writes, the losses it declares
/// and the ends of the strategy's intents are this side's.
///
/// Everything it publishes goes through the strategy's publisher it is
/// lent, placed for the stream intents at `Ij`; the tickets it keeps are
/// the publisher's.
impl<Lc, I, Rs: StreamResets, P, E> StreamSet<Lc, I, Rs>
    for OwnedStreamSet<Lc, PublishedTicketOf<I, StreamIntent<P>>, Rs, P, E>
where
    I: HostSendStrategyTypes,
    StrategyPublisherOf<I>: PublishOutcome<StreamIntent<P>, AnyActiveLinkPath>,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents + 'static,
    OffsetMapStreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>:
        StreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>,
{
    type Config = OwnedStreamSetConfig;
    type SendParameters = P;
    type Events = E;
    type Intake = ();

    fn new(
        facts: StreamSetFacts<Rs::PeerSupport>,
        config: OwnedStreamSetConfig,
        events: E,
        (): (),
    ) -> Self {
        Self::made(facts, config, events)
    }

    /// A STREAM frame in a 0-RTT packet marks its stream once the stream
    /// took it.
    fn on_stream_frame<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        level: EncryptionLevel,
        frame: StreamFrame<&[u8]>,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_stream_frame_through(&mut placed::<_, P, Ij>(publish), level, frame)
    }

    fn on_reset_stream<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: ResetStreamFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_reset_stream_through(&mut placed::<_, P, Ij>(publish), frame)
    }

    fn on_reset_frame<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: Rs::ResetFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        let id = Rs::reset_frame_stream_id(&frame);
        let Some(made) = self.identify_receiving(id, Rs::reset_frame_type(&frame))? else {
            return Ok(());
        };
        self.take_receiving_frame(id, made, &mut placed::<_, P, Ij>(publish), |end, flow| {
            Rs::on_reset_frame(&mut end.receiver, frame, flow).context(ResetStreamSnafu)
        })
    }

    fn on_stop_sending<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: StopSendingFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_stop_sending_through(&mut placed::<_, P, Ij>(publish), frame)
    }

    /// A larger limit clears the DATA_BLOCKED signal of a lower one.
    fn on_max_data<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: MaxDataFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_max_data_through(&mut placed::<_, P, Ij>(publish), frame);
        Ok(())
    }

    fn on_max_stream_data<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: MaxStreamDataFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_max_stream_data_through(&mut placed::<_, P, Ij>(publish), frame)
    }

    /// A limit that does not grow is ignored (RFC 9000 §19.11).
    fn on_max_streams<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: MaxStreamsFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_max_streams_through(&mut placed::<_, P, Ij>(publish), frame);
        Ok(())
    }

    /// Blocked at the limit in effect, the peer is given what was released
    /// since, or what is released next, without waiting for half a window.
    fn on_data_blocked<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: DataBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.connection_receive.on_data_blocked(&frame);
        self.connection_receive
            .sync_intents(&mut placed::<_, P, Ij>(publish));
        Ok(())
    }

    fn on_stream_data_blocked<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: StreamDataBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<Rs>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_stream_data_blocked_through(&mut placed::<_, P, Ij>(publish), frame)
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

    fn peer_transport_parameters_known<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        granted_by_peer: FlowControlParameters,
        peer_reset_support: Rs::PeerSupport,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.peer_transport_parameters_known_through(
            &mut placed::<_, P, Ij>(publish),
            granted_by_peer,
            peer_reset_support,
        );
    }

    /// The end is kept first, and each part hears of it; only the first
    /// end is kept. Every intent is withdrawn: nothing of the layer is sent
    /// any more.
    fn layer_ended<Ij, Kp>(&mut self, publish: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>)
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.layer_ended_now(&mut placed::<_, P, Ij>(publish), end);
    }

    /// The end is marked, and who waits is woken; nothing else changes.
    fn driver_panicked(&mut self, end: LayerEnd<Lc>) {
        self.driver_panicked_now(end);
    }

    fn update_congestion_window(&mut self, window: usize) {
        self.config
            .send_buffer_limit
            .follow_congestion_window(&self.send_buffer_budget, window);
    }

    fn supply_stream<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        urgency: Urgency,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamSummary, Idx>,
        Q: PacketPosition,
    {
        self.supply_stream_through(&mut placed::<_, P, Ij>(publish), stream_id, urgency, packet)
    }

    fn supply_reset_stream<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<ResetStreamSummary, Idx>,
        Q: PacketPosition,
    {
        let mut packet = Some(packet);
        self.change_sending(
            stream_id,
            Find::Table,
            &mut placed::<_, P, Ij>(publish),
            EventInitiator::Local,
            |end, _, publish, _, _| {
                packet
                    .take()
                    .map(|packet| end.write_reset_stream(publish, packet))
            },
        )
        .flatten()
        .or_else(|| packet.map(Supplied::Open))
        .unwrap_or_else(|| unreachable!("the packet is either written into or given back"))
    }

    fn supply_stop_sending<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StopSendingSummary, Idx>,
        Q: PacketPosition,
    {
        let mut packet = Some(packet);
        self.change_receiving(
            stream_id,
            Find::Table,
            false,
            &mut placed::<_, P, Ij>(publish),
            EventInitiator::Local,
            |end, _, publish, _| {
                packet
                    .take()
                    .map(|packet| end.write_stop_sending(publish, stream_id, packet))
            },
        )
        .flatten()
        .or_else(|| packet.map(Supplied::Open))
        .unwrap_or_else(|| unreachable!("the packet is either written into or given back"))
    }

    fn supply_max_data<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxDataSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut placed::<_, P, Ij>(publish);
        let supplied = self.connection_receive.write_max_data(publish, packet);
        self.connection_receive.sync_intents(publish);
        supplied
    }

    fn supply_max_stream_data<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamDataSummary, Idx>,
        Q: PacketPosition,
    {
        let mut packet = Some(packet);
        self.change_receiving(
            stream_id,
            Find::Table,
            false,
            &mut placed::<_, P, Ij>(publish),
            EventInitiator::Local,
            |end, _, publish, _| {
                packet
                    .take()
                    .map(|packet| end.write_max_stream_data(publish, stream_id, packet))
            },
        )
        .flatten()
        .or_else(|| packet.map(Supplied::Open))
        .unwrap_or_else(|| unreachable!("the packet is either written into or given back"))
    }

    fn supply_max_streams<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        directionality: Directionality,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamsSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut placed::<_, P, Ij>(publish);
        let supplied = self.set.write_max_streams(publish, directionality, packet);
        self.set.sync_intents(publish);
        supplied
    }

    fn supply_data_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DataBlockedSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut placed::<_, P, Ij>(publish);
        let supplied = self.set.write_data_blocked(publish, packet);
        self.set.sync_intents(publish);
        supplied
    }

    fn supply_stream_data_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamDataBlockedSummary, Idx>,
        Q: PacketPosition,
    {
        let mut packet = Some(packet);
        self.change_sending(
            stream_id,
            Find::Table,
            &mut placed::<_, P, Ij>(publish),
            EventInitiator::Local,
            |end, _, publish, _, _| {
                packet
                    .take()
                    .map(|packet| end.write_stream_data_blocked(publish, packet))
            },
        )
        .flatten()
        .or_else(|| packet.map(Supplied::Open))
        .unwrap_or_else(|| unreachable!("the packet is either written into or given back"))
    }

    fn supply_streams_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        directionality: Directionality,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamsBlockedSummary, Idx>,
        Q: PacketPosition,
    {
        let publish = &mut placed::<_, P, Ij>(publish);
        let supplied = self
            .set
            .write_streams_blocked(publish, directionality, packet);
        self.set.sync_intents(publish);
        supplied
    }

    /// The acknowledgment of a STREAM frame's data and FIN, or of a reset
    /// frame, may make the sending part done; the others change nothing but
    /// the STREAM_DATA_BLOCKED signal's record.
    fn on_frame_delivered<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_frame_delivered_through(&mut placed::<_, P, Ij>(publish), summary);
    }

    /// What a lost frame carried is sent again as its owner has it now
    /// (RFC 9000 §13.3), as in the locked set.
    fn on_frame_lost<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_frame_lost_through(&mut placed::<_, P, Ij>(publish), summary);
    }

    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        key: StreamIntentKey,
        cause: Unfulfilled,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.on_intent_unfulfilled_through(&mut placed::<_, P, Ij>(publish), key, cause);
    }
}
