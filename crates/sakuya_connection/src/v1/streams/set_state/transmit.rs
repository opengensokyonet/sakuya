use super::*;

impl<Lc, K, Rs: StreamResets, P> SendingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    pub(in crate::v1::streams) fn new(sender: SenderOf<Lc, Rs, P>) -> Self {
        Self {
            sender,
            reset_support: Default::default(),
            writer_gone: false,
            last_event_queued: false,
            data: None,
            reset: None,
            blocked: None,
            fin: EndFrameDelivery::NotSent,
            fin_data: None,
            reset_written: None,
            reset_frame: EndFrameDelivery::NotSent,
            writers: WaitSlots::new(),
            send_waits: WaitSlots::new(),
            stop_waits: WaitSlots::new(),
            end_told: EndTold::Nothing,
            budget_wake_pending: false,
            places: SharedPlaces::default(),
            events_due: EventsDue::new(),
        }
    }

    /// Reconciles the flow-control policy's charged bytes with what the send
    /// buffer keeps, its pieces' overhead included, and what it lent,
    /// recording whether those who wait for it are to be woken
    /// ([`BudgetedSendAdmission::take_pending_wake`]).
    pub(in crate::v1::streams) fn sync_budget(&mut self) -> bool {
        let composition = self.sender.composition_mut();
        let buffer = &composition.buffer;
        let flow_control = &mut composition.flow_control;
        let released = flow_control.sync_retained_charge(|| {
            let overhead = buffer
                .retained_pieces()
                .checked_mul(SharedSendBufferBudget::PIECE_OVERHEAD)?;
            buffer
                .retained_bytes()
                .checked_add(overhead)?
                .checked_add(self.fin_data.as_ref().map_or(0, fin_data::FinData::charge))
        }) > 0;
        let pending_wake = flow_control.take_pending_wake();
        let wake = released || pending_wake;
        self.budget_wake_pending |= wake;
        wake
    }

    /// Reconciles the budget and returns whether those who wait for it are to be
    /// woken once external locks are dropped.
    fn take_budget_wake(&mut self) -> bool {
        self.sync_budget();
        core::mem::take(&mut self.budget_wake_pending)
    }

    /// After a change of the part, before its intents are brought to what is
    /// due: note in `wakes` whether those who wait for the budget are to be
    /// woken, and once writing ended, have the writes that wait woken, as they
    /// get nothing any more and are to hear of it; once, as those that wait for
    /// the acknowledgments stay. A reset is told anew after a close, whoever
    /// resets the stream: it is what they get now.
    pub(in crate::v1::streams) fn after_change(&mut self, wakes: &mut WriterWakes) {
        wakes.budget_released |= self.take_budget_wake();
        let end = self.end_to_tell();
        if end > self.end_told {
            self.end_told = end;
            self.wake_writers(wakes);
        }
        self.collect_sender_waits(wakes);
    }

    /// Whether frames are still sent: the layer has not ended and the part
    /// is not done.
    pub(in crate::v1::streams) fn sends(&self) -> bool {
        !self.sender.is_connection_closed() && self.sender.terminal_state().is_none()
    }

    /// The final size of a close whose FIN waits to be sent.
    pub(in crate::v1::streams) fn fin_due(&self) -> Option<VarInt> {
        match self.sender.end_state() {
            SendEndState::Closed { final_size, .. } if self.sends() && self.fin.waits() => {
                Some(final_size)
            }
            SendEndState::Open | SendEndState::Closed { .. } | SendEndState::Reset { .. } => None,
        }
    }

    /// The reset whose frame waits to be sent: its frame was not written,
    /// or was lost, or the target changed since it was.
    pub(in crate::v1::streams) fn reset_due(&self) -> Option<Rs::Local> {
        match self.sender.end_state() {
            SendEndState::Reset { target, .. }
                if self.sends()
                    && (self.reset_written != Some(target) || self.reset_frame.waits()) =>
            {
                Some(target)
            }
            SendEndState::Open | SendEndState::Closed { .. } | SendEndState::Reset { .. } => None,
        }
    }

    /// The intent of the data and FIN due now: one byte of the next data,
    /// with its parameters, or else the FIN alone.
    pub(in crate::v1::streams) fn data_due(&self) -> Option<StreamIntent<P>> {
        #[cfg(test)]
        DATA_DUE_CALLS.set(DATA_DUE_CALLS.get() + 1);

        if !self.sends() {
            return None;
        }
        let stream_id = self.sender.stream_id();
        if let Some(next) = self.sender.next_segment(&AnyActiveLinkPath) {
            return Some(StreamIntent::Stream {
                stream_id,
                parameters: next.marker.parameters().clone(),
                ready_len: if std::thread::panicking()
                    || matches!(self.sender.end_state(), SendEndState::Reset { .. })
                {
                    next.len.min(DatagramLimits::MAXIMUM)
                } else {
                    self.sender
                        .ready_len(&AnyActiveLinkPath, DatagramLimits::MAXIMUM)
                },
                min: shortest_stream_frame(stream_id, next.offset, true),
            });
        }
        let final_size = self.fin_due()?;
        Some(StreamIntent::Stream {
            stream_id,
            parameters: P::default(),
            ready_len: 0,
            min: shortest_stream_frame(stream_id, final_size, false),
        })
    }

    /// Bring the intents of this part to what is due now, but for one of data
    /// that `data_sync` keeps; see the [module documentation](super).
    pub(in crate::v1::streams) fn sync_intents_after<
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    >(
        &mut self,
        publish: &mut H,
        data_sync: DataIntentSync,
    ) {
        let stream_id = self.sender.stream_id();
        let reset = self.reset_due().map(|target| StreamIntent::ResetStream {
            stream_id,
            len: target.frame(stream_id).encoded_len(),
        });
        sync_ticket(&mut self.reset, reset, publish);
        let blocked =
            self.sender
                .stream_data_blocked_limit()
                .map(|limit| StreamIntent::StreamDataBlocked {
                    stream_id,
                    len: stream_data_blocked_frame(stream_id, limit).encoded_len(),
                });
        sync_ticket(&mut self.blocked, blocked, publish);
        // Control frames never consult the application's marker. During
        // unwind the driver can refresh an existing STREAM ticket itself.
        if self.data.as_ref().is_some_and(|slot| {
            std::thread::panicking()
                || (self.sends()
                    && !matches!(self.sender.end_state(), SendEndState::Reset { .. })
                    && data_sync.keeps(&slot.intent))
        }) {
            return;
        }
        crate::shared::writer_wakes::isolate(|| {
            let data = self.data_due();
            if data.is_some() && matches!(self.sender.end_state(), SendEndState::Reset { .. }) {
                // The old run may have been truncated. Never compare its marker.
                forget_ticket(&mut self.data, publish);
            }
            sync_ticket(&mut self.data, data, publish);
        });
    }

    /// Write STREAM frames into `packet`: as much of the next data as fits,
    /// with the FIN when it ends at the final size, or the FIN alone; the
    /// data and the FIN are first exposed before it returns.
    pub(in crate::v1::streams) fn write_stream<W, Q, Idx>(
        &mut self,
        urgency: Urgency,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamSummary, Idx>,
        Q: PacketPosition,
    {
        if !self.sends() {
            return Supplied::Open(packet);
        }
        let stream_id = self.sender.stream_id();
        let id_field = VarIntField::shortest(stream_id);
        let fin_due = self.fin_due();
        let Some(next) = self.sender.next_segment(&AnyActiveLinkPath) else {
            let Some(final_size) = fin_due.filter(|_| P::default().urgency() == urgency) else {
                return Supplied::Open(packet);
            };
            let (supplied, written) = write_stream_frame(
                packet,
                id_field,
                Bytes::new(),
                Q::LAST,
                StreamSummary {
                    stream_id,
                    offset: final_size,
                    len: 0,
                    fin: true,
                },
            );
            if written {
                self.fin_exposed();
            }
            return supplied;
        };
        if next.marker.parameters().urgency() != urgency {
            return Supplied::Open(packet);
        }
        let mut offset = next.offset;
        loop {
            let offset_field = offset_field(offset);
            let room = packet.remaining();
            let max_len = if Q::LAST {
                StreamFrame::<Bytes, NoLength>::max_data_len(id_field, offset_field, room)
            } else {
                StreamFrame::<Bytes, VarIntWidth>::max_data_len(id_field, offset_field, room)
            };
            let Some(max_len) = max_len.filter(|&len| len > 0) else {
                return Supplied::Open(packet);
            };
            let Some(selected) = self.sender.select(&AnyActiveLinkPath, max_len) else {
                return Supplied::Open(packet);
            };
            let len = selected.bytes.len();
            // invariant: the selected data lies below the written end, a `VarInt`
            let end = VarInt::try_from(selected.offset.get().saturating_add(len as u64))
                .unwrap_or(VarInt::MAX);
            let fin = fin_due == Some(end);
            let summary = StreamSummary {
                stream_id,
                offset: selected.offset,
                len,
                fin,
            };
            // Once the room is full, skip looking up the next segment.
            let following = if len < max_len
                && let Some(StreamIntent::Stream { parameters, .. }) =
                    self.data.as_ref().map(|ticket| &ticket.intent)
            {
                self.sender
                    .next_segment(&AnyActiveLinkPath)
                    .filter(|next| next.marker.parameters() == parameters)
                    .map(|next| next.offset)
            } else {
                None
            };
            // A last-position source may write a delimited frame first if it
            // leaves space for at least one byte of the following segment.
            let close = Q::LAST
                && !following.is_some_and(|next| {
                    room.checked_sub(shortest_stream_frame(stream_id, next, true).as_last)
                        .and_then(|room| {
                            StreamFrame::<Bytes, VarIntWidth>::max_data_len(
                                id_field,
                                offset_field,
                                room,
                            )
                        })
                        .is_some_and(|capacity| len <= capacity)
                });
            let (supplied, written) =
                write_stream_frame(packet, id_field, selected.bytes, close, summary);
            // invariant: the length was measured against the room
            debug_assert!(written, "the data was measured against the room");
            if written {
                if fin {
                    // before the termination policy hears of the data
                    self.fin_exposed();
                }
                let exposed = self.sender.expose_usage_through(end);
                // invariant: the data was written into the stream and selected
                // from it, within its final size
                debug_assert!(exposed.is_ok(), "selected data is exposed: {exposed:?}");
            } else {
                // the data waits again, as if its frame were lost
                let _ = self.sender.on_data_lost(selected.offset..end);
                return supplied;
            }
            match (supplied, following) {
                (Supplied::Open(open), Some(next)) => {
                    packet = open;
                    offset = next;
                }
                (supplied, _) => return supplied,
            }
        }
    }

    /// Write the reset frame of the reset in effect into `packet`, its final
    /// size first exposed if it was not yet.
    pub(in crate::v1::streams) fn write_reset_stream<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<ResetStreamSummary, Idx>,
    {
        let Some(target) = self.reset_due() else {
            return Supplied::Open(packet);
        };
        let stream_id = self.sender.stream_id();
        let summary = ResetStreamSummary {
            stream_id,
            final_size: target.final_size(),
            reliable_size: target.reliable_size(),
            acknowledged_state: target.acknowledged_state(),
        };
        if write_frame(&mut packet, target.frame(stream_id), summary) {
            if let Some(prepared) = self.sender.prepare_end_frame()
                && matches!(*prepared, StreamEndFrame::Reset(_))
            {
                prepared.expose();
            }
            self.reset_written = Some(target);
            self.reset_frame = EndFrameDelivery::Sent;
            release_ticket(&mut self.reset, publish);
        }
        Supplied::Open(packet)
    }

    /// Write the STREAM_DATA_BLOCKED frame of the limit in effect.
    pub(in crate::v1::streams) fn write_stream_data_blocked<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamDataBlockedSummary, Idx>,
    {
        let Some(limit) = self.sender.stream_data_blocked_limit() else {
            return Supplied::Open(packet);
        };
        let stream_id = self.sender.stream_id();
        let summary = StreamDataBlockedSummary {
            stream_id,
            maximum_stream_data: limit,
        };
        if write_frame(
            &mut packet,
            stream_data_blocked_frame(stream_id, limit),
            summary,
        ) {
            self.sender.on_stream_data_blocked_sent(limit);
            release_ticket(&mut self.blocked, publish);
        }
        Supplied::Open(packet)
    }

    /// Full delivery of an exposed FIN and all its data also settles
    /// a later RESET_STREAM (RFC 9000 §13.3). A reliable reset still
    /// needs its own frame acknowledged.
    pub(in crate::v1::streams) fn stream_delivered(
        &mut self,
        summary: StreamSummary,
    ) -> DataIntentSync {
        let mut data_sync = DataIntentSync::Refresh;
        if let Some(range) = data_range(summary.offset, summary.len) {
            // A late ACK can remove data already waiting for retransmission.
            // Otherwise freeing retained bytes leaves the waiting order,
            // parameters and ready length intact.
            if let Some(data) = &mut self.fin_data {
                data.acknowledge(&range);
            }
            let changed = self.sender.on_data_acknowledged(range);
            if changed.is_empty() && !summary.fin {
                data_sync = DataIntentSync::WaitingDataUnchanged;
            }
        }
        if summary.fin && self.fin != EndFrameDelivery::NotSent {
            self.fin = EndFrameDelivery::Acknowledged;
        }
        self.settle_fin();
        self.reset_settled();
        self.sync_budget();
        data_sync
    }

    /// Feedback counts only for the current target once it has been sent.
    /// RESET_STREAM_AT with a zero Reliable Size and RESET_STREAM can
    /// carry identical sizes but lead to different terminal states
    /// (draft-ietf-quic-reliable-stream-reset §§5.2–5.3).
    fn matches_reset(&self, summary: &ResetStreamSummary) -> bool {
        let SendEndState::Reset { target, .. } = self.sender.end_state() else {
            return false;
        };
        self.reset_written == Some(target)
            && summary.final_size == target.final_size()
            && summary.reliable_size == target.reliable_size()
            && summary.acknowledged_state == target.acknowledged_state()
    }

    pub(in crate::v1::streams) fn reset_delivered(
        &mut self,
        summary: ResetStreamSummary,
        wakes: &mut WriterWakes,
    ) {
        if self.matches_reset(&summary) {
            self.reset_frame = EndFrameDelivery::Acknowledged;
            self.reset_settled();
            self.wake_writers(wakes);
        }
    }

    pub(in crate::v1::streams) fn reset_lost(&mut self, summary: ResetStreamSummary) {
        if self.matches_reset(&summary) {
            self.reset_frame.lost();
        }
    }

    /// Once the reset frame of the target in effect is acknowledged, the
    /// part reaches the state the target's acknowledgment leads to
    /// ([`LocalResetTarget::acknowledged_state`]): "Reset Recvd" for
    /// RESET_STREAM; for a reset that keeps a reliable size, "Data Recvd"
    /// once every byte below that size is acknowledged too
    /// (draft-ietf-quic-reliable-stream-reset §5.3).
    pub(in crate::v1::streams) fn reset_settled(&mut self) {
        let SendEndState::Reset { target, .. } = self.sender.end_state() else {
            return;
        };
        if self.reset_written != Some(target) || self.reset_frame != EndFrameDelivery::Acknowledged
        {
            return;
        }
        let state = target.acknowledged_state();
        let reliable_size = target.reliable_size();
        let prefix_acknowledged = self
            .sender
            .composition()
            .buffer
            .retained()
            .all(|(offset, _)| offset >= reliable_size);
        if state == SendTerminalState::ResetRecvd || prefix_acknowledged {
            let _ = self.sender.enter_terminal_state(state);
            self.fin_data = None;
        }
    }

    /// The data and FIN of `summary` were lost: the data waits to be sent
    /// again, and the FIN unless it was acknowledged.
    pub(in crate::v1::streams) fn stream_lost(&mut self, summary: StreamSummary) {
        if let Some(range) = data_range(summary.offset, summary.len) {
            let _ = self.sender.on_data_lost(range);
        }
        if summary.fin {
            self.fin.lost();
        }
    }
}

/// A sending part is done in "Data Recvd" or "Reset Recvd" (RFC 9000
/// §3.1): what it sent, its FIN or its reset, was acknowledged.
impl<Lc, K, Rs: StreamResets, P> PartDone for SendingEnd<Lc, K, Rs, P> {
    fn is_done(&self) -> bool {
        self.sender.terminal_state().is_some()
    }
}

/// A sending part is in its sender's state.
impl<Lc, K, Rs: StreamResets, P> PartState for SendingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    type State = SendStreamState;

    fn state(&self) -> SendStreamState {
        self.sender.send_state()
    }

    fn change(old: Option<SendStreamState>, new: Option<SendStreamState>) -> StreamStateChange {
        StreamStateChange::Sending { old, new }
    }

    fn events_due(&mut self) -> &mut EventsDue {
        &mut self.events_due
    }
}

/// The STREAM_DATA_BLOCKED frame of `stream_id` at `limit`.
pub(in crate::v1::streams) fn stream_data_blocked_frame(
    stream_id: StreamId,
    limit: VarInt,
) -> StreamDataBlockedFrame {
    StreamDataBlockedFrame::new(
        VarIntField::shortest(stream_id),
        VarIntField::shortest(limit),
    )
}

/// The Offset field of data at `offset`: none at 0.
pub(in crate::v1::streams) fn offset_field(offset: VarInt) -> Option<VarIntField<VarInt>> {
    (offset > VarInt::ZERO).then(|| VarIntField::shortest(offset))
}

/// The range of `len` bytes at `offset`, if any.
pub(in crate::v1::streams) fn data_range(
    offset: VarInt,
    len: usize,
) -> Option<core::ops::Range<VarInt>> {
    let end = VarInt::try_from(offset.get().checked_add(len as u64)?).ok()?;
    (end > offset).then_some(offset..end)
}

/// Write a STREAM frame of `data` at `offset` into `packet`: without a
/// Length field, closing the packet, when it is the last, otherwise with
/// one. Hands back the packet and whether the frame fitted.
pub(in crate::v1::streams) fn write_stream_frame<W, Q, Idx>(
    packet: OpenPacket<W, InFlightClass, Q>,
    stream_id: VarIntField<StreamId>,
    data: Bytes,
    close: bool,
    summary: StreamSummary,
) -> (Supplied<W, InFlightClass, Q>, bool)
where
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<StreamSummary, Idx>,
    Q: PacketPosition,
{
    let Ok(frame) = StreamFrame::new(stream_id, offset_field(summary.offset), data, summary.fin)
    else {
        return (Supplied::Open(packet), false);
    };
    let mut packet = if close {
        match packet.into_last() {
            Ok(last) => {
                return match last.write_last(
                    frame.into_without_length(),
                    <SummaryOf<W>>::inject_summary(summary),
                ) {
                    Ok(closed) => (Supplied::Closed(closed), true),
                    Err(rejected) => (
                        Supplied::Open(rejected.into_parts().0.into_position()),
                        false,
                    ),
                };
            }
            Err(packet) => packet,
        }
    } else {
        packet
    };
    let width = VarIntWidth::shortest(VarInt::try_from(summary.len).unwrap_or(VarInt::MAX));
    let Ok(frame) = frame.into_with_length(width) else {
        return (Supplied::Open(packet), false);
    };
    let written = write_frame(&mut packet, frame, summary);
    (Supplied::Open(packet), written)
}
