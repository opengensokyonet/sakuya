use super::*;
use crate::v1::streams::held_ends::ReadWait;

/// Reads of fewer bytes are small, as long as fewer were read since the
/// connection last heard of it.
const SMALL_READ_BELOW: usize = 512;

impl<Lc, K, Rs: StreamResets, P> ReceivingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq,
{
    // Both observations use the byte I/O slot. Neither produces a data
    // movement event or commits a terminal read result.
    pub(in crate::v1::streams) fn poll_remainder<R>(
        &mut self,
        slot: &mut Option<WaitSlot>,
        wait: &mut ReadWait,
        query: impl FnOnce(&ReceiverOf<Lc, Rs>) -> RemainderPoll<R, Lc, Rs>,
    ) -> Poll<Result<R, ReadErrorOf<Lc, Rs>>> {
        let answer = query(&self.receiver).map_err(|error| {
            ReadErrorOf::<Lc, Rs>::try_from(error).expect("a live holder owns the reader")
        });
        wait.retired = if answer.is_pending() {
            let key = self.readers.reserve(slot);
            self.readers
                .keep(key, wait.next.take().expect("one task per query"))
        } else {
            self.reader_stops_waiting(slot)
        };
        answer
    }

    pub(in crate::v1::streams) fn read_into<O: bytes::BufMut + ?Sized>(
        &mut self,
        destination: &mut O,
    ) -> Result<ReadOutcome<NonZeroUsize>, ReadErrorOf<Lc, Rs>> {
        self.receiver.read_into(destination).map_err(|error| {
            ReadErrorOf::<Lc, Rs>::try_from(error).expect("a live holder owns the reader")
        })
    }

    pub(in crate::v1::streams) fn read_chunk(
        &mut self,
        maximum: NonZeroUsize,
    ) -> Result<ReadOutcome<ChunkOf>, ReadErrorOf<Lc, Rs>> {
        self.receiver.read_chunk(maximum).map_err(|error| {
            ReadErrorOf::<Lc, Rs>::try_from(error).expect("a live holder owns the reader")
        })
    }

    pub(in crate::v1::streams) fn new(receiver: ReceiverOf<Lc, Rs>) -> Self {
        Self {
            receiver,
            last_event_queued: false,
            stop: None,
            max_stream_data: None,
            max_stream_data_lost: false,
            readers: WaitSlots::new(),
            observers: WaitSlots::new(),
            lowest: None,
            reported_end: VarInt::ZERO,
            events_due: EventsDue::new(),
        }
    }

    /// Whether a read of at most `maximum` bytes may take them and leave the
    /// rest to a later operation: telling the connection what was released,
    /// the intents, and the wakes.
    ///
    /// A small read takes something and leaves data behind: the read that takes
    /// the last of what arrived is never small, so the stream is not done after
    /// one. After a reset a read may commit the terminal error and freeze
    /// the peer observation, so it follows the full change path.
    pub(in crate::v1::streams) fn takes_small_read(&self, maximum: usize) -> bool {
        let parts = self.receiver.parts();
        let read_end = parts.delivered_end();
        let unreported = span(self.reported_end, read_end).saturating_add(maximum);
        maximum > 0
            && unreported < SMALL_READ_BELOW
            && maximum < span(read_end, parts.contiguous_end())
            && self.receiver.remote_reset().is_none()
    }

    /// The connection was just told all that the stream released.
    pub(in crate::v1::streams) fn note_reported(&mut self) {
        self.reported_end = self.receiver.parts().delivered_end();
    }

    /// The limit to advertise in MAX_STREAM_DATA now: the policy's target,
    /// or the limit in effect when one sent before was lost and the stream
    /// still needs its limit raised (RFC 9000 §13.3).
    pub(in crate::v1::streams) fn max_stream_data_due(&self) -> Option<VarInt> {
        self.receiver.advertisement().or_else(|| {
            let needed =
                self.receiver.closed().is_none() && self.receiver.parts().final_size().is_none();
            (self.max_stream_data_lost && needed).then(|| self.receiver.opened_limit())
        })
    }

    /// Bring the intents of this part, of the stream `stream_id`, to what is
    /// due now; see the [module documentation](super).
    pub(in crate::v1::streams) fn sync_intents<
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    >(
        &mut self,
        stream_id: StreamId,
        publish: &mut H,
    ) {
        let stop = self
            .receiver
            .pending_stop()
            .map(|code| StreamIntent::StopSending {
                stream_id,
                len: stop_sending_frame(stream_id, code).encoded_len(),
            });
        sync_ticket(&mut self.stop, stop, publish);
        let max_stream_data = self
            .max_stream_data_due()
            .map(|limit| StreamIntent::MaxStreamData {
                stream_id,
                len: max_stream_data_frame(stream_id, limit).encoded_len(),
            });
        sync_ticket(&mut self.max_stream_data, max_stream_data, publish);
    }

    /// Write the STOP_SENDING frame of the request waiting.
    pub(in crate::v1::streams) fn write_stop_sending<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        stream_id: StreamId,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StopSendingSummary, Idx>,
    {
        let Some(code) = self.receiver.pending_stop() else {
            return Supplied::Open(packet);
        };
        let summary = StopSendingSummary {
            stream_id,
            application_error_code: code,
        };
        if write_frame(&mut packet, stop_sending_frame(stream_id, code), summary) {
            let _ = self.receiver.on_stop_sent();
            release_ticket(&mut self.stop, publish);
        }
        Supplied::Open(packet)
    }

    /// Write the MAX_STREAM_DATA frame of the limit due; once written, the
    /// limit may be visible to the peer.
    pub(in crate::v1::streams) fn write_max_stream_data<H, W, Q, Idx>(
        &mut self,
        publish: &mut H,
        stream_id: StreamId,
        mut packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamDataSummary, Idx>,
    {
        let Some(limit) = self.max_stream_data_due() else {
            return Supplied::Open(packet);
        };
        let summary = MaxStreamDataSummary {
            stream_id,
            maximum_stream_data: limit,
        };
        if write_frame(
            &mut packet,
            max_stream_data_frame(stream_id, limit),
            summary,
        ) {
            self.receiver.open_limit(limit);
            self.max_stream_data_lost = false;
            release_ticket(&mut self.max_stream_data, publish);
        }
        Supplied::Open(packet)
    }
}

/// A receiving part is done when its receiver is terminal
/// ([`StreamReceiver::is_terminal`]): its reader got its last result or was
/// dropped, and the protocol owes nothing more.
impl<Lc, K, Rs: StreamResets, P> PartDone for ReceivingEnd<Lc, K, Rs, P> {
    fn is_done(&self) -> bool {
        self.receiver.is_terminal()
    }
}

/// A receiving part is in its receiver's state.
impl<Lc, K, Rs: StreamResets, P> PartState for ReceivingEnd<Lc, K, Rs, P> {
    type State = ReceiveStreamState;

    fn state(&self) -> ReceiveStreamState {
        self.receiver.receive_state()
    }

    fn change(
        old: Option<ReceiveStreamState>,
        new: Option<ReceiveStreamState>,
    ) -> StreamStateChange {
        StreamStateChange::Receiving { old, new }
    }

    fn events_due(&mut self) -> &mut EventsDue {
        &mut self.events_due
    }
}

pub(in crate::v1::streams) fn stop_sending_frame(
    stream_id: StreamId,
    code: ApplicationErrorCode,
) -> StopSendingFrame {
    StopSendingFrame::new(
        VarIntField::shortest(stream_id),
        VarIntField::shortest(code),
    )
}

pub(in crate::v1::streams) fn max_stream_data_frame(
    stream_id: StreamId,
    limit: VarInt,
) -> MaxStreamDataFrame {
    MaxStreamDataFrame::new(
        VarIntField::shortest(stream_id),
        VarIntField::shortest(limit),
    )
}

impl<Lc, K, Rs: StreamResets, P> ReceivingEnd<Lc, K, Rs, P>
where
    P: Clone + PartialEq,
{
    /// Read with `read`, which gives what the receiving part of `stream_id`
    /// gives; keep `waker` in `slot`, its handle's, when it has to wait, for
    /// the STREAM or RESET_STREAM frame, or the layer's end, that wakes it. A
    /// ready read clears the slot even when the destination has no room.
    ///
    /// The data read moves from the transport to the application, an event for
    /// `events`; so does the peer's reset the first time a read
    /// gives it, as it leaves the part in a state that keeps it.
    /// Replaced wakers are released through the outer notification queue.
    pub(in crate::v1::streams) fn poll_read_with<E: SharedEvents, R>(
        &mut self,
        stream_id: StreamId,
        events: &StreamEvents<E>,
        slot: &mut Option<WaitSlot>,
        waker: &Waker,
        readers: &mut ReaderWakes,
        read: impl FnOnce(&mut Self) -> Result<ReadOutcome<R>, ReadErrorOf<Lc, Rs>>,
    ) -> Poll<Result<ReadOutcome<R>, ReadErrorOf<Lc, Rs>>> {
        let before = E::ENABLED.then(|| {
            (
                self.receiver.parts().delivered_end(),
                self.receiver.receive_state(),
            )
        });
        let result = read(self);
        if let Some((offset, state)) = before {
            let moved = match &result {
                Ok(ReadOutcome::Data(_)) => {
                    let delivered = self.receiver.parts().delivered_end();
                    Some((delivered.get().saturating_sub(offset.get()), None))
                }
                Err(ReadError::Reset { .. }) if self.receiver.receive_state() != state => {
                    Some((0, Some(DataMovedAdditionalInfo::StreamReset)))
                }
                Ok(_) | Err(_) => None,
            };
            if let Some((length, additional_info)) = moved {
                let moved = StreamDataMoved {
                    stream_id,
                    offset: offset.get(),
                    length,
                    from: DataLocation::Transport,
                    to: DataLocation::Application,
                    additional_info,
                };
                self.events_due.data_moved(events, moved);
            }
        }
        match result {
            Ok(ReadOutcome::Wait) => {
                let reserved = self.readers.reserve(slot);
                readers.let_go(self.readers.keep(reserved, waker.clone()));
                Poll::Pending
            }
            other => {
                readers.let_go(self.reader_stops_waiting(slot));
                Poll::Ready(other)
            }
        }
    }

    /// The reader of `slot` has a result, or is dropped: it waits no more, and
    /// has no slot any more. Its waker, to be dropped once the part's lock is let
    /// go.
    #[must_use = "a waker is dropped under no lock of the set"]
    pub(in crate::v1::streams) fn reader_stops_waiting(
        &mut self,
        slot: &mut Option<WaitSlot>,
    ) -> Option<Waker> {
        self.readers.withdraw(slot)
    }

    /// The reader gives the reading up: the receiving part hears that its
    /// reader was dropped, and nobody waits to read any more. The wakers of
    /// those who did, for the caller to drop once it let the part's lock go.
    pub(in crate::v1::streams) fn give_up(&mut self, readers: &mut ReaderWakes) {
        self.receiver.reader_dropped();
        readers.discard(self.take_every_waiter());
    }
}

/// What a read into a buffer gave, as nitori_io's `Read` has it: `0` at
/// the end of the stream or for no room.
pub(in crate::v1::streams) fn read_count<Er>(
    read: Poll<Result<ReadOutcome<NonZeroUsize>, Er>>,
) -> Poll<Result<usize, Er>> {
    read.map_ok(|outcome| match outcome {
        ReadOutcome::Data(copied) => copied.get(),
        ReadOutcome::NoProgress | ReadOutcome::End | ReadOutcome::Wait => 0,
    })
}

/// What a read of a block gave: `None` at the end of the stream.
pub(in crate::v1::streams) fn read_block<X, Er>(
    read: Poll<Result<ReadOutcome<X>, Er>>,
) -> Poll<Result<Option<X>, Er>> {
    read.map_ok(|outcome| match outcome {
        ReadOutcome::Data(chunk) => Some(chunk),
        // invariant: a block read takes no target that can be full
        ReadOutcome::NoProgress | ReadOutcome::End | ReadOutcome::Wait => None,
    })
}

impl<Lc, K, Rs: StreamResets, P> ReceivingEnd<Lc, K, Rs, P> {
    /// The layer ended as `end`: the receiving part hears of it, the
    /// intents of its tickets are withdrawn through `publish`, and the
    /// wakers of the readers that wait are given for the caller to wake once
    /// it let the part's lock go.
    pub(in crate::v1::streams) fn layer_ended<H>(
        &mut self,
        end: LayerEnd<Lc>,
        publish: &mut H,
    ) -> ReaderWakes
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.receiver.layer_ended(end);
        forget_ticket(&mut self.stop, publish);
        forget_ticket(&mut self.max_stream_data, publish);
        self.take_every_waiter()
    }

    /// A MAX_STREAM_DATA of `maximum` was lost: the limit in effect is sent
    /// again while it is no lower (RFC 9000 §13.3).
    pub(in crate::v1::streams) fn max_stream_data_lost(&mut self, maximum: VarInt) {
        if self.receiver.opened_limit() >= maximum {
            self.max_stream_data_lost = true;
        }
    }
}
