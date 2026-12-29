//! The send direction of one stream: the stream sender ([`StreamSender`]),
//! the two policies it consults and the composition that joins them with a
//! send buffer.
//!
//! A stream sender keeps the local state of one stream's send direction: the
//! end state, the peer's stream limit, the write limit end
//! (`write_limit_end`) and the protocol facts that constrain resets. It
//! requires one composition type to fulfil three contracts at once:
//!
//! - [`StreamSendBuffer`], for storage, the written end and the coverage of
//!   connection credit;
//! - [`SendFlowControlPolicy`], for write admission and the
//!   `STREAM_DATA_BLOCKED` signal intent;
//! - [`SendTerminationPolicy`], for automatic end decisions, the write limit,
//!   and the final size of resets the application leaves open.
//!
//! It is generic over the type of its reset target, a [`LocalResetTarget`]:
//! by default [`LocalReset`], the reset of RFC 9000, which a `RESET_STREAM`
//! frame announces.
//!
//! [`SendComposition`](sakuya_stream_v1::send::composition::SendComposition) joins three independent components
//! transparently; a single type may also fulfil several contracts.
//!
//! Each operation takes `&mut self` and runs to completion: an operation has
//! exclusive access to the whole stream sender. The connection send flow
//! controller ([`ConnectionSendFlowController`]) is shared by all streams of
//! the connection; the stream sender holds a shared handle to it, given when
//! it is created, for the operations that reserve connection credit. Nothing
//! here waits: an operation that
//! would have to wait for credit or admission reports that instead
//! ([`WriteOutcome::Wait`](sakuya_stream_v1::send::write::WriteOutcome::Wait)). The sender selects its data by
//! destination and takes acknowledgement, loss and unfulfilled intents by
//! range. Scheduling, wake-ups and the stream writer belong to the connection.
use bytes::Bytes;
use core::marker::PhantomData;
use core::task::Poll;
use sakuya_stream_v1::connection::{LayerEnd, LayerEndedError};
use sakuya_stream_v1::connection_send_credit::ConnectionSendFlowController;
use sakuya_stream_v1::send::flow_control::{
    SendFlowContext, SendFlowControlPolicy, StreamCreditEvent,
};
use sakuya_stream_v1::send::local_reset::{LocalReset, LocalResetTarget};
use sakuya_stream_v1::send::termination::{
    SendTerminationContext, SendTerminationEvent, SendTerminationPolicy,
};
use sakuya_stream_v1::send::write::SharedWriteLimitReason;
use sakuya_stream_v1::send::{
    ConfirmedEnd, EndSource, SendEndState, SendProgress, SendStreamState, SendTerminalState,
    StreamResetError,
};
use sakuya_stream_v1::send_buffer::{SendMarker, StreamSendBuffer};
use sakuya_stream_v1::send_options::SendOptions;
use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;
use sakuya_stream_v1::send_options::urgency::Urgency;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::application_error::ApplicationErrorCode;
use sakuya_wire_v1::stream_id::StreamId;
use std::sync::Arc;

#[cfg(test)]
use sakuya_stream_v1::send::StreamEndFrame;
#[cfg(test)]
use sakuya_stream_v1::send_buffer::{ExposeUsageError, NextSegment, SelectedData};

pub mod finish;
pub mod lending;
pub mod termination;
mod transmission;
pub use transmission::{EnterTerminalStateError, PreparedEndFrame, SenderExposeUsageError};
pub mod write;

/// The stream sender (`StreamSender`): the per-stream send direction state
/// kept at the connection layer.
///
/// `C` is the composition of a [`StreamSendBuffer`], a
/// [`SendFlowControlPolicy`] and a [`SendTerminationPolicy`] that act on this
/// stream and on the same data; `K` is the connection send flow controller
/// that grants the reservations the buffer takes; `Lc` is the type of the
/// connection's local close cause; `T` is the type of the reset target; `B`
/// is the type of the data the buffer stores and `M` that of the marker each
/// write copies onto its data, by default the send options of an
/// [`Urgency`] to [`AnyActiveLinkPath`]. `B` and `M` only name the buffer's
/// types: the sender keeps no value of them.
///
/// Operations are grouped by subject: writing and flushing in [`write`](mod@write),
/// writing into lent storage in [`lending`],
/// close and reset in [`finish`]; peer and feedback facts are applied by the
/// `on_*` methods here.
pub struct StreamSender<
    C,
    K,
    Lc,
    T = LocalReset,
    B = Bytes,
    M = SendOptions<Urgency, AnyActiveLinkPath>,
> where
    C: SendTerminationPolicy<T>,
    K: ConnectionSendFlowController,
    T: LocalResetTarget,
{
    stream_id: StreamId,
    peer_stream_limit: VarInt,
    stream_data_blocked_sent: bool,
    composition: C,
    connection: Arc<K>,
    end: EndPhase<T>,
    stop_sending: StopSending<C::WriteLimitReason>,
    layer_end: Option<LayerEnd<Lc>>,
    /// The bytes that what is lent may still append.
    lent: VarInt,
    loan_owner: Option<Arc<()>>,
    buffered: PhantomData<fn() -> (B, M)>,
}

/// The end of the send direction:
///
/// ```text
/// Open ──close──▶ Closed
/// Open ──close, while storage is lent──▶ Closing ──the last loan is back──▶ Closed
/// Open, Closing, Closed ──reset──▶ Reset ──reset (as the target type allows)──▶ Reset
/// ```
///
/// A terminal state can be entered once an end is committed; afterwards the
/// end no longer changes.
enum EndPhase<T> {
    /// Input is open.
    Open,
    /// The stream was closed while storage was lent ([`lending`]): input is
    /// closed but for what those loans append, and the close is committed
    /// once they are back. No end is committed yet, so a reset goes as from
    /// `Open`.
    Closing {
        /// Who closed the stream.
        source: EndSource,
    },
    /// A view reported bytes that never reached the buffer. The old
    /// offset can neither accept more bytes nor be used for a FIN.
    Damaged,
    /// An end is committed.
    Ended {
        /// The committed end.
        end: CommittedEnd<T>,
        /// The end frames sent so far, kept across a reset that replaces a
        /// close.
        sent: SentEndFrames<T>,
        /// The terminal state, once reached.
        terminal: Option<SendTerminalState>,
    },
}

/// The end frames exposed so far through [`PreparedEndFrame::expose`]. A FIN
/// may be followed by a reset, and a reset frame is exposed again when the
/// reset target changes.
#[derive(Clone, Copy)]
struct SentEndFrames<T> {
    fin: bool,
    /// The reset target whose frame was exposed last.
    last_reset: Option<T>,
}

impl<T: LocalResetTarget> SentEndFrames<T> {
    fn none() -> Self {
        Self {
            fin: false,
            last_reset: None,
        }
    }

    /// An old reset frame cannot confirm a replacement. Only a plain
    /// reset permits completion through a previously sent FIN.
    fn reaches(&self, end: &CommittedEnd<T>, state: SendTerminalState) -> bool {
        match end {
            CommittedEnd::Reset { target, .. } if target.acknowledged_state() == state => {
                self.last_reset == Some(*target)
            }
            _ => self.fin && state == SendTerminalState::DataRecvd,
        }
    }
}

/// A committed close or reset.
#[derive(Clone, Copy)]
enum CommittedEnd<T> {
    Closed {
        final_size: VarInt,
        source: EndSource,
    },
    Reset {
        target: T,
        source: EndSource,
        /// Why the first reset took effect, independent of later targets.
        error: StreamResetError,
    },
}

impl<T: LocalResetTarget> EndPhase<T> {
    fn committed(&self) -> Option<CommittedEnd<T>> {
        match *self {
            Self::Open | Self::Closing { .. } | Self::Damaged => None,
            Self::Ended { end, .. } => Some(end),
        }
    }

    fn end_state(&self) -> SendEndState<T> {
        match self.committed() {
            None => SendEndState::Open,
            Some(CommittedEnd::Closed { final_size, source }) => {
                SendEndState::Closed { final_size, source }
            }
            Some(CommittedEnd::Reset { target, source, .. }) => {
                SendEndState::Reset { target, source }
            }
        }
    }

    fn terminal_state(&self) -> Option<SendTerminalState> {
        match self {
            Self::Open | Self::Closing { .. } | Self::Damaged => None,
            Self::Ended { terminal, .. } => *terminal,
        }
    }
}

/// What the peer's `STOP_SENDING` requested, and the write limit that may
/// follow from it:
///
/// ```text
///                STOP_SENDING                  narrow (only lower)
///   NotReceived ──────────────▶ Received ─────────────────────────▶ Received
///                               (no limit)                         (limit)
/// ```
enum StopSending<R> {
    /// No `STOP_SENDING` arrived.
    NotReceived,
    /// The first `STOP_SENDING` arrived with `error_code`.
    Received {
        /// The error code of the first `STOP_SENDING`.
        error_code: ApplicationErrorCode,
        /// The write limit the termination policy set in response, if any.
        write_limit: Option<WriteLimit<R>>,
    },
}

/// The write limit end and the reason that came with it.
struct WriteLimit<R> {
    end: VarInt,
    reason: SharedWriteLimitReason<R>,
}

impl<C, K, Lc, T, B, M> StreamSender<C, K, Lc, T, B, M>
where
    C: SendTerminationPolicy<T>,
    K: ConnectionSendFlowController,
    T: LocalResetTarget,
{
    /// Creates the send direction of `stream_id`.
    ///
    /// `peer_stream_limit` is the initial stream data limit that the peer's
    /// transport parameters grant this stream, or a later `MAX_STREAM_DATA`
    /// value already in effect. `connection` is the connection send flow
    /// controller shared by the streams of the connection.
    pub fn new(
        stream_id: StreamId,
        peer_stream_limit: VarInt,
        composition: C,
        connection: Arc<K>,
    ) -> Self {
        Self {
            stream_id,
            peer_stream_limit,
            stream_data_blocked_sent: false,
            composition,
            connection,
            end: EndPhase::Open,
            stop_sending: StopSending::NotReceived,
            layer_end: None,
            lent: VarInt::ZERO,
            loan_owner: None,
            buffered: PhantomData,
        }
    }

    /// The stream's ID.
    pub fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    /// The peer's stream data limit currently in effect.
    pub fn peer_stream_limit(&self) -> VarInt {
        self.peer_stream_limit
    }

    /// The committed end. [`SendEndState::Open`] means no FIN or reset
    /// has been committed. This includes a close waiting for lent storage
    /// and a failed view return that could not install a reset. In the
    /// latter case only an explicit reset or layer end can finish the stream.
    pub fn end_state(&self) -> SendEndState<T> {
        self.end.end_state()
    }

    /// Whether the stream was closed and no end is committed yet, since
    /// storage it lent before is still out. Writes fail as on a closed
    /// stream; what the loans append still counts, and the last of them
    /// given back commits the close. If a reported view write was lost,
    /// this returns false even if a close had been waiting. No FIN can
    /// be committed and further writes are refused.
    pub fn is_closing(&self) -> bool {
        matches!(self.end, EndPhase::Closing { .. })
    }

    /// The write limit end, if a termination policy has set one.
    pub fn write_limit_end(&self) -> Option<VarInt> {
        self.write_limit().map(|limit| limit.end)
    }

    /// The reason of the write limit, if one is set.
    pub fn write_limit_reason(&self) -> Option<&SharedWriteLimitReason<C::WriteLimitReason>> {
        self.write_limit().map(|limit| &limit.reason)
    }

    /// The error code of the first `STOP_SENDING` received, if any.
    pub fn stop_sending_code(&self) -> Option<ApplicationErrorCode> {
        match self.stop_sending {
            StopSending::NotReceived => None,
            StopSending::Received { error_code, .. } => Some(error_code),
        }
    }

    /// The terminal state, once reached.
    pub fn terminal_state(&self) -> Option<SendTerminalState> {
        self.end.terminal_state()
    }

    fn write_limit(&self) -> Option<&WriteLimit<C::WriteLimitReason>> {
        match &self.stop_sending {
            StopSending::NotReceived => None,
            StopSending::Received { write_limit, .. } => write_limit.as_ref(),
        }
    }

    /// Whether the layer the stream lives on has ended.
    pub fn is_connection_closed(&self) -> bool {
        self.layer_end.is_some()
    }

    /// The end of the layer, once [`on_layer_ended`](Self::on_layer_ended)
    /// recorded it.
    pub fn layer_end(&self) -> Option<&LayerEnd<Lc>> {
        self.layer_end.as_ref()
    }

    /// The composition of buffer and policies, for inspection.
    pub fn composition(&self) -> &C {
        &self.composition
    }

    /// Mutable access to the composition of buffer and policies.
    pub fn composition_mut(&mut self) -> &mut C {
        &mut self.composition
    }
}

impl<C, K, Lc, T, B, M> StreamSender<C, K, Lc, T, B, M>
where
    T: LocalResetTarget,
    K: ConnectionSendFlowController,
    M: SendMarker,
    C: StreamSendBuffer<B, K::Reservation, M> + SendFlowControlPolicy<T> + SendTerminationPolicy<T>,
{
    /// Observes the first accepted STOP, even while input remains open.
    /// Completion without a STOP resolves to a ready absence.
    ///
    /// # Errors
    ///
    /// Layer end takes precedence over either outcome.
    pub fn stopped(&self) -> Poll<Result<Option<ApplicationErrorCode>, LayerEndedError<Lc>>> {
        self.check_connection_open()?;
        match self.stop_sending_code() {
            Some(code) => Poll::Ready(Ok(Some(code))),
            None if self.terminal_state().is_some() => Poll::Ready(Ok(None)),
            None => Poll::Pending,
        }
    }

    /// Observes only immutable facts about the end of this direction.
    ///
    /// # Errors
    ///
    /// Layer end takes precedence over all send progress.
    pub fn send_progress(&self) -> Result<SendProgress<T::Confirmed>, LayerEndedError<Lc>> {
        self.check_connection_open()?;
        let end = self.end_state();
        let Some(final_size) = end.final_size() else {
            return Ok(SendProgress::Open);
        };
        let Some(state) = self.terminal_state() else {
            return Ok(SendProgress::Fixed { final_size });
        };
        // A FIN can settle a later plain reset. Reliable resets instead
        // reach Data Recvd through their own frame and reliable prefix.
        let end = match end {
            SendEndState::Reset { target, .. } if target.acknowledged_state() == state => {
                ConfirmedEnd::Reset(target.confirmed())
            }
            _ => ConfirmedEnd::Fin,
        };
        Ok(SendProgress::Confirmed { final_size, end })
    }

    /// The written end (`written_end`), as the send buffer keeps it.
    pub fn written_end(&self) -> VarInt {
        self.composition.written_end()
    }

    /// The exposure end (`exposure_end`), as the send buffer keeps it.
    pub fn exposure_end(&self) -> VarInt {
        self.composition.exposure_end()
    }

    /// The state of the send direction ([`SendStreamState`]).
    pub fn send_state(&self) -> SendStreamState {
        let sent = match &self.end {
            EndPhase::Ended {
                terminal: Some(state),
                ..
            } => {
                return match state {
                    SendTerminalState::DataRecvd => SendStreamState::DataRecvd,
                    SendTerminalState::ResetRecvd => SendStreamState::ResetRecvd,
                };
            }
            EndPhase::Ended { sent, .. } => *sent,
            EndPhase::Open | EndPhase::Closing { .. } | EndPhase::Damaged => SentEndFrames::none(),
        };
        match sent.last_reset.map(|target| target.acknowledged_state()) {
            Some(SendTerminalState::ResetRecvd) => SendStreamState::ResetSent,
            Some(SendTerminalState::DataRecvd) => SendStreamState::DataSent,
            None if sent.fin => SendStreamState::DataSent,
            None if self.stream_data_blocked_sent || self.exposure_end() > VarInt::ZERO => {
                SendStreamState::Send
            }
            None => SendStreamState::Ready,
        }
    }

    /// The reliable size (`reliable_size`): the end up to which data must
    /// still be delivered reliably.
    ///
    /// It follows the written end while input is open, equals the final size
    /// after a close, and is the reliable size of the reset target after a
    /// reset.
    pub fn reliable_size(&self) -> VarInt {
        match self.end_state() {
            SendEndState::Open => self.written_end(),
            SendEndState::Closed { final_size, .. } => final_size,
            SendEndState::Reset { target, .. } => target.reliable_size(),
        }
    }

    /// Applies a `MAX_STREAM_DATA` value: the peer's stream limit becomes the
    /// larger of the current limit and `limit`.
    ///
    /// A growth is reported to the flow-control policy.
    pub fn on_max_stream_data(&mut self, limit: VarInt) {
        if limit <= self.peer_stream_limit {
            return;
        }
        let previous_limit = core::mem::replace(&mut self.peer_stream_limit, limit);
        self.notify_flow_control(StreamCreditEvent::PeerStreamLimitIncreased {
            previous_limit,
            current_limit: limit,
        });
    }

    /// Applies a `STOP_SENDING` frame with `error_code` that protocol
    /// validation has accepted for this stream.
    ///
    /// The request is recorded and given to the termination policy, which
    /// decides whether and how to end the stream; receiving it changes
    /// nothing else. Ignored after protocol completion or layer end.
    pub fn on_stop_sending(&mut self, error_code: ApplicationErrorCode) {
        if self.is_connection_closed() || self.terminal_state().is_some() {
            return;
        }
        if let StopSending::NotReceived = self.stop_sending {
            self.stop_sending = StopSending::Received {
                error_code,
                write_limit: None,
            };
        }
        self.dispatch_termination(SendTerminationEvent::StopSendingReceived { error_code });
    }

    /// Records that the application gave up its stream writer.
    ///
    /// The termination policy decides what follows. Data already accepted and
    /// its reliable delivery stay with the stream sender either way. It is not
    /// asked while a close waits for lent storage
    /// ([`is_closing`](Self::is_closing)): the stream was closed before, and
    /// that close stays. A failed view return that could not install
    /// a reset has already reported abandonment and is not retried.
    pub fn on_writer_abandoned(&mut self) {
        if matches!(self.end, EndPhase::Closing { .. } | EndPhase::Damaged) {
            return;
        }
        self.dispatch_termination(SendTerminationEvent::WriterAbandoned);
    }

    /// Records that the layer the stream lives on has ended as `end`.
    ///
    /// The connection side calls this on every stream in the poll in which
    /// the layer is removed, whichever the cause; the stream never reads the
    /// end from anywhere else. A rejected 0-RTT attempt and a closed
    /// connection act the same on the stream and differ only in the value
    /// the errors carry.
    ///
    /// Every later operation fails with a [`LayerEndedError`] that carries
    /// `end`; results returned before are not changed. Only the first end is
    /// kept; a later call has no effect.
    pub fn on_layer_ended(&mut self, end: LayerEnd<Lc>) {
        if self.is_connection_closed() {
            return;
        }
        self.layer_end = Some(end);
        self.dispatch_termination(SendTerminationEvent::ConnectionClosed);
    }

    /// The limit to carry in a `STREAM_DATA_BLOCKED` frame, if the
    /// flow-control policy currently wants one sent.
    ///
    /// The limit is the current peer stream limit, never a value of the
    /// policy's choosing. Only open input can be blocked by this limit,
    /// even if a loan still delays the FIN ([RFC 9000 §13.3]). Querying
    /// neither consumes the intent nor counts as sending.
    ///
    /// [RFC 9000 §13.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-13.3
    pub fn stream_data_blocked_limit(&self) -> Option<VarInt> {
        let allowed = !self.is_connection_closed() && matches!(self.end, EndPhase::Open);
        (allowed
            && self
                .composition
                .wants_stream_data_blocked(&self.flow_context()))
        .then_some(self.peer_stream_limit)
    }

    /// Records that a `STREAM_DATA_BLOCKED` frame carrying
    /// `stream_data_limit` was sent.
    ///
    /// Every sending is reported, also of a value sent before.
    pub fn on_stream_data_blocked_sent(&mut self, stream_data_limit: VarInt) {
        self.stream_data_blocked_sent = true;
        self.notify_flow_control(StreamCreditEvent::StreamBlockedSignalSent { stream_data_limit });
    }

    /// Records that a `STREAM_DATA_BLOCKED` frame carrying
    /// `stream_data_limit` was declared lost; the flow-control policy decides
    /// whether another is wanted.
    pub fn on_stream_data_blocked_lost(&mut self, stream_data_limit: VarInt) {
        self.notify_flow_control(StreamCreditEvent::StreamBlockedSignalLost { stream_data_limit });
    }

    /// Records that a `STREAM_DATA_BLOCKED` frame carrying
    /// `stream_data_limit` was acknowledged.
    ///
    /// The value is the one the acknowledged frame carried, not the current
    /// limit; it does not promise that the peer raises its limit.
    pub fn on_stream_data_blocked_acknowledged(&mut self, stream_data_limit: VarInt) {
        self.notify_flow_control(StreamCreditEvent::StreamBlockedSignalAcknowledged {
            stream_data_limit,
        });
    }

    /// Fails once the layer has ended.
    fn check_connection_open(&self) -> Result<(), LayerEndedError<Lc>> {
        match &self.layer_end {
            Some(end) => Err(LayerEndedError::new(end.clone())),
            None => Ok(()),
        }
    }

    fn flow_context(&self) -> SendFlowContext<T> {
        SendFlowContext::new(
            self.stream_id,
            self.written_end(),
            self.exposure_end(),
            self.peer_stream_limit,
            self.write_limit_end(),
            self.end_state(),
            self.terminal_state(),
        )
    }

    fn termination_context(&self) -> SendTerminationContext<T> {
        SendTerminationContext::new(
            self.stream_id,
            self.written_end(),
            self.exposure_end(),
            self.reliable_size(),
            self.end_state(),
            self.stop_sending_code(),
            self.write_limit_end(),
            self.terminal_state(),
            self.is_connection_closed(),
        )
    }

    fn notify_flow_control(&mut self, event: StreamCreditEvent) {
        let context = self.flow_context();
        self.composition.on_flow_event(event, &context);
    }

    /// Gives `event` to the termination policy and commits its decision.
    ///
    /// A committed decision is reported back to the policy as a further event,
    /// which may lead to another decision. Every decision that changes
    /// anything moves the end state, the reliable size or the write limit
    /// strictly in its only permitted direction, so the chain ends; a decision
    /// that changes nothing ends it.
    fn dispatch_termination(&mut self, mut event: SendTerminationEvent) {
        if matches!(self.end, EndPhase::Damaged)
            && !matches!(
                event,
                SendTerminationEvent::WriterAbandoned | SendTerminationEvent::ConnectionClosed
            )
        {
            return;
        }
        loop {
            let context = self.termination_context();
            let action = self.composition.on_termination_event(event, &context);
            match self.apply_termination_action(action) {
                Some(receipt) => event = receipt,
                None => return,
            }
        }
    }
}

#[cfg(test)]
mod observation_tests;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
