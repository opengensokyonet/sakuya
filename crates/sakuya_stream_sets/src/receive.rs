//! The stream receive component: the per-stream receive direction of a
//! connection.
//!
//! A [`StreamReceiver`] takes the frames that affect the receive direction of
//! one stream — STREAM, the peer's resets and `STREAM_DATA_BLOCKED` — already
//! parsed and attributed to the stream, and the operations of the stream
//! reader: reads, the local STOP request and the reader being dropped. It
//! composes three contracts that one type `C` implements: the receive buffer
//! ([`StreamReceiveBuffer`]), the receive flow control policy
//! ([`ReceiveFlowControlPolicy`]) and the receive termination policy
//! ([`ReceiveTerminationPolicy`]). The type may hold three independent
//! components or let the buffer double as the flow control policy; it must
//! make them work on the same stream. [`ReceiveComposition`](sakuya_stream_v1::receive::composition::ReceiveComposition)
//! joins three independent components.
//!
//! The receiver is also generic over the type `F` of its reset facts, a
//! [`RemoteResetFacts`]: what a reset of the peer states and how far the peer
//! still owes data after it. [`RemoteReset`], the default, is the reset of
//! RFC 9000, delivered with
//! [`on_reset_stream`](StreamReceiver::on_reset_stream). Other kinds of reset
//! come in through [`on_remote_reset`](StreamReceiver::on_remote_reset).
//!
//! # Exclusive operations
//!
//! Every method takes `&mut self`: one operation has the whole receive
//! direction to itself, and buffer and policy calls happen inside it. A frame
//! is checked before anything changes: the component works out the accounted
//! end the frame would reach from the buffer's current one, checks the final
//! size rules and the stream limit, and records the increase with the
//! [`ConnectionReceiveFlowController`] passed in; only a frame that passed
//! every check is handed to the receive buffer. A frame that fails a check
//! leaves nothing of itself behind.
//!
//! # Violations and the end of the layer
//!
//! The frame methods return the violations of their own frame (see
//! [`violation`](sakuya_stream_v1::receive::violation)) and keep no failure the application can see. After a
//! violation the stream waits for its layer to end
//! ([`layer_ended`](StreamReceiver::layer_ended)). In between, the stream exposes no new
//! result to the application: a read does not complete, and further frames
//! are ignored. Once the layer has ended, every operation of the application
//! fails with [`LayerEndedError`], which carries the end. The connection side
//! hands the end to each stream when it removes the layer; a stream never
//! reads it from anywhere.
//!
//! # Three independent dimensions
//!
//! - Remote end facts: the final size (kept by the buffer) and the reset
//!   facts, which the first reset establishes and later ones are merged into
//!   ([`RemoteResetFacts::merge`]). They say how far the peer still owes data
//!   ([`RemoteResetFacts::owed_end`]); a `RESET_STREAM` owes nothing.
//! - Local delivery limits: the data acceptance limit (`acceptance_limit`),
//!   which bounds the new payload the buffer keeps, and the delivery limit
//!   (`delivery_limit`), which bounds delivery to the application. Each
//!   follows reception ([`BoundaryMode::Following`]) until the receive
//!   termination policy fixes it ([`BoundaryMode::Fixed`]); a fixed limit can
//!   only stay or tighten.
//! - The committed read result: once a read has returned end of stream or a
//!   terminal error, later frames do not change it.
//!
//! What the peer still owes is not a local truncation: it says which gaps
//! are still worth waiting for, never how far delivery may go.
//!
//! Waiting and waking, the asynchronous reader, sending `STOP_SENDING` and
//! `MAX_STREAM_DATA`, and propagating connection errors are left to the
//! surrounding composition; this module offers the synchronous entry points
//! they call. The limit actions ([`BoundaryAction`](sakuya_stream_v1::receive::termination::BoundaryAction)) are
//! provisional.
//!
//! [`StreamReceiveBuffer`]: sakuya_stream_v1::receive_buffer::StreamReceiveBuffer
use sakuya_stream_v1::connection::{LayerEnd, LayerEndedError};
use sakuya_stream_v1::connection_receive_flow::{
    ConnectionReceiveFlowController, RecordReleaseError, RecordUsageError,
};
use sakuya_stream_v1::receive::flow_control::{
    ReceiveFlowControlPolicy, ReceiveFlowEvent, ReceiveFlowView,
};
use sakuya_stream_v1::receive::read::{ReadError, SharedTerminationReason};
use sakuya_stream_v1::receive::remote_reset::{RemoteReset, RemoteResetFacts};
use sakuya_stream_v1::receive::termination::{
    ReceiveTerminationPolicy, ResetPresentation, TerminationEvent, TerminationView,
};
use sakuya_stream_v1::receive::violation::{
    ConflictSnafu, FinalSizeBelowReceivedError, OnRemoteResetError, OnResetStreamError,
    OnStreamFrameError, StreamLimitExceededError,
};
use sakuya_stream_v1::receive::{BoundaryMode, ReceiveStreamState};
use sakuya_stream_v1::receive_buffer::{StreamDataInput, StreamReceiveBuffer, offset_add, span};
use sakuya_stream_v1::stream_end::{BeyondFinalSizeError, FinalSizeChangeError};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::application_error::ApplicationErrorCode;
use sakuya_wire_v1::frame::{reset_stream::ResetStreamFrame, stream::StreamFrame};
use snafu::ResultExt;

mod abort;
pub mod flow_control;
pub mod read;
pub mod stop;
pub mod termination;

/// A local reason, and the event during which it took effect.
///
/// `X` is the change a later reset can make to the reset facts
/// ([`RemoteResetFacts::Change`]), which the event may carry.
#[derive(Debug)]
struct Applied<R, X> {
    reason: SharedTerminationReason<R>,
    trigger: TerminationEvent<X>,
}

impl<R, X: Clone> Clone for Applied<R, X> {
    fn clone(&self) -> Self {
        Self {
            reason: self.reason.clone(),
            trigger: self.trigger.clone(),
        }
    }
}

/// A local delivery limit with the reason it was fixed for.
#[derive(Clone, Debug)]
enum Boundary<R, X> {
    Following,
    Fixed {
        limit: VarInt,
        applied: Applied<R, X>,
    },
}

impl<R, X> Boundary<R, X> {
    fn mode(&self) -> BoundaryMode {
        match self {
            Self::Following => BoundaryMode::Following,
            Self::Fixed { limit, .. } => BoundaryMode::Fixed(*limit),
        }
    }

    fn limit(&self) -> VarInt {
        self.mode().effective_limit()
    }
}

/// The local STOP request:
///
/// ```text
///                  stop(code)               sent
///   NotRequested ──────────────▶ Pending ─────────▶ Sent
/// ```
#[derive(Clone, Copy, Debug)]
enum StopRequest {
    /// No request is installed.
    NotRequested,
    /// A request with this code is installed and not yet sent.
    Pending(ApplicationErrorCode),
    /// The request with this code was sent.
    Sent(ApplicationErrorCode),
}

impl StopRequest {
    fn code(self) -> Option<ApplicationErrorCode> {
        match self {
            Self::NotRequested => None,
            Self::Pending(code) | Self::Sent(code) => Some(code),
        }
    }
}

/// What happened to the receive buffer and its payload:
///
/// ```text
///          destroy (policy, reader drop, end or terminal error, connection closed)
///   Live ──────────────────────────────────────────────────────────────────────▶ Destroyed
/// ```
///
/// A destroyed buffer keeps its first cause. Which ranges arrived is lost with
/// the data and not kept from then on: the flow-control credit is released, so
/// it would no longer bound what out-of-order frames make the stream keep (RFC
/// 9000 §21.7). Only how far the data had arrived without a gap stays.
#[derive(Clone, Debug)]
enum BufferPhase<R, X> {
    /// The buffer holds payload for delivery.
    Live,
    /// The buffer was destroyed.
    Destroyed(Destruction<R, X>),
}

/// How far the end of the layer has reached this stream:
///
/// ```text
///            frame violation                 layer_ended
///   Open ───────────────────▶ Violated ───────────────────────▶ Closed
///     │                                                           ▲
///     └──────────────────── layer_ended ────────────────────┘
/// ```
///
/// `Violated` is the stream between a violation returned by a frame method
/// and the connection's closure: the caller is closing the connection with
/// the violation, and the stream exposes no new result to the application
/// meanwhile. `Closed` is final: the closure is the highest-priority result
/// of every later operation, and the buffer is destroyed.
#[derive(Clone, Debug)]
enum ConnectionPhase<Lc> {
    /// Nothing ended the connection as far as this stream knows.
    Open,
    /// A frame violated the protocol; the stream waits for the connection to
    /// close.
    Violated,
    /// The layer ended; the first end is kept.
    Closed(LayerEndedError<Lc>),
}

/// Why the receive buffer was destroyed.
#[derive(Clone, Debug)]
enum Destruction<R, X> {
    /// The receive termination policy destroyed it for this reason.
    Policy(Applied<R, X>),
    /// The mechanism destroyed it: the reader was dropped, or a read
    /// committed the end of the stream or a terminal error.
    Forced,
}

/// The reader and its result; abandoning reception commits a terminal
/// error of its own:
///
/// ```text
///          end or terminal error                 drop
///   Open ────────────────────────▶ Committed ───────────▶ ReaderDropped
///     │                                                    ▲ (committed)
///     └──────────────────────── drop ──────────────────────┘ (not committed)
/// ```
#[derive(Clone, Debug)]
enum Reading<R, Lc, F: RemoteResetFacts> {
    /// The reader may read; no result is committed.
    Open,
    /// A read committed this result; repeated reads return it.
    Committed(Committed<R, Lc, F>),
    /// The reader was dropped; no more reads happen.
    ReaderDropped {
        /// What read result, if any, was committed before the reader dropped.
        committed: CommittedBeforeDrop,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommittedBeforeDrop {
    None,
    DataRead,
    ResetRead,
    LocalReason,
}

#[derive(Clone, Debug)]
enum Committed<R, Lc, F: RemoteResetFacts> {
    End {
        abandoned: Option<ApplicationErrorCode>,
    },
    Error(ReadError<R, Lc, F>),
}

/// The receive direction of one stream.
///
/// `C` implements the receive buffer, the receive flow control policy and
/// the receive termination policy for this stream. `Lc` is the type of the
/// connection's local close cause. `F` is the type of the reset facts the
/// stream keeps; it decides which resets the stream takes.
/// See the [module documentation](self) for the processing model.
#[derive(Debug)]
pub struct StreamReceiver<C: ReceiveTerminationPolicy<F>, Lc, F: RemoteResetFacts = RemoteReset> {
    parts: C,
    opened_limit: VarInt,
    buffer: BufferPhase<C::Reason, F::Change>,
    connection: ConnectionPhase<Lc>,
    /// How far data arrived without a gap while the buffer took it; a release
    /// does not move it back.
    received_end: VarInt,
    reset: Option<F>,
    acceptance: Boundary<C::Reason, F::Change>,
    delivery: Boundary<C::Reason, F::Change>,
    reading: Reading<C::Reason, Lc, F>,
    stop: StopRequest,
    data_complete_notified: bool,
    reset_presentation: ResetPresentation,
    released_reported: VarInt,
    received_zero_rtt: bool,
}

impl<C, Lc> StreamReceiver<C, Lc, RemoteReset>
where
    C: StreamReceiveBuffer + ReceiveFlowControlPolicy + ReceiveTerminationPolicy<RemoteReset>,
{
    /// Processes a `RESET_STREAM` frame of the stream.
    ///
    /// The first one establishes the reset facts. A later one changes
    /// nothing, also when it states another error code: the first code is
    /// kept. What remains deliverable is up to the receive termination
    /// policy; reading stops at the first gap. As for
    /// [`on_stream_frame`](Self::on_stream_frame), a violating frame leaves
    /// no trace, and a frame after a violation or after the connection
    /// closed is ignored.
    ///
    /// # Errors
    ///
    /// [`OnResetStreamError`] if this frame violates the protocol; the caller
    /// must close the connection with its
    /// [`transport_error_code`](OnResetStreamError::transport_error_code).
    pub fn on_reset_stream(
        &mut self,
        frame: ResetStreamFrame,
        connection: &mut ConnectionReceiveFlowController,
    ) -> Result<(), OnResetStreamError> {
        self.on_remote_reset(frame, connection)
            .map_err(|error| match error {
                OnRemoteResetError::Violation { source } => source,
                OnRemoteResetError::Conflict { source } => match source {},
            })
    }
}

impl<C, Lc, F> StreamReceiver<C, Lc, F>
where
    C: StreamReceiveBuffer + ReceiveFlowControlPolicy + ReceiveTerminationPolicy<F>,
    F: RemoteResetFacts,
{
    /// Creates the receive direction of a stream from its components and the
    /// stream limit the peer may already use.
    ///
    /// `initial_limit` is the initial stream limit this endpoint advertised
    /// for streams of this type in its transport parameters, combined with
    /// any later increase that already applies.
    pub fn new(parts: C, initial_limit: VarInt) -> Self {
        Self {
            parts,
            opened_limit: initial_limit,
            buffer: BufferPhase::Live,
            connection: ConnectionPhase::Open,
            received_end: VarInt::ZERO,
            reset: None,
            acceptance: Boundary::Following,
            delivery: Boundary::Following,
            reading: Reading::Open,
            stop: StopRequest::NotRequested,
            data_complete_notified: false,
            reset_presentation: ResetPresentation::default(),
            released_reported: VarInt::ZERO,
            received_zero_rtt: false,
        }
    }

    /// The components.
    pub fn parts(&self) -> &C {
        &self.parts
    }

    /// The highest stream limit that may be visible to the peer.
    pub fn opened_limit(&self) -> VarInt {
        self.opened_limit
    }

    /// The reset facts, once a reset has been received.
    pub fn remote_reset(&self) -> Option<F> {
        self.reset
    }

    /// The end of the layer, once
    /// [`layer_ended`](Self::layer_ended) recorded it.
    pub fn closed(&self) -> Option<&LayerEndedError<Lc>> {
        match &self.connection {
            ConnectionPhase::Closed(closed) => Some(closed),
            ConnectionPhase::Open | ConnectionPhase::Violated => None,
        }
    }

    /// Whether a STREAM frame of the stream arrived in a 0-RTT packet: data
    /// that the peer sent before the handshake completed and that can be
    /// replayed (RFC 9001 §9.2). Once set, it stays set.
    ///
    /// The receiver does not see the packet a frame came in; the
    /// connection side marks it with
    /// [`mark_received_zero_rtt`](Self::mark_received_zero_rtt).
    pub fn received_zero_rtt(&self) -> bool {
        self.received_zero_rtt
    }

    /// Records that a STREAM frame of the stream arrived in a 0-RTT packet;
    /// see [`received_zero_rtt`](Self::received_zero_rtt).
    pub fn mark_received_zero_rtt(&mut self) {
        self.received_zero_rtt = true;
    }

    /// The data acceptance limit (`acceptance_limit`).
    pub fn acceptance_limit(&self) -> BoundaryMode {
        self.acceptance.mode()
    }

    /// The delivery limit (`delivery_limit`).
    pub fn delivery_limit(&self) -> BoundaryMode {
        self.delivery.mode()
    }

    /// Whether the receive direction is in a terminal state: it owes the
    /// protocol nothing more, and the application has its last result.
    ///
    /// The application part is done once a read committed the end of the
    /// stream or a terminal error, or the reader was dropped. The protocol
    /// part is then done once the final size is known and no STOP request
    /// waits to be sent, whether or not every byte arrived: nobody takes the
    /// data, no frame can change the final size or the stream's share of the
    /// connection's flow control, and no `MAX_STREAM_DATA` or `STOP_SENDING`
    /// is due.
    ///
    /// Once true, it stays true unless a STOP request is installed after it.
    pub fn is_terminal(&self) -> bool {
        (self.is_result_committed() || self.is_reader_dropped())
            && (self.stop_not_needed().is_some()
                || self.parts.final_size().is_some()
                    && !matches!(self.stop, StopRequest::Pending(_)))
    }

    /// Whether reading ended: a read returned the end of the stream or a
    /// terminal error, such as the peer's reset, this side abandoned reading
    /// or dropped the reader, or the layer ended. No read gives data any
    /// more.
    ///
    /// An end or a reset that arrived and that no read returned yet does not
    /// count. Unlike [`is_terminal`](Self::is_terminal), this says nothing of
    /// what the protocol still owes: a STOP request may wait to be sent.
    pub fn is_reading_ended(&self) -> bool {
        self.closed().is_some() || self.is_result_committed() || self.is_reader_dropped()
    }

    /// The state of the receive direction ([`ReceiveStreamState`]).
    pub fn receive_state(&self) -> ReceiveStreamState {
        match &self.reading {
            Reading::Committed(Committed::End { .. })
            | Reading::ReaderDropped {
                committed: CommittedBeforeDrop::DataRead,
            } => return ReceiveStreamState::DataRead,
            Reading::Committed(Committed::Error(ReadError::Reset { reset, .. })) => {
                return if reset.owed_end() > VarInt::ZERO || reset.acts_as_fin() {
                    ReceiveStreamState::DataRead
                } else {
                    ReceiveStreamState::ResetRead
                };
            }
            Reading::ReaderDropped {
                committed: CommittedBeforeDrop::ResetRead,
            } => return ReceiveStreamState::ResetRead,
            Reading::Committed(Committed::Error(_))
            | Reading::Open
            | Reading::ReaderDropped {
                committed: CommittedBeforeDrop::None | CommittedBeforeDrop::LocalReason,
            } => {}
        }
        match self.reset {
            Some(reset) if reset.owed_end() > VarInt::ZERO || reset.acts_as_fin() => {
                if self.received_end >= reset.owed_end() {
                    ReceiveStreamState::DataRecvd
                } else {
                    ReceiveStreamState::SizeKnown
                }
            }
            Some(_)
                if self.fully_received()
                    && self.reset_presentation == ResetPresentation::Suppress =>
            {
                ReceiveStreamState::DataRecvd
            }
            Some(_) => ReceiveStreamState::ResetRecvd,
            None if self.fully_received() => ReceiveStreamState::DataRecvd,
            None if self.parts.final_size().is_some() => ReceiveStreamState::SizeKnown,
            None => ReceiveStreamState::Recv,
        }
    }

    /// Whether the stream still takes frames: no violation was returned and
    /// the connection has not closed.
    fn takes_frames(&self) -> bool {
        matches!(self.connection, ConnectionPhase::Open)
    }

    fn is_violated(&self) -> bool {
        matches!(self.connection, ConnectionPhase::Violated)
    }

    fn is_destroyed(&self) -> bool {
        !matches!(self.buffer, BufferPhase::Live)
    }

    fn is_reader_dropped(&self) -> bool {
        matches!(self.reading, Reading::ReaderDropped { .. })
    }

    fn is_result_committed(&self) -> bool {
        match self.reading {
            Reading::Open => false,
            Reading::Committed(_) => true,
            Reading::ReaderDropped { committed } => committed != CommittedBeforeDrop::None,
        }
    }

    /// Processes a STREAM frame of the stream.
    ///
    /// The Stream ID has already chosen this receiver, and the widths of the
    /// fields and the Length field play no part.
    ///
    /// The part of the data below both local limits goes to the receive
    /// buffer; the frame's offset, end and FIN are processed in full. The
    /// data is borrowed for the call only: the receiver's type does not
    /// mention `'f`, so the buffer copies what it keeps. Every check runs
    /// before anything changes, so a frame that violates the protocol leaves
    /// no trace in the buffer, the policies or the connection's flow
    /// control.
    ///
    /// Once a frame has returned a violation, or the connection has closed,
    /// the connection is closing and the frame cannot change its outcome: this
    /// and the other frame methods then do nothing and return `Ok(())`.
    ///
    /// # Errors
    ///
    /// [`OnStreamFrameError`] if this frame violates the protocol; the caller
    /// must close the connection with its
    /// [`transport_error_code`](OnStreamFrameError::transport_error_code).
    /// The stream then exposes no new result to the application until
    /// [`layer_ended`](Self::layer_ended).
    pub fn on_stream_frame<L>(
        &mut self,
        frame: StreamFrame<&[u8], L>,
        connection: &mut ConnectionReceiveFlowController,
    ) -> Result<(), OnStreamFrameError> {
        if !self.takes_frames() {
            return Ok(());
        }
        self.accept_stream_frame(frame, connection)
            .inspect_err(|_| self.connection = ConnectionPhase::Violated)
    }

    /// Processes a reset of the stream by the peer: a frame that states
    /// reset facts of type `F`.
    ///
    /// This is the entry point of every kind of reset; the methods named
    /// after a frame call it. `frame` is converted to the facts it states;
    /// the first reset establishes the facts of the stream and a later one is
    /// merged into them ([`RemoteResetFacts::merge`]). The receive
    /// termination policy observes [`TerminationEvent::RemoteReset`] or
    /// [`TerminationEvent::ResetChanged`]. Every check runs before anything
    /// changes: as for [`on_stream_frame`](Self::on_stream_frame), a
    /// violating frame leaves no trace, and a frame after a violation or
    /// after the connection closed is ignored.
    ///
    /// # Errors
    ///
    /// [`OnRemoteResetError`] if this frame violates the protocol; the caller
    /// must close the connection. The checks run in the order of the
    /// variants, except that the limits of flow control come last.
    pub fn on_remote_reset<T: Into<F>>(
        &mut self,
        frame: T,
        connection: &mut ConnectionReceiveFlowController,
    ) -> Result<(), OnRemoteResetError<F::Conflict>> {
        if !self.takes_frames() {
            return Ok(());
        }
        self.accept_reset(frame, connection)
            .inspect_err(|_| self.connection = ConnectionPhase::Violated)
    }

    /// Processes a `STREAM_DATA_BLOCKED` frame of the stream: the receive
    /// flow control policy observes it. It grants nothing by itself.
    ///
    /// The policy does not observe it once a violation was returned or the
    /// connection has closed.
    pub fn on_stream_data_blocked(&mut self, limit: VarInt) {
        if self.takes_frames() {
            self.notify_flow(ReceiveFlowEvent::PeerBlocked { limit });
        }
    }

    /// Records that the layer the stream lives on has ended as `end`.
    ///
    /// The connection side calls this on every stream in the poll in which
    /// the layer is removed, whichever the cause, and also for a stream that
    /// returned a violation. A rejected 0-RTT attempt and a closed connection
    /// act the same on the stream and differ only in the value the errors
    /// carry. Later operations of the application fail with
    /// [`LayerEndedError`], carrying `end`. The receive buffer is destroyed.
    /// Only the first end is kept; a later call has no effect.
    pub fn layer_ended(&mut self, end: LayerEnd<Lc>) {
        if self.closed().is_some() {
            return;
        }
        self.shut_down(LayerEndedError::new(end));
    }

    /// Records that the stream reader was dropped.
    ///
    /// The reader loses the only read access: the receive buffer is
    /// destroyed whatever the receive termination policy says, and the policy
    /// then observes [`TerminationEvent::ReaderDropped`]. The receive
    /// direction keeps its protocol duties — final size, flow control, a
    /// pending STOP — until the protocol lets it go
    /// ([`is_terminal`](Self::is_terminal)); whether the data still missing
    /// arrives is not one of them. Reads after this call fail with
    /// [`ReadError::ReaderDropped`].
    pub fn reader_dropped(&mut self) {
        let committed = match &self.reading {
            Reading::Open => CommittedBeforeDrop::None,
            Reading::Committed(Committed::End { .. }) => CommittedBeforeDrop::DataRead,
            Reading::Committed(Committed::Error(ReadError::Reset { reset, .. })) => {
                if reset.owed_end() > VarInt::ZERO || reset.acts_as_fin() {
                    CommittedBeforeDrop::DataRead
                } else {
                    CommittedBeforeDrop::ResetRead
                }
            }
            Reading::Committed(Committed::Error(_)) => CommittedBeforeDrop::LocalReason,
            Reading::ReaderDropped { .. } => return,
        };
        self.reading = Reading::ReaderDropped { committed };
        self.destroy_buffer(Destruction::Forced);
        self.notify_flow(ReceiveFlowEvent::ReaderDropped);
        self.notify_termination(TerminationEvent::ReaderDropped);
    }

    /// Adds to the connection's released progress what this stream released
    /// since the last report.
    ///
    /// The stream's released progress is its accounted end less the bytes it
    /// still holds for delivery to the application: delivered data, data
    /// beyond a fixed delivery limit and everything after the buffer was
    /// destroyed count as released. Frame processing reports by itself;
    /// reads do not, since they do not see the connection. Nothing is
    /// reported after the connection closed.
    ///
    /// # Errors
    ///
    /// [`RecordReleaseError`] if `connection` has not recorded the usage this
    /// stream releases, which happens when the stream's input was accounted
    /// with another controller; nothing is reported then. Frame processing
    /// leaves such a report for the next call of this method.
    pub fn report_release(
        &mut self,
        connection: &mut ConnectionReceiveFlowController,
    ) -> Result<(), RecordReleaseError> {
        if self.closed().is_some() {
            return Ok(());
        }
        let progress = self.release_progress();
        if let Some(increase) = progress.checked_sub(self.released_reported)
            && increase > VarInt::ZERO
        {
            connection.record_release(increase)?;
            self.released_reported = progress;
        }
        Ok(())
    }

    fn accept_stream_frame<L>(
        &mut self,
        frame: StreamFrame<&[u8], L>,
        connection: &mut ConnectionReceiveFlowController,
    ) -> Result<(), OnStreamFrameError> {
        let offset = frame.data_offset();
        let fin = frame.fin();
        let data = frame.into_data();
        // invariant: a STREAM frame's data ends at 2^62 - 1 at most, which
        // its constructors and its read check.
        let end =
            offset_add(offset, data.len()).expect("a STREAM frame's data ends within 2^62 - 1");
        let old_accounted = self.parts.accounted_end();
        check_stream_final_size(self.parts.final_size(), old_accounted, end, fin)?;
        // The receive buffer contract: the accounted end is the maximum of
        // every end it has been given.
        let accounted_end = old_accounted.max(end);
        self.account::<OnStreamFrameError>(old_accounted, accounted_end, connection)?;
        // The frame passed every check: nothing below fails.
        let payload = self.accepted_payload(offset, data);
        let input = match StreamDataInput::new(offset, end, fin, payload) {
            Ok(input) => input,
            // invariant: the accepted payload is a prefix of the frame data,
            // which ends at `end`.
            Err(error) => unreachable!("accepted payload passes the frame: {error}"),
        };
        self.parts.receive_data(input);
        self.received_end = self.received_end.max(self.parts.contiguous_end());
        debug_assert_eq!(self.parts.accounted_end(), accounted_end);
        self.after_input(None, connection);
        Ok(())
    }

    fn accept_reset<T: Into<F>>(
        &mut self,
        frame: T,
        connection: &mut ConnectionReceiveFlowController,
    ) -> Result<(), OnRemoteResetError<F::Conflict>> {
        let stated: F = frame.into();
        debug_assert!(stated.owed_end() <= stated.final_size());
        let final_size = stated.final_size();
        let old_accounted = self.parts.accounted_end();
        check_reset_final_size(self.parts.final_size(), old_accounted, final_size)?;
        let (facts, event) = match self.reset {
            None => (stated, Some(TerminationEvent::RemoteReset)),
            Some(known) => match known.merge(stated).context(ConflictSnafu)? {
                Some((facts, change)) => {
                    debug_assert!(facts.final_size() == known.final_size());
                    debug_assert!(facts.owed_end() <= facts.final_size());
                    (facts, Some(TerminationEvent::ResetChanged(change)))
                }
                None => (known.without_change(stated), None),
            },
        };
        // The receive buffer contract: the accounted end is the maximum of
        // every final size it has been given.
        let accounted_end = old_accounted.max(final_size);
        self.account::<OnResetStreamError>(old_accounted, accounted_end, connection)?;
        // The frame passed every check: nothing below fails.
        self.parts.receive_final_size(final_size);
        debug_assert_eq!(self.parts.accounted_end(), accounted_end);
        self.reset = Some(facts);
        self.after_input(event, connection);
        Ok(())
    }

    /// Checks the stream limit against the accounted end a frame would reach
    /// and records the increase over `old_accounted` with the connection.
    ///
    /// The connection is charged last and only when every check passed, so a
    /// failure leaves it unchanged.
    fn account<E>(
        &self,
        old_accounted: VarInt,
        accounted_end: VarInt,
        connection: &mut ConnectionReceiveFlowController,
    ) -> Result<(), E>
    where
        E: From<StreamLimitExceededError> + From<RecordUsageError>,
    {
        StreamLimitExceededError::check(accounted_end, self.opened_limit)?;
        connection.record_usage(accounted_end.saturating_sub(old_accounted))?;
        Ok(())
    }

    fn after_input(
        &mut self,
        event: Option<TerminationEvent<F::Change>>,
        connection: &mut ConnectionReceiveFlowController,
    ) {
        self.notify_flow(ReceiveFlowEvent::Received);
        if let Some(event) = event {
            self.notify_termination(event);
        }
        if !self.data_complete_notified && self.fully_received() {
            self.data_complete_notified = true;
            self.notify_termination(TerminationEvent::DataComplete);
        }
        // A report the connection rejects stays due; `report_release`
        // returns the error to the composing code.
        let _ = self.report_release(connection);
    }

    /// The part of `data`, which starts at `offset`, below both local limits.
    fn accepted_payload<'f>(&self, offset: VarInt, data: &'f [u8]) -> &'f [u8] {
        if self.is_destroyed() {
            return &[];
        }
        let limit = self.acceptance.limit().min(self.delivery.limit());
        &data[..data.len().min(span(offset, limit))]
    }

    /// Records the end of the layer and destroys the buffer.
    fn shut_down(&mut self, closed: LayerEndedError<Lc>) {
        self.connection = ConnectionPhase::Closed(closed);
        self.destroy_buffer(Destruction::Forced);
        self.notify_termination(TerminationEvent::ConnectionClosed);
    }

    /// Destroys the receive buffer for `cause`. A buffer already destroyed
    /// keeps its first cause.
    fn destroy_buffer(&mut self, cause: Destruction<C::Reason, F::Change>) {
        if self.is_destroyed() {
            return;
        }
        self.parts.destroy();
        self.buffer = BufferPhase::Destroyed(cause);
        self.notify_flow(ReceiveFlowEvent::BufferDestroyed);
    }

    fn fully_received(&self) -> bool {
        self.parts
            .final_size()
            .is_some_and(|final_size| self.received_end >= final_size)
    }

    fn stop_sent(&self) -> bool {
        matches!(self.stop, StopRequest::Sent(_))
    }

    fn release_progress(&self) -> VarInt {
        let accounted = self.parts.accounted_end();
        if self.is_destroyed() || self.is_result_committed() {
            return accounted;
        }
        let retained = self
            .delivery
            .limit()
            .min(accounted)
            .saturating_sub(self.parts.delivered_end());
        accounted.saturating_sub(retained)
    }

    fn termination_view(&self) -> TerminationView<F> {
        TerminationView::new(
            self.parts.accounted_end(),
            self.parts.final_size(),
            self.parts.delivered_end(),
            self.fully_received(),
            self.remote_reset(),
            self.acceptance.mode(),
            self.delivery.mode(),
            self.is_destroyed(),
            self.is_result_committed(),
            self.stop.code(),
            self.stop_sent(),
            self.stop.code().is_none()
                && self.closed().is_none()
                && self.stop_not_needed().is_none(),
            self.is_reader_dropped(),
            self.closed().is_some(),
        )
    }

    fn notify_termination(&mut self, event: TerminationEvent<F::Change>) {
        let view = self.termination_view();
        let decision = self.parts.on_termination_event(event, &view);
        self.apply_decision(event, decision);
    }

    fn notify_flow(&mut self, event: ReceiveFlowEvent) {
        let view = ReceiveFlowView::new(
            self.opened_limit,
            self.parts.accounted_end(),
            self.parts.delivered_end(),
            self.parts.final_size(),
            self.acceptance.mode(),
            self.delivery.mode(),
            self.is_destroyed(),
            self.is_reader_dropped(),
        );
        self.parts.on_receive_flow_event(event, &view);
    }
}

fn check_stream_final_size(
    old_final: Option<VarInt>,
    old_accounted: VarInt,
    end: VarInt,
    fin: bool,
) -> Result<(), OnStreamFrameError> {
    match old_final {
        Some(final_size) => {
            if fin {
                FinalSizeChangeError::check(final_size, end)?;
            }
            BeyondFinalSizeError::check(final_size, end)?;
        }
        None if fin => FinalSizeBelowReceivedError::check(end, old_accounted)?,
        None => {}
    }
    Ok(())
}

/// Checks the final size a reset states against the known one, or else
/// against the data already received.
fn check_reset_final_size(
    old_final: Option<VarInt>,
    old_accounted: VarInt,
    final_size: VarInt,
) -> Result<(), OnResetStreamError> {
    match old_final {
        Some(known) => FinalSizeChangeError::check(known, final_size)?,
        None => FinalSizeBelowReceivedError::check(final_size, old_accounted)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests;
