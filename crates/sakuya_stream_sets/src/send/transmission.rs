//! Frame exposure, data delivery feedback and terminal acknowledgements.
use super::{CommittedEnd, EndPhase, StreamSender};
use bytes::Bytes;
use core::ops::{Deref, Range};
use sakuya_stream_v1::connection_send_credit::ConnectionSendFlowController;
use sakuya_stream_v1::send::flow_control::{SendFlowControlPolicy, StreamCreditEvent};
use sakuya_stream_v1::send::local_reset::{LocalReset, LocalResetTarget};
use sakuya_stream_v1::send::termination::{SendTerminationEvent, SendTerminationPolicy};
use sakuya_stream_v1::send::{SendTerminalState, StreamEndFrame};
use sakuya_stream_v1::send_buffer::visibility::UsageBeyondCoverageError;
use sakuya_stream_v1::send_buffer::{
    CurrentDestinationOf, ExposeUsageError, ExposedContent, NextSegment, SelectedData, SendMarker,
    StreamSendBuffer, UsageBeyondWrittenEndError,
};
use sakuya_stream_v1::send_options::SendOptions;
use sakuya_stream_v1::send_options::destination::{AnyActiveLinkPath, Unfulfilled};
use sakuya_stream_v1::send_options::urgency::Urgency;
use sakuya_stream_v1::stream_end::BeyondFinalSizeError;
use sakuya_var_int::{VarInt, VarIntField};
use snafu::{IntoError, ResultExt, Snafu};

impl<C, K, Lc, T, B, M> StreamSender<C, K, Lc, T, B, M>
where
    T: LocalResetTarget,
    K: ConnectionSendFlowController,
    M: SendMarker,
    C: StreamSendBuffer<B, K::Reservation, M> + SendFlowControlPolicy<T> + SendTerminationPolicy<T>,
{
    /// Records that the send direction reached a terminal state: all data
    /// and the final size, or the reset, were acknowledged.
    ///
    /// `state` must be one the committed end can reach: "Reset Recvd" follows
    /// "Reset Sent" only ([RFC 9000 §3.1]), so a send direction that was
    /// closed and never reset cannot enter [`SendTerminalState::ResetRecvd`].
    /// An end whose acknowledgement leads to `state` must also have been
    /// sent, as recorded by [`PreparedEndFrame::expose`]:
    ///
    /// - the current reset frame, if exposed and its target reaches `state` when
    ///   acknowledged ([`LocalResetTarget::acknowledged_state`]): a
    ///   `RESET_STREAM` leads to [`SendTerminalState::ResetRecvd`];
    /// - for [`SendTerminalState::DataRecvd`] also a FIN unless a reliable reset
    ///   is in effect. After a plain reset the
    ///   caller enters it only when the FIN was sent before and all data
    ///   with the FIN was acknowledged; otherwise the stream waits for its
    ///   reset to be acknowledged ([RFC 9000 §13.3]).
    ///
    /// Only the first terminal state is kept; a later call with a state the
    /// committed end can reach succeeds without effect. This entry is
    /// provisional.
    ///
    /// # Errors
    ///
    /// [`EnterTerminalStateError`] if no end is committed, if the committed
    /// end cannot reach `state`, or if no end that leads to `state` was sent,
    /// checked in this order. Nothing changes then.
    ///
    /// [RFC 9000 §3.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.1
    /// [RFC 9000 §13.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-13.3
    pub fn enter_terminal_state(
        &mut self,
        state: SendTerminalState,
    ) -> Result<(), EnterTerminalStateError> {
        use enter_terminal_state_error as e;
        let EndPhase::Ended {
            end,
            sent,
            terminal,
        } = &mut self.end
        else {
            return e::EndNotCommittedSnafu.fail();
        };
        if let (SendTerminalState::ResetRecvd, CommittedEnd::Closed { .. }) = (state, &*end) {
            return e::ResetNotCommittedSnafu.fail();
        }
        if !sent.reaches(end, state) {
            return match state {
                SendTerminalState::DataRecvd => e::DataRecvdEndNotSentSnafu.fail(),
                SendTerminalState::ResetRecvd => e::ResetStreamNotSentSnafu.fail(),
            };
        }
        if terminal.is_some() {
            return Ok(());
        }
        *terminal = Some(state);
        self.dispatch_termination(SendTerminationEvent::TerminalStateEntered { state });
        Ok(())
    }

    /// Settles the first exposure of the data up to `usage_end` through the
    /// send buffer, and reports a grown exposure end to both policies
    /// afterwards.
    ///
    /// Data must not pass the final size the committed end fixed. The end
    /// frames are not exposed here but through
    /// [`prepare_end_frame`](Self::prepare_end_frame). Returns the newly
    /// committed connection credit. This entry is provisional.
    ///
    /// # Errors
    ///
    /// [`SenderExposeUsageError`] if the exposure is inconsistent with the
    /// end state, then if the send buffer refuses it; nothing changes then.
    pub fn expose_usage_through(
        &mut self,
        usage_end: VarInt,
    ) -> Result<VarInt, SenderExposeUsageError> {
        use sender_expose_usage_error as e;
        if let Some(final_size) = self.end_state().final_size() {
            BeyondFinalSizeError::check(final_size, usage_end).context(e::BeyondFinalSizeSnafu)?;
        }
        match self.settle_exposure(usage_end, ExposedContent::Data) {
            Ok(committed) => Ok(committed),
            Err(ExposeUsageError::BeyondWrittenEnd { source }) => {
                Err(e::BeyondWrittenEndSnafu.into_error(source))
            }
            Err(ExposeUsageError::BeyondCoverage { source }) => {
                Err(e::BeyondCoverageSnafu.into_error(source))
            }
            Err(
                error @ (ExposeUsageError::BeyondFinalSize { .. }
                | ExposeUsageError::FinalSizeMismatch { .. }
                | ExposeUsageError::FinalSizeBelowExposure { .. }),
            ) => {
                // invariant: the only final size the send buffer can know is
                // the one the committed end fixed, which the check above
                // compared, and data exposure never passes it, so the
                // exposure end stays at or below it. A send buffer that still
                // refuses the final size breaks the `StreamSendBuffer` contract.
                unreachable!("send buffer refused a checked exposure through {usage_end}: {error}")
            }
        }
    }

    /// Exposes through the send buffer and reports a grown exposure end to
    /// both policies.
    fn settle_exposure(
        &mut self,
        usage_end: VarInt,
        content: ExposedContent,
    ) -> Result<VarInt, ExposeUsageError> {
        let previous = self.exposure_end();
        let committed = self.composition.expose_usage_through(usage_end, content)?;
        let exposure_end = self.exposure_end();
        if exposure_end > previous {
            self.notify_flow_control(StreamCreditEvent::FirstExposed { exposure_end });
            self.dispatch_termination(SendTerminationEvent::FirstExposed { exposure_end });
        }
        Ok(committed)
    }

    /// Prepares the end frame the stream has to send now, if any.
    ///
    /// The frame follows from the committed end and from the end frames
    /// exposed before:
    ///
    /// - a reset is in effect and the frame of its target was not the reset
    ///   frame exposed last: the frame of the target
    ///   ([`LocalResetTarget::frame`]), also if a close was replaced and its
    ///   FIN was exposed;
    /// - a close is in effect and the FIN was not exposed yet: the FIN.
    ///
    /// No frame is due once the connection has closed or a terminal state was
    /// entered. The returned guard holds the stream sender: it gives the
    /// frame to write, and [`PreparedEndFrame::expose`] settles its
    /// exposure after the frame was written to a packet. Dropping the guard
    /// changes nothing. This entry is provisional.
    pub fn prepare_end_frame(&mut self) -> Option<PreparedEndFrame<'_, C, K, Lc, T, B, M>> {
        if self.is_connection_closed() || self.terminal_state().is_some() {
            return None;
        }
        let EndPhase::Ended { end, sent, .. } = &self.end else {
            return None;
        };
        let (frame, exposed) = match *end {
            CommittedEnd::Closed { final_size, .. } => {
                if sent.fin {
                    return None;
                }
                (
                    StreamEndFrame::fin(VarIntField::shortest(self.stream_id), final_size),
                    ExposedEndFrame::Fin,
                )
            }
            CommittedEnd::Reset { target, .. } => {
                if sent.last_reset == Some(target) {
                    return None;
                }
                (
                    StreamEndFrame::Reset(target.frame(self.stream_id)),
                    ExposedEndFrame::Reset(target),
                )
            }
        };
        Some(PreparedEndFrame {
            sender: self,
            frame,
            exposed,
        })
    }

    /// The destinations that have data waiting to be sent, as the send
    /// buffer groups them; none once the layer has ended.
    pub fn send_destinations(&self) -> Vec<CurrentDestinationOf<M>> {
        if self.is_connection_closed() {
            return Vec::new();
        }
        self.composition.destinations()
    }

    /// The data the send buffer takes next for `destination`, if any; none
    /// once the layer has ended.
    pub fn next_segment(
        &self,
        destination: &CurrentDestinationOf<M>,
    ) -> Option<NextSegment<'_, M>> {
        if self.is_connection_closed() {
            return None;
        }
        self.composition.next(destination)
    }

    /// How many bytes waiting for `destination` one supply can take in a
    /// row, counted up to `limit`, as the send buffer counts them
    /// ([`StreamSendBuffer::ready_len`]); 0 once the layer has ended.
    pub fn ready_len(&self, destination: &CurrentDestinationOf<M>, limit: usize) -> usize {
        if self.is_connection_closed() {
            return 0;
        }
        self.composition.ready_len(destination, limit)
    }

    /// Takes at most `max_len` bytes of the data waiting for `destination`
    /// from the send buffer, which keeps them until they are acknowledged.
    ///
    /// Nothing is selected once the layer has ended. Selecting exposes
    /// nothing: the frame source exposes the data through
    /// [`expose_usage_through`](Self::expose_usage_through) once its frame
    /// is written.
    pub fn select(
        &mut self,
        destination: &CurrentDestinationOf<M>,
        max_len: usize,
    ) -> Option<SelectedData<B>> {
        if self.is_connection_closed() {
            return None;
        }
        self.composition.select(destination, max_len)
    }

    /// Applies an acknowledgement of the stream data in `range`, and returns
    /// the destinations whose waiting data changed.
    pub fn on_data_acknowledged(&mut self, range: Range<VarInt>) -> Vec<CurrentDestinationOf<M>> {
        self.composition.on_acknowledged(range)
    }

    /// Applies the loss of the stream data in `range`, and returns the
    /// destinations whose waiting data changed.
    ///
    /// Each range whose destination has nothing left to fall back to is
    /// given to the termination policy as
    /// [`SendTerminationEvent::DestinationExhausted`], which may reset the
    /// stream; the destinations returned are those before that decision.
    pub fn on_data_lost(&mut self, range: Range<VarInt>) -> Vec<CurrentDestinationOf<M>> {
        let changes = self.composition.on_lost(range);
        self.dispatch_exhausted(changes.exhausted);
        changes.pending_changed
    }

    /// Applies that the send intent for `destination` was not fulfilled for
    /// `cause`, and returns the destinations whose waiting data changed.
    ///
    /// Ranges left without a destination go to the termination policy as
    /// for [`on_data_lost`](Self::on_data_lost).
    pub fn on_unfulfilled(
        &mut self,
        destination: &CurrentDestinationOf<M>,
        cause: Unfulfilled,
    ) -> Vec<CurrentDestinationOf<M>> {
        let changes = self.composition.on_unfulfilled(destination, cause);
        self.dispatch_exhausted(changes.exhausted);
        changes.pending_changed
    }

    fn dispatch_exhausted(&mut self, exhausted: Vec<Range<VarInt>>) {
        for range in exhausted {
            self.dispatch_termination(SendTerminationEvent::DestinationExhausted { range });
        }
    }
}
/// Failures of [`StreamSender::expose_usage_through`]; none of them changes
/// any state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(sender_expose_usage_error), visibility(pub(crate)))]
pub enum SenderExposeUsageError {
    /// Data passes the final size the committed end fixed.
    #[snafu(display("data exposure passes the final size"))]
    BeyondFinalSize {
        /// The fixed final size and the rejected usage end.
        source: BeyondFinalSizeError,
    },
    /// The usage end lies beyond the written end.
    #[snafu(display("cannot expose usage that was not written"))]
    BeyondWrittenEnd {
        /// The rejected usage end and the written end.
        source: UsageBeyondWrittenEndError,
    },
    /// The send buffer's stored coverage does not reach the usage end.
    #[snafu(display("cannot expose usage without stored coverage"))]
    BeyondCoverage {
        /// The rejected usage end and the end of the stored coverage.
        source: UsageBeyondCoverageError,
    },
}

/// The end frame a [`PreparedEndFrame`] stands for, as the stream sender
/// records it once exposed.
#[derive(Clone, Copy)]
enum ExposedEndFrame<T> {
    Fin,
    Reset(T),
}

/// An end frame prepared by [`StreamSender::prepare_end_frame`]
/// (`PreparedEndFrame`): the guard holds the stream sender until the frame is
/// exposed or the guard is dropped.
///
/// It dereferences to the [`StreamEndFrame`] to write. After the frame was written
/// to a packet, [`expose`](Self::expose) settles its first exposure; it does
/// not fail. Dropping the guard changes nothing.
///
/// `Lc`, `B` and `M` are the types of the connection's local close cause,
/// the stored data and the marker, as for the [`StreamSender`] it holds.
pub struct PreparedEndFrame<
    'a,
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
    sender: &'a mut StreamSender<C, K, Lc, T, B, M>,
    frame: StreamEndFrame<T::Frame>,
    exposed: ExposedEndFrame<T>,
}

impl<C, K, Lc, T, B, M> Deref for PreparedEndFrame<'_, C, K, Lc, T, B, M>
where
    C: SendTerminationPolicy<T>,
    K: ConnectionSendFlowController,
    T: LocalResetTarget,
{
    type Target = StreamEndFrame<T::Frame>;

    fn deref(&self) -> &StreamEndFrame<T::Frame> {
        &self.frame
    }
}

impl<C, K, Lc, T, B, M> PreparedEndFrame<'_, C, K, Lc, T, B, M>
where
    T: LocalResetTarget,
    K: ConnectionSendFlowController,
    M: SendMarker,
    C: StreamSendBuffer<B, K::Reservation, M> + SendFlowControlPolicy<T> + SendTerminationPolicy<T>,
{
    /// Settles the first exposure of the frame, which was written to a
    /// packet: the credit that covers the usage up to the final size is
    /// committed, the frame is recorded as exposed for
    /// [`enter_terminal_state`](StreamSender::enter_terminal_state), and a
    /// grown exposure end is reported to both policies.
    ///
    /// Returns the newly committed connection credit.
    pub fn expose(self) -> VarInt {
        let Self {
            sender,
            frame: _,
            exposed,
        } = self;
        // invariant: the frame is due only while an end is committed, and the
        // end fixes the final size.
        let Some(final_size) = sender.end_state().final_size() else {
            unreachable!("an end frame is prepared only after an end is committed")
        };
        let committed = match sender.settle_exposure(final_size, ExposedContent::FinalSize) {
            Ok(committed) => committed,
            // invariant: a committed end keeps its final size within the
            // written end, at or above the exposure end and covered by the
            // buffer's stored coverage, and the buffer knows no other final
            // size. A send buffer that still refuses it breaks the
            // `StreamSendBuffer` contract.
            Err(error) => unreachable!("send buffer refused the final size {final_size}: {error}"),
        };
        if let EndPhase::Ended { sent, .. } = &mut sender.end {
            match exposed {
                ExposedEndFrame::Fin => sent.fin = true,
                ExposedEndFrame::Reset(target) => sent.last_reset = Some(target),
            }
        }
        committed
    }
}

/// Failures of [`StreamSender::enter_terminal_state`]; none of them changes
/// any state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(enter_terminal_state_error), visibility(pub(crate)))]
pub enum EnterTerminalStateError {
    /// No end is committed: a terminal state needs a fixed final size.
    #[snafu(display("a send direction reaches a terminal state only after its end is committed"))]
    EndNotCommitted,
    /// [`SendTerminalState::ResetRecvd`] was requested, but the committed end
    /// is a close: no reset was committed that could have been acknowledged.
    #[snafu(display("a send direction that was not reset cannot reach Reset Recvd"))]
    ResetNotCommitted,
    /// [`SendTerminalState::DataRecvd`] was requested, but no eligible FIN or
    /// current reliable reset was sent: the peer
    /// cannot have acknowledged the final size in a way that reaches Data
    /// Recvd.
    #[snafu(display(
        "a send direction reaches Data Recvd only after a FIN, or a reset frame that leads to it, was sent"
    ))]
    DataRecvdEndNotSent,
    /// [`SendTerminalState::ResetRecvd`] was requested, but no `RESET_STREAM`
    /// was sent that could have been acknowledged.
    #[snafu(display("a send direction reaches Reset Recvd only after a RESET_STREAM was sent"))]
    ResetStreamNotSent,
}
