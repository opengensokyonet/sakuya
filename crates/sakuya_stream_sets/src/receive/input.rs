//! Validation, accounting and acceptance of incoming frames.
use super::{ConnectionPhase, StreamReceiver};
use sakuya_stream_v1::connection_receive_flow::{
    ConnectionReceiveFlowController, RecordUsageError,
};
use sakuya_stream_v1::receive::flow_control::{ReceiveFlowControlPolicy, ReceiveFlowEvent};
use sakuya_stream_v1::receive::remote_reset::{RemoteReset, RemoteResetFacts};
use sakuya_stream_v1::receive::termination::{ReceiveTerminationPolicy, TerminationEvent};
use sakuya_stream_v1::receive::violation::{
    ConflictSnafu, FinalSizeBelowReceivedError, OnRemoteResetError, OnResetStreamError,
    OnStreamFrameError, StreamLimitExceededError,
};
use sakuya_stream_v1::receive_buffer::{StreamDataInput, StreamReceiveBuffer, offset_add, span};
use sakuya_stream_v1::stream_end::{BeyondFinalSizeError, FinalSizeChangeError};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::frame::{reset_stream::ResetStreamFrame, stream::StreamFrame};
use snafu::ResultExt;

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
                Some((facts, change)) => (facts, Some(TerminationEvent::ResetChanged(change))),
                None => (known.without_change(stated), None),
            },
        };
        debug_assert_eq!(facts.final_size(), final_size);
        if let Some(known) = self.reset {
            debug_assert_eq!(facts.code(), known.code());
            debug_assert!(facts.owed_end() <= known.owed_end());
        }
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
        // A FIN can complete an abandoned direction without a policy event.
        self.freeze_if_terminal();
        // A rejected report stays due for the caller to retry.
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
