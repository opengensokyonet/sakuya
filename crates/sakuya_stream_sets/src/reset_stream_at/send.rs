//! The reliable stream reset extension for the stream sender: the resets of a
//! sender whose reset target is [`LocalResetAt`], and the termination policy
//! that answers for such a sender.
use crate::send::StreamSender;
use crate::send::termination::ResetOnAbandonTermination;
use sakuya_stream_reset_stream_at::send::{
    LocalResetAt, LocalResetAtRequest, PeerResetStreamAtSupport, ResetAtError,
    ResetAtWithFinalSizeError, ResetTarget, plain_reset_error,
};
use sakuya_stream_v1::connection_send_credit::ConnectionSendFlowController;
use sakuya_stream_v1::send::SendEndState;
use sakuya_stream_v1::send::finish::{ResetError, ResetWithFinalSizeError};
use sakuya_stream_v1::send::flow_control::SendFlowControlPolicy;
use sakuya_stream_v1::send::local_reset::LocalReset;
use sakuya_stream_v1::send::termination::{
    FinalSizeRequest, SendTerminationContext, SendTerminationEvent, SendTerminationPolicy,
    TerminationAction,
};
use sakuya_stream_v1::send_buffer::{SendMarker, StreamSendBuffer};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::application_error::ApplicationErrorCode;

#[cfg(test)]
mod tests;

/// The resets of a stream sender whose reset target is [`LocalResetAt`]:
/// `RESET_STREAM`, and `RESET_STREAM_AT` with a reliable prefix.
pub trait ResetStreamAtSender<Lc> {
    /// Resets the stream with `error_code` and ends it with `RESET_STREAM`.
    ///
    /// While no final size is fixed, the termination policy chooses it. A
    /// `reset_at` in effect is replaced: `RESET_STREAM` is sent from then on,
    /// and the stream reaches `DataRecvd` only if its FIN was sent and
    /// everything was acknowledged, otherwise `ResetRecvd`.
    ///
    /// # Errors
    ///
    /// Checked in this order, after which the request succeeds without effect
    /// if it equals the effective reset:
    ///
    /// 1. [`ResetError::LayerEnded`];
    /// 2. [`ResetError::ErrorCodeConflict`] against an effective reset;
    /// 3. [`ResetError::ProtocolTerminal`].
    fn reset(&mut self, error_code: ApplicationErrorCode) -> Result<(), ResetError<Lc>>;

    /// Resets the stream with `error_code` and the explicit `final_size`, as
    /// [`reset`](Self::reset) does.
    ///
    /// This signature is provisional.
    ///
    /// # Errors
    ///
    /// Checked in this order, after which the request succeeds without effect
    /// if it equals the effective reset:
    ///
    /// 1. [`ResetWithFinalSizeError::LayerEnded`];
    /// 2. against an effective reset,
    ///    [`ResetWithFinalSizeError::ErrorCodeConflict`], then
    ///    [`ResetWithFinalSizeError::FinalSizeConflictsWithReset`]; against an
    ///    effective close,
    ///    [`ResetWithFinalSizeError::FinalSizeConflictsWithClose`];
    /// 3. [`ResetWithFinalSizeError::ProtocolTerminal`];
    /// 4. while no final size is fixed,
    ///    [`ResetWithFinalSizeError::FinalSizeBelowExposure`], then
    ///    [`ResetWithFinalSizeError::FinalSizeBeyondWrittenEnd`].
    fn reset_with_final_size(
        &mut self,
        error_code: ApplicationErrorCode,
        final_size: VarInt,
    ) -> Result<(), ResetWithFinalSizeError<Lc>>;

    /// Resets the stream with `error_code`, keeping the reliable delivery of
    /// the first `reliable_size` bytes, and ends it with `RESET_STREAM_AT`,
    /// also for a reliable size of zero. `support` is the peer's
    /// advertisement of the extension.
    ///
    /// The prefix must already be written; the operation takes no input.
    /// While no final size is fixed, the termination policy chooses it.
    ///
    /// # Errors
    ///
    /// Checked in this order, after which the request succeeds without effect
    /// if it equals the effective reset:
    ///
    /// 1. [`ResetAtError::LayerEnded`];
    /// 2. [`ResetAtError::ErrorCodeConflict`] against an effective reset;
    /// 3. [`ResetAtError::ProtocolTerminal`];
    /// 4. against an effective reset, [`ResetAtError::ReliableSizeIncrease`],
    ///    then [`ResetAtError::PlainResetEffective`] after a `reset`;
    /// 5. [`ResetAtError::ReliablePrefixNotPrepared`] for a reliable size
    ///    beyond the written end.
    fn reset_at(
        &mut self,
        support: PeerResetStreamAtSupport,
        error_code: ApplicationErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), ResetAtError<Lc>>;

    /// Resets the stream with `error_code`, `reliable_size` and the explicit
    /// `final_size`, as [`reset_at`](Self::reset_at) does.
    ///
    /// This signature is provisional.
    ///
    /// # Errors
    ///
    /// Checked in this order, after which the request succeeds without effect
    /// if it equals the effective reset:
    ///
    /// 1. [`ResetAtWithFinalSizeError::LayerEnded`];
    /// 2. against an effective reset,
    ///    [`ResetAtWithFinalSizeError::ErrorCodeConflict`], then
    ///    [`ResetAtWithFinalSizeError::FinalSizeConflictsWithReset`]; against
    ///    an effective close,
    ///    [`ResetAtWithFinalSizeError::FinalSizeConflictsWithClose`];
    /// 3. [`ResetAtWithFinalSizeError::ProtocolTerminal`];
    /// 4. against an effective reset,
    ///    [`ResetAtWithFinalSizeError::ReliableSizeIncrease`], then
    ///    [`ResetAtWithFinalSizeError::PlainResetEffective`] after a `reset`;
    /// 5. [`ResetAtWithFinalSizeError::ReliablePrefixNotPrepared`] for a
    ///    reliable size beyond the written end;
    /// 6. while no final size is fixed,
    ///    [`ResetAtWithFinalSizeError::FinalSizeBelowReliableSize`],
    ///    [`ResetAtWithFinalSizeError::FinalSizeBelowExposure`], then
    ///    [`ResetAtWithFinalSizeError::FinalSizeBeyondWrittenEnd`].
    fn reset_at_with_final_size(
        &mut self,
        support: PeerResetStreamAtSupport,
        error_code: ApplicationErrorCode,
        reliable_size: VarInt,
        final_size: VarInt,
    ) -> Result<(), ResetAtWithFinalSizeError<Lc>>;
}

impl<C, K, Lc, B, M> ResetStreamAtSender<Lc> for StreamSender<C, K, Lc, LocalResetAt, B, M>
where
    K: ConnectionSendFlowController,
    M: SendMarker,
    C: StreamSendBuffer<B, K::Reservation, M>
        + SendFlowControlPolicy<LocalResetAt>
        + SendTerminationPolicy<LocalResetAt>,
{
    fn reset(&mut self, error_code: ApplicationErrorCode) -> Result<(), ResetError<Lc>> {
        self.request_reset(LocalResetAtRequest::reset(error_code), None)
            .map_err(|error| ResetError::from_request_without_final_size(plain_reset_error(error)))
    }

    fn reset_with_final_size(
        &mut self,
        error_code: ApplicationErrorCode,
        final_size: VarInt,
    ) -> Result<(), ResetWithFinalSizeError<Lc>> {
        self.request_reset(LocalResetAtRequest::reset(error_code), Some(final_size))
            .map_err(|error| plain_reset_error(error).into())
    }

    fn reset_at(
        &mut self,
        support: PeerResetStreamAtSupport,
        error_code: ApplicationErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), ResetAtError<Lc>> {
        let request = LocalResetAtRequest::reset_at(support, error_code, reliable_size);
        self.request_reset(request, None)
            .map_err(ResetAtError::narrow)
    }

    fn reset_at_with_final_size(
        &mut self,
        support: PeerResetStreamAtSupport,
        error_code: ApplicationErrorCode,
        reliable_size: VarInt,
        final_size: VarInt,
    ) -> Result<(), ResetAtWithFinalSizeError<Lc>> {
        let request = LocalResetAtRequest::reset_at(support, error_code, reliable_size);
        Ok(self.request_reset(request, Some(final_size))?)
    }
}

/// For a stream that can end with `RESET_STREAM_AT` the policy behaves as for
/// one of RFC 9000, except that a `reset_at` in effect stays a
/// `RESET_STREAM_AT` when `STOP_SENDING` arrives and has its reliable size
/// lowered to zero (§5.4), so the stream still reaches `DataRecvd`; data
/// without a destination lowers it to zero the same way. The policy never
/// starts a `RESET_STREAM_AT` itself.
impl SendTerminationPolicy<LocalResetAt> for ResetOnAbandonTermination {
    type WriteLimitReason = !;

    fn on_termination_event(
        &mut self,
        event: SendTerminationEvent,
        context: &SendTerminationContext<LocalResetAt>,
    ) -> TerminationAction<!, LocalResetAt> {
        if context.connection_closed || context.terminal_state.is_some() {
            return TerminationAction::Keep;
        }
        let reset = |error_code| {
            LocalResetAt::Reset(LocalReset {
                error_code,
                final_size: context.minimum_final_size(VarInt::ZERO),
            })
        };
        match (event, context.end_state) {
            (
                SendTerminationEvent::StopSendingReceived { .. },
                SendEndState::Reset {
                    target: LocalResetAt::Reset(_),
                    ..
                },
            ) => TerminationAction::Keep,
            (
                SendTerminationEvent::StopSendingReceived { .. },
                SendEndState::Reset {
                    target: LocalResetAt::ResetAt(target),
                    ..
                },
            ) => {
                if target.reliable_size() > VarInt::ZERO {
                    TerminationAction::ResetForStopSending(LocalResetAt::ResetAt(
                        target.without_reliable_prefix(),
                    ))
                } else {
                    TerminationAction::Keep
                }
            }
            (SendTerminationEvent::StopSendingReceived { error_code }, _) => {
                TerminationAction::ResetForStopSending(reset(error_code))
            }
            (SendTerminationEvent::WriterAbandoned, SendEndState::Open) => {
                TerminationAction::Reset(reset(self.abandon_code()))
            }
            (
                SendTerminationEvent::DestinationExhausted { .. },
                SendEndState::Reset {
                    target: LocalResetAt::Reset(_),
                    ..
                },
            ) => TerminationAction::Keep,
            // Data below the reliable size cannot be delivered any more: the
            // reliable prefix is given up, the reset stays a
            // `RESET_STREAM_AT`.
            (
                SendTerminationEvent::DestinationExhausted { .. },
                SendEndState::Reset {
                    target: LocalResetAt::ResetAt(target),
                    ..
                },
            ) => {
                if target.reliable_size() > VarInt::ZERO {
                    TerminationAction::Reset(LocalResetAt::ResetAt(
                        target.without_reliable_prefix(),
                    ))
                } else {
                    TerminationAction::Keep
                }
            }
            (SendTerminationEvent::DestinationExhausted { .. }, _) => {
                TerminationAction::Reset(reset(self.destination_exhausted_code()))
            }
            _ => TerminationAction::Keep,
        }
    }

    fn complete_final_size(
        &mut self,
        request: FinalSizeRequest<LocalResetAt>,
        _: &SendTerminationContext<LocalResetAt>,
    ) -> VarInt {
        request.minimum
    }
}

// ---- a prefix that the resets of the policy keep ----

/// Frame used by automatic resets without a reliable prefix when negotiated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AutomaticResetFrame {
    /// Send RESET_STREAM_AT with reliable size zero.
    #[default]
    ResetStreamAt,
    /// Send an ordinary RESET_STREAM.
    ResetStream,
}

/// The termination policy of a stream whose first bytes the peer needs to
/// know what the stream belongs to (`PrefixKeepingTermination`), as the header
/// of a WebTransport data stream.
///
/// Without a prefix it uses the codes of [`ResetOnAbandonTermination`]. From then
/// on the resets it decides itself are RESET_STREAM_AT, and keep the prefix:
///
/// - STOP_SENDING resets the stream once the whole prefix is written: at once,
///   or with the write that completes it. A reset in effect is lowered to the
///   prefix, not to zero.
/// - A stream writer abandoned while input is open keeps the prefix if it is
///   written. If it is not, nothing can complete it any more, and the stream is
///   reset as without one. So is a stream closed before that, on STOP_SENDING.
/// - Data without a destination resets the stream at the prefix too, if the
///   data lies past it. If some of the prefix has no destination, no reset can
///   have it delivered, and the stream is reset as without one.
///
/// What the application asks for is done as asked, also if it gives up the
/// prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefixKeepingTermination {
    resets: ResetOnAbandonTermination,
    required: Option<RequiredPrefix>,
    support: Option<PeerResetStreamAtSupport>,
    frame: AutomaticResetFrame,
}

/// A required prefix, with what allows to keep it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RequiredPrefix {
    end: VarInt,
    support: PeerResetStreamAtSupport,
}

impl PrefixKeepingTermination {
    /// The policy with the codes of `resets`, and no prefix required.
    pub fn new(resets: ResetOnAbandonTermination) -> Self {
        Self {
            resets,
            required: None,
            support: None,
            frame: AutomaticResetFrame::default(),
        }
    }

    /// Select the frame for automatic resets with no prefix to keep.
    pub fn set_automatic_reset_frame(&mut self, frame: AutomaticResetFrame) {
        self.frame = frame;
    }

    /// Refresh the peer advertisement, including for an early stream.
    pub fn set_peer_support(&mut self, support: Option<PeerResetStreamAtSupport>) {
        self.support = support;
    }

    fn fallback(
        &mut self,
        event: SendTerminationEvent,
        context: &SendTerminationContext<LocalResetAt>,
    ) -> TerminationAction<!, LocalResetAt> {
        let action = self.resets.on_termination_event(event, context);
        let Some(support) = self
            .support
            .filter(|_| self.frame == AutomaticResetFrame::ResetStreamAt)
        else {
            return action;
        };
        let at_zero = |reset: LocalReset| {
            LocalResetAt::ResetAt(
                ResetTarget::new(support, reset.error_code, VarInt::ZERO, reset.final_size)
                    .expect("zero fits every final size"),
            )
        };
        match action {
            TerminationAction::Reset(LocalResetAt::Reset(reset)) => {
                TerminationAction::Reset(at_zero(reset))
            }
            TerminationAction::ResetForStopSending(LocalResetAt::Reset(reset)) => {
                TerminationAction::ResetForStopSending(at_zero(reset))
            }
            other => other,
        }
    }

    /// From now on the resets that this policy decides keep the first `end`
    /// bytes of the stream, written or still to be written. `support` is the
    /// peer's advertisement of RESET_STREAM_AT. A smaller `end` than one
    /// required before changes nothing.
    ///
    /// It is told before the stream ends: an end that is committed already is
    /// not changed.
    pub fn require_prefix(&mut self, support: PeerResetStreamAtSupport, end: VarInt) {
        self.set_peer_support(Some(support));
        if end == VarInt::ZERO {
            return;
        }
        let end = self.required.map_or(end, |earlier| earlier.end.max(end));
        self.required = Some(RequiredPrefix { end, support });
    }
}

impl RequiredPrefix {
    /// The reset with `error_code` that keeps the prefix, if it is written.
    fn reset(
        &self,
        error_code: ApplicationErrorCode,
        context: &SendTerminationContext<LocalResetAt>,
    ) -> Option<LocalResetAt> {
        (self.end <= context.written_end).then(|| {
            let final_size = context.minimum_final_size(self.end);
            LocalResetAt::ResetAt(
                ResetTarget::new(self.support, error_code, self.end, final_size)
                    .expect("the final size is at least the prefix"),
            )
        })
    }
}

impl SendTerminationPolicy<LocalResetAt> for PrefixKeepingTermination {
    type WriteLimitReason = !;

    fn on_termination_event(
        &mut self,
        event: SendTerminationEvent,
        context: &SendTerminationContext<LocalResetAt>,
    ) -> TerminationAction<!, LocalResetAt> {
        let Some(required) = self.required.filter(|_| self.support.is_some()) else {
            return self.fallback(event, context);
        };
        if context.connection_closed
            || context.terminal_state.is_some()
            || matches!(&event, SendTerminationEvent::DestinationExhausted { range }
                if range.start < required.end || required.end > context.written_end)
        {
            return self.fallback(event, context);
        }
        match context.end_state {
            SendEndState::Reset {
                target: LocalResetAt::ResetAt(target),
                ..
            } if target.reliable_size() > required.end => {
                let lowered = LocalResetAt::ResetAt(
                    target
                        .lowered_to(required.end)
                        .expect("the prefix is below the reliable size"),
                );
                match event {
                    SendTerminationEvent::StopSendingReceived { .. } => {
                        TerminationAction::ResetForStopSending(lowered)
                    }
                    SendTerminationEvent::DestinationExhausted { .. } => {
                        TerminationAction::Reset(lowered)
                    }
                    _ => TerminationAction::Keep,
                }
            }
            SendEndState::Reset { .. } => TerminationAction::Keep,
            SendEndState::Open | SendEndState::Closed { .. } => {
                if matches!(event, SendTerminationEvent::DestinationExhausted { .. }) {
                    return TerminationAction::Reset(
                        required
                            .reset(self.resets.destination_exhausted_code(), context)
                            .expect("the prefix is written"),
                    );
                }
                let abandoned = matches!(event, SendTerminationEvent::WriterAbandoned);
                let open = matches!(context.end_state, SendEndState::Open);
                let Some(error_code) = context.stop_sending else {
                    if abandoned
                        && open
                        && let Some(reset) = required.reset(self.resets.abandon_code(), context)
                    {
                        return TerminationAction::Reset(reset);
                    }
                    return self.fallback(event, context);
                };
                match required.reset(error_code, context) {
                    Some(reset) => TerminationAction::ResetForStopSending(reset),
                    // the rest of the prefix can still be written
                    None if open && !abandoned => TerminationAction::Keep,
                    None => self.fallback(
                        SendTerminationEvent::StopSendingReceived { error_code },
                        context,
                    ),
                }
            }
        }
    }

    fn complete_final_size(
        &mut self,
        request: FinalSizeRequest<LocalResetAt>,
        _: &SendTerminationContext<LocalResetAt>,
    ) -> VarInt {
        request.minimum
    }
}
