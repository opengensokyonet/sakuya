//! Observations are independent of byte I/O. Layer errors override even
//! completed directions. A poll replaces the previous target of that chain,
//! including on immediate success. Clone a handle for parallel targets.
use super::{ConnectionCloseCause, StreamSendOptions, StreamWriter};
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use sakuya_stream_v1::{connection::LayerEndedError, receive::remote_reset::RemoteResetFacts};
pub use sakuya_stream_v1::{
    receive::peer::{OffsetProgress, PeerEnd, ResetWhen},
    send::ConfirmedEnd,
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::application_error::ApplicationErrorCode;

pub(crate) use sakuya_stream_v1::{
    receive::peer::{PeerReceiveResult, PeerReceiveTarget},
    send::SendProgress,
};

/// A protocol observation can always be superseded by the layer ending.
pub type ObservationPoll<T, C> = Poll<Result<T, LayerEndedError<C>>>;

/// Synchronous local read progress. Neither query reserves a slot, consumes
/// bytes or commits EOF. Both report a layer error after the layer ends.
pub trait ReadProgress: ConnectionCloseCause {
    /// Bytes copied, taken in chunks or skipped. Discards do not count.
    fn delivered_end(&self) -> Result<VarInt, LayerEndedError<Self::CloseCause>>;
    /// Whether reading ended locally, including abandonment.
    fn reading_ended(&self) -> Result<bool, LayerEndedError<Self::CloseCause>>;
}

/// Peer protocol observations.
/// The three polls share one wait. Any poll, even one that is ready, replaces
/// its predecessor. A temporary borrow leaves a pending wait with the holder.
/// Use a separate share for each concurrent target. Queries leave the wait intact.
///
/// A peer reset may follow a FIN. Its owed prefix can only shrink. The peer
/// view freezes once this direction has finished both reading and protocol
/// work, independently of the other direction. A layer error overrides the
/// frozen result. See [`ReadProgress`] for local delivery and termination.
pub trait PeerReceive: ConnectionCloseCause {
    /// Reset facts selected by the connection.
    type Reset: RemoteResetFacts;
    /// Highest accounted offset, including gaps.
    fn accounted_end(&self) -> Result<VarInt, LayerEndedError<Self::CloseCause>>;
    /// Wait for progress strictly beyond the offset or an impassable final size.
    fn poll_beyond(
        &mut self,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<OffsetProgress, LayerEndedError<Self::CloseCause>>>;
    /// Wait for a known final size. A reset can follow a FIN.
    fn poll_peer_end(
        &mut self,
        cx: &mut Context<'_>,
    ) -> ObservationPoll<PeerEnd<Self::Reset>, Self::CloseCause>;
    /// Wait for any reset or one whose owed end is strictly below a threshold.
    /// Returns `Ok(None)` for a zero threshold or a frozen non-match. Receipt
    /// of a FIN alone still permits a subsequent reset, even for an empty stream.
    fn poll_peer_reset(
        &mut self,
        cx: &mut Context<'_>,
        when: ResetWhen,
    ) -> ObservationPoll<Option<Self::Reset>, Self::CloseCause>;
    /// Cancel this handle's peer observation without affecting reads.
    fn withdraw_peer_wait(&mut self);
}

impl<E: ReadProgress + ?Sized> ReadProgress for &mut E {
    fn delivered_end(&self) -> Result<VarInt, LayerEndedError<E::CloseCause>> {
        (**self).delivered_end()
    }
    fn reading_ended(&self) -> Result<bool, LayerEndedError<E::CloseCause>> {
        (**self).reading_ended()
    }
}

impl<E: PeerReceive + ?Sized> PeerReceive for &mut E {
    type Reset = E::Reset;
    fn accounted_end(&self) -> Result<VarInt, LayerEndedError<E::CloseCause>> {
        (**self).accounted_end()
    }
    fn poll_beyond(
        &mut self,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<OffsetProgress, LayerEndedError<Self::CloseCause>>> {
        (**self).poll_beyond(cx, offset)
    }
    fn poll_peer_end(
        &mut self,
        cx: &mut Context<'_>,
    ) -> ObservationPoll<PeerEnd<Self::Reset>, Self::CloseCause> {
        (**self).poll_peer_end(cx)
    }
    fn poll_peer_reset(
        &mut self,
        cx: &mut Context<'_>,
        when: ResetWhen,
    ) -> ObservationPoll<Option<Self::Reset>, Self::CloseCause> {
        (**self).poll_peer_reset(cx, when)
    }

    fn withdraw_peer_wait(&mut self) {
        (**self).withdraw_peer_wait()
    }
}

mod target {
    /// The milestone to wait for on the sending direction.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SendTarget {
        /// The immutable final size is known.
        FinalSize,
        /// Transport delivery is complete.
        Confirmation,
    }
}
pub(crate) use target::SendTarget;

/// What the peer's acknowledgements settled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendConfirmation<R> {
    /// The fixed stream length.
    pub final_size: VarInt,
    /// The actual end acknowledged by the peer.
    pub end: ConfirmedEnd<R>,
}

/// The local end and the peer's STOP_SENDING have independent waits.
///
/// Polling for a final size replaces any confirmation wait on this share and
/// vice versa. A fixed size survives changes to the reset target. Confirmation
/// reports the terminal state actually reached by the transport. Proof of
/// delivery of the original FIN and all its data can settle a later ordinary
/// reset early as [`ConfirmedEnd::Fin`].
///
/// For large fragmented streams this proof has a bounded memory budget.
/// If neither the bitmap nor the sparse ranges can track outstanding data,
/// the transport gives up early settlement by the FIN. It keeps retransmitting
/// RESET_STREAM as needed until a packet carrying that frame is acknowledged,
/// entering `ResetRecvd` and reporting [`ConfirmedEnd::Reset`]. A layer error
/// overrides every result after closure.
pub trait LocalSend: ConnectionCloseCause {
    /// A confirmed reset, selected by the connection.
    type Reset: Copy + core::fmt::Debug + Eq;
    /// Wait for the fixed final size without exposing a pending reset.
    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Self::CloseCause>>>;
    /// Wait for confirmation of the FIN or effective reset and required data.
    fn poll_confirmed(
        &mut self,
        cx: &mut Context<'_>,
    ) -> ObservationPoll<SendConfirmation<Self::Reset>, Self::CloseCause>;
    /// Wait for the first accepted STOP or completion without one.
    /// The first code is visible even while a required prefix is outstanding.
    /// After confirmation with no STOP, late frames leave `Ok(None)` intact.
    fn poll_stopped(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<ApplicationErrorCode>, LayerEndedError<Self::CloseCause>>>;
    /// Withdraw the final size or confirmation wait.
    fn withdraw_send_wait(&mut self);
    /// Withdraw the independent STOP wait.
    fn withdraw_stop_wait(&mut self);
    /// Wait until the transport confirms this direction. Dropping a pending
    /// future withdraws only this handle's send wait.
    fn confirmation(&mut self) -> Confirmation<'_, Self> {
        Confirmation {
            sender: self,
            pending: false,
        }
    }
}

/// Future returned by [`LocalSend::confirmation`].
#[must_use = "a confirmation must be polled"]
pub struct Confirmation<'a, S: LocalSend + ?Sized> {
    sender: &'a mut S,
    pending: bool,
}
impl<S: LocalSend + ?Sized> Future for Confirmation<'_, S> {
    type Output = Result<SendConfirmation<S::Reset>, LayerEndedError<S::CloseCause>>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.pending = true;
        let result = self.sender.poll_confirmed(cx);
        self.pending = result.is_pending();
        result
    }
}
impl<S: LocalSend + ?Sized> Drop for Confirmation<'_, S> {
    fn drop(&mut self) {
        if self.pending {
            self.sender.withdraw_send_wait()
        }
    }
}
impl<E: LocalSend + ?Sized> LocalSend for &mut E {
    type Reset = E::Reset;
    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Self::CloseCause>>> {
        (**self).poll_final_size(cx)
    }
    fn poll_confirmed(
        &mut self,
        cx: &mut Context<'_>,
    ) -> ObservationPoll<SendConfirmation<Self::Reset>, Self::CloseCause> {
        (**self).poll_confirmed(cx)
    }

    fn poll_stopped(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<ApplicationErrorCode>, LayerEndedError<E::CloseCause>>> {
        (**self).poll_stopped(cx)
    }
    fn withdraw_send_wait(&mut self) {
        (**self).withdraw_send_wait()
    }
    fn withdraw_stop_wait(&mut self) {
        (**self).withdraw_stop_wait()
    }
}
impl<E: StreamSendOptions + LocalSend> LocalSend for StreamWriter<E> {
    type Reset = E::Reset;
    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Self::CloseCause>>> {
        self.share.poll_final_size(cx)
    }
    fn poll_confirmed(
        &mut self,
        cx: &mut Context<'_>,
    ) -> ObservationPoll<SendConfirmation<Self::Reset>, Self::CloseCause> {
        self.share.poll_confirmed(cx)
    }

    fn poll_stopped(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<ApplicationErrorCode>, LayerEndedError<E::CloseCause>>> {
        self.share.poll_stopped(cx)
    }
    fn withdraw_send_wait(&mut self) {
        self.share.withdraw_send_wait()
    }
    fn withdraw_stop_wait(&mut self) {
        self.share.withdraw_stop_wait()
    }
}

// Only the internal target evaluators can construct these paired answers.
// Public implementations must provide the typed methods directly.
macro_rules! peer_polls {
    () => {
        fn poll_beyond(
            &mut self,
            cx: &mut Context<'_>,
            offset: sakuya_var_int::VarInt,
        ) -> Poll<
            Result<
                $crate::v1::application_handles::stream::OffsetProgress,
                LayerEndedError<Self::CloseCause>,
            >,
        > {
            self.poll_peer_target(cx, PeerReceiveTarget::Beyond(offset))
                .map_ok(|answer| match answer {
                    PeerReceiveResult::Beyond(value) => value,
                    _ => unreachable!("offset target"),
                })
        }
        fn poll_peer_end(
            &mut self,
            cx: &mut Context<'_>,
        ) -> $crate::v1::application_handles::stream::ObservationPoll<
            $crate::v1::application_handles::stream::PeerEnd<Self::Reset>,
            Self::CloseCause,
        > {
            self.poll_peer_target(cx, PeerReceiveTarget::FinalSize)
                .map_ok(|answer| match answer {
                    PeerReceiveResult::FinalSize(value) => value,
                    _ => unreachable!("final size target"),
                })
        }
        fn poll_peer_reset(
            &mut self,
            cx: &mut Context<'_>,
            when: $crate::v1::application_handles::stream::ResetWhen,
        ) -> $crate::v1::application_handles::stream::ObservationPoll<
            Option<Self::Reset>,
            Self::CloseCause,
        > {
            self.poll_peer_target(cx, PeerReceiveTarget::Reset(when))
                .map_ok(|answer| match answer {
                    PeerReceiveResult::Reset(value) => value,
                    _ => unreachable!("reset target"),
                })
        }
    };
}
pub(crate) use peer_polls;
macro_rules! send_polls {
    () => {
        fn poll_final_size(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<Result<sakuya_var_int::VarInt, LayerEndedError<Self::CloseCause>>> {
            self.poll_send_target(cx, SendTarget::FinalSize)
                .map_ok(|progress| match progress {
                    SendProgress::Fixed { final_size }
                    | SendProgress::Confirmed { final_size, .. } => final_size,
                    SendProgress::Open => unreachable!("final size target"),
                })
        }
        fn poll_confirmed(
            &mut self,
            cx: &mut Context<'_>,
        ) -> $crate::v1::application_handles::stream::ObservationPoll<
            $crate::v1::application_handles::stream::SendConfirmation<Self::Reset>,
            Self::CloseCause,
        > {
            self.poll_send_target(cx, SendTarget::Confirmation)
                .map_ok(|progress| match progress {
                    SendProgress::Confirmed { final_size, end } => {
                        $crate::v1::application_handles::stream::SendConfirmation {
                            final_size,
                            end,
                        }
                    }
                    _ => unreachable!("confirmation target"),
                })
        }
    };
}
pub(crate) use send_polls;
