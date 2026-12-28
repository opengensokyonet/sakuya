//! How the streams of a composition are reset: the reset kind
//! ([`StreamResets`]), starting from RFC 9000's ([`Rfc9000StreamResets`]).
//!
//! Every stream set of a composition sends and receives resets of the
//! [`StreamResets`] kind chosen by the composition, and the failures of a
//! RESET_STREAM frame are of that kind too.

use core::fmt;
use sakuya_wire_v1::frame::write::{DelimitedFrame, InFlightClass};

use crate::{
    receive::StreamReceiver,
    send::{StreamSender, termination::ResetOnAbandonTermination},
};
use sakuya_stream_v1::{
    connection::LayerEndedError,
    connection_receive_flow::ConnectionReceiveFlowController,
    connection_send_credit::ConnectionSendFlowController,
    receive::{
        flow_control::ReceiveFlowControlPolicy,
        remote_reset::{RemoteReset, RemoteResetFacts},
        termination::ReceiveTerminationPolicy,
        violation::{OnResetStreamError, ResetStreamViolation},
    },
    receive_buffer::StreamReceiveBuffer,
    send::{
        finish::ResetError,
        flow_control::SendFlowControlPolicy,
        local_reset::{LocalReset, LocalResetTarget},
        termination::SendTerminationPolicy,
    },
    send_buffer::{SendMarker, StreamSendBuffer},
    stream_id_ledger::ReceivingPartFrameType,
};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode, frame::reset_stream::ResetStreamFrame,
    stream_id::StreamId,
};

/// How the streams of a composition are reset: what a sending part's reset
/// targets, what a receiving part keeps of the peer's resets, and the rules
/// of a RESET_STREAM frame.
pub trait StreamResets: 'static {
    /// The target of a reset this side sends; its frame is written into
    /// the packets that count in flight.
    type Local: LocalResetTarget<Frame: DelimitedFrame<Class = InFlightClass>>;

    /// What a receiving part keeps of the peer's resets.
    type Remote: RemoteResetFacts;

    /// Why a RESET_STREAM frame is rejected.
    type OnResetStreamError: ResetStreamViolation;

    /// The termination policy of the sending parts of
    /// `LockedStreamSet`: it resets a
    /// stream whose writer is abandoned, whose data has no destination
    /// left, or whose peer sent STOP_SENDING.
    type SendTermination: SendTerminationPolicy<Self::Local, WriteLimitReason = !>;

    /// What the peer's transport parameters allow the sending parts beyond
    /// RFC 9000's resets. The default is what a peer with unknown
    /// transport parameters allows.
    type PeerSupport: Copy + Default + fmt::Debug + Send + Sync + 'static;

    /// Supply the current peer advertisement at creation and after the handshake.
    fn set_peer_support(_: &mut Self::SendTermination, _: Self::PeerSupport) {}

    /// The reset frame of this kind besides RESET_STREAM, which a receiving
    /// part takes ([`on_reset_frame`](Self::on_reset_frame)); RFC 9000's
    /// resets have none, an empty enum.
    type ResetFrame;

    /// What an application asks a sending part to reset with besides an
    /// error code alone ([`reset_with`](Self::reset_with)); RFC 9000's
    /// resets have nothing more, an empty enum.
    type ResetRequest;

    /// Why a reset with a [`ResetRequest`](Self::ResetRequest) fails, `Lc`
    /// being this endpoint's reason for closing; a layer that ended is one
    /// of its failures.
    type ResetRequestError<Lc>: From<LayerEndedError<Lc>>;

    /// The termination policy that resets with `abandon_code` when the
    /// writer is abandoned and with `destination_exhausted_code` when data
    /// has no destination left.
    fn send_termination(
        abandon_code: ApplicationErrorCode,
        destination_exhausted_code: ApplicationErrorCode,
    ) -> Self::SendTermination;

    /// `receiver` takes a RESET_STREAM frame, with `connection`, the
    /// connection's receive flow controller.
    ///
    /// # Errors
    ///
    /// [`OnResetStreamError`](Self::OnResetStreamError) if the frame breaks
    /// a rule; the connection closes.
    fn on_reset_stream<C, Lc>(
        receiver: &mut StreamReceiver<C, Lc, Self::Remote>,
        frame: ResetStreamFrame,
        connection: &mut ConnectionReceiveFlowController,
    ) -> Result<(), Self::OnResetStreamError>
    where
        C: StreamReceiveBuffer + ReceiveFlowControlPolicy + ReceiveTerminationPolicy<Self::Remote>;

    /// `sender` resets its stream with `error_code`, ending it with
    /// RESET_STREAM.
    ///
    /// # Errors
    ///
    /// [`ResetError`] as the sender's own reset returns it.
    fn reset<C, K, Lc, B, M>(
        sender: &mut StreamSender<C, K, Lc, Self::Local, B, M>,
        error_code: ApplicationErrorCode,
    ) -> Result<(), ResetError<Lc>>
    where
        K: ConnectionSendFlowController,
        M: SendMarker,
        C: StreamSendBuffer<B, K::Reservation, M>
            + SendFlowControlPolicy<Self::Local>
            + SendTerminationPolicy<Self::Local>;

    /// The stream `frame` names.
    fn reset_frame_stream_id(frame: &Self::ResetFrame) -> StreamId;

    /// The type of `frame`, as the checks of the streams' identity report
    /// it.
    fn reset_frame_type(frame: &Self::ResetFrame) -> ReceivingPartFrameType;

    /// `receiver` takes the reset frame `frame` of this kind, with
    /// `connection`, the connection's receive flow controller, as
    /// [`on_reset_stream`](Self::on_reset_stream) takes RESET_STREAM.
    ///
    /// # Errors
    ///
    /// [`OnResetStreamError`](Self::OnResetStreamError) if the frame breaks
    /// a rule; the connection closes.
    fn on_reset_frame<C, Lc>(
        receiver: &mut StreamReceiver<C, Lc, Self::Remote>,
        frame: Self::ResetFrame,
        connection: &mut ConnectionReceiveFlowController,
    ) -> Result<(), Self::OnResetStreamError>
    where
        C: StreamReceiveBuffer + ReceiveFlowControlPolicy + ReceiveTerminationPolicy<Self::Remote>;

    /// `sender` resets its stream as `request` asks, with `support`, what
    /// the peer's parameters allow.
    ///
    /// # Errors
    ///
    /// [`ResetRequestError`](Self::ResetRequestError) if the request is
    /// refused; nothing changes then.
    fn reset_with<C, K, Lc, B, M>(
        sender: &mut StreamSender<C, K, Lc, Self::Local, B, M>,
        support: Self::PeerSupport,
        request: Self::ResetRequest,
    ) -> Result<(), Self::ResetRequestError<Lc>>
    where
        K: ConnectionSendFlowController,
        M: SendMarker,
        C: StreamSendBuffer<B, K::Reservation, M>
            + SendFlowControlPolicy<Self::Local>
            + SendTerminationPolicy<Self::Local>;
}

/// The resets of RFC 9000 (§3.1, §3.2, §19.4): RESET_STREAM abandons all
/// the data of a stream, and a later one changes nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rfc9000StreamResets;

impl StreamResets for Rfc9000StreamResets {
    type Local = LocalReset;
    type Remote = RemoteReset;
    type OnResetStreamError = OnResetStreamError;
    type SendTermination = ResetOnAbandonTermination;
    type PeerSupport = ();
    type ResetFrame = !;
    type ResetRequest = !;
    type ResetRequestError<Lc> = LayerEndedError<Lc>;

    fn send_termination(
        abandon_code: ApplicationErrorCode,
        destination_exhausted_code: ApplicationErrorCode,
    ) -> ResetOnAbandonTermination {
        ResetOnAbandonTermination::new(abandon_code, destination_exhausted_code)
    }

    fn on_reset_stream<C, Lc>(
        receiver: &mut StreamReceiver<C, Lc, RemoteReset>,
        frame: ResetStreamFrame,
        connection: &mut ConnectionReceiveFlowController,
    ) -> Result<(), OnResetStreamError>
    where
        C: StreamReceiveBuffer + ReceiveFlowControlPolicy + ReceiveTerminationPolicy<RemoteReset>,
    {
        receiver.on_reset_stream(frame, connection)
    }

    fn reset<C, K, Lc, B, M>(
        sender: &mut StreamSender<C, K, Lc, LocalReset, B, M>,
        error_code: ApplicationErrorCode,
    ) -> Result<(), ResetError<Lc>>
    where
        K: ConnectionSendFlowController,
        M: SendMarker,
        C: StreamSendBuffer<B, K::Reservation, M>
            + SendFlowControlPolicy<LocalReset>
            + SendTerminationPolicy<LocalReset>,
    {
        sender.reset(error_code)
    }

    fn reset_frame_stream_id(frame: &!) -> StreamId {
        match *frame {}
    }

    fn reset_frame_type(frame: &!) -> ReceivingPartFrameType {
        match *frame {}
    }

    fn on_reset_frame<C, Lc>(
        _: &mut StreamReceiver<C, Lc, RemoteReset>,
        frame: !,
        _: &mut ConnectionReceiveFlowController,
    ) -> Result<(), OnResetStreamError>
    where
        C: StreamReceiveBuffer + ReceiveFlowControlPolicy + ReceiveTerminationPolicy<RemoteReset>,
    {
        match frame {}
    }

    fn reset_with<C, K, Lc, B, M>(
        _: &mut StreamSender<C, K, Lc, LocalReset, B, M>,
        (): (),
        request: !,
    ) -> Result<(), LayerEndedError<Lc>>
    where
        K: ConnectionSendFlowController,
        M: SendMarker,
        C: StreamSendBuffer<B, K::Reservation, M>
            + SendFlowControlPolicy<LocalReset>
            + SendTerminationPolicy<LocalReset>,
    {
        match request {}
    }
}
