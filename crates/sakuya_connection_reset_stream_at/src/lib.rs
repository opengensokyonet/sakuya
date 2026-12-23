//! The reliable stream reset extension (RESET_STREAM_AT) as a part of a
//! connection, as specified by the Internet-Draft
//! [draft-ietf-quic-reliable-stream-reset-11]; the draft is not an RFC and
//! may still change.
//!
//! With the part a composition resets its streams reliably
//! ([`ReliableStreamResets`]): a stream writer may reset at a reliable
//! size ([`ResetStreamAt`]), which RESET_STREAM_AT announces, and a stream
//! reader keeps the reliable size of the peer's. The part has no intents
//! and no frame sources of its own: the reset frames of version 1's streams
//! are those of the reset kind, RESET_STREAM_AT among them.
//!
//! - **Transport parameter.** The part sends `reset_stream_at` (§3) as it is
//!   configured: its share of the connection node is its own
//!   [`LocalTransportParameters`], made from the slots the part is given
//!   when the connection is made (its `Args`,
//!   [`ResetStreamAtConnectionArgs`]). A composition with the part need not
//!   announce it. A value of the peer's that is not empty closes the
//!   connection with TRANSPORT_PARAMETER_ERROR (§3). A server that resumes
//!   a connection settles it by the composition's policy
//!   ([`ResetStreamAtChoices::ResumedParametersPolicy`]); accepting 0-RTT,
//!   it does not leave out a parameter it remembers (§3). A client whose
//!   0-RTT was accepted without the remembered parameter closes the
//!   connection with PROTOCOL_VIOLATION
//!   ([`ConnectionError::ZeroRttExtensionDisabled`]).
//! - **Sending.** A stream writer resets at a reliable size only when the
//!   peer announced the parameter. When the stream set is built, it reads
//!   the peer's support from the transport parameters. Without support,
//!   the reset fails with
//!   [`ResetAtError::NotSupportedByPeer`]; no RESET_STREAM_AT is sent then.
//!   The handle of the layer tells beforehand ([`PeerResetStreamAt`]).
//!   A client's early layer is made on the remembered parameters and takes
//!   the server's of this handshake once they are known (RFC 9000 §7.4.1):
//!   a server that announces the parameter only now allows the resets from
//!   then on.
//! - **Receiving.** A RESET_STREAM_AT that arrives when this side did not
//!   announce the parameter closes the connection with
//!   FRAME_ENCODING_ERROR before the stream it names is looked for: for
//!   this connection it is a frame of a type it does not know (RFC 9000
//!   §12.4). Otherwise the stream set takes it as the reset kind's frame
//!   ([`StreamSet::on_reset_frame`](sakuya_connection::v1::streams::StreamSet::on_reset_frame)). A
//!   reset that changes the error code of an earlier one of the stream,
//!   RESET_STREAM as well as RESET_STREAM_AT, closes the connection with
//!   STREAM_STATE_ERROR (§5.2).
//!
//! [draft-ietf-quic-reliable-stream-reset-11]: https://www.ietf.org/archive/id/draft-ietf-quic-reliable-stream-reset-11.html
#![feature(associated_type_defaults)]
#![feature(impl_trait_in_assoc_type)]
#![warn(missing_docs)]

extern crate self as sakuya_connection_reset_stream_at;

mod driver_part;
pub mod required_prefix;

/// Declarations used by formal compositions that include reliable stream reset.
#[doc(hidden)]
pub mod driver_declarations {
    #[nitori_driver::reexport_declarations(part)]
    pub use super::driver_part::ResetStreamAtDriverPart;
    #[nitori_driver::reexport_declarations(Contribute)]
    pub use super::driver_part::{ReadPeerResetStreamAt, ReceiveResetStreamAt};
}

use core::{
    future::{Future, poll_fn},
    marker::PhantomData,
    task::{Context, Poll},
};

use bytes::{Buf, Bytes};
use nitori_bytes::SplitTo;
use sakuya_connection::protocol::{OnResetStreamErrorOf, Protocol, ProtocolStep, StreamResetsOf};
use sakuya_stream_reset_stream_at::{
    receive::{OnResetStreamError, RemoteResetAt},
    send::{self, LocalResetAt, PeerResetStreamAtSupport},
};
use sakuya_stream_sets::receive::StreamReceiver;
use sakuya_stream_sets::reset_stream_at::send::PrefixKeepingTermination;
use sakuya_stream_sets::reset_stream_at::{
    receive::ResetStreamAtReceiver, send::ResetStreamAtSender,
};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_sets::send::StreamSender;
use sakuya_stream_sets::send::termination::ResetOnAbandonTermination;
use sakuya_stream_v1::receive::violation::ResetStreamViolation;
use sakuya_stream_v1::{
    connection::LayerEndedError,
    connection_receive_flow::ConnectionReceiveFlowController,
    connection_send_credit::ConnectionSendFlowController,
    receive::{flow_control::ReceiveFlowControlPolicy, termination::ReceiveTerminationPolicy},
    receive_buffer::StreamReceiveBuffer,
    send::{
        finish::ResetError, flow_control::SendFlowControlPolicy, termination::SendTerminationPolicy,
    },
    send_buffer::{SendMarker, StreamSendBuffer},
    send_options::urgency::SendUrgency,
    stream_id_ledger::ReceivingPartFrameType,
    waker_registration::WakerRegistration,
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List0, Lookup, PartsError, Sum, Sum0};
use sakuya_wire_reset_stream_at::{
    FrameType, ResetStreamAt as ResetStreamAtParameter, ResetStreamAtFrame,
    codec::{self, ReadResetStreamAtFrameError},
};
use sakuya_wire_v1::parameters::{
    KeyedParameter, ParameterLocalIndexOf, ParameterOffset, ParameterOffsetOf, ParametersPart,
    TrailingBytesError,
};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    frame::{
        reset_stream::ResetStreamFrame,
        set::{FrameFieldsError, FrameSetPart, FrameTypeValues},
    },
    stream_id::StreamId,
    transport_error::TransportErrorCode,
    transport_parameters::TransportParameterSpace,
};
use snafu::{Snafu, ensure};

use sakuya_connection::{
    dispatch::FrameFieldsErrorPart,
    error::{ConnectionErrorPart, TransportParameterValueErrorPart},
    frame_source::{FrameSourcePart, PacketKind},
    send_strategy::{AnyActiveLinkPath, HoldWakes, IntentPublisher, SendIntentPart},
    shared::SharedConnection,
    start::PartStart,
    v1::{
        Choices, HostOf,
        application_handles::{
            capabilities::ConnectionCloseCause,
            established_layer::EstablishedLayerHandle,
            layer_call::LayerLender,
            stream::{StreamWrite, StreamWriter, holder::StreamHolder},
            stream_layer::StreamLayerLender,
        },
        close::TransportClose,
        events::SharedEvents,
        parameters::{
            AcceptedZeroRttParametersPart, LocalTransportParameters, PartSlots,
            ResumedParametersPolicy, UseConfiguredParameters,
        },
        send_planning::StrategyPublisherForTicket,
        streams::{
            StreamSetFrameError,
            locked::application::LockedStreamSendShare,
            native_set::peer_reset_support::PeerResetSupport,
            owned::{OwnedStreamSet, ends::LentStreamSend},
            send::StreamIntent,
        },
    },
};

/// The reliable stream reset extension, one part of a composition.
///
/// What the part is given when the connection is made, its `Args`, is a
/// [`ResetStreamAtConnectionArgs`]: the slots of its transport parameter,
/// as it sends them, and the policy of the parameter on resumption.
#[derive(Debug, nitori_driver::id::Numbered)]
pub struct Part;

/// What `sakuya_connection::composition!` writes for the extension.
#[doc(hidden)]
pub use crate::__reset_stream_at_part_entry as Part;

/// What the host chooses for the extension, on its own type: the type
/// that is its choices for version 1 ([`HostOf`]). A composition with the
/// extension has choices `T` with `T: Choices<Host: ResetStreamAtChoices>`.
pub trait ResetStreamAtChoices: 'static {
    /// What decides, for a connection a server resumes, how the
    /// extension's transport parameter goes
    /// ([`ResumedParametersPolicy`]); the default sends it as configured.
    type ResumedParametersPolicy: ResumedParametersPolicy<PartSlots<Part>> + Clone + 'static =
        UseConfiguredParameters;
}

/// The extension's policy of its transport parameter on resumption, of the
/// choices `T`.
pub type ResetStreamAtResumedParametersPolicyOf<T> =
    <HostOf<T> as ResetStreamAtChoices>::ResumedParametersPolicy;

/// What the extension is given when the connection is made
/// (`ResetStreamAtConnectionArgs`): its transport parameter as this side
/// sends it, and the policy `R` of the parameter on resumption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetStreamAtConnectionArgs<R = UseConfiguredParameters> {
    /// The slots of the extension's transport parameter:
    /// `list![Some(ResetStreamAt)]` announces `reset_stream_at`, which is
    /// what a composition with the part is for, and `list![None]` leaves
    /// it out.
    pub transport_parameters: PartSlots<Part>,
    /// What decides how the transport parameter goes when a server resumes
    /// a connection; a client does not use it.
    pub resumed_parameters_policy: R,
}

// ---- the reset kind ----

/// The resets of the extension: a stream sends RESET_STREAM_AT as well as
/// RESET_STREAM ([`LocalResetAt`]) and keeps the reliable size of the
/// peer's ([`RemoteResetAt`]); a reset that changes the error code of an
/// earlier one is a STREAM_STATE_ERROR (§5.2).
///
/// A sending part resets at a reliable size only when the peer announced
/// `reset_stream_at`: [`PeerSupport`](StreamResets::PeerSupport) is the
/// peer's [`PeerResetStreamAtSupport`], if it gave one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReliableStreamResets;

impl StreamResets for ReliableStreamResets {
    type Local = LocalResetAt;
    type Remote = RemoteResetAt;
    type OnResetStreamError = OnResetStreamError;
    type SendTermination = PrefixKeepingTermination;
    type PeerSupport = Option<PeerResetStreamAtSupport>;
    type ResetFrame = ResetStreamAtFrame;
    type ResetRequest = ResetStreamAtRequest;
    type ResetRequestError<Lc> = ResetAtError<Lc>;

    fn send_termination(
        abandon_code: ApplicationErrorCode,
        destination_exhausted_code: ApplicationErrorCode,
    ) -> PrefixKeepingTermination {
        PrefixKeepingTermination::new(ResetOnAbandonTermination::new(
            abandon_code,
            destination_exhausted_code,
        ))
    }

    fn on_reset_stream<C, Lc>(
        receiver: &mut StreamReceiver<C, Lc, RemoteResetAt>,
        frame: ResetStreamFrame,
        connection: &mut ConnectionReceiveFlowController,
    ) -> Result<(), OnResetStreamError>
    where
        C: StreamReceiveBuffer + ReceiveFlowControlPolicy + ReceiveTerminationPolicy<RemoteResetAt>,
    {
        receiver.on_reset_stream(frame, connection)
    }

    fn reset<C, K, Lc, B, M>(
        sender: &mut StreamSender<C, K, Lc, LocalResetAt, B, M>,
        error_code: ApplicationErrorCode,
    ) -> Result<(), ResetError<Lc>>
    where
        K: ConnectionSendFlowController,
        M: SendMarker,
        C: StreamSendBuffer<B, K::Reservation, M>
            + SendFlowControlPolicy<LocalResetAt>
            + SendTerminationPolicy<LocalResetAt>,
    {
        sender.reset(error_code)
    }

    fn reset_frame_stream_id(frame: &ResetStreamAtFrame) -> StreamId {
        frame.stream_id().get()
    }

    fn reset_frame_type(_: &ResetStreamAtFrame) -> ReceivingPartFrameType {
        ReceivingPartFrameType::Extension(VarInt::from_u32(RESET_STREAM_AT_FRAME_TYPE))
    }

    fn on_reset_frame<C, Lc>(
        receiver: &mut StreamReceiver<C, Lc, RemoteResetAt>,
        frame: ResetStreamAtFrame,
        connection: &mut ConnectionReceiveFlowController,
    ) -> Result<(), OnResetStreamError>
    where
        C: StreamReceiveBuffer + ReceiveFlowControlPolicy + ReceiveTerminationPolicy<RemoteResetAt>,
    {
        receiver.on_reset_stream_at(frame, connection)
    }

    /// Checks whether the layer ended before
    /// [`ResetAtError::NotSupportedByPeer`]: once the layer ended,
    /// [`send::ResetAtError::LayerEnded`] is returned even when the peer
    /// did not announce `reset_stream_at`.
    fn reset_with<C, K, Lc, B, M>(
        sender: &mut StreamSender<C, K, Lc, LocalResetAt, B, M>,
        support: Option<PeerResetStreamAtSupport>,
        request: ResetStreamAtRequest,
    ) -> Result<(), ResetAtError<Lc>>
    where
        K: ConnectionSendFlowController,
        M: SendMarker,
        C: StreamSendBuffer<B, K::Reservation, M>
            + SendFlowControlPolicy<LocalResetAt>
            + SendTerminationPolicy<LocalResetAt>,
    {
        if let Some(end) = sender.layer_end() {
            return Err(LayerEndedError::new(end.clone()).into());
        }
        let Some(support) = support else {
            return NotSupportedByPeerSnafu.fail();
        };
        sender.reset_at(support, request.code, request.reliable_size)?;
        Ok(())
    }
}

/// A reset at a reliable size, as a stream writer asks for it
/// ([`ResetStreamAt::reset_at`]): the request of the extension's reset kind
/// (`ResetStreamAtRequest`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResetStreamAtRequest {
    /// The application error code of the reset.
    pub code: ApplicationErrorCode,
    /// How many of the stream's first bytes are still delivered reliably.
    pub reliable_size: VarInt,
}

/// The protocol capabilities with reliable stream resets enabled.
pub struct WithReliableStreamResets<Prev>(PhantomData<fn() -> Prev>);

impl<Prev: Protocol> Protocol for WithReliableStreamResets<Prev> {
    type Version = Prev::Version;
    type StreamResets = ReliableStreamResets;
    type LogicalPath = Prev::LogicalPath;
    type OneRttProtection = Prev::OneRttProtection;
    type ApplicationAck = Prev::ApplicationAck;
    type ConnectionIdFrames = Prev::ConnectionIdFrames;
}

/// The streams of the composition reset reliably.
impl<Prev: Protocol> ProtocolStep<Prev> for Part {
    type Output = WithReliableStreamResets<Prev>;
}

// ---- the frames written ----

// ---- the stream writer ----

/// What a stream's sending part can be asked besides [`StreamWrite`] in a
/// composition with the extension (`ResetStreamAt`): to reset at a reliable
/// size.
///
/// The semantics are those of the sending part
/// (`sakuya_stream_reset_stream_at::send`).
pub trait ResetStreamAt {
    /// This endpoint's reason for closing, which the layer's end carries.
    type CloseCause;

    /// Resets the stream with `code`, keeping the reliable delivery of its
    /// first `reliable_size` bytes, and ends it with RESET_STREAM_AT, also
    /// for a reliable size of zero.
    ///
    /// # Errors
    ///
    /// The sending part's [`send::ResetAtError::LayerEnded`] once the layer
    /// ended, then [`ResetAtError::NotSupportedByPeer`], then the sending
    /// part's other [`send::ResetAtError`]s; nothing changes then.
    fn reset_at(
        &mut self,
        code: ApplicationErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), ResetAtError<Self::CloseCause>>;

    /// The future of [`reliable_acknowledged`](Self::reliable_acknowledged).
    type ReliableAcknowledged<'a>: Future<Output = Result<VarInt, LayerEndedError<Self::CloseCause>>>
        + 'a
    where
        Self: 'a;

    /// Done once the data below the reliable size, and the frame that ends the
    /// stream, were acknowledged by the peer: the reliable size then. It is the
    /// final size after a normal close, and zero after a reset that keeps no
    /// data. While the stream is neither closed nor reset, it waits.
    ///
    /// The reliable size can be lowered while this waits, also by the reset
    /// that answers the peer's STOP_SENDING: it waits for the new one, so a
    /// caller that needs a prefix delivered compares the size it gets.
    /// Dropping the future withdraws the wait.
    ///
    /// # Errors
    ///
    /// How the layer ended, if it did before. Asked after the layer ended, it
    /// may give that for a stream that was acknowledged in time, too, as
    /// [`all_acknowledged`](sakuya_connection::v1::application_handles::stream::StreamWrite::all_acknowledged)
    /// may.
    fn reliable_acknowledged(&mut self) -> Self::ReliableAcknowledged<'_>;

    /// One poll of [`reliable_acknowledged`](Self::reliable_acknowledged),
    /// for a caller that keeps its wait beside the writer, which the future
    /// borrows. While it is `Pending`, the waker of `cx` is registered in
    /// `registration`: the caller keeps that until the next poll, which
    /// replaces it, and drops it to withdraw the wait. It is empty once the
    /// result is given.
    ///
    /// # Errors
    ///
    /// As [`reliable_acknowledged`](Self::reliable_acknowledged).
    fn poll_reliable_acknowledged(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Self::CloseCause>>>;
}

/// [`ResetStreamAt::reset_at`] fails; `C` is this endpoint's reason for
/// closing.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum ResetAtError<C> {
    /// The peer did not announce `reset_stream_at`, so no RESET_STREAM_AT
    /// may be sent to it (§3).
    #[snafu(display("the peer does not take RESET_STREAM_AT"))]
    NotSupportedByPeer,
    /// The sending part refused the reset.
    #[snafu(transparent)]
    Stream {
        /// The sending part's failure.
        source: send::ResetAtError<C>,
    },
}

/// A layer that ended is the sending part's failure.
impl<C> From<LayerEndedError<C>> for ResetAtError<C> {
    fn from(ended: LayerEndedError<C>) -> Self {
        Self::Stream {
            source: ended.into(),
        }
    }
}

/// A borrowed share resets as the share does.
impl<E: ResetStreamAt + ?Sized> ResetStreamAt for &mut E {
    type CloseCause = E::CloseCause;

    fn reset_at(
        &mut self,
        code: ApplicationErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), ResetAtError<E::CloseCause>> {
        (**self).reset_at(code, reliable_size)
    }

    type ReliableAcknowledged<'a>
        = E::ReliableAcknowledged<'a>
    where
        Self: 'a;

    fn reliable_acknowledged(&mut self) -> Self::ReliableAcknowledged<'_> {
        (**self).reliable_acknowledged()
    }

    fn poll_reliable_acknowledged(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<E::CloseCause>>> {
        (**self).poll_reliable_acknowledged(registration, cx)
    }
}

/// The writer resets through its share.
impl<E: StreamWrite + ResetStreamAt> ResetStreamAt for StreamWriter<E> {
    type CloseCause = <E as ResetStreamAt>::CloseCause;

    fn reset_at(
        &mut self,
        code: ApplicationErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), ResetAtError<<E as ResetStreamAt>::CloseCause>> {
        self.share.reset_at(code, reliable_size)
    }

    type ReliableAcknowledged<'a>
        = E::ReliableAcknowledged<'a>
    where
        Self: 'a;

    fn reliable_acknowledged(&mut self) -> Self::ReliableAcknowledged<'_> {
        self.share.reliable_acknowledged()
    }

    fn poll_reliable_acknowledged(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<<E as ResetStreamAt>::CloseCause>>> {
        self.share.poll_reliable_acknowledged(registration, cx)
    }
}

/// A share of a locked stream set resets at a reliable size with what the
/// peer's parameters allow, those of this handshake once they are known
/// ([`LockedStreamSendShare::reset_with`]).
impl<Lc, K, P, H, E, C> ResetStreamAt
    for LockedStreamSendShare<Lc, K, ReliableStreamResets, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type CloseCause = Lc;

    fn reset_at(
        &mut self,
        code: ApplicationErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), ResetAtError<Lc>> {
        self.reset_with(ResetStreamAtRequest {
            code,
            reliable_size,
        })
    }

    type ReliableAcknowledged<'a>
        = impl Future<Output = Result<VarInt, LayerEndedError<Lc>>> + 'a
    where
        Self: 'a;

    fn reliable_acknowledged(&mut self) -> Self::ReliableAcknowledged<'_> {
        let mut registration = None;
        poll_fn(move |cx| self.poll_reliable_acknowledged(&mut registration, cx))
    }

    fn poll_reliable_acknowledged(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        // the share's own method, which is no part of the trait
        LockedStreamSendShare::poll_reliable_acknowledged(self, registration, cx)
    }
}

/// The sending part of a stream of an owned stream set resets at a reliable
/// size with what the peer's parameters allow, those of this handshake once
/// they are known ([`LentStreamSend::reset_with`]).
impl<A, Lc, K, P, E, Ij, H: StreamHolder> ResetStreamAt for LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, ReliableStreamResets, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type CloseCause = Lc;

    fn reset_at(
        &mut self,
        code: ApplicationErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), ResetAtError<Lc>> {
        self.reset_with(ResetStreamAtRequest {
            code,
            reliable_size,
        })
    }

    type ReliableAcknowledged<'a>
        = impl Future<Output = Result<VarInt, LayerEndedError<Lc>>> + 'a
    where
        Self: 'a;

    fn reliable_acknowledged(&mut self) -> Self::ReliableAcknowledged<'_> {
        let mut registration = None;
        poll_fn(move |cx| self.poll_reliable_acknowledged(&mut registration, cx))
    }

    fn poll_reliable_acknowledged(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        // the share's own method, which is no part of the trait
        LentStreamSend::poll_reliable_acknowledged(self, registration, cx)
    }
}

// ---- the handle of the layer ----

/// Asking an established layer whether its peer takes RESET_STREAM_AT
/// (`PeerResetStreamAt`), before any stream is reset at a reliable size: a
/// protocol that cannot do without such resets asks before it relies on
/// them.
pub trait PeerResetStreamAt: ConnectionCloseCause {
    /// Whether the peer announced `reset_stream_at`, so that
    /// [`ResetStreamAt::reset_at`] does not fail with
    /// [`ResetAtError::NotSupportedByPeer`]. On a client's early layer it is
    /// what the server announced on the connection the ticket is from, until
    /// its parameters of this handshake are known: `false` may then turn to
    /// `true`, and `true` stays (draft §3). That holds for this layer: one
    /// that takes its place after the server rejected 0-RTT has an answer of
    /// its own.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended: it tells how it did, and
    /// why the connection closed if that is how.
    fn peer_supports_reset_stream_at(&self) -> Result<bool, LayerEndedError<Self::CloseCause>>;
}

/// The layer's stream set knows, whatever the set.
impl<S> PeerResetStreamAt for EstablishedLayerHandle<S>
where
    S: SharedConnection,
    StreamLayerLender<S>: LayerLender<
            Set: PeerResetSupport<Support = Option<PeerResetStreamAtSupport>>,
            CloseCause = <Self as ConnectionCloseCause>::CloseCause,
        >,
{
    fn peer_supports_reset_stream_at(&self) -> Result<bool, LayerEndedError<Self::CloseCause>> {
        StreamLayerLender::new(self.reach().clone())
            .with(|set, _| set.peer_reset_support().is_some())
    }
}

// ---- the error ----

/// An error of the extension in a connection: one variant for each kind of
/// failure, each with the transport error code it closes with.
///
/// `R` is the failure of a reset frame of the reset kind of the
/// composition, by default the extension's ([`OnResetStreamErrorOf`]).
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum ConnectionError<R = OnResetStreamError> {
    /// A RESET_STREAM_AT frame arrived, though this side did not announce
    /// `reset_stream_at`: for this connection the frame is of a type it does
    /// not know (FRAME_ENCODING_ERROR, RFC 9000 §12.4).
    #[snafu(display("RESET_STREAM_AT frame without reset_stream_at announced"))]
    NotAnnounced,
    /// The fields of a RESET_STREAM_AT frame could not be read.
    #[snafu(display("RESET_STREAM_AT frame fields read failed"))]
    ReadFrameFields {
        /// The failure.
        source: ReadResetStreamAtFrameError,
    },
    /// The stream set rejected a RESET_STREAM_AT frame: it names a stream it
    /// must not, or the stream's receiving part rejected it.
    #[snafu(display("RESET_STREAM_AT frame rejected by the streams"))]
    StreamSet {
        /// The broken rule.
        source: StreamSetFrameError<R>,
    },
    /// A RESET_STREAM_AT frame arrived while the connection has no
    /// established layer and is not closing; the connection closes with
    /// INTERNAL_ERROR. It does not happen, as for version 1's frames of
    /// streams.
    #[snafu(display("RESET_STREAM_AT frame without an established layer"))]
    NoEstablishedLayer,
    /// A server accepted this client's 0-RTT without the `reset_stream_at`
    /// the ticket remembers, which it must keep (PROTOCOL_VIOLATION, §3):
    /// the client may already have reset at a reliable size in 0-RTT.
    #[snafu(display("0-RTT accepted without the remembered reset_stream_at"))]
    ZeroRttExtensionDisabled,
    /// The peer's `reset_stream_at` has a value that is not empty
    /// (TRANSPORT_PARAMETER_ERROR, §3).
    #[snafu(display("reset_stream_at value rejected"))]
    ParameterValue {
        /// The broken rule.
        source: TrailingBytesError,
    },
}

/// The Frame Type value of RESET_STREAM_AT (§4).
const RESET_STREAM_AT_FRAME_TYPE: u32 = 0x24;

/// The Frame Type field holds RESET_STREAM_AT for a failure of a frame; the
/// reason phrase is what this layer shows, without its sources.
impl<R: ResetStreamViolation> TransportClose for ConnectionError<R> {
    fn code(&self) -> TransportErrorCode {
        match self {
            Self::NotAnnounced => TransportErrorCode::FRAME_ENCODING_ERROR,
            Self::ReadFrameFields { source } => source.transport_error_code(),
            Self::StreamSet { source } => source.transport_error_code(),
            Self::NoEstablishedLayer => TransportErrorCode::INTERNAL_ERROR,
            Self::ZeroRttExtensionDisabled => TransportErrorCode::PROTOCOL_VIOLATION,
            Self::ParameterValue { .. } => TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
        }
    }

    fn frame_type(&self) -> Option<VarInt> {
        match self {
            Self::NotAnnounced
            | Self::ReadFrameFields { .. }
            | Self::StreamSet { .. }
            | Self::NoEstablishedLayer => Some(VarInt::from_u32(RESET_STREAM_AT_FRAME_TYPE)),
            Self::ZeroRttExtensionDisabled | Self::ParameterValue { .. } => None,
        }
    }

    fn reason_phrase(&self) -> Bytes {
        Bytes::from(self.to_string())
    }
}

/// The error of the extension in a connection of the list of parts `L`,
/// whose failures of reset frames are those of how `L` resets streams.
pub type ResetStreamAtConnectionErrorOf<L> = ConnectionError<OnResetStreamErrorOf<L>>;

impl<L: StreamResetsOf> ConnectionErrorPart<L> for Part {
    type ConnectionError = ResetStreamAtConnectionErrorOf<L>;
}

/// The one parameter of the extension takes no value.
impl<L: StreamResetsOf> TransportParameterValueErrorPart<Sum![TrailingBytesError], L> for Part {
    fn value_error(
        id: VarInt,
        source: PartsError<Sum![TrailingBytesError]>,
    ) -> ResetStreamAtConnectionErrorOf<L> {
        debug_assert_eq!(
            id,
            <ResetStreamAtParameter as sakuya_wire_v1::parameters::KeyedParameter>::ID,
            "the extension has one parameter"
        );
        ConnectionError::ParameterValue {
            source: source.0.extract(),
        }
    }
}

// ---- the part's shares ----

/// The part has no events of its own besides those of the streams.
impl sakuya_connection::v1::events::SharedEventsPart for Part {
    type SharedEvent = !;
}

/// The transport parameters of the extension are those its wire format
/// defines.
impl ParametersPart<TransportParameterSpace> for Part {
    type Parameters =
        <sakuya_wire_reset_stream_at::Part as ParametersPart<TransportParameterSpace>>::Parameters;
}

impl<P> ParameterOffset<TransportParameterSpace, P> for Part
where
    P: KeyedParameter<Space = TransportParameterSpace>,
    sakuya_wire_reset_stream_at::Part: ParameterOffset<TransportParameterSpace, P>,
{
    type Offset = ParameterOffsetOf<sakuya_wire_reset_stream_at::Part, TransportParameterSpace, P>;
    type LocalIndex =
        ParameterLocalIndexOf<sakuya_wire_reset_stream_at::Part, TransportParameterSpace, P>;
}

/// The extension has no intents and no frame sources: version 1's streams
/// write its reset frames.
impl SendIntentPart for Part {
    type SendIntents = Sum0;
    type FrameSources = List0;

    fn intent_item(intent: &Sum0) -> Sum0 {
        match *intent {}
    }
}

impl<K: PacketKind> FrameSourcePart<K> for Part {
    fn item(intent: &Sum0) -> Option<Sum0> {
        match *intent {}
    }
}

/// The extension takes [`ResetStreamAtConnectionArgs`] when a connection is
/// constructed.
impl<T: Choices<Host: ResetStreamAtChoices>, P> PartStart<T, P> for Part {
    type Input = ResetStreamAtConnectionArgs<ResetStreamAtResumedParametersPolicyOf<T>>;
}

/// Whether `sent` keeps `reset_stream_at` when it is `remembered`: a
/// server that accepts 0-RTT must not leave it out (§3).
fn reset_stream_at_kept(remembered: &PartSlots<Part>, sent: &PartSlots<Part>) -> bool {
    remembered.0.is_none() || sent.0.is_some()
}

/// A client whose 0-RTT the server accepted checks that the server kept a
/// `reset_stream_at` the ticket remembers, as §3 has it: one left out is
/// [`ConnectionError::ZeroRttExtensionDisabled`]. One announced only in
/// this handshake is no failure, and allows the resets once the server's
/// parameters are known.
impl<L, S, J> AcceptedZeroRttParametersPart<L, S, (J,)> for Part
where
    L: StreamResetsOf,
    S: Lookup<Option<ResetStreamAtParameter>, J>,
{
    fn check_accepted(
        remembered: &S,
        received: &S,
    ) -> Result<(), ResetStreamAtConnectionErrorOf<L>> {
        let announced =
            |slots: &S| Lookup::<Option<ResetStreamAtParameter>, J>::get(slots).is_some();
        ensure!(
            !announced(remembered) || announced(received),
            ZeroRttExtensionDisabledSnafu
        );
        Ok(())
    }
}

// ---- the frames received ----

/// The extension reads its frames as the wire format's part.
impl FrameSetPart for Part {
    type Run<D> = ResetStreamAtFrame;
    type Kind = FrameType;
    type TypeValue = FrameType;
    type FieldsError = codec::ReadResetStreamAtFrameError;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues =
        <sakuya_wire_reset_stream_at::Part as FrameSetPart>::FRAME_TYPE_VALUES;

    fn type_value_of(value: VarInt) -> Option<FrameType> {
        <sakuya_wire_reset_stream_at::Part as FrameSetPart>::type_value_of(value)
    }

    fn kind_of(type_value: FrameType) -> FrameType {
        <sakuya_wire_reset_stream_at::Part as FrameSetPart>::kind_of(type_value)
    }

    fn run_kind<D>(run: &ResetStreamAtFrame) -> FrameType {
        <sakuya_wire_reset_stream_at::Part as FrameSetPart>::run_kind::<D>(run)
    }

    fn read_run<S: Buf + SplitTo>(
        source: &mut S,
        type_value: FrameType,
    ) -> Result<ResetStreamAtFrame, codec::ReadResetStreamAtFrameError> {
        <sakuya_wire_reset_stream_at::Part as FrameSetPart>::read_run(source, type_value)
    }
}

/// Check that this side announced `reset_stream_at` in the parameters it
/// sent, `local`, before a RESET_STREAM_AT frame is taken; parameters not
/// sent yet announce nothing.
///
/// # Errors
///
/// [`ConnectionError::NotAnnounced`] if it did not.
fn check_announced<R>(local: &LocalTransportParameters<Part>) -> Result<(), ConnectionError<R>> {
    let announced = local
        .sent()
        .is_some_and(|slots| Lookup::<Option<ResetStreamAtParameter>, _>::get(slots).is_some());
    ensure!(announced, NotAnnouncedSnafu);
    Ok(())
}

impl<L: StreamResetsOf> FrameFieldsErrorPart<L> for Part {
    fn fields_error(error: ReadResetStreamAtFrameError) -> ResetStreamAtConnectionErrorOf<L> {
        ConnectionError::ReadFrameFields { source: error }
    }
}

#[cfg(test)]
mod tests;
