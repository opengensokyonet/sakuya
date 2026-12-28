//! The streams of a connection in its established layer: the trait of the
//! stream set ([`StreamSet`]), the facts it is made from, the failures of
//! the frames it takes, and how version 1 builds and ends it.
//!
//! The established layer of version 1 holds one stream set, of the kind the
//! host chooses ([`CommonHostChoices::Streams`](super::common_choices::CommonHostChoices::Streams)). The layer saves the
//! [`StreamSetFacts`], configuration, event handle and publishing intake.
//! The first stream operation or incoming stream or flow-control frame
//! constructs the set using the peer's current limits and reset support.
//! When the layer ends, every stream hears of it
//! ([`StreamSet::layer_ended`]). The dispatch of a packet's frames hands the
//! nine frames of streams and flow control to it (see
//! [`dispatch`](super::dispatch)).
//!
//! Every frame that names a stream passes the checks of the streams'
//! identity before it reaches the part of the stream it concerns: the
//! initiator, the directionality, a stream of this side not opened yet and
//! the limit on the peer's streams. The default stream set is
//! [`LockedStreamSet`](locked::LockedStreamSet), which gives stream writers
//! and readers held apart from the connection;
//! [`OwnedStreamSet`](owned::OwnedStreamSet) is held by the connection, and
//! only an entry to its layer reaches it.
//!
//! [`StreamSet`] has what the connection asks of a set. The application
//! opens and accepts streams through the
//! [`ApplicationStreams`](super::application_handles::stream_layer::ApplicationStreams)
//! its set implements.
//!
//! [`DeferredStreams`](owner::DeferredStreams) leaves the choice of set to
//! the [driver's owner](super::continuation). A stream or flow-control
//! frame can start that set even when the application has not opened a stream.
//!
//! The set also writes the nine frames, through one kind of frame source
//! for each, and keeps the tickets of their intents, which it publishes
//! through the send strategy's publisher, or through an intake of its own
//! that the layer takes from the strategy's core when built ([`send`]).

pub mod access;
#[cfg(test)]
mod comparison_tests;
pub mod control;
pub(crate) mod credit;
#[cfg(test)]
mod data_blocked_tests;
pub(crate) mod delivery;
pub(in crate::v1) mod driver;
mod feedback;
#[cfg(test)]
mod frame_release_tests;
pub(in crate::v1) mod held_ends;
pub(in crate::v1) mod lending;
pub mod locked;
#[doc(hidden)]
pub mod native_set;
pub mod owned;
pub mod owner;
pub mod send;
mod send_buffer_limit;
mod set_state;
mod stream_waiters;
#[cfg(test)]
pub(crate) mod test_resets;

pub use send_buffer_limit::{
    CongestionScaledSendBufferLimit, FloorAboveCeilingError, SendBufferLimit,
};
pub use stream_waiters::{StreamWaiter, StreamWaiterToken};

use sakuya_stream_v1::receive::violation::ResetStreamViolation;
use sakuya_wire_v1::frame::write::InFlightClass;

use sakuya_stream_v1::{
    connection::{AbortCause, CloseReason, LayerEnd, LayerEndedError},
    receive::violation::{OnResetStreamError, OnStreamFrameError},
    send_options::{destination::Unfulfilled, urgency::Urgency},
    stream_id_ledger::{ReceivingPartFrameError, SendingPartFrameError},
};
use sakuya_wire::parts::Lookup;

use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        data_blocked::DataBlockedFrame, max_data::MaxDataFrame,
        max_stream_data::MaxStreamDataFrame, max_streams::MaxStreamsFrame,
        reset_stream::ResetStreamFrame, stop_sending::StopSendingFrame, stream::StreamFrame,
        stream_data_blocked::StreamDataBlockedFrame, streams_blocked::StreamsBlockedFrame,
    },
    role::Role,
    stream_id::{Directionality, StreamId},
    transport_error::TransportErrorCode,
    transport_parameters::integer::{
        InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
        InitialMaxStreamDataUni, InitialMaxStreamsBidi, InitialMaxStreamsUni,
    },
};
use snafu::Snafu;

use self::send::{
    DataBlockedSummary, MaxDataSummary, MaxStreamDataSummary, MaxStreamsSummary,
    ResetStreamSummary, StopSendingSummary, StreamDataBlockedSummary, StreamIntent,
    StreamIntentKey, StreamSetFrameSummary, StreamSummary, StreamsBlockedSummary,
};
use super::{
    CloseCauseOf,
    events::SharedEvents,
    send::SendTypes,
    send_planning::{
        ComponentPublishing, HostSendStrategyTypes, StrategyPublisherForTicket, StrategyPublisherOf,
    },
};
use crate::protocol::StreamResetsOfParts;
use crate::v1::{SharedEventsOf, StreamSetFamilyOf};
use crate::{
    feedback::InjectSummary,
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_stream_sets::resets::StreamResets;

/// A kind of stream set: one stream set type for each `Lc`, `I`, `X` and `E`
/// ([`StreamSet`]), which all take the same configuration and send with the
/// same parameters. The host chooses the kind
/// ([`CommonHostChoices::Streams`](super::common_choices::CommonHostChoices::Streams)); the connection
/// gives the four types, which follow from the list of parts.
pub trait StreamSetFamily: 'static {
    /// Where the set receives the established layer's control notifications.
    type Placement: super::packet_service::Placement = control::InTree;
    /// What the composition configures the stream set with; the connection
    /// node keeps it from the connection's making until the established
    /// layer is built.
    type Config: Clone + Default + 'static;
    /// The parameters application data is sent with.
    type SendParameters: Clone + PartialEq + Default + 'static;
    /// The stream set for `Lc`, this endpoint's reason for closing, `I`,
    /// the send strategy types its intents are published to, which give
    /// what the set publishes through and the ticket it keeps for a stream
    /// intent ([`ComponentPublishing`]), `X`, how the streams are reset,
    /// and `E`, the handle the events of the streams are given through
    /// ([`ConnectionEvents::Shared`](super::events::ConnectionEvents::Shared)); a set that gives no events may drop
    /// it. Version 1 asks for it to be a [`StreamSet`] where it uses it.
    type Set<Lc, I: HostSendStrategyTypes, X: StreamResets, E: SharedEvents + Clone + 'static>
    where
        Self: ComponentPublishing<I, StreamIntent<Self::SendParameters>>;
}

/// The set of a connection's streams in its established layer.
///
/// `Lc` is the type of this endpoint's reason for closing the connection,
/// which the errors of the streams carry, and `I` the send strategy types
/// its intents are published to; `X` is how its streams are reset
/// ([`resets`](sakuya_stream_sets::resets)), which also gives the
/// failure of a RESET_STREAM frame. The driver hands it the frames of
/// streams and flow control, one method for each of the nine frames, and
/// the end of the layer; the application opens and accepts streams through
/// [`ApplicationStreams`](super::application_handles::stream_layer::ApplicationStreams).
///
/// A frame that names a stream passes the checks of the streams' identity
/// before it reaches the part of the stream it concerns. A frame that fails
/// returns a [`StreamSetFrameErrorOf`], and the connection closes: the frames
/// after it in the packet are not handed over, and what the failed frame
/// changed is not undone.
///
/// The set also writes the nine frames: each of its frame sources
/// ([`send`]) gives it the item planned, with the strategy's publisher,
/// and takes back the summaries of the frames written once their packets
/// are delivered or lost. Every method that may change what is to be sent
/// is lent the publisher, `publish`, and leaves the intents matching what
/// is due afterwards. A set that publishes through an intake of its own,
/// asked for when it is built ([`Intake`](Self::Intake)), publishes through
/// that instead, and leaves the publisher as it is; whoever lent the
/// publisher hands on what changed there either way.
pub trait StreamSet<Lc, I: HostSendStrategyTypes, X: StreamResets>: Sized {
    /// What the composition configures the stream set with; the connection
    /// node keeps it from the connection's making until the established
    /// layer is built. Its default is what a composition that sets nothing
    /// gets.
    type Config: Clone + Default;

    /// The parameters application data is sent with: what the stream
    /// intents of the data carry.
    type SendParameters;

    /// The handle the set gives the events of its streams through: the
    /// connection's ([`ConnectionEvents::Shared`](super::events::ConnectionEvents::Shared)).
    type Events;

    /// What the set publishes through apart from the publisher it is lent,
    /// got from the strategy's core when the established layer is built
    /// ([`ComponentIntake`](super::send_planning::ComponentIntake)): `()` for a set that publishes through the
    /// publisher.
    type Intake;

    /// The stream set of an established layer, from the facts of the
    /// connection, with what the peer allows the resets of the kind `X`,
    /// the configuration, the handle for the events of its streams, and
    /// what it publishes through apart from the publisher.
    fn new(
        facts: StreamSetFacts<X::PeerSupport>,
        config: Self::Config,
        events: Self::Events,
        intake: Self::Intake,
    ) -> Self;

    /// Takes a STREAM frame, which arrived in a packet protected at `level`.
    ///
    /// The frame's data is borrowed for the call only; the stream set copies
    /// whatever it keeps.
    ///
    /// # Errors
    ///
    /// [`StreamSetFrameErrorOf`] if the frame breaks a rule of streams or flow
    /// control; the connection closes.
    fn on_stream_frame<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        level: EncryptionLevel,
        frame: StreamFrame<&[u8]>,
    ) -> Result<(), StreamSetFrameErrorOf<X>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Takes a RESET_STREAM frame.
    ///
    /// # Errors
    ///
    /// As [`on_stream_frame`](Self::on_stream_frame).
    fn on_reset_stream<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: ResetStreamFrame,
    ) -> Result<(), StreamSetFrameErrorOf<X>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Takes a reset frame of the reset kind besides RESET_STREAM
    /// ([`StreamResets::ResetFrame`]): it passes the checks of the streams'
    /// identity as RESET_STREAM does, and goes to the stream's receiving
    /// part ([`StreamResets::on_reset_frame`]). A part that adds the frame
    /// dispatches it here; RFC 9000's resets have none.
    ///
    /// # Errors
    ///
    /// As [`on_reset_stream`](Self::on_reset_stream).
    fn on_reset_frame<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: X::ResetFrame,
    ) -> Result<(), StreamSetFrameErrorOf<X>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Takes a STOP_SENDING frame.
    ///
    /// # Errors
    ///
    /// As [`on_stream_frame`](Self::on_stream_frame).
    fn on_stop_sending<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: StopSendingFrame,
    ) -> Result<(), StreamSetFrameErrorOf<X>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Takes a MAX_DATA frame.
    ///
    /// # Errors
    ///
    /// As [`on_stream_frame`](Self::on_stream_frame).
    fn on_max_data<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: MaxDataFrame,
    ) -> Result<(), StreamSetFrameErrorOf<X>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Takes a MAX_STREAM_DATA frame.
    ///
    /// # Errors
    ///
    /// As [`on_stream_frame`](Self::on_stream_frame).
    fn on_max_stream_data<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: MaxStreamDataFrame,
    ) -> Result<(), StreamSetFrameErrorOf<X>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Takes a MAX_STREAMS frame.
    ///
    /// # Errors
    ///
    /// As [`on_stream_frame`](Self::on_stream_frame).
    fn on_max_streams<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: MaxStreamsFrame,
    ) -> Result<(), StreamSetFrameErrorOf<X>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Takes a DATA_BLOCKED frame.
    ///
    /// # Errors
    ///
    /// As [`on_stream_frame`](Self::on_stream_frame).
    fn on_data_blocked<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: DataBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<X>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Takes a STREAM_DATA_BLOCKED frame.
    ///
    /// # Errors
    ///
    /// As [`on_stream_frame`](Self::on_stream_frame).
    fn on_stream_data_blocked<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: StreamDataBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<X>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// Takes a STREAMS_BLOCKED frame.
    ///
    /// # Errors
    ///
    /// As [`on_stream_frame`](Self::on_stream_frame).
    fn on_streams_blocked<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        frame: StreamsBlockedFrame,
    ) -> Result<(), StreamSetFrameErrorOf<X>>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// The peer's transport parameters of this handshake are known, and
    /// grant `granted_by_peer` in place of those the set was made on, as a
    /// client's early layer is made on the remembered ones (RFC 9000
    /// §7.4.1): the connection's send credit, the limit of each sending
    /// part made so far and the limits on the streams this side opens grow
    /// to theirs, and a stream made after gets its limit from them. A limit
    /// does not shrink: a server that accepts 0-RTT lowers none, which the
    /// handshake checks, and a set made on the known parameters gets the
    /// same again.
    ///
    /// What the peer allows the resets of the set, `peer_reset_support`,
    /// takes the place of what it allowed when the set was made, for every
    /// reset from then on: a peer that announces `reset_stream_at` only in
    /// this handshake allows RESET_STREAM_AT once it is known. A server
    /// that accepts 0-RTT keeps one remembered, which the handshake checks
    /// (draft-ietf-quic-reliable-stream-reset §3). Nothing once the layer
    /// ended.
    fn peer_transport_parameters_known<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        granted_by_peer: FlowControlParameters,
        peer_reset_support: X::PeerSupport,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// The established layer ended as `end`: every stream hears of it, the
    /// intents of the set are withdrawn, and every later operation on the
    /// set reports it. The connection may go on, as when the server
    /// rejected 0-RTT, and a layer built anew publishes its own.
    fn layer_ended<Ij, Kp>(&mut self, publish: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>)
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// The driver panicked, and the layer ended as `end`; it is told instead
    /// of [`layer_ended`](Self::layer_ended), which is never called then.
    ///
    /// It only marks the end, where every operation of the application on
    /// the set, its writers and its readers looks first, and wakes
    /// everything waiting to open, accept, write or read. It does not touch
    /// the streams' state machines or the intents' tickets, as it may run
    /// while the panic unwinds, where a second panic aborts the process;
    /// it takes its locks whatever a holder that panicked left of them.
    fn driver_panicked(&mut self, end: LayerEnd<Lc>);

    /// The connection hands over how many bytes of stream data may be in
    /// flight now: what the send strategy answers for the destination of
    /// stream data from the congestion windows of the link paths
    /// ([`AnswerCongestionWindow`](crate::send_strategy::congestion_window::AnswerCongestionWindow));
    /// by default the sum of the windows of
    /// the active link paths. A set whose send buffer limit is
    /// [`SendBufferLimit::CongestionScaled`] sets its limit from it; any
    /// other limit ignores it.
    fn update_congestion_window(&mut self, window: usize);

    /// Writes STREAM frames of the stream `stream_id`: its data, its FIN,
    /// matching the planned urgency and send parameters, and first exposes
    /// what they use before it returns.
    ///
    /// It writes nothing, having resized or withdrawn the intent, when
    /// nothing is due or the frame does not fit.
    fn supply_stream<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        urgency: Urgency,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamSummary, Idx>,
        Q: PacketPosition;

    /// Writes the RESET_STREAM frame of the stream `stream_id`, as its
    /// end is now, and first exposes its final size before it returns.
    ///
    /// It writes nothing, having resized or withdrawn the intent, when
    /// nothing is due or the frame does not fit.
    fn supply_reset_stream<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<ResetStreamSummary, Idx>,
        Q: PacketPosition;

    /// Writes the STOP_SENDING frame of the stream `stream_id`.
    ///
    /// It writes nothing, having resized or withdrawn the intent, when
    /// nothing is due or the frame does not fit.
    fn supply_stop_sending<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StopSendingSummary, Idx>,
        Q: PacketPosition;

    /// Writes the MAX_DATA frame of the connection's limit now.
    ///
    /// It writes nothing, having resized or withdrawn the intent, when
    /// nothing is due or the frame does not fit.
    fn supply_max_data<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxDataSummary, Idx>,
        Q: PacketPosition;

    /// Writes the MAX_STREAM_DATA frame of the stream `stream_id`'s limit
    /// now.
    ///
    /// It writes nothing, having resized or withdrawn the intent, when
    /// nothing is due or the frame does not fit.
    fn supply_max_stream_data<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamDataSummary, Idx>,
        Q: PacketPosition;

    /// Writes the MAX_STREAMS frame of the peer's streams of
    /// `directionality`, with their limit now.
    ///
    /// It writes nothing, having resized or withdrawn the intent, when
    /// nothing is due or the frame does not fit.
    fn supply_max_streams<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        directionality: Directionality,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<MaxStreamsSummary, Idx>,
        Q: PacketPosition;

    /// Writes the DATA_BLOCKED frame of the connection's limit now.
    ///
    /// It writes nothing, having resized or withdrawn the intent, when
    /// nothing is due or the frame does not fit.
    fn supply_data_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DataBlockedSummary, Idx>,
        Q: PacketPosition;

    /// Writes the STREAM_DATA_BLOCKED frame of the stream `stream_id`'s
    /// limit now.
    ///
    /// It writes nothing, having resized or withdrawn the intent, when
    /// nothing is due or the frame does not fit.
    fn supply_stream_data_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        stream_id: StreamId,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamDataBlockedSummary, Idx>,
        Q: PacketPosition;

    /// Writes the STREAMS_BLOCKED frame of this side's streams of
    /// `directionality`, with their limit now.
    ///
    /// It writes nothing, having resized or withdrawn the intent, when
    /// nothing is due or the frame does not fit.
    fn supply_streams_blocked<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        directionality: Directionality,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<StreamsBlockedSummary, Idx>,
        Q: PacketPosition;

    /// The packet a frame of `summary` was written into was acknowledged.
    ///
    /// The data of STREAM frames that continue one another on a stream may
    /// come as one summary, whichever packets they were written into, with
    /// the FIN of the last. A set settles it by its range and does not look
    /// for one frame it wrote.
    fn on_frame_delivered<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// The packet a frame of `summary` was written into was declared lost,
    /// or its send result is unknown, or its link path ended before it was
    /// settled. A later acknowledgment of it may still come.
    fn on_frame_lost<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        summary: StreamSetFrameSummary,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;

    /// The intent of `key` was not fulfilled for `cause`.
    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        key: StreamIntentKey,
        cause: Unfulfilled,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<StreamIntent<Self::SendParameters>, Ij, Kp>;
}

/// What an operation on `id` through the shared connection gets once the
/// part it names is gone: the end of a layer whose end is not known.
pub(crate) fn held_part_gone<Lc>(id: StreamId) -> LayerEndedError<Lc> {
    // invariant: a held part stays in its table, or in the table of the
    // held parts, until its holder gives it back, which takes effect once
    // the borrow of the set an operation runs in is over; no operation names
    // it after that
    debug_assert!(false, "the held part of {id:?} is gone");
    LayerEndedError::new(LayerEnd::ConnectionClosed(CloseReason::Aborted(
        AbortCause::DriverDropped,
    )))
}

/// What a stream set is made from that the connection knows: this side's
/// role, the flow control transport parameters of both sides, and what the
/// peer's parameters allow the resets the set sends, `S`
/// ([`StreamResets::PeerSupport`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamSetFacts<S = ()> {
    /// The role of this side.
    pub role: Role,
    /// This side's transport parameters: the limits it grants the peer,
    /// which set how much the streams receive.
    pub granted_to_peer: FlowControlParameters,
    /// The peer's transport parameters: the limits the peer grants this
    /// side, which set how much the streams send.
    pub granted_by_peer: FlowControlParameters,
    /// What the peer's transport parameters allow the resets this side
    /// sends; RFC 9000's resets need nothing (`()`).
    pub peer_reset_support: S,
}

/// The transport parameters of one side that limit the streams and their
/// data (RFC 9000 §4, §18.2); an absent one is 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowControlParameters {
    /// `initial_max_data`: the connection's data.
    pub initial_max_data: InitialMaxData,
    /// `initial_max_stream_data_bidi_local`: the data of a bidirectional
    /// stream the side that sends the parameters opens.
    pub initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal,
    /// `initial_max_stream_data_bidi_remote`: the data of a bidirectional
    /// stream the other side opens.
    pub initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote,
    /// `initial_max_stream_data_uni`: the data of a unidirectional stream
    /// the other side opens.
    pub initial_max_stream_data_uni: InitialMaxStreamDataUni,
    /// `initial_max_streams_bidi`: how many bidirectional streams the other
    /// side may open.
    pub initial_max_streams_bidi: InitialMaxStreamsBidi,
    /// `initial_max_streams_uni`: how many unidirectional streams the other
    /// side may open.
    pub initial_max_streams_uni: InitialMaxStreamsUni,
}

/// Transport parameter slots that hold the six parameters of
/// [`FlowControlParameters`]; `Is` is where each one is.
pub trait FlowControlParameterSlots<Is> {
    /// The six parameters, each 0 when absent.
    fn flow_control_parameters(&self) -> FlowControlParameters;
}

impl<S, Id, Ibl, Ibr, Iu, Isb, Isu> FlowControlParameterSlots<(Id, Ibl, Ibr, Iu, Isb, Isu)> for S
where
    S: Lookup<Option<InitialMaxData>, Id>
        + Lookup<Option<InitialMaxStreamDataBidiLocal>, Ibl>
        + Lookup<Option<InitialMaxStreamDataBidiRemote>, Ibr>
        + Lookup<Option<InitialMaxStreamDataUni>, Iu>
        + Lookup<Option<InitialMaxStreamsBidi>, Isb>
        + Lookup<Option<InitialMaxStreamsUni>, Isu>,
{
    fn flow_control_parameters(&self) -> FlowControlParameters {
        FlowControlParameters {
            initial_max_data: Lookup::<Option<InitialMaxData>, Id>::get(self).unwrap_or_default(),
            initial_max_stream_data_bidi_local:
                Lookup::<Option<InitialMaxStreamDataBidiLocal>, Ibl>::get(self).unwrap_or_default(),
            initial_max_stream_data_bidi_remote: Lookup::<
                Option<InitialMaxStreamDataBidiRemote>,
                Ibr,
            >::get(self)
            .unwrap_or_default(),
            initial_max_stream_data_uni: Lookup::<Option<InitialMaxStreamDataUni>, Iu>::get(self)
                .unwrap_or_default(),
            initial_max_streams_bidi: Lookup::<Option<InitialMaxStreamsBidi>, Isb>::get(self)
                .unwrap_or_default(),
            initial_max_streams_uni: Lookup::<Option<InitialMaxStreamsUni>, Isu>::get(self)
                .unwrap_or_default(),
        }
    }
}

/// A frame the stream set took broke a rule of streams or flow control; the
/// connection closes with the transport error code
/// [`transport_error_code`](Self::transport_error_code) gives.
///
/// `R` is the failure of a RESET_STREAM frame, which the reset kind of the
/// composition gives ([`StreamResets::OnResetStreamError`]); by default
/// that of RFC 9000.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum StreamSetFrameError<R = OnResetStreamError> {
    /// A STREAM, RESET_STREAM or STREAM_DATA_BLOCKED frame names a stream
    /// that has no receiving part for it, or one beyond the limit on the
    /// peer's streams (RFC 9000 §19.4, §19.8, §19.13, §4.6).
    #[snafu(display("frame for a receiving part names a stream it must not"))]
    ReceivingPartFrame {
        /// The failed check.
        source: ReceivingPartFrameError,
    },
    /// A STOP_SENDING or MAX_STREAM_DATA frame names a stream that has no
    /// sending part for it, or one beyond the limit on the peer's streams
    /// (RFC 9000 §19.5, §19.10, §4.6).
    #[snafu(display("frame for a sending part names a stream it must not"))]
    SendingPartFrame {
        /// The failed check.
        source: SendingPartFrameError,
    },
    /// The receiving part of the stream rejected a STREAM frame: it breaks
    /// a rule of final sizes or of flow control, of the stream or of the
    /// connection (RFC 9000 §4.1, §4.5).
    #[snafu(display("STREAM frame rejected"))]
    Stream {
        /// The broken rule.
        source: OnStreamFrameError,
    },
    /// The receiving part of the stream rejected a reset frame: it breaks a
    /// rule of final sizes or of flow control (RFC 9000 §4.1, §4.5), or one
    /// of the reset kind, as the reliable stream reset extension's rule on
    /// error codes. The frame is RESET_STREAM, or the reset kind's own frame
    /// taken through the part that defines it (RESET_STREAM_AT).
    #[snafu(display("reset frame rejected"))]
    ResetStream {
        /// The broken rule.
        source: R,
    },
}

/// The failure of a frame a stream set of the reset kind `X` took.
pub type StreamSetFrameErrorOf<X> = StreamSetFrameError<<X as StreamResets>::OnResetStreamError>;

impl<R: ResetStreamViolation> StreamSetFrameError<R> {
    /// The QUIC transport error code to close the connection with.
    pub fn transport_error_code(&self) -> TransportErrorCode {
        match self {
            Self::ReceivingPartFrame { source } => source.transport_error_code(),
            Self::SendingPartFrame { source } => source.transport_error_code(),
            Self::Stream { source } => source.transport_error_code(),
            Self::ResetStream { source } => source.transport_error_code(),
        }
    }
}

/// Where the stream set chosen by `T` receives control notifications.
pub type PlacementOf<T> = <StreamSetFamilyOf<T> as StreamSetFamily>::Placement;

/// The stream set of the choices `T` and the list of parts `L`, which
/// publishes its intents to the send strategy of their send strategy types.
pub type StreamsOf<T, L> = <StreamSetFamilyOf<T> as StreamSetFamily>::Set<
    CloseCauseOf<T, L>,
    SendTypes<T, L>,
    StreamResetsOfParts<L>,
    SharedEventsOf<T, L>,
>;

/// The configuration kept in the open node to build the stream set,
/// including its replacement after 0-RTT rejection.
#[derive(Debug)]
pub struct StreamSetConfig<C>(pub C);
