//! The DATAGRAM extension ([RFC 9221]) as a part of a connection.
//!
//! With the part a connection sends and receives DATAGRAM frames: data the
//! application hands over whole, which is not retransmitted (§5.1) and not
//! flow controlled, and which may be dropped (§5).
//!
//! A host can specify a queue family when composing the connection, or
//! choose it later through [`owner`]. Both use the same negotiated maximum
//! and the same DATAGRAM wire format.
//!
//! - **Transport parameter.** The part sends `max_datagram_frame_size`
//!   (§3) as it is configured: its share of the connection node is its own
//!   [`LocalTransportParameters`], made from the part's `Args`
//!   ([`DatagramConnectionArgs`]). The default omits it. Use
//!   [`DatagramConnectionArgs::recommended`] to announce 65535 and
//!   [`application::LocalDatagrams`] to read what was sent.
//!   A value of the peer's that cannot be read closes the
//!   connection with TRANSPORT_PARAMETER_ERROR. A server that resumes a
//!   connection settles it by the composition's policy
//!   ([`DatagramChoices::ResumedParametersPolicy`]); accepting 0-RTT, it
//!   sends no value lower than the one it remembers (§3).
//! - **The queues.** The established layer builds queues on the first
//!   application operation that needs them or the first valid incoming
//!   DATAGRAM frame. The queues are of the
//!   composition's choice ([`DatagramChoices::DatagramQueues`]): what the
//!   connection gives them is fixed ([`DatagramQueues`]): the frames
//!   received with the encryption level of their packet, the frames to
//!   write and what comes of them, the operations of the application's
//!   handles, and the end of the layer. The default
//!   is [`owned::OwnedDatagramQueues`], which the connection holds: its
//!   writers, readers and tickets borrow the connection for each operation;
//!   those of [`locked::LockedDatagramQueues`] share its state and are held
//!   apart from the connection. To choose an implementation at a layer
//!   boundary, see [`owner`].
//! - **Receiving.** A DATAGRAM frame that arrives when this side did not
//!   announce a `max_datagram_frame_size` other than 0, or that is larger
//!   than the one it announced, closes the connection with
//!   PROTOCOL_VIOLATION (§3); otherwise the queues take it. The application
//!   receives through a [`ReceiveItem`] of a reader. An item is the bytes of
//!   one datagram; its metadata is the side's ([`DatagramSide::Metadata`]): a
//!   client's is empty, a server's ([`ServerDatagramMetadata`]) says whether
//!   it came in a 0-RTT packet.
//! - **Sending.** The application sends through a
//!   [`DatagramWriter`](application::DatagramWriter): each datagram is one
//!   send intent of its own ([`DatagramIntent`]), which carries the
//!   datagram's key in its queues, ranked as application data, and comes
//!   back as a ticket of the queues
//!   ([`LentDatagramTicket`](owned::LentDatagramTicket) or
//!   [`DatagramTicket`](send::DatagramTicket)) that tells whether it was
//!   sent, acknowledged or lost. Nothing is sent when the peer did not
//!   announce support, and nothing larger than the peer's limit (§3).
//!
//! [RFC 9221]: https://www.rfc-editor.org/rfc/rfc9221.html
#![feature(
    allow_internal_unstable,
    associated_type_defaults,
    impl_trait_in_assoc_type
)]
#![expect(
    internal_features,
    reason = "`composition!` writes the inferred queue binding for crates that do not enable it"
)]
#![cfg_attr(not(test), forbid(unsafe_code))]

extern crate alloc;

pub mod access;
pub mod application;
#[cfg(test)]
mod comparison_tests;
pub mod control;
pub mod driver;
mod driver_part;
mod entry;
#[cfg(feature = "qlog")]
pub mod qlog;

extern crate self as sakuya_connection_datagram;

#[doc(hidden)]
pub mod driver_declarations {
    #[nitori_driver::reexport_declarations(Build)]
    pub use crate::driver::BuildDatagramQueues;
    #[nitori_driver::reexport_declarations(Capability)]
    pub use crate::driver::DatagramRetainedFeedback;
    #[nitori_driver::reexport_declarations(Component)]
    pub use crate::driver::DriverDatagramQueuesOf;
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::driver::UpdateDatagramPeer;
    #[nitori_driver::reexport_declarations(Contribute)]
    pub use crate::driver::{
        DatagramFrameFeedback, ReceiveDatagram, ReturnDatagramEndedIntent, WriteDatagram,
    };
    #[nitori_driver::reexport_declarations(part)]
    pub use crate::driver_part::DatagramDriverPart;
    #[nitori_driver::reexport_declarations(Build, Component, from = crate::driver_part)]
    pub use crate::{DatagramQueuesConfig, RetainedDatagramQueuesOf};
}

pub mod locked;
pub mod owned;
pub mod owner;
mod remains;
pub mod send;
pub mod shared;

use alloc::vec::Vec;
use core::{
    fmt,
    task::{Context, Poll, Waker},
};

use sakuya_connection::v1::{
    application_handles::capabilities::ConnectionCloseCause, common_choices::V1Choices,
};
use sakuya_wire_v1::frame::write::InFlightClass;

use bytes::{Buf, Bytes};
use nitori_bytes::SplitTo;
use nitori_call::Receiver;
use nitori_io::{ReceiveItem, Value};
use sakuya_link::record_queue::{BoxedRecordQueue, RecordQueue as _};
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    send_options::{destination::Unfulfilled, urgency::Urgency},
    waker_registration::WakerRegistration,
};
use sakuya_var_int::{VarInt, VarIntWidth};
use sakuya_wire::parts::{List, Lookup, PartsError, Sum, Sum1, list};
use sakuya_wire_datagram::{
    DatagramFrame, DatagramTypeValue, FrameType, MaxDatagramFrameSize, codec,
};
use sakuya_wire_v1::parameters::{
    KeyedParameter, ParameterLocalIndexOf, ParameterOffset, ParameterOffsetOf, ParametersPart,
};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::set::{FrameFieldsError, FrameSetPart, FrameTypeValues},
    transport_error::TransportErrorCode,
    transport_parameters::TransportParameterSpace,
};
use snafu::{Snafu, ensure};

use self::{
    application::{DatagramFrameLimits, SendDatagramError},
    send::{
        DatagramFrames, DatagramIntent, DatagramKey, DatagramSettlement, DatagramState,
        DatagramSummary, WithdrawReport,
    },
};
use sakuya_connection::{
    connection_driver::Retained,
    dispatch::FrameFieldsErrorPart,
    error::{ConnectionErrorPart, TransportParameterValueErrorPart},
    feedback::InjectSummary,
    frame_source::{FrameSourceItemsOf, FrameSourcePart, PacketKind},
    protocol::{Protocol, ProtocolStep},
    send_strategy::{IntentTicketChanges, PlannedPacketKind, PublishOutcome, SendIntentPart},
    start::PartStart,
    v1::{
        Choices, Client, CloseCauseOf, HostOf, Server, SharedEventsOf, Side,
        application_handles::{connection::LayerId, layer_call::LayerLender},
        close::TransportClose,
        events::{DataLocation, PartEventSum, SharedEvents, SharedEventsPart, give_part_event},
        parameters::{
            AcceptedZeroRttParametersPart, LocalTransportParameters, PartSlots,
            ResumedParametersPolicy, UseConfiguredParameters,
        },
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, StrategyDestinationOf,
            StrategyPublisherForTicket, StrategyPublisherOf,
        },
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

/// Authority proof token for mutating DATAGRAM extension state and publishing
/// `DatagramIntent` items from outside the connection tree via
/// [`Lend`](nitori_driver::driver::Lend).
///
/// External crates cannot construct a `DatagramAuth` value:
///
/// ```compile_fail,E0423
/// use sakuya_connection_datagram::DatagramAuth;
///
/// let _forged = DatagramAuth(());
/// ```
#[derive(Clone, Copy, Debug)]
pub struct DatagramAuth(());

pub(crate) const DATAGRAM_AUTH: DatagramAuth = DatagramAuth(());

/// What locking `mutex` gives, whether or not a holder panicked: a holder
/// panics only on a broken invariant of its own, and the state is taken as
/// it was left.
pub(crate) fn lock<X>(mutex: &std::sync::Mutex<X>) -> std::sync::MutexGuard<'_, X> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The `max_datagram_frame_size` recommended by RFC 9221 §3.
pub const RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE: u16 = 65535;

/// The DATAGRAM extension, one part of a composition.
///
/// What the part is given when the connection is made, its `Args`, is a
/// [`DatagramConnectionArgs`]: the slots of its transport parameter, as it
/// sends them, and the configuration of the queues of the established
/// layer.
#[derive(Debug, nitori_driver::id::Numbered)]
pub struct Part;

impl nitori_driver::driver::ExternalAuthority for Part {
    type Authority = DatagramAuth;
}

/// What `sakuya_connection::composition!` writes for the extension.
#[doc(hidden)]
pub use crate::__datagram_part_entry as Part;

// ---- the choices ----

/// What the host chooses for the extension, on its own type: the type
/// that is its choices for version 1 ([`HostOf`]). A composition with the
/// extension has choices `T` with `T: Choices<Side: DatagramSide, Host:
/// DatagramChoices>`.
pub trait DatagramChoices: 'static {
    /// The kind of queues of the established layer.
    type DatagramQueues: DatagramQueuesFamily = owned::OwnedDatagramQueuesFamily;
    /// What decides, for a connection a server resumes, how the
    /// extension's transport parameter goes
    /// ([`ResumedParametersPolicy`]); the default sends it as configured.
    type ResumedParametersPolicy: ResumedParametersPolicy<PartSlots<Part>> + Clone + 'static =
        UseConfiguredParameters;
}

/// The extension's policy of its transport parameter on resumption, of the
/// choices `T`.
pub type DatagramResumedParametersPolicyOf<T> =
    <HostOf<T> as DatagramChoices>::ResumedParametersPolicy;

/// A kind of queues of the established layer: one queues type for each
/// `Lc`, this endpoint's reason for closing ([`CloseCauseOf`] for the
/// composition's list of parts), `I`, the send strategy types the
/// datagrams' intents are published to, which give what the queues publish
/// through and the ticket they keep for an intent ([`ComponentPublishing`]),
/// `S`, the side, which gives what a datagram received is, and `E`, the
/// handle the events of the datagrams are given through
/// ([`ConnectionEvents::Shared`](sakuya_connection::v1::events::ConnectionEvents::Shared));
/// all take the same configuration.
pub trait DatagramQueuesFamily: 'static {
    /// Where control notifications go. Existing queues receive them directly.
    type Placement: sakuya_connection::v1::packet_service::Placement = control::InTree;
    /// What the composition configures the queues with; the connection
    /// node keeps it from the connection's making until the established
    /// layer is built.
    type Config: Clone + Default + 'static;
    /// What the queues of the side `S` leave once their layer ended
    /// ([`DatagramQueues::Remains`]), whatever the other parameters: the part
    /// keeps it for each layer outside the connection's tree.
    type Remains<S: DatagramSide>: 'static;
    /// The queues for `Lc`, `I`, `S` and `E`; queues that give no events
    /// may drop the handle. Control notifications require [`control::Control`].
    /// Direct frame and application operations require [`DatagramQueues`].
    type Queues<Lc, I: HostSendStrategyTypes, S: DatagramSide, E: SharedEvents + Clone + 'static>
    where
        Self: ComponentPublishing<I, DatagramIntent<Urgency>>;
}

/// The kind of queues the host of the choices `T` chooses.
pub type DatagramQueuesFamilyOf<T> = <HostOf<T> as DatagramChoices>::DatagramQueues;

/// The configuration of the queues of the choices `T`.
pub type DatagramQueuesConfigOf<T> = <DatagramQueuesFamilyOf<T> as DatagramQueuesFamily>::Config;

/// What the queues of an established layer of the choices `T` leave once
/// the layer ended.
pub type DatagramLayerRemainsOf<T> =
    <DatagramQueuesFamilyOf<T> as DatagramQueuesFamily>::Remains<<T as V1Choices>::Side>;

/// What the queues of the layers of the choices `T` leave, as the part keeps
/// it outside the connection's tree.
pub type DatagramQueuesRemainsOf<T> = DatagramQueuesRemains<DatagramLayerRemainsOf<T>>;

/// The part's cell of the choices `T`, as the connection node holds it.
#[doc(hidden)]
pub type RetainedDatagramQueuesOf<T> = RetainedDatagramQueues<DatagramLayerRemainsOf<T>>;

/// The ticket the queues of the choices `T` and the list of parts `L` keep
/// for a datagram's intent.
pub type DatagramTicketOf<T, L> = <DatagramQueuesFamilyOf<T> as ComponentPublishing<
    SendTypes<T, L>,
    DatagramIntent<Urgency>,
>>::Ticket;

/// The queues of the established layer of the choices `T` and the list of
/// parts `L`.
pub type DatagramQueuesOf<T, L> = <DatagramQueuesFamilyOf<T> as DatagramQueuesFamily>::Queues<
    CloseCauseOf<T, L>,
    SendTypes<T, L>,
    <T as V1Choices>::Side,
    SharedEventsOf<T, L>,
>;

/// What one side reads of a datagram it received beside its bytes
/// (`DatagramSide`): the metadata, and how it is made from the encryption
/// level of the packet the datagram came in.
///
/// Whether a datagram came in a 0-RTT packet matters to a server only:
/// only a client sends 0-RTT packets (RFC 9000 §17.2.3), so a client reads
/// no metadata. Version 1's sides implement it ([`Client`], [`Server`]).
pub trait DatagramSide {
    /// What the application reads of one datagram received beside its bytes:
    /// the metadata of a reader's items.
    type Metadata: Send + 'static;

    /// The metadata of a datagram which came in a packet of `level`.
    fn metadata(level: EncryptionLevel) -> Self::Metadata;
}

/// One datagram received, as a reader gives it (`DatagramItem`): its bytes,
/// with the side's metadata `M` ([`DatagramSide::Metadata`]).
pub type DatagramItem<M> = Value<Bytes, M>;

/// A client reads the bytes alone.
impl<Tls, Tk, Rp> DatagramSide for Client<Tls, Tk, Rp>
where
    Client<Tls, Tk, Rp>: Side,
{
    type Metadata = ();

    fn metadata(_: EncryptionLevel) {}
}

/// A server reads whether the datagram came in a 0-RTT packet, which may
/// be replayed (RFC 9001 §9.2), as well.
impl<Tls, Ti> DatagramSide for Server<Tls, Ti>
where
    Server<Tls, Ti>: Side,
{
    type Metadata = ServerDatagramMetadata;

    fn metadata(level: EncryptionLevel) -> ServerDatagramMetadata {
        ServerDatagramMetadata {
            zero_rtt: level == EncryptionLevel::ZeroRtt,
        }
    }
}

/// What a server reads of a datagram beside its bytes
/// (`ServerDatagramMetadata`): whether it came in a 0-RTT packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerDatagramMetadata {
    zero_rtt: bool,
}

impl ServerDatagramMetadata {
    /// Whether the datagram came in a 0-RTT packet, which an attacker may
    /// replay (RFC 9001 §9.2). A server that takes no 0-RTT data receives
    /// none there, so it is `false` for every datagram.
    pub fn received_zero_rtt(self) -> bool {
        self.zero_rtt
    }
}

// ---- the queues ----

/// The queues of the established layer (`DatagramQueues`): a bounded queue
/// of the datagrams received and one of the datagrams to send. This is what
/// the connection gives them, and what they give the application
/// ([`application::Datagrams`], written once for all queues in [`shared`]).
///
/// The queues make the application's three handles, each over an entry `A` to
/// their layer ([`LayerLender`]): what a writer sends through
/// ([`Send`](Self::Send)), the reader ([`Reader`](Self::Reader)) and a
/// datagram's ticket ([`Ticket`](Self::Ticket)). Queues held in the
/// connection keep the entry in them; queues with shared state give handles
/// of that state, which keep nothing of the entry.
///
/// `Lc` is this endpoint's reason for closing, which the layer's end
/// carries, and `I` the send strategy types the datagrams' intents are
/// published to. Queues that are lent the strategy's publisher, `publish`,
/// publish through it and keep its key tickets; queues that publish through
/// an intake of their own, asked for when they are built
/// ([`Intake`](Self::Intake)), publish through that instead, and leave the
/// publisher as it is; whoever lent the publisher hands on what changed
/// there either way. A method lent the publisher takes `Ij`, the place of
/// the datagram intents in the sum of intents, and `Kp`, the ticket the
/// publisher gives for them ([`StrategyPublisherForTicket`]); its callers
/// infer both.
///
/// When calling a poll method inside a driver or application borrow, use
/// [`application::prepare_datagram_waker`] before entering that borrow.
/// Standalone queues can take an executor waker directly.
///
/// A datagram of the queues is found by its key ([`DatagramKey`]): its
/// intent, the summary of its frame and a ticket that holds no datagram
/// itself name it by it. The queues keep a held datagram until its holder
/// gives it back ([`withdraw_held`](Self::withdraw_held),
/// [`release_held`](Self::release_held)); an operation that names it after
/// that finds nothing, and reads it as withdrawn as the layer ended.
pub trait DatagramQueues<Lc, I: HostSendStrategyTypes>: Sized {
    /// What the composition configures them with.
    type Config;
    /// What a datagram writer sends through, over the entry `A` to the layer:
    /// a [`DatagramSend`](application::DatagramSend) where `A` lends what the
    /// queues publish through.
    type Send<A: LayerLender<Set = Self, CloseCause = Lc>>;
    /// The reader of the datagrams received.
    type Reader<A: LayerLender<Set = Self, CloseCause = Lc>>: Receiver<Family = Self::Reader<A>>
        + ReceiveItem<Item = Bytes, Metadata = Self::Metadata, Error = LayerEndedError<Lc>>
        + ConnectionCloseCause<CloseCause = Lc>
        + Unpin
        + Clone;
    /// The ticket of a datagram sent, held alone.
    type Ticket<A: LayerLender<Set = Self, CloseCause = Lc>>;
    /// The handle the queues give the events of the datagrams through: the
    /// connection's
    /// ([`ConnectionEvents::Shared`](sakuya_connection::v1::events::ConnectionEvents::Shared)).
    type Events;
    /// What the queues leave once their layer ended, for the application
    /// to read after: what it has not read of the datagrams received, how
    /// many were dropped, and what the tickets of the datagrams sent read
    /// ([`DatagramLayerRemains`]). The part keeps it for each layer outside
    /// the connection's tree, from the first use of the queues on
    /// ([`DatagramQueuesRemains`]).
    type Remains;
    /// What the queues publish through apart from the publisher they are
    /// lent, got from the strategy's core when they are built
    /// ([`ComponentIntake`](sakuya_connection::v1::send_planning::ComponentIntake)): `()` for queues that publish through the
    /// publisher.
    type Intake;
    /// What the application reads of one datagram received beside its bytes:
    /// the side's ([`DatagramSide::Metadata`]).
    type Metadata;

    /// The queues at first use, of the current facts `facts`, configured by
    /// `config`, with the handle for the events of the datagrams, placed in
    /// the sum of the parts' events, and what they publish through apart
    /// from the publisher.
    fn new(
        facts: DatagramQueuesFacts,
        config: Self::Config,
        events: DatagramEventSink<Self::Events>,
        intake: Self::Intake,
    ) -> Self;

    /// Route layer-end notifications through the enclosing connection.
    /// Called once on newly built in-tree or selected queues. Queues with no external
    /// waiters need no additional registration.
    fn defer_end_wakes(&mut self, _wakes: sakuya_connection::shared::DeferredWakes) {}

    /// What a writer of the layer sends through; `lender` is the entry it may
    /// keep a clone of. The layer is borrowed: the entry is not borrowed
    /// again here.
    fn datagram_send<A>(&self, lender: &A) -> Self::Send<A>
    where
        A: LayerLender<Set = Self, CloseCause = Lc>;

    /// What a writer taken once the layer ended as `end` sends through: every
    /// send reports the end.
    fn datagram_send_after_end<A>(lender: &A, end: LayerEnd<Lc>) -> Self::Send<A>
    where
        A: LayerLender<Set = Self, CloseCause = Lc>;

    /// A reader of the datagrams received, as
    /// [`datagram_send`](Self::datagram_send) for a writer.
    fn datagram_reader<A>(&self, lender: &A) -> Self::Reader<A>
    where
        A: LayerLender<Set = Self, CloseCause = Lc>;

    /// A reader taken once the layer ended as `end`: it reads what the queues
    /// left unread in `left`, if there were any queues, then reports the end.
    fn datagram_reader_after_end<A>(
        lender: &A,
        left: Option<&Self::Remains>,
        end: LayerEnd<Lc>,
    ) -> Self::Reader<A>
    where
        A: LayerLender<Set = Self, CloseCause = Lc>;

    /// A DATAGRAM frame arrived in a packet of `level`, no larger than this
    /// side announced. It cannot be refused: what the queues cannot keep
    /// they drop (RFC 9221 §5).
    ///
    /// The frame's data is borrowed for the call only: the queues' type
    /// does not mention `'f`, so what they keep they copy into storage of
    /// their own.
    fn on_datagram_frame(&mut self, level: EncryptionLevel, frame: DatagramFrame<&[u8]>);

    /// The peer's transport parameters of this handshake are known, with
    /// `peer`, its `max_datagram_frame_size`, in place of the one the
    /// queues were made on, as a client's early layer is made on the
    /// remembered one: a datagram sent from now on is held to it (RFC 9221
    /// §3). A server that accepts 0-RTT lowers it not, which the handshake
    /// checks. Nothing once the layer ended.
    fn peer_transport_parameters_known(&mut self, peer: MaxDatagramFrameSize);

    /// The established layer ended as `end`: what was received is still
    /// read first, then every read and send reports the end. The datagrams
    /// still waiting are withdrawn as the layer ended, their intents with
    /// them, and those whose packets' fate is not known are lost: nothing
    /// settles them after. The connection may go on, as when the server
    /// rejected 0-RTT, and a layer built anew publishes its own.
    fn layer_ended<Ij, Kp>(&mut self, publish: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>)
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>;

    /// The driver panicked, and the layer ended as `end`; it is told instead
    /// of [`layer_ended`](Self::layer_ended), which is never called then.
    ///
    /// It only marks the end, where every send and every ticket of a
    /// datagram that waits to be sent looks first, and every receive once
    /// nothing received is left to read, and wakes who waits to receive and
    /// who waits for those tickets to settle. It neither
    /// withdraws the datagrams nor touches the strategy's tickets, as it may
    /// run while the panic unwinds, where a second panic aborts the
    /// process; it takes its locks whatever a holder that panicked left of
    /// them.
    fn driver_panicked(&mut self, end: LayerEnd<Lc>);

    /// What the queues leave once their layer ended, taken as they are made
    /// and shared with them from then on: it is read once the layer ended, and
    /// that may be before the queues are told so
    /// ([`layer_ended`](Self::layer_ended),
    /// [`driver_panicked`](Self::driver_panicked)), as they are only dropped
    /// after the connection's tree was given up. It reads as those leave it at
    /// any time: a datagram that waits as withdrawn as the layer ended, one in
    /// flight as lost.
    fn remains(&self) -> Self::Remains;

    /// Writes the DATAGRAM frame of the datagram of `key` into `packet`:
    /// its whole payload, without a Length field when the packet has the
    /// last position, otherwise with one of the shortest width. The
    /// datagram counts as sent from then on, the summary of its frame is
    /// its key, and the ticket of its intent goes as written.
    ///
    /// It writes nothing when the datagram was withdrawn, is not there, or
    /// its frame does not fit.
    fn supply_datagram<Ij, Kp, W, Q, Idx>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        key: DatagramKey,
        packet: OpenPacket<W, InFlightClass, Q>,
    ) -> Supplied<W, InFlightClass, Q>
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DatagramSummary, Idx>,
        Q: PacketPosition;

    /// The packet the frame of `summary` was written into was acknowledged:
    /// the datagram's ticket says so, also after it was declared lost.
    fn on_frame_delivered(&mut self, summary: DatagramSummary);

    /// The packet the frame of `summary` was written into was declared
    /// lost, or its send result is unknown, or its link path ended before
    /// it was settled: the datagram's ticket says it was lost; it is not
    /// sent again (RFC 9221 §5.1). A later acknowledgment of it may still
    /// come.
    fn on_frame_lost(&mut self, summary: DatagramSummary);

    /// The intent of the datagram of `key` was not fulfilled for `cause`:
    /// its destination decides now. While the destination degrades, the
    /// datagram is published again to what it gives, with the same ticket
    /// of the application; once it has nothing left, the datagram is
    /// withdrawn ([`DatagramWithdrawCause::DestinationExhausted`]).
    ///
    /// [`DatagramWithdrawCause::DestinationExhausted`]: send::DatagramWithdrawCause::DestinationExhausted
    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        key: DatagramKey,
        cause: Unfulfilled,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>;

    /// Takes `payload` as one datagram for a holder that names it by its key,
    /// sent with `parameters` to `destination`, and gives back the key; the
    /// queues keep it until the holder gives it back. When the send queue is
    /// full, it refuses the datagram or withdraws the oldest ones to make
    /// room, as it is configured ([`DatagramOverflow`]).
    ///
    /// # Errors
    ///
    /// [`SendDatagramError`]: the peer takes no DATAGRAM frames, or none
    /// this large, the send queue is full, or the layer ended; nothing is
    /// taken then.
    fn send_held<Ij, Kp, Pub>(
        &mut self,
        publish: &mut Pub,
        payload: Bytes,
        parameters: &Urgency,
        destination: &StrategyDestinationOf<I>,
    ) -> Result<DatagramKey, SendDatagramError<Lc>>
    where
        StrategyPublisherOf<I>:
            PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>,
        Pub: StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>;

    /// The next datagram received, in the order they arrived; `Pending` with
    /// `waker` kept while none is there, until `registration`, which holds
    /// the wait then, is dropped.
    ///
    /// `registration` is empty: the caller takes out the one an earlier poll
    /// left, and drops it once it gave back what it borrowed, as dropping it
    /// drops a waker. Prepare `waker` with
    /// [`prepare_datagram_waker`](crate::application::prepare_datagram_waker)
    /// before borrowing the queue and keep that prepared handle alive until
    /// the borrow returns.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended, also by a panic of the
    /// driver, and every datagram it received was read.
    fn poll_receive(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        waker: &Waker,
    ) -> Poll<Result<DatagramItem<Self::Metadata>, LayerEndedError<Lc>>>;

    /// The guaranteed and peer payload limits from one observation of the layer.
    /// `None` means the peer advertised no nonzero frame size. A nonzero
    /// frame size can still give `Some` with both payload limits zero.
    ///
    /// # Errors
    ///
    /// Returns [`LayerEndedError`] once the layer ends, regardless of support.
    fn limits(&self) -> Result<Option<DatagramFrameLimits>, LayerEndedError<Lc>>;

    /// How many datagrams received were dropped because the receive queue
    /// was full; it only grows.
    fn dropped_datagrams(&self) -> u64;

    /// Where the datagram of `key` stands now. One that waits is too
    /// large for now when the strategy says so of its ticket, through
    /// `publish` for queues that keep the publisher's tickets; other queues
    /// ask their own tickets. Once its holder gave it back, withdrawn as the
    /// layer ended.
    fn ticket_state<Kp, Pub>(&self, publish: &Pub, key: DatagramKey) -> DatagramState
    where
        StrategyPublisherOf<I>:
            PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>,
        Pub: PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>
            + IntentTicketChanges<Kp>;

    /// The settlement of the datagram of `key`, once there is one;
    /// `Pending` with the waker of `cx` kept while there is none, also
    /// while it waits as too large for now. The datagram has one holder here:
    /// its last poll's waker is the one kept. Once its holder gave it back,
    /// withdrawn as the layer ended. Build `cx` from a waker prepared with
    /// [`prepare_datagram_waker`](crate::application::prepare_datagram_waker)
    /// before borrowing the queue and keep that prepared handle alive until
    /// the borrow returns.
    fn poll_ticket_settled(
        &mut self,
        key: DatagramKey,
        cx: &mut Context<'_>,
    ) -> Poll<DatagramSettlement>;

    /// The holder of `key` gives the datagram back and withdraws it:
    /// [`WithdrawReport::Withdrawn`] if it was not written into a packet, and
    /// then it will not be, [`WithdrawReport::Consumed`] if it was. The queues
    /// forget the datagram for its holder.
    fn withdraw_held<Ij, Kp, Pub>(&mut self, publish: &mut Pub, key: DatagramKey) -> WithdrawReport
    where
        StrategyPublisherOf<I>:
            PublishOutcome<DatagramIntent<Urgency>, StrategyDestinationOf<I>, Outcome = Kp>,
        Pub: StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>;

    /// The holder of `key` gives the datagram back without withdrawing it: it
    /// is still sent, and nothing hears whether it is acknowledged or lost.
    fn release_held(&mut self, key: DatagramKey);
}

/// What the queues of one layer leave once it ended
/// (`DatagramLayerRemains`), as the application reads it after: the
/// datagrams received it has not read, how many were dropped, and what the
/// tickets that name their datagrams by keys read. Nothing of it changes but
/// by these reads: a datagram that waited was withdrawn as the layer ended,
/// and one whose packet's fate was not known was lost.
pub trait DatagramLayerRemains {
    /// What the application reads of one datagram received beside its
    /// bytes.
    type Metadata;

    /// The next datagram received that was not read, in the order they
    /// arrived; `None` once none is left.
    fn pop_received(&mut self) -> Option<DatagramItem<Self::Metadata>>;

    /// How many datagrams received were dropped because the receive queue
    /// was full.
    fn dropped(&self) -> u64;

    /// Where the datagram of `key` stands, for its holder; `None` when the
    /// queues left nothing of it.
    fn ticket_state(&self, key: DatagramKey) -> Option<DatagramState>;

    /// How the datagram of `key` was settled; `None` when the queues left
    /// nothing of it.
    fn ticket_settlement(&self, key: DatagramKey) -> Option<DatagramSettlement>;

    /// The holder of the datagram of `key` gives it back: what
    /// withdrawing it reports, and it is forgotten; `None` when the queues
    /// left nothing of it.
    fn take_ticket(&mut self, key: DatagramKey) -> Option<WithdrawReport>;
}

/// What the queues of a layer are made from (`DatagramQueuesFacts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DatagramQueuesFacts {
    /// The peer's `max_datagram_frame_size` as received; 0 when the peer
    /// did not send it, or its parameters are not known at first use.
    /// It takes no DATAGRAM frames then.
    pub peer: MaxDatagramFrameSize,
}

/// What a queue does when it is full and one more datagram comes
/// (`DatagramOverflow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DatagramOverflow {
    /// The new one is not taken: a send fails with
    /// [`SendDatagramError::QueueFull`],
    /// a datagram received is dropped.
    #[default]
    RejectNew,
    /// The oldest ones go to make room: a datagram to send is withdrawn,
    /// and its ticket says so; a datagram received is dropped.
    DropOldest,
}

/// Fixed bytes charged per waiting send. The estimate for a 64-bit host
/// allows 96 bytes for payload handle, route, key and parameters, 96 for
/// progress and synchronization, and 64 for shared pointers and map entries.
/// Both queue families use this estimate. Extra storage retained by a slice
/// of application-owned [`Bytes`] is excluded.
pub const SEND_DATAGRAM_OVERHEAD: usize = 256;

/// The entry stored by [`BoxedRecordQueue`] for one received datagram.
/// Its boxed slice owns exactly the payload bytes, charged separately.
pub const RECEIVE_DATAGRAM_OVERHEAD: usize = BoxedRecordQueue::<EncryptionLevel>::RECORD_OVERHEAD;

/// The byte budget and overflow policy of one datagram queue.
/// A datagram too large to fit by itself never displaces another datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DatagramQueueBounds {
    /// Total payload bytes plus [`SEND_DATAGRAM_OVERHEAD`] per waiting send
    /// or [`RECEIVE_DATAGRAM_OVERHEAD`] per unread datagram.
    pub bytes: usize,
    /// What to do when the next datagram would exceed the budget.
    pub overflow: DatagramOverflow,
}

impl DatagramQueueBounds {
    /// Check the record on its own before making room for it.
    fn charge(&self, payload: usize, overhead: usize) -> Option<usize> {
        payload
            .checked_add(overhead)
            .filter(|&bytes| bytes <= self.bytes)
    }

    fn fits(&self, held: usize, charge: usize) -> bool {
        held.checked_add(charge)
            .is_some_and(|total| total <= self.bytes)
    }
}

/// One step of taking a datagram received into a receive queue
/// ([`receive_step`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReceiveStep {
    /// The datagram was copied into the queue.
    Kept,
    /// The queue was full and the oldest datagram, of this many bytes, was
    /// dropped to make room; the datagram is still to be taken.
    DroppedOldest(usize),
    /// The datagram is dropped.
    DroppedNew,
}

/// Takes a datagram of `data`, which arrived in a packet of `level`, into
/// `queue`. Repeat until the step is not
/// [`DroppedOldest`](ReceiveStep::DroppedOldest).
pub(crate) fn receive_step(
    queue: &mut BoxedRecordQueue<EncryptionLevel>,
    bounds: &DatagramQueueBounds,
    level: EncryptionLevel,
    data: &[u8],
) -> ReceiveStep {
    let Some(charge) = bounds.charge(data.len(), RECEIVE_DATAGRAM_OVERHEAD) else {
        return ReceiveStep::DroppedNew;
    };
    if bounds.fits(queue.held_bytes(), charge) {
        if queue.push(level, data).is_err() {
            return ReceiveStep::DroppedNew;
        }
        return ReceiveStep::Kept;
    }
    match bounds.overflow {
        DatagramOverflow::DropOldest => {
            let Some(oldest) = queue.front_mut().map(|record| record.bytes.len()) else {
                return ReceiveStep::DroppedNew;
            };
            queue.discard_front();
            ReceiveStep::DroppedOldest(oldest)
        }
        DatagramOverflow::RejectNew => ReceiveStep::DroppedNew,
    }
}

/// 64 KiB including record overhead, refusing new datagrams when full.
impl Default for DatagramQueueBounds {
    fn default() -> Self {
        Self {
            bytes: 64 * 1024,
            overflow: DatagramOverflow::default(),
        }
    }
}

/// The largest datagram that fits, as a DATAGRAM frame with a Length field,
/// into a UDP payload of 1200 bytes, the least any link path in use
/// carries (RFC 9000 §14), in any packet version 1 puts the frame in.
///
/// The packet of the most overhead is a 0-RTT packet with Destination and
/// Source Connection IDs of 20 bytes, the longest (RFC 9000 §17.2): its
/// first byte, Version (4), the two lengths and IDs (42), a Length of 2
/// bytes, a packet number of 4 and the AEAD tag of 16 take 69 bytes. A
/// 1-RTT packet takes less, so the bound does not change when the
/// connection leaves 0-RTT, nor with the lengths of the peer's connection
/// IDs, which may differ from one to the next. The frame's type and its
/// Length of 2 bytes leave 1128.
pub(crate) const GUARANTEED_PAYLOAD: usize = 1200 - 69 - 3;

/// The largest datagram that fits into a DATAGRAM frame with a Length
/// field of at most `limit` bytes, in bytes of data; `None` when no data,
/// not even none, fits: the limit is below 2 bytes, the Frame Type and an
/// empty Length field.
///
/// The limit is counted with the Length field, whatever frame is written:
/// a frame written last in its packet may leave it out, so the limit holds
/// either way.
pub(crate) fn payload_limit(limit: MaxDatagramFrameSize) -> Option<usize> {
    let limit = usize::try_from(limit.get().get()).unwrap_or(usize::MAX);
    DatagramFrame::<Bytes, VarIntWidth>::max_data_len(limit)
}

/// What the peer's `max_datagram_frame_size`, `peer`, lets the queues
/// send: the largest payload, `None` when the peer takes no DATAGRAM
/// frames, and the limit counted as a frame length.
pub(crate) fn peer_limits(peer: MaxDatagramFrameSize) -> (Option<usize>, usize) {
    let frame = usize::try_from(peer.get().get()).unwrap_or(usize::MAX);
    ((frame > 0).then(|| payload_limit(peer).unwrap_or(0)), frame)
}

/// The length of a DATAGRAM frame with a Length field of the shortest
/// width and `len` bytes of data.
pub(crate) fn frame_len_with_length(len: usize) -> usize {
    DatagramFrame::<Bytes, VarIntWidth>::encoded_len_for(len)
}

// ---- the error ----

/// An error of the extension in a connection: one variant for each kind of
/// failure, each with the transport error code it closes with.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum ConnectionError {
    /// A DATAGRAM frame arrived, though this side did not announce a
    /// `max_datagram_frame_size` other than 0 (PROTOCOL_VIOLATION, RFC 9221
    /// §3).
    #[snafu(display("DATAGRAM frame without max_datagram_frame_size announced"))]
    NotAnnounced {
        /// Whether the frame had a Length field (type `0x31`).
        has_length: bool,
    },
    /// A DATAGRAM frame is larger than the `max_datagram_frame_size` this
    /// side announced (PROTOCOL_VIOLATION, RFC 9221 §3).
    #[snafu(display("DATAGRAM frame of {frame_len} bytes over the announced {limit:?}"))]
    FrameTooLarge {
        /// Whether the frame had a Length field (type `0x31`).
        has_length: bool,
        /// The length of the frame: its Frame Type, Length and data.
        frame_len: usize,
        /// What this side announced.
        limit: MaxDatagramFrameSize,
    },
    /// The fields of a DATAGRAM frame could not be read.
    #[snafu(display("DATAGRAM frame fields read failed"))]
    ReadFrameFields {
        /// The failure.
        source: codec::ReadDatagramFrameError,
    },
    /// A DATAGRAM frame arrived without an available established layer
    /// or queue owner while the connection was open (INTERNAL_ERROR).
    #[snafu(display("DATAGRAM frame without an established layer"))]
    NoEstablishedLayer {
        /// Whether the frame had a Length field (type `0x31`).
        has_length: bool,
    },
    /// A server accepted this client's 0-RTT with a `max_datagram_frame_size`
    /// lower than the one the ticket remembers, each 0 when absent
    /// (PROTOCOL_VIOLATION, RFC 9221 §3).
    #[snafu(display(
        "0-RTT accepted with max_datagram_frame_size lowered from {remembered} to {received}"
    ))]
    ZeroRttFrameSizeLowered {
        /// The remembered one.
        remembered: VarInt,
        /// The one of this handshake.
        received: VarInt,
    },
    /// The peer's `max_datagram_frame_size` could not be read
    /// (TRANSPORT_PARAMETER_ERROR).
    #[snafu(display("max_datagram_frame_size value rejected"))]
    ParameterValue {
        /// The failure of reading the value.
        source: <MaxDatagramFrameSize as KeyedParameter>::ValueError,
    },
}

/// The Frame Type value of a DATAGRAM frame: `0x31` with a Length field,
/// `0x30` without.
fn datagram_frame_type(has_length: bool) -> VarInt {
    VarInt::from_u32(if has_length { 0x31 } else { 0x30 })
}

/// The Frame Type field holds the DATAGRAM frame's type for a failure of a
/// frame; the reason phrase is what this layer shows, without its sources.
impl TransportClose for ConnectionError {
    fn code(&self) -> TransportErrorCode {
        match self {
            Self::NotAnnounced { .. }
            | Self::FrameTooLarge { .. }
            | Self::ZeroRttFrameSizeLowered { .. } => TransportErrorCode::PROTOCOL_VIOLATION,
            Self::ReadFrameFields { source } => source.transport_error_code(),
            Self::NoEstablishedLayer { .. } => TransportErrorCode::INTERNAL_ERROR,
            Self::ParameterValue { .. } => TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
        }
    }

    fn frame_type(&self) -> Option<VarInt> {
        match self {
            Self::NotAnnounced { has_length }
            | Self::FrameTooLarge { has_length, .. }
            | Self::NoEstablishedLayer { has_length } => Some(datagram_frame_type(*has_length)),
            Self::ReadFrameFields { source } => Some(source.frame_type()),
            Self::ZeroRttFrameSizeLowered { .. } | Self::ParameterValue { .. } => None,
        }
    }

    fn reason_phrase(&self) -> Bytes {
        Bytes::from(self.to_string())
    }
}

impl<L> ConnectionErrorPart<L> for Part {
    type ConnectionError = ConnectionError;
}

/// The failures of the value of `max_datagram_frame_size`, the one
/// parameter of the extension.
type ParameterValueErrors = Sum![<MaxDatagramFrameSize as KeyedParameter>::ValueError];

/// The one parameter of the extension is one variable-length integer.
impl<L> TransportParameterValueErrorPart<ParameterValueErrors, L> for Part {
    fn value_error(id: VarInt, source: PartsError<ParameterValueErrors>) -> ConnectionError {
        debug_assert_eq!(
            id,
            <MaxDatagramFrameSize as KeyedParameter>::ID,
            "the extension has one parameter"
        );
        ConnectionError::ParameterValue {
            source: source.0.extract(),
        }
    }
}

// ---- the part's shares ----

/// The extension preserves the accumulated protocol capabilities unchanged.
impl<Prev: Protocol> ProtocolStep<Prev> for Part {
    type Output = Prev;
}

/// The extension's events are those of its datagrams.
impl SharedEventsPart for Part {
    type SharedEvent = DatagramEvent;
}

/// The transport parameters of the extension are those its wire format
/// defines.
impl ParametersPart<TransportParameterSpace> for Part {
    type Parameters =
        <sakuya_wire_datagram::Part as ParametersPart<TransportParameterSpace>>::Parameters;
}

impl<P> ParameterOffset<TransportParameterSpace, P> for Part
where
    P: KeyedParameter<Space = TransportParameterSpace>,
    sakuya_wire_datagram::Part: ParameterOffset<TransportParameterSpace, P>,
{
    type Offset = ParameterOffsetOf<sakuya_wire_datagram::Part, TransportParameterSpace, P>;
    type LocalIndex = ParameterLocalIndexOf<sakuya_wire_datagram::Part, TransportParameterSpace, P>;
}

/// One intent for each datagram, which the DATAGRAM frames write.
impl SendIntentPart for Part {
    type SendIntents = Sum![DatagramIntent<Urgency>];
    type FrameSources = List![DatagramFrames];
}

/// DATAGRAM frames go in 0-RTT and 1-RTT packets of an active link path,
/// as the frames of streams do; they are not probing frames, so a
/// candidate's packets do not carry them.
impl<K: PacketKind> FrameSourcePart<K> for Part {
    fn item(intent: &Sum![DatagramIntent<Urgency>]) -> Option<FrameSourceItemsOf<'_, Self>> {
        matches!(
            K::KIND,
            PlannedPacketKind::ZeroRtt | PlannedPacketKind::OneRtt
        )
        .then(|| match intent {
            Sum1::V0(intent) => Sum1::V0(intent),
            Sum1::Next(never) => match *never {},
        })
    }
}

/// What the extension is given when the connection is made
/// (`DatagramConnectionArgs`): its transport parameter as this side sends
/// it, the configuration `C` of the queues, and the policy `R` of the
/// transport parameter on resumption.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DatagramConnectionArgs<C, R = UseConfiguredParameters> {
    /// The slots of the extension's transport parameter:
    /// `list![Some(MaxDatagramFrameSize)]` announces it, `list![None]` or
    /// a size of 0 leaves the extension off for the peer.
    pub transport_parameters: PartSlots<Part>,
    /// What the queues of the established layer are configured with.
    pub queues: C,
    /// What decides how the transport parameter goes when a server resumes
    /// a connection; a client does not use it.
    pub resumed_parameters_policy: R,
}

impl<C: Default, R: Default> DatagramConnectionArgs<C, R> {
    /// Announce 65535 (RFC 9221 §3) with the default queues and policy.
    pub fn recommended() -> Self {
        Self {
            transport_parameters: list![Some(MaxDatagramFrameSize::new(VarInt::from(
                RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE
            )))],
            ..Self::default()
        }
    }
}

/// The configuration kept in the open node to build the datagram queues,
/// including their replacement after 0-RTT rejection.
#[derive(Debug)]
pub struct DatagramQueuesConfig<C>(pub C);

/// The DATAGRAM extension takes [`DatagramConnectionArgs`] when a
/// connection is constructed.
impl<T: Choices<Side: DatagramSide, Host: DatagramChoices>, P> PartStart<T, P> for Part {
    type ApplicationPlacement = control::PlacementOf<T>;
    type Input =
        DatagramConnectionArgs<DatagramQueuesConfigOf<T>, DatagramResumedParametersPolicyOf<T>>;
}

/// Whether the `max_datagram_frame_size` in `sent` is not lower than the
/// `remembered` one, each 0 when absent: a server that accepts 0-RTT must
/// not lower it (RFC 9221 §3).
fn datagram_limit_kept(remembered: &PartSlots<Part>, sent: &PartSlots<Part>) -> bool {
    sent.0.unwrap_or_default() >= remembered.0.unwrap_or_default()
}

/// The extension checks its `max_datagram_frame_size` on a client whose
/// 0-RTT the server accepted: the one of this handshake is not lower than
/// the one remembered, each 0 when absent (RFC 9221 §3, MUST).
impl<L, S, J> AcceptedZeroRttParametersPart<L, S, (J,)> for Part
where
    S: Lookup<Option<MaxDatagramFrameSize>, J>,
{
    fn check_accepted(remembered: &S, received: &S) -> Result<(), ConnectionError> {
        let size = |slots: &S| {
            Lookup::<Option<MaxDatagramFrameSize>, J>::get(slots)
                .map_or(VarInt::ZERO, MaxDatagramFrameSize::get)
        };
        let (remembered, received) = (size(remembered), size(received));
        ensure!(
            received >= remembered,
            ZeroRttFrameSizeLoweredSnafu {
                remembered,
                received
            }
        );
        Ok(())
    }
}

/// What the queues of the layers leave (`DatagramQueuesRemains`), by layer:
/// `X` is what one layer's leave ([`DatagramQueues::Remains`]). It is the
/// DATAGRAM part's record
/// ([`PartKeeps`](sakuya_connection::connection_driver::PartKeeps)), kept
/// outside the connection's tree in the part's cell, which the connection's
/// driver takes as it is made and holds. The queues of a layer share what they
/// leave with it from their first use on, so it is complete whenever the layer
/// ends, also after a panic. The capabilities of the layer's handle
/// are lent it by the layer's entry
/// ([`LayerRemains`](sakuya_connection::v1::application_handles::entry::LayerRemains))
/// once the layer ended. Who waits on the queues is woken by the queues
/// themselves, as their layer ends or after a panic.
pub struct DatagramQueuesRemains<X> {
    /// What the queues of each layer leave.
    layers: Vec<(LayerId, X)>,
}

impl<X> Default for DatagramQueuesRemains<X> {
    fn default() -> Self {
        Self { layers: Vec::new() }
    }
}

impl<X> fmt::Debug for DatagramQueuesRemains<X> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramQueuesRemains")
            .field("layers", &self.layers.len())
            .finish_non_exhaustive()
    }
}

impl<X> nitori_driver::driver::ExternalAuthority for DatagramQueuesRemains<X> {
    type Authority = DatagramAuth;
}

impl<X> DatagramQueuesRemains<X> {
    /// Keep what the queues of the layer `id` leave.
    fn keep(&mut self, id: LayerId, remains: X) {
        self.layers.push((id, remains));
    }

    /// What the queues of the layer `id` leave, read-only, if there were any.
    pub(crate) fn layer_ref(&self, id: LayerId) -> Option<&X> {
        self.layers
            .iter()
            .find_map(|(kept, remains)| (*kept == id).then_some(remains))
    }

    /// What the queues of the layer `id` leave, if there were any.
    fn layer(&mut self, id: LayerId) -> Option<&mut X> {
        self.layers
            .iter_mut()
            .find_map(|(kept, remains)| (*kept == id).then_some(remains))
    }
}

/// The part's cell as the connection node holds it
/// (`RetainedDatagramQueues`): the connection's driver and the queues of each
/// layer take a clone of it as they are made.
#[doc(hidden)]
pub struct RetainedDatagramQueues<X>(Retained<DatagramQueuesRemains<X>>);

impl<X> RetainedDatagramQueues<X> {
    /// The cell: the same for every caller.
    pub(crate) fn cell(&self) -> Retained<DatagramQueuesRemains<X>> {
        self.0.clone()
    }
}

// ---- the events ----

/// An event of a datagram, the extension's own
/// ([`SharedEventsPart::SharedEvent`]); qlog's `datagram_data_moved` and
/// `datagram_dropped`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramEvent {
    /// The payload of a datagram, `length` bytes, moved from `from` to `to`.
    DataMoved {
        /// How many bytes of payload.
        length: usize,
        /// Where they were.
        from: DataLocation,
        /// Where they went.
        to: DataLocation,
    },
    /// The payload of a datagram, `length` bytes, was dropped as `dropped`
    /// says.
    Dropped {
        /// How many bytes of payload.
        length: usize,
        /// Why.
        dropped: DatagramDropped,
    },
}

/// Why the payload of a datagram was dropped ([`DatagramEvent::Dropped`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramDropped {
    /// The send queue was full; it was dropped before it was sent.
    SendQueueFull,
    /// The receive queue was full, or the datagram larger than all of it;
    /// it was dropped before the application read it.
    ReceiveQueueFull,
}

/// The handle the queues give their events through (`DatagramEventSink`): the
/// connection's handle `E` ([`SharedEvents`]), with the place of the
/// extension's events in the sum of the parts' events fixed in the function
/// it gives them with, chosen where the queues are built, so that the
/// queues' type does not name it.
pub struct DatagramEventSink<E> {
    events: E,
    give: fn(&E, DatagramEvent),
}

impl<E: SharedEvents> DatagramEventSink<E> {
    /// The handle giving the events through `events`, at the place `Idx`
    /// in its sum of the parts' events.
    pub fn new<Idx>(events: E) -> Self
    where
        E::PartEvents: PartEventSum<DatagramEvent, Idx>,
    {
        Self {
            events,
            give: give_part_event::<E, DatagramEvent, Idx>,
        }
    }

    /// Whether the events are recorded; `false` at once when the handle
    /// records nothing at all ([`SharedEvents::ENABLED`]).
    #[inline(always)]
    pub fn enabled(&self) -> bool {
        E::ENABLED && self.events.enabled()
    }

    /// Give `event`.
    pub fn give(&self, event: DatagramEvent) {
        (self.give)(&self.events, event);
    }
}

impl<E: Clone> Clone for DatagramEventSink<E> {
    fn clone(&self) -> Self {
        Self {
            events: self.events.clone(),
            give: self.give,
        }
    }
}

impl<E: fmt::Debug> fmt::Debug for DatagramEventSink<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DatagramEventSink")
            .field(&self.events)
            .finish()
    }
}

// The two kinds of queues this extension gives are components of the
// established layer. The connection's traits for a component are
// implemented by the component's type, and a part can implement them only
// for its own types, so each kind has its own implementations, written
// once here.

// ---- the frames received ----

/// The extension reads its frames as the wire format's part.
impl FrameSetPart for Part {
    type Run<D> = DatagramFrame<D>;
    type Kind = FrameType;
    type TypeValue = DatagramTypeValue;
    type FieldsError = codec::ReadDatagramFrameError;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues =
        <sakuya_wire_datagram::Part as FrameSetPart>::FRAME_TYPE_VALUES;

    fn type_value_of(value: VarInt) -> Option<DatagramTypeValue> {
        <sakuya_wire_datagram::Part as FrameSetPart>::type_value_of(value)
    }

    fn kind_of(type_value: DatagramTypeValue) -> FrameType {
        <sakuya_wire_datagram::Part as FrameSetPart>::kind_of(type_value)
    }

    fn run_kind<D>(run: &DatagramFrame<D>) -> FrameType {
        <sakuya_wire_datagram::Part as FrameSetPart>::run_kind::<D>(run)
    }

    fn read_run<S: Buf + SplitTo>(
        source: &mut S,
        type_value: DatagramTypeValue,
    ) -> Result<DatagramFrame<S>, codec::ReadDatagramFrameError> {
        <sakuya_wire_datagram::Part as FrameSetPart>::read_run(source, type_value)
    }
}

fn announced_size(local: &LocalTransportParameters<Part>) -> Option<MaxDatagramFrameSize> {
    local.sent().and_then(|slots| slots.0)
}

/// Check `frame` against what this side announced in the parameters it
/// sent, `local`: a `max_datagram_frame_size` other than 0, and not
/// smaller than the frame; parameters not sent yet announce nothing.
///
/// # Errors
///
/// [`ConnectionError::NotAnnounced`] or [`ConnectionError::FrameTooLarge`].
fn check_announced<D: Buf>(
    local: &LocalTransportParameters<Part>,
    frame: &DatagramFrame<D>,
) -> Result<(), ConnectionError> {
    let has_length = frame.length().is_right();
    let announced = announced_size(local).filter(|limit| limit.get() != VarInt::ZERO);
    let Some(limit) = announced else {
        return NotAnnouncedSnafu { has_length }.fail();
    };
    let frame_len = frame.encoded_len();
    let within = u64::try_from(frame_len).is_ok_and(|len| len <= limit.get().get());
    ensure!(
        within,
        FrameTooLargeSnafu {
            has_length,
            frame_len,
            limit,
        }
    );
    Ok(())
}

impl<L> FrameFieldsErrorPart<L> for Part {
    fn fields_error(error: codec::ReadDatagramFrameError) -> ConnectionError {
        ConnectionError::ReadFrameFields { source: error }
    }
}

#[cfg(test)]
mod tests;
