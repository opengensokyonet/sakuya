//! QUIC version 1 in a connection: the part, what it chooses, and its
//! components.
//!
//! [`Part`] is version 1 as one part of a composition. The connection
//! keeps its keys, AEAD usage ([`aead_usage`]), side-specific state
//! ([`handshake_done`], [`new_token`]) and close reason ([`close`]).
//! The connection handle records an application close immediately.
//! Its request ([`close_request`]) starts closing on the next poll.
//! Handle state follows the close reason, handshake and established
//! layer ([`application_handles`]).
//!
//! The first flight ([`first_flight`]) is split before construction.
//! The host uses [`handshake`] to exchange CRYPTO data with the open
//! node ([`crypto`]) and apply handshake results ([`advancing`]). The clone of the
//! link, its facts and anti-amplification limit live in the entry of
//! each logical link, whose call follows the link's datagram size limit
//! ([`link_ceiling`]). Each link path has a role and a recovery layer
//! with its recovery algorithms, ECN state ([`ecn`]),
//! its loss detection state for each packet number space and its probe
//! timeout. An established layer uses the stream set provided by the
//! composition ([`streams`]) or chosen by its owner ([`continuation`]).
//! Each logical path keeps, for each packet number space, its
//! packet number state, its receive journals, its ACK obligation and its
//! send journals, which keep the feedback summaries of the frames sent
//! ([`feedback`]); the packet numbers the current 1-RTT key generation
//! has seen ([`key_phase`]); and what it receives ([`input`]): its datagram receiver, the first one taken
//! from what the connection was made with, and the inputs it holds until
//! their keys come; its receiving call takes each datagram in, and the ACK
//! frames it carries settle what was sent ([`ack`]). A link path's sending
//! call ([`sending`]) writes its datagrams into a batch ([`datagram_batch`]),
//! one packet after the other ([`packet_writer`]), with the frames of
//! version 1 ([`sakuya_wire_v1::frame::write`]), as its send planner
//! plans them, and hands the batch to the link. Once
//! a reason for closing is written, the link paths close, each sealing its
//! close packet ([`close_packet`]) with the connection's close policy, and
//! their recovery layers and the established layer end; the keys keep only
//! their receiving half, and the connection ends with its last link path.
//! A link path that ends hands back what it had not settled as lost. Each
//! logical path follows the peer's connection migration with its
//! migration policy ([`migration`]): what packets from a new logical link
//! make, and which link path is active. A client can submit a link to the
//! server's preferred address for validation ([`preferred_address`]).

pub mod ack;
pub mod address_token;
pub mod advancing;
pub mod aead_usage;
pub mod amplification;
pub mod application_handles;
pub mod close;
pub mod close_packet;
pub mod close_request;
pub mod common_args;
pub mod common_choices;
pub mod component_events;
pub mod confirmation;
pub mod connection_ids;
mod connection_start;
pub mod continuation;
pub mod crypto;
pub mod datagram_batch;
#[doc(hidden)]
pub mod datagram_room;
pub mod dispatch;
mod driver_part;
#[doc(hidden)]
pub mod packet_service;
#[doc(hidden)]
pub use driver_part::declarations as driver_declarations;
#[doc(hidden)]
pub use driver_part::view::operations;
pub mod ecn;
pub mod error;
pub mod events;
pub mod feedback;
pub mod first_flight;
pub mod handshake;
pub mod handshake_done;
pub mod idle;
pub mod input;
pub mod key_phase;
pub mod key_update;
pub mod keys;
pub mod link;
pub mod link_ceiling;
pub mod link_end;
pub mod long_header_claim;
pub mod loss_detection;
pub mod migration;
pub mod new_token;
pub mod packet_writer;
pub mod parameters;
mod part;
pub mod path_availability;
pub mod path_response;
mod path_send_state;

pub mod path_validation;
pub mod pmtu_probe;
pub mod preferred_address;
pub use part::Part;
pub mod pto;
pub mod receive;
pub mod recovery;
pub mod retention;
pub mod retry;
pub mod send;
pub mod send_planning;
pub mod sending;
pub mod space_retirement;
pub mod spaces;
pub mod state_args;
pub mod state_choices;
pub mod stateless_reset;
pub mod streams;
pub mod version_negotiation;
pub mod zero_rtt_rejection;

#[cfg(test)]
mod tests;

use self::common_args::CommonConnectionArgs;
use self::common_choices::{CommonHostChoices, CommonSide, V1Choices};
use self::state_args::StateConnectionArgs;
use self::state_choices::{StateChoices, StateHostChoices, StateMakerChoices, StateSide};

pub use connection_start::{
    BaseConnectionStart, ConnectionStart, DriverConnectionArgs, HasBaseStart, InitialPathStart,
    OpenStart, RootStart, StartVersions,
};
use core::{num::NonZeroUsize, time::Duration};
use sakuya_packet_protection_v1::backend::CryptoBackend;
use sakuya_stream_sets::resets::Rfc9000StreamResets;

use sakuya_var_int::VarInt;
use sakuya_wire::parts::{Lookup, PartsError};
use sakuya_wire_v1::header::V1;
use sakuya_wire_v1::transport_parameters::{
    TransportParameterSpace, TransportParameterValueErrors, integer::MaxIdleTimeout,
};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    parameters::{
        KeyedParameter, ParameterLocalIndexOf, ParameterOffset, ParameterOffsetOf, ParametersPart,
        codec::ReadParametersError,
    },
};

use crate::{
    connection_id::{Rfc9000ConnectionIdFrames, local::ConnectionIdIssuer},
    error::{ConnectionErrorPart, TransportParameterValueErrorPart},
    frame_source::FrameSource,
    protocol::{Empty, PacketVersionSpec, Protocol, ProtocolStep, StreamResetsOf},
    share::{LogicalPathKeys, SingleLogicalPath},
};

use self::{
    address_token::AddressTokenSink,
    close::{ApplicationClose, LocalCloseCause},
    connection_ids::LocalConnectionIdRegistrationOf,
    feedback::HandshakeDoneSummary,
    first_flight::FirstFlight,
    handshake_done::{ClientOnlyStart, ClientOnlyState, HandshakeDoneSource},
    input::{InitialPathReceiver, LogicalPathDatagramReceiver},
    new_token::ServerOnlyStart,
    retry::{ClientRetryPolicy, ReceivedRetry, RetryDecision},
    send::SendTypes,
    spaces::AckObligationsOf,
};
use bytes::Bytes;
use sakuya_stream_v1::connection::CloseReason;

/// Recognizes only QUIC version 1 long headers.
pub type V1Recognizer = V1;

/// Version specification for QUIC version 1 alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct V1VersionSpec;

impl PacketVersionSpec for V1VersionSpec {
    type Version = V1;
    type Recognizer = V1Recognizer;
    type InitialKeys<B: CryptoBackend + 'static> = keys::InitialKeys<B, V1>;
}

/// The protocol capabilities of QUIC version 1 alone: RFC 9000 stream resets
/// and a single logical path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct V1Protocol;

impl Protocol for V1Protocol {
    type Version = V1VersionSpec;
    type StreamResets = Rfc9000StreamResets;
    type LogicalPath = SingleLogicalPath;
    type OneRttProtection = keys::SingleSpaceOneRttSpec;
    type ApplicationAck = send::Rfc9000ApplicationAck;
    type ConnectionIdFrames = Rfc9000ConnectionIdFrames;
    type QuicBit = crate::protocol::FixedQuicBit;
}

/// Version 1 starts a composition from [`Empty`] and produces [`V1Protocol`].
impl ProtocolStep<Empty> for Part {
    type Output = V1Protocol;
}

/// The part has no events of its own besides those of the streams.
impl crate::v1::events::SharedEventsPart for Part {
    type SharedEvent = !;
}

/// The transport parameters of version 1 are those its wire format defines
/// (RFC 9000 §18.2): the slots of a composition's parameters are found
/// from its list of parts.
impl ParametersPart<TransportParameterSpace> for Part {
    type Parameters = <sakuya_wire_v1::Part as ParametersPart<TransportParameterSpace>>::Parameters;
}

impl<P> ParameterOffset<TransportParameterSpace, P> for Part
where
    P: KeyedParameter<Space = TransportParameterSpace>,
    sakuya_wire_v1::Part: ParameterOffset<TransportParameterSpace, P>,
{
    type Offset = ParameterOffsetOf<sakuya_wire_v1::Part, TransportParameterSpace, P>;
    type LocalIndex = ParameterLocalIndexOf<sakuya_wire_v1::Part, TransportParameterSpace, P>;
}

/// Version 1 finds its own [`ConnectionError`](error::ConnectionError),
/// whose failures of RESET_STREAM frames are those of how the composition
/// resets streams.
impl<L: StreamResetsOf> ConnectionErrorPart<L> for Part {
    type ConnectionError = error::V1ConnectionErrorOf<L>;
}

/// A value of a transport parameter of version 1 that breaks a rule of its
/// type is a failure of reading the peer's transport parameters, as any
/// other failure of their encoding is.
///
macro_rules! v1_parameter_value_errors {
    (empty $sum:path) => {};
    (segment $root:tt::sum::$sum:ident; $rest:ident $tail:ident;
        $(($item:ident $value:ident $variant:ident))+
    ) => {
        impl<L: StreamResetsOf, $($item,)+ $rest: sakuya_wire::parts::FullSum>
            TransportParameterValueErrorPart<$root::sum::$sum<$($item,)+ $rest>, L>
            for Part
        where
            PartsError<$root::sum::$sum<$($item,)+ $rest>>: Into<PartsError<TransportParameterValueErrors>>,
        {
            fn value_error(
                id: VarInt,
                source: PartsError<$root::sum::$sum<$($item,)+ $rest>>,
            ) -> error::V1ConnectionErrorOf<L> {
                error::ConnectionError::ReadTransportParameters {
                    source: ReadParametersError::InvalidValue { id, source: source.into() },
                }
            }
        }
    };
}

sakuya_wire::parts::for_sum_shapes!(v1_parameter_value_errors);

pub use self::common_choices::{
    ApplicationErrorOf, Client, CloseCauseOf, EventsConfigOf, EventsOf, ImmediateClosePolicyOf,
    ResumedParametersPolicyOf, SendParametersOf, Server, SharedEventsOf, StreamSetConfigOf,
    StreamSetFamilyOf,
};
pub(crate) use self::state_choices::OwnZeroRttKeysOf;
pub use self::state_choices::{
    AckObligationOf, CryptoReceiveBufferOf, CryptoSendBufferOf, DestinationConnectionIdStrategyOf,
    LocalConnectionIdStrategyOf, MigrationPolicyOf,
};

/// What the maker of a connection of version 1 fixes for its receiving and
/// sending: the endpoint, or a test. What it fixes of the connection's
/// state is [`StateMakerChoices`].
pub trait MakerChoices: StateMakerChoices {
    /// The datagram receiver of a logical path.
    type Receiver: LogicalPathDatagramReceiver<Self::Link> + 'static;
    /// The weak posting handle for IDs issued on additional paths.
    type PathDelivery: connection_ids::delivery::PathDelivery<Self::Receiver, Self::ConnectionIdIssuer> =
        ();
}

/// What a composition chooses for version 1: the two slots of
/// [`V1Choices`], with what the side is for each part, and what the maker
/// fixes ([`MakerChoices`], [`StateMakerChoices`]); the host's choices
/// ([`HostChoices`]) are read through the aliases [`AckObligationOf`] and
/// the others.
///
/// Every type that has all of them has it.
pub trait Choices:
    MakerChoices + StateChoices + V1Choices<Side: Side, Host: HostChoices<Self>>
{
}

impl<T> Choices for T
where
    T: MakerChoices + StateChoices + V1Choices<Side: Side>,
    T::Host: HostChoices<T>,
{
}

/// What the host picks for the connections of version 1 that the maker `T`
/// makes: what it picks for every part ([`CommonHostChoices`]) and for the
/// connection's state ([`StateHostChoices`]). Every type that picks both
/// has it.
pub trait HostChoices<T: StateMakerChoices + ?Sized>:
    CommonHostChoices<T> + StateHostChoices<T>
{
}

impl<T: StateMakerChoices + ?Sized, H: CommonHostChoices<T> + StateHostChoices<T>> HostChoices<T>
    for H
{
}

/// The host's choices of the choices `T`.
pub type HostOf<T> = <T as V1Choices>::Host;

/// The role-specific inputs and packet handling of a connection.
/// [`CommonSide`] describes the facts available to all parts and
/// [`StateSide`] the data used by the connection's state.
pub trait Side: CommonSide + StateSide {
    /// What only this side's connection starts with, which
    /// [`ConnectionArgs::side`] gives: for a server, what its
    /// [`NewTokens`](StateSide::NewTokens) data is made from
    /// ([`ServerOnlyStart`]); for a client, what its [`Own`](Side::Own)
    /// data is made from ([`ClientOnlyStart`]).
    type Start;

    /// The data component in the connection node that only this side has.
    ///
    /// The HANDSHAKE_DONE frames of version 1 are found in it: a server's
    /// sends them; a client's never has one waiting and writes nothing (RFC
    /// 9000 §19.20).
    type Own: for<'a> FrameSource<Item<'a> = (), Summary = HandshakeDoneSummary> + 'static;

    /// Whether a HANDSHAKE_DONE frame waits to be sent now, as `own` keeps
    /// it: a server's from the completion of its handshake until it is
    /// written, and again while a frame of it is lost and none is
    /// acknowledged; never a client's.
    fn handshake_done_waiting(own: &Self::Own) -> bool;

    /// The Token field of the Initial packets this side sends now, which
    /// `own` keeps.
    ///
    /// A server's is always empty (RFC 9000 §17.2.2). A client's is the
    /// token the connection attempt started with, or the one of the Retry
    /// it went on after: every Initial packet of the attempt carries it,
    /// those sent again too (§8.1.3, §17.2.5.3).
    fn initial_token(own: &Self::Own) -> Bytes;

    /// The peer gave a NEW_TOKEN frame with `token` under `version`, which
    /// `own` takes.
    ///
    /// A client hands each token to where its tokens go, once: a token
    /// that comes again, as when a frame was declared lost and sent again,
    /// is dropped (RFC 9000 §19.7). A server never gets here: a NEW_TOKEN
    /// frame it receives is not permitted
    /// ([`FrameNotPermittedError::NotForRole`](dispatch::FrameNotPermittedError::NotForRole)).
    fn on_new_token(own: &mut Self::Own, token: Bytes, version: sakuya_wire::version::Version);

    /// A valid Retry `retry` with `token` arrived: whether the connection
    /// attempt goes on, as the Retry policy `own` keeps decides. Going on,
    /// `own` keeps `token` for every later Initial packet (RFC 9000
    /// §17.2.5.3).
    ///
    /// Only a client receives a Retry: a server drops one, and never gets
    /// here.
    fn on_retry(own: &mut Self::Own, retry: &ReceivedRetry, token: Bytes) -> RetryDecision;

    /// The connection ID this side sends with before the peer chose its
    /// own for the handshake, from `client_dcid`, the Destination
    /// Connection ID the connection was made with.
    ///
    /// A client's is that one, which it chose (RFC 9000 §7.2). A server has
    /// none: it sends nothing before the client's first Initial packet
    /// opens.
    fn initial_destination_connection_id(client_dcid: ConnectionId) -> Option<ConnectionId>;
}

impl<H, Ti> Side for Server<H, Ti>
where
    H: common_choices::ServerHandshakeTypes + 'static,
    H::AlertError: 'static,
    H::Target: 'static,
    Ti: 'static,
{
    type Start = ServerOnlyStart<Ti>;
    type Own = HandshakeDoneSource;
    fn handshake_done_waiting(own: &HandshakeDoneSource) -> bool {
        own.is_waiting()
    }
    fn initial_token(_: &HandshakeDoneSource) -> Bytes {
        Bytes::new()
    }
    fn on_new_token(_: &mut HandshakeDoneSource, _: Bytes, _: sakuya_wire::version::Version) {}
    fn on_retry(_: &mut HandshakeDoneSource, _: &ReceivedRetry, _: Bytes) -> RetryDecision {
        RetryDecision::Abandon
    }
    fn initial_destination_connection_id(_: ConnectionId) -> Option<ConnectionId> {
        None
    }
}

impl<H, Tk, Rp> Side for Client<H, Tk, Rp>
where
    H: common_choices::ClientHandshakeTypes + 'static,
    H::AlertError: 'static,
    Tk: AddressTokenSink + 'static,
    Rp: ClientRetryPolicy + 'static,
{
    type Start = ClientOnlyStart<Tk, Rp>;
    type Own = ClientOnlyState<Tk, Rp>;
    fn handshake_done_waiting(_: &ClientOnlyState<Tk, Rp>) -> bool {
        false
    }
    fn initial_token(own: &ClientOnlyState<Tk, Rp>) -> Bytes {
        own.initial_token().clone()
    }
    fn on_new_token(
        own: &mut ClientOnlyState<Tk, Rp>,
        token: Bytes,
        version: sakuya_wire::version::Version,
    ) {
        own.new_token(token, version);
    }
    fn on_retry(
        own: &mut ClientOnlyState<Tk, Rp>,
        retry: &ReceivedRetry,
        token: Bytes,
    ) -> RetryDecision {
        own.retry(retry, token)
    }
    fn initial_destination_connection_id(client_dcid: ConnectionId) -> Option<ConnectionId> {
        Some(client_dcid)
    }
}

mod sealed {
    pub trait Sealed {}
    impl<H, Ti> Sealed for super::Server<H, Ti> {}
    impl<H, Tk, Rp> Sealed for super::Client<H, Tk, Rp> {}
}

/// The server's side of a connection, for code that serves any server
/// connection without naming the types of its handshake. Only [`Server`]
/// is one.
pub trait ServerSide:
    Side<Start = ServerOnlyStart<<Self as ServerSide>::NewTokenIssuer>> + sealed::Sealed
{
    /// What issues the tokens of the connection's NEW_TOKEN frames.
    type NewTokenIssuer: 'static;
}

impl<H, Ti> ServerSide for Server<H, Ti>
where
    Self: Side<Start = ServerOnlyStart<Ti>>,
    Ti: 'static,
{
    type NewTokenIssuer = Ti;
}

/// The client's side of a connection, for code that serves any client
/// connection without naming the types of its handshake. Only [`Client`]
/// is one.
pub trait ClientSide:
    Side<
        Start = ClientOnlyStart<<Self as ClientSide>::TokenSink, <Self as ClientSide>::RetryPolicy>,
    > + sealed::Sealed
{
    /// Where the address validation tokens the server gives go.
    type TokenSink: AddressTokenSink + 'static;
    /// What decides whether the connection goes on after a valid Retry.
    type RetryPolicy: ClientRetryPolicy + 'static;
}

impl<H, Tk, Rp> ClientSide for Client<H, Tk, Rp>
where
    Self: Side<Start = ClientOnlyStart<Tk, Rp>>,
    Tk: AddressTokenSink + 'static,
    Rp: ClientRetryPolicy + 'static,
{
    type TokenSink = Tk;
    type RetryPolicy = Rp;
}

/// What version 1 needs to make the connection node, given once by whoever
/// makes the connection: what every part of it needs
/// ([`common`](Self::common)), what the connection's state needs
/// ([`state`](Self::state)), and what its receiving and sending need. The
/// handshake needs nothing here: its host configures it when it begins it.
pub struct ConnectionArgs<
    T: Choices,
    L: LogicalPathKeys,
    V: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto> = V1,
> {
    /// What every part of version 1 needs.
    pub common: CommonConnectionArgs<T, L>,
    /// What the state of the connection needs.
    pub state: StateConnectionArgs<T, L>,
    /// What only this side's connection starts with: a
    /// [`ServerOnlyStart`] for a server, a [`ClientOnlyStart`] for a
    /// client.
    pub side: <T::Side as Side>::Start,
    /// The first flight: the first datagrams, or what reading them before
    /// deciding left.
    pub first_flight: FirstFlight<T, V>,
    /// The datagram receiver of the connection's initial path.
    pub initial_receiver: InitialPathReceiver<T::Receiver>,
    /// A server's registration under the destination connection ID of the
    /// client's first Initial packets, which found its receiver before it
    /// had a connection ID of its own; `None` for a client. The connection
    /// keeps it apart from the receiver and drops it once it reads neither
    /// Initial nor 0-RTT packets any more, unless it began to close before,
    /// and at the latest as its first logical path ends.
    pub initial_destination_registration:
        Option<<T::ConnectionIdIssuer as ConnectionIdIssuer>::Registration>,
    /// How many inputs, datagrams and held inputs released, the receiving
    /// call of a logical path handles at most in one poll before it yields.
    pub max_datagrams_per_poll: NonZeroUsize,
    /// The number of inputs a logical path may retain while waiting for
    /// keys. Zero admits no new input. A server keeps inputs admitted
    /// during prereading even when it accepts with a lower limit.
    pub max_held_inputs: usize,
    /// The byte limit for retaining inputs while waiting for keys. A
    /// packet or a datagram waiting for its first packet's 1-RTT keys
    /// occupies an allocation of exactly its size. Inputs already held
    /// count toward both limits. An arriving input that would put the
    /// path over either limit is dropped.
    pub max_held_input_bytes: usize,
    /// How many datagrams the sending call of a link path hands to its link
    /// at once at most.
    pub max_datagrams_per_send: NonZeroUsize,
    /// What adjusts the close this endpoint sends at each encryption level.
    pub immediate_close_policy: ImmediateClosePolicyOf<T>,
}

/// The maximum idle timeout among version 1's transport parameters:
/// `None` when it is absent or zero.
fn max_idle_timeout<S: Lookup<Option<MaxIdleTimeout>, I>, I>(slots: &S) -> Option<Duration> {
    let millis = u64::from(slots.get().as_ref()?.get());
    Some(Duration::from_millis(millis)).filter(|timeout| !timeout.is_zero())
}

// ---- the connection node ----

/// What the connection's events say of `reason`, this endpoint's reason
/// for closing or the peer's.
pub(crate) fn connection_closed_event<E, H, A, R>(
    reason: &CloseReason<LocalCloseCause<E, H, A, R>>,
) -> events::ConnectionClosed
where
    E: close::TransportClose,
    H: close::TransportClose,
    A: ApplicationClose,
{
    use events::{CloseTrigger, ConnectionClosed, EventInitiator};
    let (initiator, close, trigger) = match reason {
        CloseReason::Local(cause) => (
            EventInitiator::Local,
            cause.immediate_close(),
            match &**cause {
                LocalCloseCause::Connection(_) | LocalCloseCause::Handshake(_) => {
                    CloseTrigger::Error
                }
                LocalCloseCause::Application(_) | LocalCloseCause::HandshakeAbandoned => {
                    CloseTrigger::Application
                }
                LocalCloseCause::LinkEnded(_) => CloseTrigger::LinkEnded,
                LocalCloseCause::LastPathAbandoned { .. } => CloseTrigger::LastPathAbandoned,
            },
        ),
        CloseReason::Peer(close) => (
            EventInitiator::Remote,
            Some(close.clone()),
            CloseTrigger::PeerClose,
        ),
        CloseReason::IdleTimeout => (EventInitiator::Local, None, CloseTrigger::IdleTimeout),
        CloseReason::StatelessReset => (EventInitiator::Remote, None, CloseTrigger::StatelessReset),
        CloseReason::VersionNegotiation { .. } => {
            (EventInitiator::Remote, None, CloseTrigger::VersionMismatch)
        }
        CloseReason::RetryAbandoned => (EventInitiator::Local, None, CloseTrigger::RetryAbandoned),
        CloseReason::Aborted(_) => (EventInitiator::Local, None, CloseTrigger::Aborted),
    };
    ConnectionClosed {
        initiator,
        close,
        trigger,
    }
}

// ---- the logical path ----

// ---- the entry of a logical link ----

// ---- the link path ----

/// What the keys of a level do as the connection closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClosingKeys {
    /// They stay as they are: the connection is not closing, a link path
    /// has not entered `Closing` or `Draining` yet, or a closing one has
    /// not sealed its close packet.
    Kept,
    /// Only their receiving half stays, to see whether the peer closes too
    /// (RFC 9000 §10.2.1); a level without one is discarded.
    ReceiveOnly,
    /// They are discarded: every link path is draining (§10.2.2).
    Discarded,
}
