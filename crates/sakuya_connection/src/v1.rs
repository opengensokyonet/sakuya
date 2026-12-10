//! QUIC version 1 in a connection: the part, what it chooses, and its
//! components.
//!
//! [`Part`] is version 1 as one part of a composition. Its shares put the
//! keys of each encryption level, the counts of the AEAD's usage
//! ([`aead_usage`]), the CRYPTO data received and sent at each level
//! ([`crypto`]) with the intents of what is to be sent, what only the
//! connection's side has ([`handshake_done`]) and the NEW_TOKEN frames a
//! server sends ([`new_token`]), the transport parameters,
//! the idle timeout and what the connection was made with for its first
//! logical link and from its first flight
//! ([`first_flight`]) in the connection node, with the
//! recovery factory, the record of why the connection closed
//! ([`close`]) and the cell of the application's request to close
//! ([`close_request`]), which at the start of every poll takes the request
//! into the record, and the state the application's connection handle
//! reads, which follows the record, the handshake and the established
//! layer ([`application_handles`]); the connection's one call, the advancing call, runs the
//! handshake and keeps its exporter ([`advancing`]); the clone of the
//! link, the facts about it and the anti-amplification limit in the entry of
//! each logical link, whose call follows the link's datagram size limit
//! ([`link_ceiling`]); the role in each link path; and in each link path's
//! recovery layer, what the factory makes for it with the state beside them
//! and its ECN state ([`ecn`]),
//! its loss detection state for each packet number space and its probe
//! timeout; the established layer holds the streams ([`streams`]). Each
//! logical path keeps, for each packet number space, its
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
//! make, and which link path is active; a client's second call of the
//! logical path migrates it to its server's preferred address
//! ([`preferred_address`]), on a link its connector takes
//! ([`link_connector`]).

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
pub mod crypto;
pub mod datagram_batch;
pub mod dispatch;
mod driver_part;
#[doc(hidden)]
pub use driver_part::declarations as driver_declarations;
#[doc(hidden)]
pub use driver_part::view::operations;
pub mod ecn;
pub mod error;
pub mod events;
pub mod feedback;
pub mod first_flight;
pub mod handshake_done;
pub mod idle;
pub mod input;
pub mod key_phase;
pub mod key_update;
pub mod keys;
pub mod link;
pub mod link_ceiling;
pub mod link_connector;
pub mod link_end;
pub mod long_header_claim;
pub mod loss_detection;
pub mod migration;
pub mod new_token;
pub mod packet_writer;
pub mod parameters;
mod part;
pub mod path_response;
mod path_send_state;

pub mod path_validation;
pub mod pmtu_probe;
pub mod preferred_address;
pub use part::Part;
pub mod pto;
pub mod receive;
pub mod recovery;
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

pub use connection_start::{ConnectionStart, DriverConnectionArgs};
use core::{fmt::Debug, num::NonZeroUsize, time::Duration};
use nitori_hetero::list::{List, List0};
use sakuya_stream_sets::resets::{StreamResets, StreamResetsOf, StreamResetsPart};

use sakuya_var_int::VarInt;
use sakuya_wire::parts::{Lookup, PartsError};
use sakuya_wire_v1::transport_parameters::{
    TransportParameterSlots, TransportParameterSpace, TransportParameterValueErrors,
    integer::MaxIdleTimeout,
};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    parameters::{
        KeyedParameter, ParameterLocalIndexOf, ParameterOffset, ParameterOffsetOf, ParametersOf,
        ParametersPart, codec::ReadParametersError,
    },
};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::{ConnectionErrorPart, ConnectionErrorsOf, TransportParameterValueErrorPart},
    feedback::FeedbackSummariesOf,
    frame_source::FrameSource,
    layer::{self},
    share::{LayerShare, LogicalPathKeyShare, LogicalPathKeys},
};

use std::sync::Arc;

use self::path_response::PendingPathResponse;
use self::pmtu_probe::PendingPmtuProbe;
use self::{
    address_token::AddressTokenSink,
    advancing::{ClientAdvancingKind, ConnectionExporter, HandshakeStart, ServerAdvancingKind},
    aead_usage::AeadUsage,
    amplification::{AntiAmplification, AntiAmplificationFactor},
    application_handles::connection::{ConnectionHandleRemainsOf, ConnectionHandleStateOf},
    close::{ApplicationClose, CloseReasonRecord, LocalCloseCause},
    close_packet::{ClosePacket, ConnectionImmediateClosePolicy},
    close_request::CloseRequestCell,
    confirmation::HandshakeConfirmation,
    connection_ids::{
        ConnectionIdsOf, ConnectionResetTokenRegistry, DestinationConnectionIdConfig,
        DestinationConnectionIdConfigOf, FirstLocalConnectionId, InitialDestinationConnectionIds,
        LinkPathResetTokenRegistrar, LocalConnectionIdIssuer, LocalConnectionIdRegistrationOf,
        PeerHandshakeConnectionId, ResetTokenRegistrarOf,
    },
    crypto::{CryptoReceiver, send::CryptoSender},
    ecn::LinkPathEcnState,
    feedback::HandshakeDoneSummary,
    first_flight::{FirstFlight, FirstFlightStart},
    handshake_done::{ClientOnlyStart, ClientOnlyState, HandshakeDoneSource},
    idle::IdleTimeout,
    input::{
        InitialPathReceiver, LogicalPathDatagramReceiver, LogicalPathInput,
        LogicalPathReceivingKind, LogicalPathReceivingLimits,
    },
    key_phase::KeyPhaseNumbers,
    keys::{HandshakeKeys, InitialKeys, OneRttKeys, PacketProtectionBackend},
    link::{FirstLinkStart, LinkClone, LinkFacts},
    link_ceiling::LinkCeilingWatchingKind,
    link_end::LinkEndWatchingKind,
    loss_detection::LossDetectionOf,
    new_token::ServerOnlyStart,
    parameters::{LocalTransportParameters, PartResumedParametersPolicy, PeerTransportParameters},
    pto::ProbeTimeout,
    recovery::{
        CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    },
    retry::{ClientRetryPolicy, ReceivedRetry, RetryDecision},
    send::{PendingProbePings, SendTypes},
    send_planning::{
        HostSendStrategyTypes, LinkPathPlannerOf, PublisherOf, SendStrategyCore, SendStrategyOf,
        SendStrategyPublisher,
    },
    sending::{DatagramAcceptance, LinkPathSendingKind, LinkPathSendingLimits},
    space_retirement::PacketNumberSpaceRetirement,
    spaces::{AckObligationsOf, SendJournalsOf},
    stateless_reset::StatelessResetSignal,
    streams::{StreamSetConfig, StreamsOf},
};
use crate::role::LinkPathRole;
use bytes::Bytes;
use kasen_handshake::{client::engine::ClientHandshakeSteps, server::engine::ServerHandshakeSteps};
use sakuya_recovery_v1::{
    factory::LendCongestion,
    loss::LossThresholds,
    packet_number_space::{PacketNumberSpaceState, PacketNumberSpaces},
    receive_journals::{MaxAckRanges, ReceiveJournals},
};
use sakuya_stream_v1::connection::CloseReason;

/// Version 1 has one logical path and adds nothing to its key.
impl LogicalPathKeyShare for Part {
    type Fields = List0;
}

/// The part has no events of its own besides those of the streams.
impl crate::v1::events::SharedEventsPart for Part {
    type SharedEvent = core::convert::Infallible;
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

/// Version 1 passes the reset kind on: it starts as RFC 9000's.
impl StreamResetsPart for Part {
    type Fold<Prev: StreamResets> = Prev;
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
    AckObligationOf, CryptoReceiveBufferOf, CryptoSendBufferOf, DestinationConnectionIdsOf,
    LocalConnectionIdsOf, MigrationPolicyOf,
};

/// What the maker of a connection of version 1 fixes for its receiving and
/// sending: the endpoint, or a test. What it fixes of the connection's
/// state is [`StateMakerChoices`].
pub trait MakerChoices: ConnectionChoices {
    /// The datagram receiver of a logical path.
    type Receiver: LogicalPathDatagramReceiver<Self::Link> + 'static;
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

/// What differs between the two sides of a connection in its receiving and
/// its handshake: the handshake engine and the call that advances it, the
/// data only this side has, and one method for each difference in
/// behavior. What every part reads of the side is [`CommonSide`], what the
/// connection's state reads [`StateSide`].
pub trait Side: CommonSide + StateSide {
    /// The start state of this side's handshake engine.
    type Tls;

    /// The kind of this side's advancing call, the one call of the
    /// connection node, which runs the handshake
    /// ([`advancing`]).
    type Advancing;

    /// What only this side's connection starts with, besides its handshake
    /// engine, which [`ConnectionArgs::side`] gives: for a server, what its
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

    /// The peer gave a NEW_TOKEN frame with `token`, which `own` takes.
    ///
    /// A client hands each token to where its tokens go, once: a token
    /// that comes again, as when a frame was declared lost and sent again,
    /// is dropped (RFC 9000 §19.7). A server never gets here: a NEW_TOKEN
    /// frame it receives is not permitted
    /// ([`FrameNotPermittedError::NotForRole`](dispatch::FrameNotPermittedError::NotForRole)).
    fn on_new_token(own: &mut Self::Own, token: Bytes);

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

impl<Tls, Ti> Side for Server<Tls, Ti>
where
    Tls: ServerHandshakeSteps + 'static,
    Tls::AlertError: 'static,
    Tls::Target: 'static,
    Ti: 'static,
{
    type Tls = Tls;
    type Advancing = ServerAdvancingKind<Tls>;
    type Start = ServerOnlyStart<Ti>;
    type Own = HandshakeDoneSource;
    fn handshake_done_waiting(own: &HandshakeDoneSource) -> bool {
        own.is_waiting()
    }
    fn initial_token(_: &HandshakeDoneSource) -> Bytes {
        Bytes::new()
    }
    fn on_new_token(_: &mut HandshakeDoneSource, _: Bytes) {}
    fn on_retry(_: &mut HandshakeDoneSource, _: &ReceivedRetry, _: Bytes) -> RetryDecision {
        RetryDecision::Abandon
    }
    fn initial_destination_connection_id(_: ConnectionId) -> Option<ConnectionId> {
        None
    }
}

impl<Tls, Tk, Rp, Lc> Side for Client<Tls, Tk, Rp, Lc>
where
    Tls: ClientHandshakeSteps + 'static,
    Tls::AlertError: 'static,
    Tk: AddressTokenSink + 'static,
    Rp: ClientRetryPolicy + 'static,
    Lc: 'static,
{
    type Tls = Tls;
    type Advancing = ClientAdvancingKind<Tls>;
    type Start = ClientOnlyStart<Tk, Rp, Lc>;
    type Own = ClientOnlyState<Tk, Rp, Lc>;
    fn handshake_done_waiting(_: &ClientOnlyState<Tk, Rp, Lc>) -> bool {
        false
    }
    fn initial_token(own: &ClientOnlyState<Tk, Rp, Lc>) -> Bytes {
        own.initial_token().clone()
    }
    fn on_new_token(own: &mut ClientOnlyState<Tk, Rp, Lc>, token: Bytes) {
        own.new_token(token);
    }
    fn on_retry(
        own: &mut ClientOnlyState<Tk, Rp, Lc>,
        retry: &ReceivedRetry,
        token: Bytes,
    ) -> RetryDecision {
        own.retry(retry, token)
    }
    fn initial_destination_connection_id(client_dcid: ConnectionId) -> Option<ConnectionId> {
        Some(client_dcid)
    }
}

/// What version 1 needs to make the connection node, given once by whoever
/// makes the connection: what every part of it needs
/// ([`common`](Self::common)), what the connection's state needs
/// ([`state`](Self::state)), and what its receiving, sending and handshake
/// need.
pub struct ConnectionArgs<T: Choices, L: LogicalPathKeys> {
    /// What every part of version 1 needs.
    pub common: CommonConnectionArgs<T, L>,
    /// What the state of the connection needs.
    pub state: StateConnectionArgs<T, L>,
    /// What the connection's handshake starts from: the start state of the
    /// side's handshake engine, which the advancing call takes.
    pub handshake: HandshakeStart<<T::Side as Side>::Tls>,
    /// What only this side's connection starts with besides: a
    /// [`ServerOnlyStart`] for a server, a [`ClientOnlyStart`] for a
    /// client.
    pub side: <T::Side as Side>::Start,
    /// The first flight: the first datagrams, or what reading them before
    /// deciding left.
    pub first_flight: FirstFlight<T>,
    /// The datagram receiver of the connection's initial path.
    pub initial_receiver: InitialPathReceiver<T::Receiver>,
    /// How many inputs, datagrams and held inputs released, the receiving
    /// call of a logical path handles at most in one poll before it yields.
    pub max_datagrams_per_poll: NonZeroUsize,
    /// How many inputs a logical path holds at most until the keys to
    /// process them come.
    pub max_held_inputs: usize,
    /// How many bytes the inputs a logical path holds take at most until the
    /// keys to process them come, each counted as the size of its own
    /// allocation. Either this or `max_held_inputs` is reached first: the
    /// input that arrives then is dropped.
    pub max_held_input_bytes: usize,
    /// How many datagrams the sending call of a link path hands to its link
    /// at once at most.
    pub max_datagrams_per_send: NonZeroUsize,
    /// What adjusts the close this endpoint sends at each encryption level.
    pub immediate_close_policy: ImmediateClosePolicyOf<T>,
}

impl<T: Choices, L: ParametersOf<TransportParameterSpace> + LogicalPathKeys + ConnectionErrorsOf>
    LayerShare<T, L, layer::Connection> for Part
where
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: send_planning::ComponentPublishing<
            SendTypes<T, L>,
            streams::send::StreamIntent<SendParametersOf<T>>,
        >,
{
    type Data = List![
        InitialKeys<T::Crypto>,
        HandshakeKeys<T::Crypto>,
        OneRttKeys<T::Crypto, InstantOf<T>>,
        OwnZeroRttKeysOf<T>,
        AeadUsage,
        CryptoReceiver<CryptoReceiveBufferOf<T>>,
        CryptoSender<CryptoSendBufferOf<T>>,
        AntiAmplificationFactor,
        FirstLinkStart,
        IdleTimeout<InstantOf<T>>,
        LocalConnectionIdIssuer<T::ConnectionIdIssuer>,
        LocalTransportParameters<Part>,
        PartResumedParametersPolicy<Part, ResumedParametersPolicyOf<T>>,
        PeerTransportParameters<TransportParameterSlots<L>>,
        RecoveryFactoryOf<T, L>,
        LossThresholds,
        MaxAckRanges,
        HandshakeConfirmation,
        CloseReasonRecord<CloseCauseOf<T, L>>,
        ConnectionHandleStateOf<T, L>,
        CloseRequestCell<ApplicationErrorOf<T>>,
        DatagramAcceptance,
        InitialPathReceiver<T::Receiver>,
        LogicalPathReceivingLimits,
        FirstFlightStart<T>,
        SendStrategyCore<SendStrategyOf<T, L>>,
        SendStrategyPublisher<PublisherOf<T, L>>,
        DestinationConnectionIdConfig<DestinationConnectionIdConfigOf<T>>,
        ConnectionResetTokenRegistry<T::ResetTokenRegistry>,
        FirstLocalConnectionId,
        InitialDestinationConnectionIds,
        PeerHandshakeConnectionId,
        PacketProtectionBackend<T::Crypto>,
        LinkPathSendingLimits,
        ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<T>>,
        <T::Side as Side>::Own,
        <T::Side as StateSide>::NewTokens,
        ConnectionExporter<<T::Side as CommonSide>::Exporter>,
        StreamSetConfig<StreamSetConfigOf<T>>,
        events::ConnectionEventSink<EventsOf<T, L>>,
    ];
    /// The core of the send strategy and its publisher are made together, and
    /// so are the record of why the connection closed and the state of the
    /// connection handle.
    type Units = List![
        List![InitialKeys<T::Crypto>],
        List![HandshakeKeys<T::Crypto>],
        List![OneRttKeys<T::Crypto, InstantOf<T>>],
        List![OwnZeroRttKeysOf<T>],
        List![AeadUsage],
        List![CryptoReceiver<CryptoReceiveBufferOf<T>>],
        List![CryptoSender<CryptoSendBufferOf<T>>],
        List![AntiAmplificationFactor],
        List![FirstLinkStart],
        List![IdleTimeout<InstantOf<T>>],
        // it settles the preferred address of the parameters this side
        // sends, which the next takes
        List![LocalConnectionIdIssuer<T::ConnectionIdIssuer>],
        List![LocalTransportParameters<Part>],
        List![PartResumedParametersPolicy<
            Part,
            ResumedParametersPolicyOf<T>,
        >],
        List![PeerTransportParameters<TransportParameterSlots<L>>],
        List![RecoveryFactoryOf<T, L>],
        List![LossThresholds],
        List![MaxAckRanges],
        List![HandshakeConfirmation],
        List![CloseReasonRecord<CloseCauseOf<T, L>>, ConnectionHandleStateOf<T, L>],
        List![CloseRequestCell<ApplicationErrorOf<T>>],
        List![DatagramAcceptance],
        List![InitialPathReceiver<T::Receiver>],
        List![LogicalPathReceivingLimits],
        List![FirstFlightStart<T>],
        List![
            SendStrategyCore<SendStrategyOf<T, L>>,
            SendStrategyPublisher<PublisherOf<T, L>>
        ],
        List![DestinationConnectionIdConfig<DestinationConnectionIdConfigOf<T>>],
        List![ConnectionResetTokenRegistry<T::ResetTokenRegistry>],
        List![FirstLocalConnectionId],
        List![InitialDestinationConnectionIds],
        List![PeerHandshakeConnectionId],
        List![PacketProtectionBackend<T::Crypto>],
        List![LinkPathSendingLimits],
        List![ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<T>>],
        List![<T::Side as Side>::Own],
        List![<T::Side as StateSide>::NewTokens],
        List![ConnectionExporter<<T::Side as CommonSide>::Exporter>],
        List![StreamSetConfig<StreamSetConfigOf<T>>],
        List![events::ConnectionEventSink<EventsOf<T, L>>],
    ];
    type Calls = List![<T::Side as Side>::Advancing];
    type Args = ConnectionArgs<T, L>;
    /// What the connection handle's state keeps.
    type Remains = ConnectionHandleRemainsOf<T, L>;
}
impl<T: Choices, L> LayerShare<T, L, layer::LinkEntry> for Part {
    type Data = List![LinkClone<T::Link>, LinkFacts, AntiAmplification];
    type Calls = List![LinkCeilingWatchingKind, LinkEndWatchingKind];
}
impl<T: Choices, L: FeedbackSummariesOf + LogicalPathKeys + 'static>
    LayerShare<T, L, layer::LogicalPath> for Part
{
    type Data = List![
        PacketNumberSpaces<PacketNumberSpaceState>,
        PacketNumberSpaces<ReceiveJournals<InstantOf<T>>>,
        AckObligationsOf<T>,
        SendJournalsOf<T, L>,
        LogicalPathInput<T::Link, T::Receiver>,
        KeyPhaseNumbers,
        Arc<StatelessResetSignal>,
        ConnectionIdsOf<T>,
        PacketNumberSpaceRetirement,
        zero_rtt_rejection::ZeroRttRejection,
        migration::rules::ConnectionMigrationOf<T>,
    ];
    type Calls = List![
        LogicalPathReceivingKind,
        preferred_address::PreferredAddressMigratingKind
    ];
}
impl<T: Choices, L> LayerShare<T, L, layer::LinkPath> for Part
where
    SendTypes<T, L>: HostSendStrategyTypes,
{
    type Data = List![
        LinkPathPlannerOf<T, L>,
        LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>,
        LinkPathRole<InstantOf<T>>,
        ClosePacket,
        PendingPathResponse,
        PendingProbePings,
        PendingPmtuProbe,
        migration::rules::LinkPathMigrationOf<T>,
        connection_ids::LocalConnectionIdUsedByPeer,
        path_validation::PathValidationOf<T>,
    ];
    type Calls = List![LinkPathSendingKind];
}
/// The established layer holds the stream set.
impl<T: Choices, L: ConnectionErrorsOf> LayerShare<T, L, layer::Established> for Part
where
    SendTypes<T, L>: send_planning::HostSendStrategyTypes,
    StreamSetFamilyOf<T>: send_planning::ComponentPublishing<
            SendTypes<T, L>,
            streams::send::StreamIntent<SendParametersOf<T>>,
        >,
{
    type Data = List![StreamsOf<T, L>];
    type Calls = List0;
}

/// The loss detection state comes before the probe timeout: its time
/// threshold is dispatched first (RFC 9002 §6.2.1, Appendix A.8).
impl<T: Choices, L: LogicalPathKeys> LayerShare<T, L, layer::Recovery> for Part
where
    RecoveryFactoryOf<T, L>: for<'s> LendCongestion<InstantOf<T>, OthersOf<'s, T, L>>,
{
    type Data = List![
        RttOf<T, L>,
        CongestionPartOf<T, L>,
        PmtuOf<T, L>,
        LinkPathCongestionState<InstantOf<T>>,
        LinkPathEcnState<InstantOf<T>>,
        LossDetectionOf<T, L>,
        ProbeTimeout<InstantOf<T>>,
    ];
    /// The factory makes the first three together.
    type Units = List![
        List![RttOf<T, L>, CongestionPartOf<T, L>, PmtuOf<T, L>],
        List![LinkPathCongestionState<InstantOf<T>>],
        List![LinkPathEcnState<InstantOf<T>>],
        List![LossDetectionOf<T, L>],
        List![ProbeTimeout<InstantOf<T>>],
    ];
    type Calls = List0;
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
                LocalCloseCause::Application(_) => CloseTrigger::Application,
                LocalCloseCause::LinkEnded(_) => CloseTrigger::LinkEnded,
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
