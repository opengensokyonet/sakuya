//! A server's incoming attempt, from its registration to the start of
//! normal I/O.
//!
//! Until it starts, an attempt is outside the connection: it holds its
//! registration under the client's first destination connection ID, its
//! receive area and what it received. It sends no acknowledgment and
//! registers no connection ID of the server. Its type says how far it is and
//! so what can be done with it:
//!
//! - [`RegisteredInput`](registered::RegisteredInput) may have no Initial
//!   yet. The host waits for it, or refuses the attempt.
//! - [`ReadyInput`](registered::ReadyInput) has an Initial, which nothing
//!   has read. It starts with a connection configuration, starts reading the
//!   first ClientHello before the host decides, or is answered with a Retry
//!   or a refusal.
//! - [`PrereadInput`] is reading ([`Reading`]) or has read
//!   ([`MessageRead`]) the first ClientHello. It can be answered as before;
//!   once the message was read, it starts or is handed off.
//!
//! An attempt without an Initial cannot be retried:
//!
//! ```compile_fail,E0599
//! use sakuya_endpoint_v1::{
//!     address_token::AddressTokens,
//!     choices::{EndpointChoices, PeerOf},
//!     incoming::registered::RegisteredInput,
//! };
//!
//! async fn retry<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>>(
//!     input: RegisteredInput<E, Tk>,
//! ) {
//!     let _ = input.retry().await;
//! }
//! ```
//!
//! nor can one start whose ClientHello is still being read:
//!
//! ```compile_fail,E0599
//! use sakuya_endpoint_v1::{
//!     choices::EndpointChoices,
//!     incoming::{PrereadInput, Reading, ServerConfigOf},
//!     role::AcceptingServerRole,
//! };
//!
//! fn start<E: EndpointChoices, S: AcceptingServerRole<E>>(
//!     input: PrereadInput<E, S, Reading>,
//!     config: ServerConfigOf<E, S>,
//! ) {
//!     let _ = input.start(config);
//! }
//! ```
//!
//! while it can once the message was read:
//!
//! ```
//! use sakuya_endpoint_v1::{
//!     choices::EndpointChoices,
//!     incoming::{MessageRead, PrereadInput, ServerConfigOf},
//!     role::AcceptingServerRole,
//! };
//!
//! fn start<E: EndpointChoices, S: AcceptingServerRole<E>>(
//!     input: PrereadInput<E, S, MessageRead>,
//!     config: ServerConfigOf<E, S>,
//! ) {
//!     let _ = input.start(config);
//! }
//! ```
//!
//! After registration, the receiver queues later datagrams of the attempt.
//! Dropping the input releases its registration.

use core::fmt;
use std::sync::Arc;

use kasen_handshake::server::hello::FirstClientHello;
use sakuya_connection::{
    dispatch::FrameFieldsErrors,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    protocol::StreamResetsOf,
    v1::{
        CryptoReceiveBufferOf,
        error::V1ConnectionErrorOf,
        first_flight::{FirstFlight, FirstFlightReadState, ReadFirstFlightError},
        input::HeldInput,
    },
};
use sakuya_connection_handshake::first_flight::read_first_flight_for;
use sakuya_link::{Link, byte_quota::ByteCharge};
use sakuya_wire::{parts::Alternative, version::Version};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    frame::{FrameRun, set::FrameSet},
};

use crate::{
    choices::{ConnectionDatagramReceiver, DatagramOf, EndpointChoices, LinkOf, PeerOf},
    config::ServerConnectionConfig,
    domain::{Domain, RegisteredBinding},
    endpoint::EndpointClosedError,
    part::ConnectionPartsOf,
    passthrough::{PassthroughHandoff, PassthroughReceiver},
    role::AcceptingServerRole,
    stateless_check::ReturnedToken,
};

mod initial_arrival;
mod receiving;
pub use receiving::{InitialRead, InitialReceiveSettings, MessageRead, PrereadInput, Reading};
pub mod registered;
mod reply;
pub use reply::{RefuseError, RetryError};
mod start;
pub use start::StartIncomingError;

pub use initial_arrival::{InitialArrivedError, InitialInputError};

/// The configuration of a connection of the server role `S` on an endpoint of
/// the choices `E`.
pub type ServerConfigOf<E, S> = ServerConnectionConfig<
    <S as AcceptingServerRole<E>>::Choices,
    <S as AcceptingServerRole<E>>::Parts,
>;

/// The first flight the connection of a server role `S` starts from.
type FirstFlightOf<E, S> = FirstFlight<
    <S as AcceptingServerRole<E>>::Choices,
    <<E as EndpointChoices>::VersionRecognizer as sakuya_wire_v1::header::VersionRecognizer>::Version,
>;

/// Facts from the first packet and any later Initial for this attempt.
/// They do not authenticate the peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingFacts<Peer> {
    /// The peer's end of the link the datagram arrived on.
    pub peer: Peer,
    /// The version of the datagram's first packet.
    pub version: Version,
    /// The address validation token the client's Initial returned.
    pub token: ReturnedToken,
    /// Whether the attempt had no Initial yet when it was registered: its
    /// first datagram carried 0-RTT and no Initial, or one ignored because
    /// the datagram is smaller than 1200 bytes.
    pub born_from_zero_rtt: bool,
}

/// A checked tag is sufficient for replies and key setup. Parsing more
/// headers uses the recognizer that admitted the original datagram.
pub(crate) struct AdmittedVersion<E: EndpointChoices> {
    pub(crate) tag: <E::VersionRecognizer as sakuya_wire_v1::header::VersionRecognizer>::Version,
    pub(crate) recognizer: E::VersionRecognizer,
}

/// The original binding and its admitted inputs stay attached to the
/// receiver while the application chooses how to handle this attempt.
struct RegisteredRoute<E: EndpointChoices, Tk> {
    domain: Arc<Domain<E>>,
    receiver: ConnectionDatagramReceiver<E>,
    link: LinkOf<E>,
    facts: IncomingFacts<PeerOf<E>>,
    version: AdmittedVersion<E>,
    client_dcid: ConnectionId,
    client_scid: ConnectionId,
    declarations: Option<Arc<RegisteredBinding>>,
    tokens: Arc<Tk>,
}

/// The first flight of an incoming connection.
enum IncomingFlight<E: EndpointChoices, S: AcceptingServerRole<E>> {
    /// The datagrams taken, the first first: they come first in the first
    /// flight, before what the receiver delivers. Each counts in the
    /// endpoint's quota of the datagrams that incoming connections hold,
    /// until the connection takes them up or the first flight is read.
    Taken(Vec<TakenDatagram<E>>),
    /// The receive state and any first ClientHello recorded by the reader;
    /// boxed, as it is much larger than the datagrams.
    Read(
        Box<
            FirstFlightReadState<
                S::Choices,
                <E::VersionRecognizer as sakuya_wire_v1::header::VersionRecognizer>::Version,
            >,
        >,
    ),
}

/// Fixed incoming quota charge per retained first-flight datagram.
/// Counts the in-vector datagram descriptor and quota guard, including
/// padding. Payload storage is charged separately.
pub const fn taken_datagram_overhead<E: EndpointChoices>() -> usize {
    size_of::<TakenDatagram<E>>()
}

pub(crate) fn charge_taken<E: EndpointChoices>(
    quota: &Arc<sakuya_link::byte_quota::ByteQuota>,
    payload: usize,
) -> Option<ByteCharge> {
    quota.charge(payload.checked_add(taken_datagram_overhead::<E>())?)
}

/// A datagram of the first flight, and what it counts for in the quota of
/// the datagrams that incoming connections hold.
struct TakenDatagram<E: EndpointChoices> {
    datagram: DatagramOf<E>,
    /// Released when the datagram goes on to the connection.
    _charge: ByteCharge,
}

/// Reading the first message failed. The host gets its input `H` back.
/// `C` is the connection error type. Nothing was sent.
pub enum ReadClientHelloError<H, C, L> {
    /// The default parser needs more Initial bytes than the host supplied.
    Capacity {
        /// The untouched input.
        input: H,
        /// The supplied and required capacities.
        source: sakuya_connection::v1::crypto::CryptoCapacityError,
    },
    /// The endpoint closed or the binding stopped before enough input arrived.
    InitialInput {
        /// The input with all progress up to the interruption.
        input: H,
        /// The reason, with the response if one is needed.
        source: InitialInputError<L>,
    },
    /// Reading the first flight failed.
    FirstFlight {
        /// The input with its read progress.
        input: H,
        /// The failure.
        source: ReadFirstFlightError<C>,
    },
}

impl<H, C: fmt::Debug, L> fmt::Debug for ReadClientHelloError<H, C, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capacity { source, .. } => f
                .debug_struct("Capacity")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::InitialInput { source, .. } => f
                .debug_struct("InitialInput")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::FirstFlight { source, .. } => f
                .debug_struct("FirstFlight")
                .field("source", source)
                .finish_non_exhaustive(),
        }
    }
}

impl<H, C, L> fmt::Display for ReadClientHelloError<H, C, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the first ClientHello of the incoming connection could not be read")
    }
}

impl<H, C: core::error::Error + 'static, L: 'static> core::error::Error
    for ReadClientHelloError<H, C, L>
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Capacity { source, .. } => Some(source),
            Self::InitialInput { source, .. } => Some(source),
            Self::FirstFlight { source, .. } => Some(source),
        }
    }
}

/// Passthrough forwarding could not start. The host gets its input `H` back.
pub enum PassthroughHandoffError<H> {
    /// Its first ClientHello was not read.
    NotRead(H),
    /// Its first ClientHello was read without a layout of the first flight
    /// kept.
    NoLayout(H),
}

impl<H> fmt::Debug for PassthroughHandoffError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRead(_) => f.write_str("NotRead"),
            Self::NoLayout(_) => f.write_str("NoLayout"),
        }
    }
}

impl<H> fmt::Display for PassthroughHandoffError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotRead(_) => "the first ClientHello of the incoming connection was not read",
            Self::NoLayout(_) => {
                "the first flight of the incoming connection was read without a layout"
            }
        })
    }
}

impl<H> core::error::Error for PassthroughHandoffError<H> {}
