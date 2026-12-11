//! The advancing call: the handshake of version 1, run as the one call of
//! the connection node.
//!
//! Each side's call takes its handshake engine from [`HandshakeStart`],
//! runs the engine's steps in order and installs the results.
//!
//! - A server first takes the first ClientHello: the one read with the
//!   first flight before the connection was made, or one it reads in the
//!   tree. Once its ServerHello is written it installs the Handshake keys,
//!   and the peer's transport parameters are known, so it yields
//!   the established layer; once its Finished is written, the 1-RTT
//!   keys to send with; once the client's Finished is verified, the 1-RTT
//!   keys to receive with, and the handshake is complete and confirmed
//!   (RFC 9001 §4.1.1, §4.1.2): the HANDSHAKE_DONE frame is due. It then
//!   writes its session tickets and ends.
//! - A client installs the Handshake keys once the ServerHello is read;
//!   once the server's Finished is verified and its own written, the 1-RTT
//!   keys, and yields the established layer. It then reads
//!   session tickets until the connection ends.
//!
//! The engine reads and writes CRYPTO data through the connection node's
//! [`CryptoReceiver`](super::crypto::CryptoReceiver) and
//! [`CryptoSender`](super::crypto::send::CryptoSender), and exchanges
//! transport parameters through the connection node. Version 1 checks the
//! peer's stated connection IDs (RFC 9000 §7.3) before keeping its
//! parameters as [`PeerTransportParameters::Known`].
//! It sends its own parameters as configured
//! with the connection IDs of this connection filled in. The exporter of a
//! completed handshake is kept in [`ConnectionExporter`] until the
//! connection closes.
//!
//! A server receives 0-RTT: when its handshake admits early data, it
//! installs the 0-RTT keys to receive with in the same lend as the
//! Handshake keys, before it yields the established layer, and
//! otherwise refuses 0-RTT, which drops the 0-RTT packets that wait. Whether
//! its transport parameters admit 0-RTT is decided as they are settled
//! ([`ResumePartParameters`](super::parameters::ResumePartParameters)).
//!
//! A client sends 0-RTT when its ClientHello offers it: it installs the
//! 0-RTT keys to send with and the server's remembered transport
//! parameters, and yields the established layer at once. When
//! the handshake completes, a server that accepted 0-RTT keeps that
//! layer, once its new parameters are checked against the remembered
//! ones. If the server rejected 0-RTT, the call requests a replacement
//! layer with the new parameters unless closing has begun. The
//! 0-RTT keys close either way.
//!
//! A step that fails writes its error into the record of why the
//! connection closed, and the call ends. Once the record is written the
//! call is not needed any more: it is dropped with the secrets it holds.

use core::{fmt, marker::PhantomData};
use std::sync::Arc;

use bytes::Bytes;
use kasen_handshake::{
    extension::OpaqueData, message::MessageLimits, schedule::HandshakeTrafficSecrets,
};

use nitori_crypto::AeadAlgorithm;
use sakuya_packet_protection_v1::{backend::CryptoBackend, version::VersionProtection};

use sakuya_wire::parts::{Alternative, Lookup};
use sakuya_wire_v1::parameters::{ParametersOf, ParametersPart};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    header::V1,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, TransportParameters,
        codec::{read_transport_parameters, write_transport_parameters},
        connection_id::{
            InitialSourceConnectionId, OriginalDestinationConnectionId, RetrySourceConnectionId,
        },
        integer::{MaxAckDelay, MaxUdpPayloadSize},
        preferred_address::PreferredAddress,
        stateless_reset_token::StatelessResetToken,
    },
};

use super::{
    Choices, EventsOf,
    component_events::{LocalTransportParametersSent, PeerTransportParametersKnown},
    connection_ids::{FirstLocalConnectionId, InitialDestinationConnectionIds},
    error::V1ConnectionErrorOf,
    events::{ConnectionEvents, EventInitiator, KeyChange, PacketEvents},
    keys::{DirectionKeys, LevelKeys},
    parameters::{LocalTransportParameters, PartSlots, PeerTransportParameters},
    recovery::timeout_driver::RecoveryPeerLimits,
};
use crate::{
    clock::InstantOf,
    component_event::Happened,
    error::{ConnectionErrorOf, ConnectionErrorsOf, TransportParameterValueErrorsOf},
    share::LogicalPathKeys,
    start::PartStarts,
};

#[cfg(not(feature = "test-util"))]
pub(in crate::v1) mod cancel_driver;
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub mod cancel_driver;
#[doc(hidden)]
pub mod client_driver;
mod client_early_driver;
mod client_finish_driver;
mod crypto_driver;
mod handshake_batch;
#[doc(hidden)]
#[nitori_driver::reexport_declarations(Capability)]
pub use handshake_batch::HandshakeBatch;
#[doc(hidden)]
pub use handshake_batch::{HandshakeParameterResumer, HandshakeParameterWriter};
mod keys_driver;
mod one_rtt_driver;
pub mod parameters;
#[doc(hidden)]
pub mod phases;
#[doc(hidden)]
pub mod server_driver;
mod server_finish_driver;

pub use client_driver::{check_server_connection_ids, discard_zero_rtt_send_keys};
pub use client_finish_driver::{apply_client_completion, complete_client, decide_early_layer_fate};
pub use parameters::read_transport_parameters_error;
pub use server_driver::{check_client_initial_source, check_resumed_early_data};
pub use server_finish_driver::{complete_server, finish_server_handshake};

// ---- what the call starts from ----

/// What a connection's handshake starts from, given once when the
/// connection is made: the start state `E` of the side's handshake engine,
/// and the limits on the first ClientHello a server reads in the tree,
/// which a client does not use. The advancing call takes it when it
/// starts.
pub struct HandshakeStart<E> {
    start: Option<(E, MessageLimits)>,
}

impl<E> HandshakeStart<E> {
    /// The handshake of the engine whose start state is `engine`; a server
    /// reads its first ClientHello within `first_client_hello_limits`,
    /// unless the connection is made with a first flight read before.
    pub fn new(engine: E, first_client_hello_limits: MessageLimits) -> Self {
        Self {
            start: Some((engine, first_client_hello_limits)),
        }
    }

    /// The start state and the limits, the first time they are asked for.
    pub(crate) fn take(&mut self) -> Option<(E, MessageLimits)> {
        self.start.take()
    }
}

impl<E> fmt::Debug for HandshakeStart<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeStart")
            .field("taken", &self.start.is_none())
            .finish_non_exhaustive()
    }
}

pub(super) mod exporter_driver;

// ---- the exporter ----

/// The exporter of the connection's handshake, `X`, as the connection node
/// keeps it: shared, so that whoever lets the application export keeps a
/// clone; the connection's own goes once the connection closes.
pub enum ConnectionExporter<X> {
    /// The handshake has not completed.
    NotYet,
    /// The handshake completed with this exporter.
    Held(Arc<X>),
    /// The connection closed: it let its exporter go.
    Released,
}

impl<X> ConnectionExporter<X> {
    /// The exporter, from the handshake's completion until the connection
    /// closes.
    pub fn exporter(&self) -> Option<&Arc<X>> {
        match self {
            Self::Held(exporter) => Some(exporter),
            Self::NotYet | Self::Released => None,
        }
    }

    /// The handshake completed with `exporter`; a connection that closed
    /// already lets it go at once.
    fn hold(&mut self, exporter: X) {
        if matches!(self, Self::NotYet) {
            *self = Self::Held(Arc::new(exporter));
        }
    }
}

impl<X> fmt::Debug for ConnectionExporter<X> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotYet => "NotYet",
            Self::Held(_) => "Held(..)",
            Self::Released => "Released",
        })
    }
}

// ---- the capabilities ----

// ---- the calls ----

// ---- the CRYPTO data, for both sides ----

// ---- the transport parameters ----

/// The peer's transport parameters `peer`, sent by an endpoint in the role
/// `sender`, read into the slots of the parts `L`.
///
/// # Errors
///
/// They could not be read: version 1's error, or for the value of a
/// parameter of another part, that part's.
pub fn read_peer_transport_parameters<L, Iv>(
    peer: &[u8],
    sender: Role,
) -> Result<TransportParameterSlots<L>, ConnectionErrorOf<L>>
where
    L: TransportParameterValueErrorsOf,
    L::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Iv>,
{
    let mut source = peer;
    read_transport_parameters(&mut source, sender, PhantomData::<L>)
        .map(|parameters| parameters.known)
        .map_err(read_transport_parameters_error::<L, Iv>)
}

/// The transport parameters of version 1 a server sends, from those
/// configured: its first connection ID as `initial_source_connection_id`,
/// the client's first Destination Connection ID as
/// `original_destination_connection_id` and, after a Retry, the Retry's
/// Source Connection ID as `retry_source_connection_id` (RFC 9000 §7.3);
/// the stateless reset token of its first connection ID, and, for a
/// zero-length one, neither a token nor a preferred address (§18.2).
pub fn server_parameters(
    configured: &TransportParameterSlots,
    local: FirstLocalConnectionId,
    destination: InitialDestinationConnectionIds,
) -> TransportParameterSlots {
    let mut parameters = TransportParameters::<Bytes>::new();
    parameters.known = *configured;
    *parameters.slot_mut::<InitialSourceConnectionId, _>() =
        Some(InitialSourceConnectionId::new(local.id()));
    *parameters.slot_mut::<OriginalDestinationConnectionId, _>() =
        Some(OriginalDestinationConnectionId::new(destination.original()));
    *parameters.slot_mut::<RetrySourceConnectionId, _>() =
        destination.retry_source().map(RetrySourceConnectionId::new);
    match local.reset_token() {
        Some(token) => {
            *parameters.slot_mut::<StatelessResetToken, _>() =
                Some(StatelessResetToken::new(token));
        }
        None => {
            *parameters.slot_mut::<StatelessResetToken, _>() = None;
            *parameters.slot_mut::<PreferredAddress, _>() = None;
        }
    }
    parameters.known
}

/// The transport parameters of version 1 a client sends, from those
/// configured: its first connection ID as `initial_source_connection_id`
/// (RFC 9000 §7.3), and none of those only a server sends (§18.2).
pub fn client_parameters(
    configured: &TransportParameterSlots,
    local: FirstLocalConnectionId,
) -> TransportParameterSlots {
    let mut parameters = TransportParameters::<Bytes>::new();
    parameters.known = *configured;
    *parameters.slot_mut::<InitialSourceConnectionId, _>() =
        Some(InitialSourceConnectionId::new(local.id()));
    *parameters.slot_mut::<OriginalDestinationConnectionId, _>() = None;
    *parameters.slot_mut::<RetrySourceConnectionId, _>() = None;
    *parameters.slot_mut::<StatelessResetToken, _>() = None;
    *parameters.slot_mut::<PreferredAddress, _>() = None;
    parameters.known
}

/// `slots`, of every part of `L`, as an endpoint in the role `sender`
/// sends them.
pub fn encode_transport_parameters<L>(
    slots: TransportParameterSlots<L>,
    sender: Role,
) -> OpaqueData<Bytes>
where
    L: ParametersOf<TransportParameterSpace>,
{
    let mut parameters = TransportParameters::<Bytes, L>::new();
    parameters.known = slots;
    let mut encoded = Vec::new();
    // invariant: the slots hold only parameters the sender may send, as
    // `server_parameters` and `client_parameters` make them, and no unknown
    // ones, so they are valid; a vector takes every byte
    write_transport_parameters(&mut encoded, parameters, sender)
        .expect("the parameters a side settles are valid");
    // invariant: the parameters of version 1 and of the extensions are far
    // below 2^16 bytes
    OpaqueData::new(Bytes::from(encoded)).expect("transport parameters fit their extension")
}

/// Settle the parameters of part `P` this side sends from those configured
/// with `settle`, the first time; afterwards they stay as sent, as a
/// ClientHello written again after a HelloRetryRequest sends them (RFC
/// 9846 §4.1.2). Every part's, these among them, are then joined
/// ([`WritePartParameters`](super::parameters::WritePartParameters)).
pub fn send_local_parameters<P: ParametersPart<TransportParameterSpace>>(
    local: &mut LocalTransportParameters<P>,
    settle: impl FnOnce(&PartSlots<P>) -> PartSlots<P>,
) -> Option<Happened<LocalTransportParametersSent>> {
    if local.sent().is_some() {
        return None;
    }
    local.send_with(settle)
}

/// Record the peer's transport parameters in events, install them in
/// `PeerTransportParameters`, and refresh derived state and notify
/// subscribers when the active parameters changed.
pub fn accept_peer_parameters<T, P, Iu, Ia>(
    phases: &mut impl phases::HandshakeInputs<T, P>,
    slots: TransportParameterSlots<P>,
) where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    TransportParameterSlots<P>:
        Lookup<Option<MaxUdpPayloadSize>, Iu> + Lookup<Option<MaxAckDelay>, Ia> + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    phases.with_events(|fields| {
        if let Some(events) = fields.events.active() {
            events.parameters_set(fields.clock.now(), EventInitiator::Remote, &slots);
        }
    });
    refresh_peer_parameters::<T, P, Iu, Ia>(phases, |parameters| parameters.receive(slots));
}

/// Apply `transition` to `PeerTransportParameters`; when it reports that the
/// active parameters changed, refresh derived limits and notify subscribers.
pub fn refresh_peer_parameters<T, P, Iu, Ia>(
    phases: &mut impl phases::HandshakeInputs<T, P>,
    transition: impl FnOnce(
        &mut PeerTransportParameters<TransportParameterSlots<P>>,
    ) -> Option<Happened<PeerTransportParametersKnown>>,
) where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    TransportParameterSlots<P>:
        Lookup<Option<MaxUdpPayloadSize>, Iu> + Lookup<Option<MaxAckDelay>, Ia> + 'static,
    EventsOf<T, P>: 'static,
{
    let changed = phases.with_peer_parameters(|fields| {
        let happened = transition(fields.parameters)?;
        *fields.limits = RecoveryPeerLimits::read::<P, Iu, Ia>(fields.parameters);
        Some(happened)
    });
    if let Some(_happened) = changed {
        phases.notify_peer_parameters();
    }
}

/// Both directions of the keys of `level` were installed.
pub fn keys_installed<X: ConnectionEvents<I>, I: Copy>(
    events: &mut X,
    at: I,
    level: EncryptionLevel,
) {
    for sender in [Role::Client, Role::Server] {
        events.key_updated(at, KeyChange::new(level, sender));
    }
}

// ---- the server ----

/// Both directions of level keys derived for `version` with `backend` from
/// `secrets` for `aead`.
pub fn level_keys_for<C: CryptoBackend, V: VersionProtection<C>>(
    version: V,
    backend: &C,
    aead: AeadAlgorithm,
    secrets: &HandshakeTrafficSecrets,
) -> LevelKeys<C, V> {
    LevelKeys {
        send: DirectionKeys::derive_for(version, backend, aead, &secrets.send),
        receive: DirectionKeys::derive_for(version, backend, aead, &secrets.receive),
    }
}

/// The Handshake keys, both directions derived with `backend` from
/// `secrets` for `aead`.
fn level_keys<C: CryptoBackend>(
    backend: &C,
    aead: AeadAlgorithm,
    secrets: &HandshakeTrafficSecrets,
) -> LevelKeys<C> {
    level_keys_for(V1, backend, aead, secrets)
}

/// The kind of a server's advancing call, whose engine starts as `Tls`. It
/// subscribes to the reason for closing written: once it is, the call is
/// not needed any more.
pub struct ServerAdvancingKind<Tls>(PhantomData<fn() -> Tls>);

impl<Tls> fmt::Debug for ServerAdvancingKind<Tls> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerAdvancingKind")
    }
}

// ---- the client ----

/// The kind of a client's advancing call, whose engine starts as `Tls`. It
/// subscribes to the reason for closing written: once it is, the call is
/// not needed any more.
pub struct ClientAdvancingKind<Tls>(PhantomData<fn() -> Tls>);

impl<Tls> fmt::Debug for ClientAdvancingKind<Tls> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientAdvancingKind")
    }
}

/// What becomes of a client's early established layer as its handshake
/// completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarlyLayerFate {
    /// The server accepted 0-RTT: the layer stays.
    Kept,
    /// The server rejected 0-RTT: the layer is built anew.
    Rejected,
}
