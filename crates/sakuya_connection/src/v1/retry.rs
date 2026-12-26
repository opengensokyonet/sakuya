//! A client's handling of a Retry packet (RFC 9000 §17.2.5).
//!
//! A server that wants the client's address validated before it keeps any
//! state answers the client's first Initial packet with a Retry packet: a
//! token and a connection ID to send to. The client:
//!
//! 1. checks that the Retry is valid ([`check_retry`]): the first one, from
//!    a server it has received no other packet from, with a token, from a
//!    connection ID other than the one it sent to, and with an integrity
//!    tag that verifies (RFC 9000 §17.2.5.1, §17.2.5.2; RFC 9001 §5.8). An
//!    invalid Retry is dropped;
//! 2. asks its [`ClientRetryPolicy`] whether to go on ([`RetryDecision`]):
//!    giving up ends the connection without sending anything, for
//!    [`CloseReason::RetryAbandoned`](sakuya_stream_v1::connection::CloseReason::RetryAbandoned);
//! 3. going on, restarts the idle timer at the Retry's arrival (RFC 9000
//!    §10.1), gives the Retry to the connection's events
//!    ([`retry_received`](super::events::ConnectionEvents::retry_received)),
//!    derives the Initial keys from the Retry's Source Connection
//!    ID ([`retry_initial_keys`]), sends to that connection ID, puts the
//!    token in every Initial packet it sends from then on, and sends the
//!    same ClientHello again: the packets it sent are handed back as lost,
//!    and the recovery state of the link path starts over, as made anew by
//!    the recovery factory (RFC 9002 §6.3), with the interval from the
//!    first Initial packet to the Retry as its initial RTT. Packet numbers
//!    go on (RFC 9000 §17.2.5.3).

use core::{ops::Range, time::Duration};

use bytes::Bytes;
use sakuya_packet_protection_v1::{
    backend::CryptoBackend, initial::INITIAL_AEAD, retry::VerifyRetryIntegrityError,
    version::VersionProtection,
};

use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::header::{LongPacket, TypeFields, V1};
use snafu::Snafu;

use super::keys::{DirectionKeys, LevelKeys};

/// A valid Retry, as the client's [`ClientRetryPolicy`] sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceivedRetry {
    source: ConnectionId,
    token_len: usize,
    since_first_initial: Option<Duration>,
}

impl ReceivedRetry {
    /// The Retry for a policy to judge: its Source Connection ID, the length
    /// of its token, and how long ago the client's first Initial packet was
    /// sent, when that is known.
    pub const fn new(
        source: ConnectionId,
        token_len: usize,
        since_first_initial: Option<Duration>,
    ) -> Self {
        Self {
            source,
            token_len,
            since_first_initial,
        }
    }

    /// The Retry's Source Connection ID, which the client would send to.
    pub const fn source(&self) -> ConnectionId {
        self.source
    }

    /// The length of the Retry's token, which every later Initial packet
    /// would carry.
    pub const fn token_len(&self) -> usize {
        self.token_len
    }

    /// How long ago the client's first Initial packet was sent: about one
    /// round trip to the server. `None` when no record of it is left.
    pub const fn since_first_initial(&self) -> Option<Duration> {
        self.since_first_initial
    }
}

/// What a client does with a valid Retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryDecision {
    /// Go on with the connection attempt: send the ClientHello again to the
    /// Retry's connection ID, with its token.
    Continue,
    /// Give the connection attempt up: nothing is sent, and the connection
    /// ends for [`CloseReason::RetryAbandoned`](sakuya_stream_v1::connection::CloseReason::RetryAbandoned).
    Abandon,
}

/// What decides, as a client, whether to go on after a valid Retry.
///
/// The protocol does not require a client to go on (RFC 9000 §17.2.5);
/// the decision is made at once, while the Retry is handled.
pub trait ClientRetryPolicy {
    /// Decide about `retry`.
    fn decide(&mut self, retry: &ReceivedRetry) -> RetryDecision;
}

/// Always goes on after a Retry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContinueOnRetry;

impl ClientRetryPolicy for ContinueOnRetry {
    fn decide(&mut self, _: &ReceivedRetry) -> RetryDecision {
        RetryDecision::Continue
    }
}

/// A Retry that passed [`check_retry`]: what the client goes on with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidRetry {
    source: ConnectionId,
    token: Bytes,
}

impl ValidRetry {
    /// The Retry's Source Connection ID: the client sends to it, and derives
    /// its Initial keys from it.
    pub const fn source(&self) -> ConnectionId {
        self.source
    }

    /// The Retry's token, which every later Initial packet carries; never
    /// empty.
    pub fn token(&self) -> &Bytes {
        &self.token
    }

    /// The Retry for the policy to judge, with how long ago the first
    /// Initial packet was sent.
    pub fn received(&self, since_first_initial: Option<Duration>) -> ReceivedRetry {
        ReceivedRetry::new(self.source, self.token.len(), since_first_initial)
    }

    /// The token, taken out.
    pub fn into_token(self) -> Bytes {
        self.token
    }
}

/// Why a client dropped a Retry packet.
#[derive(Debug, Snafu)]
pub enum RetryDropReason {
    /// The client has already processed a packet from the server, an
    /// Initial or a Retry (RFC 9000 §17.2.5.2).
    #[snafu(display("a packet from the server was already processed"))]
    AfterServerPacket,
    /// The Retry Token is empty (RFC 9000 §17.2.5.2).
    #[snafu(display("the Retry Token is empty"))]
    EmptyToken,
    /// The Source Connection ID is the Destination Connection ID of the
    /// client's first Initial packet (RFC 9000 §17.2.5.1).
    #[snafu(display("the Source Connection ID is the one the client sent to"))]
    SourceIsFirstDestination,
    /// The Retry Integrity Tag does not verify (RFC 9000 §17.2.5.2, RFC
    /// 9001 §5.8).
    #[snafu(display("the Retry Integrity Tag does not verify"))]
    IntegrityTag {
        /// The failure.
        source: VerifyRetryIntegrityError,
    },
    /// The Retry packet's version does not match the connection's version
    /// (RFC 9369 §4.1).
    #[snafu(display("Retry packet version {actual} does not match expected {expected}"))]
    VersionMismatch {
        /// The expected QUIC version.
        expected: Version,
        /// The Retry packet's version.
        actual: Version,
    },
}

/// Check, as a client, the Retry packet `packet`, whose bytes are
/// `packet_bytes`, against `first_destination`, the Destination Connection
/// ID of the client's first Initial packet. `answered` is whether the
/// client has already processed an Initial or a Retry packet from the
/// server. `backend` computes the integrity tag.
///
/// # Errors
///
/// The [`RetryDropReason`] the Retry is dropped for.
///
/// # Panics
///
/// If `packet` was not read from `packet_bytes` and its token lies outside
/// them.
pub fn check_retry<B: CryptoBackend>(
    backend: &B,
    packet: &LongPacket<Range<usize>>,
    packet_bytes: &[u8],
    first_destination: &ConnectionId,
    answered: bool,
) -> Result<ValidRetry, RetryDropReason> {
    check_retry_for(
        V1,
        backend,
        packet,
        packet_bytes,
        first_destination,
        answered,
    )
}

/// Check, as a client, a Retry packet for QUIC version `V`.
///
/// # Errors
///
/// The [`RetryDropReason`] the Retry is dropped for.
///
/// # Panics
///
/// If `packet` was not read from `packet_bytes` and its token lies outside
/// them.
pub fn check_retry_for<B: CryptoBackend, V: VersionProtection<B>>(
    version: V,
    backend: &B,
    packet: &LongPacket<Range<usize>, V>,
    packet_bytes: &[u8],
    first_destination: &ConnectionId,
    answered: bool,
) -> Result<ValidRetry, RetryDropReason> {
    if answered {
        return Err(RetryDropReason::AfterServerPacket);
    }
    let TypeFields::Retry { token, .. } = packet.fields() else {
        unreachable!("a Retry packet has the fields of one")
    };
    if token.is_empty() {
        return Err(RetryDropReason::EmptyToken);
    }
    if packet.scid() == first_destination {
        return Err(RetryDropReason::SourceIsFirstDestination);
    }
    if packet.version_tag() != version {
        return Err(RetryDropReason::VersionMismatch {
            expected: version.version(),
            actual: packet.version(),
        });
    }
    version
        .verify_retry_integrity_tag(backend, first_destination, packet_bytes)
        .map_err(|source| RetryDropReason::IntegrityTag { source })?;
    Ok(ValidRetry {
        source: *packet.scid(),
        // invariant: `packet` was read from `packet_bytes`, so its token lies
        // within them.
        token: Bytes::copy_from_slice(&packet_bytes[token.clone()]),
    })
}

/// The client's Initial keys after a Retry whose Source Connection ID is
/// `source` (RFC 9001 §5.2): the client sends with the client secret and
/// receives with the server secret.
///
/// # Panics
///
/// Panics if `backend` does not support the QUIC v1 Initial cipher suite
/// (SHA-256 and AES-128-GCM).
pub fn retry_initial_keys<B: CryptoBackend>(backend: &B, source: &ConnectionId) -> LevelKeys<B> {
    retry_initial_keys_for(V1, backend, source)
}

/// The client's Initial keys for `version` after a Retry whose Source
/// Connection ID is `source`.
///
/// # Panics
///
/// Panics if `backend` does not support the Initial cipher suite (SHA-256 and
/// AES-128-GCM).
pub fn retry_initial_keys_for<B: CryptoBackend, V: VersionProtection<B>>(
    version: V,
    backend: &B,
    source: &ConnectionId,
) -> LevelKeys<B, V> {
    // invariant: the Initial cipher suite (SHA-256 and AES-128-GCM) is required by QUIC v1.
    let secrets = version
        .initial_secrets(backend, source)
        .expect("QUIC Initial cipher suite is supported by the crypto backend");
    LevelKeys {
        send: DirectionKeys::derive_for(version, backend, INITIAL_AEAD, &secrets.client),
        receive: DirectionKeys::derive_for(version, backend, INITIAL_AEAD, &secrets.server),
    }
}

#[cfg(test)]
mod tests;
