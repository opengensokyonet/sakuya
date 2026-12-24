//! Errors contributed by the multipath part.

use alloc::string::ToString;
use bytes::Bytes;
use sakuya_connection::{
    connection_id::{local::RetiredByPeerViolationError, violation::NewConnectionIdViolationError},
    dispatch::FrameFieldsErrorPart,
    error::{ConnectionErrorPart, TransportParameterValueErrorPart},
    v1::{ack::AckError, close::TransportClose},
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{PartsError, Sum};
use sakuya_wire_multipath::{
    frame::{FrameTypeValue, codec::ReadFieldsError},
    path_id::PathId,
    transport_parameter::InitialMaxPathId,
};
use sakuya_wire_v1::{
    frame::set::FrameFieldsError, parameters::KeyedParameter, transport_error::TransportErrorCode,
};
use snafu::Snafu;

use crate::Part;

type ParameterError = <InitialMaxPathId as KeyedParameter>::ValueError;

/// The connection did not negotiate multipath, so it has path zero only
/// (RFC 10069 §2). It stays so.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("multipath was not negotiated"))]
pub struct MultipathNotNegotiatedError;

/// The handshake has not settled yet whether the connection negotiates
/// multipath. A later call can succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the handshake has not settled whether multipath is negotiated"))]
pub struct MultipathNegotiationPendingError;

/// This endpoint does not hold the path ID as a prepared or open path: it was
/// never prepared, or either endpoint abandoned it, or it ended (RFC 10069
/// §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the connection does not hold path {path}"))]
pub struct PathNotHeldError {
    /// The path ID.
    pub path: PathId,
}

/// A connection-level failure of the multipath extension.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum ConnectionError {
    /// The peer's initial path limit could not be read.
    #[snafu(display("invalid initial_max_path_id"))]
    ParameterValue {
        /// The parameter value failure.
        source: ParameterError,
    },
    /// A packet advertising multipath used a zero-length connection ID.
    #[snafu(display("initial_max_path_id carried with a zero-length connection ID"))]
    ZeroLengthConnectionId,
    /// The negotiated AEAD cannot accommodate a 96-bit path and packet number.
    #[snafu(display("multipath requires a nonce of at least 12 bytes"))]
    ShortNonce,
    /// A recognized multipath frame arrived without bilateral support.
    #[snafu(display("multipath frame received without negotiating multipath"))]
    NotNegotiated {
        /// The prohibited frame type, including its ECN variant.
        frame_type: FrameTypeValue,
    },
    /// A multipath frame could not be read.
    #[snafu(display("invalid multipath frame fields"))]
    ReadFrameFields {
        /// The failure, including the actual frame type.
        source: ReadFieldsError,
    },
    /// The packet number space named by PATH_ACK rejected an acknowledgment.
    #[snafu(display("PATH_ACK rejected on path {path}"))]
    PathAck {
        /// The acknowledged path.
        path: PathId,
        /// Whether the triggering frame carried ECN counts.
        ecn_counts: bool,
        /// The rule broken in this packet number space.
        source: AckError,
    },
    /// An ID offered for this path violates the destination strategy's rules.
    #[snafu(display("PATH_NEW_CONNECTION_ID rejected on path {path}"))]
    PathNewConnectionId {
        /// The path to which the ID belongs.
        path: PathId,
        /// The destination strategy's failure.
        source: NewConnectionIdViolationError,
    },
    /// A retirement violates the local strategy's rules.
    #[snafu(display("PATH_RETIRE_CONNECTION_ID rejected on path {path}"))]
    PathRetireConnectionId {
        /// The path to which the ID belongs.
        path: PathId,
        /// The local strategy's failure.
        source: RetiredByPeerViolationError,
    },
    /// A MAX_PATH_ID was below the peer's initial transport parameter.
    #[snafu(display("MAX_PATH_ID {received} below initial_max_path_id {initial}"))]
    BelowInitialLimit {
        /// The advertised initial minimum.
        initial: PathId,
        /// The received limit.
        received: PathId,
    },
    /// A peer referred to a path beyond the local advertised limit.
    #[snafu(display("path ID {path} exceeds the local maximum {limit}"))]
    PathLimitExceeded {
        /// The frame that named the path.
        frame_type: FrameTypeValue,
        /// The path ID in the frame.
        path: PathId,
        /// The local limit.
        limit: PathId,
    },
    /// The peer reported being blocked above the local limit.
    #[snafu(display("PATHS_BLOCKED maximum {received} exceeds the local maximum {limit}"))]
    BlockedLimitExceeded {
        /// The peer's view of the limit.
        received: PathId,
        /// The local limit.
        limit: PathId,
    },
    /// The peer expects a sequence number that skips unissued connection IDs.
    #[snafu(display("PATH_CIDS_BLOCKED on path {path} expects {received} beyond {next}"))]
    BlockedSequenceExceeded {
        /// The logical path's ID.
        path: PathId,
        /// The next sequence number expected by the peer.
        received: VarInt,
        /// The local issuer's next sequence number.
        next: VarInt,
    },
    /// The peer did not answer this endpoint's PATH_ABANDON for a path,
    /// and the policy for unanswered abandonments closed the connection
    /// (RFC 10069 §3.4). This is no protocol violation.
    #[snafu(display("the peer did not answer PATH_ABANDON for path {path}"))]
    PathAbandonUnanswered {
        /// The abandoned path.
        path: PathId,
    },
}

impl TransportClose for ConnectionError {
    fn code(&self) -> TransportErrorCode {
        match self {
            Self::ParameterValue { .. } | Self::ShortNonce => {
                TransportErrorCode::TRANSPORT_PARAMETER_ERROR
            }
            Self::ReadFrameFields { source } => source.transport_error_code(),
            Self::PathAck { source, .. } => source.transport_error_code(),
            Self::PathNewConnectionId { source, .. } => source.transport_error_code(),
            Self::PathRetireConnectionId { source, .. } => source.transport_error_code(),
            Self::ZeroLengthConnectionId
            | Self::NotNegotiated { .. }
            | Self::BelowInitialLimit { .. }
            | Self::PathLimitExceeded { .. }
            | Self::BlockedLimitExceeded { .. }
            | Self::BlockedSequenceExceeded { .. } => TransportErrorCode::PROTOCOL_VIOLATION,
            Self::PathAbandonUnanswered { .. } => TransportErrorCode::NO_ERROR,
        }
    }

    fn frame_type(&self) -> Option<VarInt> {
        match self {
            Self::ParameterValue { .. }
            | Self::ShortNonce
            | Self::ZeroLengthConnectionId
            | Self::PathAbandonUnanswered { .. } => None,
            Self::ReadFrameFields { source } => Some(source.frame_type()),
            Self::PathAck { ecn_counts, .. } => {
                Some(VarInt::from_u32(if *ecn_counts { 0x3f } else { 0x3e }))
            }
            Self::PathNewConnectionId { .. } => Some(VarInt::from_u32(0x3e78)),
            Self::PathRetireConnectionId { .. } => Some(VarInt::from_u32(0x3e79)),
            Self::NotNegotiated { frame_type } | Self::PathLimitExceeded { frame_type, .. } => {
                Some(frame_type.get())
            }
            Self::BelowInitialLimit { .. } => Some(VarInt::from_u32(0x3e7a)),
            Self::BlockedLimitExceeded { .. } => Some(VarInt::from_u32(0x3e7b)),
            Self::BlockedSequenceExceeded { .. } => Some(VarInt::from_u32(0x3e7c)),
        }
    }

    fn reason_phrase(&self) -> Bytes {
        Bytes::from(self.to_string())
    }
}

impl<L> ConnectionErrorPart<L> for Part {
    type ConnectionError = ConnectionError;
}

impl<L> FrameFieldsErrorPart<L> for Part {
    fn fields_error(source: ReadFieldsError) -> ConnectionError {
        ConnectionError::ReadFrameFields { source }
    }
}

impl<L> TransportParameterValueErrorPart<Sum![ParameterError], L> for Part {
    fn value_error(id: VarInt, source: PartsError<Sum![ParameterError]>) -> ConnectionError {
        debug_assert_eq!(id, InitialMaxPathId::ID);
        ConnectionError::ParameterValue {
            source: source.0.extract(),
        }
    }
}
