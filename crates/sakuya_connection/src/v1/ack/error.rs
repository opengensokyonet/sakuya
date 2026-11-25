use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_wire_v1::{packet_number::PacketNumber, transport_error::TransportErrorCode};
use snafu::Snafu;

use super::super::key_update::AckWithOldKeysError;

/// An ACK frame that cannot be accepted.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(super)))]
pub enum AckError {
    /// The frame acknowledges a packet its space has not sent yet
    /// (RFC 9000 §13.1).
    #[snafu(display(
        "an ACK frame of the {space:?} space acknowledges packet {largest}, \
         and the next packet sent there is {next}"
    ))]
    UnsentPacketAcknowledged {
        /// The packet number space of the frame.
        space: PacketNumberSpaceKind,
        /// The frame's Largest Acknowledged.
        largest: PacketNumber,
        /// The packet number the next packet sent in the space gets.
        next: PacketNumber,
        /// Whether the ACK frame carries ECN counts.
        ecn_counts: bool,
    },
    /// After the server rejected this client's 0-RTT, the frame
    /// acknowledges a 0-RTT packet (RFC 9001 §4.6.2).
    #[snafu(display(
        "an ACK frame acknowledges packet {acknowledged}, a 0-RTT packet, \
         and the server rejected 0-RTT"
    ))]
    RejectedZeroRttPacketAcknowledged {
        /// The smallest acknowledged number below the first packet sent
        /// after the rejection.
        acknowledged: PacketNumber,
        /// Whether the ACK frame carries ECN counts.
        ecn_counts: bool,
    },
    /// The frame acknowledges a packet sealed with newer keys than the
    /// ones protecting the packet that carried the frame (RFC 9001 §6.2).
    #[snafu(display("key update rule broken"))]
    AckWithOldKeys {
        /// The broken rule.
        source: AckWithOldKeysError,
    },
}

impl AckError {
    /// The QUIC transport error code for this violation.
    pub const fn transport_error_code(&self) -> TransportErrorCode {
        match self {
            Self::UnsentPacketAcknowledged { .. }
            | Self::RejectedZeroRttPacketAcknowledged { .. } => {
                TransportErrorCode::PROTOCOL_VIOLATION
            }
            Self::AckWithOldKeys { source } => source.transport_error_code(),
        }
    }
}
