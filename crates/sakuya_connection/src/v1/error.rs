//! The error QUIC version 1 finds in a connection.
use crate::protocol::OnResetStreamErrorOf;
use bytes::Bytes;
use nitori_hetero::sum::Sum0;
use sakuya_stream_v1::receive::violation::OnResetStreamError;
use sakuya_stream_v1::receive::violation::ResetStreamViolation;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::parameters::ParameterSpace;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        FrameTypeValue,
        codec::ReadFieldsError,
        set::{FrameFieldsError, codec::ReadFrameError},
    },
    transport_error::TransportErrorCode,
    transport_parameters::{TransportParameterSpace, codec::ReadTransportParametersError},
};
use snafu::Snafu;

use crate::connection_id::{
    local::RetiredByPeerViolationError, violation::NewConnectionIdViolationError,
};

use super::{
    ack::AckError,
    aead_usage::AeadLimitReachedError,
    close::TransportClose,
    crypto::{CryptoFrameError, CryptoLevelMoveError, send::CryptoDataEndError},
    dispatch::FrameNotPermittedError,
    key_update::ConsecutiveKeyUpdatesError,
    parameters::{LoweredLimit, PeerTransportParametersError, ZeroRttLimit},
    streams::StreamSetFrameError,
};

/// The error of version 1 in a connection of the list of parts `L`, whose
/// failures of RESET_STREAM frames are those of how `L` resets streams.
pub type V1ConnectionErrorOf<L> = ConnectionError<OnResetStreamErrorOf<L>>;

/// An error of version 1 in a connection: one variant for each type of
/// error it comes from, which gives the transport error code; a failure
/// without a type of its own has its fields here.
///
/// `R` is the failure of a RESET_STREAM frame, which the reset kind of the
/// composition gives ([`V1ConnectionErrorOf`]); by default that of
/// RFC 9000.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum ConnectionError<R = OnResetStreamError> {
    /// A packet carries no frames (RFC 9000 §12.4).
    #[snafu(display("a packet at the {level:?} level has no frames"))]
    EmptyPacket {
        /// The level of the packet.
        level: EncryptionLevel,
    },
    /// A packet has a reserved bit of its first byte set once both layers
    /// of protection are removed (RFC 9000 §17.2, §17.3.1).
    #[snafu(display("a packet at the {level:?} level has reserved bits set"))]
    ReservedBitsSet {
        /// The level of the packet.
        level: EncryptionLevel,
    },
    /// No link path of the connection can send after one stopped sending
    /// (RFC 9000 §14.2).
    #[snafu(display("no link path can send"))]
    NoViablePath,
    /// The handshake completed without the 1-RTT keys for sending.
    #[snafu(display("the handshake completed without 1-RTT send keys"))]
    OneRttSendKeysMissing,
    /// The Frame Type of a frame could not be read, is not the shortest
    /// encoding of its value, or is a value no part of the connection
    /// claims (RFC 9000 §12.4).
    #[snafu(display("frame read failed"))]
    ReadFrame {
        /// The failure.
        source: ReadFrameError<Sum0>,
    },
    /// The fields of a frame of version 1 could not be read.
    #[snafu(display("frame fields read failed"))]
    ReadFrameFields {
        /// The failure.
        source: ReadFieldsError,
    },
    /// A frame is in a packet type it cannot appear in, or reached an
    /// endpoint whose role does not receive it.
    #[snafu(display("frame not permitted"))]
    FrameNotPermitted {
        /// The Frame Type value of the frame.
        frame_type: VarInt,
        /// The broken rule.
        source: FrameNotPermittedError,
    },
    /// A CRYPTO frame broke a rule of receiving CRYPTO data.
    #[snafu(display("CRYPTO frame rejected"))]
    Crypto {
        /// The broken rule.
        source: CryptoFrameError,
    },
    /// The handshake could not move the CRYPTO data it reads to
    /// another level.
    #[snafu(display("CRYPTO input level not moved"))]
    CryptoLevelMove {
        /// The broken rule.
        source: CryptoLevelMoveError,
    },
    /// The handshake wrote CRYPTO data past the largest offset.
    #[snafu(display("CRYPTO output beyond the largest offset"))]
    CryptoDataEnd {
        /// The failure.
        source: CryptoDataEndError,
    },
    /// The peer's transport parameters could not be read (RFC 9000 §7.4,
    /// §18.2): the encoding ends within a parameter, a parameter appears
    /// twice, a client sent one only a server may send, or the value of a
    /// parameter of version 1 breaks a rule of its type. The value of a
    /// parameter of another part is that part's error.
    #[snafu(display("transport parameters read failed"))]
    ReadTransportParameters {
        /// The failure.
        source: ReadTransportParametersError,
    },
    /// The peer's transport parameters failed the checks of version 1 on
    /// the connection IDs (RFC 9000 §7.3, §18.2).
    #[snafu(display("peer transport parameters rejected"))]
    PeerTransportParameters {
        /// The failed check.
        source: PeerTransportParametersError,
    },
    /// A server accepted this client's 0-RTT and set a limit 0-RTT relies on
    /// lower than the value the ticket remembers (RFC 9000 §7.4.1, MUST
    /// NOT): the client may have sent within the remembered one. The
    /// connection closes with PROTOCOL_VIOLATION, as RFC 9221 §3 has a
    /// client do for `max_datagram_frame_size`.
    #[snafu(display(
        "0-RTT accepted with {:?} lowered from {} to {}",
        lowered.limit,
        lowered.remembered,
        lowered.sent
    ))]
    ZeroRttLimitLowered {
        /// The limit, and its two values.
        lowered: LoweredLimit<ZeroRttLimit>,
    },
    /// The connection reached a limit on the use of its AEAD (RFC 9001
    /// §6.6): it closes at once and processes no more packets.
    #[snafu(display("AEAD limit reached"))]
    AeadLimitReached {
        /// The limit reached.
        source: AeadLimitReachedError,
    },
    /// The peer broke a rule of 1-RTT key updates (RFC 9001 §6.2).
    #[snafu(display("key update rule broken"))]
    KeyUpdate {
        /// The broken rule.
        source: ConsecutiveKeyUpdatesError,
    },
    /// An ACK frame could not be accepted.
    #[snafu(display("invalid acknowledgement"))]
    Ack {
        /// Why the frame was rejected.
        source: AckError,
    },
    /// A NEW_CONNECTION_ID frame broke a rule the destination connection ID
    /// strategy checks.
    #[snafu(display("NEW_CONNECTION_ID frame rejected"))]
    NewConnectionId {
        /// The broken rule.
        source: NewConnectionIdViolationError,
    },
    /// A RETIRE_CONNECTION_ID frame broke a rule the local connection ID
    /// strategy checks.
    #[snafu(display("RETIRE_CONNECTION_ID frame rejected"))]
    RetireConnectionId {
        /// The broken rule.
        source: RetiredByPeerViolationError,
    },
    /// A frame of streams or flow control broke a rule the stream set
    /// checks.
    #[snafu(display("{:?} frame rejected by the streams", frame_type.kind()))]
    StreamSet {
        /// The broken rule.
        source: StreamSetFrameError<R>,
        /// The type of the frame.
        frame_type: FrameTypeValue,
    },
    /// A frame of streams or flow control arrived while the connection has
    /// no established layer and is not closing; the connection closes with
    /// INTERNAL_ERROR. It does not happen: a server builds the layer once it
    /// has written its ServerHello, a client before it can open 1-RTT
    /// packets, and no 0-RTT packet is taken.
    #[snafu(display("{:?} frame without an established layer", frame_type.kind()))]
    NoEstablishedLayer {
        /// The type of the frame.
        frame_type: FrameTypeValue,
    },
}

/// The Frame Type field holds the type of the frame that failed when it is
/// known, and is 0 otherwise. The reason phrase is what this layer shows, without its sources: a
/// description of the violation, for the peer, with nothing internal to
/// this endpoint.
impl<R: ResetStreamViolation> TransportClose for ConnectionError<R> {
    fn code(&self) -> TransportErrorCode {
        match self {
            Self::EmptyPacket { .. }
            | Self::ReservedBitsSet { .. }
            | Self::ZeroRttLimitLowered { .. } => TransportErrorCode::PROTOCOL_VIOLATION,
            Self::NoViablePath => TransportErrorCode::NO_VIABLE_PATH,
            Self::OneRttSendKeysMissing | Self::NoEstablishedLayer { .. } => {
                TransportErrorCode::INTERNAL_ERROR
            }
            Self::StreamSet { source, .. } => source.transport_error_code(),
            Self::ReadFrame { source } => source.transport_error_code(),
            Self::ReadFrameFields { source } => source.transport_error_code(),
            Self::FrameNotPermitted { .. } => TransportErrorCode::PROTOCOL_VIOLATION,
            Self::AeadLimitReached { source } => source.transport_error_code(),
            Self::KeyUpdate { source } => source.transport_error_code(),
            Self::Ack { source } => source.transport_error_code(),
            Self::NewConnectionId { source } => source.transport_error_code(),
            Self::RetireConnectionId { source } => source.transport_error_code(),
            Self::CryptoLevelMove { source } => source.transport_error_code(),
            Self::CryptoDataEnd { source } => source.transport_error_code(),
            Self::ReadTransportParameters { .. } => TransportParameterSpace::ERROR_CODE,
            Self::PeerTransportParameters { source } => source.transport_error_code(),
            Self::Crypto { source } => source.transport_error_code(),
        }
    }

    fn frame_type(&self) -> Option<VarInt> {
        match self {
            Self::ReadFrame { source } => source.frame_type(),
            Self::ReadFrameFields { source } => Some(source.frame_type()),
            Self::FrameNotPermitted { frame_type, .. } => Some(*frame_type),
            Self::Crypto { .. } => Some(VarInt::from_u32(CRYPTO_FRAME_TYPE)),
            Self::StreamSet { frame_type, .. } | Self::NoEstablishedLayer { frame_type } => {
                Some(frame_type.get())
            }
            Self::NewConnectionId { .. } => Some(VarInt::from_u32(NEW_CONNECTION_ID_FRAME_TYPE)),
            Self::RetireConnectionId { .. } => {
                Some(VarInt::from_u32(RETIRE_CONNECTION_ID_FRAME_TYPE))
            }
            Self::Ack { source } => match source {
                AckError::UnsentPacketAcknowledged { ecn_counts, .. }
                | AckError::RejectedZeroRttPacketAcknowledged { ecn_counts, .. } => {
                    Some(VarInt::from_u32(if *ecn_counts {
                        ACK_ECN_FRAME_TYPE
                    } else {
                        ACK_FRAME_TYPE
                    }))
                }
                AckError::AckWithOldKeys { .. } => None,
            },
            Self::EmptyPacket { .. }
            | Self::ReservedBitsSet { .. }
            | Self::NoViablePath
            | Self::OneRttSendKeysMissing
            | Self::AeadLimitReached { .. }
            | Self::KeyUpdate { .. }
            | Self::CryptoLevelMove { .. }
            | Self::CryptoDataEnd { .. }
            | Self::ReadTransportParameters { .. }
            | Self::PeerTransportParameters { .. }
            | Self::ZeroRttLimitLowered { .. } => None,
        }
    }

    fn reason_phrase(&self) -> Bytes {
        // The wire reason is standalone, without the diagnostic source chain.
        match self {
            Self::Ack { source } => Bytes::from(source.to_string()),
            _ => Bytes::from(self.to_string()),
        }
    }
}

/// The Frame Type of CRYPTO (RFC 9000 §19.6).
pub(super) const CRYPTO_FRAME_TYPE: u32 = 0x06;

/// The Frame Type of NEW_CONNECTION_ID (RFC 9000 §19.15).
const NEW_CONNECTION_ID_FRAME_TYPE: u32 = 0x18;

/// The Frame Type of RETIRE_CONNECTION_ID (RFC 9000 §19.16).
const RETIRE_CONNECTION_ID_FRAME_TYPE: u32 = 0x19;

/// The Frame Type of ACK without ECN counts (RFC 9000 §19.3).
const ACK_FRAME_TYPE: u32 = 0x02;

/// The Frame Type of ACK with ECN counts (RFC 9000 §19.3).
const ACK_ECN_FRAME_TYPE: u32 = 0x03;

#[cfg(test)]
mod tests {
    use nitori_crypto::AeadAlgorithm;
    use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
    use sakuya_stream_v1::{
        connection_receive_flow::ConnectionReceiveFlowController,
        receive::violation::OnStreamFrameError,
    };

    use sakuya_wire_v1::packet_number::PacketNumber;

    use super::{
        super::key_update::{AckWithOldKeysSnafu, ConsecutiveKeyUpdatesSnafu},
        *,
    };

    #[test]
    fn the_reason_phrase_describes_the_violation() {
        let error: ConnectionError = ConnectionError::EmptyPacket {
            level: EncryptionLevel::Handshake,
        };
        assert_eq!(
            error.immediate_close().reason_phrase,
            Bytes::from_static(b"a packet at the Handshake level has no frames")
        );
    }

    #[test]
    fn an_ack_of_a_packet_not_sent_is_a_protocol_violation_of_its_frame_type() {
        let error = |ecn_counts| -> ConnectionError {
            ConnectionError::Ack {
                source: AckError::UnsentPacketAcknowledged {
                    space: PacketNumberSpaceKind::Handshake,
                    largest: PacketNumber::new(7).unwrap(),
                    next: PacketNumber::new(5).unwrap(),
                    ecn_counts,
                },
            }
        };
        let ack = error(false);
        assert_eq!(ack.to_string(), "invalid acknowledgement");
        assert!(core::error::Error::source(&ack).unwrap().is::<AckError>());
        assert_eq!(error(false).code(), TransportErrorCode::PROTOCOL_VIOLATION);
        assert_eq!(error(false).frame_type(), Some(VarInt::from_u32(0x02)));
        assert_eq!(error(true).frame_type(), Some(VarInt::from_u32(0x03)));
    }

    #[test]
    fn an_ack_of_a_rejected_zero_rtt_packet_is_a_protocol_violation_of_its_frame_type() {
        let error = |ecn_counts| -> ConnectionError {
            ConnectionError::Ack {
                source: AckError::RejectedZeroRttPacketAcknowledged {
                    acknowledged: PacketNumber::new(2).unwrap(),
                    ecn_counts,
                },
            }
        };
        assert_eq!(error(false).code(), TransportErrorCode::PROTOCOL_VIOLATION);
        assert_eq!(error(false).frame_type(), Some(VarInt::from_u32(0x02)));
        assert_eq!(error(true).code(), TransportErrorCode::PROTOCOL_VIOLATION);
        assert_eq!(error(true).frame_type(), Some(VarInt::from_u32(0x03)));
    }

    #[test]
    fn a_rejected_frame_of_streams_closes_with_its_code_and_its_type() {
        let mut flow = ConnectionReceiveFlowController::new(VarInt::from_u32(12));
        flow.record_usage(VarInt::from_u32(10)).unwrap();
        let error: ConnectionError = ConnectionError::StreamSet {
            source: StreamSetFrameError::Stream {
                source: OnStreamFrameError::ConnectionLimitExceeded {
                    source: flow.record_usage(VarInt::from_u32(6)).unwrap_err(),
                },
            },
            frame_type: FrameTypeValue::of(VarInt::from_u32(0x0e)).unwrap(),
        };
        assert_eq!(error.code(), TransportErrorCode::FLOW_CONTROL_ERROR);
        assert_eq!(error.frame_type(), Some(VarInt::from_u32(0x0e)));
        let error: ConnectionError = ConnectionError::NoEstablishedLayer {
            frame_type: FrameTypeValue::of(VarInt::from_u32(0x10)).unwrap(),
        };
        assert_eq!(error.code(), TransportErrorCode::INTERNAL_ERROR);
        assert_eq!(error.frame_type(), Some(VarInt::from_u32(0x10)));
    }

    #[test]
    fn a_rejected_retirement_is_a_protocol_violation_of_its_frame_type() {
        let error: ConnectionError = ConnectionError::RetireConnectionId {
            source: RetiredByPeerViolationError::NotIssued { sequence: 5 },
        };
        assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
        assert_eq!(error.frame_type(), Some(VarInt::from_u32(0x19)));
    }

    #[test]
    fn the_aead_limit_closes_with_aead_limit_reached() {
        let error: ConnectionError = ConnectionError::AeadLimitReached {
            source: AeadLimitReachedError::IntegrityLimitExceeded {
                aead: AeadAlgorithm::Aes128Gcm,
            },
        };
        assert_eq!(error.code(), TransportErrorCode::AEAD_LIMIT_REACHED);
        assert_eq!(error.frame_type(), None);
        let error: ConnectionError = ConnectionError::AeadLimitReached {
            source: AeadLimitReachedError::ConfidentialityLimitReached,
        };
        assert_eq!(error.code(), TransportErrorCode::AEAD_LIMIT_REACHED);
    }

    #[test]
    fn a_broken_key_update_rule_closes_with_key_update_error() {
        let error: ConnectionError = ConnectionError::KeyUpdate {
            source: ConsecutiveKeyUpdatesSnafu {
                trigger: PacketNumber::new(4).unwrap(),
                number: PacketNumber::new(9).unwrap(),
            }
            .build(),
        };
        assert_eq!(error.code(), TransportErrorCode::KEY_UPDATE_ERROR);
        assert_eq!(error.frame_type(), None);
        assert_eq!(
            error.immediate_close().reason_phrase,
            Bytes::from_static(b"key update rule broken")
        );
    }

    #[test]
    fn an_ack_with_old_keys_closes_with_key_update_error() {
        let error: ConnectionError = ConnectionError::Ack {
            source: AckError::AckWithOldKeys {
                source: AckWithOldKeysSnafu {
                    largest: PacketNumber::new(9).unwrap(),
                    lowest_newer: PacketNumber::new(4).unwrap(),
                }
                .build(),
            },
        };
        assert_eq!(error.code(), TransportErrorCode::KEY_UPDATE_ERROR);
        assert_eq!(error.frame_type(), None);
        let report = snafu::Report::from_error(&error).to_string();
        assert_eq!(
            report.matches("key update rule broken").count(),
            1,
            "{report}"
        );
        assert_eq!(
            error.immediate_close().reason_phrase,
            Bytes::from_static(b"key update rule broken")
        );
    }
}
