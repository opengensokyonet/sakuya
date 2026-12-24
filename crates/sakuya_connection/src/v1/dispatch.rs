//! How version 1 dispatches the frames it reads, and which frames a packet
//! may carry.
//!
//! Version 1 is the part of the frame set that RFC 9000 defines; the
//! connection's [`Part`] reads its frames as the wire format's part does.
//! Before a run is dispatched, [`permitted`] checks its kind against the
//! packet type and this endpoint's role, from the kind alone; checks that
//! need state are made where the frame is handled.
//!
//! A frame of version 1 goes to the component it concerns:
//!
//! | Frame | Component |
//! | --- | --- |
//! | PADDING, PING | none: they only make a packet ack-eliciting or not |
//! | PATH_CHALLENGE | the link path the packet arrived on: it keeps the data, to answer with a PATH_RESPONSE ([`path_response`](super::path_response)) |
//! | PATH_RESPONSE | the link path that sent the PATH_CHALLENGE it echoes, whichever link path it arrives on ([`path_validation`](super::path_validation)): the address of its logical link is validated; a response that matches none is ignored |
//! | CRYPTO | [`CryptoReceiver`], at the level of the packet; a server that had all of an Initial frame's data asks the policy of the link path it arrived on whether to send its unacknowledged Initial CRYPTO data again at once (RFC 9002 §6.2.3) |
//! | NEW_TOKEN | the data only this side has ([`Side::on_new_token`](super::Side::on_new_token)): a client hands the token over |
//! | HANDSHAKE_DONE | publish [`HandshakeConfirmed`](super::component_events::HandshakeConfirmed) once, then request the end of the handshake node |
//! | CONNECTION_CLOSE | the [`CloseReasonRecord`](super::close::CloseReasonRecord), with the peer's close; every link path drains |
//! | NEW_CONNECTION_ID | the destination connection ID strategy of the logical path ([`PathDestinationConnectionIds`](super::connection_ids::PathDestinationConnectionIds)) |
//! | RETIRE_CONNECTION_ID | the local connection ID strategy of the logical path, with the Destination Connection ID of the packet, its arrival and the current probe timeout |
//! | ACK | the send journals of its space, the recovery layers of the logical path's link paths, and the parts the summaries of the packets settled go back to ([`ack`](super::ack)) |
//! | STREAM, RESET_STREAM, STOP_SENDING, MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS, DATA_BLOCKED, STREAM_DATA_BLOCKED, STREAMS_BLOCKED | the [`StreamSet`](super::streams::StreamSet) of the established layer, with the handle of the send strategy's intake the connection node keeps; a STREAM frame with the level of its packet |
//!
//! A frame of streams or flow control that arrives without an established
//! layer is ignored while the connection closes, and does not arrive
//! otherwise ([`ConnectionError::NoEstablishedLayer`]).

use bytes::{Buf, Bytes};
use kasen_handshake::crypto_stream::CryptoLevel;

use crate::protocol::StreamResetsOf;
use nitori_bytes::SplitTo;
use sakuya_stream_v1::connection::{
    ApplicationImmediateClose, ImmediateClose, TransportImmediateClose,
};
use sakuya_var_int::VarInt;

use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        FrameRun, FrameType, FrameTypeValue,
        codec::ReadFieldsError,
        connection_close::{CloseErrorCode, ConnectionCloseFrame},
        crypto::CryptoFrame,
        set::{FrameKind, FrameSetPart, FrameTypeValues},
    },
    role::Role,
};
use snafu::{ResultExt, Snafu, ensure};

use super::{
    Part,
    crypto::{CryptoReceiveBuffer, CryptoReceiver},
    error::{self, ConnectionError, V1ConnectionErrorOf},
};
use crate::dispatch::FrameFieldsErrorPart;

/// Version 1 reads its frames as the wire format's version 1 part.
impl FrameSetPart for Part {
    type Run<D> = FrameRun<D>;
    type Kind = FrameType;
    type TypeValue = FrameTypeValue;
    type FieldsError = ReadFieldsError;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues =
        <sakuya_wire_v1::Part as FrameSetPart>::FRAME_TYPE_VALUES;

    fn type_value_of(value: VarInt) -> Option<FrameTypeValue> {
        <sakuya_wire_v1::Part as FrameSetPart>::type_value_of(value)
    }

    fn kind_of(type_value: FrameTypeValue) -> FrameType {
        <sakuya_wire_v1::Part as FrameSetPart>::kind_of(type_value)
    }

    fn run_kind<D>(run: &FrameRun<D>) -> FrameType {
        <sakuya_wire_v1::Part as FrameSetPart>::run_kind(run)
    }

    fn read_run<S: Buf + SplitTo>(
        source: &mut S,
        type_value: FrameTypeValue,
    ) -> Result<FrameRun<S>, ReadFieldsError> {
        <sakuya_wire_v1::Part as FrameSetPart>::read_run(source, type_value)
    }
}

/// Whether a frame of `kind` may be in a packet protected at `level` that
/// an endpoint of `role` received.
///
/// The kind answers both for the part that defines it ([`FrameKind`]), so
/// the check knows no extension.
///
/// # Errors
///
/// The rule the frame breaks; either is a PROTOCOL_VIOLATION.
pub fn permitted<K: FrameKind>(
    kind: K,
    level: EncryptionLevel,
    role: Role,
) -> Result<(), FrameNotPermittedError> {
    ensure!(kind.can_appear_in(level), NotAtLevelSnafu { level });
    ensure!(kind.receivable_by(role), NotForRoleSnafu { role });
    Ok(())
}

/// A frame that a packet cannot carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum FrameNotPermittedError {
    /// The frame cannot appear in a packet of this level (RFC 9000 §12.4,
    /// Table 3).
    #[snafu(display("frame not permitted in a {level:?} packet"))]
    NotAtLevel {
        /// The level of the packet.
        level: EncryptionLevel,
    },
    /// An endpoint of this role does not receive the frame: a server
    /// receives no NEW_TOKEN and no HANDSHAKE_DONE (RFC 9000 §19.7,
    /// §19.20).
    #[snafu(display("frame not received by a {role:?}"))]
    NotForRole {
        /// The role of the endpoint.
        role: Role,
    },
}

impl<L: StreamResetsOf> FrameFieldsErrorPart<L> for Part {
    fn fields_error(error: ReadFieldsError) -> V1ConnectionErrorOf<L> {
        ConnectionError::ReadFrameFields { source: error }
    }
}

/// The Frame Type value of a frame of version 1, with its kind.
fn frame_type_value(type_value: VarInt) -> FrameTypeValue {
    // invariant: a frame of version 1 has a Frame Type value RFC 9000
    // defines
    FrameTypeValue::of(type_value).expect("a frame of version 1 has a type of version 1")
}

/// The CRYPTO stream of `level`; a 0-RTT packet carries no CRYPTO frames
/// (RFC 9000 §12.4, Table 3).
pub(super) fn crypto_level<R>(level: EncryptionLevel) -> Result<CryptoLevel, ConnectionError<R>> {
    match level {
        EncryptionLevel::Initial => Ok(CryptoLevel::Initial),
        EncryptionLevel::Handshake => Ok(CryptoLevel::Handshake),
        EncryptionLevel::OneRtt => Ok(CryptoLevel::OneRtt),
        EncryptionLevel::ZeroRtt => Err(ConnectionError::FrameNotPermitted {
            frame_type: VarInt::from_u32(error::CRYPTO_FRAME_TYPE),
            source: FrameNotPermittedError::NotAtLevel { level },
        }),
    }
}

#[doc(hidden)]
pub mod core_driver;
#[doc(hidden)]
pub mod frames_driver;
#[doc(hidden)]
pub mod path_driver;

fn receive_crypto_bytes<B: CryptoReceiveBuffer, R>(
    receiver: &mut CryptoReceiver<B>,
    role: Role,
    level: EncryptionLevel,
    frame: CryptoFrame<&[u8]>,
) -> Result<bool, ConnectionError<R>> {
    let level = crypto_level(level)?;
    let offset = frame.offset().into_inner();
    // A client can repeat Initial CRYPTO when the server's reply was lost.
    let duplicate = role == Role::Server
        && level == CryptoLevel::Initial
        && receiver.already_received(level, offset, frame.data().len());
    receiver
        .receive_frame(level, offset, frame.into_data())
        .context(error::CryptoSnafu)?;
    Ok(duplicate)
}

/// The peer's close as the frame carries it; a Frame Type field of 0 is no
/// frame type.
pub(super) fn immediate_close(frame: ConnectionCloseFrame<&[u8]>) -> ImmediateClose {
    match frame.error_code() {
        CloseErrorCode::Transport { code, frame_type } => TransportImmediateClose {
            code: code.into_inner(),
            frame_type: Some(frame_type.into_inner()).filter(|value| value.get() != 0),
            reason_phrase: Bytes::copy_from_slice(frame.into_reason_phrase()),
        }
        .into(),
        CloseErrorCode::Application { code } => ApplicationImmediateClose {
            code: code.into_inner(),
            reason_phrase: Bytes::copy_from_slice(frame.into_reason_phrase()),
        }
        .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_is_not_permitted_in_zero_rtt() {
        assert_eq!(
            permitted(FrameType::Crypto, EncryptionLevel::ZeroRtt, Role::Server),
            Err(FrameNotPermittedError::NotAtLevel {
                level: EncryptionLevel::ZeroRtt
            })
        );
        assert_eq!(
            permitted(FrameType::Crypto, EncryptionLevel::Initial, Role::Server),
            Ok(())
        );
    }

    #[test]
    fn a_server_receives_no_handshake_done() {
        assert_eq!(
            permitted(
                FrameType::HandshakeDone,
                EncryptionLevel::OneRtt,
                Role::Server
            ),
            Err(FrameNotPermittedError::NotForRole { role: Role::Server })
        );
        assert_eq!(
            permitted(
                FrameType::HandshakeDone,
                EncryptionLevel::OneRtt,
                Role::Client
            ),
            Ok(())
        );
    }

    #[test]
    fn handshake_done_is_only_in_one_rtt_packets() {
        assert!(
            permitted(
                FrameType::HandshakeDone,
                EncryptionLevel::Handshake,
                Role::Client
            )
            .is_err()
        );
    }
}
