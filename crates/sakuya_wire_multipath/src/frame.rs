//! Multipath frames ([RFC 10069 §4]): types `0x3e..=0x3f` and `0x3e75..=0x3e7c`.
//!
//! All multipath frames are permitted only in 1-RTT packets ([RFC 10069 §4]).
//! Each frame preserves the variable-length integer field widths of its wire
//! encoding. Any Path Identifier or Maximum Path Identifier field above
//! `2^32 - 1` reports [`TransportErrorCode::PROTOCOL_VIOLATION`]; truncated
//! fields or broken frame invariants report
//! [`TransportErrorCode::FRAME_ENCODING_ERROR`].
//!
//! [RFC 10069 §4]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4

use sakuya_var_int::VarInt;
use sakuya_var_int::codec::ReadVarIntFieldError;
use sakuya_wire_v1::encryption_level::EncryptionLevel;
use sakuya_wire_v1::frame::set::FrameKind;
use sakuya_wire_v1::frame::write::{ack_eliciting, counts_in_flight};
use sakuya_wire_v1::role::Role;
use sakuya_wire_v1::transport_error::TransportErrorCode;

use crate::path_id::PathIdError;

pub mod path_abandon;
pub mod path_ack;
pub mod path_connection_id;
pub mod path_limits;
pub mod path_status;

#[cfg(test)]
mod tests;

use path_abandon::PathAbandonFrame;
use path_ack::PathAckFrame;
use path_connection_id::{PathNewConnectionIdFrame, PathRetireConnectionIdFrame};
use path_limits::{MaxPathIdFrame, PathCidsBlockedFrame, PathsBlockedFrame};
use path_status::{PathStatusAvailableFrame, PathStatusBackupFrame};

/// Wire Frame Type values claimed by the multipath extension.
pub(crate) mod type_value {
    pub(crate) const PATH_ACK: u32 = 0x3e;
    pub(crate) const PATH_ACK_ECN: u32 = 0x3f;
    pub(crate) const PATH_ABANDON: u32 = 0x3e75;
    pub(crate) const PATH_STATUS_BACKUP: u32 = 0x3e76;
    pub(crate) const PATH_STATUS_AVAILABLE: u32 = 0x3e77;
    pub(crate) const PATH_NEW_CONNECTION_ID: u32 = 0x3e78;
    pub(crate) const PATH_RETIRE_CONNECTION_ID: u32 = 0x3e79;
    pub(crate) const MAX_PATH_ID: u32 = 0x3e7a;
    pub(crate) const PATHS_BLOCKED: u32 = 0x3e7b;
    pub(crate) const PATH_CIDS_BLOCKED: u32 = 0x3e7c;
}

pub(crate) fn path_id_is_incomplete(error: &ReadVarIntFieldError<PathIdError>) -> bool {
    matches!(error, ReadVarIntFieldError::VarInt { .. })
}

pub(crate) fn path_id_transport_error_code(
    error: &ReadVarIntFieldError<PathIdError>,
) -> TransportErrorCode {
    match error {
        ReadVarIntFieldError::VarInt { .. } => TransportErrorCode::FRAME_ENCODING_ERROR,
        ReadVarIntFieldError::Value { .. } => TransportErrorCode::PROTOCOL_VIOLATION,
    }
}

/// The kinds of frames defined by the multipath extension ([RFC 10069 §4]).
///
/// [RFC 10069 §4]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameType {
    /// `PATH_ACK` (`0x3e` without ECN counts, `0x3f` with ECN counts).
    PathAck,
    /// `PATH_ABANDON` (`0x3e75`).
    PathAbandon,
    /// `PATH_STATUS_BACKUP` (`0x3e76`).
    PathStatusBackup,
    /// `PATH_STATUS_AVAILABLE` (`0x3e77`).
    PathStatusAvailable,
    /// `PATH_NEW_CONNECTION_ID` (`0x3e78`).
    PathNewConnectionId,
    /// `PATH_RETIRE_CONNECTION_ID` (`0x3e79`).
    PathRetireConnectionId,
    /// `MAX_PATH_ID` (`0x3e7a`).
    MaxPathId,
    /// `PATHS_BLOCKED` (`0x3e7b`).
    PathsBlocked,
    /// `PATH_CIDS_BLOCKED` (`0x3e7c`).
    PathCidsBlocked,
}

impl FrameKind for FrameType {
    /// All multipath frames are permitted only in 1-RTT packets ([RFC 10069 §4]).
    ///
    /// [RFC 10069 §4]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4
    fn can_appear_in(self, level: EncryptionLevel) -> bool {
        matches!(level, EncryptionLevel::OneRtt)
    }

    fn is_ack_eliciting(self) -> bool {
        match self {
            Self::PathAck => ack_eliciting::<PathAckFrame>(),
            Self::PathAbandon => ack_eliciting::<PathAbandonFrame>(),
            Self::PathStatusBackup => ack_eliciting::<PathStatusBackupFrame>(),
            Self::PathStatusAvailable => ack_eliciting::<PathStatusAvailableFrame>(),
            Self::PathNewConnectionId => ack_eliciting::<PathNewConnectionIdFrame>(),
            Self::PathRetireConnectionId => ack_eliciting::<PathRetireConnectionIdFrame>(),
            Self::MaxPathId => ack_eliciting::<MaxPathIdFrame>(),
            Self::PathsBlocked => ack_eliciting::<PathsBlockedFrame>(),
            Self::PathCidsBlocked => ack_eliciting::<PathCidsBlockedFrame>(),
        }
    }

    fn counts_in_flight(self) -> bool {
        match self {
            Self::PathAck => counts_in_flight::<PathAckFrame>(),
            Self::PathAbandon => counts_in_flight::<PathAbandonFrame>(),
            Self::PathStatusBackup => counts_in_flight::<PathStatusBackupFrame>(),
            Self::PathStatusAvailable => counts_in_flight::<PathStatusAvailableFrame>(),
            Self::PathNewConnectionId => counts_in_flight::<PathNewConnectionIdFrame>(),
            Self::PathRetireConnectionId => counts_in_flight::<PathRetireConnectionIdFrame>(),
            Self::MaxPathId => counts_in_flight::<MaxPathIdFrame>(),
            Self::PathsBlocked => counts_in_flight::<PathsBlockedFrame>(),
            Self::PathCidsBlocked => counts_in_flight::<PathCidsBlockedFrame>(),
        }
    }

    /// `PATH_NEW_CONNECTION_ID` inherits probing status from
    /// `NEW_CONNECTION_ID` ([RFC 10069 §4.4], [RFC 9000 §9.5]); all other
    /// multipath frames are non-probing.
    ///
    /// [RFC 10069 §4.4]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.4
    /// [RFC 9000 §9.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-9.5
    fn is_probing(self) -> bool {
        matches!(self, Self::PathNewConnectionId)
    }

    fn receivable_by(self, _role: Role) -> bool {
        true
    }
}

/// A Frame Type value claimed by the multipath extension (`0x3e..=0x3f` or
/// `0x3e75..=0x3e7c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameTypeValue(VarInt);

impl FrameTypeValue {
    /// Returns `Some(Self)` when `value` is a Frame Type value claimed by this
    /// crate.
    pub const fn of(value: VarInt) -> Option<Self> {
        let raw = value.get();
        if raw == type_value::PATH_ACK as u64
            || raw == type_value::PATH_ACK_ECN as u64
            || (raw >= type_value::PATH_ABANDON as u64
                && raw <= type_value::PATH_CIDS_BLOCKED as u64)
        {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The underlying variable-length integer Frame Type value.
    pub const fn get(self) -> VarInt {
        self.0
    }

    /// The [`FrameType`] announced by this Frame Type value.
    pub const fn kind(self) -> FrameType {
        match self.0.get() as u32 {
            type_value::PATH_ACK | type_value::PATH_ACK_ECN => FrameType::PathAck,
            type_value::PATH_ABANDON => FrameType::PathAbandon,
            type_value::PATH_STATUS_BACKUP => FrameType::PathStatusBackup,
            type_value::PATH_STATUS_AVAILABLE => FrameType::PathStatusAvailable,
            type_value::PATH_NEW_CONNECTION_ID => FrameType::PathNewConnectionId,
            type_value::PATH_RETIRE_CONNECTION_ID => FrameType::PathRetireConnectionId,
            type_value::MAX_PATH_ID => FrameType::MaxPathId,
            type_value::PATHS_BLOCKED => FrameType::PathsBlocked,
            type_value::PATH_CIDS_BLOCKED => FrameType::PathCidsBlocked,
            _ => unreachable!(),
        }
    }
}

impl From<FrameTypeValue> for VarInt {
    fn from(value: FrameTypeValue) -> Self {
        value.0
    }
}

/// Any frame defined by the multipath extension ([RFC 10069 §4]).
///
/// [RFC 10069 §4]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Frame {
    /// `PATH_ACK` (`0x3e` / `0x3f`).
    PathAck(PathAckFrame),
    /// `PATH_ABANDON` (`0x3e75`).
    PathAbandon(PathAbandonFrame),
    /// `PATH_STATUS_BACKUP` (`0x3e76`).
    PathStatusBackup(PathStatusBackupFrame),
    /// `PATH_STATUS_AVAILABLE` (`0x3e77`).
    PathStatusAvailable(PathStatusAvailableFrame),
    /// `PATH_NEW_CONNECTION_ID` (`0x3e78`).
    PathNewConnectionId(PathNewConnectionIdFrame),
    /// `PATH_RETIRE_CONNECTION_ID` (`0x3e79`).
    PathRetireConnectionId(PathRetireConnectionIdFrame),
    /// `MAX_PATH_ID` (`0x3e7a`).
    MaxPathId(MaxPathIdFrame),
    /// `PATHS_BLOCKED` (`0x3e7b`).
    PathsBlocked(PathsBlockedFrame),
    /// `PATH_CIDS_BLOCKED` (`0x3e7c`).
    PathCidsBlocked(PathCidsBlockedFrame),
}

impl Frame {
    /// The kind of this frame.
    pub const fn frame_type(&self) -> FrameType {
        match self {
            Self::PathAck(frame) => frame.frame_type(),
            Self::PathAbandon(frame) => frame.frame_type(),
            Self::PathStatusBackup(frame) => frame.frame_type(),
            Self::PathStatusAvailable(frame) => frame.frame_type(),
            Self::PathNewConnectionId(frame) => frame.frame_type(),
            Self::PathRetireConnectionId(frame) => frame.frame_type(),
            Self::MaxPathId(frame) => frame.frame_type(),
            Self::PathsBlocked(frame) => frame.frame_type(),
            Self::PathCidsBlocked(frame) => frame.frame_type(),
        }
    }

    /// The wire Frame Type value of this frame.
    pub const fn type_value(&self) -> VarInt {
        match self {
            Self::PathAck(frame) => frame.type_value(),
            Self::PathAbandon(frame) => frame.type_value(),
            Self::PathStatusBackup(frame) => frame.type_value(),
            Self::PathStatusAvailable(frame) => frame.type_value(),
            Self::PathNewConnectionId(frame) => frame.type_value(),
            Self::PathRetireConnectionId(frame) => frame.type_value(),
            Self::MaxPathId(frame) => frame.type_value(),
            Self::PathsBlocked(frame) => frame.type_value(),
            Self::PathCidsBlocked(frame) => frame.type_value(),
        }
    }

    /// The encoded length in bytes.
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::PathAck(frame) => frame.encoded_len(),
            Self::PathAbandon(frame) => frame.encoded_len(),
            Self::PathStatusBackup(frame) => frame.encoded_len(),
            Self::PathStatusAvailable(frame) => frame.encoded_len(),
            Self::PathNewConnectionId(frame) => frame.encoded_len(),
            Self::PathRetireConnectionId(frame) => frame.encoded_len(),
            Self::MaxPathId(frame) => frame.encoded_len(),
            Self::PathsBlocked(frame) => frame.encoded_len(),
            Self::PathCidsBlocked(frame) => frame.encoded_len(),
        }
    }
}

macro_rules! impl_from_frame {
    ($($variant:ident($ty:ty)),* $(,)?) => {$(
        impl From<$ty> for Frame {
            fn from(frame: $ty) -> Self {
                Self::$variant(frame)
            }
        }
    )*};
}

impl_from_frame! {
    PathAck(PathAckFrame),
    PathAbandon(PathAbandonFrame),
    PathStatusBackup(PathStatusBackupFrame),
    PathStatusAvailable(PathStatusAvailableFrame),
    PathNewConnectionId(PathNewConnectionIdFrame),
    PathRetireConnectionId(PathRetireConnectionIdFrame),
    MaxPathId(MaxPathIdFrame),
    PathsBlocked(PathsBlockedFrame),
    PathCidsBlocked(PathCidsBlockedFrame),
}

pub mod codec {
    //! Reading and writing multipath frames.

    use super::{
        Frame, FrameType, FrameTypeValue,
        path_abandon::codec::{
            ReadPathAbandonFrameError, read_path_abandon_frame, write_path_abandon_frame,
        },
        path_ack::codec::{
            ReadPathAckFrameEcnError, ReadPathAckFrameError, read_path_ack_ecn_frame,
            read_path_ack_frame, write_path_ack_frame,
        },
        path_connection_id::codec::{
            ReadPathNewConnectionIdFrameError, ReadPathRetireConnectionIdFrameError,
            read_path_new_connection_id_frame, read_path_retire_connection_id_frame,
            write_path_new_connection_id_frame, write_path_retire_connection_id_frame,
        },
        path_limits::codec::{
            ReadMaxPathIdFrameError, ReadPathCidsBlockedFrameError, ReadPathsBlockedFrameError,
            read_max_path_id_frame, read_path_cids_blocked_frame, read_paths_blocked_frame,
            write_max_path_id_frame, write_path_cids_blocked_frame, write_paths_blocked_frame,
        },
        path_status::codec::{
            ReadPathStatusFrameError, read_path_status_available_frame,
            read_path_status_backup_frame, write_path_status_available_frame,
            write_path_status_backup_frame,
        },
        type_value,
    };
    use bytes::{Buf, BufMut};
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::frame::set::FrameFieldsError;
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use snafu::{ResultExt, Snafu};

    /// Reads the fields of a multipath frame following its `frame_type`.
    ///
    /// # Errors
    ///
    /// Returns the variant of [`ReadFieldsError`] corresponding to the frame
    /// type being read.
    pub fn read_fields(
        src: &mut impl Buf,
        frame_type: FrameTypeValue,
    ) -> Result<Frame, ReadFieldsError> {
        use read_fields_error::*;
        let value = frame_type.get().get() as u32;
        Ok(match frame_type.kind() {
            FrameType::PathAck if value == type_value::PATH_ACK_ECN => {
                Frame::PathAck(read_path_ack_ecn_frame(src).context(PathAckEcnSnafu)?)
            }
            FrameType::PathAck => Frame::PathAck(read_path_ack_frame(src).context(PathAckSnafu)?),
            FrameType::PathAbandon => {
                Frame::PathAbandon(read_path_abandon_frame(src).context(PathAbandonSnafu)?)
            }
            FrameType::PathStatusBackup => Frame::PathStatusBackup(
                read_path_status_backup_frame(src).context(PathStatusBackupSnafu)?,
            ),
            FrameType::PathStatusAvailable => Frame::PathStatusAvailable(
                read_path_status_available_frame(src).context(PathStatusAvailableSnafu)?,
            ),
            FrameType::PathNewConnectionId => Frame::PathNewConnectionId(
                read_path_new_connection_id_frame(src).context(PathNewConnectionIdSnafu)?,
            ),
            FrameType::PathRetireConnectionId => Frame::PathRetireConnectionId(
                read_path_retire_connection_id_frame(src).context(PathRetireConnectionIdSnafu)?,
            ),
            FrameType::MaxPathId => {
                Frame::MaxPathId(read_max_path_id_frame(src).context(MaxPathIdSnafu)?)
            }
            FrameType::PathsBlocked => {
                Frame::PathsBlocked(read_paths_blocked_frame(src).context(PathsBlockedSnafu)?)
            }
            FrameType::PathCidsBlocked => Frame::PathCidsBlocked(
                read_path_cids_blocked_frame(src).context(PathCidsBlockedSnafu)?,
            ),
        })
    }

    /// Writes any multipath `frame` to `dst`.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_frame(dst: &mut impl BufMut, frame: Frame) {
        match frame {
            Frame::PathAck(frame) => write_path_ack_frame(dst, frame),
            Frame::PathAbandon(frame) => write_path_abandon_frame(dst, frame),
            Frame::PathStatusBackup(frame) => write_path_status_backup_frame(dst, frame),
            Frame::PathStatusAvailable(frame) => write_path_status_available_frame(dst, frame),
            Frame::PathNewConnectionId(frame) => write_path_new_connection_id_frame(dst, frame),
            Frame::PathRetireConnectionId(frame) => {
                write_path_retire_connection_id_frame(dst, frame);
            }
            Frame::MaxPathId(frame) => write_max_path_id_frame(dst, frame),
            Frame::PathsBlocked(frame) => write_paths_blocked_frame(dst, frame),
            Frame::PathCidsBlocked(frame) => write_path_cids_blocked_frame(dst, frame),
        }
    }

    /// Failures of reading the fields of a multipath frame after its Frame Type.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_fields_error), visibility(pub(crate)))]
    pub enum ReadFieldsError {
        /// A PATH_ACK frame of type `0x3e`, without ECN counts, could not be
        /// read.
        #[snafu(display("PATH_ACK frame read failed"))]
        PathAck {
            /// The failure.
            source: ReadPathAckFrameError,
        },
        /// A PATH_ACK frame of type `0x3f`, with ECN counts, could not be
        /// read.
        #[snafu(display("PATH_ACK frame with ECN counts read failed"))]
        PathAckEcn {
            /// The failure.
            source: ReadPathAckFrameEcnError,
        },
        /// A PATH_ABANDON frame could not be read.
        #[snafu(display("PATH_ABANDON frame read failed"))]
        PathAbandon {
            /// The failure.
            source: ReadPathAbandonFrameError,
        },
        /// A PATH_STATUS_BACKUP frame could not be read.
        #[snafu(display("PATH_STATUS_BACKUP frame read failed"))]
        PathStatusBackup {
            /// The failure.
            source: ReadPathStatusFrameError,
        },
        /// A PATH_STATUS_AVAILABLE frame could not be read.
        #[snafu(display("PATH_STATUS_AVAILABLE frame read failed"))]
        PathStatusAvailable {
            /// The failure.
            source: ReadPathStatusFrameError,
        },
        /// A PATH_NEW_CONNECTION_ID frame could not be read.
        #[snafu(display("PATH_NEW_CONNECTION_ID frame read failed"))]
        PathNewConnectionId {
            /// The failure.
            source: ReadPathNewConnectionIdFrameError,
        },
        /// A PATH_RETIRE_CONNECTION_ID frame could not be read.
        #[snafu(display("PATH_RETIRE_CONNECTION_ID frame read failed"))]
        PathRetireConnectionId {
            /// The failure.
            source: ReadPathRetireConnectionIdFrameError,
        },
        /// A MAX_PATH_ID frame could not be read.
        #[snafu(display("MAX_PATH_ID frame read failed"))]
        MaxPathId {
            /// The failure.
            source: ReadMaxPathIdFrameError,
        },
        /// A PATHS_BLOCKED frame could not be read.
        #[snafu(display("PATHS_BLOCKED frame read failed"))]
        PathsBlocked {
            /// The failure.
            source: ReadPathsBlockedFrameError,
        },
        /// A PATH_CIDS_BLOCKED frame could not be read.
        #[snafu(display("PATH_CIDS_BLOCKED frame read failed"))]
        PathCidsBlocked {
            /// The failure.
            source: ReadPathCidsBlockedFrameError,
        },
    }

    impl ReadFieldsError {
        fn inner(&self) -> &dyn FrameFieldsError {
            match self {
                Self::PathAck { source } => source,
                Self::PathAckEcn { source } => source,
                Self::PathAbandon { source } => source,
                Self::PathStatusBackup { source } | Self::PathStatusAvailable { source } => source,
                Self::PathNewConnectionId { source } => source,
                Self::PathRetireConnectionId { source } => source,
                Self::MaxPathId { source } => source,
                Self::PathsBlocked { source } => source,
                Self::PathCidsBlocked { source } => source,
            }
        }
    }

    impl FrameFieldsError for ReadFieldsError {
        fn frame_type(&self) -> VarInt {
            self.inner().frame_type()
        }

        fn is_incomplete(&self) -> bool {
            self.inner().is_incomplete()
        }

        fn transport_error_code(&self) -> TransportErrorCode {
            self.inner().transport_error_code()
        }
    }
}
