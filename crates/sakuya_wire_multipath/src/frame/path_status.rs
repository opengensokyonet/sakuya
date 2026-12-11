//! PATH_STATUS_BACKUP and PATH_STATUS_AVAILABLE frames ([RFC 10069 §4.3]).
//!
//! [RFC 10069 §4.3]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.3

use bytes::BytesMut;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::frame::Head;
use sakuya_wire_v1::frame::write::{DelimitedFrame, FrameProperties, InFlightClass};

use super::{FrameType, type_value};
use crate::path_id::PathId;

/// Longest encoding: 2-byte Frame Type + 8-byte Path ID + 8-byte Sequence Number.
const ENCODED_MAX: usize = 2 + 8 + 8;

/// Shared encoding helper for `PATH_STATUS_BACKUP` and `PATH_STATUS_AVAILABLE`.
fn status_head(
    type_value: VarInt,
    path_id: VarIntField<PathId>,
    path_status_sequence_number: VarIntField<VarInt>,
) -> Head<ENCODED_MAX> {
    // invariant: `ENCODED_MAX` covers the 2-byte type and two 8-byte VarInts.
    Head::new(type_value)
        .and_then(|head| head.field(path_id))
        .and_then(|head| head.field(path_status_sequence_number))
        .expect("the head holds the fields")
}

/// A PATH_STATUS_BACKUP frame ([RFC 10069 §4.3]), type `0x3e76`.
///
/// Informs the peer about the sender's preference not to use `path_id` for
/// sending.
///
/// [RFC 10069 §4.3]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.3
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathStatusBackupFrame {
    path_id: VarIntField<PathId>,
    path_status_sequence_number: VarIntField<VarInt>,
}

impl PathStatusBackupFrame {
    /// Constructs a PATH_STATUS_BACKUP frame.
    pub const fn new(
        path_id: VarIntField<PathId>,
        path_status_sequence_number: VarIntField<VarInt>,
    ) -> Self {
        Self {
            path_id,
            path_status_sequence_number,
        }
    }

    /// The path identifier this status update applies to.
    pub const fn path_id(&self) -> VarIntField<PathId> {
        self.path_id
    }

    /// The per-path sequence number of this status update.
    pub const fn path_status_sequence_number(&self) -> VarIntField<VarInt> {
        self.path_status_sequence_number
    }

    /// The kind of the frame, [`FrameType::PathStatusBackup`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::PathStatusBackup
    }

    /// The Frame Type value, `0x3e76`.
    pub const fn type_value(&self) -> VarInt {
        VarInt::from_u32(type_value::PATH_STATUS_BACKUP)
    }

    /// The number of bytes [`codec::write_path_status_backup_frame`] writes.
    pub fn encoded_len(&self) -> usize {
        self.head().len()
    }

    fn head(&self) -> Head<ENCODED_MAX> {
        status_head(
            self.type_value(),
            self.path_id,
            self.path_status_sequence_number,
        )
    }
}

impl FrameProperties for PathStatusBackupFrame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for PathStatusBackupFrame {
    fn encoded_len(&self) -> usize {
        PathStatusBackupFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_path_status_backup_frame(buffer, self);
    }
}

/// A PATH_STATUS_AVAILABLE frame ([RFC 10069 §4.3]), type `0x3e77`.
///
/// Informs the peer that `path_id` is available for sending.
///
/// [RFC 10069 §4.3]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.3
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathStatusAvailableFrame {
    path_id: VarIntField<PathId>,
    path_status_sequence_number: VarIntField<VarInt>,
}

impl PathStatusAvailableFrame {
    /// Constructs a PATH_STATUS_AVAILABLE frame.
    pub const fn new(
        path_id: VarIntField<PathId>,
        path_status_sequence_number: VarIntField<VarInt>,
    ) -> Self {
        Self {
            path_id,
            path_status_sequence_number,
        }
    }

    /// The path identifier this status update applies to.
    pub const fn path_id(&self) -> VarIntField<PathId> {
        self.path_id
    }

    /// The per-path sequence number of this status update.
    pub const fn path_status_sequence_number(&self) -> VarIntField<VarInt> {
        self.path_status_sequence_number
    }

    /// The kind of the frame, [`FrameType::PathStatusAvailable`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::PathStatusAvailable
    }

    /// The Frame Type value, `0x3e77`.
    pub const fn type_value(&self) -> VarInt {
        VarInt::from_u32(type_value::PATH_STATUS_AVAILABLE)
    }

    /// The number of bytes [`codec::write_path_status_available_frame`] writes.
    pub fn encoded_len(&self) -> usize {
        self.head().len()
    }

    fn head(&self) -> Head<ENCODED_MAX> {
        status_head(
            self.type_value(),
            self.path_id,
            self.path_status_sequence_number,
        )
    }
}

impl FrameProperties for PathStatusAvailableFrame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for PathStatusAvailableFrame {
    fn encoded_len(&self) -> usize {
        PathStatusAvailableFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_path_status_available_frame(buffer, self);
    }
}

pub mod codec {
    //! Reading and writing PATH_STATUS_BACKUP and PATH_STATUS_AVAILABLE frames.

    use super::{PathStatusAvailableFrame, PathStatusBackupFrame};
    use crate::frame::{path_id_is_incomplete, path_id_transport_error_code, type_value};
    use crate::path_id::{PathId, PathIdError};
    use bytes::{Buf, BufMut};
    use nitori_io::error::IncompleteError;
    use sakuya_var_int::codec::{ReadVarIntFieldError, read_var_int_field};
    use sakuya_var_int::{VarInt, VarIntField};
    use sakuya_wire_v1::frame::read_field;
    use sakuya_wire_v1::frame::set::FrameFieldsError;
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use snafu::{ResultExt, Snafu};

    /// Which path-status frame type failed to decode.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum PathStatusFrameKind {
        /// `PATH_STATUS_BACKUP` (`0x3e76`).
        Backup,
        /// `PATH_STATUS_AVAILABLE` (`0x3e77`).
        Available,
    }

    impl PathStatusFrameKind {
        const fn type_value(self) -> VarInt {
            VarInt::from_u32(match self {
                Self::Backup => type_value::PATH_STATUS_BACKUP,
                Self::Available => type_value::PATH_STATUS_AVAILABLE,
            })
        }
    }

    fn read_status_fields(
        src: &mut impl Buf,
        kind: PathStatusFrameKind,
    ) -> Result<(VarIntField<PathId>, VarIntField<VarInt>), ReadPathStatusFrameError> {
        let path_id = read_var_int_field::<PathId>(src)
            .context(read_path_status_error::PathIdSnafu { kind })?;
        let seq = read_field(src)
            .context(read_path_status_error::PathStatusSequenceNumberSnafu { kind })?;
        Ok((path_id, seq))
    }

    /// Reads the fields that follow the Frame Type of a PATH_STATUS_BACKUP frame.
    pub(crate) fn read_path_status_backup_frame(
        src: &mut impl Buf,
    ) -> Result<PathStatusBackupFrame, ReadPathStatusFrameError> {
        let (path_id, seq) = read_status_fields(src, PathStatusFrameKind::Backup)?;
        Ok(PathStatusBackupFrame::new(path_id, seq))
    }

    /// Reads the fields that follow the Frame Type of a PATH_STATUS_AVAILABLE frame.
    pub(crate) fn read_path_status_available_frame(
        src: &mut impl Buf,
    ) -> Result<PathStatusAvailableFrame, ReadPathStatusFrameError> {
        let (path_id, seq) = read_status_fields(src, PathStatusFrameKind::Available)?;
        Ok(PathStatusAvailableFrame::new(path_id, seq))
    }

    /// Failures of reading a PATH_STATUS_BACKUP or PATH_STATUS_AVAILABLE frame.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_path_status_error), visibility(pub(crate)))]
    pub enum ReadPathStatusFrameError {
        /// The Path Identifier field could not be read or exceeded `2^32 - 1`.
        #[snafu(display("PATH_STATUS Path Identifier read failed"))]
        PathId {
            /// Which status frame kind was being read.
            kind: PathStatusFrameKind,
            /// The failure of reading or validating the Path Identifier.
            source: ReadVarIntFieldError<PathIdError>,
        },
        /// The Path Status Sequence Number field could not be read.
        #[snafu(display("PATH_STATUS Path Status Sequence Number read failed"))]
        PathStatusSequenceNumber {
            /// Which status frame kind was being read.
            kind: PathStatusFrameKind,
            /// The failure of reading the field.
            source: IncompleteError,
        },
    }

    impl FrameFieldsError for ReadPathStatusFrameError {
        fn frame_type(&self) -> VarInt {
            match *self {
                Self::PathId { kind, .. } | Self::PathStatusSequenceNumber { kind, .. } => {
                    kind.type_value()
                }
            }
        }

        fn is_incomplete(&self) -> bool {
            match self {
                Self::PathId { source, .. } => path_id_is_incomplete(source),
                Self::PathStatusSequenceNumber { .. } => true,
            }
        }

        fn transport_error_code(&self) -> TransportErrorCode {
            match self {
                Self::PathId { source, .. } => path_id_transport_error_code(source),
                Self::PathStatusSequenceNumber { .. } => TransportErrorCode::FRAME_ENCODING_ERROR,
            }
        }
    }

    /// Writes `frame`.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_path_status_backup_frame(dst: &mut impl BufMut, frame: PathStatusBackupFrame) {
        dst.put_slice(frame.head().as_slice());
    }

    /// Writes `frame`.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_path_status_available_frame(
        dst: &mut impl BufMut,
        frame: PathStatusAvailableFrame,
    ) {
        dst.put_slice(frame.head().as_slice());
    }
}
