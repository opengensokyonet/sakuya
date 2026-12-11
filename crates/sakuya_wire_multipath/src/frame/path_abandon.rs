//! PATH_ABANDON frames ([RFC 10069 §4.2]).
//!
//! [RFC 10069 §4.2]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.2

use bytes::BytesMut;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::frame::Head;
use sakuya_wire_v1::frame::write::{DelimitedFrame, FrameProperties, InFlightClass};
use sakuya_wire_v1::transport_error::TransportErrorCode;

use super::{FrameType, type_value};
use crate::path_id::PathId;

/// A PATH_ABANDON frame ([RFC 10069 §4.2]), type `0x3e75`.
///
/// Informs the peer to abandon `path_id` with reason `error_code` (such as
/// `TransportErrorCode::NO_ERROR` or one of the constants in
/// [`crate::error`]).
///
/// [RFC 10069 §4.2]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathAbandonFrame {
    path_id: VarIntField<PathId>,
    error_code: VarIntField<TransportErrorCode>,
}

/// Longest encoding: 2-byte Frame Type (`0x3e75`) + 8-byte Path ID + 8-byte Error Code.
const ENCODED_MAX: usize = 2 + 8 + 8;

impl PathAbandonFrame {
    /// Constructs a PATH_ABANDON frame with `path_id` and `error_code`.
    pub const fn new(
        path_id: VarIntField<PathId>,
        error_code: VarIntField<TransportErrorCode>,
    ) -> Self {
        Self {
            path_id,
            error_code,
        }
    }

    /// The path identifier of the path to be abandoned.
    pub const fn path_id(&self) -> VarIntField<PathId> {
        self.path_id
    }

    /// The reason for abandoning the path.
    pub const fn error_code(&self) -> VarIntField<TransportErrorCode> {
        self.error_code
    }

    /// The kind of the frame, [`FrameType::PathAbandon`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::PathAbandon
    }

    /// The Frame Type value, `0x3e75`.
    pub const fn type_value(&self) -> VarInt {
        VarInt::from_u32(type_value::PATH_ABANDON)
    }

    /// The number of bytes [`codec::write_path_abandon_frame`] writes.
    pub fn encoded_len(&self) -> usize {
        self.head().len()
    }

    fn head(&self) -> Head<ENCODED_MAX> {
        // invariant: `ENCODED_MAX` covers the 2-byte type and two 8-byte VarInts.
        Head::new(self.type_value())
            .and_then(|head| head.field(self.path_id))
            .and_then(|head| head.field(self.error_code))
            .expect("the head holds the fields")
    }
}

impl FrameProperties for PathAbandonFrame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for PathAbandonFrame {
    fn encoded_len(&self) -> usize {
        PathAbandonFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_path_abandon_frame(buffer, self);
    }
}

pub mod codec {
    //! Reading and writing PATH_ABANDON frames.

    use super::PathAbandonFrame;
    use crate::frame::{path_id_is_incomplete, path_id_transport_error_code, type_value};
    use crate::path_id::{PathId, PathIdError};
    use bytes::{Buf, BufMut};
    use nitori_io::error::IncompleteError;
    use sakuya_var_int::VarInt;
    use sakuya_var_int::codec::{ReadVarIntFieldError, read_var_int_field};
    use sakuya_wire_v1::frame::read_field;
    use sakuya_wire_v1::frame::set::FrameFieldsError;
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use snafu::{ResultExt, Snafu};

    /// Reads the fields that follow the Frame Type of a PATH_ABANDON frame.
    pub(crate) fn read_path_abandon_frame(
        src: &mut impl Buf,
    ) -> Result<PathAbandonFrame, ReadPathAbandonFrameError> {
        let path_id =
            read_var_int_field::<PathId>(src).context(read_path_abandon_error::PathIdSnafu)?;
        let error_code = read_field(src).context(read_path_abandon_error::ErrorCodeSnafu)?;
        Ok(PathAbandonFrame::new(path_id, error_code))
    }

    /// Failures of reading a PATH_ABANDON frame.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_path_abandon_error), visibility(pub(crate)))]
    pub enum ReadPathAbandonFrameError {
        /// The Path Identifier field could not be read or exceeded `2^32 - 1`.
        #[snafu(display("PATH_ABANDON Path Identifier read failed"))]
        PathId {
            /// The failure of reading or validating the Path Identifier.
            source: ReadVarIntFieldError<PathIdError>,
        },
        /// The Error Code field could not be read.
        #[snafu(display("PATH_ABANDON Error Code read failed"))]
        ErrorCode {
            /// The failure of reading the field.
            source: IncompleteError,
        },
    }

    impl FrameFieldsError for ReadPathAbandonFrameError {
        fn frame_type(&self) -> VarInt {
            VarInt::from_u32(type_value::PATH_ABANDON)
        }

        fn is_incomplete(&self) -> bool {
            match self {
                Self::PathId { source } => path_id_is_incomplete(source),
                Self::ErrorCode { .. } => true,
            }
        }

        fn transport_error_code(&self) -> TransportErrorCode {
            match self {
                Self::PathId { source } => path_id_transport_error_code(source),
                Self::ErrorCode { .. } => TransportErrorCode::FRAME_ENCODING_ERROR,
            }
        }
    }

    /// Writes `frame`.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_path_abandon_frame(dst: &mut impl BufMut, frame: PathAbandonFrame) {
        dst.put_slice(frame.head().as_slice());
    }
}
