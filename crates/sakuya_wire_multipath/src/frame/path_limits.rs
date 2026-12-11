//! MAX_PATH_ID, PATHS_BLOCKED, and PATH_CIDS_BLOCKED frames
//! ([RFC 10069 §4.6], [§4.7]).
//!
//! [RFC 10069 §4.6]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.6
//! [§4.7]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.7

use bytes::BytesMut;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::frame::Head;
use sakuya_wire_v1::frame::write::{DelimitedFrame, FrameProperties, InFlightClass};

use super::{FrameType, type_value};
use crate::path_id::PathId;

/// Longest encoding of `MAX_PATH_ID` / `PATHS_BLOCKED`:
/// 2-byte type + 8-byte Maximum Path Identifier.
const MAX_OR_BLOCKED_ENCODED_MAX: usize = 2 + 8;

/// Longest encoding of `PATH_CIDS_BLOCKED`:
/// 2-byte type + 8-byte Path ID + 8-byte Next Sequence Number.
const CIDS_BLOCKED_ENCODED_MAX: usize = 2 + 8 + 8;

/// A MAX_PATH_ID frame ([RFC 10069 §4.6]), type `0x3e7a`.
///
/// Informs the peer of the maximum path identifier it is permitted to use.
///
/// [RFC 10069 §4.6]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.6
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MaxPathIdFrame {
    maximum_path_id: VarIntField<PathId>,
}

impl MaxPathIdFrame {
    /// Constructs a MAX_PATH_ID frame with `maximum_path_id`.
    pub const fn new(maximum_path_id: VarIntField<PathId>) -> Self {
        Self { maximum_path_id }
    }

    /// The maximum path identifier the sender is willing to accept.
    pub const fn maximum_path_id(&self) -> VarIntField<PathId> {
        self.maximum_path_id
    }

    /// The kind of the frame, [`FrameType::MaxPathId`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::MaxPathId
    }

    /// The Frame Type value, `0x3e7a`.
    pub const fn type_value(&self) -> VarInt {
        VarInt::from_u32(type_value::MAX_PATH_ID)
    }

    /// The number of bytes [`codec::write_max_path_id_frame`] writes.
    pub fn encoded_len(&self) -> usize {
        self.head().len()
    }

    fn head(&self) -> Head<MAX_OR_BLOCKED_ENCODED_MAX> {
        // invariant: `MAX_OR_BLOCKED_ENCODED_MAX` holds the 2-byte type and 8-byte VarInt.
        Head::new(self.type_value())
            .and_then(|head| head.field(self.maximum_path_id))
            .expect("the head holds the fields")
    }
}

impl FrameProperties for MaxPathIdFrame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for MaxPathIdFrame {
    fn encoded_len(&self) -> usize {
        MaxPathIdFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_max_path_id_frame(buffer, self);
    }
}

/// A PATHS_BLOCKED frame ([RFC 10069 §4.7]), type `0x3e7b`.
///
/// Informs the peer that the sender could not open a path due to the
/// maximum path identifier limit.
///
/// [RFC 10069 §4.7]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.7
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathsBlockedFrame {
    maximum_path_id: VarIntField<PathId>,
}

impl PathsBlockedFrame {
    /// Constructs a PATHS_BLOCKED frame with `maximum_path_id`.
    pub const fn new(maximum_path_id: VarIntField<PathId>) -> Self {
        Self { maximum_path_id }
    }

    /// The maximum path identifier allowed at the time the frame was sent.
    pub const fn maximum_path_id(&self) -> VarIntField<PathId> {
        self.maximum_path_id
    }

    /// The kind of the frame, [`FrameType::PathsBlocked`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::PathsBlocked
    }

    /// The Frame Type value, `0x3e7b`.
    pub const fn type_value(&self) -> VarInt {
        VarInt::from_u32(type_value::PATHS_BLOCKED)
    }

    /// The number of bytes [`codec::write_paths_blocked_frame`] writes.
    pub fn encoded_len(&self) -> usize {
        self.head().len()
    }

    fn head(&self) -> Head<MAX_OR_BLOCKED_ENCODED_MAX> {
        // invariant: `MAX_OR_BLOCKED_ENCODED_MAX` holds the 2-byte type and 8-byte VarInt.
        Head::new(self.type_value())
            .and_then(|head| head.field(self.maximum_path_id))
            .expect("the head holds the fields")
    }
}

impl FrameProperties for PathsBlockedFrame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for PathsBlockedFrame {
    fn encoded_len(&self) -> usize {
        PathsBlockedFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_paths_blocked_frame(buffer, self);
    }
}

/// A PATH_CIDS_BLOCKED frame ([RFC 10069 §4.7]), type `0x3e7c`.
///
/// Informs the peer that no unused connection IDs are available for `path_id`.
///
/// [RFC 10069 §4.7]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.7
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathCidsBlockedFrame {
    path_id: VarIntField<PathId>,
    next_sequence_number: VarIntField<VarInt>,
}

impl PathCidsBlockedFrame {
    /// Constructs a PATH_CIDS_BLOCKED frame.
    pub const fn new(
        path_id: VarIntField<PathId>,
        next_sequence_number: VarIntField<VarInt>,
    ) -> Self {
        Self {
            path_id,
            next_sequence_number,
        }
    }

    /// The identifier of the path lacking unused connection IDs.
    pub const fn path_id(&self) -> VarIntField<PathId> {
        self.path_id
    }

    /// The next sequence number expected to be issued for `path_id`.
    pub const fn next_sequence_number(&self) -> VarIntField<VarInt> {
        self.next_sequence_number
    }

    /// The kind of the frame, [`FrameType::PathCidsBlocked`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::PathCidsBlocked
    }

    /// The Frame Type value, `0x3e7c`.
    pub const fn type_value(&self) -> VarInt {
        VarInt::from_u32(type_value::PATH_CIDS_BLOCKED)
    }

    /// The number of bytes [`codec::write_path_cids_blocked_frame`] writes.
    pub fn encoded_len(&self) -> usize {
        self.head().len()
    }

    fn head(&self) -> Head<CIDS_BLOCKED_ENCODED_MAX> {
        // invariant: `CIDS_BLOCKED_ENCODED_MAX` holds the 2-byte type and two 8-byte VarInts.
        Head::new(self.type_value())
            .and_then(|head| head.field(self.path_id))
            .and_then(|head| head.field(self.next_sequence_number))
            .expect("the head holds the fields")
    }
}

impl FrameProperties for PathCidsBlockedFrame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for PathCidsBlockedFrame {
    fn encoded_len(&self) -> usize {
        PathCidsBlockedFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_path_cids_blocked_frame(buffer, self);
    }
}

pub mod codec {
    //! Reading and writing MAX_PATH_ID, PATHS_BLOCKED, and PATH_CIDS_BLOCKED
    //! frames.

    use super::{MaxPathIdFrame, PathCidsBlockedFrame, PathsBlockedFrame};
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

    /// Reads the fields that follow the Frame Type of a MAX_PATH_ID frame.
    pub(crate) fn read_max_path_id_frame(
        src: &mut impl Buf,
    ) -> Result<MaxPathIdFrame, ReadMaxPathIdFrameError> {
        let maximum_path_id = read_var_int_field::<PathId>(src)
            .context(read_max_path_id_error::MaximumPathIdSnafu)?;
        Ok(MaxPathIdFrame::new(maximum_path_id))
    }

    /// Failures of reading a MAX_PATH_ID frame.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_max_path_id_error), visibility(pub(crate)))]
    pub enum ReadMaxPathIdFrameError {
        /// The Maximum Path Identifier field could not be read or exceeded
        /// `2^32 - 1`.
        #[snafu(display("MAX_PATH_ID Maximum Path Identifier read failed"))]
        MaximumPathId {
            /// The failure of reading or validating the field.
            source: ReadVarIntFieldError<PathIdError>,
        },
    }

    impl FrameFieldsError for ReadMaxPathIdFrameError {
        fn frame_type(&self) -> VarInt {
            VarInt::from_u32(type_value::MAX_PATH_ID)
        }

        fn is_incomplete(&self) -> bool {
            match self {
                Self::MaximumPathId { source } => path_id_is_incomplete(source),
            }
        }

        fn transport_error_code(&self) -> TransportErrorCode {
            match self {
                Self::MaximumPathId { source } => path_id_transport_error_code(source),
            }
        }
    }

    /// Reads the fields that follow the Frame Type of a PATHS_BLOCKED frame.
    pub(crate) fn read_paths_blocked_frame(
        src: &mut impl Buf,
    ) -> Result<PathsBlockedFrame, ReadPathsBlockedFrameError> {
        let maximum_path_id = read_var_int_field::<PathId>(src)
            .context(read_paths_blocked_error::MaximumPathIdSnafu)?;
        Ok(PathsBlockedFrame::new(maximum_path_id))
    }

    /// Failures of reading a PATHS_BLOCKED frame.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_paths_blocked_error), visibility(pub(crate)))]
    pub enum ReadPathsBlockedFrameError {
        /// The Maximum Path Identifier field could not be read or exceeded
        /// `2^32 - 1`.
        #[snafu(display("PATHS_BLOCKED Maximum Path Identifier read failed"))]
        MaximumPathId {
            /// The failure of reading or validating the field.
            source: ReadVarIntFieldError<PathIdError>,
        },
    }

    impl FrameFieldsError for ReadPathsBlockedFrameError {
        fn frame_type(&self) -> VarInt {
            VarInt::from_u32(type_value::PATHS_BLOCKED)
        }

        fn is_incomplete(&self) -> bool {
            match self {
                Self::MaximumPathId { source } => path_id_is_incomplete(source),
            }
        }

        fn transport_error_code(&self) -> TransportErrorCode {
            match self {
                Self::MaximumPathId { source } => path_id_transport_error_code(source),
            }
        }
    }

    /// Reads the fields that follow the Frame Type of a PATH_CIDS_BLOCKED
    /// frame.
    pub(crate) fn read_path_cids_blocked_frame(
        src: &mut impl Buf,
    ) -> Result<PathCidsBlockedFrame, ReadPathCidsBlockedFrameError> {
        let path_id =
            read_var_int_field::<PathId>(src).context(read_path_cids_blocked_error::PathIdSnafu)?;
        let next_sequence_number =
            read_field(src).context(read_path_cids_blocked_error::NextSequenceNumberSnafu)?;
        Ok(PathCidsBlockedFrame::new(path_id, next_sequence_number))
    }

    /// Failures of reading a PATH_CIDS_BLOCKED frame.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_path_cids_blocked_error), visibility(pub(crate)))]
    pub enum ReadPathCidsBlockedFrameError {
        /// The Path Identifier field could not be read or exceeded `2^32 - 1`.
        #[snafu(display("PATH_CIDS_BLOCKED Path Identifier read failed"))]
        PathId {
            /// The failure of reading or validating the Path Identifier.
            source: ReadVarIntFieldError<PathIdError>,
        },
        /// The Next Sequence Number field could not be read.
        #[snafu(display("PATH_CIDS_BLOCKED Next Sequence Number read failed"))]
        NextSequenceNumber {
            /// The failure of reading the field.
            source: IncompleteError,
        },
    }

    impl FrameFieldsError for ReadPathCidsBlockedFrameError {
        fn frame_type(&self) -> VarInt {
            VarInt::from_u32(type_value::PATH_CIDS_BLOCKED)
        }

        fn is_incomplete(&self) -> bool {
            match self {
                Self::PathId { source } => path_id_is_incomplete(source),
                Self::NextSequenceNumber { .. } => true,
            }
        }

        fn transport_error_code(&self) -> TransportErrorCode {
            match self {
                Self::PathId { source } => path_id_transport_error_code(source),
                Self::NextSequenceNumber { .. } => TransportErrorCode::FRAME_ENCODING_ERROR,
            }
        }
    }

    /// Writes `frame`.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_max_path_id_frame(dst: &mut impl BufMut, frame: MaxPathIdFrame) {
        dst.put_slice(frame.head().as_slice());
    }

    /// Writes `frame`.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_paths_blocked_frame(dst: &mut impl BufMut, frame: PathsBlockedFrame) {
        dst.put_slice(frame.head().as_slice());
    }

    /// Writes `frame`.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_path_cids_blocked_frame(dst: &mut impl BufMut, frame: PathCidsBlockedFrame) {
        dst.put_slice(frame.head().as_slice());
    }
}
