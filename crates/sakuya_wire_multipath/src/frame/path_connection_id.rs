//! PATH_NEW_CONNECTION_ID and PATH_RETIRE_CONNECTION_ID frames
//! ([RFC 10069 §4.4], [§4.5]).
//!
//! [RFC 10069 §4.4]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.4
//! [§4.5]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.5

use bytes::BytesMut;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken};
use sakuya_wire_v1::frame::Head;
use sakuya_wire_v1::frame::new_connection_id::RetirePriorToError;
use sakuya_wire_v1::frame::write::{DelimitedFrame, FrameProperties, InFlightClass};

use super::{FrameType, type_value};
use crate::path_id::PathId;

/// Longest encoding of `PATH_NEW_CONNECTION_ID`:
/// 2-byte type + 3 × 8-byte VarInt + 1-byte CID length + 20-byte CID + 16-byte token.
const NEW_CID_ENCODED_MAX: usize =
    2 + 8 + 8 + 8 + 1 + ConnectionId::MAX_LEN + StatelessResetToken::LEN;

/// Longest encoding of `PATH_RETIRE_CONNECTION_ID`:
/// 2-byte type + 8-byte Path ID + 8-byte Sequence Number.
const RETIRE_CID_ENCODED_MAX: usize = 2 + 8 + 8;

/// A PATH_NEW_CONNECTION_ID frame ([RFC 10069 §4.4]), type `0x3e78`.
///
/// Provides an alternative connection ID and Stateless Reset Token for
/// `path_id`. `retire_prior_to` must not exceed `sequence_number`.
///
/// [RFC 10069 §4.4]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.4
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathNewConnectionIdFrame {
    path_id: VarIntField<PathId>,
    sequence_number: VarIntField<VarInt>,
    retire_prior_to: VarIntField<VarInt>,
    connection_id: NonEmptyCid,
    stateless_reset_token: StatelessResetToken,
}

impl PathNewConnectionIdFrame {
    /// Constructs a PATH_NEW_CONNECTION_ID frame.
    ///
    /// # Errors
    ///
    /// [`RetirePriorToError`] if `retire_prior_to` exceeds `sequence_number`.
    pub fn new(
        path_id: VarIntField<PathId>,
        sequence_number: VarIntField<VarInt>,
        retire_prior_to: VarIntField<VarInt>,
        connection_id: NonEmptyCid,
        stateless_reset_token: StatelessResetToken,
    ) -> Result<Self, RetirePriorToError> {
        RetirePriorToError::check(sequence_number.get(), retire_prior_to.get())?;
        Ok(Self {
            path_id,
            sequence_number,
            retire_prior_to,
            connection_id,
            stateless_reset_token,
        })
    }

    /// The path identifier associated with this connection ID.
    pub const fn path_id(&self) -> VarIntField<PathId> {
        self.path_id
    }

    /// The per-path sequence number assigned to the connection ID.
    pub const fn sequence_number(&self) -> VarIntField<VarInt> {
        self.sequence_number
    }

    /// The per-path sequence number below which connection IDs are to be
    /// retired.
    pub const fn retire_prior_to(&self) -> VarIntField<VarInt> {
        self.retire_prior_to
    }

    /// The connection ID (1 to 20 bytes).
    pub const fn connection_id(&self) -> NonEmptyCid {
        self.connection_id
    }

    /// The Stateless Reset Token for this connection ID.
    pub const fn stateless_reset_token(&self) -> StatelessResetToken {
        self.stateless_reset_token
    }

    /// The kind of the frame, [`FrameType::PathNewConnectionId`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::PathNewConnectionId
    }

    /// The Frame Type value, `0x3e78`.
    pub const fn type_value(&self) -> VarInt {
        VarInt::from_u32(type_value::PATH_NEW_CONNECTION_ID)
    }

    /// The number of bytes [`codec::write_path_new_connection_id_frame`] writes.
    pub fn encoded_len(&self) -> usize {
        self.head().len()
    }

    fn head(&self) -> Head<NEW_CID_ENCODED_MAX> {
        let cid = self.connection_id.as_bytes();
        // invariant: `NEW_CID_ENCODED_MAX` holds the maximum lengths of all fields,
        // and `cid.len() <= 20` fits in `u8`.
        Head::new(self.type_value())
            .and_then(|head| head.field(self.path_id))
            .and_then(|head| head.field(self.sequence_number))
            .and_then(|head| head.field(self.retire_prior_to))
            .and_then(|head| head.bytes(&[cid.len() as u8]))
            .and_then(|head| head.bytes(cid))
            .and_then(|head| head.bytes(self.stateless_reset_token.as_bytes()))
            .expect("the head holds the fields")
    }
}

impl FrameProperties for PathNewConnectionIdFrame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for PathNewConnectionIdFrame {
    fn encoded_len(&self) -> usize {
        PathNewConnectionIdFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_path_new_connection_id_frame(buffer, self);
    }
}

/// A PATH_RETIRE_CONNECTION_ID frame ([RFC 10069 §4.5]), type `0x3e79`.
///
/// Retires a peer-issued connection ID for `path_id` by its per-path
/// `sequence_number`.
///
/// [RFC 10069 §4.5]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.5
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathRetireConnectionIdFrame {
    path_id: VarIntField<PathId>,
    sequence_number: VarIntField<VarInt>,
}

impl PathRetireConnectionIdFrame {
    /// Constructs a PATH_RETIRE_CONNECTION_ID frame.
    pub const fn new(path_id: VarIntField<PathId>, sequence_number: VarIntField<VarInt>) -> Self {
        Self {
            path_id,
            sequence_number,
        }
    }

    /// The path identifier associated with the connection ID to retire.
    pub const fn path_id(&self) -> VarIntField<PathId> {
        self.path_id
    }

    /// The per-path sequence number of the connection ID being retired.
    pub const fn sequence_number(&self) -> VarIntField<VarInt> {
        self.sequence_number
    }

    /// The kind of the frame, [`FrameType::PathRetireConnectionId`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::PathRetireConnectionId
    }

    /// The Frame Type value, `0x3e79`.
    pub const fn type_value(&self) -> VarInt {
        VarInt::from_u32(type_value::PATH_RETIRE_CONNECTION_ID)
    }

    /// The number of bytes [`codec::write_path_retire_connection_id_frame`] writes.
    pub fn encoded_len(&self) -> usize {
        self.head().len()
    }

    fn head(&self) -> Head<RETIRE_CID_ENCODED_MAX> {
        // invariant: `RETIRE_CID_ENCODED_MAX` holds the 2-byte type and two 8-byte VarInts.
        Head::new(self.type_value())
            .and_then(|head| head.field(self.path_id))
            .and_then(|head| head.field(self.sequence_number))
            .expect("the head holds the fields")
    }
}

impl FrameProperties for PathRetireConnectionIdFrame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for PathRetireConnectionIdFrame {
    fn encoded_len(&self) -> usize {
        PathRetireConnectionIdFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_path_retire_connection_id_frame(buffer, self);
    }
}

pub mod codec {
    //! Reading and writing PATH_NEW_CONNECTION_ID and
    //! PATH_RETIRE_CONNECTION_ID frames.

    use super::{PathNewConnectionIdFrame, PathRetireConnectionIdFrame};
    use crate::frame::{path_id_is_incomplete, path_id_transport_error_code, type_value};
    use crate::path_id::{PathId, PathIdError};
    use bytes::{Buf, BufMut};
    use nitori_io::error::IncompleteError;
    use sakuya_var_int::VarInt;
    use sakuya_var_int::codec::{ReadVarIntFieldError, read_var_int_field};
    use sakuya_wire::source::read_array;
    use sakuya_wire_v1::connection_id::codec::{ReadConnectionIdError, read_connection_id};
    use sakuya_wire_v1::connection_id::{EmptyCidError, NonEmptyCid, StatelessResetToken};
    use sakuya_wire_v1::frame::new_connection_id::RetirePriorToError;
    use sakuya_wire_v1::frame::read_field;
    use sakuya_wire_v1::frame::set::FrameFieldsError;
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use snafu::{ResultExt, Snafu};

    /// Reads the fields that follow the Frame Type of a PATH_NEW_CONNECTION_ID
    /// frame.
    pub(crate) fn read_path_new_connection_id_frame(
        src: &mut impl Buf,
    ) -> Result<PathNewConnectionIdFrame, ReadPathNewConnectionIdFrameError> {
        use read_path_new_connection_id_error::*;
        let path_id = read_var_int_field::<PathId>(src).context(PathIdSnafu)?;
        let sequence_number = read_field(src).context(SequenceNumberSnafu)?;
        let retire_prior_to = read_field(src).context(RetirePriorToSnafu)?;
        let connection_id = read_connection_id(src).context(ConnectionIdSnafu)?;
        let connection_id = NonEmptyCid::new(connection_id).context(EmptyConnectionIdSnafu)?;
        let token =
            read_array::<{ StatelessResetToken::LEN }>(src).context(StatelessResetTokenSnafu)?;
        let frame = PathNewConnectionIdFrame::new(
            path_id,
            sequence_number,
            retire_prior_to,
            connection_id,
            StatelessResetToken::new(token),
        )?;
        Ok(frame)
    }

    /// Failures of reading a PATH_NEW_CONNECTION_ID frame.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_path_new_connection_id_error), visibility(pub(crate)))]
    pub enum ReadPathNewConnectionIdFrameError {
        /// The Path Identifier field could not be read or exceeded `2^32 - 1`.
        #[snafu(display("PATH_NEW_CONNECTION_ID Path Identifier read failed"))]
        PathId {
            /// The failure of reading or validating the Path Identifier.
            source: ReadVarIntFieldError<PathIdError>,
        },
        /// The Sequence Number field could not be read.
        #[snafu(display("PATH_NEW_CONNECTION_ID Sequence Number read failed"))]
        SequenceNumber {
            /// The failure of reading the field.
            source: IncompleteError,
        },
        /// The Retire Prior To field could not be read.
        #[snafu(display("PATH_NEW_CONNECTION_ID Retire Prior To read failed"))]
        RetirePriorTo {
            /// The failure of reading the field.
            source: IncompleteError,
        },
        /// The connection ID could not be read, or its length exceeds 20.
        #[snafu(display("PATH_NEW_CONNECTION_ID connection ID read failed"))]
        ConnectionId {
            /// The failure of reading the connection ID.
            source: ReadConnectionIdError,
        },
        /// The connection ID is empty.
        #[snafu(display("PATH_NEW_CONNECTION_ID has an empty connection ID"))]
        EmptyConnectionId {
            /// The rejected connection ID.
            source: EmptyCidError,
        },
        /// The Stateless Reset Token could not be read.
        #[snafu(display("PATH_NEW_CONNECTION_ID Stateless Reset Token read failed"))]
        StatelessResetToken {
            /// The failure of reading the token.
            source: IncompleteError,
        },
        /// The frame retires sequence numbers beyond its own.
        #[snafu(transparent)]
        RetirePriorToAboveSequenceNumber {
            /// The broken rule.
            source: RetirePriorToError,
        },
    }

    impl FrameFieldsError for ReadPathNewConnectionIdFrameError {
        fn frame_type(&self) -> VarInt {
            VarInt::from_u32(type_value::PATH_NEW_CONNECTION_ID)
        }

        fn is_incomplete(&self) -> bool {
            match self {
                Self::PathId { source } => path_id_is_incomplete(source),
                Self::SequenceNumber { .. }
                | Self::RetirePriorTo { .. }
                | Self::StatelessResetToken { .. } => true,
                Self::ConnectionId { source } => source.is_incomplete(),
                Self::EmptyConnectionId { .. } | Self::RetirePriorToAboveSequenceNumber { .. } => {
                    false
                }
            }
        }

        fn transport_error_code(&self) -> TransportErrorCode {
            match self {
                Self::PathId { source } => path_id_transport_error_code(source),
                _ => TransportErrorCode::FRAME_ENCODING_ERROR,
            }
        }
    }

    /// Reads the fields that follow the Frame Type of a
    /// PATH_RETIRE_CONNECTION_ID frame.
    pub(crate) fn read_path_retire_connection_id_frame(
        src: &mut impl Buf,
    ) -> Result<PathRetireConnectionIdFrame, ReadPathRetireConnectionIdFrameError> {
        let path_id = read_var_int_field::<PathId>(src)
            .context(read_path_retire_connection_id_error::PathIdSnafu)?;
        let sequence_number =
            read_field(src).context(read_path_retire_connection_id_error::SequenceNumberSnafu)?;
        Ok(PathRetireConnectionIdFrame::new(path_id, sequence_number))
    }

    /// Failures of reading a PATH_RETIRE_CONNECTION_ID frame.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_path_retire_connection_id_error), visibility(pub(crate)))]
    pub enum ReadPathRetireConnectionIdFrameError {
        /// The Path Identifier field could not be read or exceeded `2^32 - 1`.
        #[snafu(display("PATH_RETIRE_CONNECTION_ID Path Identifier read failed"))]
        PathId {
            /// The failure of reading or validating the Path Identifier.
            source: ReadVarIntFieldError<PathIdError>,
        },
        /// The Sequence Number field could not be read.
        #[snafu(display("PATH_RETIRE_CONNECTION_ID Sequence Number read failed"))]
        SequenceNumber {
            /// The failure of reading the field.
            source: IncompleteError,
        },
    }

    impl FrameFieldsError for ReadPathRetireConnectionIdFrameError {
        fn frame_type(&self) -> VarInt {
            VarInt::from_u32(type_value::PATH_RETIRE_CONNECTION_ID)
        }

        fn is_incomplete(&self) -> bool {
            match self {
                Self::PathId { source } => path_id_is_incomplete(source),
                Self::SequenceNumber { .. } => true,
            }
        }

        fn transport_error_code(&self) -> TransportErrorCode {
            match self {
                Self::PathId { source } => path_id_transport_error_code(source),
                Self::SequenceNumber { .. } => TransportErrorCode::FRAME_ENCODING_ERROR,
            }
        }
    }

    /// Writes `frame`; [`PathNewConnectionIdFrame::new`] checked its rule.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_path_new_connection_id_frame(
        dst: &mut impl BufMut,
        frame: PathNewConnectionIdFrame,
    ) {
        dst.put_slice(frame.head().as_slice());
    }

    /// Writes `frame`.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_path_retire_connection_id_frame(
        dst: &mut impl BufMut,
        frame: PathRetireConnectionIdFrame,
    ) {
        dst.put_slice(frame.head().as_slice());
    }
}
