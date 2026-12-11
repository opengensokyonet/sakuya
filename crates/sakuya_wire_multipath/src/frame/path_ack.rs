//! PATH_ACK frames ([RFC 10069 §4.1]).
//!
//! A [`PathAckFrame`] extends [`AckFrame`] with a leading Path Identifier
//! (`0x3e` without ECN counts, `0x3f` with ECN counts).
//!
//! [RFC 10069 §4.1]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.1

use core::ops::RangeInclusive;

use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::frame::ack::{AckFrame, EcnCounts, PacketRangesError};
use sakuya_wire_v1::frame::write::{AckOnlyClass, DelimitedFrame, FrameProperties};
use sakuya_wire_v1::packet_number::PacketNumber;

use super::{FrameType, type_value};
use crate::path_id::PathId;

/// A PATH_ACK frame ([RFC 10069 §4.1]): type `0x3e`, or `0x3f` with ECN
/// counts.
///
/// The fields after `path_id` are held in [`AckFrame`], preserving every
/// variable-length integer field width and invariant.
///
/// [RFC 10069 §4.1]: https://www.rfc-editor.org/rfc/rfc10069.html#section-4.1
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PathAckFrame {
    path_id: VarIntField<PathId>,
    ack: AckFrame,
}

impl PathAckFrame {
    /// Constructs a PATH_ACK frame from `path_id` and `ack`.
    pub const fn new(path_id: VarIntField<PathId>, ack: AckFrame) -> Self {
        Self { path_id, ack }
    }

    /// Constructs a PATH_ACK frame acknowledging `ranges` on `path_id` using
    /// shortest field encodings for the ranges; see
    /// [`AckFrame::from_packet_ranges`].
    ///
    /// # Errors
    ///
    /// Returns [`PacketRangesError`] under the same conditions as
    /// [`AckFrame::from_packet_ranges`].
    pub fn from_packet_ranges<I>(
        path_id: VarIntField<PathId>,
        ranges: I,
        ack_delay: VarIntField<VarInt>,
        ecn_counts: Option<EcnCounts>,
    ) -> Result<Self, PacketRangesError>
    where
        I: IntoIterator<Item = RangeInclusive<PacketNumber>>,
    {
        Ok(Self {
            path_id,
            ack: AckFrame::from_packet_ranges(ranges, ack_delay, ecn_counts)?,
        })
    }

    /// The path identifier of the acknowledged packet number space.
    pub const fn path_id(&self) -> VarIntField<PathId> {
        self.path_id
    }

    /// The underlying ACK fields (Largest Acknowledged, ACK Delay, ACK Ranges,
    /// and optional ECN counts).
    pub const fn ack(&self) -> &AckFrame {
        &self.ack
    }

    /// Consumes the frame and returns the underlying [`AckFrame`].
    pub fn into_ack(self) -> AckFrame {
        self.ack
    }

    /// The kind of the frame, [`FrameType::PathAck`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::PathAck
    }

    /// The Frame Type value: `0x3f` with ECN counts, `0x3e` without.
    pub const fn type_value(&self) -> VarInt {
        type_value_of(self.ack.ecn_counts().is_some())
    }

    /// The number of bytes [`codec::write_path_ack_frame`] writes.
    pub fn encoded_len(&self) -> usize {
        self.type_value().encoded_len() + self.path_id.encoded_len() + self.ack.fields_encoded_len()
    }
}

/// The Frame Type value of a PATH_ACK frame with or without ECN counts.
pub(crate) const fn type_value_of(ecn_counts: bool) -> VarInt {
    VarInt::from_u32(if ecn_counts {
        type_value::PATH_ACK_ECN
    } else {
        type_value::PATH_ACK
    })
}

impl FrameProperties for PathAckFrame {
    type Class = AckOnlyClass;
    const ACK_ELICITING: bool = false;
}

impl DelimitedFrame for PathAckFrame {
    fn encoded_len(&self) -> usize {
        PathAckFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut bytes::BytesMut) {
        codec::write_path_ack_frame(buffer, self);
    }
}

pub mod codec {
    //! Reading and writing PATH_ACK frames.

    use super::{PathAckFrame, type_value_of};
    use crate::frame::{path_id_is_incomplete, path_id_transport_error_code, type_value};
    use crate::path_id::{PathId, PathIdError};
    use bytes::{Buf, BufMut};
    use sakuya_var_int::VarInt;
    use sakuya_var_int::codec::{
        ReadVarIntFieldError, read_var_int_field, write_var_int, write_var_int_field,
    };
    use sakuya_wire_v1::frame::ack::codec::{
        ReadAckFrameEcnError, ReadAckFrameError, read_ack_ecn_fields, read_ack_fields,
        write_ack_fields,
    };
    use sakuya_wire_v1::frame::set::FrameFieldsError;
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use snafu::{ResultExt, Snafu};

    /// Reads the fields that follow the Frame Type of a PATH_ACK frame of type
    /// `0x3e`, without ECN counts.
    pub(crate) fn read_path_ack_frame(
        src: &mut impl Buf,
    ) -> Result<PathAckFrame, ReadPathAckFrameError> {
        let path_id =
            read_var_int_field::<PathId>(src).context(read_path_ack_error::PathIdSnafu)?;
        let ack = read_ack_fields(src).context(read_path_ack_error::AckSnafu)?;
        Ok(PathAckFrame::new(path_id, ack))
    }

    /// Reads the fields that follow the Frame Type of a PATH_ACK frame of type
    /// `0x3f`, with ECN counts.
    pub(crate) fn read_path_ack_ecn_frame(
        src: &mut impl Buf,
    ) -> Result<PathAckFrame, ReadPathAckFrameEcnError> {
        let path_id =
            read_var_int_field::<PathId>(src).context(read_path_ack_ecn_error::PathIdSnafu)?;
        let ack = read_ack_ecn_fields(src).context(read_path_ack_ecn_error::AckSnafu)?;
        Ok(PathAckFrame::new(path_id, ack))
    }

    /// Failures of reading a PATH_ACK frame of type `0x3e`, without ECN counts.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_path_ack_error), visibility(pub(crate)))]
    pub enum ReadPathAckFrameError {
        /// The Path Identifier field could not be read or exceeded `2^32 - 1`.
        #[snafu(display("PATH_ACK Path Identifier read failed"))]
        PathId {
            /// The failure of reading or validating the Path Identifier.
            source: ReadVarIntFieldError<PathIdError>,
        },
        /// The ACK fields following Path Identifier could not be read or failed
        /// an ACK range invariant.
        #[snafu(display("PATH_ACK fields read failed"))]
        Ack {
            /// The failure of reading the ACK fields.
            source: ReadAckFrameError,
        },
    }

    impl FrameFieldsError for ReadPathAckFrameError {
        fn frame_type(&self) -> VarInt {
            type_value_of(false)
        }

        fn is_incomplete(&self) -> bool {
            match self {
                Self::PathId { source } => path_id_is_incomplete(source),
                Self::Ack { source } => source.is_incomplete(),
            }
        }

        fn transport_error_code(&self) -> TransportErrorCode {
            match self {
                Self::PathId { source } => path_id_transport_error_code(source),
                Self::Ack { .. } => TransportErrorCode::FRAME_ENCODING_ERROR,
            }
        }
    }

    /// Failures of reading a PATH_ACK frame of type `0x3f`, with ECN counts.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_path_ack_ecn_error), visibility(pub(crate)))]
    pub enum ReadPathAckFrameEcnError {
        /// The Path Identifier field could not be read or exceeded `2^32 - 1`.
        #[snafu(display("PATH_ACK (ECN) Path Identifier read failed"))]
        PathId {
            /// The failure of reading or validating the Path Identifier.
            source: ReadVarIntFieldError<PathIdError>,
        },
        /// The ACK and ECN fields following Path Identifier could not be read
        /// or failed an ACK range invariant.
        #[snafu(display("PATH_ACK (ECN) fields read failed"))]
        Ack {
            /// The failure of reading the ACK and ECN fields.
            source: ReadAckFrameEcnError,
        },
    }

    impl FrameFieldsError for ReadPathAckFrameEcnError {
        fn frame_type(&self) -> VarInt {
            VarInt::from_u32(type_value::PATH_ACK_ECN)
        }

        fn is_incomplete(&self) -> bool {
            match self {
                Self::PathId { source } => path_id_is_incomplete(source),
                Self::Ack { source } => source.is_incomplete(),
            }
        }

        fn transport_error_code(&self) -> TransportErrorCode {
            match self {
                Self::PathId { source } => path_id_transport_error_code(source),
                Self::Ack { .. } => TransportErrorCode::FRAME_ENCODING_ERROR,
            }
        }
    }

    /// Writes `frame`; [`PathAckFrame::new`] and
    /// [`AckFrame::new`](sakuya_wire_v1::frame::ack::AckFrame::new) checked its
    /// rules.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_path_ack_frame(dst: &mut impl BufMut, frame: PathAckFrame) {
        write_var_int(dst, frame.type_value());
        write_var_int_field(dst, frame.path_id);
        write_ack_fields(dst, frame.ack());
    }
}
