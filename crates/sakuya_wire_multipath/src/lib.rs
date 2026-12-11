//! Multipath extension for QUIC ([RFC 10069]).
//!
//! Provides:
//! - [`path_id::PathId`]: 32-bit path identifier (`0..=2^32 - 1`);
//! - [`error`]: path abandon error code constants (`APPLICATION_ABANDON_PATH`,
//!   `PATH_RESOURCE_LIMIT_REACHED`, `PATH_UNSTABLE_OR_POOR`,
//!   `NO_CID_AVAILABLE_FOR_PATH`);
//! - [`transport_parameter::InitialMaxPathId`]: `initial_max_path_id` (`0x3e`);
//! - [`frame`]: the 9 multipath frames (`0x3e..=0x3f`, `0x3e75..=0x3e7c`);
//! - [`Part`]: composes into `sakuya_wire_v1`'s frame sets and transport
//!   parameter lists.
//!
//! [RFC 10069]: https://www.rfc-editor.org/rfc/rfc10069.html
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::ops::RangeInclusive;

use bytes::Buf;
use nitori_io::SplitTo;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{In, List, List0};
use sakuya_wire_v1::frame::set::{FrameSetPart, FrameTypeValues};
use sakuya_wire_v1::parameters::{ParameterOffset, ParametersPart};
use sakuya_wire_v1::transport_parameters::TransportParameterSpace;

pub mod error;
pub mod frame;
pub mod path_id;
pub mod transport_parameter;

use frame::{Frame, FrameType, FrameTypeValue, codec::ReadFieldsError, codec::read_fields};
use transport_parameter::InitialMaxPathId;

/// The multipath extension as a part of a frame set and of transport
/// parameters.
///
/// Claims Frame Types `0x3e..=0x3f` and `0x3e75..=0x3e7c`, and transport
/// parameter `0x3e` ([`InitialMaxPathId`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Part;

impl ParametersPart<TransportParameterSpace> for Part {
    type Parameters = List![InitialMaxPathId];
}

impl ParameterOffset<TransportParameterSpace, InitialMaxPathId> for Part {
    type Offset = List0;
    type LocalIndex = In<0>;
}

impl FrameSetPart for Part {
    type Run<D> = Frame;
    type Kind = FrameType;
    type TypeValue = FrameTypeValue;
    type FieldsError = ReadFieldsError;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues = &FrameTypeValues::new(&[
        RangeInclusive::new(VarInt::from_u32(0x3e), VarInt::from_u32(0x3f)),
        RangeInclusive::new(VarInt::from_u32(0x3e75), VarInt::from_u32(0x3e7c)),
    ]);

    fn type_value_of(value: VarInt) -> Option<Self::TypeValue> {
        FrameTypeValue::of(value)
    }

    fn kind_of(type_value: Self::TypeValue) -> Self::Kind {
        type_value.kind()
    }

    fn run_kind<D>(run: &Self::Run<D>) -> Self::Kind {
        run.frame_type()
    }

    fn read_run<S: Buf + SplitTo>(
        source: &mut S,
        type_value: Self::TypeValue,
    ) -> Result<Self::Run<S>, Self::FieldsError> {
        read_fields(source, type_value)
    }
}
