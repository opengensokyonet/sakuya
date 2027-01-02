//! The QUIC address discovery extension, as specified by the Internet-Draft
//! [draft-ietf-quic-address-discovery-01]: an endpoint tells its peer the
//! address it sees the peer's packets come from.
//!
//! - [`AddressDiscovery`]: the `address_discovery` transport parameter,
//!   `0x9f81a176` (§3), by which an endpoint states whether it provides
//!   observations, receives them, or both;
//! - [`ObservedAddressFrame`]: the OBSERVED_ADDRESS frame, types `0x9f81a6`
//!   for an IPv4 address and `0x9f81a7` for an IPv6 address (§4.1);
//! - [`Part`]: the extension as a part of a frame set and of transport
//!   parameters.
//!
//! The draft is not an RFC and may still change; its code points are those of
//! the draft, not registered ones.
//!
//! A frame set without [`Part`] reads the two types as unknown Frame Types
//! ([RFC 9000 §12.4]), and transport parameters composed without it keep the
//! parameter as an unknown one.
//!
//! ```
//! use core::marker::PhantomData;
//! use sakuya_wire::parts::{List, uninject};
//! use sakuya_wire_address_discovery::{self as address_discovery, ObservedAddressFrame};
//! use sakuya_wire_v1::{self as v1, assert_frame_types_disjoint, frame::set::Frames};
//!
//! type Set = List![v1::Part, address_discovery::Part];
//! assert_frame_types_disjoint!(Set);
//!
//! // OBSERVED_ADDRESS, sequence number 7, 192.0.2.1, port 443.
//! let payload = [0x80, 0x9f, 0x81, 0xa6, 0x07, 192, 0, 2, 1, 0x01, 0xbb];
//! let mut frames = Frames::new(&payload[..], PhantomData::<Set>);
//! let Some(Ok(run)) = frames.next() else { panic!() };
//! let frame: ObservedAddressFrame = uninject(run).ok().unwrap();
//! assert_eq!(frame.sequence_number().get().get(), 7);
//! assert_eq!(frame.address(), "192.0.2.1:443".parse().unwrap());
//! ```
//!
//! [draft-ietf-quic-address-discovery-01]: https://www.ietf.org/archive/id/draft-ietf-quic-address-discovery-01.html
//! [RFC 9000 §12.4]: https://www.rfc-editor.org/rfc/rfc9000.html#section-12.4

use core::ops::RangeInclusive;

use bytes::Buf;
use nitori_bytes::SplitTo;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{In, List, List0};
use sakuya_wire_v1::{
    frame::set::{FrameSetPart, FrameTypeValues},
    parameters::{ParameterOffset, ParametersPart},
    transport_parameters::TransportParameterSpace,
};

mod observed_address;
mod transport_parameter;

pub use observed_address::{FrameType, FrameTypeValue, ObservedAddressFrame, codec};
pub use transport_parameter::{AddressDiscovery, AddressDiscoveryValueError};

/// The address discovery extension as a part.
///
/// As a part of a frame set it holds the OBSERVED_ADDRESS frame: frames
/// [`ObservedAddressFrame`], of the kind [`FrameType`], read with the
/// failures [`codec::ReadObservedAddressFrameError`]. It claims the Frame
/// Types `0x9f81a6` and `0x9f81a7`. Its transport parameter type is
/// [`AddressDiscovery`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Part;

impl ParametersPart<TransportParameterSpace> for Part {
    type Parameters = List![AddressDiscovery];
}

impl ParameterOffset<TransportParameterSpace, AddressDiscovery> for Part {
    type Offset = List0;
    type LocalIndex = In<0>;
}

impl FrameSetPart for Part {
    type Run<D> = ObservedAddressFrame;
    type Kind = FrameType;
    type TypeValue = FrameTypeValue;
    type FieldsError = codec::ReadObservedAddressFrameError;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues =
        &FrameTypeValues::new(&[RangeInclusive::new(
            FrameTypeValue::Ipv4.get(),
            FrameTypeValue::Ipv6.get(),
        )]);

    fn type_value_of(value: VarInt) -> Option<FrameTypeValue> {
        FrameTypeValue::of(value)
    }

    fn kind_of(type_value: FrameTypeValue) -> FrameType {
        type_value.kind()
    }

    fn run_kind<D>(run: &ObservedAddressFrame) -> FrameType {
        run.frame_type()
    }

    fn read_run<S: Buf + SplitTo>(
        source: &mut S,
        type_value: FrameTypeValue,
    ) -> Result<ObservedAddressFrame, codec::ReadObservedAddressFrameError> {
        codec::read_observed_address_frame(source, type_value)
    }
}
