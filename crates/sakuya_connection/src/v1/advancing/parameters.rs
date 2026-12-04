//! Version 1's transport parameter positions and connection errors.

use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_wire::parts::{Alternative, List, PartsError};
use sakuya_wire_v1::{
    parameters::codec::ReadParametersError,
    transport_parameters::codec::ReadTransportParametersError,
};

use crate::{
    error::{ConnectionErrorOf, TransportParameterValueErrorsOf},
    part::position::ParameterPosition,
    v1::{
        Part,
        error::{ConnectionError, V1ConnectionErrorOf},
        parameters::{AcceptedZeroRttParametersPart, ZeroRttLimitSlots},
        receive::v1_error,
    },
};

// Offsets in v1's transport parameters, in parameter ID order.
type OriginalDestinationConnectionIdOffset = List![];
type MaxUdpPayloadSizeOffset = List![(), (), ()];
type MaxAckDelayOffset = List![(), (), (), (), (), (), (), (), (), (), ()];
type InitialSourceConnectionIdOffset =
    List![(), (), (), (), (), (), (), (), (), (), (), (), (), (), ()];

type RetrySourceConnectionIdOffset = <InitialSourceConnectionIdOffset as List>::Prepended<()>;

pub(super) type OriginalDestinationConnectionIdIndex<P> =
    <P as ParameterPosition<Part, OriginalDestinationConnectionIdOffset>>::Index;
pub(super) type RetrySourceConnectionIdIndex<P> =
    <P as ParameterPosition<Part, RetrySourceConnectionIdOffset>>::Index;

// Both handshakes read these v1 fields from the peer's parameter list.
pub(in crate::v1) type MaxUdpPayloadSizeIndex<P> =
    <P as ParameterPosition<Part, MaxUdpPayloadSizeOffset>>::Index;
pub(in crate::v1) type MaxAckDelayIndex<P> =
    <P as ParameterPosition<Part, MaxAckDelayOffset>>::Index;
pub(in crate::v1) type InitialSourceConnectionIdIndex<P> =
    <P as ParameterPosition<Part, InitialSourceConnectionIdOffset>>::Index;

/// Version 1 checks the seven limits 0-RTT relies on
/// ([`ZeroRttLimit`](crate::v1::parameters::ZeroRttLimit)). A lowered
/// limit gives [`ConnectionError::ZeroRttLimitLowered`].
impl<L, S, Is> AcceptedZeroRttParametersPart<L, S, (Is,)> for Part
where
    L: StreamResetsOf,
    S: ZeroRttLimitSlots<Is>,
{
    fn check_accepted(remembered: &S, received: &S) -> Result<(), V1ConnectionErrorOf<L>> {
        match S::lowered_limit(remembered, received) {
            None => Ok(()),
            Some(lowered) => Err(ConnectionError::ZeroRttLimitLowered { lowered }),
        }
    }
}

/// The connection's error for the peer's transport parameters that could
/// not be read into the slots of the parts `L`: version 1's for a failure
/// of the encoding as a whole, the error of the part whose type claims the
/// parameter for a value that breaks a rule of the type.
pub(in crate::v1) fn read_transport_parameters_error<L, Iv>(
    error: ReadTransportParametersError<L>,
) -> ConnectionErrorOf<L>
where
    L: TransportParameterValueErrorsOf,
    L::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Iv>,
{
    let source = match error {
        ReadParametersError::Id { source } => ReadParametersError::Id { source },
        ReadParametersError::Length { id, source } => ReadParametersError::Length { id, source },
        ReadParametersError::Value { id, source } => ReadParametersError::Value { id, source },
        ReadParametersError::Duplicate { source } => ReadParametersError::Duplicate { source },
        ReadParametersError::NotAdmitted { source } => ReadParametersError::NotAdmitted { source },
        ReadParametersError::InvalidValue {
            id,
            source: PartsError(source),
        } => return PartsError(L::value_error(id, source)),
    };
    v1_error::<L, Iv>(ConnectionError::ReadTransportParameters { source })
}
