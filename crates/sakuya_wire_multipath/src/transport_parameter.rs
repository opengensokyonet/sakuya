//! Multipath transport parameters ([RFC 10069 §2.1]).
//!
//! Defines [`InitialMaxPathId`] (`0x3e`), which advertises the initial maximum
//! path identifier an endpoint is willing to maintain and enables the multipath
//! extension when sent by both peers.
//!
//! [RFC 10069 §2.1]: https://www.rfc-editor.org/rfc/rfc10069.html#section-2.1

use crate::path_id::{PathId, PathIdError};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::transport_parameters::{
    RememberedForZeroRtt, SentBy, integer::integer_transport_parameter,
};

/// `initial_max_path_id`, `0x3e` ([RFC 10069 §2.1]): the maximum path ID an
/// endpoint is willing to maintain at connection initiation, at most
/// `2^32 - 1`.
///
/// An absent parameter means the endpoint does not advertise multipath support,
/// so `InitialMaxPathId` has no [`Default`]. Values above `2^32 - 1` fail
/// decoding with `TRANSPORT_PARAMETER_ERROR`. It MUST NOT be remembered for
/// 0-RTT ([`RememberedForZeroRtt::Prohibited`]).
///
/// [RFC 10069 §2.1]: https://www.rfc-editor.org/rfc/rfc10069.html#section-2.1
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InitialMaxPathId(PathId);

impl InitialMaxPathId {
    /// Constructs an `initial_max_path_id` parameter with `path_id`.
    pub const fn new(path_id: PathId) -> Self {
        Self(path_id)
    }

    /// The maximum path identifier.
    pub const fn get(self) -> PathId {
        self.0
    }
}

impl From<PathId> for InitialMaxPathId {
    fn from(path_id: PathId) -> Self {
        Self(path_id)
    }
}

impl From<InitialMaxPathId> for PathId {
    fn from(parameter: InitialMaxPathId) -> Self {
        parameter.0
    }
}

impl TryFrom<VarInt> for InitialMaxPathId {
    type Error = PathIdError;

    fn try_from(value: VarInt) -> Result<Self, Self::Error> {
        PathId::try_from(value).map(Self)
    }
}

impl From<InitialMaxPathId> for VarInt {
    fn from(parameter: InitialMaxPathId) -> Self {
        parameter.0.to_var_int()
    }
}

integer_transport_parameter!(
    InitialMaxPathId,
    0x3e,
    SentBy::Either,
    RememberedForZeroRtt::Prohibited
);

#[cfg(test)]
mod tests {
    use super::InitialMaxPathId;
    use crate::Part;
    use crate::path_id::{PathId, PathIdError};
    use core::marker::PhantomData;
    use sakuya_var_int::VarInt;
    use sakuya_var_int::codec::ReadVarIntFieldError;
    use sakuya_wire::parts::List;
    use sakuya_wire_datagram as datagram;
    use sakuya_wire_reset_stream_at as reset_stream_at;
    use sakuya_wire_v1 as v1;
    use sakuya_wire_v1::assert_parameters_distinct;
    use sakuya_wire_v1::parameters::{
        KeyedParameter, ReadValueError, UnknownParameter, codec::ReadParametersError,
    };
    use sakuya_wire_v1::role::Role;
    use sakuya_wire_v1::transport_parameters::{
        RememberedForZeroRtt, SentBy, TransportParameterList, TransportParameterSpace,
        TransportParameters,
        codec::{
            ReadTransportParametersError, read_transport_parameters, write_transport_parameters,
        },
    };

    type AllParts = List![v1::Part, datagram::Part, reset_stream_at::Part, Part];
    type MpFirst = List![Part, v1::Part];

    assert_parameters_distinct!(TransportParameterSpace, TransportParameterList<AllParts>);
    assert_parameters_distinct!(TransportParameterSpace, TransportParameterList<MpFirst>);

    fn read_params(
        mut input: &[u8],
        sender: Role,
    ) -> Result<TransportParameters<&[u8], AllParts>, ReadTransportParametersError<AllParts>> {
        read_transport_parameters(&mut input, sender, PhantomData::<AllParts>)
    }

    #[test]
    fn attributes_and_round_trip() {
        assert_eq!(InitialMaxPathId::ID, VarInt::from(0x3eu8));
        assert_eq!(InitialMaxPathId::ATTRIBUTES.sent_by, SentBy::Either);
        assert_eq!(
            InitialMaxPathId::ATTRIBUTES.remembered_for_zero_rtt,
            RememberedForZeroRtt::Prohibited
        );

        for path_id in [PathId::ZERO, PathId::new(3), PathId::MAX] {
            let mut params = TransportParameters::<&[u8], AllParts>::new();
            params.set(InitialMaxPathId::new(path_id));
            let mut encoded = Vec::new();
            write_transport_parameters(&mut encoded, params.clone(), Role::Client).unwrap();
            assert_eq!(encoded.len(), params.encoded_len());

            let decoded = read_params(&encoded, Role::Client).unwrap();
            assert_eq!(
                decoded.get::<InitialMaxPathId, _>().map(|p| p.get()),
                Some(path_id)
            );
            assert!(decoded.unknown.is_empty());
        }
    }

    #[test]
    fn rejects_values_above_u32_max_and_duplicates() {
        // 0x3e, len 8, value 2^32 (0x1_0000_0000 in 8-byte VarInt: 0xc000_0001_0000_0000)
        let input = [0x3e, 0x08, 0xc0, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
        let err = read_params(&input, Role::Server).unwrap_err();
        assert!(!err.is_incomplete());
        assert!(matches!(
            err.value_error::<InitialMaxPathId>(),
            Some(ReadValueError::Content {
                source: ReadVarIntFieldError::Value {
                    source: PathIdError { .. },
                    ..
                }
            })
        ));

        // Duplicate
        let dup = [0x3e, 0x01, 0x01, 0x3e, 0x01, 0x02];
        let err = read_params(&dup, Role::Client).unwrap_err();
        assert!(matches!(
            err,
            ReadParametersError::Duplicate { source } if source.id() == InitialMaxPathId::ID
        ));
    }

    #[test]
    fn absent_without_part_is_unknown() {
        let mut input = &[0x3e, 0x01, 0x02][..];
        let params =
            read_transport_parameters(&mut input, Role::Client, PhantomData::<List![v1::Part]>)
                .unwrap();
        assert_eq!(
            params.unknown,
            [UnknownParameter::new(InitialMaxPathId::ID, &[0x02][..])]
        );
    }
}
