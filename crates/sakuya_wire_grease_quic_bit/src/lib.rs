//! RFC 9287 §3. The empty parameter promises to accept either QUIC Bit.
//! Retaining it for 0-RTT does not grant permission to clear the bit.
#![warn(missing_docs)]
use bytes::{Buf, BufMut};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{In, List, List0};
use sakuya_wire_v1::{
    parameters::{
        KeyedParameter, ParameterOffset, ParametersPart, TrailingBytesError, ValueSource,
    },
    transport_parameters::{
        RememberedForZeroRtt, SentBy, TransportParameterAttributes, TransportParameterSpace,
    },
};
/// The parameter part for RFC 9287.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Part;

impl ParametersPart<TransportParameterSpace> for Part {
    type Parameters = List![GreaseQuicBit];
}

impl ParameterOffset<TransportParameterSpace, GreaseQuicBit> for Part {
    type Offset = List0;
    type LocalIndex = In<0>;
}

/// The empty grease_quic_bit transport parameter. The parameter reader
/// rejects every unread byte through its common trailing bytes check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GreaseQuicBit;

impl KeyedParameter for GreaseQuicBit {
    type Space = TransportParameterSpace;
    type ValueError = TrailingBytesError;

    const ID: VarInt = VarInt::from_u32(0x2ab2);
    const ATTRIBUTES: TransportParameterAttributes = TransportParameterAttributes {
        sent_by: SentBy::Either,
        remembered_for_zero_rtt: RememberedForZeroRtt::Mandatory,
    };

    fn read_value<D: Buf>(_value: &mut ValueSource<D>) -> Result<Self, Self::ValueError> {
        Ok(Self)
    }

    fn value_len(&self) -> usize {
        0
    }

    fn write_value<B: BufMut>(&self, _dst: &mut B) {}
}

#[cfg(test)]
mod transport_parameter_tests {
    use super::GreaseQuicBit;
    use core::marker::PhantomData;
    use sakuya_var_int::VarInt;
    use sakuya_wire::parts::List;
    use sakuya_wire_v1 as v1;
    use sakuya_wire_v1::parameters::{
        KeyedParameter, UnknownParameter, codec::ReadParametersError,
    };
    use sakuya_wire_v1::{
        role::Role,
        transport_parameters::{
            TransportParameterList, TransportParameterSpace, TransportParameters,
            codec::{
                ReadTransportParametersError, read_transport_parameters, write_transport_parameters,
            },
            integer::InitialMaxData,
        },
    };

    type V1First = List![v1::Part, super::Part];
    type ExtensionFirst = List![super::Part, v1::Part];

    sakuya_wire_v1::assert_parameters_distinct!(
        TransportParameterSpace,
        TransportParameterList<V1First>
    );
    sakuya_wire_v1::assert_parameters_distinct!(
        TransportParameterSpace,
        TransportParameterList<ExtensionFirst>
    );

    /// The same call takes the slots by type for either order of the parts;
    /// the slots are written in the order of the list.
    #[test]
    fn present_absent_and_either_order_of_the_parts() {
        macro_rules! check {
            ($parts:ty, $written:expr) => {{
                // grease_quic_bit, then initial_max_data 7.
                let mut input = &[0x6a, 0xb2, 0x00, 0x04, 0x01, 0x07][..];
                let parameters =
                    read_transport_parameters(&mut input, Role::Client, PhantomData::<$parts>)
                        .unwrap();
                assert_eq!(parameters.get::<GreaseQuicBit, _>(), Some(&GreaseQuicBit));
                assert_eq!(
                    parameters.get::<InitialMaxData, _>().unwrap().get(),
                    VarInt::from(7u8)
                );
                assert!(parameters.unknown.is_empty());
                assert_eq!(parameters.encoded_len(), 6);
                let mut written = Vec::new();
                write_transport_parameters(&mut written, parameters, Role::Client).unwrap();
                assert_eq!(written, $written);

                let mut input = &[0x04, 0x01, 0x07][..];
                let parameters =
                    read_transport_parameters(&mut input, Role::Client, PhantomData::<$parts>)
                        .unwrap();
                assert!(parameters.get::<GreaseQuicBit, _>().is_none());
            }};
        }
        check!(V1First, [0x04, 0x01, 0x07, 0x6a, 0xb2, 0x00]);
        check!(ExtensionFirst, [0x6a, 0xb2, 0x00, 0x04, 0x01, 0x07]);

        let mut parameters = TransportParameters::<&[u8], ExtensionFirst>::new();
        parameters.set(GreaseQuicBit);
        assert_eq!(parameters.validate(Role::Server), Ok(()));
    }

    #[test]
    fn a_value_with_bytes_and_a_repeated_parameter_are_rejected() {
        fn read(
            mut input: &[u8],
        ) -> Result<TransportParameters<&[u8], V1First>, ReadTransportParametersError<V1First>>
        {
            read_transport_parameters(&mut input, Role::Server, PhantomData::<V1First>)
        }
        let error = read(&[0x6a, 0xb2, 0x02, 0x00, 0x00]).unwrap_err();
        let source = error.value_error::<GreaseQuicBit>().unwrap();
        assert_eq!((source.length(), source.unread().get()), (2, 2));
        assert!(!error.is_incomplete());
        let error = read(&[0x6a, 0xb2, 0x00, 0x6a, 0xb2, 0x00]).unwrap_err();
        assert!(matches!(
            error,
            ReadParametersError::Duplicate { source } if source.id() == GreaseQuicBit::ID
        ));
    }

    #[test]
    fn without_the_part_the_parameter_is_unknown() {
        let mut input = &[0x6a, 0xb2, 0x00][..];
        let parameters =
            read_transport_parameters(&mut input, Role::Client, PhantomData::<List![v1::Part]>)
                .unwrap();
        assert_eq!(
            parameters.unknown,
            [UnknownParameter::new(GreaseQuicBit::ID, &[][..])]
        );
    }

    #[test]
    fn both_roles_accept_long_encodings_and_reject_nonempty_or_truncated_values() {
        for sender in [Role::Client, Role::Server] {
            let mut input = &[0x80, 0, 0x2a, 0xb2, 0x40, 0][..];
            assert!(
                read_transport_parameters(&mut input, sender, PhantomData::<V1First>)
                    .unwrap()
                    .get::<GreaseQuicBit, _>()
                    .is_some()
            );
            for value in [0, 1, 255] {
                let mut input = &[0x6a, 0xb2, 1, value][..];
                let err = read_transport_parameters(&mut input, sender, PhantomData::<V1First>)
                    .unwrap_err();
                assert_eq!(
                    err.value_error::<GreaseQuicBit>().unwrap().unread().get(),
                    1
                );
            }
            let mut input = &[0x6a, 0xb2, 1][..];
            assert!(
                read_transport_parameters(&mut input, sender, PhantomData::<V1First>)
                    .unwrap_err()
                    .is_incomplete()
            );
        }
    }
}
