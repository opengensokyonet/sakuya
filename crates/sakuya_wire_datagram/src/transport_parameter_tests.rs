use super::MaxDatagramFrameSize;
use core::marker::PhantomData;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, Lookup, Sculpt, Selection};
use sakuya_wire_v1 as v1;
use sakuya_wire_v1::parameters::{
    KeyedParameter, ParametersOf, ReadValueError, UnknownParameter, codec::ReadParametersError,
};
use sakuya_wire_v1::{
    role::Role,
    transport_parameters::{
        TransportParameterList, TransportParameterSlots, TransportParameterSpace,
        TransportParameters,
        codec::{
            ReadTransportParametersError, read_transport_parameters, write_transport_parameters,
        },
        integer::{InitialMaxData, MaxAckDelay},
    },
};

type V1First = List![v1::Part, super::Part];
type DatagramFirst = List![super::Part, v1::Part];

sakuya_wire_v1::assert_parameters_distinct!(
    TransportParameterSpace,
    TransportParameterList<V1First>
);
sakuya_wire_v1::assert_parameters_distinct!(
    TransportParameterSpace,
    TransportParameterList<DatagramFirst>
);

/// initial_max_data 7, max_datagram_frame_size 65535, max_ack_delay 9
/// and a reserved parameter.
const ENCODING: [u8; 17] = [
    0x04, 0x01, 0x07, 0x20, 0x04, 0x80, 0x00, 0xff, 0xff, 0x0b, 0x01, 0x09, 0x3a, 0x02, 0xaa, 0xbb,
    0x0c,
];

/// Reads with the list of parts `Ps` and takes the slots by type. The
/// positions `I`, `J` and `K` are inferred where this is called, so the
/// body is the same for every order of the parts.
fn read_and_take<Ps, I, J, K>() -> Vec<u8>
where
    Ps: ParametersOf<TransportParameterSpace>,
    TransportParameterSlots<Ps>: Clone
        + Lookup<Option<MaxDatagramFrameSize>, I>
        + Lookup<Option<InitialMaxData>, J>
        + Sculpt<TransportParameterSlots<List![v1::Part]>, K>,
{
    // The last byte is `disable_active_migration` without its length.
    let mut input = &ENCODING[..16];
    let Ok(parameters) = read_transport_parameters(&mut input, Role::Client, PhantomData::<Ps>)
    else {
        panic!("the parameters are well formed")
    };
    let size = parameters.get::<MaxDatagramFrameSize, I>().unwrap();
    assert_eq!(size.get(), VarInt::from(65535u16));
    let data = parameters.get::<InitialMaxData, J>().unwrap();
    assert_eq!(data.get(), VarInt::from(7u8));
    assert_eq!(
        parameters.unknown,
        [UnknownParameter::new(
            VarInt::from(0x3au8),
            &[0xaa, 0xbb][..]
        )]
    );
    // Version 1 takes all its slots at once, wherever its part is.
    let Selection {
        selected: version_1,
        ..
    } = Sculpt::sculpt(parameters.known.clone());
    let version_1: TransportParameterSlots<List![v1::Part]> = version_1;
    assert_eq!(
        Lookup::<Option<MaxAckDelay>, _>::get(&version_1)
            .as_ref()
            .unwrap()
            .get(),
        VarInt::from(9u8)
    );
    assert_eq!(
        Lookup::<Option<InitialMaxData>, _>::get(&version_1)
            .as_ref()
            .unwrap()
            .get(),
        VarInt::from(7u8)
    );
    let mut written = Vec::new();
    write_transport_parameters(&mut written, parameters, Role::Client).unwrap();
    written
}

#[test]
fn slots_are_taken_by_type_in_any_order_of_the_parts() {
    // The slots are written in the order of the list.
    let v1_first = read_and_take::<V1First, _, _, _>();
    assert_eq!(
        v1_first,
        [
            0x04, 0x01, 0x07, 0x0b, 0x01, 0x09, 0x20, 0x04, 0x80, 0x00, 0xff, 0xff, 0x3a, 0x02,
            0xaa, 0xbb
        ]
    );
    let datagram_first = read_and_take::<DatagramFirst, _, _, _>();
    assert_eq!(
        datagram_first,
        [
            0x20, 0x04, 0x80, 0x00, 0xff, 0xff, 0x04, 0x01, 0x07, 0x0b, 0x01, 0x09, 0x3a, 0x02,
            0xaa, 0xbb
        ]
    );
}

#[test]
fn without_the_part_the_parameter_is_unknown() {
    let mut input = &ENCODING[..9];
    let parameters =
        read_transport_parameters(&mut input, Role::Client, PhantomData::<List![v1::Part]>)
            .unwrap();
    assert_eq!(
        parameters.unknown,
        [UnknownParameter::new(
            MaxDatagramFrameSize::ID,
            &[0x80, 0x00, 0xff, 0xff][..]
        )]
    );
}

/// An absent parameter is `None`, apart from one that states the
/// default, 0, which is written and read back as `Some`.
#[test]
fn absent_and_default_are_distinct() {
    let mut parameters = TransportParameters::<&[u8], V1First>::new();
    assert!(parameters.get::<MaxDatagramFrameSize, _>().is_none());
    assert_eq!(
        parameters.get_or_default::<MaxDatagramFrameSize, _>().get(),
        VarInt::ZERO
    );
    parameters.set(MaxDatagramFrameSize::default());
    let mut written = Vec::new();
    write_transport_parameters(&mut written, parameters.clone(), Role::Server).unwrap();
    assert_eq!(written, [0x20, 0x01, 0x00]);
    assert_eq!(written.len(), parameters.encoded_len());
    let read = read_transport_parameters(
        &mut written.as_slice(),
        Role::Server,
        PhantomData::<V1First>,
    )
    .unwrap();
    assert_eq!(
        read.get::<MaxDatagramFrameSize, _>(),
        Some(&MaxDatagramFrameSize::new(VarInt::ZERO))
    );
    assert_eq!(read, parameters);
}

#[test]
fn malformed_and_repeated_values_are_rejected() {
    fn read(
        mut input: &[u8],
    ) -> Result<
        TransportParameters<&[u8], DatagramFirst>,
        ReadTransportParametersError<DatagramFirst>,
    > {
        read_transport_parameters(&mut input, Role::Client, PhantomData::<DatagramFirst>)
    }
    // An integer and a byte after it.
    let error = read(&[0x20, 0x02, 0x01, 0x00]).unwrap_err();
    assert!(matches!(
        error.value_error::<MaxDatagramFrameSize>(),
        Some(ReadValueError::Trailing { source }) if source.unread().get() == 1
    ));
    // No integer.
    let error = read(&[0x20, 0x00]).unwrap_err();
    assert!(matches!(
        error.value_error::<MaxDatagramFrameSize>(),
        Some(ReadValueError::Content { .. })
    ));
    assert!(error.value_error::<InitialMaxData>().is_none());
    let error = read(&[0x20, 0x01, 0x01, 0x20, 0x01, 0x01]).unwrap_err();
    assert!(matches!(
        error,
        ReadParametersError::Duplicate { source } if source.id() == MaxDatagramFrameSize::ID
    ));
}

/// The parts of both extensions with version 1 between them.
#[test]
fn three_parts_compose() {
    use sakuya_wire_reset_stream_at::{self as reset_stream_at, ResetStreamAt};
    type Parts = List![reset_stream_at::Part, v1::Part, super::Part];
    sakuya_wire_v1::assert_parameters_distinct!(
        TransportParameterSpace,
        TransportParameterList<Parts>
    );
    let mut input = &[0x20, 0x01, 0x05, 0x1d, 0x00, 0x04, 0x01, 0x07][..];
    let parameters =
        read_transport_parameters(&mut input, Role::Server, PhantomData::<Parts>).unwrap();
    assert_eq!(parameters.get::<ResetStreamAt, _>(), Some(&ResetStreamAt));
    assert_eq!(
        parameters.get::<MaxDatagramFrameSize, _>().unwrap().get(),
        VarInt::from(5u8)
    );
    assert_eq!(
        parameters.get::<InitialMaxData, _>().unwrap().get(),
        VarInt::from(7u8)
    );
    assert!(parameters.unknown.is_empty());
    let mut written = Vec::new();
    write_transport_parameters(&mut written, parameters, Role::Server).unwrap();
    assert_eq!(written, [0x1d, 0x00, 0x04, 0x01, 0x07, 0x20, 0x01, 0x05]);
}
