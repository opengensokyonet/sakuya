use core::marker::PhantomData;

use sakuya_wire_v1::{frame::NoLength, parameters::codec::ReadParametersError};
use sakuya_wire_v1::{role::Role, transport_parameters::codec::read_transport_parameters};

use super::*;
use sakuya_connection::{error::TransportParameterValueErrorsOf, v1};
use sakuya_wire::parts::{List, Sum2};

type WithExtension = List![v1::Part, Part];

fn size(value: u32) -> MaxDatagramFrameSize {
    MaxDatagramFrameSize::new(VarInt::from_u32(value))
}

fn with_length(data: &'static [u8]) -> DatagramFrame<Bytes> {
    DatagramFrame::with_length(VarIntWidth::One, Bytes::from_static(data))
        .expect("a short payload")
        .into()
}

fn without_length(data: &'static [u8]) -> DatagramFrame<Bytes> {
    DatagramFrame::<_, NoLength>::without_length(Bytes::from_static(data)).into()
}

/// Just above a width's largest length, the largest payload still takes
/// the narrower Length field: 16383 bytes with a Length of two bytes fill
/// 16386 of a limit of 16387, where a Length of four bytes leaves 16382.
#[test]
fn the_payload_limit_takes_a_narrower_length_field_filled_up() {
    for (limit, largest) in [
        (16_387, 16_383),
        (1_073_741_829, 1_073_741_823),
        (1_073_741_830, 1_073_741_823),
        (1_073_741_831, 1_073_741_823),
    ] {
        assert_eq!(payload_limit(size(limit)), Some(largest), "{limit}");
        assert!(frame_len_with_length(largest) <= limit as usize, "{limit}");
        assert!(
            frame_len_with_length(largest + 1) > limit as usize,
            "{limit}"
        );
    }
}

/// The largest payload is counted with the Length field, at each width.
#[test]
fn the_payload_limit_is_counted_with_the_length_field() {
    assert_eq!(payload_limit(size(0)), None);
    assert_eq!(payload_limit(size(1)), None);
    assert_eq!(payload_limit(size(2)), Some(0));
    // 1 + 1 + 63
    assert_eq!(payload_limit(size(65)), Some(63));
    // 64 bytes need a Length of two bytes: 1 + 2 + 63 still fits 66
    assert_eq!(payload_limit(size(66)), Some(63));
    assert_eq!(payload_limit(size(67)), Some(64));
    // 65532 bytes would need a Length of four bytes
    assert_eq!(payload_limit(size(65535)), Some(65535 - 5));
    for limit in [2, 65, 66, 67, 1200, 16_386, 65535] {
        let largest = payload_limit(size(limit)).expect("some payload fits");
        assert!(frame_len_with_length(largest) <= limit as usize, "{limit}");
        assert!(
            frame_len_with_length(largest + 1) > limit as usize,
            "{limit}"
        );
    }
}

/// A DATAGRAM frame without a `max_datagram_frame_size` other than 0
/// among the parameters this side sent is a PROTOCOL_VIOLATION, for the
/// frame's type (RFC 9221 §3).
#[test]
fn a_datagram_without_the_parameter_announced_is_a_protocol_violation() {
    let not_sent = LocalTransportParameters::Configured(list![Some(size(1200))]);
    let left_out = LocalTransportParameters::Sent(list![None]);
    let zero = LocalTransportParameters::Sent(list![Some(size(0))]);
    for local in [not_sent, left_out, zero] {
        for (frame, frame_type) in [(with_length(b"hi"), 0x31u32), (without_length(b"hi"), 0x30)] {
            let error = check_announced(&local, &frame).expect_err("not announced");
            assert!(matches!(error, ConnectionError::NotAnnounced { .. }));
            assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
            assert_eq!(error.frame_type(), Some(VarInt::from_u32(frame_type)));
        }
    }
}

/// A frame larger than what this side announced is a PROTOCOL_VIOLATION;
/// one as large is taken (RFC 9221 §3: "strictly larger").
#[test]
fn a_datagram_larger_than_announced_is_a_protocol_violation() {
    // 1 + 1 + 4 bytes with a Length field, 1 + 4 without
    let six = LocalTransportParameters::Sent(list![Some(size(6))]);
    assert!(check_announced(&six, &with_length(b"four")).is_ok());
    assert!(check_announced(&six, &without_length(b"four")).is_ok());
    let error = check_announced(&six, &with_length(b"fives")).expect_err("larger");
    assert!(matches!(
        error,
        ConnectionError::FrameTooLarge {
            frame_len: 7,
            has_length: true,
            ..
        }
    ));
    assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
    assert_eq!(error.frame_type(), Some(VarInt::from_u32(0x31)));
    let error = check_announced(&six, &without_length(b"sixsix")).expect_err("larger");
    assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
    assert_eq!(error.frame_type(), Some(VarInt::from_u32(0x30)));
}

/// A `max_datagram_frame_size` of the peer's that cannot be read is the
/// extension's error, which closes with TRANSPORT_PARAMETER_ERROR.
#[test]
fn a_peer_parameter_that_cannot_be_read_is_a_transport_parameter_error() {
    // a value of one byte that starts an integer of two, and one with a
    // byte after the integer
    for encoding in [&[0x20, 0x01, 0x40][..], &[0x20, 0x02, 0x01, 0x00][..]] {
        let mut encoding = encoding;
        let error =
            read_transport_parameters(&mut encoding, Role::Server, PhantomData::<WithExtension>)
                .expect_err("a value that cannot be read");
        let ReadParametersError::InvalidValue {
            id,
            source: PartsError(source),
        } = error
        else {
            panic!("not a failure of the value: {error:?}");
        };
        let error =
            PartsError(<WithExtension as TransportParameterValueErrorsOf>::value_error(id, source));
        assert_eq!(error.code(), TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
        assert!(matches!(
            error,
            PartsError(Sum2::V1(ConnectionError::ParameterValue { .. }))
        ));
    }
}

#[test]
fn the_default_omits_the_size_and_the_recommended_preset_announces_65535() {
    let omitted = DatagramConnectionArgs::<()>::default();
    assert_eq!(omitted.transport_parameters, list![None]);
    let args = DatagramConnectionArgs::<()>::recommended();
    assert_eq!(args.transport_parameters, list![Some(size(65535))]);
}

/// The metadata a server reads of a datagram tells whether it came in a 0-RTT
/// packet.
#[test]
fn a_server_datagrams_metadata_tells_whether_it_came_in_0_rtt() {
    let early = ServerDatagramMetadata { zero_rtt: true };
    assert!(early.received_zero_rtt());
    let late = ServerDatagramMetadata { zero_rtt: false };
    assert!(!late.received_zero_rtt());
}

/// A server that resumes keeps `max_datagram_frame_size` at least the one
/// remembered when it sends the configured value, each 0 when absent (RFC
/// 9221 §3); the remembered value goes over the configured one.
#[test]
fn a_resumed_max_datagram_frame_size_is_not_lowered() {
    use sakuya_connection::v1::parameters::{ResumedParametersDecision, resume_tests::*};

    let remembered = encoded::<Part>(list![Some(size(1200))]);
    let cases = [
        (Some(size(1199)), false),
        (None, false),
        (Some(size(1200)), true),
        (Some(size(65535)), true),
    ];
    for (configured, accepted) in cases {
        let configured = list![configured];
        let outcome = resume::<Part>(
            configured,
            ResumedParametersDecision::UseConfigured,
            &remembered,
        );
        assert_eq!((outcome.0, outcome.1), (accepted, configured));
    }
    // nothing remembered: any value, or none, is not lower
    let none = encoded::<Part>(list![None]);
    for configured in [None, Some(size(0))] {
        let configured = list![configured];
        let (accepted, ..) =
            resume::<Part>(configured, ResumedParametersDecision::UseConfigured, &none);
        assert!(accepted);
    }
    let (accepted, settled, _) = resume::<Part>(
        list![Some(size(100))],
        ResumedParametersDecision::UseRemembered,
        &remembered,
    );
    assert!(accepted);
    assert_eq!(settled, list![Some(size(1200))]);
}

/// A client whose 0-RTT the server accepted checks that
/// `max_datagram_frame_size` was not lowered, each 0 when absent (RFC 9221
/// §3), after the limits of version 1, each at its position in the list.
#[test]
fn a_lowered_max_datagram_frame_size_fails_the_check_of_accepted_0_rtt() {
    use sakuya_wire_v1::transport_parameters::{TransportParameters, integer::InitialMaxData};

    use sakuya_connection::v1::parameters::AcceptedZeroRttParameters;

    let parameters = |frame_size: Option<u32>, max_data: u32| {
        let mut parameters = TransportParameters::<Bytes, WithExtension>::new();
        if let Some(frame_size) = frame_size {
            parameters.set(size(frame_size));
        }
        parameters.set(InitialMaxData::new(VarInt::from_u32(max_data)));
        parameters.known
    };
    let check = |remembered, received| {
        <WithExtension as AcceptedZeroRttParameters<_>>::check_accepted(&remembered, &received)
    };
    for received in [parameters(Some(1200), 10), parameters(Some(65535), 20)] {
        assert!(check(parameters(Some(1200), 10), received).is_ok());
    }
    assert!(check(parameters(None, 10), parameters(None, 10)).is_ok());
    for (received, lowered_to) in [(Some(1199), 1199), (None, 0)] {
        let error = check(parameters(Some(1200), 10), parameters(received, 10))
            .expect_err("max_datagram_frame_size is lowered");
        let PartsError(Sum2::V1(error)) = error else {
            panic!("not the extension's error");
        };
        assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
        assert!(matches!(
            error,
            ConnectionError::ZeroRttFrameSizeLowered { remembered, received }
                if remembered == VarInt::from_u32(1200) && received == VarInt::from_u32(lowered_to)
        ));
    }
    // a limit of version 1 lowered as well: version 1's comes first
    let error =
        check(parameters(Some(1200), 10), parameters(Some(1000), 9)).expect_err("both are lowered");
    assert!(matches!(
        error,
        PartsError(Sum2::V0(
            v1::error::ConnectionError::ZeroRttLimitLowered { .. }
        ))
    ));
}

#[test]
fn record_and_queue_additions_cannot_overflow_even_at_maximum_capacity() {
    let bounds = DatagramQueueBounds {
        bytes: usize::MAX,
        overflow: DatagramOverflow::DropOldest,
    };
    for overhead in [SEND_DATAGRAM_OVERHEAD, RECEIVE_DATAGRAM_OVERHEAD] {
        let largest = usize::MAX - overhead;
        assert_eq!(bounds.charge(largest, overhead), Some(usize::MAX));
        assert_eq!(bounds.charge(largest + 1, overhead), None);
        assert!(bounds.fits(largest, overhead));
        assert!(!bounds.fits(largest + 1, overhead));
    }
}

#[test]
fn empty_and_short_records_fill_the_receive_budget_and_release_it_on_read() {
    let bytes = RECEIVE_DATAGRAM_OVERHEAD * 2 + 1;
    let bounds = DatagramQueueBounds {
        bytes,
        overflow: DatagramOverflow::RejectNew,
    };
    let queue = remains::SharedRemains::<()>::new(bytes);
    let receive = |data: &[u8]| queue.receive(&bounds, EncryptionLevel::OneRtt, data);
    assert_eq!(receive(b""), ReceiveStep::Kept);
    assert_eq!(receive(b"ab"), ReceiveStep::DroppedNew);
    assert_eq!(receive(b"a"), ReceiveStep::Kept);
    assert_eq!(receive(b""), ReceiveStep::DroppedNew);
    assert_eq!(queue.unread(), 2);
    assert!(queue.pop_received(|_| ()).unwrap().value.is_empty());
    assert_eq!(receive(b""), ReceiveStep::Kept);
    assert_eq!(queue.pop_received(|_| ()).unwrap().value, &b"a"[..]);
    assert!(queue.pop_received(|_| ()).unwrap().value.is_empty());
    assert_eq!(queue.dropped(), 2);
}
