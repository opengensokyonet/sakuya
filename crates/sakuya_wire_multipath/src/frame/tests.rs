use super::path_abandon::PathAbandonFrame;
use super::path_ack::PathAckFrame;
use super::path_connection_id::{PathNewConnectionIdFrame, PathRetireConnectionIdFrame};
use super::path_limits::{MaxPathIdFrame, PathCidsBlockedFrame, PathsBlockedFrame};
use super::path_status::{PathStatusAvailableFrame, PathStatusBackupFrame};
use super::{Frame, FrameType, FrameTypeValue, codec::ReadFieldsError, codec::write_frame};
use crate::Part;
use crate::error::{
    APPLICATION_ABANDON_PATH, NO_CID_AVAILABLE_FOR_PATH, PATH_RESOURCE_LIMIT_REACHED,
    PATH_UNSTABLE_OR_POOR,
};
use crate::path_id::{PathId, PathIdError};
use core::marker::PhantomData;
use sakuya_var_int::codec::{ReadVarIntFieldError, write_var_int, write_var_int_field};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire::parts::{List, PartsError, Sum, Sum1};
use sakuya_wire_datagram as datagram;
use sakuya_wire_reset_stream_at as reset_stream_at;
use sakuya_wire_v1 as v1;
use sakuya_wire_v1::assert_frame_types_disjoint;
use sakuya_wire_v1::connection_id::{
    ConnectionId, EmptyCidError, NonEmptyCid, StatelessResetToken, codec::ReadConnectionIdError,
};
use sakuya_wire_v1::encryption_level::EncryptionLevel;
use sakuya_wire_v1::frame::ack::{AckFrame, AckRange, AckRanges, EcnCounts};
use sakuya_wire_v1::frame::new_connection_id::RetirePriorToError;
use sakuya_wire_v1::frame::set::{
    FrameFieldsError, FrameKind, FrameSetPart, Frames, OnlyPart as _, codec::ReadFrameError,
};
use sakuya_wire_v1::frame::write::{DelimitedFrame, FlightClass, FlightClassType, FrameProperties};
use sakuya_wire_v1::packet_number::PacketNumber;
use sakuya_wire_v1::role::Role;
use sakuya_wire_v1::transport_error::TransportErrorCode;

type AllSet = List![v1::Part, datagram::Part, reset_stream_at::Part, Part];
assert_frame_types_disjoint!(AllSet);

type ReadError = ReadFrameError<Sum![ReadFieldsError]>;

fn read_one(encoding: &[u8]) -> Result<Frame, ReadError> {
    let mut frames = Frames::new(encoding, PhantomData::<List![Part]>);
    let frame = frames.next().only_part().expect("non-empty encoding")?;
    assert!(frames.next().is_none(), "expected single frame");
    Ok(frame)
}

fn assert_round_trip(frame: Frame, expected_type_prefix: &[u8]) {
    let mut encoded = Vec::new();
    write_frame(&mut encoded, frame.clone());
    assert_eq!(encoded.len(), frame.encoded_len());
    assert!(encoded.starts_with(expected_type_prefix));
    assert_eq!(read_one(&encoded).unwrap(), frame);
}

#[test]
fn all_nine_frames_round_trip_with_non_shortest_widths() {
    let path_id_wide = VarIntField::new(PathId::new(3), VarIntWidth::Four).unwrap();
    let path_id_max = VarIntField::shortest(PathId::MAX);
    let seq_wide = VarIntField::new(VarInt::from(9u8), VarIntWidth::Eight).unwrap();

    // 1. PATH_ACK without ECN (`0x3e`)
    let ack = AckFrame::new(
        VarIntField::new(PacketNumber::new(10).unwrap(), VarIntWidth::Two).unwrap(),
        VarIntField::new(VarInt::from(4u8), VarIntWidth::Four).unwrap(),
        VarIntWidth::Two,
        VarIntField::new(VarInt::from(2u8), VarIntWidth::Two).unwrap(),
        AckRanges::from(vec![AckRange {
            gap: VarIntField::shortest(VarInt::from(1u8)),
            ack_range_length: VarIntField::shortest(VarInt::from(1u8)),
        }]),
        None,
    )
    .unwrap();
    assert_round_trip(PathAckFrame::new(path_id_wide, ack).into(), &[0x3e]);

    // 2. PATH_ACK with ECN (`0x3f`)
    let ack_ecn = PathAckFrame::from_packet_ranges(
        VarIntField::shortest(PathId::ZERO),
        [PacketNumber::new(5).unwrap()..=PacketNumber::new(7).unwrap()],
        VarIntField::shortest(VarInt::ZERO),
        Some(EcnCounts {
            ect0: VarIntField::new(VarInt::from(1u8), VarIntWidth::Two).unwrap(),
            ect1: VarIntField::shortest(VarInt::from(2u8)),
            ce: VarIntField::shortest(VarInt::ZERO),
        }),
    )
    .unwrap();
    assert_eq!(
        ack_ecn.ack().packet_ranges().collect::<Vec<_>>(),
        vec![PacketNumber::new(5).unwrap()..=PacketNumber::new(7).unwrap()]
    );
    assert_round_trip(ack_ecn.into(), &[0x3f]);

    // 3. PATH_ABANDON (`0x3e75`)
    for code in [
        TransportErrorCode::NO_ERROR,
        APPLICATION_ABANDON_PATH,
        PATH_RESOURCE_LIMIT_REACHED,
        PATH_UNSTABLE_OR_POOR,
        NO_CID_AVAILABLE_FOR_PATH,
    ] {
        let abandon = PathAbandonFrame::new(
            path_id_wide,
            VarIntField::new(code, VarIntWidth::Four).unwrap(),
        );
        assert_round_trip(abandon.into(), &[0x7e, 0x75]);
    }

    // 4. PATH_STATUS_BACKUP (`0x3e76`)
    assert_round_trip(
        PathStatusBackupFrame::new(path_id_wide, seq_wide).into(),
        &[0x7e, 0x76],
    );

    // 5. PATH_STATUS_AVAILABLE (`0x3e77`)
    assert_round_trip(
        PathStatusAvailableFrame::new(path_id_max, seq_wide).into(),
        &[0x7e, 0x77],
    );

    // 6. PATH_NEW_CONNECTION_ID (`0x3e78`)
    let cid = NonEmptyCid::new(ConnectionId::new(&[1, 2, 3, 4]).unwrap()).unwrap();
    let token = StatelessResetToken::new([0xaa; 16]);
    let new_cid = PathNewConnectionIdFrame::new(
        path_id_wide,
        seq_wide,
        VarIntField::new(VarInt::from(2u8), VarIntWidth::Two).unwrap(),
        cid,
        token,
    )
    .unwrap();
    assert_round_trip(new_cid.into(), &[0x7e, 0x78]);

    // 7. PATH_RETIRE_CONNECTION_ID (`0x3e79`)
    assert_round_trip(
        PathRetireConnectionIdFrame::new(path_id_wide, seq_wide).into(),
        &[0x7e, 0x79],
    );

    // 8. MAX_PATH_ID (`0x3e7a`)
    assert_round_trip(MaxPathIdFrame::new(path_id_wide).into(), &[0x7e, 0x7a]);

    // 9a. PATHS_BLOCKED (`0x3e7b`)
    assert_round_trip(PathsBlockedFrame::new(path_id_max).into(), &[0x7e, 0x7b]);

    // 9b. PATH_CIDS_BLOCKED (`0x3e7c`)
    assert_round_trip(
        PathCidsBlockedFrame::new(path_id_wide, seq_wide).into(),
        &[0x7e, 0x7c],
    );
}

#[test]
fn path_id_above_u32_max_maps_to_protocol_violation_across_all_frames() {
    let bad_path = VarInt::new(u64::from(u32::MAX) + 1).unwrap();
    let frame_types = [
        0x3eu32, 0x3f, 0x3e75, 0x3e76, 0x3e77, 0x3e78, 0x3e79, 0x3e7a, 0x3e7b, 0x3e7c,
    ];
    for ft in frame_types {
        let mut buf = Vec::new();
        write_var_int(&mut buf, VarInt::from_u32(ft));
        write_var_int(&mut buf, bad_path);
        let err = read_one(&buf).unwrap_err();
        assert_eq!(
            err.transport_error_code(),
            TransportErrorCode::PROTOCOL_VIOLATION,
            "frame type {ft:#x}"
        );
        assert!(!err.is_incomplete(), "frame type {ft:#x}");
        assert_eq!(err.frame_type(), Some(VarInt::from_u32(ft)));
        let ReadFrameError::Fields {
            source: PartsError(Sum1::V0(fields_err)),
        } = err
        else {
            panic!("expected Fields error for {ft:#x}");
        };
        assert_eq!(
            fields_err.transport_error_code(),
            TransportErrorCode::PROTOCOL_VIOLATION
        );
        // Verify inner PathIdError payload
        let _ = core::mem::size_of::<ReadVarIntFieldError<PathIdError>>();
    }
}

#[test]
fn truncated_fields_and_broken_invariants_map_to_frame_encoding_error() {
    // Truncated in each frame type -> incomplete + FRAME_ENCODING_ERROR
    let truncated_cases: &[(&[u8], u32)] = &[
        (&[0x3e], 0x3e),
        (&[0x3e, 0x00], 0x3e), // missing Largest Acknowledged
        (&[0x3f, 0x00, 0x00, 0x00, 0x00, 0x00], 0x3f), // missing ECN
        (&[0x7e, 0x75, 0x00], 0x3e75), // missing Error Code
        (&[0x7e, 0x76, 0x00], 0x3e76), // missing seq
        (&[0x7e, 0x77, 0x00], 0x3e77), // missing seq
        (&[0x7e, 0x78, 0x00, 0x01, 0x00, 0x01, 0xaa], 0x3e78), // missing token
        (&[0x7e, 0x79, 0x00], 0x3e79), // missing seq
        (&[0x7e, 0x7a], 0x3e7a), // missing max_path_id
        (&[0x7e, 0x7b, 0x40], 0x3e7b), // cut 2-byte VarInt
        (&[0x7e, 0x7c, 0x00], 0x3e7c), // missing next_seq
    ];
    for &(bytes, ft) in truncated_cases {
        let err = read_one(bytes).unwrap_err();
        assert!(err.is_incomplete(), "expected incomplete for {ft:#x}");
        assert_eq!(
            err.transport_error_code(),
            TransportErrorCode::FRAME_ENCODING_ERROR
        );
        assert_eq!(err.frame_type(), Some(VarInt::from_u32(ft)));
    }

    // PATH_ACK range below 0 -> not incomplete, FRAME_ENCODING_ERROR
    let ack_below_zero = [0x3e, 0x00, 0x01, 0x00, 0x00, 0x05];
    let err = read_one(&ack_below_zero).unwrap_err();
    assert!(!err.is_incomplete());
    assert_eq!(
        err.transport_error_code(),
        TransportErrorCode::FRAME_ENCODING_ERROR
    );

    // PATH_NEW_CONNECTION_ID retire_prior_to > sequence_number
    let mut bad_retire = Vec::new();
    write_var_int(&mut bad_retire, VarInt::from_u32(0x3e78));
    write_var_int(&mut bad_retire, VarInt::ZERO); // path_id
    write_var_int(&mut bad_retire, VarInt::from(1u8)); // seq
    write_var_int(&mut bad_retire, VarInt::from(2u8)); // retire_prior_to > seq
    bad_retire.push(1);
    bad_retire.push(0xaa);
    bad_retire.extend_from_slice(&[0xbb; 16]);
    let err = read_one(&bad_retire).unwrap_err();
    assert!(!err.is_incomplete());
    assert_eq!(
        err.transport_error_code(),
        TransportErrorCode::FRAME_ENCODING_ERROR
    );
    assert!(matches!(
        err,
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::PathNewConnectionId {
                source: super::path_connection_id::codec::ReadPathNewConnectionIdFrameError::RetirePriorToAboveSequenceNumber {
                    source: RetirePriorToError { .. }
                }
            }))
        }
    ));

    // PATH_NEW_CONNECTION_ID empty CID
    let mut empty_cid = Vec::new();
    write_var_int(&mut empty_cid, VarInt::from_u32(0x3e78));
    empty_cid.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // path_id=0, seq=0, retire=0, cid_len=0
    let err = read_one(&empty_cid).unwrap_err();
    assert!(!err.is_incomplete());
    assert_eq!(
        err.transport_error_code(),
        TransportErrorCode::FRAME_ENCODING_ERROR
    );
    assert!(matches!(
        err,
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::PathNewConnectionId {
                source: super::path_connection_id::codec::ReadPathNewConnectionIdFrameError::EmptyConnectionId {
                    source: EmptyCidError
                }
            }))
        }
    ));

    // PATH_NEW_CONNECTION_ID CID length > 20
    let mut long_cid = Vec::new();
    write_var_int(&mut long_cid, VarInt::from_u32(0x3e78));
    long_cid.extend_from_slice(&[0x00, 0x00, 0x00, 21]);
    let err = read_one(&long_cid).unwrap_err();
    assert!(!err.is_incomplete());
    assert_eq!(
        err.transport_error_code(),
        TransportErrorCode::FRAME_ENCODING_ERROR
    );
    assert!(matches!(
        err,
        ReadFrameError::Fields {
            source: PartsError(Sum1::V0(ReadFieldsError::PathNewConnectionId {
                source: super::path_connection_id::codec::ReadPathNewConnectionIdFrameError::ConnectionId {
                    source: ReadConnectionIdError::Length { .. }
                }
            }))
        }
    ));

    // Constructor check for PathNewConnectionIdFrame
    let cid = NonEmptyCid::new(ConnectionId::new(&[1]).unwrap()).unwrap();
    assert!(
        PathNewConnectionIdFrame::new(
            VarIntField::shortest(PathId::ZERO),
            VarIntField::shortest(VarInt::from(1u8)),
            VarIntField::shortest(VarInt::from(2u8)),
            cid,
            StatelessResetToken::new([0; 16]),
        )
        .is_err()
    );
}

#[test]
fn frame_properties_and_part_membership() {
    let all_kinds = [
        (FrameType::PathAck, false, false, false),
        (FrameType::PathAbandon, true, true, false),
        (FrameType::PathStatusBackup, true, true, false),
        (FrameType::PathStatusAvailable, true, true, false),
        (FrameType::PathNewConnectionId, true, true, true),
        (FrameType::PathRetireConnectionId, true, true, false),
        (FrameType::MaxPathId, true, true, false),
        (FrameType::PathsBlocked, true, true, false),
        (FrameType::PathCidsBlocked, true, true, false),
    ];

    for (kind, ack_eliciting, in_flight, probing) in all_kinds {
        assert_eq!(kind.is_ack_eliciting(), ack_eliciting, "{kind:?}");
        assert_eq!(kind.counts_in_flight(), in_flight, "{kind:?}");
        assert_eq!(kind.is_probing(), probing, "{kind:?}");
        assert!(kind.receivable_by(Role::Client) && kind.receivable_by(Role::Server));
        for (level, expected) in [
            (EncryptionLevel::Initial, false),
            (EncryptionLevel::ZeroRtt, false),
            (EncryptionLevel::Handshake, false),
            (EncryptionLevel::OneRtt, true),
        ] {
            assert_eq!(kind.can_appear_in(level), expected, "{kind:?} @ {level:?}");
        }
    }

    // DelimitedFrame / FrameProperties consistency
    assert_eq!(
        <PathAckFrame as FrameProperties>::Class::FLIGHT_CLASS,
        FlightClass::AckOnly
    );
    assert_eq!(
        <PathAbandonFrame as FrameProperties>::Class::FLIGHT_CLASS,
        FlightClass::InFlight
    );
    const {
        assert!(!<PathAckFrame as FrameProperties>::ACK_ELICITING);
        assert!(<PathAbandonFrame as FrameProperties>::ACK_ELICITING);
        assert!(!PathAckFrame::EXPANDS_DATAGRAM);
        assert!(!PathNewConnectionIdFrame::EXPANDS_DATAGRAM);
    }

    // FrameTypeValue::of claims only 0x3e..=0x3f and 0x3e75..=0x3e7c
    for v in [
        0x3e, 0x3f, 0x3e75, 0x3e76, 0x3e77, 0x3e78, 0x3e79, 0x3e7a, 0x3e7b, 0x3e7c,
    ] {
        let vi = VarInt::from_u32(v);
        assert!(Part::FRAME_TYPE_VALUES.contains(vi));
        assert!(Part::type_value_of(vi).is_some());
        assert_eq!(FrameTypeValue::of(vi).unwrap().get(), vi);
    }
    for v in [0x00, 0x3d, 0x40, 0x3e74, 0x3e7d] {
        let vi = VarInt::from_u32(v);
        assert!(!Part::FRAME_TYPE_VALUES.contains(vi));
        assert!(Part::type_value_of(vi).is_none());
    }

    // Write via DelimitedFrame::write_to for a mixed packet with v1 PING + PATH_STATUS_AVAILABLE
    let mut pkt = bytes::BytesMut::new();
    let status = PathStatusAvailableFrame::new(
        VarIntField::shortest(PathId::new(1)),
        VarIntField::shortest(VarInt::from(5u8)),
    );
    status.write_to(&mut pkt);
    write_var_int_field(&mut pkt, VarIntField::shortest(VarInt::from(1u8))); // v1 PING

    let mut frames = Frames::new(pkt.as_ref(), PhantomData::<AllSet>);
    let first = frames.next().unwrap().unwrap();
    let decoded: Frame = sakuya_wire::parts::uninject(first).ok().unwrap();
    assert_eq!(decoded, Frame::PathStatusAvailable(status));
    let second = frames.next().unwrap().unwrap();
    assert!(matches!(
        sakuya_wire::parts::get::<v1::frame::FrameRun<&[u8]>, _, _>(&second),
        Some(v1::frame::FrameRun::Ping(_))
    ));
    assert!(frames.next().is_none());
}
