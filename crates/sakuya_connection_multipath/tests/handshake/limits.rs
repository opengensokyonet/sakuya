//! Frames naming a path ID above the client's advertised limit are a
//! connection error of type PROTOCOL_VIOLATION (RFC 10069 §4): PATH_ACK and
//! the PATH_STATUS frames, as the other path frames.

use super::*;
use sakuya_wire_multipath::frame::{
    path_ack::{PathAckFrame, codec::write_path_ack_frame},
    path_status::{
        PathStatusAvailableFrame, PathStatusBackupFrame,
        codec::{write_path_status_available_frame, write_path_status_backup_frame},
    },
};

const ABOVE: PathId = PathId::new(2);

fn path_ack(payload: &mut Vec<u8>, path: PathId) -> VarInt {
    let ack = PathAckFrame::from_packet_ranges(
        VarIntField::shortest(path),
        [PacketNumber::ZERO..=PacketNumber::ZERO],
        VarIntField::shortest(VarInt::ZERO),
        None,
    )
    .unwrap();
    let frame_type = ack.type_value();
    write_path_ack_frame(payload, ack);
    frame_type
}

fn available(payload: &mut Vec<u8>, path: PathId) -> VarInt {
    let frame = PathStatusAvailableFrame::new(
        VarIntField::shortest(path),
        VarIntField::shortest(VarInt::ZERO),
    );
    write_path_status_available_frame(payload, frame);
    frame.type_value()
}

fn backup(payload: &mut Vec<u8>, path: PathId) -> VarInt {
    let frame = PathStatusBackupFrame::new(
        VarIntField::shortest(path),
        VarIntField::shortest(VarInt::ZERO),
    );
    write_path_status_backup_frame(payload, frame);
    frame.type_value()
}

#[test]
fn path_ack_and_path_status_above_the_local_limit_are_protocol_violations() {
    let writers: [fn(&mut Vec<u8>, PathId) -> VarInt; 3] = [path_ack, available, backup];
    for write in writers {
        let mut pair = pair();
        let mut payload = Vec::new();
        let frame_type = write(&mut payload, ABOVE);
        deliver(&mut pair, 1000, &payload);
        assert_frame_error(
            &mut pair,
            TransportErrorCode::PROTOCOL_VIOLATION,
            frame_type,
        );
    }
    // At the limit, a status of a path not used yet is no error.
    for write in [available, backup] {
        let mut pair = pair();
        let mut payload = Vec::new();
        write(&mut payload, ADDITIONAL_PATH);
        deliver(&mut pair, 1000, &payload);
        assert_open(&mut pair);
    }
}

// The frame type the close names is the one RFC 10069 §4.3 gives the frame:
// 0x3e76 for PATH_STATUS_BACKUP and 0x3e77 for PATH_STATUS_AVAILABLE, not
// whatever the crate's own frame types say, for a path ID just above the
// limit and for one far above it.
#[test]
fn a_path_status_above_the_local_limit_closes_with_the_frame_type_of_the_rfc() {
    type Write = fn(&mut Vec<u8>, PathId) -> VarInt;
    let writers: [(Write, u32); 2] = [(backup, 0x3e76), (available, 0x3e77)];
    for (write, rfc_type) in writers {
        for path in [ABOVE, PathId::new(1_000_000)] {
            let mut pair = pair();
            let mut payload = Vec::new();
            let frame_type = write(&mut payload, path);
            assert_eq!(frame_type, VarInt::from_u32(rfc_type));
            deliver(&mut pair, 1000, &payload);
            assert_frame_error(
                &mut pair,
                TransportErrorCode::PROTOCOL_VIOLATION,
                VarInt::from_u32(rfc_type),
            );
        }
    }
}

#[test]
fn multipath_frames_in_initial_packets_close_with_protocol_violation() {
    use bytes::BufMut as _;
    use sakuya_connection::v1::{
        dispatch::FrameNotPermittedError, error::ConnectionError as V1ConnectionError,
        keys::DirectionKeys,
    };
    use sakuya_link::MIN_DATAGRAM_SIZE;
    use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
    use sakuya_var_int::VarIntWidth;
    use sakuya_wire::parts::get;
    use sakuya_wire_v1::{
        encryption_level::EncryptionLevel,
        header::{LongPacketHeader, codec::write_long_packet_header},
        packet_number::PacketNumberLength,
    };

    type ServerRoot = Connection<ServerChoices, Parts>;

    fn max_path_id(payload: &mut Vec<u8>) {
        write_max_path_id_frame(payload, MaxPathIdFrame::new(target()));
    }

    fn path_zero_ack(payload: &mut Vec<u8>) {
        let _ = path_ack(payload, PathId::ZERO);
    }

    let writers: [fn(&mut Vec<u8>); 2] = [max_path_id, path_zero_ack];
    for write in writers {
        let mut pair = start_with_offer(
            multipath_args(Some(ADDITIONAL_PATH)),
            multipath_args(Some(ADDITIONAL_PATH)),
            None,
        );
        // Process the client's first Initial; the server still holds Initial receive keys.
        assert!(pair.server_outer.poll(&mut pair.server).is_pending());

        let mut payload = Vec::new();
        write(&mut payload);

        let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
        let client_initial = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client);
        let number_len = PacketNumberLength::Four;
        let tag_len = 16;
        let probe_header = LongPacketHeader::initial(
            cid(&CLIENT_DCID),
            cid(&CLIENT_CID),
            VarIntWidth::One,
            Bytes::new(),
            number_len,
            VarIntField::new(
                VarInt::try_from(number_len.get() + payload.len() + tag_len).unwrap(),
                VarIntWidth::Two,
            )
            .unwrap(),
        )
        .unwrap();
        let number_at = probe_header.packet_number_offset();
        let padding = MIN_DATAGRAM_SIZE
            .saturating_sub(number_at + number_len.get() + payload.len() + tag_len);
        let header = LongPacketHeader::initial(
            cid(&CLIENT_DCID),
            cid(&CLIENT_CID),
            VarIntWidth::One,
            Bytes::new(),
            number_len,
            VarIntField::new(
                VarInt::try_from(number_len.get() + payload.len() + padding + tag_len).unwrap(),
                VarIntWidth::Two,
            )
            .unwrap(),
        )
        .unwrap();

        let mut wire = Vec::new();
        write_long_packet_header(&mut wire, header);
        let pn: u32 = 10;
        wire.put_u32(pn);
        let payload_at = wire.len();
        wire.extend_from_slice(&payload);
        wire.resize(wire.len() + padding + tag_len, 0);
        client_initial
            .packet()
            .seal(
                PacketNumber::new(u64::from(pn)).unwrap(),
                &mut wire,
                payload_at,
            )
            .unwrap();
        client_initial.header().apply(&mut wire, number_at).unwrap();

        advance_to(ms(5));
        pair.server_routing
            .deliver(Bytes::from(wire), &pair.server_link);
        let _ = pair.server_outer.poll(&mut pair.server);

        pair.server
            .operate(&KeyAddress::<ServerRoot, _>::here(), |view| {
                let close =
                    ViewField::<CloseReasonRecord<v1::CloseCauseOf<ServerChoices, Parts>>>::field(
                        &view,
                    );
                let Some(CloseReason::Local(cause)) = close.reason() else {
                    panic!(
                        "expected local PROTOCOL_VIOLATION close, got {:?}",
                        close.reason()
                    );
                };
                let LocalCloseCause::Connection(error) = cause.as_ref() else {
                    panic!("expected connection error, got {cause:?}");
                };
                assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
                assert!(
                    matches!(
                        get::<V1ConnectionError, _, _>(&error.0),
                        Some(V1ConnectionError::FrameNotPermitted {
                            frame_type: _,
                            source: FrameNotPermittedError::NotAtLevel {
                                level: EncryptionLevel::Initial,
                            },
                        })
                    ),
                    "expected FrameNotPermitted(Initial), got {error:?}"
                );
            })
            .unwrap()
            .unwrap();
    }
}
