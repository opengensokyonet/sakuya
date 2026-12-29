use super::{
    DatagramFrame,
    codec::{
        write_datagram_frame, write_datagram_frame_with_length, write_datagram_frame_without_length,
    },
};
use bytes::Buf;
use core::marker::PhantomData;
use either::Either;
use sakuya_var_int::{VarInt, VarIntWidth};
use sakuya_wire::parts::{List, PartsError, Sum, Sum1};
use sakuya_wire_v1::frame::{LengthError, NoLength};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::set::{
        FrameFieldsError, FrameKind, FrameSetPart, Frames, OnlyPart as _, codec::ReadFrameError,
    },
    role::Role,
};

type ReadError = ReadFrameError<Sum![super::codec::ReadDatagramFrameError]>;

fn read<'a>(encoding: &mut &'a [u8]) -> Result<DatagramFrame<&'a [u8]>, ReadError> {
    let mut frames = Frames::new(*encoding, PhantomData::<List![super::Part]>);
    let item = frames.next().only_part();
    *encoding = frames.into_remainder();
    item.expect("the encoding is not empty")
}

fn datagram_frame<D: Buf>(
    width: Option<VarIntWidth>,
    data: D,
) -> Result<DatagramFrame<D>, super::DatagramFrameError> {
    DatagramFrame::new(width.map_or(Either::Left(NoLength), Either::Right), data)
}

/// Writes `frame`, reads it back and returns the encoding.
fn assert_round_trip(frame: DatagramFrame<&[u8]>) -> Vec<u8> {
    let mut written = Vec::new();
    write_datagram_frame(&mut written, frame);
    assert_eq!(written.len(), frame.encoded_len());
    let mut input = written.as_slice();
    assert_eq!(read(&mut input).unwrap(), frame);
    assert!(input.is_empty());
    written
}

#[test]
fn round_trips_with_and_without_length() {
    let with = assert_round_trip(datagram_frame(Some(VarIntWidth::One), &b"datagram"[..]).unwrap());
    assert_eq!(with[..2], [0x31, 0x08]);
    let long =
        assert_round_trip(datagram_frame(Some(VarIntWidth::Four), &b"datagram"[..]).unwrap());
    assert_eq!(long[..5], [0x31, 0x80, 0, 0, 0x08]);
    let without = assert_round_trip(datagram_frame(None, &b"to the end"[..]).unwrap());
    assert_eq!(without[0], 0x30);
    // An empty DATAGRAM without a Length field is the type alone.
    let mut input = &[0x30][..];
    assert_eq!(
        read(&mut input).unwrap(),
        DatagramFrame::without_length(&b""[..]).into()
    );
    // Reading keeps which of the two types it was.
    for (encoding, length) in [
        (&with, Either::Right(VarIntWidth::One)),
        (&long, Either::Right(VarIntWidth::Four)),
        (&without, Either::Left(NoLength)),
    ] {
        let mut input = encoding.as_slice();
        assert_eq!(read(&mut input).unwrap().length(), length);
    }
}

#[test]
fn each_kind_of_length_field_writes_its_type() {
    let with = DatagramFrame::with_length(VarIntWidth::Two, &b"hi"[..]).unwrap();
    let without = DatagramFrame::without_length(&b"hi"[..]);
    assert_eq!(with.type_value(), VarInt::from(0x31u8));
    assert_eq!(without.type_value(), VarInt::from(0x30u8));
    let mut written = Vec::new();
    write_datagram_frame_with_length(&mut written, with);
    assert_eq!(written, [0x31, 0x40, 0x02, b'h', b'i']);
    assert_eq!(with.encoded_len(), written.len());
    let mut written = Vec::new();
    write_datagram_frame_without_length(&mut written, without);
    assert_eq!(written, [0x30, b'h', b'i']);
    assert_eq!(without.encoded_len(), written.len());
    // Both convert into the frame that reading gives, which writes the
    // same bytes.
    for (frame, length) in [
        (DatagramFrame::from(with), Either::Right(VarIntWidth::Two)),
        (DatagramFrame::from(without), Either::Left(NoLength)),
    ] {
        assert_eq!(frame.length(), length);
        assert_eq!(frame, DatagramFrame::new(length, &b"hi"[..]).unwrap());
        let mut written = Vec::new();
        write_datagram_frame(&mut written, frame);
        let mut input = written.as_slice();
        assert_eq!(read(&mut input).unwrap(), frame);
    }
}

#[test]
fn narrow_length_fields_are_rejected() {
    let data = [0; 64];
    let expected = LengthError::check(64, VarIntWidth::One).unwrap_err();
    assert_eq!(
        DatagramFrame::with_length(VarIntWidth::One, &data[..]),
        Err(expected.into())
    );
    assert_eq!(
        DatagramFrame::new(Either::Right(VarIntWidth::One), &data[..]),
        Err(expected.into())
    );
    // Without a Length field, the width does not constrain the data.
    let frame = DatagramFrame::without_length(&data[..]);
    assert_eq!(*frame.data(), &data[..]);
    let frame = DatagramFrame::new(Either::Left(NoLength), &data[..]).unwrap();
    assert_eq!(*frame.data(), &data[..]);
}

#[test]
fn constructors_state_the_length_field_in_the_type() {
    let with: DatagramFrame<&[u8], VarIntWidth> =
        DatagramFrame::with_length(VarIntWidth::Two, &b"hi"[..]).unwrap();
    assert_eq!(with.length(), VarIntWidth::Two);
    let without: DatagramFrame<&[u8], NoLength> = DatagramFrame::without_length(&b"hi"[..]);
    assert_eq!(without.length(), NoLength);
    let read: DatagramFrame<&[u8]> =
        DatagramFrame::new(Either::Right(VarIntWidth::Two), &b"hi"[..]).unwrap();
    assert_eq!(read, with.into());
    let read: DatagramFrame<&[u8]> =
        DatagramFrame::new(Either::Left(NoLength), &b"hi"[..]).unwrap();
    assert_eq!(read, without.into());
}

#[test]
fn every_kind_of_length_field_writes_the_same_frame() {
    let with = DatagramFrame::with_length(VarIntWidth::Two, &b"hi"[..]).unwrap();
    let without = DatagramFrame::without_length(&b"hi"[..]);
    for (width, type_value, encoded_len) in [(Some(VarIntWidth::Two), 0x31u8, 5), (None, 0x30, 3)] {
        let read: DatagramFrame<&[u8]> = match width {
            Some(_) => with.into(),
            None => without.into(),
        };
        let swapped: DatagramFrame<&[u8], Either<VarIntWidth, NoLength>> = match width {
            Some(_) => with.into(),
            None => without.into(),
        };
        assert_eq!(
            swapped.length(),
            width.map_or(Either::Right(NoLength), Either::Left)
        );
        assert_eq!(swapped.type_value(), VarInt::from(type_value));
        assert_eq!(read.type_value(), VarInt::from(type_value));
        assert_eq!(swapped.encoded_len(), encoded_len);
        assert_eq!(read.encoded_len(), encoded_len);
        assert_eq!(DatagramFrame::<_>::from(swapped), read);
        assert_eq!(
            DatagramFrame::<_, Either<VarIntWidth, NoLength>>::from(read),
            swapped
        );
    }
}

#[test]
fn either_kinds_convert_to_either_of_frames_in_the_same_order() {
    let with = DatagramFrame::with_length(VarIntWidth::Two, &b"hi"[..]).unwrap();
    let without = DatagramFrame::without_length(&b"hi"[..]);

    // `Either<NoLength, VarIntWidth>`, as read.
    let read: DatagramFrame<&[u8]> = without.into();
    let split: Either<DatagramFrame<_, NoLength>, DatagramFrame<_, VarIntWidth>> = read.into();
    assert_eq!(split, Either::Left(without));
    assert_eq!(DatagramFrame::from(split), read);
    let read: DatagramFrame<&[u8]> = with.into();
    let split: Either<DatagramFrame<_, NoLength>, DatagramFrame<_, VarIntWidth>> = read.into();
    assert_eq!(split, Either::Right(with));
    assert_eq!(DatagramFrame::from(split), read);

    // `Either<VarIntWidth, NoLength>`, the other order.
    let swapped: DatagramFrame<&[u8], Either<VarIntWidth, NoLength>> = with.into();
    let split: Either<DatagramFrame<_, VarIntWidth>, DatagramFrame<_, NoLength>> = swapped.into();
    assert_eq!(split, Either::Left(with));
    assert_eq!(DatagramFrame::from(split), swapped);
    let swapped: DatagramFrame<&[u8], Either<VarIntWidth, NoLength>> = without.into();
    let split: Either<DatagramFrame<_, VarIntWidth>, DatagramFrame<_, NoLength>> = swapped.into();
    assert_eq!(split, Either::Right(without));
    assert_eq!(DatagramFrame::from(split), swapped);
}

#[test]
fn the_part_claims_only_its_frame_types() {
    for value in [0x30u8, 0x31] {
        assert_eq!(
            super::Part::type_value_of(VarInt::from(value)).map(super::Part::kind_of),
            Some(super::FrameType::Datagram)
        );
        assert!(super::Part::FRAME_TYPE_VALUES.contains(VarInt::from(value)));
    }
    for value in (0..0x30u8).chain(0x32..=0x3f) {
        assert_eq!(
            super::Part::type_value_of(VarInt::from(value)).map(super::Part::kind_of),
            None,
            "{value:#x}"
        );
        assert!(!super::Part::FRAME_TYPE_VALUES.contains(VarInt::from(value)));
    }
    // PING is a frame of version 1, unknown here.
    let mut input = &[0x01][..];
    assert!(matches!(
        read(&mut input),
        Err(ReadFrameError::UnknownType { frame_type }) if frame_type == VarInt::from(1u8)
    ));
}

#[test]
fn the_kind_is_that_of_rfc_9221() {
    use sakuya_wire_v1::frame::write::{
        DelimitedFrame, FlightClass, FlightClassType, FrameProperties,
    };

    let kind = DatagramFrame::without_length(&b""[..]).frame_type();
    assert!(kind.is_ack_eliciting());
    assert!(kind.counts_in_flight());
    assert!(!kind.is_probing());
    assert!(kind.receivable_by(Role::Client) && kind.receivable_by(Role::Server));
    for (level, allowed) in [
        (EncryptionLevel::Initial, false),
        (EncryptionLevel::ZeroRtt, true),
        (EncryptionLevel::Handshake, false),
        (EncryptionLevel::OneRtt, true),
    ] {
        assert_eq!(kind.can_appear_in(level), allowed, "{level:?}");
    }

    fn check_props<F: FrameProperties>(kind: super::FrameType) {
        assert_eq!(F::ACK_ELICITING, kind.is_ack_eliciting());
        assert_eq!(
            F::Class::FLIGHT_CLASS == FlightClass::InFlight,
            kind.counts_in_flight()
        );
    }
    check_props::<DatagramFrame<&[u8], VarIntWidth>>(kind);
    check_props::<DatagramFrame<&[u8], NoLength>>(kind);
    const {
        assert!(!DatagramFrame::<&[u8], VarIntWidth>::EXPANDS_DATAGRAM);
    }
}

#[test]
fn max_data_len_and_encoded_len_for_respect_width_boundaries() {
    assert_eq!(DatagramFrame::<&[u8], VarIntWidth>::max_data_len(0), None);
    assert_eq!(DatagramFrame::<&[u8], VarIntWidth>::max_data_len(1), None);
    assert_eq!(
        DatagramFrame::<&[u8], VarIntWidth>::max_data_len(2),
        Some(0)
    );
    assert_eq!(
        DatagramFrame::<&[u8], VarIntWidth>::max_data_len(65),
        Some(63)
    );
    assert_eq!(
        DatagramFrame::<&[u8], VarIntWidth>::max_data_len(66),
        Some(63)
    );
    assert_eq!(
        DatagramFrame::<&[u8], VarIntWidth>::max_data_len(67),
        Some(64)
    );
    for (room, expected) in [
        (16_386usize, 16_383usize),
        (16_387, 16_383),
        (16_388, 16_383),
        (16_389, 16_384),
        (1_073_741_828, 1_073_741_823),
        (1_073_741_829, 1_073_741_823),
        (1_073_741_830, 1_073_741_823),
        (1_073_741_831, 1_073_741_823),
        (1_073_741_832, 1_073_741_823),
        (1_073_741_833, 1_073_741_824),
    ] {
        let max = DatagramFrame::<&[u8], VarIntWidth>::max_data_len(room);
        assert_eq!(max, Some(expected), "room={room}");
        assert!(
            DatagramFrame::<&[u8], VarIntWidth>::encoded_len_for(expected) <= room,
            "room={room}"
        );
        assert!(
            DatagramFrame::<&[u8], VarIntWidth>::encoded_len_for(expected + 1) > room,
            "room={room}"
        );
    }
    assert_eq!(DatagramFrame::<&[u8], VarIntWidth>::encoded_len_for(0), 2);
    assert_eq!(DatagramFrame::<&[u8], VarIntWidth>::encoded_len_for(63), 65);
    assert_eq!(DatagramFrame::<&[u8], VarIntWidth>::encoded_len_for(64), 67);
    assert_eq!(
        DatagramFrame::<&[u8], VarIntWidth>::encoded_len_for(16_383),
        16_386
    );
    assert_eq!(
        DatagramFrame::<&[u8], VarIntWidth>::encoded_len_for(16_384),
        16_389
    );
}

#[test]
fn failures_hold_the_frame_type() {
    for (encoding, value) in [(&[0x31][..], 0x31u8), (&[0x31, 0x05, b'x'][..], 0x31)] {
        let mut input = encoding;
        let error = read(&mut input).unwrap_err();
        assert!(error.is_incomplete(), "{error:?}");
        assert_eq!(error.frame_type(), Some(VarInt::from(value)));
    }
    let mut input = &[0x31, 0x05, b'x'][..];
    assert!(matches!(
        read(&mut input),
        Err(ReadFrameError::Fields {
            source: PartsError(Sum1::V0(super::codec::ReadDatagramFrameError::Data { .. })),
        })
    ));
    let mut input = &[0x31][..];
    let Err(ReadFrameError::Fields {
        source: PartsError(Sum1::V0(source)),
    }) = read(&mut input)
    else {
        panic!()
    };
    assert_eq!(source.frame_type(), VarInt::from(0x31u8));
}

// A finite sequence of one-byte chunks, with no allocation per chunk.
#[derive(Debug, PartialEq, Eq)]
struct Segments(usize);
impl bytes::Buf for Segments {
    fn remaining(&self) -> usize {
        self.0
    }
    fn chunk(&self) -> &[u8] {
        if self.0 == 0 { &[] } else { &[0] }
    }
    fn advance(&mut self, count: usize) {
        assert!(count <= self.0);
        self.0 -= count;
    }
}

#[test]
fn the_full_frame_must_fit_even_without_a_length_field() {
    let max = usize::MAX;
    let frame = DatagramFrame::try_without_length(Segments(max - 1)).unwrap();
    assert_eq!(frame.encoded_len(), max);
    let expected = super::DatagramFrameError::EncodedLength {
        data_len: max,
        header_len: 1,
    };
    assert_eq!(
        DatagramFrame::try_without_length(Segments(max)),
        Err(expected)
    );
    assert_eq!(
        DatagramFrame::new(Either::Left(NoLength), Segments(max)),
        Err(expected)
    );
    #[cfg(target_pointer_width = "32")]
    assert_eq!(
        DatagramFrame::with_length(VarIntWidth::Eight, Segments(max)),
        Err(super::DatagramFrameError::EncodedLength {
            data_len: max,
            header_len: 9
        })
    );
}

impl nitori_bytes::SplitTo for Segments {
    fn split_to(&mut self, at: usize) -> Result<Self, nitori_bytes::SplitToError> {
        nitori_bytes::SplitToError::check(at, self.0)?;
        self.advance(at);
        Ok(Self(at))
    }
}

#[test]
fn a_separate_type_byte_still_counts_towards_the_frame_size() {
    let value = VarInt::from(0x30u8);
    let kind = super::Part::type_value_of(value).unwrap();
    let error = super::Part::read_run(&mut Segments(usize::MAX), kind).unwrap_err();
    assert_eq!(error.frame_type(), value);
    assert!(!error.is_incomplete());
    assert!(matches!(
        error,
        super::codec::ReadDatagramFrameError::FrameSize {
            source: super::DatagramFrameError::EncodedLength {
                data_len: usize::MAX,
                header_len: 1
            },
            ..
        }
    ));
}
