//! The DATAGRAM extension ([RFC 9221]): the DATAGRAM frame, types `0x30`
//! and `0x31` (§4).
//!
//! [`Part`] is the part of a frame set that holds this one frame. A frame
//! set without it reads types `0x30` and `0x31` as unknown Frame Types
//! ([RFC 9000 §12.4]). Reading a DATAGRAM frame checks its encoding only:
//! whether this endpoint announced support and whether the frame is larger
//! than the `max_datagram_frame_size` it announced ([RFC 9221 §3]) are for
//! the receiver of the frame to check, with [`DatagramFrame::encoded_len`].
//!
//! [`Part`] is also the part that defines the `max_datagram_frame_size`
//! transport parameter, `0x20` ([`MaxDatagramFrameSize`]). Transport
//! parameters composed without it keep the parameter as an unknown one.
//!
//! ```
//! use core::marker::PhantomData;
//! use sakuya_wire::{
//!     parts::{List, get, uninject},
//! };
//! use sakuya_wire_v1::assert_frame_types_disjoint;
//! use sakuya_wire_v1::{
//!     frame::{FrameRun, set::Frames},
//! };
//! use sakuya_wire_v1 as v1;
//! use sakuya_wire_datagram as datagram;
//!
//! type Set = List![v1::Part, datagram::Part];
//! assert_frame_types_disjoint!(Set);
//!
//! // A DATAGRAM frame with a Length field, then PING.
//! let payload = [0x31, 0x02, b'h', b'i', 0x01];
//! let mut frames = Frames::new(&payload[..], PhantomData::<Set>);
//! let Some(Ok(run)) = frames.next() else { panic!() };
//! let Ok(frame) = uninject::<datagram::DatagramFrame<&[u8]>, _, _>(run) else { panic!() };
//! assert_eq!(*frame.data(), b"hi");
//! assert_eq!(frame.encoded_len(), 4);
//! let Some(Ok(run)) = frames.next() else { panic!() };
//! assert!(matches!(get::<FrameRun<&[u8]>, _, _>(&run), Some(FrameRun::Ping(_))));
//! ```
//!
//! ```
//! use core::marker::PhantomData;
//! use sakuya_wire::parts::List;
//! use sakuya_var_int::VarInt;
//! use sakuya_wire_v1::assert_parameters_distinct;
//! use sakuya_wire_v1::{
//!     role::Role,
//!     transport_parameters::{
//!         TransportParameterList,
//!         TransportParameterSpace,
//!         codec::read_transport_parameters,
//!         integer::InitialMaxData,
//!     },
//! };
//! use sakuya_wire_v1 as v1;
//! use sakuya_wire_datagram::{self as datagram, MaxDatagramFrameSize};
//!
//! type Parts = List![v1::Part, datagram::Part];
//! assert_parameters_distinct!(TransportParameterSpace, TransportParameterList<Parts>);
//!
//! // initial_max_data 7, then max_datagram_frame_size 65535.
//! let mut encoding = &[0x04, 0x01, 0x07, 0x20, 0x04, 0x80, 0x00, 0xff, 0xff][..];
//! let parameters =
//!     read_transport_parameters(&mut encoding, Role::Client, PhantomData::<Parts>).unwrap();
//! let size = parameters.get::<MaxDatagramFrameSize, _>().unwrap();
//! assert_eq!(size.get(), VarInt::from(65535u16));
//! assert_eq!(parameters.get::<InitialMaxData, _>().unwrap().get(), VarInt::from(7u8));
//! assert!(parameters.unknown.is_empty());
//! ```
//!
//! [RFC 9221]: https://www.rfc-editor.org/rfc/rfc9221.html
//! [RFC 9221 §3]: https://www.rfc-editor.org/rfc/rfc9221.html#section-3
//! [RFC 9000 §12.4]: https://www.rfc-editor.org/rfc/rfc9000.html#section-12.4
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use self::codec::read_datagram_frame;
use bytes::{Buf, BytesMut};
use core::ops::RangeInclusive;
use either::Either;
use nitori_bytes::SplitTo;
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire::parts::{In, List, List0};
use sakuya_wire_v1::frame::write::{
    DelimitedFrame, FrameProperties, InFlightClass, ToPacketEndFrame, ack_eliciting,
    counts_in_flight,
};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::set::{FrameKind, FrameSetPart, FrameTypeValues},
    role::Role,
    transport_parameters::{
        RememberedForZeroRtt, SentBy, TransportParameterSpace, integer::integer_transport_parameter,
    },
};
use sakuya_wire_v1::{
    frame::{
        Head, LengthError, LengthKind, NoLength, length_field_len, length_width,
        max_len_with_length_field, type_var_int,
    },
    parameters::{ParameterOffset, ParametersPart},
};

/// Frame Type values.
mod type_value {
    pub(super) const DATAGRAM: u32 = 0x30;
    pub(super) const DATAGRAM_WITH_LENGTH: u32 = 0x31;
}

/// The DATAGRAM extension as a part.
///
/// As a part of a frame set it holds the DATAGRAM frame: frames
/// [`DatagramFrame`], of the kind [`FrameType`], read with the failures
/// [`codec::ReadDatagramFrameError`]. It claims the Frame Types `0x30` and
/// `0x31`. Its transport parameter type is [`MaxDatagramFrameSize`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Part;

impl ParametersPart<TransportParameterSpace> for Part {
    type Parameters = List![MaxDatagramFrameSize];
}

impl ParameterOffset<TransportParameterSpace, MaxDatagramFrameSize> for Part {
    type Offset = List0;
    type LocalIndex = In<0>;
}

/// `max_datagram_frame_size`, `0x20` ([RFC 9221 §3]): the largest DATAGRAM
/// frame the endpoint is willing to receive, in bytes, counting the Frame
/// Type, the Length and the data.
///
/// A value other than 0 states that the endpoint supports receiving
/// DATAGRAM frames. An absent parameter is 0: no support. Its value is one
/// variable-length integer, read and written by the functions of
/// [`integer::codec`](sakuya_wire_v1::transport_parameters::integer::codec).
///
/// Storing it for 0-RTT is optional. A client that stores it can send
/// DATAGRAM frames in 0-RTT packets, and checks that the value the server
/// sends in the handshake is not smaller; a server that accepts 0-RTT data
/// sends a value not smaller than the one it stored.
///
/// [RFC 9221 §3]: https://www.rfc-editor.org/rfc/rfc9221.html#section-3
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MaxDatagramFrameSize(VarInt);

impl MaxDatagramFrameSize {
    /// The parameter with `size`.
    pub const fn new(size: VarInt) -> Self {
        Self(size)
    }

    /// The size in bytes.
    pub const fn get(self) -> VarInt {
        self.0
    }
}

impl From<VarInt> for MaxDatagramFrameSize {
    fn from(size: VarInt) -> Self {
        Self(size)
    }
}

impl From<MaxDatagramFrameSize> for VarInt {
    fn from(parameter: MaxDatagramFrameSize) -> Self {
        parameter.0
    }
}

integer_transport_parameter!(
    MaxDatagramFrameSize,
    0x20,
    SentBy::Either,
    RememberedForZeroRtt::Optional
);

impl FrameSetPart for Part {
    type Run<D> = DatagramFrame<D>;
    type Kind = FrameType;
    type TypeValue = DatagramTypeValue;
    type FieldsError = codec::ReadDatagramFrameError;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues =
        &FrameTypeValues::new(&[RangeInclusive::new(
            VarInt::from_u32(type_value::DATAGRAM),
            VarInt::from_u32(type_value::DATAGRAM_WITH_LENGTH),
        )]);

    fn type_value_of(value: VarInt) -> Option<DatagramTypeValue> {
        DatagramTypeValue::new(value)
    }

    fn kind_of(_type_value: DatagramTypeValue) -> FrameType {
        FrameType::Datagram
    }

    fn run_kind<D>(_run: &DatagramFrame<D>) -> FrameType {
        FrameType::Datagram
    }

    fn read_run<S: Buf + SplitTo>(
        source: &mut S,
        type_value: DatagramTypeValue,
    ) -> Result<DatagramFrame<S>, codec::ReadDatagramFrameError> {
        read_datagram_frame(source, type_value)
    }
}

/// The kind of a frame of this extension: DATAGRAM, its only frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameType {
    /// DATAGRAM, `0x30` and `0x31`.
    Datagram,
}

impl FrameKind for FrameType {
    /// 0-RTT and 1-RTT, as STREAM ([RFC 9221 §3]).
    ///
    /// [RFC 9221 §3]: https://www.rfc-editor.org/rfc/rfc9221.html#section-3
    fn can_appear_in(self, level: EncryptionLevel) -> bool {
        matches!(level, EncryptionLevel::ZeroRtt | EncryptionLevel::OneRtt)
    }

    /// DATAGRAM frames are ack-eliciting ([RFC 9221 §5.2]).
    ///
    /// [RFC 9221 §5.2]: https://www.rfc-editor.org/rfc/rfc9221.html#section-5.2
    fn is_ack_eliciting(self) -> bool {
        match self {
            Self::Datagram => ack_eliciting::<DatagramFrame<()>>(),
        }
    }

    /// As every ack-eliciting frame ([RFC 9002 §2]).
    ///
    /// [RFC 9002 §2]: https://www.rfc-editor.org/rfc/rfc9002.html#section-2
    fn counts_in_flight(self) -> bool {
        match self {
            Self::Datagram => counts_in_flight::<DatagramFrame<()>>(),
        }
    }

    fn is_probing(self) -> bool {
        false
    }

    /// Either endpoint can send DATAGRAM frames.
    fn receivable_by(self, _role: Role) -> bool {
        true
    }
}

/// A DATAGRAM frame ([RFC 9221 §4]): type `0x31` with a Length field, `0x30`
/// without.
///
/// The Length field holds the length of the data, so only its width is
/// stored. `L` states the Length field, as a [`LengthKind`]: [`VarIntWidth`]
/// for a frame with a Length field of that width, [`NoLength`] for one
/// without, whose data extends to the end of the packet, and
/// [`Either<NoLength, VarIntWidth>`](Either) or
/// [`Either<VarIntWidth, NoLength>`](Either) for either of the two. Reading
/// gives `DatagramFrame<D>`, the default, `Either<NoLength, VarIntWidth>`. `From`
/// converts the two single kinds into either `Either` kind, a frame of an
/// `Either` kind into an `Either` of frames of its two kinds in the same
/// order and back, and one `Either` kind into the other.
///
/// [`with_length`](DatagramFrame::with_length) checks that the Length field can
/// state the length of the data, and [`new`](DatagramFrame::new) does so when
/// there is one. [`try_without_length`](DatagramFrame::try_without_length)
/// checks that the complete frame fits in `usize`, even for segmented data.
/// Every value writes an encoding that reads back to the same
/// value; the fields are read through methods of the same names.
/// `D` holds the data: the type of the source for a frame that was read,
/// any [`Buf`] for one to write.
///
/// [RFC 9221 §4]: https://www.rfc-editor.org/rfc/rfc9221.html#section-4
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DatagramFrame<D, L = Either<NoLength, VarIntWidth>> {
    length: L,
    encoded_len: usize,
    data: D,
}

impl<D, L: LengthKind> DatagramFrame<D, L> {
    /// The Length field, present in type `0x31`: its width, since the field
    /// holds the length of the data, or [`NoLength`] without it, in type
    /// `0x30`, when the data extends to the end of the packet.
    pub const fn length(&self) -> L {
        self.length
    }

    /// The application data.
    pub const fn data(&self) -> &D {
        &self.data
    }

    /// Takes the application data.
    pub fn into_data(self) -> D {
        self.data
    }

    /// The Frame Type value: `0x31` with a Length field, `0x30` without.
    pub fn type_value(&self) -> VarInt {
        type_var_int(if length_width(self.length).is_some() {
            type_value::DATAGRAM_WITH_LENGTH
        } else {
            type_value::DATAGRAM
        })
    }
}

impl<D, L> DatagramFrame<D, L> {
    /// The kind of the frame, [`FrameType::Datagram`].
    pub const fn frame_type(&self) -> FrameType {
        FrameType::Datagram
    }

    /// The same frame with the Length field stated as `length`, which states
    /// the same field.
    fn restate_length<M>(self, length: M) -> DatagramFrame<D, M> {
        DatagramFrame {
            length,
            encoded_len: self.encoded_len,
            data: self.data,
        }
    }
}

impl<D: Buf, L: LengthKind> DatagramFrame<D, L> {
    /// The number of bytes the write functions of [`codec`] write.
    pub fn encoded_len(&self) -> usize {
        self.encoded_len
    }

    /// The fields before the data.
    fn head(&self) -> Head<9> {
        let head = Head::new(self.type_value());
        let head = match length_width(self.length) {
            Some(width) => {
                // invariant: `DatagramFrame::with_length` / `new` checked that
                // `self.data.remaining()` fits `VarInt` and `width`.
                let length = VarInt::try_from(self.data.remaining())
                    .ok()
                    .and_then(|value| VarIntField::new(value, width).ok())
                    .expect("the frame holds a valid length field");
                head.and_then(|head| head.field(length))
            }
            None => head,
        };
        // invariant: `9` is the longest encoding of the frame's fields here,
        // so they fit.
        head.expect("the head holds the fields")
    }
}

impl<D> DatagramFrame<D, VarIntWidth> {
    /// The largest data length for which a DATAGRAM frame with a Length field
    /// takes at most `room` bytes, or `None` if not even an empty frame fits.
    ///
    /// The length accounts for the Length field growing with the data: a frame
    /// with that much data and the shortest Length field,
    /// [`VarIntWidth::shortest`] of the length, fits `room`.
    pub fn max_data_len(room: usize) -> Option<usize> {
        max_len_with_length_field(1, usize::MAX, room)
    }

    /// The encoded length of a DATAGRAM frame with `data_len` bytes of data
    /// and the shortest Length field for that length.
    ///
    /// A length above 2<sup>62</sup> − 1 counts as the longest Length field
    /// encoding ([`VarInt::MAX_ENCODED_LEN`]).
    pub fn encoded_len_for(data_len: usize) -> usize {
        (1 + length_field_len(data_len)).saturating_add(data_len)
    }
}

/// A DATAGRAM frame cannot represent its payload or its full encoded size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, snafu::Snafu)]
pub enum DatagramFrameError {
    /// The Length field is too narrow.
    #[snafu(transparent)]
    Length {
        /// The payload length and field width.
        source: LengthError,
    },
    /// The payload and header together exceed `usize::MAX`.
    #[snafu(display(
        "DATAGRAM payload of {data_len} bytes plus {header_len} header bytes exceeds usize"
    ))]
    EncodedLength {
        /// Payload bytes.
        data_len: usize,
        /// Frame Type and Length bytes.
        header_len: usize,
    },
}

fn frame_len(data_len: usize, header_len: usize) -> Result<usize, DatagramFrameError> {
    data_len
        .checked_add(header_len)
        .ok_or(DatagramFrameError::EncodedLength {
            data_len,
            header_len,
        })
}

impl<D: Buf> DatagramFrame<D, VarIntWidth> {
    /// The DATAGRAM frame with a Length field of width `width` and `data`.
    ///
    /// # Errors
    ///
    /// The payload must fit the Length field and the frame must fit in `usize`.
    pub fn with_length(width: VarIntWidth, data: D) -> Result<Self, DatagramFrameError> {
        let len = data.remaining();
        LengthError::check(len, width)?;
        Ok(Self {
            length: width,
            encoded_len: frame_len(len, 1 + width.encoded_len())?,
            data,
        })
    }
}

impl<D: Buf> DatagramFrame<D, NoLength> {
    /// A frame without a Length field for a slice, [`bytes::Bytes`] or
    /// [`BytesMut`]. For other buffers use [`Self::try_without_length`].
    pub fn without_length(data: D) -> Self
    where
        D: sakuya_wire::header::ContiguousPayload,
    {
        // A slice has at most isize::MAX bytes.
        Self {
            length: NoLength,
            encoded_len: data.as_ref().len() + 1,
            data,
        }
    }

    /// A DATAGRAM frame without a Length field, for any buffer.
    ///
    /// # Errors
    ///
    /// The data and the one-byte Frame Type must fit together in `usize`.
    pub fn try_without_length(data: D) -> Result<Self, DatagramFrameError> {
        Ok(Self {
            length: NoLength,
            encoded_len: frame_len(data.remaining(), 1)?,
            data,
        })
    }
}

impl<D: Buf> DatagramFrame<D> {
    /// The DATAGRAM frame with `data`, with or without a Length field as
    /// `length` states: [`with_length`](DatagramFrame::with_length) or
    /// [`without_length`](DatagramFrame::without_length), as a frame that was
    /// read.
    ///
    /// # Errors
    ///
    /// The payload must fit any Length field and the frame must fit in `usize`.
    pub fn new(length: Either<NoLength, VarIntWidth>, data: D) -> Result<Self, DatagramFrameError> {
        Ok(match length {
            Either::Left(NoLength) => DatagramFrame::try_without_length(data)?.into(),
            Either::Right(width) => DatagramFrame::with_length(width, data)?.into(),
        })
    }
}

impl<D> From<DatagramFrame<D, VarIntWidth>> for DatagramFrame<D, Either<NoLength, VarIntWidth>> {
    /// The same frame, which has a Length field.
    fn from(frame: DatagramFrame<D, VarIntWidth>) -> Self {
        let length = Either::Right(frame.length);
        frame.restate_length(length)
    }
}

impl<D> From<DatagramFrame<D, NoLength>> for DatagramFrame<D, Either<NoLength, VarIntWidth>> {
    /// The same frame, which has no Length field.
    fn from(frame: DatagramFrame<D, NoLength>) -> Self {
        let length = Either::Left(frame.length);
        frame.restate_length(length)
    }
}

impl<D> From<DatagramFrame<D, VarIntWidth>> for DatagramFrame<D, Either<VarIntWidth, NoLength>> {
    /// The same frame, which has a Length field.
    fn from(frame: DatagramFrame<D, VarIntWidth>) -> Self {
        let length = Either::Left(frame.length);
        frame.restate_length(length)
    }
}

impl<D> From<DatagramFrame<D, NoLength>> for DatagramFrame<D, Either<VarIntWidth, NoLength>> {
    /// The same frame, which has no Length field.
    fn from(frame: DatagramFrame<D, NoLength>) -> Self {
        let length = Either::Right(frame.length);
        frame.restate_length(length)
    }
}

impl<D, A, B> From<DatagramFrame<D, Either<A, B>>>
    for Either<DatagramFrame<D, A>, DatagramFrame<D, B>>
where
    A: LengthKind,
    B: LengthKind,
    Either<A, B>: LengthKind,
{
    /// The same frame as the side of `Either` that its Length field is on:
    /// `DatagramFrame<D, Either<A, B>>` becomes
    /// `Either<DatagramFrame<D, A>, DatagramFrame<D, B>>`, in the same order.
    fn from(frame: DatagramFrame<D, Either<A, B>>) -> Self {
        match frame.length {
            Either::Left(length) => Either::Left(frame.restate_length(length)),
            Either::Right(length) => Either::Right(frame.restate_length(length)),
        }
    }
}

impl<D, A, B> From<Either<DatagramFrame<D, A>, DatagramFrame<D, B>>>
    for DatagramFrame<D, Either<A, B>>
where
    A: LengthKind,
    B: LengthKind,
    Either<A, B>: LengthKind,
{
    /// The frame on either side, with its Length field on the same side:
    /// `Either<DatagramFrame<D, A>, DatagramFrame<D, B>>` becomes
    /// `DatagramFrame<D, Either<A, B>>`, in the same order.
    fn from(frame: Either<DatagramFrame<D, A>, DatagramFrame<D, B>>) -> Self {
        match frame {
            Either::Left(frame) => {
                let length = Either::Left(frame.length);
                frame.restate_length(length)
            }
            Either::Right(frame) => {
                let length = Either::Right(frame.length);
                frame.restate_length(length)
            }
        }
    }
}

impl<D> From<DatagramFrame<D, Either<NoLength, VarIntWidth>>>
    for DatagramFrame<D, Either<VarIntWidth, NoLength>>
{
    /// The same frame, with the sides of `Either` swapped.
    fn from(frame: DatagramFrame<D, Either<NoLength, VarIntWidth>>) -> Self {
        let length = frame.length.flip();
        frame.restate_length(length)
    }
}

impl<D> From<DatagramFrame<D, Either<VarIntWidth, NoLength>>>
    for DatagramFrame<D, Either<NoLength, VarIntWidth>>
{
    /// The same frame, with the sides of `Either` swapped.
    fn from(frame: DatagramFrame<D, Either<VarIntWidth, NoLength>>) -> Self {
        let length = frame.length.flip();
        frame.restate_length(length)
    }
}

/// The Frame Type value of a DATAGRAM frame: `0x30`, or `0x31` with a Length
/// field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DatagramTypeValue(VarInt);

impl DatagramTypeValue {
    /// The Frame Type value `value` if it is that of a DATAGRAM frame, and
    /// `None` otherwise.
    const fn new(value: VarInt) -> Option<Self> {
        if value.get() == type_value::DATAGRAM as u64
            || value.get() == type_value::DATAGRAM_WITH_LENGTH as u64
        {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The Frame Type value.
    pub const fn get(self) -> VarInt {
        self.0
    }

    /// Whether the type is `0x31`, with a Length field.
    const fn has_length(self) -> bool {
        self.0.get() == type_value::DATAGRAM_WITH_LENGTH as u64
    }
}

impl From<DatagramTypeValue> for VarInt {
    fn from(value: DatagramTypeValue) -> Self {
        value.0
    }
}

// ---- writing into a packet ----

/// DATAGRAM frames count in flight and elicit an acknowledgment
/// ([RFC 9221 §5.2], [RFC 9002 §2]).
///
/// [RFC 9221 §5.2]: https://www.rfc-editor.org/rfc/rfc9221.html#section-5.2
/// [RFC 9002 §2]: https://www.rfc-editor.org/rfc/rfc9002.html#section-2
impl<D, L> FrameProperties for DatagramFrame<D, L> {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

/// A DATAGRAM frame with a Length field may be followed by more frames.
impl<D: Buf> DelimitedFrame for DatagramFrame<D, VarIntWidth> {
    fn encoded_len(&self) -> usize {
        DatagramFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_datagram_frame_with_length(buffer, self);
    }
}

/// A DATAGRAM frame without a Length field extends to the end of the
/// packet.
impl<D: Buf> ToPacketEndFrame for DatagramFrame<D, NoLength> {
    fn encoded_len(&self) -> usize {
        DatagramFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_datagram_frame_without_length(buffer, self);
    }
}

pub mod codec {
    //! Writing DATAGRAM frames; reading is part of
    //! [`Frames`](sakuya_wire_v1::frame::set::Frames) over a frame set that has
    //! [`Part`](super::Part).
    //!
    //! There is a write function for each kind of Length field:
    //! [`write_datagram_frame_with_length`] for `DatagramFrame<D, VarIntWidth>`,
    //! [`write_datagram_frame_without_length`] for `DatagramFrame<D, NoLength>`, and
    //! [`write_datagram_frame`] for `DatagramFrame<D>`, which writes as one of the two.

    use super::{DatagramFrame, DatagramTypeValue, type_value};
    use bytes::{Buf, BufMut};
    use either::Either;
    use nitori_bytes::SplitTo;
    use nitori_io::error::IncompleteError;
    use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
    use sakuya_wire::source::{read_payload, read_payload_to_end};
    use sakuya_wire_v1::frame::{NoLength, read_field, type_var_int};
    use sakuya_wire_v1::{frame::set::FrameFieldsError, transport_error::TransportErrorCode};
    use snafu::{ResultExt, Snafu};

    /// Reads the fields that follow the Frame Type `frame_type`, and the data
    /// as one piece of the source: of the Length field's length in type
    /// `0x31`, or to the end of the source.
    pub(super) fn read_datagram_frame<S: Buf + SplitTo>(
        src: &mut S,
        frame_type: DatagramTypeValue,
    ) -> Result<DatagramFrame<S>, ReadDatagramFrameError> {
        let (length, data) = if frame_type.has_length() {
            let length: VarIntField<VarInt> =
                read_field(src).context(read_datagram_error::LengthSnafu)?;
            let data_len = usize::try_from(length.get().get()).unwrap_or(usize::MAX);
            let data = read_payload(src, data_len).context(read_datagram_error::DataSnafu)?;
            (Either::Right(length.width()), data)
        } else {
            (Either::Left(NoLength), read_payload_to_end(src))
        };
        // A caller of FrameSetPart::read_run can pass the Frame Type
        // separately, so the source alone need not leave room for it.
        DatagramFrame::new(length, data).context(read_datagram_error::FrameSizeSnafu { frame_type })
    }

    /// Failures of reading a DATAGRAM frame.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_datagram_error))]
    pub enum ReadDatagramFrameError {
        /// The complete encoding, including the Frame Type, does not fit.
        #[snafu(display("DATAGRAM frame size cannot be represented"))]
        FrameSize {
            /// The type supplied separately from the source.
            frame_type: DatagramTypeValue,
            /// The unrepresentable length.
            source: crate::DatagramFrameError,
        },
        /// The Length field of type `0x31` could not be read.
        #[snafu(display("DATAGRAM Length read failed"))]
        Length {
            /// The failure of reading the field.
            source: IncompleteError,
        },
        /// The data of type `0x31` could not be read.
        #[snafu(display("DATAGRAM data read failed"))]
        Data {
            /// The failure of reading the data.
            source: IncompleteError,
        },
    }

    impl FrameFieldsError for ReadDatagramFrameError {
        fn frame_type(&self) -> VarInt {
            match self {
                Self::FrameSize { frame_type, .. } => frame_type.get(),
                Self::Length { .. } | Self::Data { .. } => {
                    type_var_int(type_value::DATAGRAM_WITH_LENGTH)
                }
            }
        }

        fn is_incomplete(&self) -> bool {
            match self {
                Self::FrameSize { .. } => false,
                Self::Length { .. } | Self::Data { .. } => true,
            }
        }

        /// FRAME_ENCODING_ERROR for every failure ([RFC 9000 §12.4]).
        ///
        /// [RFC 9000 §12.4]: https://www.rfc-editor.org/rfc/rfc9000.html#section-12.4
        fn transport_error_code(&self) -> TransportErrorCode {
            TransportErrorCode::FRAME_ENCODING_ERROR
        }
    }

    /// Writes `frame`, as [`write_datagram_frame_with_length`] or
    /// [`write_datagram_frame_without_length`] as its Length field states; its
    /// constructor checked its limits.
    ///
    /// A frame without a Length field extends to the end of the packet;
    /// nothing may be written after it.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_datagram_frame<D: Buf>(dst: &mut impl BufMut, frame: DatagramFrame<D>) {
        match frame.length {
            Either::Left(length) => {
                write_datagram_frame_without_length(dst, frame.restate_length(length));
            }
            Either::Right(length) => {
                write_datagram_frame_with_length(dst, frame.restate_length(length));
            }
        }
    }

    /// Writes `frame`, which has a Length field;
    /// [`DatagramFrame::with_length`] checked its limits.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_datagram_frame_with_length<D: Buf>(
        dst: &mut impl BufMut,
        frame: DatagramFrame<D, VarIntWidth>,
    ) {
        dst.put_slice(frame.head().as_slice());
        dst.put(frame.data);
    }

    /// Writes `frame`, which has no Length field.
    ///
    /// The frame extends to the end of the packet; nothing may be written
    /// after it.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_datagram_frame_without_length<D: Buf>(
        dst: &mut impl BufMut,
        frame: DatagramFrame<D, NoLength>,
    ) {
        dst.put_slice(frame.head().as_slice());
        dst.put(frame.data);
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod transport_parameter_tests;
