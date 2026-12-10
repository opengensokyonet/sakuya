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
use nitori_io::SplitTo;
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
/// there is one; [`without_length`](DatagramFrame::without_length) accepts any
/// data. So every value writes an encoding that reads back to the same
/// value; the fields are read through methods of the same names.
/// `D` holds the data: the type of the source for a frame that was read,
/// any [`Buf`] for one to write.
///
/// [RFC 9221 §4]: https://www.rfc-editor.org/rfc/rfc9221.html#section-4
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DatagramFrame<D, L = Either<NoLength, VarIntWidth>> {
    length: L,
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
            data: self.data,
        }
    }
}

impl<D: Buf, L: LengthKind> DatagramFrame<D, L> {
    /// The number of bytes the write functions of [`codec`] write.
    pub fn encoded_len(&self) -> usize {
        1 + length_width(self.length).map_or(0, VarIntWidth::encoded_len) + self.data.remaining()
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

impl<D: Buf> DatagramFrame<D, VarIntWidth> {
    /// The DATAGRAM frame with a Length field of width `width` and `data`.
    ///
    /// # Errors
    ///
    /// [`LengthError`] if the Length field is too narrow for the length of
    /// the data.
    pub fn with_length(width: VarIntWidth, data: D) -> Result<Self, LengthError> {
        LengthError::check(data.remaining(), width)?;
        Ok(Self {
            length: width,
            data,
        })
    }
}

impl<D: Buf> DatagramFrame<D, NoLength> {
    /// The DATAGRAM frame without a Length field and with `data`; any data
    /// is accepted.
    pub fn without_length(data: D) -> Self {
        Self {
            length: NoLength,
            data,
        }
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
    /// [`LengthError`] if there is a Length field and it is too narrow for
    /// the length of the data. Without a Length field, any data is accepted.
    pub fn new(length: Either<NoLength, VarIntWidth>, data: D) -> Result<Self, LengthError> {
        Ok(match length {
            Either::Left(NoLength) => DatagramFrame::without_length(data).into(),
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
    use nitori_io::{SplitTo, error::IncompleteError};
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
        let frame = DatagramFrame::new(length, data);
        // invariant: the Length field, if any, was read at this width, and
        // `read_payload` returns data of exactly the length it states: it
        // fails on shorter data.
        Ok(frame.unwrap_or_else(|error| unreachable!("{error}")))
    }

    /// Failures of reading a DATAGRAM frame; both are of type `0x31`, with a
    /// Length field.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_datagram_error))]
    pub enum ReadDatagramFrameError {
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
                Self::Length { .. } | Self::Data { .. } => {
                    type_var_int(type_value::DATAGRAM_WITH_LENGTH)
                }
            }
        }

        fn is_incomplete(&self) -> bool {
            match self {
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
mod tests {
    use super::{
        DatagramFrame,
        codec::{
            write_datagram_frame, write_datagram_frame_with_length,
            write_datagram_frame_without_length,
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
    ) -> Result<DatagramFrame<D>, LengthError> {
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
        let with =
            assert_round_trip(datagram_frame(Some(VarIntWidth::One), &b"datagram"[..]).unwrap());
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
            Err(expected)
        );
        assert_eq!(
            DatagramFrame::new(Either::Right(VarIntWidth::One), &data[..]),
            Err(expected)
        );
        // Without a Length field, any length can be written.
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
        for (width, type_value, encoded_len) in
            [(Some(VarIntWidth::Two), 0x31u8, 5), (None, 0x30, 3)]
        {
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
        let split: Either<DatagramFrame<_, VarIntWidth>, DatagramFrame<_, NoLength>> =
            swapped.into();
        assert_eq!(split, Either::Left(with));
        assert_eq!(DatagramFrame::from(split), swapped);
        let swapped: DatagramFrame<&[u8], Either<VarIntWidth, NoLength>> = without.into();
        let split: Either<DatagramFrame<_, VarIntWidth>, DatagramFrame<_, NoLength>> =
            swapped.into();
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
}

#[cfg(test)]
mod transport_parameter_tests {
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
        0x04, 0x01, 0x07, 0x20, 0x04, 0x80, 0x00, 0xff, 0xff, 0x0b, 0x01, 0x09, 0x3a, 0x02, 0xaa,
        0xbb, 0x0c,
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
}
