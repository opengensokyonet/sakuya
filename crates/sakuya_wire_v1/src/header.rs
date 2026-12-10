//! QUIC version 1 headers ([RFC 9000 §17]).
//!
//! A [`LongPacket`] holds what version 1 states without protection in a long
//! header packet: the first byte, the version 1 connection IDs, the packet
//! type, the token of Initial and Retry packets, and the extent of each
//! packet. Initial, 0-RTT and Handshake packets carry a Length field covering
//! the packet number and the payload, which bounds the packet within the
//! datagram ([`PacketBounds`]); a Retry packet extends to the end of the
//! datagram and ends with its 16-byte integrity tag.
//! [`codec::read_long_packet`] reads these fields after the
//! version-independent [`LongHeader`](sakuya_wire::header::LongHeader).
//!
//! A [`ShortPacket`] holds what version 1 states without protection in a
//! short header packet ([RFC 9000 §17.3]): the first byte, the version 1
//! destination connection ID, and the protected packet number and payload.
//!
//! When a Length field cannot be read or its range extends past the end of
//! the source, the boundary of the packet is unknown; the error reports this,
//! and nothing here searches the following bytes for another packet.
//!
//! A sender describes the header of an Initial, 0-RTT or Handshake packet with
//! a [`LongPacketHeader`], which [`codec::write_long_packet_header`] writes up
//! to the Packet Number field, and the header of a 1-RTT packet with a
//! [`ShortPacketHeader`], which [`codec::write_short_packet_header`] writes up
//! to the Packet Number field.
//!
//! Reading a datagram layer by layer, from the version-independent rules
//! of `sakuya_wire::header` to the version 1 layout:
//!
//! ```
//! use sakuya_wire::header::{
//!     HeaderForm,
//!     codec::{read_long_header, read_short_header, read_version_negotiation},
//! };
//! use sakuya_wire_v1::header::{self as v1, codec::read_long_packet};
//! use sakuya_wire::version::Version;
//! use sakuya_wire_v1::connection_id::ConnectionIdLength;
//!
//! fn describe(datagram: &[u8], short_dcid_len: ConnectionIdLength) -> String {
//!     let Some(&first) = datagram.first() else { return "empty".into() };
//!     let mut input = datagram;
//!     match HeaderForm::of(first) {
//!         HeaderForm::Short => match read_short_header(&mut input, u8::from(short_dcid_len)) {
//!             Ok(short) => format!("short, packet number at {}", short.version_specific_offset()),
//!             Err(error) => error.to_string(),
//!         },
//!         HeaderForm::Long => {
//!             let long = match read_long_header(&mut input) {
//!                 Ok(long) => long,
//!                 Err(error) => return error.to_string(),
//!             };
//!             match long.version() {
//!                 Version::NEGOTIATION => match read_version_negotiation(&mut input, long) {
//!                     Ok(packet) => format!("{} versions offered", packet.supported_versions().len()),
//!                     Err(error) => error.to_string(),
//!                 },
//!                 v1::VERSION => match read_long_packet(&mut input, long) {
//!                     Ok(packet) => format!("{:?} ending at {}", packet.packet_type(), packet.end()),
//!                     Err(error) => error.to_string(),
//!                 },
//!                 version => format!("unsupported version {version}"),
//!             }
//!         }
//!     }
//! }
//!
//! let len = |length| ConnectionIdLength::new(length).unwrap();
//! assert_eq!(describe(&[0x40, 0xaa, 0xbb, 0x01], len(2)), "short, packet number at 3");
//! assert_eq!(
//!     describe(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], len(0)),
//!     "1 versions offered",
//! );
//! assert_eq!(
//!     describe(&[0xe0, 0, 0, 0, 1, 0, 0, 0x01, 0xaa], len(0)),
//!     "Handshake ending at 9",
//! );
//! assert_eq!(
//!     describe(&[0xc0, 0x6b, 0x33, 0x43, 0xcf, 0, 0], len(0)),
//!     "unsupported version 0x6b3343cf",
//! );
//! ```
//!
//! [RFC 9000 §17]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17
//! [RFC 9000 §17.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.3
use crate::packet_number::PacketNumberLength;
use crate::{connection_id::ConnectionId, frame::LengthError};
use bytes::{Buf, Bytes};
use core::ops::Range;
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire::header::{FORM_BIT, VERSION_LEN};
use sakuya_wire::version::Version;

pub mod codec;

/// The version field of QUIC version 1.
pub const VERSION: Version = Version::new(1);

/// How many bytes after the start of the packet number field header
/// protection takes its sample: the packet number is taken to be four bytes
/// long ([RFC 9001 §5.4.2]).
///
/// [RFC 9001 §5.4.2]: https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4.2
pub const SAMPLE_DISTANCE: usize = 4;

/// The bits that are `0xa` in every nibble pair of a reserved version.
const RESERVED_MASK: u32 = 0x0f0f_0f0f;
const RESERVED_PATTERN: u32 = 0x0a0a_0a0a;

/// Whether the version follows the reserved pattern `0x?a?a?a?a`, which
/// endpoints send to exercise version negotiation and which no real
/// version uses ([RFC 9000 §15]).
///
/// [RFC 9000 §15]: https://www.rfc-editor.org/rfc/rfc9000.html#section-15
pub const fn is_reserved_version(version: Version) -> bool {
    version.get() & RESERVED_MASK == RESERVED_PATTERN
}

/// The length of the Retry Integrity Tag ([RFC 9001 §5.8]).
///
/// [RFC 9001 §5.8]: https://www.rfc-editor.org/rfc/rfc9001.html#section-5.8
pub const RETRY_INTEGRITY_TAG_LEN: usize = 16;

/// The Fixed Bit of the first byte ([RFC 9000 §17.2]).
///
/// [RFC 9000 §17.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2
pub const FIXED_BIT: u8 = 0x40;

/// The Long Packet Type: bits `0x30` of the first byte of a version 1 long
/// header ([RFC 9000 §17.2]).
///
/// [RFC 9000 §17.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LongPacketType {
    /// `0b00`: an Initial packet.
    Initial,
    /// `0b01`: a 0-RTT packet.
    ZeroRtt,
    /// `0b10`: a Handshake packet.
    Handshake,
    /// `0b11`: a Retry packet.
    Retry,
}

impl LongPacketType {
    /// The packet type that the first byte of a version 1 long header
    /// announces. Long packet type bits are not protected.
    pub const fn of(first_byte: u8) -> Self {
        match (first_byte >> 4) & 0b11 {
            0b00 => Self::Initial,
            0b01 => Self::ZeroRtt,
            0b10 => Self::Handshake,
            _ => Self::Retry,
        }
    }
}

/// The packet type and source connection ID read from the unencrypted start
/// of a QUIC version 1 long header whose Fixed Bit is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LongHeaderIdentity {
    packet_type: LongPacketType,
    scid: ConnectionId,
}

impl LongHeaderIdentity {
    /// The Long Packet Type.
    pub const fn packet_type(&self) -> LongPacketType {
        self.packet_type
    }

    /// The source connection ID.
    pub const fn scid(&self) -> ConnectionId {
        self.scid
    }
}

/// The header of an Initial, 0-RTT or Handshake packet as a sender writes
/// it: every field before the Packet Number field ([RFC 9000 §17.2]).
///
/// The first byte states the form, the Fixed Bit, the packet type, the
/// reserved bits and the packet number length. The reserved bits are written
/// as 0, as [RFC 9000 §17.2] requires before header protection is applied.
/// The version field is [`VERSION`].
///
/// The Length field covers the packet number and the payload, which the
/// sender does not know when it starts the packet. It states the Length as a
/// [`VarIntField`] so that its width is chosen up front: the sender writes
/// the header with any value at the width it reserves, appends the packet
/// number and the payload, and writes the final value over the reserved bytes
/// at [`LongPacketHeader::length_offset`] with
/// [`write_var_int_field`](sakuya_var_int::codec::write_var_int_field).
///
/// A header written and read back with
/// [`read_long_header`](sakuya_wire::header::codec::read_long_header) and
/// [`read_long_packet`](codec::read_long_packet) reads as the same fields.
///
/// [RFC 9000 §17.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LongPacketHeader {
    pn_length: PacketNumberLength,
    dcid: ConnectionId,
    scid: ConnectionId,
    kind: WrittenKind,
    length: VarIntField<VarInt>,
}

/// The packet types of version 1 that carry a Length field, with the fields
/// that depend on the type.
#[derive(Clone, Debug, PartialEq, Eq)]
enum WrittenKind {
    Initial(InitialToken),
    ZeroRtt,
    Handshake,
}

/// The token of an Initial packet and the width of its Token Length field.
#[derive(Clone, Debug, PartialEq, Eq)]
struct InitialToken {
    length_width: VarIntWidth,
    token: Bytes,
}

impl LongPacketHeader {
    /// The header of an Initial packet.
    ///
    /// `pn_length` is the length of the Packet Number field that follows the
    /// header. The token may be empty; the Token Length field is written at
    /// `token_length_width`.
    ///
    /// # Errors
    ///
    /// [`LengthError`] if the Token Length field is too narrow for the length
    /// of the token.
    pub fn initial(
        dcid: ConnectionId,
        scid: ConnectionId,
        token_length_width: VarIntWidth,
        token: Bytes,
        pn_length: PacketNumberLength,
        length: VarIntField<VarInt>,
    ) -> Result<Self, LengthError> {
        LengthError::check(token.len(), token_length_width)?;
        Ok(Self {
            pn_length,
            dcid,
            scid,
            kind: WrittenKind::Initial(InitialToken {
                length_width: token_length_width,
                token,
            }),
            length,
        })
    }

    /// The header of a 0-RTT packet.
    pub fn zero_rtt(
        dcid: ConnectionId,
        scid: ConnectionId,
        pn_length: PacketNumberLength,
        length: VarIntField<VarInt>,
    ) -> Self {
        Self::without_token(WrittenKind::ZeroRtt, dcid, scid, pn_length, length)
    }

    /// The header of a Handshake packet.
    pub fn handshake(
        dcid: ConnectionId,
        scid: ConnectionId,
        pn_length: PacketNumberLength,
        length: VarIntField<VarInt>,
    ) -> Self {
        Self::without_token(WrittenKind::Handshake, dcid, scid, pn_length, length)
    }

    fn without_token(
        kind: WrittenKind,
        dcid: ConnectionId,
        scid: ConnectionId,
        pn_length: PacketNumberLength,
        length: VarIntField<VarInt>,
    ) -> Self {
        Self {
            pn_length,
            dcid,
            scid,
            kind,
            length,
        }
    }

    /// The Long Packet Type: never [`LongPacketType::Retry`].
    pub fn packet_type(&self) -> LongPacketType {
        match self.kind {
            WrittenKind::Initial(_) => LongPacketType::Initial,
            WrittenKind::ZeroRtt => LongPacketType::ZeroRtt,
            WrittenKind::Handshake => LongPacketType::Handshake,
        }
    }

    /// The first byte of the packet: the form, the Fixed Bit, the packet type,
    /// zero reserved bits and the packet number length.
    pub fn first_byte(&self) -> u8 {
        let type_bits = match self.kind {
            WrittenKind::Initial(_) => 0b00,
            WrittenKind::ZeroRtt => 0b01,
            WrittenKind::Handshake => 0b10,
        };
        FORM_BIT | FIXED_BIT | (type_bits << 4) | self.pn_length.first_byte_bits()
    }

    /// The length of the Packet Number field that follows the header.
    pub fn pn_length(&self) -> PacketNumberLength {
        self.pn_length
    }

    /// The destination connection ID.
    pub fn dcid(&self) -> &ConnectionId {
        &self.dcid
    }

    /// The source connection ID.
    pub fn scid(&self) -> &ConnectionId {
        &self.scid
    }

    /// The token of an Initial packet, empty when the Token Length is zero;
    /// `None` for the other packet types.
    pub fn token(&self) -> Option<&Bytes> {
        match &self.kind {
            WrittenKind::Initial(initial) => Some(&initial.token),
            WrittenKind::ZeroRtt | WrittenKind::Handshake => None,
        }
    }

    /// The width of the Token Length field of an Initial packet; `None` for
    /// the other packet types.
    pub fn token_length_width(&self) -> Option<VarIntWidth> {
        match &self.kind {
            WrittenKind::Initial(initial) => Some(initial.length_width),
            WrittenKind::ZeroRtt | WrittenKind::Handshake => None,
        }
    }

    /// The Length field.
    pub fn length(&self) -> VarIntField<VarInt> {
        self.length
    }

    /// The offset of the Length field: the number of bytes before it.
    pub fn length_offset(&self) -> usize {
        let before_token = long_header_len(&self.dcid, &self.scid);
        match &self.kind {
            WrittenKind::Initial(initial) => {
                before_token + initial.length_width.encoded_len() + initial.token.len()
            }
            WrittenKind::ZeroRtt | WrittenKind::Handshake => before_token,
        }
    }

    /// The offset of the Packet Number field, right after the Length field:
    /// the number of bytes [`codec::write_long_packet_header`] writes.
    pub fn packet_number_offset(&self) -> usize {
        self.length_offset() + self.length.encoded_len()
    }
}

/// The number of bytes before the version-specific fields in a version 1 long
/// header.
const fn long_header_len(dcid: &ConnectionId, scid: &ConnectionId) -> usize {
    1 + VERSION_LEN + 1 + dcid.len() + 1 + scid.len()
}

/// A QUIC version 1 long header packet, as far as its header states without
/// protection ([RFC 9000 §17.2]).
///
/// Offsets count from the first byte of the packet. `D` is the type of
/// the source the packet was read from; it holds the token and the protected
/// packet number and payload.
///
/// [RFC 9000 §17.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LongPacket<D> {
    first_byte: u8,
    dcid: ConnectionId,
    scid: ConnectionId,
    fields: TypeFields<D>,
}

impl<D> LongPacket<D> {
    /// The first byte of the packet.
    pub fn first_byte(&self) -> u8 {
        self.first_byte
    }

    /// The version field, always [`VERSION`].
    pub fn version(&self) -> Version {
        VERSION
    }

    /// The destination connection ID.
    pub fn dcid(&self) -> &ConnectionId {
        &self.dcid
    }

    /// The source connection ID.
    pub fn scid(&self) -> &ConnectionId {
        &self.scid
    }

    /// The Long Packet Type.
    pub fn packet_type(&self) -> LongPacketType {
        match self.fields {
            TypeFields::Initial { .. } => LongPacketType::Initial,
            TypeFields::ZeroRtt { .. } => LongPacketType::ZeroRtt,
            TypeFields::Handshake { .. } => LongPacketType::Handshake,
            TypeFields::Retry { .. } => LongPacketType::Retry,
        }
    }

    /// The fields that depend on the packet type.
    pub fn fields(&self) -> &TypeFields<D> {
        &self.fields
    }

    /// Takes the fields that depend on the packet type.
    pub fn into_fields(self) -> TypeFields<D> {
        self.fields
    }

    /// Whether the Fixed Bit is set.
    ///
    /// Version 1 requires it, unless the peers negotiated otherwise
    /// ([RFC 9287]); this interpretation does not check it.
    ///
    /// [RFC 9287]: https://www.rfc-editor.org/rfc/rfc9287.html
    pub fn fixed_bit(&self) -> bool {
        self.first_byte & FIXED_BIT != 0
    }

    /// The offset just past this packet: the end of the Length field's range,
    /// or the end of the source for a Retry packet.
    pub fn end(&self) -> usize {
        match &self.fields {
            TypeFields::Initial { bounds, .. }
            | TypeFields::ZeroRtt { bounds, .. }
            | TypeFields::Handshake { bounds, .. } => bounds.end,
            TypeFields::Retry { end, .. } => *end,
        }
    }
}

impl<D: Buf> LongPacket<D> {
    /// The packet with the token and the protected bytes replaced by their
    /// ranges within `bytes`, the packet as it was read.
    ///
    /// The ranges let the packet outlive the borrow of `bytes` that reading
    /// it needed. A Retry packet keeps its integrity tag.
    pub(crate) fn into_ranges(self, bytes: &[u8]) -> LongPacket<Range<usize>> {
        let offset = long_header_len(&self.dcid, &self.scid);
        let fields = match self.fields {
            TypeFields::Initial {
                token,
                bounds,
                protected,
            } => {
                // The Token Length field follows the connection IDs and was
                // read from `bytes`, so its first byte exists.
                let width = bytes
                    .get(offset)
                    .map_or(VarIntWidth::One, |&byte| VarIntWidth::of_first_byte(byte));
                let token_start = offset + width.encoded_len();
                TypeFields::Initial {
                    token: token_start..token_start + token.remaining(),
                    bounds,
                    protected: bounds.packet_number_offset
                        ..bounds.packet_number_offset + protected.remaining(),
                }
            }
            TypeFields::ZeroRtt { bounds, protected } => TypeFields::ZeroRtt {
                bounds,
                protected: bounds.packet_number_offset
                    ..bounds.packet_number_offset + protected.remaining(),
            },
            TypeFields::Handshake { bounds, protected } => TypeFields::Handshake {
                bounds,
                protected: bounds.packet_number_offset
                    ..bounds.packet_number_offset + protected.remaining(),
            },
            TypeFields::Retry {
                token,
                integrity_tag,
                end,
            } => {
                // The token follows the connection IDs.
                TypeFields::Retry {
                    token: offset..offset + token.remaining(),
                    integrity_tag,
                    end,
                }
            }
        };
        LongPacket {
            first_byte: self.first_byte,
            dcid: self.dcid,
            scid: self.scid,
            fields,
        }
    }
}

/// The fields of a version 1 long header that depend on its packet type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeFields<D> {
    /// An Initial packet ([RFC 9000 §17.2.2]).
    ///
    /// [RFC 9000 §17.2.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.2
    Initial {
        /// The token, empty when the Token Length is zero.
        token: D,
        /// The Length field and the extent it gives the packet.
        bounds: PacketBounds,
        /// The protected packet number and payload.
        protected: D,
    },
    /// A 0-RTT packet ([RFC 9000 §17.2.3]).
    ///
    /// [RFC 9000 §17.2.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.3
    ZeroRtt {
        /// The Length field and the extent it gives the packet.
        bounds: PacketBounds,
        /// The protected packet number and payload.
        protected: D,
    },
    /// A Handshake packet ([RFC 9000 §17.2.4]).
    ///
    /// [RFC 9000 §17.2.4]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.4
    Handshake {
        /// The Length field and the extent it gives the packet.
        bounds: PacketBounds,
        /// The protected packet number and payload.
        protected: D,
    },
    /// A Retry packet ([RFC 9000 §17.2.5]).
    ///
    /// The packet extends to the end of the source.
    ///
    /// [RFC 9000 §17.2.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5
    Retry {
        /// The Retry Token: everything between the source connection ID and
        /// the integrity tag. It may be empty here; a client discards a Retry
        /// packet with an empty token.
        token: D,
        /// The Retry Integrity Tag, the last 16 bytes of the source.
        integrity_tag: [u8; RETRY_INTEGRITY_TAG_LEN],
        /// The offset just past the packet.
        end: usize,
    },
}

/// The Length field of an Initial, 0-RTT or Handshake packet and the extent it
/// gives the packet.
///
/// Offsets count from the first byte of the packet. The range from
/// [`PacketBounds::packet_number_offset`] to [`PacketBounds::end`] holds the
/// protected packet number and payload; it lies within the source but may be
/// too short for them, which removing packet protection detects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PacketBounds {
    length: VarInt,
    packet_number_offset: usize,
    end: usize,
}

impl PacketBounds {
    /// The value of the Length field: the length of the packet number and
    /// payload.
    pub fn length(&self) -> VarInt {
        self.length
    }

    /// The offset of the packet number field, right after the Length field.
    ///
    /// The field is protected; its length is known only after header
    /// protection is removed.
    pub fn packet_number_offset(&self) -> usize {
        self.packet_number_offset
    }

    /// The offset of the header protection sample:
    /// [`PacketBounds::packet_number_offset`] plus [`SAMPLE_DISTANCE`].
    pub fn sample_offset(&self) -> usize {
        self.packet_number_offset + SAMPLE_DISTANCE
    }

    /// The offset just past the packet:
    /// [`PacketBounds::packet_number_offset`] plus [`PacketBounds::length`].
    pub fn end(&self) -> usize {
        self.end
    }
}
/// The Key Phase bit of a short header ([RFC 9000 §17.3.1]): which packet
/// protection keys protect the packet.
///
/// An endpoint toggles it each time it updates its keys ([RFC 9001 §6]), so
/// its value says whether a packet uses the same keys as the one before the
/// last update.
///
/// [RFC 9000 §17.3.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.3.1
/// [RFC 9001 §6]: https://www.rfc-editor.org/rfc/rfc9001.html#section-6
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyPhase {
    /// The bit is 0.
    Zero,
    /// The bit is 1.
    One,
}

impl KeyPhase {
    /// The bit's place in the first byte of a short header.
    const MASK: u8 = 0x04;
}

/// The Spin Bit of the first byte of a short header ([RFC 9000 §17.3.1]).
///
/// [RFC 9000 §17.3.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.3.1
const SPIN_BIT: u8 = 0x20;

/// The header of a 1-RTT packet as a sender writes it: the first byte and
/// the destination connection ID ([RFC 9000 §17.3]).
///
/// The first byte states the form, the Fixed Bit, the Spin Bit, the reserved
/// bits, the Key Phase and the packet number length. The reserved bits are
/// written as 0, as [RFC 9000 §17.3.1] requires before header protection is
/// applied. The Packet Number field follows the header and is not part of it.
///
/// [RFC 9000 §17.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.3
/// [RFC 9000 §17.3.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.3.1
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortPacketHeader {
    spin: bool,
    key_phase: KeyPhase,
    pn_length: PacketNumberLength,
    dcid: ConnectionId,
}

impl ShortPacketHeader {
    /// The header with this Spin Bit, Key Phase, packet number length and
    /// destination connection ID.
    pub const fn new(
        spin: bool,
        key_phase: KeyPhase,
        pn_length: PacketNumberLength,
        dcid: ConnectionId,
    ) -> Self {
        Self {
            spin,
            key_phase,
            pn_length,
            dcid,
        }
    }

    /// The first byte of the packet: the form, the Fixed Bit, the Spin Bit,
    /// zero reserved bits, the Key Phase and the packet number length.
    pub fn first_byte(&self) -> u8 {
        let spin = if self.spin { SPIN_BIT } else { 0 };
        let key_phase = match self.key_phase {
            KeyPhase::Zero => 0,
            KeyPhase::One => KeyPhase::MASK,
        };
        FIXED_BIT | spin | key_phase | self.pn_length.first_byte_bits()
    }

    /// The Spin Bit.
    pub const fn spin(&self) -> bool {
        self.spin
    }

    /// The Key Phase.
    pub const fn key_phase(&self) -> KeyPhase {
        self.key_phase
    }

    /// The length of the Packet Number field that follows the header.
    pub const fn pn_length(&self) -> PacketNumberLength {
        self.pn_length
    }

    /// The destination connection ID.
    pub fn dcid(&self) -> &ConnectionId {
        &self.dcid
    }

    /// The offset of the Packet Number field, right after the destination
    /// connection ID: the number of bytes [`codec::write_short_packet_header`]
    /// writes.
    pub fn packet_number_offset(&self) -> usize {
        1 + self.dcid.len()
    }
}

/// A QUIC version 1 short header packet, as far as its header states without
/// protection ([RFC 9000 §17.3]).
///
/// Offsets count from the first byte of the packet. `D` is the type of
/// the source the packet was read from, or the range of the protected bytes
/// within the packet; it holds the protected packet number and payload.
///
/// [RFC 9000 §17.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-17.3
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortPacket<D> {
    first_byte: u8,
    dcid: ConnectionId,
    protected: D,
}

impl<D> ShortPacket<D> {
    /// The first byte of the packet. Its low bits are protected until header
    /// protection is removed.
    pub fn first_byte(&self) -> u8 {
        self.first_byte
    }

    /// The destination connection ID.
    pub fn dcid(&self) -> &ConnectionId {
        &self.dcid
    }

    /// Whether the Fixed Bit is set.
    ///
    /// Version 1 requires it, unless the peers negotiated otherwise
    /// ([RFC 9287]); this interpretation does not check it.
    ///
    /// [RFC 9287]: https://www.rfc-editor.org/rfc/rfc9287.html
    pub fn fixed_bit(&self) -> bool {
        self.first_byte & FIXED_BIT != 0
    }

    /// The offset of the Packet Number field, right after the destination
    /// connection ID.
    ///
    /// The field is protected; its length is known only after header
    /// protection is removed.
    pub fn packet_number_offset(&self) -> usize {
        1 + self.dcid.len()
    }

    /// The protected packet number and payload.
    pub fn protected(&self) -> &D {
        &self.protected
    }

    /// Takes the protected packet number and payload.
    pub fn into_protected(self) -> D {
        self.protected
    }

    /// The packet with `protected` mapped by `map`.
    pub fn map_protected<E>(self, map: impl FnOnce(D) -> E) -> ShortPacket<E> {
        ShortPacket {
            first_byte: self.first_byte,
            dcid: self.dcid,
            protected: map(self.protected),
        }
    }
}

impl<D: Buf> ShortPacket<D> {
    /// The offset just past this packet, the end of the source.
    pub fn end(&self) -> usize {
        self.packet_number_offset() + self.protected.remaining()
    }
}

#[cfg(test)]
mod tests {
    use super::{LongPacket, ShortPacket, VERSION, Version, is_reserved_version};
    use crate::connection_id::ConnectionId;
    use core::{mem::size_of, ops::Range};

    #[test]
    fn reserved_versions_follow_the_pattern() {
        for value in [0x0a0a_0a0a, 0x1a2a_3a4a, 0xfafa_fafa] {
            assert!(is_reserved_version(Version::new(value)), "{value:#x}");
        }
        for value in [0, 1, 0x6b33_43cf, 0x0a0a_0a0b, 0xff00_001d] {
            assert!(!is_reserved_version(Version::new(value)), "{value:#x}");
        }
        assert!(!is_reserved_version(VERSION));
        assert!(!is_reserved_version(Version::NEGOTIATION));
    }

    #[test]
    fn packet_headers_do_not_carry_raw_connection_ids() {
        let long_size = size_of::<LongPacket<Range<usize>>>();
        let short_size = size_of::<ShortPacket<Range<usize>>>();
        println!("size_of::<LongPacket<Range<usize>>>() = {long_size}");
        println!("size_of::<ShortPacket<Range<usize>>>() = {short_size}");
        assert!(long_size < 200);
        assert!(short_size < 128);
    }

    #[test]
    fn short_packet_accessors_reflect_header_fields() {
        let dcid = ConnectionId::new(&[1, 2, 3, 4]).unwrap();
        let packet = ShortPacket {
            first_byte: 0x43,
            dcid,
            protected: &[0xaa, 0xbb, 0xcc][..],
        };
        assert_eq!(packet.first_byte(), 0x43);
        assert_eq!(packet.dcid(), &dcid);
        assert!(packet.fixed_bit());
        assert_eq!(packet.packet_number_offset(), 5);
        assert_eq!(packet.end(), 8);
        assert_eq!(*packet.protected(), &[0xaa, 0xbb, 0xcc][..]);

        let mapped = packet.clone().map_protected(|slice| 5..5 + slice.len());
        assert_eq!(*mapped.protected(), 5..8);
        assert_eq!(packet.into_protected(), &[0xaa, 0xbb, 0xcc][..]);

        let without_fixed = ShortPacket {
            first_byte: 0x03,
            dcid: ConnectionId::EMPTY,
            protected: (),
        };
        assert!(!without_fixed.fixed_bit());
        assert_eq!(without_fixed.packet_number_offset(), 1);
    }
}
