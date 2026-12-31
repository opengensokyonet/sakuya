//! The packets of a datagram, cut apart with their protection still on
//! ([RFC 9000 §12.2]).
//!
//! A datagram can coalesce several QUIC packets. [`into_packets`] cuts one
//! apart without copying: for each packet it reads the header with the
//! `sakuya_wire` header readers to find where the packet ends, and splits
//! those bytes off the datagram with [`SplitTo`]. Each item is a [`Packet`]:
//! a [`ProtectedPacket`], or a Retry or Version Negotiation packet, which are
//! not protected. Neither of those has a Length field, so each extends to the
//! end of the datagram and is the last item.
//!
//! The datagram can be any buffer that splits from the front and can be read
//! as bytes, such as a
//! `BytesMut`, whose packets each keep their share of the storage and can be
//! rewritten in place, `Bytes`, whose packets share its storage read-only, or
//! a byte slice, whose packets are subslices. A [`PacketCursor`] cuts the
//! same packets from a datagram it does not hold, borrowed anew for each
//! packet as writable bytes, so that whoever holds the datagram can process
//! the packets in place one by one.
//!
//! ```
//! use sakuya_wire_v1::connection_id::ConnectionIdLength;
//! use sakuya_wire_v1::{
//!     protected_packet::{Packet, ProtectedPacket, into_packets},
//! };
//!
//! // A Handshake packet with 3 bytes of packet number and payload, then a
//! // short header packet with a 2-byte destination connection ID.
//! let datagram: &[u8] = &[
//!     0xe0, 0, 0, 0, 1, 2, 7, 7, 0, 3, 0xaa, 0xbb, 0xcc, // Handshake
//!     0x40, 7, 7, 0x11, 0x22, 0x33, 0x44, 0x55,          // 1-RTT
//! ];
//! let len = ConnectionIdLength::new(2).unwrap();
//! let packets = into_packets(datagram, len).collect::<Result<Vec<_>, _>>().unwrap();
//! assert!(matches!(packets[0], Packet::Protected(ProtectedPacket::Handshake(..))));
//! assert_eq!(packets[0].bytes().len(), 13);
//! assert!(matches!(packets[1], Packet::Protected(ProtectedPacket::OneRtt(..))));
//! assert_eq!(packets[1].bytes().len(), 8);
//! ```
//!
//! [RFC 9000 §12.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-12.2
use crate::connection_id::{ConnectionId, ConnectionIdLength};
use crate::{
    encryption_level::EncryptionLevel,
    header::{
        FIXED_BIT, LongPacket, LongPacketType, ShortPacket, V1, VersionRecognizer,
        codec::{ReadLongPacketError, read_long_packet_for, read_short_packet},
    },
};
use alloc::boxed::Box;
use core::{iter::FusedIterator, ops::Range};
use nitori_bytes::SplitTo;
use sakuya_wire::header::{
    HeaderForm, VersionNegotiation,
    codec::{
        ReadLongHeaderError, ReadShortHeaderError, ReadVersionNegotiationError, read_long_header,
        read_version_negotiation,
    },
};
use sakuya_wire::version::Version;
use snafu::Snafu;

/// A packet cut from a datagram, with the protection still on.
///
/// It holds what the header readers read and the bytes of the whole
/// packet, which the removal of protection needs: the header protection
/// sample and the additional data of the AEAD are taken from them
/// ([RFC 9001 §5.3], [RFC 9001 §5.4]). `P` is the buffer the datagram was cut
/// from.
///
/// The header values hold ranges within the packet where they would hold the
/// token and the protected bytes, so that the packet can own its bytes:
/// [`LongPacket`]'s token and protected fields are `Range<usize>`, and so is
/// the protected field of [`ShortPacket`]. Offsets count from the first byte
/// of the packet.
///
/// [RFC 9001 §5.3]: https://www.rfc-editor.org/rfc/rfc9001.html#section-5.3
/// [RFC 9001 §5.4]: https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtectedPacket<P, V = V1> {
    /// An Initial packet.
    Initial(LongPacket<Range<usize>, V>, P),
    /// A 0-RTT packet.
    ZeroRtt(LongPacket<Range<usize>, V>, P),
    /// A Handshake packet.
    Handshake(LongPacket<Range<usize>, V>, P),
    /// A 1-RTT packet, which extends to the end of the datagram.
    OneRtt(ShortPacket<Range<usize>>, P),
}

impl<P, V> ProtectedPacket<P, V> {
    /// The level the packet is protected at.
    pub fn level(&self) -> EncryptionLevel {
        match self {
            Self::Initial(..) => EncryptionLevel::Initial,
            Self::ZeroRtt(..) => EncryptionLevel::ZeroRtt,
            Self::Handshake(..) => EncryptionLevel::Handshake,
            Self::OneRtt(..) => EncryptionLevel::OneRtt,
        }
    }

    /// The bytes of the whole packet.
    pub fn bytes(&self) -> &P {
        match self {
            Self::Initial(_, bytes)
            | Self::ZeroRtt(_, bytes)
            | Self::Handshake(_, bytes)
            | Self::OneRtt(_, bytes) => bytes,
        }
    }

    /// Takes the bytes of the whole packet.
    pub fn into_bytes(self) -> P {
        match self {
            Self::Initial(_, bytes)
            | Self::ZeroRtt(_, bytes)
            | Self::Handshake(_, bytes)
            | Self::OneRtt(_, bytes) => bytes,
        }
    }
}

/// A packet cut from a datagram.
///
/// Most packets are protected. A Retry packet and a Version Negotiation
/// packet are not, and have no Length field, so each extends to the end of
/// the datagram ([RFC 9000 §12.2]). `P` is the buffer the datagram was cut
/// from.
///
/// The header values hold ranges within the packet, as in
/// [`ProtectedPacket`], a Retry packet's token among them.
///
/// [RFC 9000 §12.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-12.2
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // VersionNegotiation retains LongHeader (up to 255-byte CIDs)
pub enum Packet<P, V = V1> {
    /// A protected packet.
    Protected(ProtectedPacket<P, V>),
    /// A Retry packet, whose fields are those of
    /// [`TypeFields::Retry`](crate::header::TypeFields::Retry).
    Retry(LongPacket<Range<usize>, V>, P),
    /// A Version Negotiation packet, whose supported version list is the
    /// range of the packet it fills.
    VersionNegotiation(VersionNegotiation<Range<usize>>, P),
}

impl<P, V> Packet<P, V> {
    /// The bytes of the whole packet.
    pub fn bytes(&self) -> &P {
        match self {
            Self::Protected(packet) => packet.bytes(),
            Self::Retry(_, bytes) | Self::VersionNegotiation(_, bytes) => bytes,
        }
    }

    /// Takes the bytes of the whole packet.
    pub fn into_bytes(self) -> P {
        match self {
            Self::Protected(packet) => packet.into_bytes(),
            Self::Retry(_, bytes) | Self::VersionNegotiation(_, bytes) => bytes,
        }
    }
}

/// Cuts the packets out of `datagram`, one per item.
///
/// A short header does not state the length of its destination connection
/// ID, so `short_dcid_len` is the length the endpoint chose; the first packet
/// that is a short header packet extends to the end of the datagram.
///
/// Each item is a packet or the failure that stopped it. A long header with
/// version 0 is read as a Version Negotiation packet and one with version 1
/// as a version 1 packet, whose Retry packets are [`Packet::Retry`]; a long
/// header with another version has no readable boundary. A Retry or Version
/// Negotiation packet extends to the end of the datagram, so it is the last
/// item. [`IntoPacketsError::UnreadableBoundary`] ends the iteration, since
/// the rest of the datagram cannot be cut apart;
/// [`IntoPacketsError::DcidDiffersFromFirst`] reports one packet that is to
/// be ignored, and [`IntoPacketsError::FixedBitClear`] one that is to be
/// discarded; after either the iteration goes on with the next, whichever
/// kind of packet it is. The Fixed Bit of every long header packet of
/// version 1 and of every short header packet is checked, the first one's
/// too; a Version Negotiation packet has no Fixed Bit. An empty datagram has
/// no items.
pub fn into_packets<P: SplitTo + AsRef<[u8]>>(
    datagram: P,
    short_dcid_len: ConnectionIdLength,
) -> IntoPackets<P> {
    IntoPackets {
        rest: datagram,
        cut: PacketCuts::new(short_dcid_len),
    }
}

/// Cuts the packets out of `datagram`, recognizing long header versions with
/// `recognizer`.
pub fn into_packets_with<P: SplitTo + AsRef<[u8]>, R: VersionRecognizer>(
    datagram: P,
    short_dcid_len: ConnectionIdLength,
    recognizer: R,
) -> IntoPackets<P, R> {
    IntoPackets {
        rest: datagram,
        cut: PacketCuts::with_versions(short_dcid_len, recognizer),
    }
}

/// The iterator [`into_packets`] or [`into_packets_with`] returns.
///
/// It takes a parameter, so it is not made with `IntoIterator`.
#[derive(Clone, Debug)]
pub struct IntoPackets<P, R = V1> {
    rest: P,
    cut: PacketCuts<R>,
}

impl<P: SplitTo + AsRef<[u8]>, R: VersionRecognizer> Iterator for IntoPackets<P, R> {
    type Item = Result<Packet<P, R::Version>, IntoPacketsError>;

    fn next(&mut self) -> Option<Self::Item> {
        let end = match self.cut.next_end(self.rest.as_ref())? {
            Ok(end) => end,
            Err(error) => return Some(Err(error)),
        };
        let bytes = match self.rest.split_to(end.end) {
            Ok(bytes) => bytes,
            // invariant: `end` is where the header read from the rest says the
            // packet ends, which is the rest's length or a range of the Length
            // field that reading checked to lie within it.
            Err(_) => unreachable!("a packet ends within the datagram"),
        };
        Some(end.attach(bytes))
    }
}

impl<P: SplitTo + AsRef<[u8]>, R: VersionRecognizer> FusedIterator for IntoPackets<P, R> {}

/// Where cutting a datagram into packets stands, kept apart from the
/// datagram (`PacketCursor`): the packets are cut from bytes borrowed anew
/// for each, which can be written in place.
///
/// It cuts as [`into_packets`] does and gives the same items, each a
/// subslice of the datagram. Between two packets the datagram need not stay
/// borrowed, so whoever holds the datagram can lend it out for each packet
/// and keep the cursor across the time between; it must give the cursor
/// the same datagram, unchanged before the cursor's position, each time.
///
/// ```
/// use sakuya_wire_v1::connection_id::ConnectionIdLength;
/// use sakuya_wire_v1::protected_packet::{Packet, PacketCursor, ProtectedPacket};
///
/// // A Handshake packet, then a short header packet with a 2-byte
/// // destination connection ID.
/// let mut datagram = [
///     0xe0, 0, 0, 0, 1, 2, 7, 7, 0, 3, 0xaa, 0xbb, 0xcc, // Handshake
///     0x40, 7, 7, 0x11, 0x22, 0x33, 0x44, 0x55,          // 1-RTT
/// ];
/// let mut cursor = PacketCursor::new(ConnectionIdLength::new(2).unwrap());
/// let Some(Ok(Packet::Protected(ProtectedPacket::Handshake(_, bytes)))) =
///     cursor.next_packet(&mut datagram)
/// else {
///     panic!("a Handshake packet comes first");
/// };
/// // its bytes are the datagram's, for removing the protection in place
/// bytes[10] = 0;
/// assert_eq!(datagram[10], 0);
/// let next = cursor.next_packet(&mut datagram).unwrap().unwrap();
/// assert_eq!(next.bytes().len(), 8);
/// assert!(cursor.next_packet(&mut datagram).is_none());
/// ```
#[derive(Clone, Debug)]
pub struct PacketCursor<R = V1> {
    /// Where the packets not cut yet start.
    offset: usize,
    cut: PacketCuts<R>,
}

impl PacketCursor<V1> {
    /// A cursor at the start of a datagram, which cuts a short header with
    /// `short_dcid_len` as the length of its destination connection ID, as
    /// [`into_packets`] does.
    pub fn new(short_dcid_len: ConnectionIdLength) -> Self {
        Self {
            offset: 0,
            cut: PacketCuts::new(short_dcid_len),
        }
    }
}

impl<P, R> IntoPackets<P, R> {
    /// Set the receive rule for each subsequent packet independently.
    #[must_use = "use the returned value to apply the configuration"]
    pub fn with_quic_bit_reception(mut self, reception: crate::header::QuicBitReception) -> Self {
        self.cut.reception = reception;
        self
    }
}
impl<R: VersionRecognizer> PacketCursor<R> {
    /// Set the receive rule for each subsequent packet independently.
    #[must_use = "use the returned value to apply the configuration"]
    pub fn with_quic_bit_reception(mut self, reception: crate::header::QuicBitReception) -> Self {
        self.cut.reception = reception;
        self
    }

    /// A cursor at the start of a datagram, recognizing long header versions
    /// with `recognizer`, as [`into_packets_with`] does.
    pub fn with_versions(short_dcid_len: ConnectionIdLength, recognizer: R) -> Self {
        Self {
            offset: 0,
            cut: PacketCuts::with_versions(short_dcid_len, recognizer),
        }
    }

    /// Change the rule for subsequent packets without moving the cursor.
    pub fn set_quic_bit_reception(&mut self, reception: crate::header::QuicBitReception) {
        self.cut.reception = reception;
    }

    /// Cuts the next packet from `datagram`, the whole datagram the cursor
    /// is cutting, and moves past it; what [`IntoPackets`] gives next, or
    /// `None` once the datagram has no more.
    #[allow(clippy::type_complexity)]
    pub fn next_packet<'a>(
        &mut self,
        datagram: &'a mut [u8],
    ) -> Option<Result<Packet<&'a mut [u8], R::Version>, IntoPacketsError>> {
        // a datagram shorter than what was cut has no more
        let rest = datagram.get_mut(self.offset..)?;
        let end = match self.cut.next_end(rest)? {
            Ok(end) => end,
            Err(error) => return Some(Err(error)),
        };
        self.offset += end.end;
        let (bytes, _) = rest.split_at_mut(end.end);
        Some(end.attach(bytes))
    }

    /// Whether the cursor cut the whole of a datagram of `len` bytes, or
    /// stopped at a boundary it could not read: no more packets come.
    pub fn is_done(&self, len: usize) -> bool {
        self.cut.finished || self.offset >= len
    }
}

/// What cutting packets remembers between two of them, whatever holds the
/// datagram: the length of a short header's destination connection ID, the
/// first packet's destination connection ID, and whether a boundary could
/// not be read.
#[derive(Clone, Debug)]
struct PacketCuts<R = V1> {
    reception: crate::header::QuicBitReception,
    short_dcid_len: ConnectionIdLength,
    recognizer: R,
    first_dcid: Option<FirstDcid>,
    finished: bool,
}

/// The destination connection ID of the first packet in a datagram: inline for
/// version 1 lengths (0 to 20 bytes) and boxed only for longer IDs in a
/// Version Negotiation packet.
#[derive(Clone, Debug)]
enum FirstDcid {
    V1(ConnectionId),
    Raw(Box<[u8]>),
}

impl FirstDcid {
    fn new(bytes: &[u8]) -> Self {
        match ConnectionId::new(bytes) {
            Ok(v1) => Self::V1(v1),
            Err(_) => Self::Raw(Box::from(bytes)),
        }
    }

    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::V1(id) => id.as_bytes(),
            Self::Raw(bytes) => bytes,
        }
    }
}

fn dcid_bytes<P, V>(packet: &Packet<P, V>) -> &[u8] {
    match packet {
        Packet::Protected(ProtectedPacket::Initial(long, _))
        | Packet::Protected(ProtectedPacket::ZeroRtt(long, _))
        | Packet::Protected(ProtectedPacket::Handshake(long, _))
        | Packet::Retry(long, _) => long.dcid().as_bytes(),
        Packet::Protected(ProtectedPacket::OneRtt(short, _)) => short.dcid().as_bytes(),
        Packet::VersionNegotiation(negotiation, _) => negotiation.dcid().as_bytes(),
    }
}

/// Where the packet at the start of the rest ends, and what it is, before
/// its bytes are cut off.
struct PacketEnd<V = V1> {
    /// The packet, its bytes not cut yet.
    packet: Packet<(), V>,
    /// The length of the packet.
    end: usize,
    /// What the checks after the boundary found: the packet goes, or is to
    /// be ignored or discarded.
    admitted: Result<(), IntoPacketsError>,
}

impl<V> PacketEnd<V> {
    /// The item for the packet whose bytes are `bytes`.
    fn attach<P>(self, bytes: P) -> Result<Packet<P, V>, IntoPacketsError> {
        self.admitted?;
        Ok(match self.packet {
            Packet::Protected(ProtectedPacket::Initial(header, ())) => {
                Packet::Protected(ProtectedPacket::Initial(header, bytes))
            }
            Packet::Protected(ProtectedPacket::ZeroRtt(header, ())) => {
                Packet::Protected(ProtectedPacket::ZeroRtt(header, bytes))
            }
            Packet::Protected(ProtectedPacket::Handshake(header, ())) => {
                Packet::Protected(ProtectedPacket::Handshake(header, bytes))
            }
            Packet::Protected(ProtectedPacket::OneRtt(header, ())) => {
                Packet::Protected(ProtectedPacket::OneRtt(header, bytes))
            }
            Packet::Retry(header, ()) => Packet::Retry(header, bytes),
            Packet::VersionNegotiation(header, ()) => Packet::VersionNegotiation(header, bytes),
        })
    }
}

impl PacketCuts<V1> {
    fn new(short_dcid_len: ConnectionIdLength) -> Self {
        Self {
            short_dcid_len,
            recognizer: V1,
            reception: Default::default(),
            first_dcid: None,
            finished: false,
        }
    }
}

impl<R: VersionRecognizer> PacketCuts<R> {
    fn with_versions(short_dcid_len: ConnectionIdLength, recognizer: R) -> Self {
        Self {
            short_dcid_len,
            recognizer,
            reception: Default::default(),
            first_dcid: None,
            finished: false,
        }
    }

    /// Reads where the packet at the start of `rest` ends; `None` when no
    /// more packets come, and the failure when its boundary is unreadable,
    /// after which none come.
    fn next_end(&mut self, rest: &[u8]) -> Option<Result<PacketEnd<R::Version>, IntoPacketsError>> {
        if self.finished || rest.is_empty() {
            return None;
        }
        let (packet, end) = match self.read(rest) {
            Ok(read) => read,
            Err(error) => {
                self.finished = true;
                return Some(Err(error));
            }
        };
        let dcid_matches = match &self.first_dcid {
            Some(first) => dcid_bytes(&packet) == first.as_bytes(),
            None => {
                self.first_dcid = Some(FirstDcid::new(dcid_bytes(&packet)));
                true
            }
        };
        // A Retry or Version Negotiation packet took the rest of the datagram,
        // so the iteration ends after it without further state.
        let admitted = if !dcid_matches {
            Err(IntoPacketsError::DcidDiffersFromFirst)
        } else if !self.reception.accepts(rest[0] & FIXED_BIT != 0)
            && !matches!(packet, Packet::VersionNegotiation(..))
        {
            // RFC 9000 §17.2, §17.3.1: a version 1 packet whose Fixed Bit is
            // 0 is not valid in this version and is discarded. A Version
            // Negotiation packet sets that bit arbitrarily (RFC 8999 §6).
            Err(IntoPacketsError::FixedBitClear)
        } else {
            Ok(())
        };
        Some(Ok(PacketEnd {
            packet,
            end,
            admitted,
        }))
    }

    /// Reads the header of the packet at the start of `bytes`: the packet and
    /// where it ends.
    fn read(&self, bytes: &[u8]) -> Result<(Packet<(), R::Version>, usize), IntoPacketsError> {
        match HeaderForm::of(bytes[0]) {
            HeaderForm::Short => {
                let mut input = bytes;
                let packet = read_short_packet(&mut input, self.short_dcid_len)
                    .map_err(|source| PacketBoundaryError::ShortHeader { source })?;
                let packet_number_offset = packet.packet_number_offset();
                let end = bytes.len();
                let packet = packet.map_protected(|_| packet_number_offset..end);
                Ok((Packet::Protected(ProtectedPacket::OneRtt(packet, ())), end))
            }
            HeaderForm::Long => {
                let mut input = bytes;
                let long = read_long_header(&mut input)
                    .map_err(|source| PacketBoundaryError::LongHeader { source })?;
                if long.version() == Version::NEGOTIATION {
                    let versions_start = long.version_specific_offset();
                    let packet = read_version_negotiation(&mut input, long)
                        .map_err(|source| PacketBoundaryError::VersionNegotiation { source })?;
                    // The list fills the rest of the datagram.
                    let end = bytes.len();
                    let packet = packet.map_versions(|_| versions_start..end);
                    return Ok((Packet::VersionNegotiation(packet, ()), end));
                }
                let packet = read_long_packet_for(&mut input, long, &self.recognizer)
                    .map_err(|source| PacketBoundaryError::LongPacket { source })?;
                let kind = packet.packet_type();
                let end = packet.end();
                let packet = packet.into_ranges(bytes);
                let packet = match kind {
                    LongPacketType::Initial => {
                        Packet::Protected(ProtectedPacket::Initial(packet, ()))
                    }
                    LongPacketType::ZeroRtt => {
                        Packet::Protected(ProtectedPacket::ZeroRtt(packet, ()))
                    }
                    LongPacketType::Handshake => {
                        Packet::Protected(ProtectedPacket::Handshake(packet, ()))
                    }
                    // The Retry packet extends to the end of the datagram.
                    LongPacketType::Retry => Packet::Retry(packet, ()),
                };
                Ok((packet, end))
            }
        }
    }
}

/// Failures of [`into_packets`] for one packet.
#[derive(Debug, Snafu)]
#[snafu(module(into_packets_error), visibility(pub(crate)))]
pub enum IntoPacketsError {
    /// The header does not tell where the packet ends. The rest of the
    /// datagram cannot be cut apart either, so the iteration ends.
    #[snafu(display("packet boundary unreadable"))]
    UnreadableBoundary {
        /// The failure of reading the header.
        source: PacketBoundaryError,
    },
    /// A packet's destination connection ID differs from the first packet's.
    /// RFC 9000 §12.2 says to ignore such a packet; the iteration goes on
    /// with the next one.
    #[snafu(display("destination connection ID differs from the first packet's"))]
    DcidDiffersFromFirst,
    /// A version 1 packet's Fixed Bit is 0. RFC 9000 §17.2 and §17.3.1 say
    /// to discard such a packet; its boundary is still read, so the
    /// iteration goes on with the next one.
    #[snafu(display("fixed bit is 0"))]
    FixedBitClear,
}

impl From<PacketBoundaryError> for IntoPacketsError {
    fn from(source: PacketBoundaryError) -> Self {
        Self::UnreadableBoundary { source }
    }
}

/// The header of a packet could not be read.
#[derive(Debug, Snafu)]
pub enum PacketBoundaryError {
    /// The version-independent fields of a long header could not be read.
    #[snafu(display("long header read failed"))]
    LongHeader {
        /// The failure of reading the fields.
        source: ReadLongHeaderError,
    },
    /// The version-specific fields of a long header packet could not be read.
    #[snafu(display("long header packet read failed"))]
    LongPacket {
        /// The failure of reading the fields.
        source: ReadLongPacketError,
    },
    /// The supported version list of a Version Negotiation packet could not
    /// be read.
    #[snafu(display("version negotiation packet read failed"))]
    VersionNegotiation {
        /// The failure of reading the list.
        source: ReadVersionNegotiationError,
    },
    /// A short header could not be read.
    #[snafu(display("short header read failed"))]
    ShortHeader {
        /// The failure of reading the header.
        source: ReadShortHeaderError,
    },
}

#[cfg(test)]
mod tests;
