//! Writing one packet into the datagram being written.
//!
//! A [`PacketWriter`] is started by the datagram writer with the packet's
//! send attempt and the keys of its level. Starting it writes the header:
//! the packet number is encoded against the largest acknowledged one of its
//! space at this moment (RFC 9000 §17.1, Appendix A.2), and a long header's
//! Length field is reserved at a fixed width, wide enough for the longest
//! packet the rest of the datagram can take (RFC 9000 §16 does not require
//! the shortest encoding). [`open`](PacketWriter::open) turns it into the
//! open packet frame sources write into; the writer goes with the open
//! packet, and with the closed packet it may turn into.
//!
//! When it is dropped with a frame written, the packet is sealed: PADDING
//! is added so the header protection sample lies inside the packet (RFC
//! 9001 §5.4.2), and, for the last packet of the datagram, so the datagram
//! reaches its floor; it goes before the frames when the last frame extends
//! to the end of the packet. Then the packet number is in place, the Length
//! field gets its value, the payload is protected and then the header, and
//! the send attempt is sealed with the packet's size; the sealed packet
//! stays in the datagram. Dropped without a frame, the header is taken back
//! and no packet number is used, unless the datagram needs a packet of
//! PADDING alone to reach its floor after an earlier packet. Dropped while a
//! panic unwinds, it does nothing.

use core::{fmt, num::NonZeroUsize};
use sakuya_wire_v1::frame::write::FlightClass;

use bytes::{BufMut as _, Bytes, BytesMut};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::{
    backend::{AEAD_TAG_LEN, CryptoBackend},
    header_protection::HeaderProtection,
    packet_key::{SealPacketError, SingleSpacePacketKey},
    packet_number::{EncodePacketNumberError, TruncatedPacketNumber},
    version::VersionProtection,
};
use sakuya_recovery_v1::send_journals::PacketSendAttempt;
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth, codec::write_var_int_field};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::{SAMPLE_DISTANCE, V1},
};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::padding::{PaddingRun, codec::write_padding_run},
    header::{
        LongPacketHeader, ShortPacketHeader,
        codec::{write_long_packet_header, write_short_packet_header},
    },
    packet_number::PacketNumber,
    role::Role,
};

use super::events::{PlainPacket, SealObserver};
use super::{
    aead_usage::AeadUsage,
    datagram_batch::{DatagramState, SealedInDatagram},
    keys::{DirectionKeys, OneRttProtection, OneRttSendKeys, SingleSpaceOneRtt},
};
use crate::{
    share::SoleLogicalPath,
    write::{NotLast, OpenPacket, PacketWriting, SummaryOf},
};

/// Permission to fill and conclude one of version 1's packets.
pub struct FillToken {
    _private: (),
}

pub(super) const FILL_TOKEN: FillToken = FillToken { _private: () };

/// The spin bit of every short header: nothing measures the RTT with it,
/// and an endpoint that does not may set it to any value (RFC 9000
/// §17.4).
const SPIN: bool = false;

/// How many bytes longer than the connection IDs this side asks the peer
/// to send with every datagram with content is, so that no stateless reset
/// the peer sends in reply is shorter than a packet it could be taken for
/// (RFC 9000 §10.3).
const BEYOND_LOCAL_ID: usize = 22;

/// What a packet starts with: its level, the keys it is protected with and
/// what its header carries besides the datagram's connection ID.
pub(super) enum PacketStart<
    'd,
    B: CryptoBackend,
    V: VersionProtection<B> = V1,
    K = SingleSpaceOneRtt<B, V>,
    PathKey = SoleLogicalPath,
> {
    /// An Initial packet.
    Initial {
        keys: &'d DirectionKeys<B, V>,
        scid: ConnectionId,
        token: Bytes,
    },
    /// A 0-RTT packet.
    ZeroRtt {
        keys: &'d DirectionKeys<B, V>,
        scid: ConnectionId,
    },
    /// A Handshake packet.
    Handshake {
        keys: &'d DirectionKeys<B, V>,
        scid: ConnectionId,
    },
    /// A 1-RTT packet.
    OneRtt {
        keys: &'d OneRttSendKeys<B, V, K>,
        usage: &'d mut AeadUsage,
        path: PathKey,
    },
}

/// The keys a packet is protected with.
enum SealingKeys<
    'd,
    B: CryptoBackend,
    V: VersionProtection<B> = V1,
    K = SingleSpaceOneRtt<B, V>,
    PathKey = SoleLogicalPath,
> {
    /// Those of Initial, 0-RTT or Handshake.
    Level(&'d DirectionKeys<B, V>),
    /// The current sending generation of 1-RTT, whose use is counted.
    OneRtt {
        keys: &'d OneRttSendKeys<B, V, K>,
        usage: &'d mut AeadUsage,
        path: PathKey,
    },
}

impl<B: CryptoBackend, V: VersionProtection<B>, K, PathKey> SealingKeys<'_, B, V, K, PathKey>
where
    K: OneRttProtection<B, V, PathKey>,
{
    fn seal(
        &self,
        number: PacketNumber,
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), SealPacketError> {
        match self {
            Self::Level(keys) => keys.packet.seal(number, packet, header_len),
            Self::OneRtt { keys, path, .. } => keys.packet().seal(path, number, packet, header_len),
        }
    }

    fn header(&self) -> &V::HeaderKey {
        match self {
            Self::Level(keys) => &keys.header,
            Self::OneRtt { keys, .. } => keys.header(),
        }
    }
}

/// The form of a packet's header.
#[derive(Debug, Clone, Copy)]
enum HeaderForm {
    /// A long header, whose Length field, `length_offset` bytes into the
    /// packet, is reserved at `width`.
    Long {
        length_offset: usize,
        width: VarIntWidth,
    },
    /// A short header.
    Short,
}

/// What the frames written so far make of the packet.
#[derive(Debug, Clone, Copy, Default)]
struct Written {
    frame: bool,
    ack_eliciting: bool,
    in_flight: bool,
    expands_datagram: bool,
}

// The batch can outlive any attempt, including the journal it borrows.
// Only an empty allocation ever crosses that boundary.
#[derive(Debug, Default)]
pub(super) struct AttemptRoom(Vec<usize>);

const MAX_ATTEMPT_WORDS: usize = 64;

impl AttemptRoom {
    fn fits<A>() -> bool {
        size_of::<A>() != 0
            && size_of::<A>() <= MAX_ATTEMPT_WORDS * size_of::<usize>()
            && align_of::<A>() == align_of::<usize>()
    }

    fn store<A>(&mut self, attempt: A) -> Box<[A; 1]> {
        if !Self::fits::<A>() || self.0.capacity() != size_of::<A>() / size_of::<usize>() {
            return Box::new([attempt]);
        }
        // Group enough words to let collect reuse the allocation even for
        // a large A. Neither conversion reads an element or constructs an A.
        debug_assert!(self.0.is_empty());
        let values = core::mem::take(&mut self.0)
            .into_iter()
            .array_chunks::<MAX_ATTEMPT_WORDS>()
            .map_while(|_| None)
            .collect();
        Self::store_in(values, attempt)
    }

    fn store_in<A>(mut values: Vec<A>, attempt: A) -> Box<[A; 1]> {
        // Reuse by collect is optional. Fall back to one fresh allocation.
        if values.capacity() != 1 {
            return Box::new([attempt]);
        }
        values.push(attempt);
        // The vector was empty and we pushed exactly one attempt.
        values
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!())
    }

    fn take<A>(&mut self, one: Box<[A; 1]>) -> A {
        if !Self::fits::<A>() {
            let [attempt] = *one;
            return attempt;
        }
        let mut values = Vec::from(one as Box<[A]>);
        // A boxed array of length one always supplies exactly one attempt.
        let attempt = values.pop().expect("one attempt per packet");
        self.retain(values.into_iter().map_while(|_| None).collect());
        attempt
    }

    fn retain(&mut self, words: Vec<usize>) {
        debug_assert!(words.is_empty());
        if words.capacity() <= MAX_ATTEMPT_WORDS {
            self.0 = words;
        }
    }
}

/// One packet being written into a datagram.
///
/// `A` is its send attempt, `B` the crypto backend of its keys, `V` the QUIC
/// version tag, `K` the 1-RTT protection key, and `PathKey` the logical path
/// key for 1-RTT nonces.
pub struct PacketWriter<
    'd,
    A,
    B,
    O = (),
    V = V1,
    K = SingleSpaceOneRtt<B, V>,
    PathKey = SoleLogicalPath,
> where
    A: PacketSendAttempt,
    B: CryptoBackend,
    O: SealObserver,
    V: VersionProtection<B>,
    K: OneRttProtection<B, V, PathKey>,
{
    buffer: &'d mut BytesMut,
    datagram: &'d mut DatagramState,
    slot: &'d mut Option<SealedInDatagram<A::Sealed>>,
    /// Kept until the packet is sealed or taken back.
    attempt: Option<Box<[A; 1]>>,
    attempt_room: Option<&'d mut AttemptRoom>,
    // Preserve the inline attempt's Unpin requirement despite the indirection.
    owns_attempt: core::marker::PhantomData<A>,
    keys: SealingKeys<'d, B, V, K, PathKey>,
    level: EncryptionLevel,
    number: PacketNumber,
    form: HeaderForm,
    /// Where the packet starts in the buffer.
    start: usize,
    /// The offset of the Packet Number field in the packet.
    pn_offset: usize,
    /// The length of the header, up to the end of the Packet Number field.
    header_len: usize,
    written: Written,
    closed: bool,
    more_follow: bool,
    pmtu_probe: bool,
    /// Makes the summary of PADDING in the attempt's sum of summaries.
    padding: fn() -> A::Summary,
    /// Sees the packet in plaintext just before it is sealed.
    observer: &'d mut O,
}

impl<A, B, O, V, K, PathKey> fmt::Debug for PacketWriter<'_, A, B, O, V, K, PathKey>
where
    A: PacketSendAttempt,
    B: CryptoBackend,
    O: SealObserver,
    V: VersionProtection<B>,
    K: OneRttProtection<B, V, PathKey>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketWriter")
            .field("level", &self.level)
            .field("number", &self.number)
            .field("start", &self.start)
            .field("header_len", &self.header_len)
            .field("written", &self.written)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl<'d, A, B, O, V, K, PathKey> PacketWriter<'d, A, B, O, V, K, PathKey>
where
    A: PacketSendAttempt,
    B: CryptoBackend,
    O: SealObserver,
    V: VersionProtection<B>,
    K: OneRttProtection<B, V, PathKey>,
{
    /// Write the header of the packet `start` describes at the end of
    /// `buffer`, in the datagram of `datagram`, for `attempt`, whose sealed
    /// packet goes into `slot`; `observer` sees it just before it is
    /// sealed.
    #[allow(clippy::too_many_arguments)] // the borrows of the datagram writer's parts
    pub(super) fn start(
        select: impl FnOnce(V) -> bool,
        buffer: &'d mut BytesMut,
        datagram: &'d mut DatagramState,
        slot: &'d mut Option<SealedInDatagram<A::Sealed>>,
        attempt: A,
        start: PacketStart<'d, B, V, K, PathKey>,
        largest_acked: Option<PacketNumber>,
        padding: fn() -> A::Summary,
        observer: &'d mut O,
    ) -> Result<Self, EncodePacketNumberError> {
        Self::start_in_batch(
            select,
            buffer,
            None,
            datagram,
            slot,
            attempt,
            start,
            largest_acked,
            padding,
            observer,
        )
    }

    #[allow(clippy::too_many_arguments)] // the borrows of the datagram writer's parts
    pub(super) fn start_in_batch(
        select: impl FnOnce(V) -> bool,
        buffer: &'d mut BytesMut,
        mut attempt_room: Option<&'d mut AttemptRoom>,
        datagram: &'d mut DatagramState,
        slot: &'d mut Option<SealedInDatagram<A::Sealed>>,
        attempt: A,
        start: PacketStart<'d, B, V, K, PathKey>,
        largest_acked: Option<PacketNumber>,
        padding: fn() -> A::Summary,
        observer: &'d mut O,
    ) -> Result<Self, EncodePacketNumberError> {
        let number = attempt.packet_number();
        let truncated = TruncatedPacketNumber::encode(number, largest_acked)?;
        let fixed_bit = select(match &start {
            PacketStart::Initial { keys, .. }
            | PacketStart::Handshake { keys, .. }
            | PacketStart::ZeroRtt { keys, .. } => keys.version(),
            PacketStart::OneRtt { keys, .. } => keys.packet().version(),
        });
        let pn_length = truncated.encoded_len();
        let packet_start = buffer.len();
        let dcid = datagram.dcid;
        // the Length value never exceeds what is left of the datagram
        let room = datagram
            .max_len
            .saturating_sub(packet_start - datagram.start);
        let width = VarIntWidth::shortest(VarInt::try_from(room).unwrap_or(VarInt::MAX));
        let reserved = VarIntField::new(VarInt::ZERO, width);
        // invariant: zero fits in every width
        let reserved = reserved.expect("zero fits in every width");
        let long = |header: LongPacketHeader<V>, buffer: &mut BytesMut| {
            let form = HeaderForm::Long {
                length_offset: header.length_offset(),
                width,
            };
            let pn_offset = header.packet_number_offset();
            write_long_packet_header(buffer, header.with_fixed_bit(fixed_bit));
            (form, pn_offset)
        };
        let (level, keys, (form, pn_offset)) = match start {
            PacketStart::Initial { keys, scid, token } => {
                // invariant: a token is far shorter than 2^62 bytes
                let token_len =
                    VarInt::try_from(token.len()).expect("a token is shorter than 2^62");
                let header = LongPacketHeader::initial_for(
                    keys.version(),
                    dcid,
                    scid,
                    VarIntWidth::shortest(token_len),
                    token,
                    pn_length,
                    reserved,
                );
                // invariant: the shortest width holds the token's length
                let header = header.expect("the shortest width holds the token length");
                (
                    EncryptionLevel::Initial,
                    SealingKeys::Level(keys),
                    long(header, buffer),
                )
            }
            PacketStart::ZeroRtt { keys, scid } => {
                let header =
                    LongPacketHeader::zero_rtt_for(keys.version(), dcid, scid, pn_length, reserved);
                (
                    EncryptionLevel::ZeroRtt,
                    SealingKeys::Level(keys),
                    long(header, buffer),
                )
            }
            PacketStart::Handshake { keys, scid } => {
                let header = LongPacketHeader::handshake_for(
                    keys.version(),
                    dcid,
                    scid,
                    pn_length,
                    reserved,
                );
                (
                    EncryptionLevel::Handshake,
                    SealingKeys::Level(keys),
                    long(header, buffer),
                )
            }
            PacketStart::OneRtt { keys, usage, path } => {
                let header = ShortPacketHeader::new(SPIN, keys.key_phase(), pn_length, dcid);
                let pn_offset = header.packet_number_offset();
                write_short_packet_header(buffer, header.with_fixed_bit(fixed_bit));
                (
                    EncryptionLevel::OneRtt,
                    SealingKeys::OneRtt { keys, usage, path },
                    (HeaderForm::Short, pn_offset),
                )
            }
        };
        buffer.extend_from_slice(truncated.as_bytes());
        let header_len = pn_offset + pn_length.get();
        debug_assert_eq!(buffer.len() - packet_start, header_len);
        Ok(Self {
            buffer,
            datagram,
            slot,
            attempt: Some(match attempt_room.as_deref_mut() {
                Some(room) => room.store(attempt),
                None => Box::new([attempt]),
            }),
            attempt_room,
            owns_attempt: core::marker::PhantomData,
            keys,
            level,
            number,
            form,
            start: packet_start,
            pn_offset,
            header_len,
            written: Written::default(),
            closed: false,
            more_follow: false,
            pmtu_probe: false,
            padding,
            observer,
        })
    }

    /// The packet number the packet gets if it is sealed.
    pub fn packet_number(&self) -> PacketNumber {
        self.number
    }

    /// The packet is a PMTU probe: its loss is no congestion signal (RFC
    /// 9000 §14.4).
    pub fn mark_pmtu_probe(&mut self) {
        self.pmtu_probe = true;
    }

    /// The open packet frame sources write into, for sources of class `C`,
    /// in the position [`NotLast`].
    pub fn open<C>(self) -> OpenPacket<Self, C, NotLast> {
        OpenPacket::new(self, &FILL_TOKEN)
    }

    /// The length of the payload written so far.
    fn payload_len(&self) -> usize {
        self.buffer.len() - self.start - self.header_len
    }

    /// The PADDING the payload needs so the header protection sample lies
    /// inside the packet: the Packet Number field and the payload together
    /// at least four bytes (RFC 9001 §5.4.2).
    fn sample_shortfall(&self) -> usize {
        let pn_len = self.header_len - self.pn_offset;
        SAMPLE_DISTANCE.saturating_sub(pn_len + self.payload_len())
    }

    /// The shortest a datagram with content is.
    fn shortest_datagram(&self) -> usize {
        // a stateless reset the peer answers with is shorter than any
        // datagram this side sends (RFC 9000 §10.3, SHOULD)
        self.datagram.local_id_length.get() + BEYOND_LOCAL_ID
    }

    /// Write `len` bytes of PADDING: before the frames when the packet is
    /// closed, after them otherwise.
    fn write_padding(&mut self, len: NonZeroUsize) {
        if self.closed {
            let offset = self.start + self.header_len;
            let pad = len.get();
            let old_len = self.buffer.len();
            self.buffer.resize(old_len + pad, 0);
            self.buffer.copy_within(offset..old_len, offset + pad);
            self.buffer[offset..offset + pad].fill(0);
        } else {
            write_padding_run(&mut self.buffer, PaddingRun::new(len));
        }
    }

    /// Seal the packet with `attempt`, or take its header back.
    fn finish(&mut self, mut attempt: A) {
        if self.written.frame {
            if self.level == EncryptionLevel::Initial
                && (self.datagram.role == Role::Client || self.written.ack_eliciting)
            {
                // RFC 9000 §14.1
                self.datagram.raise_floor(MIN_DATAGRAM_SIZE);
            }
            if self.written.expands_datagram {
                // RFC 9000 §8.2.1, §8.2.2; the largest size already keeps
                // within the anti-amplification limit
                self.datagram.raise_floor(MIN_DATAGRAM_SIZE);
            }
            self.datagram.raise_floor(self.shortest_datagram());
        }
        let sample = self.sample_shortfall();
        let unpadded = self.buffer.len() - self.datagram.start + sample + AEAD_TAG_LEN;
        let to_floor = if self.more_follow {
            0
        } else {
            self.datagram.floor.saturating_sub(unpadded)
        };
        if !self.written.frame {
            // only to bring the datagram to its floor after an earlier
            // packet, when it fits
            let padding_alone = to_floor > 0
                && self.datagram.packets > 0
                && unpadded + to_floor <= self.datagram.max_len;
            if !padding_alone {
                self.buffer.truncate(self.start);
                return;
            }
        }
        if let Some(padding) = NonZeroUsize::new(sample + to_floor) {
            self.write_padding(padding);
            attempt.record_frame((self.padding)(), false, true);
            self.written.frame = true;
            self.written.in_flight = true;
        }
        self.buffer.put_bytes(0, AEAD_TAG_LEN);
        let packet_len = self.buffer.len() - self.start;
        if let HeaderForm::Long {
            length_offset,
            width,
        } = self.form
        {
            // invariant: the width was chosen for the longest packet the
            // datagram can take, and the packet keeps within it
            let length = VarInt::try_from(packet_len - self.pn_offset)
                .ok()
                .and_then(|length| VarIntField::new(length, width).ok())
                .expect("the reserved width holds the packet's length");
            // invariant: the reserved Length field lies inside the packet
            write_var_int_field(&mut &mut self.buffer[self.start + length_offset..], length);
        }
        let packet = &mut self.buffer[self.start..];
        if O::ENABLED {
            self.observer.sealing(&PlainPacket {
                level: self.level,
                number: self.number.get(),
                bytes: &packet[..packet_len - AEAD_TAG_LEN],
                header_len: self.header_len,
                wire_len: packet_len,
                pmtu_probe: self.pmtu_probe,
            });
        }
        // invariant: the tag has its room, and the payload is long enough
        // to sample
        self.keys
            .seal(self.number, packet, self.header_len)
            .expect("the packet has room for its tag");
        self.keys
            .header()
            .apply(packet, self.pn_offset)
            .expect("the payload is long enough to sample");
        if let SealingKeys::OneRtt { usage, .. } = &mut self.keys {
            usage.sealed();
        }
        // invariant: a frame was recorded
        let sealed = attempt
            .seal(packet_len, self.pmtu_probe, self.datagram.ecn)
            .expect("a packet with a frame is sealed");
        *self.slot = Some(SealedInDatagram {
            sealed,
            in_flight: self.written.in_flight.then_some(packet_len),
            ack_eliciting: self.written.ack_eliciting,
        });
        self.datagram.packets += 1;
        if self.written.in_flight {
            self.datagram.in_flight += packet_len;
        }
        if self.level == EncryptionLevel::OneRtt {
            self.datagram.ends_with_short_header = true;
        }
    }
}

impl<A, B, O, V, K, PathKey> PacketWriting for PacketWriter<'_, A, B, O, V, K, PathKey>
where
    A: PacketSendAttempt,
    B: CryptoBackend,
    O: SealObserver,
    V: VersionProtection<B>,
    K: OneRttProtection<B, V, PathKey>,
{
    type Attempt = A;
    type FillToken = FillToken;

    fn room(&self, class: FlightClass) -> usize {
        let datagram_len = self.buffer.len() - self.datagram.start;
        let room = self
            .datagram
            .max_len
            .saturating_sub(datagram_len + AEAD_TAG_LEN);
        // once a frame counts in flight, so does the whole packet
        let room = if class == FlightClass::InFlight || self.written.in_flight {
            let packet_len = self.buffer.len() - self.start + AEAD_TAG_LEN;
            room.min(
                self.datagram
                    .in_flight_room
                    .saturating_sub(self.datagram.in_flight + packet_len),
            )
        } else {
            room
        };
        // a frame shorter than the shortfall is padded up to it
        if room >= self.sample_shortfall() {
            room
        } else {
            0
        }
    }

    /// Only what the shortest datagram and the header protection sample
    /// need: no ACK frame is as long as the datagrams of RFC 9000 §14.1.
    fn padding_shortfall(&self) -> usize {
        if self.written.in_flight {
            return 0;
        }
        let datagram_len = self.buffer.len() - self.datagram.start + AEAD_TAG_LEN;
        self.shortest_datagram()
            .min(self.datagram.max_len)
            .saturating_sub(datagram_len)
            .max(self.sample_shortfall())
    }

    fn buffer(&mut self) -> &mut BytesMut {
        self.buffer
    }

    fn buffer_len(&self) -> usize {
        self.buffer.len()
    }

    fn frame_written(
        &mut self,
        summary: SummaryOf<Self>,
        ack_eliciting: bool,
        in_flight: bool,
        expands_datagram: bool,
    ) {
        // invariant: the attempt is kept until the writer is dropped
        self.attempt
            .as_mut()
            .expect("the attempt is kept until the packet is sealed")[0]
            .record_frame(summary, ack_eliciting, in_flight);
        self.written.frame = true;
        self.written.ack_eliciting |= ack_eliciting;
        self.written.in_flight |= in_flight;
        self.written.expands_datagram |= expands_datagram;
    }

    fn close(&mut self) {
        self.closed = true;
    }

    fn conclude(&mut self, more: bool) {
        self.more_follow = more;
    }
}

impl<A, B, O, V, K, PathKey> Drop for PacketWriter<'_, A, B, O, V, K, PathKey>
where
    A: PacketSendAttempt,
    B: CryptoBackend,
    O: SealObserver,
    V: VersionProtection<B>,
    K: OneRttProtection<B, V, PathKey>,
{
    fn drop(&mut self) {
        // a panic ends the whole connection: no packet number is used
        if std::thread::panicking() {
            return;
        }
        if let Some(one) = self.attempt.take() {
            let attempt = match self.attempt_room.take() {
                Some(room) => room.take(one),
                None => {
                    let [attempt] = *one;
                    attempt
                }
            };
            self.finish(attempt);
        }
    }
}

#[cfg(test)]
mod tests;
