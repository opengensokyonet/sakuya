//! The close packet of each link path: sealed once as the link path closes,
//! then sent again as it is.
//!
//! When a link path enters `Closing`, its [`ClosePacket`] is sealed: one
//! datagram with a CONNECTION_CLOSE frame in a packet of each level that
//! has keys to send with at that moment, in increasing level (RFC 9000
//! §10.2.3); once the handshake is confirmed only 1-RTT. A client's 0-RTT
//! packet carries it only when the application took the handle of the
//! layer before the handshake completed, as it asks for 0-RTT so (RFC 9001
//! §5.6, which counts CONNECTION_CLOSE with the frames of application
//! data). It waits while the
//! peer's connection ID is not known, and is sealed once it is; a link path
//! that is draining seals nothing.
//!
//! The close of each level follows from this endpoint's reason in the
//! record of why the connection closed: the close its error gives
//! ([`LocalCloseCause::immediate_close`](super::close::LocalCloseCause::immediate_close)), adjusted by the connection's
//! [`ImmediateClosePolicy`](super::close::ImmediateClosePolicy) for the level, and then, in Initial and
//! Handshake packets, an application close becomes a transport close with
//! APPLICATION_ERROR and no reason phrase (RFC 9000 §10.2.3). A reason
//! phrase that does not fit is cut to its longest prefix that does,
//! at a character boundary when it is UTF-8: the levels are filled from
//! the lowest, each leaving room for the frames of the levels after it
//! without a reason phrase, so every level carries its error code. The
//! datagram is at most as large as every path carries (RFC 9000 §14), and
//! its reason phrases keep within the anti-amplification credit of the
//! logical link; a client's datagram with an Initial packet is padded to
//! 1200 bytes (§14.1). A reason that gives no close, the end of a link
//! ([`LocalCloseCause::LinkEnded`](super::close::LocalCloseCause::LinkEnded)), seals nothing: it ends the connection
//! at once, and no link path closes for it.
//!
//! The destination connection ID is the first the link path is offered,
//! chosen once, even when it is the only one left for the active link path:
//! one close that arrives is enough, and the active link path may lack the
//! credit to send any. Each packet takes the next packet number of its space, past
//! those the close packets of the other link paths of the logical path
//! took, so that no packet number protects two packets; the close packet
//! does not enter the send journals, and counts nothing in flight. Once it
//! is sealed, it counts the datagrams the link path receives, from none:
//! the link path's planner decides by the count when it goes again
//! ([`CloseResendFacts`](crate::send_strategy::CloseResendFacts)); the keys
//! of each level then keep only their receiving half, once every closing
//! link path has sealed its own.

pub(in crate::v1) mod driver;
#[doc(hidden)]
pub mod seal_driver;

use core::{fmt, marker::PhantomData};
use sakuya_wire_v1::frame::write::AckOnlyClass;

use bytes::{Bytes, BytesMut};

use sakuya_link::EcnMarking;
use sakuya_packet_protection_v1::{backend::CryptoBackend, version::VersionProtection};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind, send_journals::PacketSendAttempt,
};
use sakuya_stream_v1::connection::{ImmediateClose, TransportImmediateClose};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::connection_close::{CloseErrorCode, ConnectionCloseFrame},
    header::V1,
    packet_number::PacketNumber,
    role::Role,
    transport_error::TransportErrorCode,
};

use super::{
    aead_usage::AeadUsage,
    component_events::ClosePacketChanged,
    datagram_batch::{DatagramState, SealedInDatagram},
    events::{ConnectionEvents, PlainPacket, PlainPacketSnapshot, SealObserver},
    keys::{DirectionKeys, OneRttProtection, OneRttSendKeys, SingleSpaceOneRtt},
    packet_writer::{FILL_TOKEN, PacketStart, PacketWriter},
    send_planning::{NextPacketNumber, packet_overheads},
};
#[cfg(test)]
use crate::share::SoleLogicalPath;
use crate::{component_event::Happened, send_strategy::PlannedPacketKind, write::PaddingSummary};

/// The close packet of a link path, in the link path's node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosePacket {
    /// Not sealed: the link path is not closing, the peer's connection ID
    /// is not known yet, or the link path drained before it was sealed.
    Unsealed,
    /// Sealed, to be sent again as it is.
    Sealed(SealedClosePacket),
}

impl ClosePacket {
    /// The sealed close packet, once there is one.
    pub fn sealed(&self) -> Option<&SealedClosePacket> {
        match self {
            Self::Unsealed => None,
            Self::Sealed(sealed) => Some(sealed),
        }
    }

    /// Whether the close packet is sealed.
    pub fn is_sealed(&self) -> bool {
        matches!(self, Self::Sealed(_))
    }

    /// A datagram arrived on the closing link path: a sealed close packet
    /// counts it. What happened, when it is sealed.
    #[must_use = "what happened is to be published in the lend"]
    pub(super) fn datagram_received(&mut self) -> Option<Happened<ClosePacketChanged>> {
        let Self::Sealed(sealed) = self else {
            return None;
        };
        sealed.datagrams_received = sealed.datagrams_received.saturating_add(1);
        Some(Happened::new())
    }
}

/// A sealed close packet: the bytes of its datagram, the packet number it
/// took in each space it has a packet of, and how many datagrams the link
/// path received since it was sealed.
#[derive(Clone, Eq)]
pub struct SealedClosePacket {
    datagram: Bytes,
    packet_numbers: [Option<PacketNumber>; 3],
    datagrams_received: u64,
    plain_packets: Vec<PlainPacketSnapshot>,
}

impl PartialEq for SealedClosePacket {
    fn eq(&self, other: &Self) -> bool {
        self.datagram == other.datagram
            && self.packet_numbers == other.packet_numbers
            && self.datagrams_received == other.datagrams_received
    }
}

impl SealedClosePacket {
    /// The bytes of the datagram.
    pub fn datagram(&self) -> &Bytes {
        &self.datagram
    }

    /// The packet number its packet of `space` took, if it has one.
    pub fn packet_number(&self, space: PacketNumberSpaceKind) -> Option<PacketNumber> {
        self.packet_numbers[space_index(space)]
    }

    /// How many datagrams the link path received since the close packet
    /// was sealed, while it closes.
    pub fn datagrams_received(&self) -> u64 {
        self.datagrams_received
    }

    /// Plaintext packet snapshots captured when events were active at seal time.
    pub(crate) fn plain_packets(&self) -> &[PlainPacketSnapshot] {
        &self.plain_packets
    }
}

impl fmt::Debug for SealedClosePacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedClosePacket")
            .field("len", &self.datagram.len())
            .field("packet_numbers", &self.packet_numbers)
            .field("datagrams_received", &self.datagrams_received)
            .finish()
    }
}

fn space_index(space: PacketNumberSpaceKind) -> usize {
    match space {
        PacketNumberSpaceKind::Initial => 0,
        PacketNumberSpaceKind::Handshake => 1,
        PacketNumberSpaceKind::ApplicationData => 2,
    }
}

/// The connection's [`ImmediateClosePolicy`](super::close::ImmediateClosePolicy) `P`, in the connection node.
#[derive(Debug)]
pub struct ConnectionImmediateClosePolicy<P>(P);

impl<P> ConnectionImmediateClosePolicy<P> {
    /// The policy `policy`.
    pub fn new(policy: P) -> Self {
        Self(policy)
    }

    /// The policy.
    pub fn policy(&self) -> &P {
        &self.0
    }

    /// The policy, to adjust a close with.
    pub fn policy_mut(&mut self) -> &mut P {
        &mut self.0
    }
}

// ---- the close of each level ----

/// The close to send in a packet of `level`, from what the policy gave: in
/// Initial and Handshake packets an application close becomes a transport
/// close with APPLICATION_ERROR and no reason phrase (RFC 9000 §10.2.3);
/// the policy cannot change that.
fn close_at_level(close: ImmediateClose, level: EncryptionLevel) -> ImmediateClose {
    match (close, level) {
        (ImmediateClose::Application(_), EncryptionLevel::Initial | EncryptionLevel::Handshake) => {
            ImmediateClose::Transport(TransportImmediateClose {
                code: TransportErrorCode::APPLICATION_ERROR,
                frame_type: None,
                reason_phrase: Bytes::new(),
            })
        }
        (close, _) => close,
    }
}

/// The CONNECTION_CLOSE frame of `close` in at most `room` bytes: the
/// longest prefix of its reason phrase that fits, cut at a character
/// boundary when the phrase is UTF-8 and at a byte otherwise (RFC 9000
/// §19.19). Where not even an empty reason phrase fits, the frame has none
/// and is longer than `room`.
fn close_frame(close: &ImmediateClose, room: usize) -> ConnectionCloseFrame<Bytes> {
    let (error_code, phrase) = match close {
        ImmediateClose::Transport(close) => (
            CloseErrorCode::Transport {
                code: VarIntField::shortest(close.code),
                frame_type: VarIntField::shortest(close.frame_type.unwrap_or(VarInt::ZERO)),
            },
            &close.reason_phrase,
        ),
        ImmediateClose::Application(close) => (
            CloseErrorCode::Application {
                code: VarIntField::shortest(close.code),
            },
            &close.reason_phrase,
        ),
    };
    let fields =
        frame_with(error_code, Bytes::new()).encoded_len() - VarIntWidth::One.encoded_len();
    let len = reason_phrase_prefix(phrase, room.saturating_sub(fields));
    frame_with(error_code, phrase.slice(..len))
}

/// The frame of `error_code` with `phrase`, its Reason Phrase Length field
/// as short as the phrase allows.
fn frame_with(error_code: CloseErrorCode, phrase: Bytes) -> ConnectionCloseFrame<Bytes> {
    // invariant: a reason phrase is far shorter than 2^62 bytes, and the
    // shortest width holds its length
    let length = VarInt::try_from(phrase.len()).expect("a reason phrase is shorter than 2^62");
    ConnectionCloseFrame::new(error_code, VarIntWidth::shortest(length), phrase)
        .expect("the shortest width holds the reason phrase's length")
}

/// The length of the longest prefix of `phrase` that, with its Reason
/// Phrase Length field, takes at most `room` bytes; at a character boundary
/// when `phrase` is UTF-8.
fn reason_phrase_prefix(phrase: &[u8], room: usize) -> usize {
    let mut len = 0;
    for width in [
        VarIntWidth::One,
        VarIntWidth::Two,
        VarIntWidth::Four,
        VarIntWidth::Eight,
    ] {
        let Some(left) = room.checked_sub(width.encoded_len()) else {
            break;
        };
        let longest = usize::try_from(width.max_value().get()).unwrap_or(usize::MAX);
        len = len.max(phrase.len().min(left).min(longest));
    }
    if let Ok(text) = core::str::from_utf8(phrase) {
        while !text.is_char_boundary(len) {
            len -= 1;
        }
    }
    len
}

// ---- writing the datagram ----

/// What a packet of the close packet hands its packet number to: no record
/// is made of it.
#[derive(Debug)]
struct ClosePacketAttempt {
    number: PacketNumber,
    framed: bool,
}

impl PacketSendAttempt for ClosePacketAttempt {
    type Summary = PaddingSummary;
    type Sealed = PacketNumber;

    fn packet_number(&self) -> PacketNumber {
        self.number
    }

    fn record_frame(&mut self, _: PaddingSummary, _: bool, _: bool) {
        self.framed = true;
    }

    fn seal(self, _: usize, _: bool, _: EcnMarking) -> Option<PacketNumber> {
        self.framed.then_some(self.number)
    }
}

/// The keys one level of the close packet is sealed with.
#[derive(Debug)]
enum ClosePacketKeys<
    'k,
    B: CryptoBackend,
    V: VersionProtection<B> = V1,
    K = SingleSpaceOneRtt<B, V>,
> {
    /// An Initial packet's.
    Initial(&'k DirectionKeys<B, V>),
    /// A 0-RTT packet's.
    ZeroRtt(&'k DirectionKeys<B, V>),
    /// A Handshake packet's.
    Handshake(&'k DirectionKeys<B, V>),
    /// A 1-RTT packet's, of the current sending generation.
    OneRtt(&'k OneRttSendKeys<B, V, K>),
}

impl<B: CryptoBackend, V: VersionProtection<B>, K> ClosePacketKeys<'_, B, V, K> {
    fn space(&self) -> PacketNumberSpaceKind {
        match self {
            Self::Initial(_) => PacketNumberSpaceKind::Initial,
            Self::Handshake(_) => PacketNumberSpaceKind::Handshake,
            Self::ZeroRtt(_) | Self::OneRtt(_) => PacketNumberSpaceKind::ApplicationData,
        }
    }

    fn kind(&self) -> PlannedPacketKind {
        match self {
            Self::Initial(_) => PlannedPacketKind::Initial,
            Self::Handshake(_) => PlannedPacketKind::Handshake,
            Self::ZeroRtt(_) => PlannedPacketKind::ZeroRtt,
            Self::OneRtt(_) => PlannedPacketKind::OneRtt,
        }
    }
}

/// One level of the close packet: the keys of its packet, its packet
/// number and the largest acknowledged in its space, and its close.
#[derive(Debug)]
struct ClosePacketLevel<
    'k,
    B: CryptoBackend,
    V: VersionProtection<B> = V1,
    K = SingleSpaceOneRtt<B, V>,
> {
    keys: ClosePacketKeys<'k, B, V, K>,
    number: PacketNumber,
    largest_acked: Option<PacketNumber>,
    close: ImmediateClose,
}

struct CloseKeys<'k, B: CryptoBackend, V: VersionProtection<B> = V1, K = SingleSpaceOneRtt<B, V>> {
    initial: Option<&'k DirectionKeys<B, V>>,
    early: Option<&'k DirectionKeys<B, V>>,
    handshake: Option<&'k DirectionKeys<B, V>>,
    one_rtt: Option<&'k OneRttSendKeys<B, V, K>>,
}

impl<'k, B: CryptoBackend, V: VersionProtection<B>, K> CloseKeys<'k, B, V, K> {
    fn levels(
        self,
        mut numbers: impl FnMut(PacketNumberSpaceKind) -> Option<(PacketNumber, Option<PacketNumber>)>,
        mut close: impl FnMut(EncryptionLevel) -> ImmediateClose,
    ) -> Vec<ClosePacketLevel<'k, B, V, K>> {
        let keys = [
            self.initial
                .map(|keys| (ClosePacketKeys::Initial(keys), EncryptionLevel::Initial)),
            self.early
                .map(|keys| (ClosePacketKeys::ZeroRtt(keys), EncryptionLevel::ZeroRtt)),
            self.handshake
                .map(|keys| (ClosePacketKeys::Handshake(keys), EncryptionLevel::Handshake)),
            self.one_rtt
                .map(|keys| (ClosePacketKeys::OneRtt(keys), EncryptionLevel::OneRtt)),
        ];
        keys.into_iter()
            .flatten()
            .filter_map(|(keys, level)| {
                let (number, largest_acked) = numbers(keys.space())?;
                Some(ClosePacketLevel {
                    keys,
                    number,
                    largest_acked,
                    close: close(level),
                })
            })
            .collect()
    }
}

/// What the datagram of a close packet is written to: its connection IDs,
/// the token of an Initial packet in it, the side that sends it, the
/// largest it may be, and the bytes within which its reason phrases keep.
#[derive(Debug, Clone)]
struct ClosePacketShape {
    dcid: ConnectionId,
    scid: ConnectionId,
    initial_token: Bytes,
    role: Role,
    max_len: usize,
    budget: usize,
}

/// The close packets as they were sealed, in plaintext, for the
/// connection's events `X` at instants `I`: kept only when they record
/// anything, to be emitted when the link accepts a copy of the close datagram.
struct SealedCopies<X, I> {
    /// Whether this connection's events are recorded: nothing is copied
    /// otherwise.
    record: bool,
    packets: Vec<PlainPacketSnapshot>,
    events: PhantomData<fn() -> (X, I)>,
}

impl<X: ConnectionEvents<I>, I> SealObserver for SealedCopies<X, I> {
    const ENABLED: bool = X::ENABLED;

    fn sealing(&mut self, packet: &PlainPacket<'_>) {
        if !self.record {
            return;
        }
        self.packets.push(PlainPacketSnapshot::from_plain(packet));
    }
}

/// Write `levels`, in increasing level, into one datagram of `shape`, the
/// use of 1-RTT keys counted in `usage`, each packet seen by `observer` as
/// it is sealed; `None` when no packet fits.
#[cfg(test)]
fn write_close_datagram<B: CryptoBackend, O: SealObserver>(
    levels: Vec<ClosePacketLevel<'_, B>>,
    shape: ClosePacketShape,
    usage: &mut AeadUsage,
    observer: &mut O,
) -> Option<SealedClosePacket> {
    write_close_datagram_for::<B, O, V1, SingleSpaceOneRtt<B, V1>, SoleLogicalPath>(
        levels,
        shape,
        SoleLogicalPath,
        usage,
        observer,
        &mut crate::protocol::FixedQuicBit,
    )
}

/// Write `levels` for version `V`, 1-RTT protection key `K`, and logical path
/// key `path`.
fn write_close_datagram_for<B, O, V, K, PathKey>(
    levels: Vec<ClosePacketLevel<'_, B, V, K>>,
    shape: ClosePacketShape,
    path: PathKey,
    usage: &mut AeadUsage,
    observer: &mut O,
    quic_bit: &mut impl crate::protocol::QuicBitSpec,
) -> Option<SealedClosePacket>
where
    B: CryptoBackend,
    O: SealObserver,
    V: VersionProtection<B>,
    K: OneRttProtection<B, V, PathKey>,
    PathKey: crate::layer::LogicalPathKey,
{
    let next = |kind| {
        levels
            .iter()
            .find(|level| level.keys.kind() == kind)
            .map(|level| NextPacketNumber {
                next: level.number,
                largest_acked: level.largest_acked,
            })
    };
    let overheads = packet_overheads(
        Some(shape.dcid.len()),
        shape.scid.len(),
        shape.initial_token.len(),
        shape.max_len,
        next(PlannedPacketKind::Initial),
        next(PlannedPacketKind::Handshake),
        next(PlannedPacketKind::ZeroRtt),
        next(PlannedPacketKind::OneRtt),
        shape.role,
    );
    // what each level leaves for the levels after it: their packets with
    // frames that have no reason phrase
    let least: Vec<usize> = levels
        .iter()
        .map(|level| {
            overheads.of(level.keys.kind()).unwrap_or(0)
                + close_frame(&level.close, 0).encoded_len()
        })
        .collect();
    let mut reserves = vec![0; levels.len()];
    for at in (0..levels.len().saturating_sub(1)).rev() {
        reserves[at] = reserves[at + 1] + least[at + 1];
    }
    let slack = shape.max_len.saturating_sub(shape.budget);
    let mut buffer = BytesMut::new();
    let mut state = DatagramState {
        dcid: shape.dcid,
        role: shape.role,
        local_id_length: shape.scid.length(),
        start: 0,
        max_len: shape.max_len,
        in_flight_room: shape.max_len,
        in_flight: 0,
        floor: 0,
        packets: 0,
        ends_with_short_header: false,
        ecn: EcnMarking::NotEct,
    };
    let mut packet_numbers = [None; 3];
    let count = levels.len();
    for (at, level) in levels.into_iter().enumerate() {
        let kind = level.keys.kind();
        let space = level.keys.space();
        let start = match level.keys {
            ClosePacketKeys::Initial(keys) => PacketStart::Initial {
                keys,
                scid: shape.scid,
                token: shape.initial_token.clone(),
            },
            ClosePacketKeys::ZeroRtt(keys) => PacketStart::ZeroRtt {
                keys,
                scid: shape.scid,
            },
            ClosePacketKeys::Handshake(keys) => PacketStart::Handshake {
                keys,
                scid: shape.scid,
            },
            ClosePacketKeys::OneRtt(keys) => PacketStart::OneRtt {
                keys,
                usage: &mut *usage,
                path: path.clone(),
            },
        };
        let mut slot: Option<SealedInDatagram<PacketNumber>> = None;
        let attempt = ClosePacketAttempt {
            number: level.number,
            framed: false,
        };
        let Ok(writer) = PacketWriter::<_, B, O, V, K, PathKey>::start(
            |version| {
                quic_bit.fixed_bit(crate::protocol::QuicBitContext {
                    kind,
                    closing: true,
                    role: shape.role,
                    path: &path,
                    version: sakuya_wire_v1::header::LongHeaderVersion::version(version),
                })
            },
            &mut buffer,
            &mut state,
            &mut slot,
            attempt,
            start,
            level.largest_acked,
            || PaddingSummary,
            &mut *observer,
        ) else {
            continue;
        };
        let mut open = writer.open::<AckOnlyClass>();
        let room = open
            .remaining()
            .saturating_sub(reserves[at])
            .saturating_sub(slack);
        // a frame that does not fit at all leaves the packet empty, and
        // its header is taken back
        let _ = open.write_frame(close_frame(&level.close, room), PaddingSummary);
        open.conclude(&FILL_TOKEN, at + 1 < count);
        if let Some(sealed) = slot {
            packet_numbers[space_index(space)] = Some(sealed.sealed);
        }
    }
    (state.packets > 0).then(|| SealedClosePacket {
        datagram: buffer.freeze(),
        packet_numbers,
        datagrams_received: 0,
        plain_packets: Vec::new(),
    })
}

// ---- the component ----

#[cfg(test)]
mod tests;
