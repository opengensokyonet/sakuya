//! What the plaintext headers of a datagram say about the attempt to
//! connect it belongs to.

use core::ops::Range;

use bytes::Bytes;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::backend::HEADER_PROTECTION_SAMPLE_LEN;
use sakuya_wire::header::codec::read_long_header;
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::{
        LongHeaderVersion, SAMPLE_DISTANCE, TypeFields, VersionRecognizer,
        codec::read_long_packet_for,
    },
};

/// The packets of one attempt in a datagram, as far as the stateless steps
/// read them.
///
/// The first packet, an Initial or 0-RTT packet, names the attempt: its
/// version and both its connection IDs. The packets after it are found by
/// the Length field of the long headers. Those that differ in any of the
/// three are ignored (RFC 9000 §7.2, §12.2). A clear QUIC Bit is accepted
/// only on a compatible binding (RFC 9287). An Initial is also ignored
/// if too short to sample for header protection
/// (RFC 9001 §5.4.2). Reading stops at the first packet that tells no
/// boundary. This is how a connection cuts the same datagram, so both read
/// the same Initial first; the connection cuts out one too short to sample as
/// well, and drops it because it does not open.
pub(crate) enum AttemptPackets<V> {
    /// The first Initial of the attempt, wherever it is in the datagram.
    Initial(AttemptInitial<V>),
    /// 0-RTT and no Initial that counts: a server ignores one in a datagram
    /// shorter than [`MIN_DATAGRAM_SIZE`] (RFC 9000 §14.1).
    ZeroRtt { version: V, dcid: ConnectionId },
    /// Nothing but an Initial in a datagram too short for it.
    SmallInitial { version: V },
}

/// An Initial packet in a datagram large enough for it.
pub(crate) struct AttemptInitial<V> {
    pub(crate) version: V,
    pub(crate) dcid: ConnectionId,
    pub(crate) scid: ConnectionId,
    pub(crate) token: Bytes,
    /// Byte range of this Initial packet within the datagram it was read from.
    pub(crate) packet: Range<usize>,
    /// Offset of the Packet Number field from the start of `packet`.
    pub(crate) pn_offset: usize,
}

impl<V: LongHeaderVersion> AttemptPackets<V> {
    /// The version of the attempt.
    pub(crate) fn version(&self) -> V {
        match self {
            Self::Initial(initial) => initial.version,
            Self::ZeroRtt { version, .. } | Self::SmallInitial { version } => *version,
        }
    }

    /// `None` when the first packet is not a readable Initial or 0-RTT
    /// packet of a version `recognizer` recognizes.
    pub(crate) fn read<R: VersionRecognizer<Version = V>>(
        datagram: &[u8],
        recognizer: &R,
        reception: sakuya_wire_v1::header::QuicBitReception,
    ) -> Option<Self> {
        let mut input = datagram;
        let first = LongPacketFields::read(&mut input, datagram.len(), recognizer, reception)?;
        let (version, dcid, scid) = (first.version, first.dcid, first.scid);
        let mut zero_rtt = false;
        let mut next = match first.kind {
            PacketKind::Initial { .. } | PacketKind::ZeroRtt => Some(first),
            PacketKind::Other => return None,
        };
        while let Some(packet) = next {
            if (packet.version, packet.dcid, packet.scid) == (version, dcid, scid) {
                match packet.kind {
                    PacketKind::Initial { token, pn_offset }
                        if datagram.len() >= MIN_DATAGRAM_SIZE =>
                    {
                        return Some(Self::Initial(AttemptInitial {
                            version,
                            dcid,
                            scid,
                            token: Bytes::copy_from_slice(token),
                            packet: packet.range,
                            pn_offset,
                        }));
                    }
                    PacketKind::ZeroRtt => zero_rtt = true,
                    PacketKind::Initial { .. } | PacketKind::Other => {}
                }
            }
            next = LongPacketFields::read(&mut input, datagram.len(), recognizer, reception);
        }
        Some(if zero_rtt {
            Self::ZeroRtt { version, dcid }
        } else {
            Self::SmallInitial { version }
        })
    }
}

/// The plaintext fields of one long header packet.
struct LongPacketFields<'a, V> {
    version: V,
    dcid: ConnectionId,
    scid: ConnectionId,
    kind: PacketKind<'a>,
    range: Range<usize>,
}

enum PacketKind<'a> {
    /// With its token and Packet Number offset relative to the packet start.
    Initial {
        token: &'a [u8],
        pn_offset: usize,
    },
    ZeroRtt,
    /// Another type, or not a valid packet: its Fixed Bit is 0, or it is an
    /// Initial packet too short to sample for header protection.
    Other,
}

impl<'a, V: LongHeaderVersion> LongPacketFields<'a, V> {
    /// Reads the packet at the start of `input` and leaves what follows it.
    fn read<R: VersionRecognizer<Version = V>>(
        input: &mut &'a [u8],
        datagram_len: usize,
        recognizer: &R,
        reception: sakuya_wire_v1::header::QuicBitReception,
    ) -> Option<Self> {
        let start = datagram_len - input.len();
        let header = read_long_header(input).ok()?;
        let packet = read_long_packet_for(input, header, recognizer).ok()?;
        let end = datagram_len - input.len();
        let version = packet.version_tag();
        let (dcid, scid) = (*packet.dcid(), *packet.scid());
        let fixed_bit = packet.fixed_bit();
        let kind = match packet.into_fields() {
            _ if !reception.accepts(fixed_bit) => PacketKind::Other,
            TypeFields::Initial { bounds, .. }
                if end - start
                    < bounds.packet_number_offset()
                        + SAMPLE_DISTANCE
                        + HEADER_PROTECTION_SAMPLE_LEN =>
            {
                PacketKind::Other
            }
            TypeFields::Initial { token, bounds, .. } => PacketKind::Initial {
                token,
                pn_offset: bounds.packet_number_offset(),
            },
            TypeFields::ZeroRtt { .. } => PacketKind::ZeroRtt,
            TypeFields::Handshake { .. } | TypeFields::Retry { .. } => PacketKind::Other,
        };
        Some(Self {
            version,
            dcid,
            scid,
            kind,
            range: start..end,
        })
    }
}
