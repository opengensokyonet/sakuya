//! First-packet interpretations and the Initial context routing recognized

use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::ConnectionIdLength;
use sakuya_wire_v1::connection_id::{ConnectionId, NonEmptyCid};
use sakuya_wire_v1::header::LongPacketType;

use super::association::{MatchAssociation, PacketForms};

/// How a candidate reads the first packet of a datagram.
///
/// It answers "under which layout does this candidate read the first packet",
/// not "whom does the packet belong to". A short header carries no connection
/// ID length, so a zero-length and an eight-byte reading put the packet number
/// at different offsets; both are separate interpretations, and the same entry
/// under two interpretations has two separate chances. Protected fields, such
/// as the packet number length, are not read here.
///
/// Two equal interpretations mean the same routing to the author of a
/// deliverer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FirstPacketInterpretation {
    /// A long header of a supported version.
    Long {
        /// The actual QUIC Bit.
        fixed_bit: bool,
        /// The version field.
        version: Version,
        /// The packet type the version defines.
        packet_type: LongPacketType,
    },
    /// A Version Negotiation packet, read with the version-independent fields
    /// only.
    VersionNegotiation,
    /// A short header whose destination connection ID has this length.
    Short {
        /// The actual QUIC Bit.
        fixed_bit: bool,
        /// The length of the destination connection ID after the first byte.
        dcid_len: ConnectionIdLength,
    },
}

impl FirstPacketInterpretation {
    /// Whether a strict receiver must decline this packet. Version
    /// Negotiation has no fixed bit.
    pub fn requires_clear_quic_bit(&self) -> bool {
        matches!(
            self,
            Self::Long {
                fixed_bit: false,
                ..
            } | Self::Short {
                fixed_bit: false,
                ..
            }
        )
    }

    /// The packet form of this interpretation.
    pub fn form(&self) -> PacketForms {
        match self {
            Self::Long { packet_type, .. } => PacketForms::long(*packet_type),
            Self::VersionNegotiation => PacketForms::VERSION_NEGOTIATION,
            Self::Short { .. } => PacketForms::SHORT,
        }
    }
}

/// What routing recognized about a supported first packet that may start a
/// connection: an Initial packet, or a 0-RTT packet, whose destination
/// connection ID is the one of the client's first Initial
/// ([RFC 9000 §7.2]).
///
/// It is kept across reflow rounds, so that a later round looks up the same
/// key and offers the same entries without guessing the first packet again.
/// It states the header fields as they arrived; nothing in it is
/// authenticated.
///
/// [RFC 9000 §7.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-7.2
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecognizedInitial<Local> {
    fixed_bit: bool,
    version: Version,
    packet_type: LongPacketType,
    dcid: ConnectionId,
    scid: ConnectionId,
    local: Local,
}

impl<Local> RecognizedInitial<Local> {
    /// The actual QUIC Bit of the first packet.
    pub fn fixed_bit(&self) -> bool {
        self.fixed_bit
    }
    pub(crate) fn new(
        fixed_bit: bool,
        version: Version,
        packet_type: LongPacketType,
        dcid: ConnectionId,
        scid: ConnectionId,
        local: Local,
    ) -> Self {
        debug_assert!(matches!(
            packet_type,
            LongPacketType::Initial | LongPacketType::ZeroRtt
        ));
        Self {
            fixed_bit,
            version,
            packet_type,
            dcid,
            scid,
            local,
        }
    }

    /// The version of the first packet.
    pub fn version(&self) -> Version {
        self.version
    }

    /// The destination connection ID of the first packet.
    pub fn dcid(&self) -> &ConnectionId {
        &self.dcid
    }

    /// The source connection ID of the first packet.
    pub fn scid(&self) -> &ConnectionId {
        &self.scid
    }

    /// This side's end of the arrival link.
    pub fn local(&self) -> &Local {
        &self.local
    }

    /// Whether the first packet is 0-RTT rather than Initial.
    pub fn is_zero_rtt(&self) -> bool {
        self.packet_type == LongPacketType::ZeroRtt
    }

    /// The interpretation of the first packet.
    pub fn interpretation(&self) -> FirstPacketInterpretation {
        FirstPacketInterpretation::Long {
            fixed_bit: self.fixed_bit,
            version: self.version,
            packet_type: self.packet_type,
        }
    }

    /// The association under which a receiver for this Initial is published:
    /// the destination connection ID, or this side's end of the arrival link when it is empty.
    pub fn association(&self) -> MatchAssociation<Local>
    where
        Local: Clone,
    {
        match self.key() {
            InitialKey::Dcid(dcid) => MatchAssociation::InitialDcid(dcid),
            InitialKey::Local(local) => MatchAssociation::ZeroCid(local),
        }
    }

    /// The index key of [`association`](Self::association).
    pub(crate) fn key(&self) -> InitialKey<Local>
    where
        Local: Clone,
    {
        match NonEmptyCid::new(self.dcid) {
            Ok(dcid) => InitialKey::Dcid(dcid),
            Err(_) => InitialKey::Local(self.local.clone()),
        }
    }
}

/// The index key under which a receiver for an Initial is published.
pub(crate) enum InitialKey<Local> {
    /// A non-empty destination connection ID, under the Initial association.
    Dcid(NonEmptyCid),
    /// This side's end of the arrival link, for a zero-length destination
    /// connection ID.
    Local(Local),
}
