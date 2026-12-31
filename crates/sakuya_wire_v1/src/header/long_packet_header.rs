use super::*;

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
pub struct LongPacketHeader<V = V1> {
    fixed_bit: bool,
    version: V,
    pn_length: PacketNumberLength,
    pub(super) dcid: ConnectionId,
    pub(super) scid: ConnectionId,
    pub(super) kind: WrittenKind,
    pub(super) length: VarIntField<VarInt>,
}

/// The packet types of version 1 that carry a Length field, with the fields
/// that depend on the type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum WrittenKind {
    Initial(InitialToken),
    ZeroRtt,
    Handshake,
}

/// The token of an Initial packet and the width of its Token Length field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct InitialToken {
    pub(super) length_width: VarIntWidth,
    pub(super) token: Bytes,
}

impl LongPacketHeader<V1> {
    /// The header of a QUIC version 1 Initial packet.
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
        Self::initial_for(V1, dcid, scid, token_length_width, token, pn_length, length)
    }

    /// The header of a QUIC version 1 0-RTT packet.
    pub fn zero_rtt(
        dcid: ConnectionId,
        scid: ConnectionId,
        pn_length: PacketNumberLength,
        length: VarIntField<VarInt>,
    ) -> Self {
        Self::zero_rtt_for(V1, dcid, scid, pn_length, length)
    }

    /// The header of a QUIC version 1 Handshake packet.
    pub fn handshake(
        dcid: ConnectionId,
        scid: ConnectionId,
        pn_length: PacketNumberLength,
        length: VarIntField<VarInt>,
    ) -> Self {
        Self::handshake_for(V1, dcid, scid, pn_length, length)
    }
}

impl<V: LongHeaderVersion> LongPacketHeader<V> {
    /// Choose the QUIC Bit before protecting this packet. Defaults to one.
    #[must_use = "use the returned value to apply the configuration"]
    pub const fn with_fixed_bit(mut self, fixed_bit: bool) -> Self {
        self.fixed_bit = fixed_bit;
        self
    }

    /// The header of an Initial packet for `version`.
    ///
    /// # Errors
    ///
    /// [`LengthError`] if the Token Length field is too narrow for the length
    /// of the token.
    pub fn initial_for(
        version: V,
        dcid: ConnectionId,
        scid: ConnectionId,
        token_length_width: VarIntWidth,
        token: Bytes,
        pn_length: PacketNumberLength,
        length: VarIntField<VarInt>,
    ) -> Result<Self, LengthError> {
        LengthError::check(token.len(), token_length_width)?;
        Ok(Self {
            fixed_bit: true,
            version,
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

    /// The header of a 0-RTT packet for `version`.
    pub fn zero_rtt_for(
        version: V,
        dcid: ConnectionId,
        scid: ConnectionId,
        pn_length: PacketNumberLength,
        length: VarIntField<VarInt>,
    ) -> Self {
        Self::without_token(version, WrittenKind::ZeroRtt, dcid, scid, pn_length, length)
    }

    /// The header of a Handshake packet for `version`.
    pub fn handshake_for(
        version: V,
        dcid: ConnectionId,
        scid: ConnectionId,
        pn_length: PacketNumberLength,
        length: VarIntField<VarInt>,
    ) -> Self {
        Self::without_token(
            version,
            WrittenKind::Handshake,
            dcid,
            scid,
            pn_length,
            length,
        )
    }

    fn without_token(
        version: V,
        kind: WrittenKind,
        dcid: ConnectionId,
        scid: ConnectionId,
        pn_length: PacketNumberLength,
        length: VarIntField<VarInt>,
    ) -> Self {
        Self {
            fixed_bit: true,
            version,
            pn_length,
            dcid,
            scid,
            kind,
            length,
        }
    }

    /// The version tag.
    pub const fn version_tag(&self) -> V {
        self.version
    }

    /// The 32-bit wire version.
    pub fn version(&self) -> Version {
        self.version.version()
    }

    /// The first byte of the packet: the form, the Fixed Bit, the packet type
    /// encoded by [`LongHeaderVersion::encode_long_packet_type`], zero
    /// reserved bits and the packet number length.
    pub fn first_byte(&self) -> u8 {
        let type_bits = self.version.encode_long_packet_type(self.packet_type()) & 0b11;
        FORM_BIT
            | (u8::from(self.fixed_bit) * FIXED_BIT)
            | (type_bits << 4)
            | self.pn_length.first_byte_bits()
    }
}

impl<V> LongPacketHeader<V> {
    /// The Long Packet Type: never [`LongPacketType::Retry`].
    pub fn packet_type(&self) -> LongPacketType {
        match self.kind {
            WrittenKind::Initial(_) => LongPacketType::Initial,
            WrittenKind::ZeroRtt => LongPacketType::ZeroRtt,
            WrittenKind::Handshake => LongPacketType::Handshake,
        }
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
