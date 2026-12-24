//! What the fuzz targets share: a reader of the fuzzer's bytes and the
//! packets a client can protect before the handshake.

use bytes::{BufMut, Bytes};
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_packet_protection_v1::{
    header_protection::HeaderProtection as _, initial::INITIAL_AEAD,
    packet_key::SingleSpacePacketKey as _, version::VersionProtection,
};
use sakuya_packet_protection_v2::V1OrV2;
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::{LongPacketHeader, codec::write_long_packet_header},
    packet_number::{PacketNumber, PacketNumberLength},
};

const TAG_LEN: usize = 16;

/// The fuzzer's input, read from the front. Past its end every value is 0.
pub struct Input<'a>(pub &'a [u8]);

impl<'a> Input<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn byte(&mut self) -> u8 {
        self.0.split_off_first().copied().unwrap_or(0)
    }

    pub fn short(&mut self) -> usize {
        usize::from(u16::from_be_bytes([self.byte(), self.byte()]))
    }

    /// A value below `end`, or 0 when `end` is 0.
    pub fn below(&mut self, end: usize) -> usize {
        self.short() % end.max(1)
    }

    /// Up to `len` bytes, fewer at the end of the input.
    pub fn bytes(&mut self, len: usize) -> &'a [u8] {
        // invariant: the length is at most that of the input.
        self.0.split_off(..len.min(self.0.len())).unwrap()
    }
}

/// The Initial keys of a client that chose the connection ID they are
/// derived from.
pub struct InitialKeys {
    version: V1OrV2,
    packet: <V1OrV2 as VersionProtection<AwsLcBackend>>::PacketKey,
    header: <V1OrV2 as VersionProtection<AwsLcBackend>>::HeaderKey,
}

impl InitialKeys {
    pub fn new(version: V1OrV2, client_dcid: &ConnectionId) -> Self {
        let secret = version
            .initial_secrets(&AwsLcBackend, client_dcid)
            .unwrap()
            .client;
        Self {
            version,
            packet: <V1OrV2 as VersionProtection<AwsLcBackend>>::PacketKey::derive(
                version,
                &AwsLcBackend,
                INITIAL_AEAD,
                &secret,
            )
            .unwrap(),
            header: <V1OrV2 as VersionProtection<AwsLcBackend>>::HeaderKey::derive(
                version,
                &AwsLcBackend,
                INITIAL_AEAD,
                &secret,
            )
            .unwrap(),
        }
    }

    pub fn version(&self) -> V1OrV2 {
        self.version
    }
}

/// An Initial packet to protect.
pub struct InitialPacket<'a> {
    pub dcid: ConnectionId,
    pub scid: ConnectionId,
    pub token: &'a [u8],
    pub number: u32,
    pub number_length: PacketNumberLength,
    /// The reserved bits, in the lowest two bits.
    pub reserved: u8,
    pub frames: &'a [u8],
}

impl InitialPacket<'_> {
    fn header(&self, version: V1OrV2, length: usize) -> LongPacketHeader<V1OrV2> {
        LongPacketHeader::initial_for(
            version,
            self.dcid,
            self.scid,
            VarIntWidth::Two,
            Bytes::copy_from_slice(self.token),
            self.number_length,
            two_byte_length(length),
        )
        .unwrap()
    }

    /// The size of the protected packet.
    pub fn size(&self, version: V1OrV2) -> usize {
        self.header(version, 0).packet_number_offset() + self.length()
    }

    fn length(&self) -> usize {
        self.number_length.get() + self.frames.len() + TAG_LEN
    }

    /// The packet protected with `keys`. The frames are at most 16 KiB.
    pub fn protect(&self, keys: &InitialKeys) -> Vec<u8> {
        let header = self.header(keys.version, self.length());
        let number_at = header.packet_number_offset();
        let mut wire = Vec::new();
        write_long_packet_header(&mut wire, header);
        wire[0] |= (self.reserved & 0b11) << 2;
        let number = self.number.to_be_bytes();
        wire.put_slice(&number[number.len() - self.number_length.get()..]);
        let payload_at = wire.len();
        wire.extend_from_slice(self.frames);
        wire.resize(wire.len() + TAG_LEN, 0);
        keys.packet
            .seal(
                PacketNumber::new(u64::from(self.number)).unwrap(),
                &mut wire,
                payload_at,
            )
            .unwrap();
        keys.header.apply(&mut wire, number_at).unwrap();
        wire
    }
}

/// A long packet whose protected part is `body`, as it is: a server without
/// the keys cannot tell.
pub fn opaque_long_packet(
    header: impl FnOnce(PacketNumberLength, VarIntField<VarInt>) -> LongPacketHeader<V1OrV2>,
    body: &[u8],
) -> Vec<u8> {
    let mut wire = Vec::new();
    write_long_packet_header(
        &mut wire,
        header(PacketNumberLength::One, two_byte_length(body.len())),
    );
    wire.extend_from_slice(body);
    wire
}

/// An Initial packet whose protected part is `body`, as it is.
pub fn opaque_initial(
    version: V1OrV2,
    dcid: ConnectionId,
    scid: ConnectionId,
    token: &[u8],
    body: &[u8],
) -> Vec<u8> {
    opaque_long_packet(
        |number, length| {
            LongPacketHeader::initial_for(
                version,
                dcid,
                scid,
                VarIntWidth::Two,
                Bytes::copy_from_slice(token),
                number,
                length,
            )
            .unwrap()
        },
        body,
    )
}

fn two_byte_length(length: usize) -> VarIntField<VarInt> {
    VarIntField::new(VarInt::try_from(length).unwrap(), VarIntWidth::Two).unwrap()
}
