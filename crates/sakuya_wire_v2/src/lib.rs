//! QUIC version 2 ([RFC 9369]) header definitions in the v1 family.
//!
//! QUIC version 2 shares the frame, transport parameter, and short-header wire
//! formats of version 1 (`sakuya_wire_v1`), and differs only in its 32-bit
//! Version field ([`VERSION`], `0x6b3343cf`), its long-header packet type bits
//! ([`V2`]), and its packet protection constants (`sakuya_packet_protection_v2`).
//!
//! [`V1OrV2`] and [`V1OrV2Recognizer`] let a single parser or datagram cutter
//! handle both version 1 and version 2 long headers without allocation.
//!
//! [RFC 9369]: https://www.rfc-editor.org/rfc/rfc9369.html
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use sakuya_wire::version::Version;
use sakuya_wire_v1::header::{
    self as v1, LongHeaderVersion, LongPacketType, V1, VersionRecognizer,
};

/// The 32-bit Version field of QUIC version 2 ([RFC 9369 §3.1]).
///
/// [RFC 9369 §3.1]: https://www.rfc-editor.org/rfc/rfc9369.html#section-3.1
pub const VERSION: Version = Version::new(0x6b33_43cf);

/// Zero-sized marker type for QUIC version 2 ([`VERSION`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct V2;

impl LongHeaderVersion for V2 {
    fn version(self) -> Version {
        VERSION
    }

    fn encode_long_packet_type(self, packet_type: LongPacketType) -> u8 {
        // RFC 9369 §3.2: Retry = 0b00, Initial = 0b01, 0-RTT = 0b10, Handshake = 0b11.
        match packet_type {
            LongPacketType::Retry => 0b00,
            LongPacketType::Initial => 0b01,
            LongPacketType::ZeroRtt => 0b10,
            LongPacketType::Handshake => 0b11,
        }
    }

    fn decode_long_packet_type(self, type_bits: u8) -> LongPacketType {
        match type_bits & 0b11 {
            0b00 => LongPacketType::Retry,
            0b01 => LongPacketType::Initial,
            0b10 => LongPacketType::ZeroRtt,
            _ => LongPacketType::Handshake,
        }
    }
}

impl VersionRecognizer for V2 {
    type Version = V2;

    fn recognize(&self, version: Version) -> Option<Self::Version> {
        (version == VERSION).then_some(V2)
    }
}

/// A recognized QUIC version in an endpoint supporting both version 1 and
/// version 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum V1OrV2 {
    /// QUIC version 1 (`0x00000001`).
    V1,
    /// QUIC version 2 (`0x6b3343cf`).
    V2,
}

impl V1OrV2 {
    /// Recognizes `version` if it is QUIC version 1 or QUIC version 2.
    pub const fn from_version(version: Version) -> Option<Self> {
        match version.get() {
            1 => Some(Self::V1),
            0x6b33_43cf => Some(Self::V2),
            _ => None,
        }
    }

    /// Whether this tag represents QUIC version 1.
    pub const fn is_v1(self) -> bool {
        matches!(self, Self::V1)
    }

    /// Whether this tag represents QUIC version 2.
    pub const fn is_v2(self) -> bool {
        matches!(self, Self::V2)
    }
}

impl From<V1> for V1OrV2 {
    fn from(_: V1) -> Self {
        Self::V1
    }
}

impl From<V2> for V1OrV2 {
    fn from(_: V2) -> Self {
        Self::V2
    }
}

impl LongHeaderVersion for V1OrV2 {
    fn version(self) -> Version {
        match self {
            Self::V1 => V1.version(),
            Self::V2 => V2.version(),
        }
    }

    fn encode_long_packet_type(self, packet_type: LongPacketType) -> u8 {
        match self {
            Self::V1 => V1.encode_long_packet_type(packet_type),
            Self::V2 => V2.encode_long_packet_type(packet_type),
        }
    }

    fn decode_long_packet_type(self, type_bits: u8) -> LongPacketType {
        match self {
            Self::V1 => V1.decode_long_packet_type(type_bits),
            Self::V2 => V2.decode_long_packet_type(type_bits),
        }
    }
}

/// Zero-sized [`VersionRecognizer`] accepting both QUIC version 1 and QUIC
/// version 2 as [`V1OrV2`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct V1OrV2Recognizer;

impl VersionRecognizer for V1OrV2Recognizer {
    type Version = V1OrV2;

    fn recognize(&self, version: Version) -> Option<Self::Version> {
        V1OrV2::from_version(version)
    }
}

const _: () = {
    assert!(core::mem::size_of::<V1>() == 0);
    assert!(core::mem::size_of::<V2>() == 0);
    assert!(core::mem::size_of::<V1OrV2Recognizer>() == 0);
    assert!(core::mem::size_of::<V1OrV2>() == 1);
    assert!(V1OrV2::from_version(v1::VERSION).is_some());
    assert!(V1OrV2::from_version(VERSION).is_some());
};

#[cfg(test)]
mod tests {
    use super::{V1OrV2, V1OrV2Recognizer, V2, VERSION};
    use bytes::Bytes;
    use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
    use sakuya_wire::header::codec::read_long_header;
    use sakuya_wire::version::Version;
    use sakuya_wire_v1::connection_id::{ConnectionId, ConnectionIdLength};
    use sakuya_wire_v1::header::{
        self as v1, LongHeaderVersion, LongPacketHeader, LongPacketType, TypeFields, V1,
        VersionRecognizer,
        codec::{
            read_long_header_identity_for, read_long_packet_for, write_long_packet_header,
            write_retry_packet_without_tag_for,
        },
    };
    use sakuya_wire_v1::packet_number::PacketNumberLength;
    use sakuya_wire_v1::protected_packet::{
        Packet, PacketCursor, ProtectedPacket, into_packets_with,
    };

    #[test]
    fn marker_sizes_and_recognition() {
        assert_eq!(core::mem::size_of::<V1>(), 0);
        assert_eq!(core::mem::size_of::<V2>(), 0);
        assert_eq!(core::mem::size_of::<V1OrV2Recognizer>(), 0);
        assert_eq!(core::mem::size_of::<V1OrV2>(), 1);

        assert_eq!(V2.recognize(VERSION), Some(V2));
        assert_eq!(V2.recognize(v1::VERSION), None);
        assert_eq!(V2.recognize(Version::NEGOTIATION), None);

        assert_eq!(V1OrV2Recognizer.recognize(v1::VERSION), Some(V1OrV2::V1));
        assert_eq!(V1OrV2Recognizer.recognize(VERSION), Some(V1OrV2::V2));
        assert_eq!(V1OrV2Recognizer.recognize(Version::NEGOTIATION), None);
        assert_eq!(V1OrV2Recognizer.recognize(Version::new(0x1a2a_3a4a)), None);

        assert!(V1OrV2::V1.is_v1());
        assert!(!V1OrV2::V1.is_v2());
        assert!(!V1OrV2::V2.is_v1());
        assert!(V1OrV2::V2.is_v2());
        assert_eq!(V1OrV2::from(V1), V1OrV2::V1);
        assert_eq!(V1OrV2::from(V2), V1OrV2::V2);
    }

    #[test]
    fn v2_long_packet_type_bits_round_trip() {
        let cases = [
            (LongPacketType::Retry, 0b00),
            (LongPacketType::Initial, 0b01),
            (LongPacketType::ZeroRtt, 0b10),
            (LongPacketType::Handshake, 0b11),
        ];
        for (packet_type, expected_bits) in cases {
            assert_eq!(V2.encode_long_packet_type(packet_type), expected_bits);
            assert_eq!(V2.decode_long_packet_type(expected_bits), packet_type);
            assert_eq!(
                V1OrV2::V2.encode_long_packet_type(packet_type),
                expected_bits
            );
            assert_eq!(
                V1OrV2::V2.decode_long_packet_type(expected_bits),
                packet_type
            );
            let first_byte = 0xc0 | (expected_bits << 4);
            assert_eq!(
                LongPacketType::from_first_byte_for(V2, first_byte),
                packet_type
            );
        }
        assert_eq!(
            V1OrV2::V1.encode_long_packet_type(LongPacketType::Initial),
            0b00
        );
        assert_eq!(
            V1OrV2::V1.decode_long_packet_type(0b11),
            LongPacketType::Retry
        );
    }

    #[test]
    fn v2_long_headers_and_retry_round_trip() {
        let dcid = ConnectionId::new(&[1, 2, 3, 4]).unwrap();
        let scid = ConnectionId::new(&[5, 6]).unwrap();
        let len = VarIntField::new(VarInt::from(3u8), VarIntWidth::One).unwrap();

        let initial = LongPacketHeader::initial_for(
            V2,
            dcid,
            scid,
            VarIntWidth::One,
            Bytes::from_static(b"tok"),
            PacketNumberLength::Two,
            len,
        )
        .unwrap();
        assert_eq!(initial.first_byte() & 0xf0, 0xd0);
        let mut buf = Vec::new();
        write_long_packet_header(&mut buf, initial);
        buf.extend_from_slice(&[0xaa, 0xbb, 0xcc]);

        let identity = read_long_header_identity_for(&buf, &V2).unwrap();
        assert_eq!(identity.version_tag(), V2);
        assert_eq!(identity.version(), VERSION);
        assert_eq!(identity.packet_type(), LongPacketType::Initial);
        assert_eq!(identity.scid(), scid);

        let mut input = buf.as_slice();
        let long = read_long_header(&mut input).unwrap();
        let packet = read_long_packet_for(&mut input, long, &V2).unwrap();
        assert_eq!(packet.version_tag(), V2);
        assert_eq!(packet.packet_type(), LongPacketType::Initial);
        assert!(input.is_empty());
        assert!(matches!(
            packet.fields(),
            TypeFields::Initial { token, protected, .. }
                if *token == b"tok" && *protected == [0xaa, 0xbb, 0xcc]
        ));

        let mut retry = Vec::new();
        write_retry_packet_without_tag_for(&mut retry, V2, 0x05, dcid, scid, b"retry-tok");
        assert_eq!(retry[0], 0xc5);
        assert_eq!(&retry[1..5], &VERSION.to_be_bytes());
        retry.extend_from_slice(&[0x11; 16]);
        let mut input = retry.as_slice();
        let long = read_long_header(&mut input).unwrap();
        let packet = read_long_packet_for(&mut input, long, &V1OrV2Recognizer).unwrap();
        assert_eq!(packet.version_tag(), V1OrV2::V2);
        assert_eq!(packet.packet_type(), LongPacketType::Retry);
        assert!(matches!(
            packet.fields(),
            TypeFields::Retry { token, integrity_tag, .. }
                if *token == b"retry-tok" && *integrity_tag == [0x11; 16]
        ));
    }

    #[test]
    fn mixed_v1_and_v2_datagram_into_packets_and_cursor() {
        let dcid = ConnectionId::new(&[0xaa, 0xbb]).unwrap();
        let scid = ConnectionId::new(&[0xcc]).unwrap();
        let payload_len = VarIntField::new(VarInt::from(2u8), VarIntWidth::One).unwrap();

        let mut datagram = Vec::new();
        // v1 Initial
        let v1_init = LongPacketHeader::initial_for(
            V1OrV2::V1,
            dcid,
            scid,
            VarIntWidth::One,
            Bytes::new(),
            PacketNumberLength::One,
            payload_len,
        )
        .unwrap();
        write_long_packet_header(&mut datagram, v1_init);
        datagram.extend_from_slice(&[0x01, 0x02]);

        // v2 Handshake
        let v2_hs = LongPacketHeader::handshake_for(
            V1OrV2::V2,
            dcid,
            scid,
            PacketNumberLength::One,
            payload_len,
        );
        write_long_packet_header(&mut datagram, v2_hs);
        datagram.extend_from_slice(&[0x03, 0x04]);

        // v2 0-RTT
        let v2_z = LongPacketHeader::zero_rtt_for(
            V1OrV2::V2,
            dcid,
            scid,
            PacketNumberLength::One,
            payload_len,
        );
        write_long_packet_header(&mut datagram, v2_z);
        datagram.extend_from_slice(&[0x05, 0x06]);

        // 1-RTT short header
        datagram.extend_from_slice(&[0x40, 0xaa, 0xbb, 0x99]);

        let short_len = ConnectionIdLength::new(2).unwrap();
        let packets: Vec<_> = into_packets_with(datagram.as_slice(), short_len, V1OrV2Recognizer)
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(packets.len(), 4);
        assert!(matches!(
            &packets[0],
            Packet::Protected(ProtectedPacket::Initial(long, _)) if long.version_tag() == V1OrV2::V1
        ));
        assert!(matches!(
            &packets[1],
            Packet::Protected(ProtectedPacket::Handshake(long, _)) if long.version_tag() == V1OrV2::V2
        ));
        assert!(matches!(
            &packets[2],
            Packet::Protected(ProtectedPacket::ZeroRtt(long, _)) if long.version_tag() == V1OrV2::V2
        ));
        assert!(matches!(
            &packets[3],
            Packet::Protected(ProtectedPacket::OneRtt(..))
        ));

        let mut mutable = datagram.clone();
        let mut cursor = PacketCursor::with_versions(short_len, V1OrV2Recognizer);
        let mut count = 0;
        while let Some(item) = cursor.next_packet(&mut mutable) {
            let packet = item.unwrap();
            count += 1;
            if let Packet::Protected(ProtectedPacket::Handshake(long, bytes)) = packet {
                assert_eq!(long.version_tag(), V1OrV2::V2);
                let TypeFields::Handshake { protected, .. } = long.fields() else {
                    panic!("expected Handshake fields");
                };
                bytes[protected.start] = 0xff;
            }
        }
        assert_eq!(count, 4);
        assert!(cursor.is_done(mutable.len()));
        assert_ne!(mutable, datagram);
    }
}
