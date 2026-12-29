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
    assert_eq!(
        packet
            .clone()
            .map_protected(|_| Segments(usize::MAX - 5))
            .checked_end(),
        Some(usize::MAX)
    );
    assert_eq!(
        packet
            .clone()
            .map_protected(|_| Segments(usize::MAX - 4))
            .checked_end(),
        None
    );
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

#[test]
fn versioned_header_and_packet_helpers_work_for_custom_version() {
    use super::{
        LongHeaderVersion, LongPacketHeader, LongPacketType, TypeFields, VersionRecognizer,
        codec::{
            ReadLongPacketError, read_long_header_identity_for, read_long_packet_for,
            write_long_packet_header, write_retry_packet_without_tag_for,
        },
    };
    use crate::connection_id::ConnectionIdLength;
    use crate::packet_number::PacketNumberLength;
    use crate::protected_packet::{Packet, PacketCursor, ProtectedPacket, into_packets_with};
    use bytes::Bytes;
    use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
    use sakuya_wire::header::codec::read_long_header;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct TestVer;
    const TEST_VER: Version = Version::new(0x1234_5678);

    impl LongHeaderVersion for TestVer {
        fn version(self) -> Version {
            TEST_VER
        }

        fn encode_long_packet_type(self, packet_type: LongPacketType) -> u8 {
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

    impl VersionRecognizer for TestVer {
        type Version = TestVer;

        fn recognize(&self, version: Version) -> Option<Self::Version> {
            (version == TEST_VER).then_some(TestVer)
        }
    }

    let dcid = ConnectionId::new(&[1, 2]).unwrap();
    let scid = ConnectionId::new(&[3, 4]).unwrap();
    let len = VarIntField::new(VarInt::from(2u8), VarIntWidth::One).unwrap();

    let init = LongPacketHeader::initial_for(
        TestVer,
        dcid,
        scid,
        VarIntWidth::One,
        Bytes::from_static(b"tk"),
        PacketNumberLength::One,
        len,
    )
    .unwrap();
    assert_eq!(init.version_tag(), TestVer);
    assert_eq!(init.version(), TEST_VER);
    let z = LongPacketHeader::zero_rtt_for(TestVer, dcid, scid, PacketNumberLength::One, len);
    let hs = LongPacketHeader::handshake_for(TestVer, dcid, scid, PacketNumberLength::One, len);

    let mut datagram = Vec::new();
    write_long_packet_header(&mut datagram, init);
    datagram.extend_from_slice(&[0xaa, 0xbb]);
    write_long_packet_header(&mut datagram, z);
    datagram.extend_from_slice(&[0xcc, 0xdd]);
    write_long_packet_header(&mut datagram, hs);
    datagram.extend_from_slice(&[0xee, 0xff]);

    let id = read_long_header_identity_for(&datagram, &TestVer).unwrap();
    assert_eq!(id.version_tag(), TestVer);
    assert_eq!(id.version(), TEST_VER);
    assert_eq!(id.packet_type(), LongPacketType::Initial);

    let packets: Vec<_> = into_packets_with(
        datagram.as_slice(),
        ConnectionIdLength::new(2).unwrap(),
        TestVer,
    )
    .collect::<Result<_, _>>()
    .unwrap();
    assert_eq!(packets.len(), 3);
    assert!(matches!(
        &packets[0],
        Packet::Protected(ProtectedPacket::Initial(long, _)) if long.version_tag() == TestVer
    ));

    let mut mut_dg = datagram.clone();
    let mut cursor = PacketCursor::with_versions(ConnectionIdLength::new(2).unwrap(), TestVer);
    assert!(cursor.next_packet(&mut mut_dg).is_some());

    let mut retry = Vec::new();
    write_retry_packet_without_tag_for(&mut retry, TestVer, 0x03, dcid, scid, b"rt");
    retry.extend_from_slice(&[0x99; 16]);
    let mut input = retry.as_slice();
    let long = read_long_header(&mut input).unwrap();
    let pkt = read_long_packet_for(&mut input, long, &TestVer).unwrap();
    assert_eq!(pkt.version_tag(), TestVer);
    assert!(matches!(pkt.fields(), TypeFields::Retry { .. }));

    // Unsupported version returns UnsupportedVersionError
    let mut bad_input = &[0xc0, 0xde, 0xad, 0xbe, 0xef, 0, 0][..];
    let bad_long = read_long_header(&mut bad_input).unwrap();
    let err = read_long_packet_for(&mut bad_input, bad_long, &TestVer).unwrap_err();
    assert!(matches!(err, ReadLongPacketError::Version { .. }));
}

// A finite sequence of one-byte chunks, with no allocation per chunk.
#[derive(Debug, PartialEq, Eq)]
struct Segments(usize);
impl bytes::Buf for Segments {
    fn remaining(&self) -> usize {
        self.0
    }
    fn chunk(&self) -> &[u8] {
        if self.0 == 0 { &[] } else { &[0] }
    }
    fn advance(&mut self, count: usize) {
        assert!(count <= self.0);
        self.0 -= count;
    }
}
