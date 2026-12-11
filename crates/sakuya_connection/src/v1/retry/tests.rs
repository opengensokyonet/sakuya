use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_packet_protection_v1::initial::InitialSecrets;
use sakuya_wire_v1::connection_id::{ConnectionId, ConnectionIdLength};
use sakuya_wire_v1::protected_packet::{Packet, into_packets};

use super::*;

/// The Destination Connection ID of the client's first Initial packet in
/// RFC 9001 Appendix A.
const FIRST_DESTINATION: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

/// The Retry packet of RFC 9001 Appendix A.4: token "token", Source
/// Connection ID f067a5502a4262b5.
const RETRY: [u8; 36] = [
    0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74,
    0x6f, 0x6b, 0x65, 0x6e, 0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f,
    0x0f, 0x24, 0x96, 0xba,
];

fn id(bytes: &[u8]) -> ConnectionId {
    ConnectionId::new(bytes).unwrap()
}

/// The Retry packet in `datagram`, as the receiving loop cuts it.
fn cut(datagram: &[u8]) -> (LongPacket<Range<usize>>, Bytes) {
    let mut packets = into_packets(Bytes::copy_from_slice(datagram), ConnectionIdLength::ZERO);
    match packets.next() {
        Some(Ok(Packet::Retry(packet, bytes))) => (packet, bytes),
        other => panic!("a Retry packet, not {other:?}"),
    }
}

fn check(datagram: &[u8], first: &[u8], answered: bool) -> Result<ValidRetry, RetryDropReason> {
    let (packet, bytes) = cut(datagram);
    check_retry(&AwsLcBackend, &packet, &bytes, &id(first), answered)
}

#[test]
fn a_valid_retry_gives_its_source_and_token() {
    let retry = check(&RETRY, &FIRST_DESTINATION, false).unwrap();
    assert_eq!(
        retry.source(),
        id(&[0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5])
    );
    assert_eq!(&retry.token()[..], b"token");
    let received = retry.received(Some(Duration::from_millis(30)));
    assert_eq!(received.token_len(), 5);
    assert_eq!(received.source(), retry.source());
    assert_eq!(
        received.since_first_initial(),
        Some(Duration::from_millis(30))
    );
}

#[test]
fn a_retry_after_a_packet_from_the_server_is_dropped() {
    assert!(matches!(
        check(&RETRY, &FIRST_DESTINATION, true),
        Err(RetryDropReason::AfterServerPacket)
    ));
}

#[test]
fn a_retry_whose_tag_does_not_verify_is_dropped() {
    // the tag is over the first Destination Connection ID: another one
    // fails it
    assert!(matches!(
        check(&RETRY, &[0; 8], false),
        Err(RetryDropReason::IntegrityTag { .. })
    ));
    let mut corrupted = RETRY;
    corrupted[16] ^= 1;
    assert!(matches!(
        check(&corrupted, &FIRST_DESTINATION, false),
        Err(RetryDropReason::IntegrityTag { .. })
    ));
}

#[test]
fn a_retry_from_the_first_destination_is_dropped() {
    let source = [0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5];
    assert!(matches!(
        check(&RETRY, &source, false),
        Err(RetryDropReason::SourceIsFirstDestination)
    ));
}

#[test]
fn a_retry_without_a_token_is_dropped() {
    // the header of the Appendix A.4 Retry without its token, and any tag
    let mut empty = RETRY[..15].to_vec();
    empty.extend_from_slice(&RETRY[RETRY.len() - 16..]);
    assert!(matches!(
        check(&empty, &FIRST_DESTINATION, false),
        Err(RetryDropReason::EmptyToken)
    ));
}

#[test]
fn the_default_policy_goes_on() {
    let retry = ReceivedRetry::new(id(&[1; 8]), 5, None);
    assert_eq!(ContinueOnRetry.decide(&retry), RetryDecision::Continue);
}

#[test]
fn the_keys_after_a_retry_are_derived_from_its_source() {
    let source = id(&[0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5]);
    let after = retry_initial_keys(&AwsLcBackend, &source);
    let secrets = InitialSecrets::derive(&AwsLcBackend, &source).unwrap();
    let expected = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client);
    assert_eq!(format!("{:?}", after.send), format!("{expected:?}"));
}

#[test]
fn a_retry_for_another_version_is_dropped_even_with_valid_tag_for_expected_version() {
    use kasen_handshake::schedule::TrafficSecret;
    use sakuya_packet_protection_v1::backend::{
        AEAD_NONCE_LEN, AEAD_TAG_LEN, UnsupportedAlgorithmError,
    };
    use sakuya_packet_protection_v1::header_protection::HeaderProtectionKey;
    use sakuya_packet_protection_v1::packet_key::PacketKey;
    use sakuya_packet_protection_v1::retry::{
        compute_retry_integrity_tag_for, verify_retry_integrity_tag_for,
    };
    use sakuya_packet_protection_v1::secret::next_traffic_secret_for;
    use sakuya_packet_protection_v1::version::VersionCryptoLabels;
    use sakuya_wire_v1::header::{
        LongHeaderVersion, LongPacketType, VersionRecognizer,
        codec::write_retry_packet_without_tag_for,
    };
    use sakuya_wire_v1::protected_packet::into_packets_with;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum TestV1OrV2 {
        V1,
        V2,
    }

    const V2_WIRE: Version = Version::new(0x6b33_43cf);
    const V2_SALT: [u8; 20] = [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
        0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ];
    const V2_RETRY_KEY: [u8; 16] = [
        0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc,
        0x92,
    ];
    const V2_RETRY_NONCE: [u8; AEAD_NONCE_LEN] = [
        0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
    ];

    impl LongHeaderVersion for TestV1OrV2 {
        fn version(self) -> Version {
            match self {
                Self::V1 => V1.version(),
                Self::V2 => V2_WIRE,
            }
        }

        fn encode_long_packet_type(self, packet_type: LongPacketType) -> u8 {
            match self {
                Self::V1 => V1.encode_long_packet_type(packet_type),
                Self::V2 => match packet_type {
                    LongPacketType::Retry => 0b00,
                    LongPacketType::Initial => 0b01,
                    LongPacketType::ZeroRtt => 0b10,
                    LongPacketType::Handshake => 0b11,
                },
            }
        }

        fn decode_long_packet_type(self, type_bits: u8) -> LongPacketType {
            match self {
                Self::V1 => V1.decode_long_packet_type(type_bits),
                Self::V2 => match type_bits & 0b11 {
                    0b00 => LongPacketType::Retry,
                    0b01 => LongPacketType::Initial,
                    0b10 => LongPacketType::ZeroRtt,
                    _ => LongPacketType::Handshake,
                },
            }
        }
    }

    impl VersionRecognizer for TestV1OrV2 {
        type Version = Self;

        fn recognize(&self, version: Version) -> Option<Self::Version> {
            if version == V1.version() {
                Some(Self::V1)
            } else if version == V2_WIRE {
                Some(Self::V2)
            } else {
                None
            }
        }
    }

    impl VersionCryptoLabels for TestV1OrV2 {
        fn initial_salt(self) -> &'static [u8; 20] {
            match self {
                Self::V1 => V1.initial_salt(),
                Self::V2 => &V2_SALT,
            }
        }

        fn key_label(self) -> &'static [u8] {
            match self {
                Self::V1 => V1.key_label(),
                Self::V2 => b"quicv2 key",
            }
        }

        fn iv_label(self) -> &'static [u8] {
            match self {
                Self::V1 => V1.iv_label(),
                Self::V2 => b"quicv2 iv",
            }
        }

        fn hp_label(self) -> &'static [u8] {
            match self {
                Self::V1 => V1.hp_label(),
                Self::V2 => b"quicv2 hp",
            }
        }

        fn ku_label(self) -> &'static [u8] {
            match self {
                Self::V1 => V1.ku_label(),
                Self::V2 => b"quicv2 ku",
            }
        }

        fn retry_key(self) -> &'static [u8; 16] {
            match self {
                Self::V1 => V1.retry_key(),
                Self::V2 => &V2_RETRY_KEY,
            }
        }

        fn retry_nonce(self) -> &'static [u8; AEAD_NONCE_LEN] {
            match self {
                Self::V1 => V1.retry_nonce(),
                Self::V2 => &V2_RETRY_NONCE,
            }
        }
    }

    impl<B: CryptoBackend> VersionProtection<B> for TestV1OrV2 {
        type PacketKey = PacketKey<B, Self>;
        type HeaderKey = HeaderProtectionKey<B, Self>;

        fn initial_secrets(
            self,
            backend: &B,
            client_dcid: &ConnectionId,
        ) -> Result<InitialSecrets, UnsupportedAlgorithmError> {
            InitialSecrets::derive_for(self, backend, client_dcid)
        }

        fn next_traffic_secret(
            self,
            backend: &B,
            secret: &TrafficSecret,
        ) -> Result<TrafficSecret, UnsupportedAlgorithmError> {
            next_traffic_secret_for(self, backend, secret)
        }

        fn compute_retry_integrity_tag(
            self,
            backend: &B,
            odcid: &ConnectionId,
            retry_without_tag: &[u8],
        ) -> Result<[u8; AEAD_TAG_LEN], UnsupportedAlgorithmError> {
            compute_retry_integrity_tag_for(self, backend, odcid, retry_without_tag)
        }

        fn verify_retry_integrity_tag(
            self,
            backend: &B,
            odcid: &ConnectionId,
            retry_packet: &[u8],
        ) -> Result<(), VerifyRetryIntegrityError> {
            verify_retry_integrity_tag_for(self, backend, odcid, retry_packet)
        }
    }

    let first_dest = id(&FIRST_DESTINATION);
    let scid = id(&[0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5]);
    // Forge a V2 Retry header whose integrity tag is computed with V1's Retry key/nonce.
    let mut forged = Vec::new();
    write_retry_packet_without_tag_for(
        &mut forged,
        TestV1OrV2::V2,
        0x0f,
        ConnectionId::EMPTY,
        scid,
        b"token",
    );
    let tag = compute_retry_integrity_tag_for(TestV1OrV2::V1, &AwsLcBackend, &first_dest, &forged)
        .unwrap();
    forged.extend_from_slice(&tag);

    let mut packets = into_packets_with(
        Bytes::from(forged),
        ConnectionIdLength::ZERO,
        TestV1OrV2::V1,
    );
    let (packet, bytes) = match packets.next() {
        Some(Ok(Packet::Retry(packet, bytes))) => (packet, bytes),
        other => panic!("expected Retry packet, got {other:?}"),
    };
    assert_eq!(packet.version_tag(), TestV1OrV2::V2);

    let err = check_retry_for(
        TestV1OrV2::V1,
        &AwsLcBackend,
        &packet,
        &bytes,
        &first_dest,
        false,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RetryDropReason::VersionMismatch {
            expected,
            actual,
        } if expected == V1.version() && actual == V2_WIRE
    ));
}
