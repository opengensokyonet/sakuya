//! QUIC version 2 packet protection primitives ([RFC 9369 §3.3]).
//!
//! Defines this layer's zero-sized [`V2`] marker, the 1-byte [`V1OrV2`] union
//! tag, and [`V1OrV2Recognizer`], implementing [`LongHeaderVersion`],
//! [`VersionRecognizer`], [`VersionCryptoLabels`], and [`VersionProtection`]
//! for QUIC version 2 (`0x6b3343cf`) while keeping `sakuya_wire_v2` free of
//! cryptographic constants.
//!
//! Bidirectional zero-cost [`From`] conversions link [`V2`] with
//! [`sakuya_wire_v2::V2`] and [`V1OrV2`] with [`sakuya_wire_v2::V1OrV2`].
//!
//! [RFC 9369 §3.3]: https://www.rfc-editor.org/rfc/rfc9369.html#section-3.3
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use kasen_handshake::schedule::TrafficSecret;
use sakuya_packet_protection_v1::backend::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, CryptoBackend, UnsupportedAlgorithmError,
};
use sakuya_packet_protection_v1::header_protection::HeaderProtectionKey;
use sakuya_packet_protection_v1::initial::InitialSecrets;
use sakuya_packet_protection_v1::packet_key::PacketKey;
use sakuya_packet_protection_v1::retry::{
    VerifyRetryIntegrityError, compute_retry_integrity_tag_for, verify_retry_integrity_tag_for,
};
use sakuya_packet_protection_v1::secret::next_traffic_secret_for;
use sakuya_packet_protection_v1::version::{VersionCryptoLabels, VersionProtection};
use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::header::{
    self as wire_v1, LongHeaderVersion, LongPacketType, VersionRecognizer,
};
use sakuya_wire_v2 as wire_v2;

/// The 20-byte salt used to derive Initial secrets in QUIC version 2
/// ([RFC 9369 §3.3.1]).
///
/// [RFC 9369 §3.3.1]: https://www.rfc-editor.org/rfc/rfc9369.html#section-3.3.1
pub const INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// The 16-byte AES-128-GCM key used for the Retry Integrity Tag in QUIC
/// version 2 ([RFC 9369 §3.3.3]).
///
/// [RFC 9369 §3.3.3]: https://www.rfc-editor.org/rfc/rfc9369.html#section-3.3.3
pub const RETRY_KEY: [u8; 16] = [
    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
];

/// The 12-byte nonce used for the Retry Integrity Tag in QUIC version 2
/// ([RFC 9369 §3.3.3]).
///
/// [RFC 9369 §3.3.3]: https://www.rfc-editor.org/rfc/rfc9369.html#section-3.3.3
pub const RETRY_NONCE: [u8; AEAD_NONCE_LEN] = [
    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
];

/// Zero-sized packet protection version tag for QUIC version 2.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct V2;

impl From<wire_v2::V2> for V2 {
    fn from(_: wire_v2::V2) -> Self {
        Self
    }
}

impl From<V2> for wire_v2::V2 {
    fn from(_: V2) -> Self {
        wire_v2::V2
    }
}

impl LongHeaderVersion for V2 {
    fn version(self) -> Version {
        wire_v2::V2.version()
    }

    fn encode_long_packet_type(self, packet_type: LongPacketType) -> u8 {
        wire_v2::V2.encode_long_packet_type(packet_type)
    }

    fn decode_long_packet_type(self, type_bits: u8) -> LongPacketType {
        wire_v2::V2.decode_long_packet_type(type_bits)
    }
}

impl VersionRecognizer for V2 {
    type Version = V2;

    fn recognize(&self, version: Version) -> Option<Self::Version> {
        wire_v2::V2.recognize(version).map(Self::from)
    }
}

impl VersionCryptoLabels for V2 {
    fn initial_salt(self) -> &'static [u8; 20] {
        &INITIAL_SALT
    }

    fn key_label(self) -> &'static [u8] {
        b"quicv2 key"
    }

    fn iv_label(self) -> &'static [u8] {
        b"quicv2 iv"
    }

    fn hp_label(self) -> &'static [u8] {
        b"quicv2 hp"
    }

    fn ku_label(self) -> &'static [u8] {
        b"quicv2 ku"
    }

    fn retry_key(self) -> &'static [u8; 16] {
        &RETRY_KEY
    }

    fn retry_nonce(self) -> &'static [u8; AEAD_NONCE_LEN] {
        &RETRY_NONCE
    }
}

impl<B: CryptoBackend> VersionProtection<B> for V2 {
    type PacketKey = PacketKey<B, V2>;
    type HeaderKey = HeaderProtectionKey<B, V2>;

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

/// Packet protection version tag for an endpoint supporting both QUIC version 1
/// and QUIC version 2.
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
        match wire_v2::V1OrV2::from_version(version) {
            Some(wire_v2::V1OrV2::V1) => Some(Self::V1),
            Some(wire_v2::V1OrV2::V2) => Some(Self::V2),
            None => None,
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

    const fn as_wire(self) -> wire_v2::V1OrV2 {
        match self {
            Self::V1 => wire_v2::V1OrV2::V1,
            Self::V2 => wire_v2::V1OrV2::V2,
        }
    }
}

impl From<wire_v1::V1> for V1OrV2 {
    fn from(_: wire_v1::V1) -> Self {
        Self::V1
    }
}

impl From<V2> for V1OrV2 {
    fn from(_: V2) -> Self {
        Self::V2
    }
}

impl From<wire_v2::V1OrV2> for V1OrV2 {
    fn from(version: wire_v2::V1OrV2) -> Self {
        match version {
            wire_v2::V1OrV2::V1 => Self::V1,
            wire_v2::V1OrV2::V2 => Self::V2,
        }
    }
}

impl From<V1OrV2> for wire_v2::V1OrV2 {
    fn from(version: V1OrV2) -> Self {
        version.as_wire()
    }
}

impl LongHeaderVersion for V1OrV2 {
    fn version(self) -> Version {
        self.as_wire().version()
    }

    fn encode_long_packet_type(self, packet_type: LongPacketType) -> u8 {
        self.as_wire().encode_long_packet_type(packet_type)
    }

    fn decode_long_packet_type(self, type_bits: u8) -> LongPacketType {
        self.as_wire().decode_long_packet_type(type_bits)
    }
}

impl VersionCryptoLabels for V1OrV2 {
    fn initial_salt(self) -> &'static [u8; 20] {
        match self {
            Self::V1 => wire_v1::V1.initial_salt(),
            Self::V2 => V2.initial_salt(),
        }
    }

    fn key_label(self) -> &'static [u8] {
        match self {
            Self::V1 => wire_v1::V1.key_label(),
            Self::V2 => V2.key_label(),
        }
    }

    fn iv_label(self) -> &'static [u8] {
        match self {
            Self::V1 => wire_v1::V1.iv_label(),
            Self::V2 => V2.iv_label(),
        }
    }

    fn hp_label(self) -> &'static [u8] {
        match self {
            Self::V1 => wire_v1::V1.hp_label(),
            Self::V2 => V2.hp_label(),
        }
    }

    fn ku_label(self) -> &'static [u8] {
        match self {
            Self::V1 => wire_v1::V1.ku_label(),
            Self::V2 => V2.ku_label(),
        }
    }

    fn retry_key(self) -> &'static [u8; 16] {
        match self {
            Self::V1 => wire_v1::V1.retry_key(),
            Self::V2 => V2.retry_key(),
        }
    }

    fn retry_nonce(self) -> &'static [u8; AEAD_NONCE_LEN] {
        match self {
            Self::V1 => wire_v1::V1.retry_nonce(),
            Self::V2 => V2.retry_nonce(),
        }
    }
}

impl<B: CryptoBackend> VersionProtection<B> for V1OrV2 {
    type PacketKey = PacketKey<B, V1OrV2>;
    type HeaderKey = HeaderProtectionKey<B, V1OrV2>;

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
    assert!(core::mem::size_of::<V2>() == 0);
    assert!(core::mem::size_of::<V1OrV2Recognizer>() == 0);
    assert!(core::mem::size_of::<V1OrV2>() == 1);
};

#[cfg(test)]
mod tests {
    use super::{V1OrV2, V1OrV2Recognizer, V2};
    use sakuya_wire::version::Version;
    use sakuya_wire_v1::header::{
        self as wire_v1, LongHeaderVersion, LongPacketType, VersionRecognizer,
    };
    use sakuya_wire_v2 as wire_v2;

    #[test]
    fn markers_conversions_and_recognition() {
        assert_eq!(core::mem::size_of::<V2>(), 0);
        assert_eq!(core::mem::size_of::<V1OrV2Recognizer>(), 0);
        assert_eq!(core::mem::size_of::<V1OrV2>(), 1);

        assert_eq!(V2::from(wire_v2::V2), V2);
        assert_eq!(wire_v2::V2::from(V2), wire_v2::V2);
        assert_eq!(V1OrV2::from(wire_v1::V1), V1OrV2::V1);
        assert_eq!(V1OrV2::from(V2), V1OrV2::V2);
        assert_eq!(V1OrV2::from(wire_v2::V1OrV2::V1), V1OrV2::V1);
        assert_eq!(V1OrV2::from(wire_v2::V1OrV2::V2), V1OrV2::V2);
        assert_eq!(wire_v2::V1OrV2::from(V1OrV2::V1), wire_v2::V1OrV2::V1);
        assert_eq!(wire_v2::V1OrV2::from(V1OrV2::V2), wire_v2::V1OrV2::V2);

        assert!(V1OrV2::V1.is_v1());
        assert!(!V1OrV2::V1.is_v2());
        assert!(V1OrV2::V2.is_v2());
        assert!(!V1OrV2::V2.is_v1());

        assert_eq!(V2.version(), wire_v2::VERSION);
        assert_eq!(V2.recognize(wire_v2::VERSION), Some(V2));
        assert_eq!(V2.recognize(wire_v1::VERSION), None);
        assert_eq!(
            V1OrV2Recognizer.recognize(wire_v1::VERSION),
            Some(V1OrV2::V1)
        );
        assert_eq!(
            V1OrV2Recognizer.recognize(wire_v2::VERSION),
            Some(V1OrV2::V2)
        );
        assert_eq!(V1OrV2Recognizer.recognize(Version::NEGOTIATION), None);

        assert_eq!(V2.encode_long_packet_type(LongPacketType::Initial), 0b01);
        assert_eq!(V2.decode_long_packet_type(0b00), LongPacketType::Retry);
        assert_eq!(
            V1OrV2::V1.encode_long_packet_type(LongPacketType::Initial),
            0b00
        );
        assert_eq!(
            V1OrV2::V2.decode_long_packet_type(0b11),
            LongPacketType::Handshake
        );
    }
}
