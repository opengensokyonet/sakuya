//! Version-specific cryptographic labels and packet protection traits.
//!
//! [`VersionCryptoLabels`] captures the pure public constants (Initial salt,
//! HKDF labels, and Retry key/nonce) for a QUIC version in the v1 family.
//! [`VersionProtection`] ties a [`LongHeaderVersion`] to its single-space
//! packet key and header protection key types and version-parameterized key
//! derivation / Retry integrity operations.

use kasen_handshake::schedule::TrafficSecret;
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::header::{LongHeaderVersion, V1};

use crate::backend::{AEAD_NONCE_LEN, AEAD_TAG_LEN, CryptoBackend, UnsupportedAlgorithmError};
use crate::header_protection::{HeaderProtection, HeaderProtectionKey};
use crate::initial::{INITIAL_SALT, InitialSecrets};
use crate::packet_key::{PacketKey, SingleSpacePacketKey};
use crate::retry::{
    RETRY_KEY, RETRY_NONCE, VerifyRetryIntegrityError, compute_retry_integrity_tag_for,
    verify_retry_integrity_tag_for,
};
use crate::secret::next_traffic_secret_for;

/// Public RFC cryptographic constants for a QUIC version in the v1 family.
pub trait VersionCryptoLabels: Copy + Eq + core::fmt::Debug + 'static {
    /// The 20-byte salt used to derive Initial secrets.
    fn initial_salt(self) -> &'static [u8; 20];

    /// The HKDF-Expand-Label label for the AEAD key (`"quic key"` in v1).
    fn key_label(self) -> &'static [u8];

    /// The HKDF-Expand-Label label for the AEAD IV (`"quic iv"` in v1).
    fn iv_label(self) -> &'static [u8];

    /// The HKDF-Expand-Label label for the header protection key (`"quic hp"` in v1).
    fn hp_label(self) -> &'static [u8];

    /// The HKDF-Expand-Label label for key updates (`"quic ku"` in v1).
    fn ku_label(self) -> &'static [u8];

    /// The 16-byte AES-128-GCM key for the Retry Integrity Tag.
    fn retry_key(self) -> &'static [u8; 16];

    /// The 12-byte nonce for the Retry Integrity Tag.
    fn retry_nonce(self) -> &'static [u8; AEAD_NONCE_LEN];
}

/// Version-parameterized packet protection operations for a [`LongHeaderVersion`].
pub trait VersionProtection<B: CryptoBackend>: LongHeaderVersion {
    /// Single-space AEAD packet key for this version.
    type PacketKey: SingleSpacePacketKey<B, Self>;

    /// Header protection key for this version.
    type HeaderKey: HeaderProtection<B, Self>;

    /// Derives both Initial secrets from `client_dcid`.
    ///
    /// # Errors
    ///
    /// Returns [`UnsupportedAlgorithmError::Hash`] when `backend` does not
    /// support SHA-256.
    fn initial_secrets(
        self,
        backend: &B,
        client_dcid: &ConnectionId,
    ) -> Result<InitialSecrets, UnsupportedAlgorithmError>;

    /// Derives the next-phase traffic secret from `secret`.
    ///
    /// # Errors
    ///
    /// Returns [`UnsupportedAlgorithmError::Hash`] when `backend` does not
    /// support `secret.hash()`.
    fn next_traffic_secret(
        self,
        backend: &B,
        secret: &TrafficSecret,
    ) -> Result<TrafficSecret, UnsupportedAlgorithmError>;

    /// Computes the 16-byte Retry Integrity Tag over `odcid` and
    /// `retry_without_tag`.
    ///
    /// # Errors
    ///
    /// Returns [`UnsupportedAlgorithmError::Aead`] when `backend` does not
    /// support AES-128-GCM.
    fn compute_retry_integrity_tag(
        self,
        backend: &B,
        odcid: &ConnectionId,
        retry_without_tag: &[u8],
    ) -> Result<[u8; AEAD_TAG_LEN], UnsupportedAlgorithmError>;

    /// Verifies the Retry Integrity Tag at the end of `retry_packet`.
    ///
    /// # Errors
    ///
    /// Returns [`VerifyRetryIntegrityError`] if the backend lacks AES-128-GCM,
    /// the packet is shorter than 16 bytes, or the tag fails authentication.
    fn verify_retry_integrity_tag(
        self,
        backend: &B,
        odcid: &ConnectionId,
        retry_packet: &[u8],
    ) -> Result<(), VerifyRetryIntegrityError>;
}

impl VersionCryptoLabels for V1 {
    fn initial_salt(self) -> &'static [u8; 20] {
        &INITIAL_SALT
    }

    fn key_label(self) -> &'static [u8] {
        b"quic key"
    }

    fn iv_label(self) -> &'static [u8] {
        b"quic iv"
    }

    fn hp_label(self) -> &'static [u8] {
        b"quic hp"
    }

    fn ku_label(self) -> &'static [u8] {
        b"quic ku"
    }

    fn retry_key(self) -> &'static [u8; 16] {
        &RETRY_KEY
    }

    fn retry_nonce(self) -> &'static [u8; AEAD_NONCE_LEN] {
        &RETRY_NONCE
    }
}

impl<B: CryptoBackend> VersionProtection<B> for V1 {
    type PacketKey = PacketKey<B, V1>;
    type HeaderKey = HeaderProtectionKey<B, V1>;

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

#[cfg(test)]
mod tests {
    use super::{VersionCryptoLabels, VersionProtection};
    use crate::backend::{AEAD_NONCE_LEN, AEAD_TAG_LEN, CryptoBackend};
    use crate::header_protection::HeaderProtection;
    use crate::initial::INITIAL_AEAD;
    use crate::packet_key::{PacketKey, SingleSpacePacketKey, open_with_key, seal_with_key};
    use crate::wipe::wipe;
    use nitori_crypto::{
        Aead, AeadAlgorithm, AeadKeyLengthMismatchError, ExpandLength, Hash, HashAlgorithm,
        HeaderProtection as NitoriHeaderProtection, Hkdf, Issuer, Secret, Supported,
    };
    use nitori_crypto_aws_lc::AwsLcBackend;
    use sakuya_wire_v1::connection_id::ConnectionId;
    use sakuya_wire_v1::header::V1;
    use sakuya_wire_v1::packet_number::PacketNumber;

    /// Non-`'static` wrapper proving `VersionProtection<B>` does not require `B: 'static`.
    struct BorrowedBackend<'a, B>(&'a B);

    struct BorrowedToken;

    impl<B> Issuer for BorrowedBackend<'_, B> {
        type Token = BorrowedToken;
    }

    impl<B: CryptoBackend> Hash for BorrowedBackend<'_, B> {
        type Running = B::Running;

        fn hash_algorithm(
            &self,
            algorithm: HashAlgorithm,
        ) -> Option<Supported<Self, HashAlgorithm>> {
            self.0
                .hash_algorithm(algorithm)
                .map(|_| Supported::new(BorrowedToken, algorithm))
        }

        fn start(&self, algorithm: Supported<Self, HashAlgorithm>) -> Self::Running {
            let inner = self.0.hash_algorithm(algorithm.algorithm()).unwrap();
            self.0.start(inner)
        }
    }

    impl<B: CryptoBackend> Hkdf for BorrowedBackend<'_, B> {
        fn extract(
            &self,
            algorithm: Supported<Self, HashAlgorithm>,
            salt: &[u8],
            ikm: &[u8],
        ) -> Secret {
            let inner = self.0.hash_algorithm(algorithm.algorithm()).unwrap();
            self.0.extract(inner, salt, ikm)
        }

        fn expand(
            &self,
            algorithm: Supported<Self, HashAlgorithm>,
            prk: &Secret,
            info: &[&[u8]],
            len: ExpandLength,
        ) -> Secret {
            let inner = self.0.hash_algorithm(algorithm.algorithm()).unwrap();
            self.0.expand(inner, prk, info, len)
        }
    }

    impl<B: CryptoBackend> Aead for BorrowedBackend<'_, B> {
        type Key = B::Key;

        fn aead_algorithm(
            &self,
            algorithm: AeadAlgorithm,
        ) -> Option<Supported<Self, AeadAlgorithm>> {
            self.0
                .aead_algorithm(algorithm)
                .map(|_| Supported::new(BorrowedToken, algorithm))
        }

        fn aead_key(
            &self,
            algorithm: Supported<Self, AeadAlgorithm>,
            key: &[u8],
        ) -> Result<Self::Key, AeadKeyLengthMismatchError> {
            let inner = self.0.aead_algorithm(algorithm.algorithm()).unwrap();
            self.0.aead_key(inner, key)
        }
    }

    impl<B: CryptoBackend> NitoriHeaderProtection for BorrowedBackend<'_, B> {
        type Cipher = B::Cipher;

        fn header_protection_cipher(
            &self,
            algorithm: Supported<Self, AeadAlgorithm>,
            key: &[u8],
        ) -> Result<Self::Cipher, AeadKeyLengthMismatchError> {
            let inner = self.0.aead_algorithm(algorithm.algorithm()).unwrap();
            self.0.header_protection_cipher(inner, key)
        }
    }

    #[test]
    fn v1_labels_and_non_static_version_protection_work() {
        assert_eq!(V1.key_label(), b"quic key");
        assert_eq!(V1.iv_label(), b"quic iv");
        assert_eq!(V1.hp_label(), b"quic hp");
        assert_eq!(V1.ku_label(), b"quic ku");

        let backend = AwsLcBackend;
        let borrowed = BorrowedBackend(&backend);
        let dcid = ConnectionId::new(&[1, 2, 3, 4]).unwrap();

        let secrets = V1.initial_secrets(&borrowed, &dcid).unwrap();
        let next = V1.next_traffic_secret(&borrowed, &secrets.client).unwrap();
        assert_ne!(next.as_bytes(), secrets.client.as_bytes());

        let key = <<V1 as VersionProtection<BorrowedBackend<'_, AwsLcBackend>>>::PacketKey as SingleSpacePacketKey<_, V1>>::derive(
            V1,
            &borrowed,
            INITIAL_AEAD,
            &secrets.client,
        )
        .unwrap();
        let hp = <<V1 as VersionProtection<BorrowedBackend<'_, AwsLcBackend>>>::HeaderKey as HeaderProtection<_, V1>>::derive(
            V1,
            &borrowed,
            INITIAL_AEAD,
            &secrets.client,
        )
        .unwrap();
        assert_eq!(SingleSpacePacketKey::version(&key), V1);
        assert_eq!(HeaderProtection::version(&hp), V1);

        let mut pkt = vec![0xc0, 0, 0, 0, 1, 0, 0, 0, 0x40, 20, 1];
        let header_len = pkt.len();
        pkt.extend_from_slice(&[0xaa; 10]);
        pkt.resize(header_len + 10 + AEAD_TAG_LEN, 0);
        let pn = PacketNumber::new(1).unwrap();
        key.seal(pn, &mut pkt, header_len).unwrap();
        hp.apply(&mut pkt, header_len - 1).unwrap();
        let _ = hp.remove(&mut pkt, header_len - 1).unwrap();
        let opened = key.open(pn, &mut pkt, header_len).unwrap();
        assert_eq!(opened, &[0xaa; 10]);

        let retry_wo_tag = b"\xff\x00\x00\x00\x01\x00\x00tok";
        let tag = V1
            .compute_retry_integrity_tag(&borrowed, &dcid, retry_wo_tag)
            .unwrap();
        let mut retry_pkt = retry_wo_tag.to_vec();
        retry_pkt.extend_from_slice(&tag);
        V1.verify_retry_integrity_tag(&borrowed, &dcid, &retry_pkt)
            .unwrap();
    }

    #[test]
    fn open_seal_with_key_and_wipe() {
        let backend = AwsLcBackend;
        let aead = backend.aead_algorithm(AeadAlgorithm::Aes128Gcm).unwrap();
        let key = backend.aead_key(aead, &[0x33; 16]).unwrap();
        let nonce = [0x44; AEAD_NONCE_LEN];
        let mut pkt = vec![0x40, 0x01, 0xaa, 0xbb, 0xcc];
        let header_len = 2;
        pkt.resize(header_len + 3 + AEAD_TAG_LEN, 0);
        seal_with_key(&key, &nonce, &mut pkt, header_len).unwrap();
        let opened = open_with_key(&key, &nonce, &mut pkt, header_len).unwrap();
        assert_eq!(opened, &[0xaa, 0xbb, 0xcc]);

        // Also ensure PacketKey::<B, V1>::derive keeps working
        let dcid = ConnectionId::new(&[9, 8]).unwrap();
        let secrets = V1.initial_secrets(&backend, &dcid).unwrap();
        let _ = PacketKey::derive(&backend, INITIAL_AEAD, &secrets.server).unwrap();

        let mut buf = [0x55u8; 16];
        wipe(&mut buf);
        assert_eq!(buf, [0u8; 16]);
    }
}
