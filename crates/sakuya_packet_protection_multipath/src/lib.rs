//! Multipath QUIC 1-RTT packet protection ([RFC 10069 §2.4]).
//!
//! When the multipath extension is negotiated, 1-RTT packets share a traffic
//! secret across paths, each with its own packet number space. To keep AEAD
//! nonces unique across paths, the 12-byte nonce is formed by XORing the
//! static IV with the 96-bit Path-and-Packet-Number (`PPN`): the 32-bit
//! [`PathId`] in network byte order followed by two zero bits and the 62-bit
//! [`PacketNumber`] in network byte order.
//!
//! [`MultipathKey`] intentionally does not implement
//! [`SingleSpacePacketKey`](sakuya_packet_protection_v1::packet_key::SingleSpacePacketKey),
//! preventing accidental single-path nonce calculation after multipath is
//! active.
//!
//! [RFC 10069 §2.4]: https://www.rfc-editor.org/rfc/rfc10069.html#section-2.4
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::{AeadAlgorithm, ExpandLength};
use sakuya_packet_protection_v1::backend::{
    AEAD_NONCE_LEN, CryptoBackend, UnsupportedAlgorithmError, supported_aead, supported_hash,
};
use sakuya_packet_protection_v1::packet_key::{
    OpenPacketError, SealPacketError, open_with_key, seal_with_key,
};
use sakuya_packet_protection_v1::secret::expand_traffic_label;
use sakuya_packet_protection_v1::version::VersionCryptoLabels;
use sakuya_packet_protection_v1::wipe::wipe;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::header::V1;
use sakuya_wire_v1::packet_number::PacketNumber;

/// Path-scoped 1-RTT AEAD packet protection key parameterized by QUIC version
/// `V`.
pub trait MultipathPacketKey<B: CryptoBackend, V>: Sized {
    /// Derives the key and IV from `secret` under `version`'s HKDF labels.
    ///
    /// # Errors
    ///
    /// - [`UnsupportedAlgorithmError::Hash`] when `backend` does not support
    ///   `secret.hash()`.
    /// - [`UnsupportedAlgorithmError::Aead`] when `backend` does not support
    ///   `aead`.
    fn derive(
        version: V,
        backend: &B,
        aead: AeadAlgorithm,
        secret: &TrafficSecret,
    ) -> Result<Self, UnsupportedAlgorithmError>;

    /// The version tag associated with this key.
    fn version(&self) -> V;

    /// Decrypts the payload of `packet` on `path_id` in place and returns the
    /// plaintext.
    ///
    /// # Errors
    ///
    /// Returns [`OpenPacketError`] if `packet` is too short, exceeds the AEAD
    /// input limit, or fails authentication.
    fn open_on_path<'p>(
        &self,
        path_id: PathId,
        packet_number: PacketNumber,
        packet: &'p mut [u8],
        header_len: usize,
    ) -> Result<&'p mut [u8], OpenPacketError>;

    /// Encrypts the payload of `packet` on `path_id` in place and writes the
    /// 16-byte tag.
    ///
    /// # Errors
    ///
    /// Returns [`SealPacketError`] if `packet` is too short or exceeds the AEAD
    /// input limit.
    fn seal_on_path(
        &self,
        path_id: PathId,
        packet_number: PacketNumber,
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), SealPacketError>;
}

/// A multipath 1-RTT AEAD packet protection key and static IV, parameterized by
/// backend `B` and version tag `V`.
///
/// Unlike [`PacketKey`](sakuya_packet_protection_v1::packet_key::PacketKey),
/// `MultipathKey` requires a [`PathId`] for every [`open_on_path`](Self::open_on_path)
/// and [`seal_on_path`](Self::seal_on_path) call and intentionally does not
/// implement `SingleSpacePacketKey`.
pub struct MultipathKey<B: CryptoBackend, V = V1> {
    key: B::Key,
    iv: [u8; AEAD_NONCE_LEN],
    version: V,
}

impl<B: CryptoBackend> MultipathKey<B, V1> {
    /// Derives a QUIC version 1 multipath packet protection key and IV from
    /// `secret`.
    ///
    /// # Errors
    ///
    /// - [`UnsupportedAlgorithmError::Hash`] when `backend` does not support
    ///   `secret.hash()`.
    /// - [`UnsupportedAlgorithmError::Aead`] when `backend` does not support
    ///   `aead`.
    pub fn derive(
        backend: &B,
        aead: AeadAlgorithm,
        secret: &TrafficSecret,
    ) -> Result<Self, UnsupportedAlgorithmError> {
        Self::derive_for(V1, backend, aead, secret)
    }
}

impl<B: CryptoBackend, V: VersionCryptoLabels> MultipathKey<B, V> {
    /// Derives a multipath packet protection key and IV from `secret` using
    /// `version`'s HKDF labels (`key_label` and `iv_label`).
    ///
    /// # Errors
    ///
    /// - [`UnsupportedAlgorithmError::Hash`] when `backend` does not support
    ///   `secret.hash()`.
    /// - [`UnsupportedAlgorithmError::Aead`] when `backend` does not support
    ///   `aead`.
    pub fn derive_for(
        version: V,
        backend: &B,
        aead: AeadAlgorithm,
        secret: &TrafficSecret,
    ) -> Result<Self, UnsupportedAlgorithmError> {
        let hash = supported_hash(backend, secret.hash())?;
        let supported_aead = supported_aead(backend, aead)?;
        // invariant: AEAD key length (16 or 32) and nonce length (12) fit in `ExpandLength`.
        let key_len = ExpandLength::new(aead.key_len() as u8)
            .expect("AEAD key length is within ExpandLength bounds");
        let iv_len = ExpandLength::new(AEAD_NONCE_LEN as u8)
            .expect("AEAD nonce length is within ExpandLength bounds");
        let key = expand_traffic_label(backend, hash, secret, version.key_label(), key_len)
            .expect("RFC QUIC HKDF label is at most 249 bytes");
        let iv_secret = expand_traffic_label(backend, hash, secret, version.iv_label(), iv_len)
            .expect("RFC QUIC HKDF label is at most 249 bytes");
        // invariant: `key` has `aead.key_len()` bytes, which the backend accepts.
        let aead_key = backend
            .aead_key(supported_aead, key.as_bytes())
            .expect("a key of the AEAD's own length is accepted");
        let mut iv = [0; AEAD_NONCE_LEN];
        iv.copy_from_slice(iv_secret.as_bytes());
        Ok(Self {
            key: aead_key,
            iv,
            version,
        })
    }
}

impl<B: CryptoBackend, V: Copy> MultipathKey<B, V> {
    /// The version tag associated with this key.
    pub const fn version(&self) -> V {
        self.version
    }

    /// Decrypts the payload of `packet` on `path_id` in place and returns the
    /// plaintext slice `packet[header_len..packet.len() - 16]`.
    ///
    /// # Errors
    ///
    /// - [`OpenPacketError::PacketTooShort`] when `packet` cannot hold the
    ///   header and the tag.
    /// - [`OpenPacketError::PayloadTooLong`] when the payload exceeds the AEAD
    ///   input limit.
    /// - [`OpenPacketError::Authentication`] when the tag does not match.
    pub fn open_on_path<'p>(
        &self,
        path_id: PathId,
        packet_number: PacketNumber,
        packet: &'p mut [u8],
        header_len: usize,
    ) -> Result<&'p mut [u8], OpenPacketError> {
        let nonce = multipath_nonce(&self.iv, path_id, packet_number);
        open_with_key(&self.key, &nonce, packet, header_len)
    }

    /// Encrypts the payload of `packet` on `path_id` in place and writes the
    /// 16-byte tag into its last 16 bytes.
    ///
    /// # Errors
    ///
    /// - [`SealPacketError::PacketTooShort`] when `packet` cannot hold the
    ///   header and the tag.
    /// - [`SealPacketError::PayloadTooLong`] when the payload exceeds the AEAD
    ///   input limit.
    pub fn seal_on_path(
        &self,
        path_id: PathId,
        packet_number: PacketNumber,
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), SealPacketError> {
        let nonce = multipath_nonce(&self.iv, path_id, packet_number);
        seal_with_key(&self.key, &nonce, packet, header_len)
    }
}

impl<B: CryptoBackend, V: VersionCryptoLabels> MultipathPacketKey<B, V> for MultipathKey<B, V> {
    fn derive(
        version: V,
        backend: &B,
        aead: AeadAlgorithm,
        secret: &TrafficSecret,
    ) -> Result<Self, UnsupportedAlgorithmError> {
        Self::derive_for(version, backend, aead, secret)
    }

    fn version(&self) -> V {
        self.version
    }

    fn open_on_path<'p>(
        &self,
        path_id: PathId,
        packet_number: PacketNumber,
        packet: &'p mut [u8],
        header_len: usize,
    ) -> Result<&'p mut [u8], OpenPacketError> {
        Self::open_on_path(self, path_id, packet_number, packet, header_len)
    }

    fn seal_on_path(
        &self,
        path_id: PathId,
        packet_number: PacketNumber,
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), SealPacketError> {
        Self::seal_on_path(self, path_id, packet_number, packet, header_len)
    }
}

impl<B: CryptoBackend, V> Drop for MultipathKey<B, V> {
    fn drop(&mut self) {
        wipe(&mut self.iv);
    }
}

impl<B: CryptoBackend, V> core::fmt::Debug for MultipathKey<B, V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MultipathKey").finish_non_exhaustive()
    }
}

/// Computes the 12-byte AEAD nonce for `path_id` and `packet_number` from `iv`
/// ([RFC 10069 §2.4]): `iv XOR [path_id (32-bit BE), packet_number (64-bit BE)]`.
///
/// [RFC 10069 §2.4]: https://www.rfc-editor.org/rfc/rfc10069.html#section-2.4
pub fn multipath_nonce(
    iv: &[u8; AEAD_NONCE_LEN],
    path_id: PathId,
    packet_number: PacketNumber,
) -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = *iv;
    for (byte, ppn) in nonce[..4].iter_mut().zip(path_id.get().to_be_bytes()) {
        *byte ^= ppn;
    }
    for (byte, ppn) in nonce[4..].iter_mut().zip(packet_number.get().to_be_bytes()) {
        *byte ^= ppn;
    }
    nonce
}

#[cfg(test)]
mod tests {
    use core::cell::RefCell;
    use core::mem::size_of;
    use std::rc::Rc;

    use kasen_handshake::schedule::TrafficSecret;
    use nitori_crypto::{
        Aead, AeadAlgorithm, AeadInputTooLongError, AeadKey, AeadKeyLengthMismatchError,
        AeadOpenError, ExpandLength, Hash, HashAlgorithm, HeaderProtection, Hkdf, Issuer, Secret,
        Supported,
    };
    use nitori_crypto_aws_lc::AwsLcBackend;
    use nitori_crypto_ring::RingBackend;
    use sakuya_packet_protection_v1::backend::{AEAD_NONCE_LEN, AEAD_TAG_LEN, CryptoBackend};
    use sakuya_packet_protection_v1::packet_key::{OpenPacketError, PacketKey};
    use sakuya_packet_protection_v1::version::VersionCryptoLabels;
    use sakuya_packet_protection_v2::{V1OrV2, V2};
    use sakuya_wire_multipath::path_id::PathId;
    use sakuya_wire_v1::header::V1;
    use sakuya_wire_v1::packet_number::PacketNumber;

    use super::{MultipathKey, MultipathPacketKey, multipath_nonce};

    struct FixedIvBackend<B> {
        inner: B,
        forced_iv: [u8; AEAD_NONCE_LEN],
        seen_nonces: Rc<RefCell<Vec<[u8; AEAD_NONCE_LEN]>>>,
    }

    struct Token;
    struct FixedKey<K> {
        inner: K,
        seen_nonces: Rc<RefCell<Vec<[u8; AEAD_NONCE_LEN]>>>,
    }

    impl<B> Issuer for FixedIvBackend<B> {
        type Token = Token;
    }

    impl<B: CryptoBackend> Hash for FixedIvBackend<B> {
        type Running = B::Running;

        fn hash_algorithm(
            &self,
            algorithm: HashAlgorithm,
        ) -> Option<Supported<Self, HashAlgorithm>> {
            self.inner
                .hash_algorithm(algorithm)
                .map(|_| Supported::new(Token, algorithm))
        }

        fn start(&self, algorithm: Supported<Self, HashAlgorithm>) -> Self::Running {
            let inner = self.inner.hash_algorithm(algorithm.algorithm()).unwrap();
            self.inner.start(inner)
        }
    }

    impl<B: CryptoBackend> Hkdf for FixedIvBackend<B> {
        fn extract(
            &self,
            algorithm: Supported<Self, HashAlgorithm>,
            salt: &[u8],
            ikm: &[u8],
        ) -> Secret {
            let inner = self.inner.hash_algorithm(algorithm.algorithm()).unwrap();
            self.inner.extract(inner, salt, ikm)
        }

        fn expand(
            &self,
            algorithm: Supported<Self, HashAlgorithm>,
            prk: &Secret,
            info: &[&[u8]],
            len: ExpandLength,
        ) -> Secret {
            let inner = self.inner.hash_algorithm(algorithm.algorithm()).unwrap();
            if info.iter().any(|part| *part == b"quic iv") {
                return Secret::new(&self.forced_iv).unwrap();
            }
            self.inner.expand(inner, prk, info, len)
        }
    }

    impl<B: CryptoBackend> Aead for FixedIvBackend<B> {
        type Key = FixedKey<B::Key>;

        fn aead_algorithm(
            &self,
            algorithm: AeadAlgorithm,
        ) -> Option<Supported<Self, AeadAlgorithm>> {
            self.inner
                .aead_algorithm(algorithm)
                .map(|_| Supported::new(Token, algorithm))
        }

        fn aead_key(
            &self,
            algorithm: Supported<Self, AeadAlgorithm>,
            key: &[u8],
        ) -> Result<Self::Key, AeadKeyLengthMismatchError> {
            let inner = self.inner.aead_algorithm(algorithm.algorithm()).unwrap();
            Ok(FixedKey {
                inner: self.inner.aead_key(inner, key)?,
                seen_nonces: Rc::clone(&self.seen_nonces),
            })
        }
    }

    impl<K: AeadKey> AeadKey for FixedKey<K> {
        fn seal_in_place(
            &self,
            nonce: &[u8; AEAD_NONCE_LEN],
            aad: &[u8],
            payload: &mut [u8],
        ) -> Result<[u8; AEAD_TAG_LEN], AeadInputTooLongError> {
            self.seen_nonces.borrow_mut().push(*nonce);
            self.inner.seal_in_place(nonce, aad, payload)
        }

        fn open_in_place(
            &self,
            nonce: &[u8; AEAD_NONCE_LEN],
            aad: &[u8],
            payload: &mut [u8],
            tag: &[u8; AEAD_TAG_LEN],
        ) -> Result<(), AeadOpenError> {
            self.seen_nonces.borrow_mut().push(*nonce);
            self.inner.open_in_place(nonce, aad, payload, tag)
        }
    }

    impl<B: CryptoBackend> HeaderProtection for FixedIvBackend<B> {
        type Cipher = B::Cipher;

        fn header_protection_cipher(
            &self,
            algorithm: Supported<Self, AeadAlgorithm>,
            key: &[u8],
        ) -> Result<Self::Cipher, AeadKeyLengthMismatchError> {
            let inner = self.inner.aead_algorithm(algorithm.algorithm()).unwrap();
            self.inner.header_protection_cipher(inner, key)
        }
    }

    #[test]
    fn rfc10069_section_2_4_nonce_vector() {
        let iv: [u8; AEAD_NONCE_LEN] = [
            0x6b, 0x26, 0x11, 0x4b, 0x9c, 0xba, 0x2b, 0x63, 0xa9, 0xe8, 0xdd, 0x4f,
        ];
        let expected: [u8; AEAD_NONCE_LEN] = [
            0x6b, 0x26, 0x11, 0x48, 0x9c, 0xba, 0x2b, 0x63, 0xa9, 0xe8, 0x09, 0x7e,
        ];
        let path_id = PathId::new(3);
        let pn = PacketNumber::new(54_321).unwrap();
        assert_eq!(multipath_nonce(&iv, path_id, pn), expected);

        let seen = Rc::default();
        let backend = FixedIvBackend {
            inner: AwsLcBackend,
            forced_iv: iv,
            seen_nonces: Rc::clone(&seen),
        };
        let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0x42; 32]).unwrap();
        let key = MultipathKey::derive(&backend, AeadAlgorithm::Aes128Gcm, &secret).unwrap();
        let mut packet = vec![0x40, 0x01, 0x02, 0xaa, 0xbb];
        let header_len = 3;
        packet.resize(header_len + 2 + AEAD_TAG_LEN, 0);
        key.seal_on_path(path_id, pn, &mut packet, header_len)
            .unwrap();
        assert_eq!(seen.borrow()[0], expected);
    }

    fn verify_path_zero_matches_packet_key_and_cross_path_fails<
        B: CryptoBackend,
        V: VersionCryptoLabels,
    >(
        backend: &B,
        version: V,
    ) {
        let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5a; 32]).unwrap();
        for aead in [
            AeadAlgorithm::Aes128Gcm,
            AeadAlgorithm::Aes256Gcm,
            AeadAlgorithm::ChaCha20Poly1305,
        ] {
            let single = PacketKey::derive_for(version, backend, aead, &secret).unwrap();
            let mp = <MultipathKey<B, V> as MultipathPacketKey<B, V>>::derive(
                version, backend, aead, &secret,
            )
            .unwrap();
            assert_eq!(mp.version(), version);
            assert_eq!(single.version(), version);

            let header = [0x40u8, 0x01, 0x02, 0x03, 0x04];
            let plaintext = b"multipath payload";
            let pn = PacketNumber::new(12345).unwrap();

            let mut buf_mp = Vec::new();
            buf_mp.extend_from_slice(&header);
            buf_mp.extend_from_slice(plaintext);
            buf_mp.resize(header.len() + plaintext.len() + AEAD_TAG_LEN, 0);

            let mut buf_single = buf_mp.clone();
            mp.seal_on_path(PathId::ZERO, pn, &mut buf_mp, header.len())
                .unwrap();
            single.seal(pn, &mut buf_single, header.len()).unwrap();
            assert_eq!(buf_mp, buf_single);

            // Cross-decrypt between MultipathKey(path 0) and PacketKey
            let mut open_via_single = buf_mp.clone();
            assert_eq!(
                single.open(pn, &mut open_via_single, header.len()).unwrap(),
                plaintext
            );
            let mut open_via_mp = buf_single.clone();
            assert_eq!(
                mp.open_on_path(PathId::ZERO, pn, &mut open_via_mp, header.len())
                    .unwrap(),
                plaintext
            );

            // PathId 1 with the same PacketNumber yields different ciphertext
            let mut buf_path1 = Vec::new();
            buf_path1.extend_from_slice(&header);
            buf_path1.extend_from_slice(plaintext);
            buf_path1.resize(header.len() + plaintext.len() + AEAD_TAG_LEN, 0);
            mp.seal_on_path(PathId::new(1), pn, &mut buf_path1, header.len())
                .unwrap();
            assert_ne!(buf_path1, buf_mp);

            // Opening path 1 packet on path 0 fails with Authentication
            let err = mp
                .open_on_path(PathId::ZERO, pn, &mut buf_path1.clone(), header.len())
                .unwrap_err();
            assert!(matches!(err, OpenPacketError::Authentication { .. }));

            // Opening path 1 packet on path 1 succeeds
            assert_eq!(
                mp.open_on_path(PathId::new(1), pn, &mut buf_path1, header.len())
                    .unwrap(),
                plaintext
            );
        }
    }

    #[test]
    fn path_zero_matches_packet_key_across_versions_and_backends() {
        for_versions(&AwsLcBackend);
        for_versions(&RingBackend);

        fn for_versions<B: CryptoBackend>(backend: &B) {
            verify_path_zero_matches_packet_key_and_cross_path_fails(backend, V1);
            verify_path_zero_matches_packet_key_and_cross_path_fails(backend, V2);
            verify_path_zero_matches_packet_key_and_cross_path_fails(backend, V1OrV2::V1);
            verify_path_zero_matches_packet_key_and_cross_path_fails(backend, V1OrV2::V2);
        }
    }

    #[test]
    fn size_and_debug_properties() {
        assert_eq!(
            size_of::<MultipathKey<AwsLcBackend, V1>>(),
            size_of::<MultipathKey<AwsLcBackend, V2>>()
        );
        assert_eq!(size_of::<V1>(), 0);
        assert_eq!(size_of::<V2>(), 0);
        assert_eq!(size_of::<V1OrV2>(), 1);
        assert_eq!(
            size_of::<MultipathKey<RingBackend, V1>>(),
            size_of::<MultipathKey<RingBackend, V2>>()
        );

        let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0x11; 32]).unwrap();
        let key = MultipathKey::derive(&AwsLcBackend, AeadAlgorithm::Aes128Gcm, &secret).unwrap();
        let debug = format!("{key:?}");
        assert!(debug.contains("MultipathKey"));
    }
}
