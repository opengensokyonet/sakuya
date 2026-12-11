//! Header protection (RFC 9001 §5.4).

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::{AeadAlgorithm, ExpandLength};
use sakuya_wire_v1::header::V1;
use snafu::{OptionExt, Snafu, ensure};

use crate::backend::{
    CryptoBackend, HEADER_PROTECTION_MASK_LEN, HEADER_PROTECTION_SAMPLE_LEN,
    HeaderProtectionCipher, UnsupportedAlgorithmError, supported_aead, supported_hash,
};
use crate::packet_number::{PacketNumberLength, TruncatedPacketNumber};
use crate::secret::expand_traffic_label;
use crate::version::VersionCryptoLabels;

/// Offset of the ciphertext sample from the start of the Packet Number
/// field, which is sampled as if it were 4 bytes long.
const SAMPLE_OFFSET_FROM_PN: usize = 4;

/// Header protection key operations parameterized by QUIC version `V`.
pub trait HeaderProtection<B: CryptoBackend, V>: Sized {
    /// Derives the header protection key from `secret` under `version`'s HKDF
    /// label.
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

    /// Removes header protection from `packet` in place and returns the Packet
    /// Number field.
    ///
    /// # Errors
    ///
    /// Fails when `pn_offset` is zero or `packet` lacks the 16-byte sample.
    fn remove(
        &self,
        packet: &mut [u8],
        pn_offset: usize,
    ) -> Result<TruncatedPacketNumber, HeaderProtectionError>;

    /// Applies header protection to `packet` in place.
    ///
    /// # Errors
    ///
    /// Fails when `pn_offset` is zero or `packet` lacks the 16-byte sample.
    fn apply(&self, packet: &mut [u8], pn_offset: usize) -> Result<(), HeaderProtectionError>;
}

/// The header protection key of one traffic secret, for removing or applying
/// header protection.
///
/// It is derived once per encryption level and direction; a key update does
/// not change it.
pub struct HeaderProtectionKey<B: CryptoBackend, V = V1> {
    cipher: B::Cipher,
    version: V,
}

impl<B: CryptoBackend> HeaderProtectionKey<B, V1> {
    /// Derives the header protection key (`"quic hp"`, `aead.key_len()`
    /// bytes) from `secret` (RFC 9001 §5.1), for the cipher that `aead`
    /// selects.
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

impl<B: CryptoBackend, V: VersionCryptoLabels> HeaderProtectionKey<B, V> {
    /// Derives the header protection key from `secret` using `version`'s HKDF
    /// label (`hp_label`).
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
        // invariant: AEAD key length (16 or 32) fits in `ExpandLength`.
        let key_len = ExpandLength::new(aead.key_len() as u8)
            .expect("AEAD key length is within ExpandLength bounds");
        let key = expand_traffic_label(backend, hash, secret, version.hp_label(), key_len)
            .expect("RFC QUIC HKDF label is at most 249 bytes");
        // invariant: `key` is `aead.key_len()` bytes, the only length a
        // backend accepts and the only one it may refuse.
        let cipher = backend
            .header_protection_cipher(supported_aead, key.as_bytes())
            .expect("a key of the AEAD's own length is accepted");
        Ok(Self { cipher, version })
    }
}

impl<B: CryptoBackend, V: Copy> HeaderProtectionKey<B, V> {
    /// The version tag associated with this key.
    pub const fn version(&self) -> V {
        self.version
    }

    /// Removes header protection from `packet` in place and returns the
    /// Packet Number field.
    ///
    /// `packet` holds exactly one packet, starting at its first byte;
    /// `pn_offset` is where the Packet Number field starts, as the header
    /// parser determined it. The header form bit of the first byte selects
    /// how many of its low bits are unmasked: four for a long header, five
    /// for a short header. Then the Packet Number Length bits give the field
    /// length, and that many bytes at `pn_offset` are unmasked.
    ///
    /// On success the first byte and the packet number field are
    /// unprotected; the header ends at `pn_offset` plus
    /// [`TruncatedPacketNumber::encoded_len`] bytes. Checking the now visible
    /// Reserved Bits, and reading the Key Phase bit, is left to the caller.
    /// The sample is read from the ciphertext after the field and is not
    /// modified.
    ///
    /// # Errors
    ///
    /// Fails when `pn_offset` is zero or `packet` is too short to contain the
    /// 16-byte sample at `pn_offset + 4`; RFC 9001 §5.4.2 requires discarding
    /// such a packet. `packet` is unchanged.
    pub fn remove(
        &self,
        packet: &mut [u8],
        pn_offset: usize,
    ) -> Result<TruncatedPacketNumber, HeaderProtectionError> {
        let mask = self.mask(packet, pn_offset)?;
        // invariant: `mask` succeeded, so the packet extends past
        // `pn_offset + 4`, which covers the first byte and the longest field.
        packet[0] ^= mask[0] & first_byte_mask(packet[0]);
        let len = PacketNumberLength::from_first_byte(packet[0]);
        let field = &mut packet[pn_offset..pn_offset + len.get()];
        let mut bytes = [0; 4];
        for ((byte, unmasked), mask) in field.iter_mut().zip(&mut bytes).zip(&mask[1..]) {
            *byte ^= mask;
            *unmasked = *byte;
        }
        Ok(TruncatedPacketNumber::from_bytes(bytes, len))
    }

    /// Applies header protection to `packet` in place.
    ///
    /// `packet` holds exactly one packet, starting at its first byte, whose
    /// payload is already sealed; `pn_offset` is where the Packet Number
    /// field starts. The field length comes from the Packet Number Length
    /// bits of the unprotected first byte. The sender pads the payload so the
    /// 16-byte sample at `pn_offset + 4` exists (RFC 9001 §5.4.2).
    ///
    /// # Errors
    ///
    /// Fails when `pn_offset` is zero or `packet` is too short to contain the
    /// sample; `packet` is unchanged.
    pub fn apply(&self, packet: &mut [u8], pn_offset: usize) -> Result<(), HeaderProtectionError> {
        let mask = self.mask(packet, pn_offset)?;
        // invariant: `mask` succeeded, so the packet extends past
        // `pn_offset + 4`, which covers the first byte and the longest field.
        let len = PacketNumberLength::from_first_byte(packet[0]);
        packet[0] ^= mask[0] & first_byte_mask(packet[0]);
        for (byte, mask) in packet[pn_offset..pn_offset + len.get()]
            .iter_mut()
            .zip(&mask[1..])
        {
            *byte ^= mask;
        }
        Ok(())
    }

    fn mask(
        &self,
        packet: &[u8],
        pn_offset: usize,
    ) -> Result<[u8; HEADER_PROTECTION_MASK_LEN], HeaderProtectionError> {
        ensure!(
            pn_offset > 0,
            header_protection_error::PacketNumberOffsetZeroSnafu
        );
        let sample = pn_offset
            .checked_add(SAMPLE_OFFSET_FROM_PN)
            .and_then(|sample_offset| packet.get(sample_offset..))
            .and_then(<[u8]>::first_chunk::<HEADER_PROTECTION_SAMPLE_LEN>)
            .context(header_protection_error::SampleOutOfBoundsSnafu {
                pn_offset,
                packet_len: packet.len(),
            })?;
        Ok(self.cipher.mask(sample))
    }
}

impl<B: CryptoBackend, V: VersionCryptoLabels> HeaderProtection<B, V>
    for HeaderProtectionKey<B, V>
{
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

    fn remove(
        &self,
        packet: &mut [u8],
        pn_offset: usize,
    ) -> Result<TruncatedPacketNumber, HeaderProtectionError> {
        Self::remove(self, packet, pn_offset)
    }

    fn apply(&self, packet: &mut [u8], pn_offset: usize) -> Result<(), HeaderProtectionError> {
        Self::apply(self, packet, pn_offset)
    }
}

impl<B: CryptoBackend, V> core::fmt::Debug for HeaderProtectionKey<B, V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeaderProtectionKey")
            .finish_non_exhaustive()
    }
}

/// The protected low bits of the first byte: four for a long header, five
/// for a short header.
fn first_byte_mask(first_byte: u8) -> u8 {
    if first_byte & 0x80 != 0 { 0x0f } else { 0x1f }
}

/// The error returned by [`HeaderProtectionKey::remove`] and
/// [`HeaderProtectionKey::apply`].
#[derive(Debug, Snafu)]
#[snafu(module(header_protection_error))]
pub enum HeaderProtectionError {
    /// The Packet Number field cannot start at the first byte.
    #[snafu(display("packet number offset is zero"))]
    PacketNumberOffsetZero,
    /// The packet ends before the end of the ciphertext sample.
    #[snafu(display(
        "packet of {packet_len} bytes has no 16-byte sample at packet number offset {pn_offset} plus 4"
    ))]
    SampleOutOfBounds {
        /// The packet number offset given.
        pn_offset: usize,
        /// Length of the packet buffer.
        packet_len: usize,
    },
}
