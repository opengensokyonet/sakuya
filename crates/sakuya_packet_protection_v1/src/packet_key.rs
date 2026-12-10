//! AEAD packet protection (RFC 9001 §5.1, §5.3).

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::{AeadAlgorithm, ExpandLength};
use sakuya_wire_v1::packet_number::PacketNumber;
use snafu::{IntoError, OptionExt, ResultExt, Snafu};

use crate::backend::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadAuthenticationError, AeadInputTooLongError, AeadKey,
    AeadOpenError, CryptoBackend, UnsupportedAlgorithmError, supported_aead, supported_hash,
};
use crate::secret::expand_traffic_label;
use crate::wipe::wipe;

/// The packet protection key and IV of one traffic secret, for opening or
/// sealing packet payloads.
///
/// A key update replaces the packet key with one derived from
/// [`next_traffic_secret`](crate::secret::next_traffic_secret); the [`HeaderProtectionKey`](crate::header_protection::HeaderProtectionKey)
/// stays.
pub struct PacketKey<B: CryptoBackend> {
    key: B::Key,
    iv: [u8; AEAD_NONCE_LEN],
}

impl<B: CryptoBackend> PacketKey<B> {
    /// Derives the key (`"quic key"`, `aead.key_len()` bytes) and the IV
    /// (`"quic iv"`, 12 bytes) from `secret` (RFC 9001 §5.1).
    ///
    /// `aead` is the AEAD of the cipher suite that produced `secret`, or
    /// [`INITIAL_AEAD`](crate::initial::INITIAL_AEAD) for Initial secrets.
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
        let hash = supported_hash(backend, secret.hash())?;
        let supported_aead = supported_aead(backend, aead)?;
        // invariant: AEAD key length (16 or 32) and nonce length (12) fit in `ExpandLength`.
        let key_len = ExpandLength::new(aead.key_len() as u8)
            .expect("AEAD key length is within ExpandLength bounds");
        let iv_len = ExpandLength::new(AEAD_NONCE_LEN as u8)
            .expect("AEAD nonce length is within ExpandLength bounds");
        let key = expand_traffic_label(backend, hash, secret, b"quic key", key_len);
        let iv_secret = expand_traffic_label(backend, hash, secret, b"quic iv", iv_len);
        // invariant: `key` is `aead.key_len()` bytes, the only length a
        // backend accepts and the only one it may refuse.
        let aead_key = backend
            .aead_key(supported_aead, key.as_bytes())
            .expect("a key of the AEAD's own length is accepted");
        let mut iv = [0; AEAD_NONCE_LEN];
        iv.copy_from_slice(iv_secret.as_bytes());
        Ok(Self { key: aead_key, iv })
    }

    /// Decrypts the payload of `packet` in place and returns the plaintext,
    /// which is `packet[header_len..packet.len() - 16]`.
    ///
    /// `packet` holds exactly one packet, starting at its first byte, with
    /// header protection already removed; `packet[..header_len]` is the
    /// complete header up to and including the packet number field and is
    /// authenticated as associated data. `packet_number` is the full packet
    /// number recovered from that field. The tag is the last 16 bytes.
    ///
    /// # Errors
    ///
    /// - [`OpenPacketError::PacketTooShort`] when `packet` cannot hold the
    ///   header and the tag; `packet` is unchanged.
    /// - [`OpenPacketError::PayloadTooLong`] when the payload exceeds what
    ///   the AEAD can protect under one nonce, far beyond any QUIC packet;
    ///   `packet` is unchanged.
    /// - [`OpenPacketError::Authentication`] when the tag does not match. The
    ///   payload region `packet[header_len..]` may have been overwritten by the
    ///   backend. To try another key, the caller rebuilds the payload — and the
    ///   header bytes that header protection removal rewrote — from the
    ///   read-only received datagram; this crate keeps no copy.
    pub fn open<'p>(
        &self,
        packet_number: PacketNumber,
        packet: &'p mut [u8],
        header_len: usize,
    ) -> Result<&'p mut [u8], OpenPacketError> {
        let Regions {
            header,
            payload,
            tag,
        } = split_packet(packet, header_len)?;
        match self
            .key
            .open_in_place(&self.nonce(packet_number), header, payload, tag)
        {
            Ok(()) => Ok(payload),
            Err(AeadOpenError::InputTooLong { source }) => {
                Err(open_packet_error::PayloadTooLongSnafu.into_error(source))
            }
            Err(AeadOpenError::Authentication { source }) => {
                Err(open_packet_error::AuthenticationSnafu.into_error(source))
            }
        }
    }

    /// Encrypts the payload of `packet` in place and writes the tag into its
    /// last 16 bytes.
    ///
    /// `packet` holds exactly one packet, starting at its first byte:
    /// `packet[..header_len]` is the complete unprotected header up to and
    /// including the packet number field, followed by the plaintext payload
    /// and 16 bytes reserved for the tag, whose contents are ignored.
    /// `packet_number` is the full packet number whose truncation is in the
    /// header. Apply header protection afterwards.
    ///
    /// # Errors
    ///
    /// - [`SealPacketError::PacketTooShort`] when `packet` cannot hold the
    ///   header and the tag.
    /// - [`SealPacketError::PayloadTooLong`] when the payload exceeds what
    ///   the AEAD can protect under one nonce, far beyond any QUIC packet.
    ///
    /// `packet` is unchanged in both cases.
    pub fn seal(
        &self,
        packet_number: PacketNumber,
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), SealPacketError> {
        let Regions {
            header,
            payload,
            tag,
        } = split_packet(packet, header_len)?;
        let computed_tag = self
            .key
            .seal_in_place(&self.nonce(packet_number), header, payload)
            .context(seal_packet_error::PayloadTooLongSnafu)?;
        *tag = computed_tag;
        Ok(())
    }

    /// The IV exclusive-ored with the packet number, left-padded to the IV
    /// length in network byte order.
    fn nonce(&self, packet_number: PacketNumber) -> [u8; AEAD_NONCE_LEN] {
        let mut nonce = self.iv;
        let offset = AEAD_NONCE_LEN - 8;
        for (byte, pn) in nonce[offset..]
            .iter_mut()
            .zip(packet_number.get().to_be_bytes())
        {
            *byte ^= pn;
        }
        nonce
    }
}

impl<B: CryptoBackend> Drop for PacketKey<B> {
    fn drop(&mut self) {
        wipe(&mut self.iv);
    }
}

impl<B: CryptoBackend> core::fmt::Debug for PacketKey<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PacketKey").finish_non_exhaustive()
    }
}

/// The regions of a packet buffer that payload protection works on.
struct Regions<'p> {
    header: &'p mut [u8],
    payload: &'p mut [u8],
    tag: &'p mut [u8; AEAD_TAG_LEN],
}

/// Splits `packet` into its header of `header_len` bytes, its payload and
/// its 16-byte tag.
fn split_packet(packet: &mut [u8], header_len: usize) -> Result<Regions<'_>, PacketTooShortError> {
    let packet_len = packet.len();
    packet
        .split_last_chunk_mut::<AEAD_TAG_LEN>()
        .and_then(|(rest, tag)| {
            let (header, payload) = rest.split_at_mut_checked(header_len)?;
            Some(Regions {
                header,
                payload,
                tag,
            })
        })
        .context(PacketTooShortSnafu {
            packet_len,
            header_len,
        })
}

/// A packet buffer cannot hold its header and the 16-byte AEAD tag.
#[derive(Debug, Snafu)]
#[snafu(display(
    "packet of {packet_len} bytes cannot hold a {header_len}-byte header and a 16-byte tag"
))]
pub struct PacketTooShortError {
    /// Length of the packet buffer.
    pub packet_len: usize,
    /// The header length given.
    pub header_len: usize,
}

/// The error returned by [`PacketKey::open`].
#[derive(Debug, Snafu)]
#[snafu(module(open_packet_error))]
pub enum OpenPacketError {
    /// The packet cannot hold its header and the tag.
    #[snafu(transparent)]
    PacketTooShort {
        /// The length check that failed.
        source: PacketTooShortError,
    },
    /// The payload is longer than the AEAD can protect under one nonce.
    #[snafu(display("cannot open packet payload"))]
    PayloadTooLong {
        /// The backend's refusal.
        source: AeadInputTooLongError,
    },
    /// The payload did not authenticate under this key; the payload region
    /// may have been overwritten.
    #[snafu(display("cannot open packet payload"))]
    Authentication {
        /// The backend's failure.
        source: AeadAuthenticationError,
    },
}

/// The error returned by [`PacketKey::seal`].
#[derive(Debug, Snafu)]
#[snafu(module(seal_packet_error))]
pub enum SealPacketError {
    /// The packet cannot hold its header and the tag.
    #[snafu(transparent)]
    PacketTooShort {
        /// The length check that failed.
        source: PacketTooShortError,
    },
    /// The payload is longer than the AEAD can protect under one nonce.
    #[snafu(display("cannot seal packet payload"))]
    PayloadTooLong {
        /// The backend's refusal.
        source: AeadInputTooLongError,
    },
}
