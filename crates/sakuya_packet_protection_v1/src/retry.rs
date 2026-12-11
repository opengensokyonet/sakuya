//! The Retry integrity tag (RFC 9001 §5.8).

use nitori_crypto::AeadAlgorithm;
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::header::V1;
use snafu::{IntoError, OptionExt, ResultExt, Snafu};

use crate::backend::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadAuthenticationError, AeadKey, AeadOpenError, CryptoBackend,
    UnsupportedAlgorithmError, supported_aead,
};
use crate::version::VersionCryptoLabels;

/// The QUIC version 1 key of the Retry integrity tag.
pub(crate) const RETRY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];

/// The QUIC version 1 nonce of the Retry integrity tag.
pub(crate) const RETRY_NONCE: [u8; AEAD_NONCE_LEN] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// Computes the Retry Integrity Tag of a QUIC version 1 Retry packet.
///
/// `odcid` is the Destination Connection ID of the client Initial the Retry
/// responds to. `retry_without_tag` is the Retry packet as sent, from its
/// first byte up to, not including, the tag. The tag is the AES-128-GCM tag
/// over the Retry pseudo-packet: the ODCID length byte, the ODCID and
/// `retry_without_tag`, with an empty plaintext.
///
/// # Errors
///
/// - [`UnsupportedAlgorithmError::Aead`] when `backend` does not support
///   AES-128-GCM.
pub fn compute_retry_integrity_tag<B: CryptoBackend>(
    backend: &B,
    odcid: &ConnectionId,
    retry_without_tag: &[u8],
) -> Result<[u8; AEAD_TAG_LEN], UnsupportedAlgorithmError> {
    compute_retry_integrity_tag_for(V1, backend, odcid, retry_without_tag)
}

/// Computes the Retry Integrity Tag of a Retry packet for `version`.
///
/// # Errors
///
/// - [`UnsupportedAlgorithmError::Aead`] when `backend` does not support
///   AES-128-GCM.
pub fn compute_retry_integrity_tag_for<B: CryptoBackend, V: VersionCryptoLabels>(
    version: V,
    backend: &B,
    odcid: &ConnectionId,
    retry_without_tag: &[u8],
) -> Result<[u8; AEAD_TAG_LEN], UnsupportedAlgorithmError> {
    let key = retry_key(version, backend)?;
    // invariant: the plaintext is empty, within the limit of every AEAD.
    let tag = key
        .seal_in_place(
            version.retry_nonce(),
            &pseudo_packet(odcid, retry_without_tag),
            &mut [],
        )
        .expect("an empty plaintext is within the AEAD limit");
    Ok(tag)
}

/// Checks the Retry Integrity Tag at the end of a QUIC version 1 Retry
/// packet.
///
/// `odcid` is the Destination Connection ID the client sent in its Initial;
/// `retry_packet` is the whole Retry packet including its 16-byte tag. The
/// tag comparison runs inside the backend's AEAD.
///
/// # Errors
///
/// - [`VerifyRetryIntegrityError::UnsupportedAlgorithm`] when `backend` does
///   not support AES-128-GCM.
/// - [`VerifyRetryIntegrityError::PacketTooShort`] when `retry_packet` is
///   shorter than the tag.
/// - [`VerifyRetryIntegrityError::Authentication`] when the tag does not
///   match; the client discards such a Retry.
pub fn verify_retry_integrity_tag<B: CryptoBackend>(
    backend: &B,
    odcid: &ConnectionId,
    retry_packet: &[u8],
) -> Result<(), VerifyRetryIntegrityError> {
    verify_retry_integrity_tag_for(V1, backend, odcid, retry_packet)
}

/// Checks the Retry Integrity Tag at the end of a Retry packet for `version`.
///
/// # Errors
///
/// - [`VerifyRetryIntegrityError::UnsupportedAlgorithm`] when `backend` does
///   not support AES-128-GCM.
/// - [`VerifyRetryIntegrityError::PacketTooShort`] when `retry_packet` is
///   shorter than the tag.
/// - [`VerifyRetryIntegrityError::Authentication`] when the tag does not
///   match; the client discards such a Retry.
pub fn verify_retry_integrity_tag_for<B: CryptoBackend, V: VersionCryptoLabels>(
    version: V,
    backend: &B,
    odcid: &ConnectionId,
    retry_packet: &[u8],
) -> Result<(), VerifyRetryIntegrityError> {
    let key = retry_key(version, backend)
        .context(verify_retry_integrity_error::UnsupportedAlgorithmSnafu)?;
    let (retry_without_tag, tag) = retry_packet
        .split_last_chunk::<AEAD_TAG_LEN>()
        .context(RetryPacketTooShortSnafu {
            packet_len: retry_packet.len(),
        })
        .context(verify_retry_integrity_error::PacketTooShortSnafu)?;
    match key.open_in_place(
        version.retry_nonce(),
        &pseudo_packet(odcid, retry_without_tag),
        &mut [],
        tag,
    ) {
        Ok(()) => Ok(()),
        Err(AeadOpenError::Authentication { source }) => {
            Err(verify_retry_integrity_error::AuthenticationSnafu.into_error(source))
        }
        // invariant: the ciphertext is empty, within the limit of every
        // AEAD; a backend that refuses it as too long breaks the `AeadKey`
        // contract.
        Err(AeadOpenError::InputTooLong { source }) => {
            unreachable!("an empty ciphertext is within the AEAD limit: {source}")
        }
    }
}

fn retry_key<B: CryptoBackend, V: VersionCryptoLabels>(
    version: V,
    backend: &B,
) -> Result<B::Key, UnsupportedAlgorithmError> {
    let aead = supported_aead(backend, AeadAlgorithm::Aes128Gcm)?;
    // invariant: `retry_key()` is the 16 bytes AES-128-GCM takes, the only
    // length a backend accepts and the only one it may refuse.
    Ok(backend
        .aead_key(aead, version.retry_key())
        .expect("the 16-byte Retry key is accepted"))
}

fn pseudo_packet(odcid: &ConnectionId, retry_without_tag: &[u8]) -> Vec<u8> {
    let mut pseudo_packet = Vec::with_capacity(1 + odcid.len() + retry_without_tag.len());
    pseudo_packet.push(u8::from(odcid.length()));
    pseudo_packet.extend_from_slice(odcid.as_bytes());
    pseudo_packet.extend_from_slice(retry_without_tag);
    pseudo_packet
}

/// The error returned by [`verify_retry_integrity_tag`].
#[derive(Debug, Snafu)]
#[snafu(module(verify_retry_integrity_error))]
pub enum VerifyRetryIntegrityError {
    /// The backend does not support AES-128-GCM.
    #[snafu(display("cannot verify the retry integrity tag"))]
    UnsupportedAlgorithm {
        /// The unsupported algorithm.
        source: UnsupportedAlgorithmError,
    },
    /// The packet is shorter than the tag.
    #[snafu(display("cannot verify the retry integrity tag"))]
    PacketTooShort {
        /// The length check that failed.
        source: RetryPacketTooShortError,
    },
    /// The tag does not match.
    #[snafu(display("retry integrity tag does not match"))]
    Authentication {
        /// The backend's failure.
        source: AeadAuthenticationError,
    },
}

/// A Retry packet is shorter than its 16-byte integrity tag.
///
/// Only [`verify_retry_integrity_tag`] constructs it, for a packet shorter
/// than the tag.
#[derive(Debug, Snafu)]
#[snafu(display("retry packet of {packet_len} bytes is shorter than its 16-byte tag"))]
pub struct RetryPacketTooShortError {
    packet_len: usize,
}

impl RetryPacketTooShortError {
    /// Length of the packet given, below 16.
    pub const fn packet_len(&self) -> usize {
        self.packet_len
    }
}
