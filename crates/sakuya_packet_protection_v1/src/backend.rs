//! The cryptographic operations packet protection is built from.
//!
//! [`CryptoBackend`] brings together [`nitori_crypto::Hkdf`],
//! [`nitori_crypto::Aead`] and [`nitori_crypto::HeaderProtection`]. Everything
//! else in this crate — Initial secrets, key derivation, key updates, header
//! protection, payload protection and the Retry integrity tag — uses
//! cryptography only through it.

use nitori_crypto::{ExpandLength, Secret, Supported};
use snafu::{OptionExt, Snafu};

pub use nitori_crypto::{
    Aead, AeadAlgorithm, AeadAuthenticationError, AeadInputTooLongError, AeadKey, AeadOpenError,
    HEADER_PROTECTION_MASK_LEN, HEADER_PROTECTION_SAMPLE_LEN, Hash, HashAlgorithm,
    HeaderProtection, HeaderProtectionCipher, Hkdf,
};

/// Length in bytes of the authentication tag of every supported AEAD.
pub const AEAD_TAG_LEN: usize = AeadAlgorithm::TAG_LEN;

/// Length in bytes of the nonce of every supported AEAD.
pub const AEAD_NONCE_LEN: usize = AeadAlgorithm::NONCE_LEN;

/// The prefix HKDF-Expand-Label puts before every label (RFC 8446 §7.1).
const EXPAND_LABEL_PREFIX: &[u8] = b"tls13 ";

/// Maximum byte length of an unprefixed RFC 8446 §7.1 `HkdfLabel` label
/// (`255 - b"tls13 ".len() = 249`).
pub const MAX_HKDF_LABEL_LEN: usize = u8::MAX as usize - EXPAND_LABEL_PREFIX.len();

/// An HKDF-Expand-Label label exceeds [`MAX_HKDF_LABEL_LEN`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("HKDF label of {label_len} bytes exceeds maximum of {MAX_HKDF_LABEL_LEN} bytes"))]
pub struct HkdfLabelTooLongError {
    label_len: usize,
}

impl HkdfLabelTooLongError {
    /// Length in bytes of the rejected label.
    pub const fn label_len(self) -> usize {
        self.label_len
    }
}

/// A provider of the cryptographic operations packet protection needs.
pub trait CryptoBackend:
    nitori_crypto::Hkdf + nitori_crypto::Aead + nitori_crypto::HeaderProtection
{
}

impl<B: nitori_crypto::Hkdf + nitori_crypto::Aead + nitori_crypto::HeaderProtection + ?Sized>
    CryptoBackend for B
{
}

/// The cryptographic backend does not support an algorithm required by packet
/// protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(visibility(pub(crate)), module(unsupported_algorithm_error))]
pub enum UnsupportedAlgorithmError {
    /// The backend does not support the hash algorithm.
    #[snafu(display("cryptographic backend does not support hash algorithm {algorithm:?}"))]
    Hash {
        /// The unsupported hash algorithm.
        algorithm: HashAlgorithm,
    },
    /// The backend does not support the AEAD algorithm.
    #[snafu(display("cryptographic backend does not support AEAD algorithm {algorithm:?}"))]
    Aead {
        /// The unsupported AEAD algorithm.
        algorithm: AeadAlgorithm,
    },
}

/// Queries `backend` for support of `algorithm`.
///
/// # Errors
///
/// Returns [`UnsupportedAlgorithmError::Hash`] when `backend` does not support
/// `algorithm`.
pub fn supported_hash<B: CryptoBackend + ?Sized>(
    backend: &B,
    algorithm: HashAlgorithm,
) -> Result<Supported<B, HashAlgorithm>, UnsupportedAlgorithmError> {
    backend
        .hash_algorithm(algorithm)
        .context(unsupported_algorithm_error::HashSnafu { algorithm })
}

/// Queries `backend` for support of `algorithm`.
///
/// # Errors
///
/// Returns [`UnsupportedAlgorithmError::Aead`] when `backend` does not support
/// `algorithm`.
pub fn supported_aead<B: CryptoBackend + ?Sized>(
    backend: &B,
    algorithm: AeadAlgorithm,
) -> Result<Supported<B, AeadAlgorithm>, UnsupportedAlgorithmError> {
    backend
        .aead_algorithm(algorithm)
        .context(unsupported_algorithm_error::AeadSnafu { algorithm })
}

/// Expands `prk` with RFC 8446 §7.1 `HkdfLabel` (`label` prefixed with
/// `"tls13 "`, empty context) to `len` bytes.
///
/// # Errors
///
/// Returns [`HkdfLabelTooLongError`] if `label` exceeds
/// [`MAX_HKDF_LABEL_LEN`] bytes.
pub(crate) fn hkdf_expand_label<B: CryptoBackend + ?Sized>(
    backend: &B,
    hash: Supported<B, HashAlgorithm>,
    prk: &Secret,
    label: &[u8],
    len: ExpandLength,
) -> Result<Secret, HkdfLabelTooLongError> {
    let label_len =
        u8::try_from(EXPAND_LABEL_PREFIX.len().saturating_add(label.len())).map_err(|_| {
            HkdfLabelTooLongError {
                label_len: label.len(),
            }
        })?;
    let length = u16::from(len.get()).to_be_bytes();
    Ok(backend.expand(
        hash,
        prk,
        &[&length, &[label_len], EXPAND_LABEL_PREFIX, label, &[0]],
        len,
    ))
}
