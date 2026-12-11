//! The key update derivation, and the derivations from a traffic secret.
//!
//! The handshake hands over its traffic secrets as
//! [`kasen_handshake::schedule::TrafficSecret`]; Initial secrets come from
//! [`InitialSecrets`](crate::initial::InitialSecrets). Packet protection keys
//! are derived from a traffic secret with
//! [`PacketKey::derive`](crate::packet_key::PacketKey::derive) and
//! [`HeaderProtectionKey::derive`](crate::header_protection::HeaderProtectionKey::derive).

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::{ExpandLength, HashAlgorithm, Secret, Supported};

use crate::backend::{
    CryptoBackend, HkdfLabelTooLongError, UnsupportedAlgorithmError, hkdf_expand_label,
    supported_hash,
};
use crate::version::VersionCryptoLabels;
use sakuya_wire_v1::header::V1;

/// Derives the traffic secret of the next key phase from `secret` with the
/// `"quic ku"` label (RFC 9001 §6.1).
///
/// The header protection key does not change in a key update; only the
/// packet protection key is derived again, from the returned secret.
///
/// # Errors
///
/// - [`UnsupportedAlgorithmError::Hash`] when `backend` does not support
///   `secret.hash()`.
pub fn next_traffic_secret<B: CryptoBackend>(
    backend: &B,
    secret: &TrafficSecret,
) -> Result<TrafficSecret, UnsupportedAlgorithmError> {
    next_traffic_secret_for(V1, backend, secret)
}

/// Derives the traffic secret of the next key phase from `secret` for `version`,
/// using [`VersionCryptoLabels::ku_label`].
///
/// # Errors
///
/// - [`UnsupportedAlgorithmError::Hash`] when `backend` does not support
///   `secret.hash()`.
pub fn next_traffic_secret_for<B: CryptoBackend, V: VersionCryptoLabels>(
    version: V,
    backend: &B,
    secret: &TrafficSecret,
) -> Result<TrafficSecret, UnsupportedAlgorithmError> {
    let hash = supported_hash(backend, secret.hash())?;
    let next = expand_traffic_label(
        backend,
        hash,
        secret,
        version.ku_label(),
        ExpandLength::hash_len(secret.hash()),
    )
    .expect("RFC QUIC HKDF label is at most 249 bytes");
    // invariant: `ExpandLength::hash_len(secret.hash())` matches
    // `secret.hash().output_len()`.
    Ok(TrafficSecret::new(secret.hash(), next.as_bytes())
        .expect("expanded secret length matches traffic secret hash output"))
}

/// Expands `secret` with `label` to `len` bytes using HKDF-Expand-Label
/// (empty context), returning an automatically zeroized [`Secret`].
///
/// # Errors
///
/// - [`HkdfLabelTooLongError`] when `label` exceeds
///   [`MAX_HKDF_LABEL_LEN`](crate::backend::MAX_HKDF_LABEL_LEN) bytes.
pub fn expand_traffic_label<B: CryptoBackend>(
    backend: &B,
    hash: Supported<B, HashAlgorithm>,
    secret: &TrafficSecret,
    label: &[u8],
    len: ExpandLength,
) -> Result<Secret, HkdfLabelTooLongError> {
    // invariant: `TrafficSecret` is 32 or 48 bytes, within `Secret::CAPACITY`.
    let prk = Secret::new(secret.as_bytes()).expect("traffic secret fits in Secret::CAPACITY");
    hkdf_expand_label(backend, hash, &prk, label, len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MAX_HKDF_LABEL_LEN;
    use nitori_crypto::Hash as _;
    use nitori_crypto_aws_lc::AwsLcBackend;

    #[test]
    fn expand_traffic_label_accepts_max_len_and_rejects_oversized_label() {
        let backend = AwsLcBackend;
        let hash = backend.hash_algorithm(HashAlgorithm::Sha256).unwrap();
        let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0x42; 32]).unwrap();
        let len = ExpandLength::new(16).unwrap();

        let max_label = vec![b'a'; MAX_HKDF_LABEL_LEN];
        assert!(expand_traffic_label(&backend, hash, &secret, &max_label, len).is_ok());

        let too_long = vec![b'a'; MAX_HKDF_LABEL_LEN + 1];
        let err = expand_traffic_label(&backend, hash, &secret, &too_long, len).unwrap_err();
        assert_eq!(err.label_len(), MAX_HKDF_LABEL_LEN + 1);
    }
}
