//! Initial secrets (RFC 9001 §5.2).

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::{AeadAlgorithm, ExpandLength, HashAlgorithm, Secret, Supported};
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::header::V1;

use crate::backend::{CryptoBackend, UnsupportedAlgorithmError, hkdf_expand_label, supported_hash};
use crate::version::VersionCryptoLabels;

/// The QUIC version 1 salt from which Initial secrets are extracted.
pub const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// The AEAD that protects Initial packets, `AEAD_AES_128_GCM`.
pub const INITIAL_AEAD: AeadAlgorithm = AeadAlgorithm::Aes128Gcm;

/// The hash of the Initial secrets' HKDF, SHA-256.
const INITIAL_HASH: HashAlgorithm = HashAlgorithm::Sha256;

/// The two Initial secrets of a connection, one per sending direction.
///
/// They are derived from public material: authenticating an Initial packet
/// with them proves neither the peer's identity nor that its address can
/// receive.
#[derive(Debug)]
pub struct InitialSecrets {
    /// The secret protecting packets the client sends (`"client in"`).
    pub client: TrafficSecret,
    /// The secret protecting packets the server sends (`"server in"`).
    pub server: TrafficSecret,
}

impl InitialSecrets {
    /// Derives both Initial secrets from `client_dcid`, the Destination
    /// Connection ID field of the client's first Initial packet, or of the
    /// first Initial it sends after a Retry.
    ///
    /// Whether the connection ID has the length that the client's first
    /// Initial requires is for the caller to check. Both secrets use HKDF with
    /// SHA-256, and keys derived from them use [`INITIAL_AEAD`].
    ///
    /// # Errors
    ///
    /// - [`UnsupportedAlgorithmError::Hash`] when `backend` does not support
    ///   SHA-256.
    pub fn derive<B: CryptoBackend>(
        backend: &B,
        client_dcid: &ConnectionId,
    ) -> Result<Self, UnsupportedAlgorithmError> {
        Self::derive_for(V1, backend, client_dcid)
    }

    /// Derives both Initial secrets from `client_dcid` for `version`, using
    /// [`VersionCryptoLabels::initial_salt`].
    ///
    /// # Errors
    ///
    /// - [`UnsupportedAlgorithmError::Hash`] when `backend` does not support
    ///   SHA-256.
    pub fn derive_for<B: CryptoBackend, V: VersionCryptoLabels>(
        version: V,
        backend: &B,
        client_dcid: &ConnectionId,
    ) -> Result<Self, UnsupportedAlgorithmError> {
        let hash = supported_hash(backend, INITIAL_HASH)?;
        let initial_secret = backend.extract(hash, version.initial_salt(), client_dcid.as_bytes());
        let client = expand(backend, hash, &initial_secret, b"client in");
        let server = expand(backend, hash, &initial_secret, b"server in");
        Ok(Self { client, server })
    }
}

fn expand<B: CryptoBackend>(
    backend: &B,
    hash: Supported<B, HashAlgorithm>,
    initial_secret: &Secret,
    label: &[u8],
) -> TrafficSecret {
    let expanded = hkdf_expand_label(
        backend,
        hash,
        initial_secret,
        label,
        ExpandLength::hash_len(INITIAL_HASH),
    )
    .expect("RFC QUIC Initial HKDF label is at most 249 bytes");
    // invariant: `ExpandLength::hash_len(INITIAL_HASH)` matches
    // `INITIAL_HASH.output_len()`.
    TrafficSecret::new(INITIAL_HASH, expanded.as_bytes())
        .expect("expanded secret length matches Initial hash output")
}
