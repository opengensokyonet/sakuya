//! Protection abstractions for 1-RTT path keys and Initial key stores.
//!
//! [`OneRttProtection`] abstracts 1-RTT AEAD packet protection over a logical
//! path key `PathKey` and QUIC version `V`. [`SingleSpaceOneRtt`] implements it
//! exclusively for [`SoleLogicalPath`], preventing single-space 1-RTT keys
//! from being paired with multipath path keys at compile time.

use core::fmt;

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::AeadAlgorithm;
use sakuya_packet_protection_v1::{
    backend::{CryptoBackend, UnsupportedAlgorithmError},
    packet_key::{OpenPacketError, SealPacketError, SingleSpacePacketKey},
    version::VersionProtection,
};
use sakuya_wire_v1::{header::V1, packet_number::PacketNumber};

use super::{DirectionKeys, InitialKeys};
use crate::{
    component_event::Happened,
    share::SoleLogicalPath,
    v1::component_events::{KeysDiscarded, level::Initial},
};

/// 1-RTT AEAD packet protection parameterized by crypto backend `B`, QUIC
/// version `V`, and logical path key `PathKey`.
pub trait OneRttProtection<B: CryptoBackend, V: VersionProtection<B>, PathKey>: Sized {
    /// Derives a 1-RTT packet protection key from `secret` for `version` and
    /// `aead`.
    ///
    /// # Errors
    ///
    /// Returns [`UnsupportedAlgorithmError`] when `backend` does not support
    /// `aead` or `secret.hash()`.
    fn derive(
        version: V,
        backend: &B,
        aead: AeadAlgorithm,
        secret: &TrafficSecret,
    ) -> Result<Self, UnsupportedAlgorithmError>;

    /// The QUIC version tag associated with this key.
    fn version(&self) -> V;

    /// Decrypts the payload of `packet` for `path` in place and returns the
    /// plaintext slice.
    ///
    /// # Errors
    ///
    /// Returns [`OpenPacketError`] if `packet` is too short, exceeds the AEAD
    /// input limit, or fails authentication.
    fn open<'p>(
        &self,
        path: &PathKey,
        packet_number: PacketNumber,
        packet: &'p mut [u8],
        header_len: usize,
    ) -> Result<&'p mut [u8], OpenPacketError>;

    /// Encrypts the payload of `packet` for `path` in place and appends the
    /// authentication tag.
    ///
    /// # Errors
    ///
    /// Returns [`SealPacketError`] if `packet` is too short or exceeds the AEAD
    /// input limit.
    fn seal(
        &self,
        path: &PathKey,
        packet_number: PacketNumber,
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), SealPacketError>;
}

/// Single-space 1-RTT packet protection wrapping a version's
/// [`SingleSpacePacketKey`].
///
/// Only implements [`OneRttProtection`] for [`SoleLogicalPath`].
pub struct SingleSpaceOneRtt<B: CryptoBackend, V: VersionProtection<B> = V1>(V::PacketKey);

impl<B: CryptoBackend, V: VersionProtection<B>> SingleSpaceOneRtt<B, V> {
    /// The underlying single-space packet key.
    pub fn packet_key(&self) -> &V::PacketKey {
        &self.0
    }
}

impl<B: CryptoBackend, V: VersionProtection<B>> fmt::Debug for SingleSpaceOneRtt<B, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SingleSpaceOneRtt")
            .field("version", &self.0.version())
            .finish_non_exhaustive()
    }
}

impl<B: CryptoBackend, V: VersionProtection<B>> OneRttProtection<B, V, SoleLogicalPath>
    for SingleSpaceOneRtt<B, V>
{
    fn derive(
        version: V,
        backend: &B,
        aead: AeadAlgorithm,
        secret: &TrafficSecret,
    ) -> Result<Self, UnsupportedAlgorithmError> {
        V::PacketKey::derive(version, backend, aead, secret).map(Self)
    }

    fn version(&self) -> V {
        self.0.version()
    }

    fn open<'p>(
        &self,
        _: &SoleLogicalPath,
        packet_number: PacketNumber,
        packet: &'p mut [u8],
        header_len: usize,
    ) -> Result<&'p mut [u8], OpenPacketError> {
        self.0.open(packet_number, packet, header_len)
    }

    fn seal(
        &self,
        _: &SoleLogicalPath,
        packet_number: PacketNumber,
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), SealPacketError> {
        self.0.seal(packet_number, packet, header_len)
    }
}

/// Protocol-level specification selecting the 1-RTT packet protection key type
/// for a logical path key `PathKey`.
pub trait OneRttProtectionSpec<PathKey>: 'static {
    /// The 1-RTT protection key type for crypto backend `B` and QUIC version `V`.
    type Key<B: CryptoBackend, V: VersionProtection<B>>: OneRttProtection<B, V, PathKey>;
}

/// Baseline single-space 1-RTT protection specification for
/// [`SoleLogicalPath`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SingleSpaceOneRttSpec;

impl OneRttProtectionSpec<SoleLogicalPath> for SingleSpaceOneRttSpec {
    type Key<B: CryptoBackend, V: VersionProtection<B>> = SingleSpaceOneRtt<B, V>;
}

/// Minimal Initial key store interface shared by single-version and
/// version-negotiating connection states.
pub trait InitialKeyStore<B: CryptoBackend, V: VersionProtection<B>> {
    /// The Initial keys to send with and their version, while there are any.
    fn send_keys(&self) -> Option<(V, &DirectionKeys<B, V>)>;

    /// The Initial keys to receive packets of `version` with, while there are
    /// any.
    fn receive_keys_for(&self, version: V) -> Option<&DirectionKeys<B, V>>;

    /// Drop the sending half; keys that are already gone stay gone.
    #[must_use = "what happened is to be published in the lend"]
    fn keep_receive_only(&mut self) -> Option<Happened<KeysDiscarded<Initial>>>;

    /// Discard the Initial keys.
    #[must_use = "what happened is to be published in the lend"]
    fn discard(&mut self) -> Option<Happened<KeysDiscarded<Initial>>>;
}

impl<B: CryptoBackend, V: VersionProtection<B>> InitialKeyStore<B, V> for InitialKeys<B, V> {
    fn send_keys(&self) -> Option<(V, &DirectionKeys<B, V>)> {
        self.send().map(|keys| (keys.version(), keys))
    }

    fn receive_keys_for(&self, version: V) -> Option<&DirectionKeys<B, V>> {
        self.receive().filter(|keys| keys.version() == version)
    }

    fn keep_receive_only(&mut self) -> Option<Happened<KeysDiscarded<Initial>>> {
        Self::keep_receive_only(self)
    }

    fn discard(&mut self) -> Option<Happened<KeysDiscarded<Initial>>> {
        Self::discard(self)
    }
}

#[cfg(test)]
mod tests {
    use nitori_crypto::{AeadAlgorithm, HashAlgorithm};
    use nitori_crypto_aws_lc::AwsLcBackend;
    use sakuya_packet_protection_v1::{
        backend::AEAD_TAG_LEN, initial::INITIAL_AEAD, packet_key::OpenPacketError,
    };
    use sakuya_wire_v1::{connection_id::ConnectionId, header::V1};

    use super::*;
    use crate::v1::keys::{KeyGeneration, LevelKeys, OneRttKeys};

    fn secret(byte: u8) -> TrafficSecret {
        TrafficSecret::new(HashAlgorithm::Sha256, &[byte; 32]).unwrap()
    }

    #[test]
    fn single_space_one_rtt_round_trips_and_tracks_version() {
        let key = <SingleSpaceOneRttSpec as OneRttProtectionSpec<SoleLogicalPath>>::Key::<
            AwsLcBackend,
            V1,
        >::derive(V1, &AwsLcBackend, AeadAlgorithm::Aes128Gcm, &secret(7))
        .unwrap();
        assert_eq!(key.version(), V1);
        assert!(format!("{key:?}").contains("SingleSpaceOneRtt"));

        let pn = PacketNumber::new(11).unwrap();
        let mut packet = vec![0x40, 0x01];
        let header_len = packet.len();
        packet.extend_from_slice(b"hello world");
        packet.resize(header_len + 11 + AEAD_TAG_LEN, 0);

        key.seal(&SoleLogicalPath, pn, &mut packet, header_len)
            .unwrap();
        let opened = key
            .open(&SoleLogicalPath, pn, &mut packet, header_len)
            .unwrap();
        assert_eq!(opened, b"hello world");

        let last = packet.len() - 1;
        packet[last] ^= 1;
        assert!(matches!(
            key.open(&SoleLogicalPath, pn, &mut packet, header_len),
            Err(OpenPacketError::Authentication { .. })
        ));
    }

    #[test]
    fn generic_key_generations_and_one_rtt_keys_work_via_one_rtt_protection() {
        let gen0 =
            KeyGeneration::<AwsLcBackend, V1, SingleSpaceOneRtt<AwsLcBackend, V1>>::first_for(
                V1,
                &AwsLcBackend,
                AeadAlgorithm::Aes128Gcm,
                secret(1),
            );
        let gen1 = gen0.next_for::<SoleLogicalPath>(&AwsLcBackend);
        assert_eq!(gen1.generation(), 1);

        let mut one_rtt =
            OneRttKeys::<AwsLcBackend, u64, V1, SingleSpaceOneRtt<AwsLcBackend, V1>>::NotYet;
        drop(one_rtt.install_send_for::<SoleLogicalPath>(
            V1,
            AwsLcBackend,
            AeadAlgorithm::Aes128Gcm,
            secret(2),
        ));
        drop(one_rtt.install_receive_for::<SoleLogicalPath>(secret(3)));
        assert!(one_rtt.send().is_some() && one_rtt.receive().is_some());
        assert!(one_rtt.promote_next_for::<SoleLogicalPath>().is_some());
    }

    #[test]
    fn initial_key_store_exposes_versioned_send_receive_and_lifecycle() {
        let cid = ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]).unwrap();
        let secrets = V1.initial_secrets(&AwsLcBackend, &cid).unwrap();
        let mut store = InitialKeys::Live(Box::new(LevelKeys {
            send: DirectionKeys::derive_for(V1, &AwsLcBackend, INITIAL_AEAD, &secrets.client),
            receive: DirectionKeys::derive_for(V1, &AwsLcBackend, INITIAL_AEAD, &secrets.server),
        }));

        let (send_ver, send_keys) = InitialKeyStore::send_keys(&store).unwrap();
        assert_eq!(send_ver, V1);
        assert_eq!(send_keys.version(), V1);
        assert!(InitialKeyStore::receive_keys_for(&store, V1).is_some());

        assert!(InitialKeyStore::keep_receive_only(&mut store).is_some());
        assert!(InitialKeyStore::send_keys(&store).is_none());
        assert!(InitialKeyStore::receive_keys_for(&store, V1).is_some());

        assert!(InitialKeyStore::discard(&mut store).is_some());
        assert!(InitialKeyStore::receive_keys_for(&store, V1).is_none());
        assert!(InitialKeyStore::discard(&mut store).is_none());
    }
}
