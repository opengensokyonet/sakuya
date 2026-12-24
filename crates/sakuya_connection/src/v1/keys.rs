//! The packet protection keys of each encryption level.
//!
//! Each level is one component with a state of its own: a level comes,
//! loses its sending half when the connection closes, and is discarded, by
//! the rules RFC 9001 §4.9 gives for that level alone. Which levels exist at
//! a moment is the states of these components; there is no phase value.
//! The states do not exclude every combination that the rules never reach,
//! such as Initial discarded while Handshake has not come: the conditions of
//! the transitions do (Initial is discarded when a Handshake packet is
//! processed or sent, and its keys are there by then).
//!
//! The 1-RTT level moves through generations with the key updates (RFC 9001
//! §6): [`KeyGeneration`] is one generation of one direction. The counts
//! that change with every packet are not here but in
//! [`AeadUsage`](super::aead_usage::AeadUsage) and
//! [`KeyPhaseNumbers`](super::key_phase::KeyPhaseNumbers). The methods
//! that change a level return what happened, a key event of
//! [`component_events`](super::component_events), which the caller
//! publishes.

pub(super) mod closing_driver;
pub(super) mod driver;
#[doc(hidden)]
pub use driver::discard_initial_fields;
pub(in crate::v1) mod early_driver;
pub(super) use early_driver::begin_key_retirement;

#[doc(hidden)]
pub use early_driver::RetireEarlyKeys;
pub(super) mod timer;
#[doc(hidden)]
pub use timer::{DiscardedPreviousKey, PreviousKeyDiscarded};

mod protection;
pub use protection::{
    InitialKeySlot, InitialKeyStore, OneRttProtection, OneRttProtectionSpec, SingleSpaceOneRtt,
    SingleSpaceOneRttSpec,
};

use core::fmt;

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::AeadAlgorithm;
use sakuya_packet_protection_v1::{
    backend::CryptoBackend, header_protection::HeaderProtection, initial::INITIAL_AEAD,
    packet_key::SingleSpacePacketKey, version::VersionProtection,
};
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::header::{KeyPhase, V1};
use sakuya_wire_v1::role::Role;

use super::{
    component_events::{
        KeyPhaseChanged, KeysDiscarded, KeysInstalled, KeysRetiring,
        level::{Handshake, Initial, OneRtt, ZeroRtt},
    },
    state_choices::{StateChoices, StateSide},
};
use crate::{component_event::Happened, share::SoleLogicalPath};

/// Derive the keys for the first Initial space of a new connection for `version`.
pub fn initial_keys_for<T: StateChoices, V: VersionProtection<T::Crypto>>(
    version: V,
    crypto: &T::Crypto,
    dcid: &ConnectionId,
) -> InitialKeys<T::Crypto, V> {
    InitialKeys::Live(initial_level_keys::<T, V>(version, crypto, dcid))
}

/// A first flight always has both directions until it joins the connection.
pub(super) fn initial_level_keys<T: StateChoices, V: VersionProtection<T::Crypto>>(
    version: V,
    crypto: &T::Crypto,
    dcid: &ConnectionId,
) -> Box<LevelKeys<T::Crypto, V>> {
    // invariant: the Initial cipher suite (SHA-256 and AES-128-GCM) is required by QUIC v1.
    let secrets = version
        .initial_secrets(crypto, dcid)
        .expect("QUIC Initial cipher suite is supported by the crypto backend");
    let (send, receive) = T::Side::split_initial_secrets(secrets);
    Box::new(LevelKeys {
        send: DirectionKeys::derive_for(version, crypto, INITIAL_AEAD, &send),
        receive: DirectionKeys::derive_for(version, crypto, INITIAL_AEAD, &receive),
    })
}

/// Derive the keys for the first Initial space of a new connection.
pub(super) fn initial_keys<T: StateChoices>(
    crypto: &T::Crypto,
    dcid: &ConnectionId,
) -> InitialKeys<T::Crypto> {
    initial_keys_for::<T, V1>(V1, crypto, dcid)
}

/// The open connection’s backend for Retry, traffic key installation and path challenges.
/// The 1-RTT keys retain their own backend for later generations.
#[derive(Debug, Clone)]
pub struct PacketProtectionBackend<B>(pub(crate) B);

impl<B> PacketProtectionBackend<B> {
    /// Borrows the underlying packet protection backend.
    #[cfg(any(test, feature = "test-util"))]
    pub fn backend(&self) -> &B {
        &self.0
    }
}

/// The keys that protect the packets of one direction at one encryption
/// level: the packet key and the header protection key, derived from one
/// traffic secret, and the AEAD they are for.
pub struct DirectionKeys<B: CryptoBackend, V: VersionProtection<B> = V1> {
    /// Encrypts or decrypts the payload.
    pub(crate) packet: V::PacketKey,
    /// Applies or removes header protection.
    pub(crate) header: V::HeaderKey,
    aead: AeadAlgorithm,
}

impl<B: CryptoBackend> DirectionKeys<B, V1> {
    /// Derives both keys from `secret` (RFC 9001 §5.1), for the AEAD of the
    /// cipher suite that produced it.
    ///
    /// # Panics
    ///
    /// Panics if `backend` does not support `aead` or `secret.hash()`.
    pub fn derive(backend: &B, aead: AeadAlgorithm, secret: &TrafficSecret) -> Self {
        Self::derive_for(V1, backend, aead, secret)
    }
}

impl<B: CryptoBackend, V: VersionProtection<B>> DirectionKeys<B, V> {
    /// Derives both keys from `secret` for `version`, for the AEAD of the
    /// cipher suite that produced it.
    ///
    /// # Panics
    ///
    /// Panics if `backend` does not support `aead` or `secret.hash()`.
    pub fn derive_for(
        version: V,
        backend: &B,
        aead: AeadAlgorithm,
        secret: &TrafficSecret,
    ) -> Self {
        // invariant: `aead` and `secret.hash()` come from the negotiated cipher suite
        // or QUIC Initial parameters, which the crypto backend supports.
        Self {
            packet: V::PacketKey::derive(version, backend, aead, secret)
                .expect("cipher suite algorithms are supported by the crypto backend"),
            header: V::HeaderKey::derive(version, backend, aead, secret)
                .expect("cipher suite algorithms are supported by the crypto backend"),
            aead,
        }
    }

    /// The QUIC version tag these keys were derived for.
    pub fn version(&self) -> V {
        self.packet.version()
    }

    /// The AEAD the keys are for, whose limits their use counts toward
    /// (RFC 9001 §6.6).
    pub fn aead(&self) -> AeadAlgorithm {
        self.aead
    }

    test_util_pub! {
        /// The packet protection key.
        #[cfg_attr(
            all(not(test), not(feature = "test-util")),
            expect(dead_code, reason = "only read by unit tests and test-util callers")
        )]
        pub fn packet(&self) -> &V::PacketKey {
            &self.packet
        }
    }

    test_util_pub! {
        /// The header protection key.
        #[cfg_attr(
            all(not(test), not(feature = "test-util")),
            expect(dead_code, reason = "only read by unit tests and test-util callers")
        )]
        pub fn header(&self) -> &V::HeaderKey {
            &self.header
        }
    }
}

impl<B: CryptoBackend, V: VersionProtection<B>> fmt::Debug for DirectionKeys<B, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectionKeys").finish_non_exhaustive()
    }
}

/// The keys of both directions at one encryption level.
pub struct LevelKeys<B: CryptoBackend, V: VersionProtection<B> = V1> {
    /// Protects the packets this side sends.
    pub send: DirectionKeys<B, V>,
    /// Removes the protection of the packets this side receives.
    pub receive: DirectionKeys<B, V>,
}

impl<B: CryptoBackend, V: VersionProtection<B>> fmt::Debug for LevelKeys<B, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LevelKeys").finish_non_exhaustive()
    }
}

macro_rules! state_debug {
    ($ty:ident<$($p:ident),*> { $($variant:ident $(($($field:tt),*))?),* $(,)? }) => {
        impl<$($p),*> fmt::Debug for $ty<$($p),*>
        where
            B: CryptoBackend,
            V: VersionProtection<B>,
        {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    $(Self::$variant $(($($field),*))? => stringify!($variant),)*
                })
            }
        }
    };
}

/// The keys of the Initial level.
///
/// They exist from the start: they are derived from the version and the
/// Destination Connection ID of the client's first Initial packet. The
/// keys are boxed, so that the connection node does not keep their room
/// once they are gone.
pub enum InitialKeys<B: CryptoBackend, V: VersionProtection<B> = V1> {
    /// Both directions.
    Live(Box<LevelKeys<B, V>>),
    /// The connection is closing: only packets from the peer are read, to
    /// see whether it closes too.
    ReceiveOnly(Box<DirectionKeys<B, V>>),
    /// Gone: a server has processed a Handshake packet, a client has sent
    /// one (RFC 9001 §4.9.1), or the connection is draining.
    Discarded,
}
state_debug!(InitialKeys<B, V> { Live(_), ReceiveOnly(_), Discarded });

mod initial_keys_number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct InitialKeys;
}

impl<B: CryptoBackend, V: VersionProtection<B>> nitori_driver::id::Numbered for InitialKeys<B, V> {
    type Number = <initial_keys_number::InitialKeys as nitori_driver::id::Numbered>::Number;
}

impl<B: CryptoBackend, V: VersionProtection<B>> InitialKeys<B, V> {
    /// Derive both directions of Initial keys for `version`, `dcid`, and `role`
    /// (RFC 9001 §5.2).
    pub fn new_for(version: V, backend: &B, dcid: &ConnectionId, role: Role) -> Self {
        // invariant: the Initial cipher suite (SHA-256 and AES-128-GCM) is required by QUIC.
        let secrets = version
            .initial_secrets(backend, dcid)
            .expect("QUIC Initial cipher suite is supported by the crypto backend");
        let (send, receive) = match role {
            Role::Client => (secrets.client, secrets.server),
            Role::Server => (secrets.server, secrets.client),
        };
        Self::Live(Box::new(LevelKeys {
            send: DirectionKeys::derive_for(version, backend, INITIAL_AEAD, &send),
            receive: DirectionKeys::derive_for(version, backend, INITIAL_AEAD, &receive),
        }))
    }

    test_util_pub! {
        /// The keys to send with, while there are any.
        pub fn send(&self) -> Option<&DirectionKeys<B, V>> {
            match self {
                Self::Live(keys) => Some(&keys.send),
                Self::ReceiveOnly(_) | Self::Discarded => None,
            }
        }
    }

    test_util_pub! {
        /// The keys to receive with, while there are any.
        pub fn receive(&self) -> Option<&DirectionKeys<B, V>> {
            match self {
                Self::Live(keys) => Some(&keys.receive),
                Self::ReceiveOnly(keys) => Some(keys),
                Self::Discarded => None,
            }
        }
    }

    /// Whether both sending and receiving keys are live.
    pub fn is_live(&self) -> bool {
        matches!(self, Self::Live(_))
    }

    /// Whether the level's keys have been discarded.
    pub fn is_discarded(&self) -> bool {
        matches!(self, Self::Discarded)
    }

    /// Replace both directions, as a client does with keys derived from
    /// the Source Connection ID of a Retry (RFC 9000 §17.2.5.2).
    ///
    /// The level must still be live.
    pub fn replace(&mut self, keys: LevelKeys<B, V>) -> Happened<KeysInstalled<Initial>> {
        debug_assert!(
            matches!(self, Self::Live(_)),
            "replacing Initial keys that are {self:?}"
        );
        *self = Self::Live(Box::new(keys));
        Happened::new()
    }

    /// Drop the sending half; keys that are already gone stay gone. What
    /// happened, when the sending half was there.
    #[must_use = "what happened is to be published in the lend"]
    pub fn keep_receive_only(&mut self) -> Option<Happened<KeysDiscarded<Initial>>> {
        let Self::Live(_) = self else {
            return None;
        };
        let Self::Live(keys) = core::mem::replace(self, Self::Discarded) else {
            unreachable!()
        };
        *self = Self::ReceiveOnly(Box::new(keys.receive));
        Some(Happened::new())
    }

    /// Discard the level. What happened, when it was not discarded before.
    #[must_use = "what happened is to be published in the lend"]
    pub fn discard(&mut self) -> Option<Happened<KeysDiscarded<Initial>>> {
        let was = !matches!(self, Self::Discarded);
        *self = Self::Discarded;
        was.then(Happened::new)
    }
}

/// The keys of the Handshake level. The keys are boxed, as the Initial
/// keys are.
pub enum HandshakeKeys<B: CryptoBackend, V: VersionProtection<B> = V1> {
    /// The handshake has not produced them yet.
    NotYet,
    /// Both directions.
    Live(Box<LevelKeys<B, V>>),
    /// The connection is closing: only packets from the peer are read.
    ReceiveOnly(Box<DirectionKeys<B, V>>),
    /// Gone: the handshake is confirmed (RFC 9001 §4.9.2), or the
    /// connection is draining or closed before they came.
    Discarded,
}
state_debug!(HandshakeKeys<B, V> { NotYet, Live(_), ReceiveOnly(_), Discarded });

impl<B: CryptoBackend, V: VersionProtection<B>> HandshakeKeys<B, V> {
    test_util_pub! {
        /// The keys to send with, while there are any.
        pub fn send(&self) -> Option<&DirectionKeys<B, V>> {
            match self {
                Self::Live(keys) => Some(&keys.send),
                Self::NotYet | Self::ReceiveOnly(_) | Self::Discarded => None,
            }
        }
    }

    test_util_pub! {
        /// The keys to receive with, while there are any.
        pub fn receive(&self) -> Option<&DirectionKeys<B, V>> {
            match self {
                Self::Live(keys) => Some(&keys.receive),
                Self::ReceiveOnly(keys) => Some(keys),
                Self::NotYet | Self::Discarded => None,
            }
        }
    }

    /// Whether both sending and receiving keys are live.
    pub fn is_live(&self) -> bool {
        matches!(self, Self::Live(_))
    }

    /// Whether the level's keys have been discarded.
    pub fn is_discarded(&self) -> bool {
        matches!(self, Self::Discarded)
    }

    /// Install both directions, as the handshake produced them.
    ///
    /// They must not have come before.
    pub fn install(&mut self, keys: LevelKeys<B, V>) -> Happened<KeysInstalled<Handshake>> {
        debug_assert!(
            matches!(self, Self::NotYet),
            "installing Handshake keys that are {self:?}"
        );
        *self = Self::Live(Box::new(keys));
        Happened::new()
    }

    /// Drop the sending half; keys that have not come are discarded, and
    /// keys that are already gone stay gone. What happened, when the level
    /// had its sending half or had not come.
    #[must_use = "what happened is to be published in the lend"]
    pub fn keep_receive_only(&mut self) -> Option<Happened<KeysDiscarded<Handshake>>> {
        match core::mem::replace(self, Self::Discarded) {
            Self::Live(keys) => {
                *self = Self::ReceiveOnly(Box::new(keys.receive));
                Some(Happened::new())
            }
            Self::ReceiveOnly(keys) => {
                *self = Self::ReceiveOnly(keys);
                None
            }
            Self::NotYet => Some(Happened::new()),
            Self::Discarded => None,
        }
    }

    /// Discard the level. What happened, when it was not discarded before.
    #[must_use = "what happened is to be published in the lend"]
    pub fn discard(&mut self) -> Option<Happened<KeysDiscarded<Handshake>>> {
        let was = !matches!(self, Self::Discarded);
        *self = Self::Discarded;
        was.then(Happened::new)
    }
}

/// One generation of the 1-RTT packet keys of one direction: the traffic
/// secret of the generation, the AEAD of the cipher suite and the packet key
/// derived from them.
///
/// Generation 0 is derived from the secret the handshake produced; each
/// key update derives the next one from the secret with the "quic ku" label
/// (RFC 9001 §6.1). The header protection key is not part of a generation:
/// a key update does not change it.
pub struct KeyGeneration<
    B: CryptoBackend,
    V: VersionProtection<B> = V1,
    K = SingleSpaceOneRtt<B, V>,
> {
    generation: u64,
    aead: AeadAlgorithm,
    secret: TrafficSecret,
    packet: K,
    _version: core::marker::PhantomData<fn() -> (B, V)>,
}

impl<B: CryptoBackend> KeyGeneration<B, V1, SingleSpaceOneRtt<B, V1>> {
    /// Generation 0, from `secret`, which the handshake produced with the
    /// cipher suite of `aead`.
    ///
    /// # Panics
    ///
    /// Panics if `backend` does not support `aead` or `secret.hash()`.
    pub fn first(backend: &B, aead: AeadAlgorithm, secret: TrafficSecret) -> Self {
        Self::first_for(V1, backend, aead, secret)
    }
}

impl<B: CryptoBackend, V: VersionProtection<B>, K> KeyGeneration<B, V, K> {
    /// Generation 0 for `version`, from `secret`, which the handshake produced
    /// with the cipher suite of `aead`.
    ///
    /// # Panics
    ///
    /// Panics if `backend` does not support `aead` or `secret.hash()`.
    pub fn first_for<PathKey>(
        version: V,
        backend: &B,
        aead: AeadAlgorithm,
        secret: TrafficSecret,
    ) -> Self
    where
        K: OneRttProtection<B, V, PathKey>,
    {
        // invariant: `aead` and `secret.hash()` come from the negotiated cipher suite,
        // which the crypto backend supports.
        Self {
            generation: 0,
            aead,
            packet: K::derive(version, backend, aead, &secret)
                .expect("cipher suite algorithms are supported by the crypto backend"),
            secret,
            _version: core::marker::PhantomData,
        }
    }

    test_util_pub! {
        /// The generation after this one: its secret is derived from this one's
        /// using the version's key-update label, and its packet key from that
        /// secret.
        ///
        /// # Panics
        ///
        /// Panics if `backend` does not support this generation's AEAD or hash
        /// algorithm.
        pub fn next_for<PathKey>(&self, backend: &B) -> Self
        where
            K: OneRttProtection<B, V, PathKey>,
        {
            // invariant: `self.aead` and `self.secret.hash()` were already accepted when
            // generation 0 was derived by `backend`.
            let version = self.packet.version();
            let secret = version
                .next_traffic_secret(backend, &self.secret)
                .expect("cipher suite hash algorithm is supported by the crypto backend");
            Self {
                // invariant: each generation is derived from one a packet was
                // protected with, give or take one, and packet numbers end at
                // 2^62
                generation: self.generation + 1,
                aead: self.aead,
                packet: K::derive(version, backend, self.aead, &secret)
                    .expect("cipher suite algorithms are supported by the crypto backend"),
                secret,
                _version: core::marker::PhantomData,
            }
        }
    }

    /// The generation after this one for a single-path 1-RTT key.
    ///
    /// # Panics
    ///
    /// Panics if `backend` does not support this generation's AEAD or hash
    /// algorithm.
    #[cfg(any(test, feature = "test-util"))]
    pub fn next(&self, backend: &B) -> Self
    where
        K: OneRttProtection<B, V, SoleLogicalPath>,
    {
        self.next_for::<SoleLogicalPath>(backend)
    }

    /// How many key updates lie between generation 0 and this one.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The Key Phase of the packets protected with this generation: 0 for
    /// an even generation, 1 for an odd one (RFC 9001 §6).
    pub fn key_phase(&self) -> KeyPhase {
        if self.generation % 2 == 0 {
            KeyPhase::Zero
        } else {
            KeyPhase::One
        }
    }

    /// The AEAD the keys are for.
    pub fn aead(&self) -> AeadAlgorithm {
        self.aead
    }

    test_util_pub! {
        /// The packet key of the generation.
        pub fn packet(&self) -> &K {
            &self.packet
        }
    }

    /// The packet key alone; the secret is dropped, and with it the means
    /// to derive later generations.
    fn into_packet(self) -> K {
        self.packet
    }
}

impl<B: CryptoBackend, V: VersionProtection<B>, K> fmt::Debug for KeyGeneration<B, V, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyGeneration")
            .field("generation", &self.generation)
            .field("aead", &self.aead)
            .finish_non_exhaustive()
    }
}

/// The keys this side protects its 1-RTT packets with: the current
/// generation of the sending direction and the header protection key.
pub struct OneRttSendKeys<
    B: CryptoBackend,
    V: VersionProtection<B> = V1,
    K = SingleSpaceOneRtt<B, V>,
> {
    generation: KeyGeneration<B, V, K>,
    header: V::HeaderKey,
}

impl<B: CryptoBackend> OneRttSendKeys<B, V1, SingleSpaceOneRtt<B, V1>> {
    /// Generation 0 and the header protection key, from the sending
    /// `secret` the handshake produced with the cipher suite of `aead`.
    ///
    /// # Panics
    ///
    /// Panics if `backend` does not support `aead` or `secret.hash()`.
    pub fn derive(backend: &B, aead: AeadAlgorithm, secret: TrafficSecret) -> Self {
        Self::derive_for::<SoleLogicalPath>(V1, backend, aead, secret)
    }
}

impl<B: CryptoBackend, V: VersionProtection<B>, K> OneRttSendKeys<B, V, K> {
    /// Generation 0 and the header protection key for `version`, from the
    /// sending `secret` the handshake produced with the cipher suite of `aead`.
    ///
    /// # Panics
    ///
    /// Panics if `backend` does not support `aead` or `secret.hash()`.
    pub fn derive_for<PathKey>(
        version: V,
        backend: &B,
        aead: AeadAlgorithm,
        secret: TrafficSecret,
    ) -> Self
    where
        K: OneRttProtection<B, V, PathKey>,
    {
        // invariant: `aead` and `secret.hash()` come from the negotiated cipher suite,
        // which the crypto backend supports.
        Self {
            header: V::HeaderKey::derive(version, backend, aead, &secret)
                .expect("cipher suite algorithms are supported by the crypto backend"),
            generation: KeyGeneration::first_for(version, backend, aead, secret),
        }
    }

    /// The generation packets are sealed with.
    pub fn generation(&self) -> &KeyGeneration<B, V, K> {
        &self.generation
    }

    test_util_pub! {
        /// The packet key of the generation packets are sealed with.
        pub fn packet(&self) -> &K {
            self.generation.packet()
        }
    }

    test_util_pub! {
        /// The header protection key.
        pub fn header(&self) -> &V::HeaderKey {
            &self.header
        }
    }

    /// The Key Phase the packets carry.
    pub fn key_phase(&self) -> KeyPhase {
        self.generation.key_phase()
    }

    /// Seal with the next generation from now on.
    pub fn update_for<PathKey>(&mut self, backend: &B)
    where
        K: OneRttProtection<B, V, PathKey>,
    {
        self.generation = self.generation.next_for(backend);
    }
}

impl<B: CryptoBackend, V: VersionProtection<B>, K> fmt::Debug for OneRttSendKeys<B, V, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneRttSendKeys")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// The keys this side removes the protection of 1-RTT packets with: the
/// current generation of the receiving direction, the next one, the
/// previous one for a while after a key update, and the header protection
/// key.
///
/// A packet whose Key Phase is that of the current generation is opened
/// with it. One with the other Key Phase is opened with the previous
/// generation when its packet number is lower than every one received with
/// the current generation, and with the next generation otherwise (RFC 9001
/// §6.5). The next generation is derived as soon as the one before it
/// becomes current, so that it is ready before the peer uses it (§6.3,
/// §9.5).
///
/// `I` is the instant of the connection's clock.
pub struct OneRttReceiveKeys<
    B: CryptoBackend,
    I,
    V: VersionProtection<B> = V1,
    K = SingleSpaceOneRtt<B, V>,
> {
    /// The previous generation's packet key and the instant it is dropped,
    /// which is set after it became previous (RFC 9001 §6.5).
    previous: Option<(K, Option<I>)>,
    current: KeyGeneration<B, V, K>,
    next: KeyGeneration<B, V, K>,
    header: V::HeaderKey,
}

impl<B: CryptoBackend, I: Copy> OneRttReceiveKeys<B, I, V1, SingleSpaceOneRtt<B, V1>> {
    /// Generation 0, generation 1 and the header protection key, from the
    /// receiving `secret` the handshake produced with the cipher suite of
    /// `aead`.
    ///
    /// # Panics
    ///
    /// Panics if `backend` does not support `aead` or `secret.hash()`.
    pub fn derive(backend: &B, aead: AeadAlgorithm, secret: TrafficSecret) -> Self {
        Self::derive_for::<SoleLogicalPath>(V1, backend, aead, secret)
    }
}

impl<B: CryptoBackend, I: Copy, V: VersionProtection<B>, K> OneRttReceiveKeys<B, I, V, K> {
    /// Generation 0, generation 1 and the header protection key for `version`,
    /// from the receiving `secret` the handshake produced with the cipher suite
    /// of `aead`.
    ///
    /// # Panics
    ///
    /// Panics if `backend` does not support `aead` or `secret.hash()`.
    pub fn derive_for<PathKey>(
        version: V,
        backend: &B,
        aead: AeadAlgorithm,
        secret: TrafficSecret,
    ) -> Self
    where
        K: OneRttProtection<B, V, PathKey>,
    {
        // invariant: `aead` and `secret.hash()` come from the negotiated cipher suite,
        // which the crypto backend supports.
        let header = V::HeaderKey::derive(version, backend, aead, &secret)
            .expect("cipher suite algorithms are supported by the crypto backend");
        let current = KeyGeneration::first_for(version, backend, aead, secret);
        Self {
            previous: None,
            next: current.next_for(backend),
            current,
            header,
        }
    }

    /// The generation the peer protects its packets with, as far as this
    /// side has seen.
    pub fn current(&self) -> &KeyGeneration<B, V, K> {
        &self.current
    }

    /// The generation after the current one, which the peer's next key
    /// update moves to.
    pub fn next(&self) -> &KeyGeneration<B, V, K> {
        &self.next
    }

    test_util_pub! {
        /// The packet key of the generation before the current one, while it is
        /// kept.
        pub fn previous(&self) -> Option<&K> {
            self.previous.as_ref().map(|(packet, _)| packet)
        }
    }

    /// The instant the previous generation is dropped, once it is set.
    pub fn previous_deadline(&self) -> Option<I> {
        self.previous.as_ref().and_then(|(_, deadline)| *deadline)
    }

    test_util_pub! {
        /// The header protection key.
        pub fn header(&self) -> &V::HeaderKey {
            &self.header
        }
    }

    /// The next generation becomes current, the current one previous, until
    /// an instant still to be set, and the generation after the new current
    /// one is derived.
    pub fn promote_for<PathKey>(&mut self, backend: &B)
    where
        K: OneRttProtection<B, V, PathKey>,
    {
        let following = self.next.next_for(backend);
        let next = core::mem::replace(&mut self.next, following);
        let current = core::mem::replace(&mut self.current, next);
        self.previous = Some((current.into_packet(), None));
    }

    /// Whether the previous generation is kept without an instant to drop
    /// it.
    fn previous_awaits_deadline(&self) -> bool {
        matches!(self.previous, Some((_, None)))
    }

    /// Drop the previous generation at `at`; one that has an instant keeps
    /// it.
    fn set_previous_deadline(&mut self, at: I) {
        if let Some((_, deadline @ None)) = &mut self.previous {
            *deadline = Some(at);
        }
    }

    /// Drop the previous generation.
    fn discard_previous(&mut self) {
        self.previous = None;
    }
}

impl<B: CryptoBackend, I: fmt::Debug, V: VersionProtection<B>, K> fmt::Debug
    for OneRttReceiveKeys<B, I, V, K>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneRttReceiveKeys")
            .field(
                "previous_deadline",
                &self.previous.as_ref().map(|(_, deadline)| deadline),
            )
            .field("current", &self.current)
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

/// The 1-RTT keys of both directions, with the backend later generations
/// are derived with.
///
/// The sending generation is the receiving one, or one ahead of it after
/// this side initiated a key update the peer has not answered yet.
///
/// `I` is the instant of the connection's clock.
pub struct OneRttKeyGenerations<
    B: CryptoBackend,
    I,
    V: VersionProtection<B> = V1,
    K = SingleSpaceOneRtt<B, V>,
> {
    backend: B,
    send: OneRttSendKeys<B, V, K>,
    receive: OneRttReceiveKeys<B, I, V, K>,
    send_confirmed_at: Option<I>,
}

impl<B: CryptoBackend, I: Copy, V: VersionProtection<B>, K> OneRttKeyGenerations<B, I, V, K> {
    test_util_pub! {
        /// The keys packets are sealed with.
        pub fn send(&self) -> &OneRttSendKeys<B, V, K> {
            &self.send
        }
    }

    /// The keys packets are opened with.
    #[cfg(any(test, feature = "test-util"))]
    pub fn receive(&self) -> &OneRttReceiveKeys<B, I, V, K> {
        &self.receive
    }

    /// When the peer acknowledged a packet sealed with the current sending
    /// generation, once it has.
    pub fn send_confirmed_at(&self) -> Option<I> {
        self.send_confirmed_at
    }

    /// The peer acknowledged a packet sealed with the current sending
    /// generation at `at`; an instant already set stays.
    pub fn send_confirmed(&mut self, at: I) {
        self.send_confirmed_at.get_or_insert(at);
    }

    /// Seal with the next sending generation from now on.
    fn update_send<PathKey>(&mut self)
    where
        K: OneRttProtection<B, V, PathKey>,
    {
        self.send.update_for(&self.backend);
        self.send_confirmed_at = None;
    }
}

impl<B: CryptoBackend, I: fmt::Debug, V: VersionProtection<B>, K> fmt::Debug
    for OneRttKeyGenerations<B, I, V, K>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneRttKeyGenerations")
            .field("send", &self.send)
            .field("receive", &self.receive)
            .field("send_confirmed_at", &self.send_confirmed_at)
            .finish_non_exhaustive()
    }
}

/// What a promotion of the next receiving generation changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Promotion {
    /// The receiving generation that is now current.
    pub(crate) generation: u64,
    /// Whether the sending generation moved with it: the peer updated first
    /// (RFC 9001 §6.2).
    pub(crate) send_updated: bool,
}

/// The keys of the 1-RTT level.
///
/// A server gets the sending half first, when it has written its Finished,
/// and the receiving half when it has verified the client's; a client gets
/// both at once. Each direction then moves through generations with the
/// key updates (RFC 9001 §6).
///
/// `I` is the instant of the connection's clock.
pub enum OneRttKeys<B: CryptoBackend, I, V: VersionProtection<B> = V1, K = SingleSpaceOneRtt<B, V>>
{
    /// The handshake has not produced them yet.
    NotYet,
    /// A server that has written its Finished and not yet verified the
    /// client's, with the backend the receiving half will be derived with.
    SendOnly(OneRttSendKeys<B, V, K>, PacketProtectionBackend<B>),
    /// Both directions.
    Live(OneRttKeyGenerations<B, I, V, K>),
    /// The connection is closing: only packets from the peer are read.
    ReceiveOnly(OneRttReceiveKeys<B, I, V, K>),
    /// Gone: the connection is draining, or closed before they came.
    Discarded,
}

/// The 1-RTT packet protection keys for connection choices `T` and protocol
/// parts `P`.
pub type OneRttKeysOf<T, P> = OneRttKeys<
    <T as super::state_choices::StateMakerChoices>::Crypto,
    crate::clock::InstantOf<T>,
    crate::protocol::VersionOf<P>,
    crate::protocol::OneRttKeyOf<<T as super::state_choices::StateMakerChoices>::Crypto, P>,
>;

impl<B: CryptoBackend, I, V: VersionProtection<B>, K> fmt::Debug for OneRttKeys<B, I, V, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotYet => "NotYet",
            Self::SendOnly(..) => "SendOnly",
            Self::Live(_) => "Live",
            Self::ReceiveOnly(_) => "ReceiveOnly",
            Self::Discarded => "Discarded",
        })
    }
}

impl<B: CryptoBackend, I: Copy> OneRttKeys<B, I, V1, SingleSpaceOneRtt<B, V1>> {
    /// Install the sending half, derived with `backend` from `secret`, which
    /// the handshake produced with the cipher suite of `aead`, as a server
    /// does when it has written its Finished. The backend is kept to derive
    /// the receiving half and later generations.
    ///
    /// No key of the level may have come before.
    pub fn install_send(
        &mut self,
        backend: B,
        aead: AeadAlgorithm,
        secret: TrafficSecret,
    ) -> Happened<KeysInstalled<OneRtt>> {
        self.install_send_for::<SoleLogicalPath>(V1, backend, aead, secret)
    }

    /// Install the receiving half next to the sending half, derived from
    /// `secret` with the backend and for the AEAD the sending half was
    /// installed with, as a server does when it has verified the client's
    /// Finished.
    ///
    /// The sending half must be there alone.
    pub fn install_receive(&mut self, secret: TrafficSecret) -> Happened<KeysInstalled<OneRtt>> {
        self.install_receive_for::<SoleLogicalPath>(secret)
    }

    /// Install both directions, derived with `backend` from the sending and
    /// the receiving secret, which the handshake produced with the cipher
    /// suite of `aead`, as a client does when it has verified the server's
    /// Finished. The backend is kept to derive later generations.
    ///
    /// No key of the level may have come before.
    pub fn install(
        &mut self,
        backend: B,
        aead: AeadAlgorithm,
        send: TrafficSecret,
        receive: TrafficSecret,
    ) -> Happened<KeysInstalled<OneRtt>> {
        self.install_for::<SoleLogicalPath>(V1, backend, aead, send, receive)
    }
}

impl<B: CryptoBackend, I: Copy, V: VersionProtection<B>, K> OneRttKeys<B, I, V, K> {
    test_util_pub! {
        /// The keys to send with, while there are any.
        pub fn send(&self) -> Option<&OneRttSendKeys<B, V, K>> {
            match self {
                Self::SendOnly(keys, _) => Some(keys),
                Self::Live(keys) => Some(&keys.send),
                Self::NotYet | Self::ReceiveOnly(_) | Self::Discarded => None,
            }
        }
    }

    test_util_pub! {
        /// The keys to receive with, while there are any.
        pub fn receive(&self) -> Option<&OneRttReceiveKeys<B, I, V, K>> {
            match self {
                Self::Live(keys) => Some(&keys.receive),
                Self::ReceiveOnly(keys) => Some(keys),
                Self::NotYet | Self::SendOnly(..) | Self::Discarded => None,
            }
        }
    }

    /// Whether both sending and receiving keys are live.
    pub fn is_live(&self) -> bool {
        matches!(self, Self::Live(_))
    }

    /// Whether the level's keys have been discarded.
    pub fn is_discarded(&self) -> bool {
        matches!(self, Self::Discarded)
    }

    /// Install the sending half for `version`, derived with `backend` from
    /// `secret` and `aead`.
    ///
    /// No key of the level may have come before.
    pub fn install_send_for<PathKey>(
        &mut self,
        version: V,
        backend: B,
        aead: AeadAlgorithm,
        secret: TrafficSecret,
    ) -> Happened<KeysInstalled<OneRtt>>
    where
        K: OneRttProtection<B, V, PathKey>,
    {
        debug_assert!(
            matches!(self, Self::NotYet),
            "installing 1-RTT send keys that are {self:?}"
        );
        let send = OneRttSendKeys::derive_for(version, &backend, aead, secret);
        *self = Self::SendOnly(send, PacketProtectionBackend(backend));
        Happened::new()
    }

    /// Install the receiving half next to the sending half, derived from
    /// `secret` with the version, backend, and AEAD of the sending half.
    ///
    /// The sending half must be there alone.
    pub fn install_receive_for<PathKey>(
        &mut self,
        secret: TrafficSecret,
    ) -> Happened<KeysInstalled<OneRtt>>
    where
        K: OneRttProtection<B, V, PathKey>,
    {
        match core::mem::replace(self, Self::Discarded) {
            Self::SendOnly(send, backend) => {
                let version = send.generation.packet.version();
                let receive = OneRttReceiveKeys::derive_for(
                    version,
                    &backend.0,
                    send.generation.aead(),
                    secret,
                );
                *self = Self::Live(OneRttKeyGenerations {
                    backend: backend.0,
                    send,
                    receive,
                    send_confirmed_at: None,
                });
            }
            other => {
                debug_assert!(false, "installing 1-RTT receive keys that are {other:?}");
                *self = other;
            }
        }
        Happened::new()
    }

    /// Install both directions for `version`, derived with `backend` from
    /// `send` and `receive` for `aead`.
    ///
    /// No key of the level may have come before.
    pub fn install_for<PathKey>(
        &mut self,
        version: V,
        backend: B,
        aead: AeadAlgorithm,
        send: TrafficSecret,
        receive: TrafficSecret,
    ) -> Happened<KeysInstalled<OneRtt>>
    where
        K: OneRttProtection<B, V, PathKey>,
    {
        debug_assert!(
            matches!(self, Self::NotYet),
            "installing 1-RTT keys that are {self:?}"
        );
        *self = Self::Live(OneRttKeyGenerations {
            send: OneRttSendKeys::derive_for(version, &backend, aead, send),
            receive: OneRttReceiveKeys::derive_for(version, &backend, aead, receive),
            backend,
            send_confirmed_at: None,
        });
        Happened::new()
    }

    /// Drop the sending half; a level that has no receiving half is
    /// discarded, and keys that are already gone stay gone. What happened,
    /// when the level was not only receiving or discarded before.
    #[must_use = "what happened is to be published in the lend"]
    pub fn keep_receive_only(&mut self) -> Option<Happened<KeysDiscarded<OneRtt>>> {
        match core::mem::replace(self, Self::Discarded) {
            Self::Live(keys) => {
                *self = Self::ReceiveOnly(keys.receive);
                Some(Happened::new())
            }
            Self::ReceiveOnly(keys) => {
                *self = Self::ReceiveOnly(keys);
                None
            }
            Self::NotYet | Self::SendOnly(..) => Some(Happened::new()),
            Self::Discarded => None,
        }
    }

    /// Discard the level. What happened, when it was not discarded before.
    #[must_use = "what happened is to be published in the lend"]
    pub fn discard(&mut self) -> Option<Happened<KeysDiscarded<OneRtt>>> {
        let was = !matches!(self, Self::Discarded);
        *self = Self::Discarded;
        was.then(Happened::new)
    }

    /// The instant the previous receiving generation is dropped, once it is
    /// set.
    pub fn previous_deadline(&self) -> Option<I> {
        self.receive()
            .and_then(OneRttReceiveKeys::previous_deadline)
    }

    /// Whether a previous receiving generation is kept without an instant to
    /// drop it.
    pub(crate) fn previous_awaits_deadline(&self) -> bool {
        self.receive()
            .is_some_and(OneRttReceiveKeys::previous_awaits_deadline)
    }

    /// Drop the previous receiving generation at `at`; one that has an
    /// instant keeps it.
    pub(crate) fn set_previous_deadline(&mut self, at: I) {
        match self {
            Self::Live(keys) => keys.receive.set_previous_deadline(at),
            Self::ReceiveOnly(keys) => keys.set_previous_deadline(at),
            Self::NotYet | Self::SendOnly(..) | Self::Discarded => {}
        }
    }

    /// The generation of the previous receiving keys, while they are kept.
    pub(crate) fn previous_generation(&self) -> Option<u64> {
        let receive = self.receive()?;
        receive.previous()?;
        // invariant: a previous generation is kept only after a promotion,
        // so the current one is past generation 0
        receive.current().generation().checked_sub(1)
    }

    /// The generation of the current receiving keys, while there are any.
    pub(crate) fn current_generation(&self) -> Option<u64> {
        Some(self.receive()?.current().generation())
    }

    /// Drop the previous receiving generation.
    pub(crate) fn discard_previous(&mut self) {
        match self {
            Self::Live(keys) => keys.receive.discard_previous(),
            Self::ReceiveOnly(keys) => keys.discard_previous(),
            Self::NotYet | Self::SendOnly(..) | Self::Discarded => {}
        }
    }

    /// A packet opened with the next receiving generation: it becomes
    /// current and the one after it is derived (RFC 9001 §6.3).
    #[must_use = "what happened is to be published in the lend"]
    pub(crate) fn promote_next_for<PathKey>(
        &mut self,
    ) -> Option<(Promotion, Happened<KeyPhaseChanged>)>
    where
        K: OneRttProtection<B, V, PathKey>,
    {
        let Self::Live(keys) = self else {
            return None;
        };
        keys.receive.promote_for(&keys.backend);
        let generation = keys.receive.current.generation;
        let send_updated = keys.send.generation.generation < generation;
        if send_updated {
            keys.update_send();
        }
        Some((
            Promotion {
                generation,
                send_updated,
            },
            Happened::new(),
        ))
    }

    /// A packet opened with the next receiving generation for a single-path key.
    #[cfg(test)]
    #[must_use = "what happened is to be published in the lend"]
    pub(crate) fn promote_next(&mut self) -> Option<(Promotion, Happened<KeyPhaseChanged>)>
    where
        K: OneRttProtection<B, V, SoleLogicalPath>,
    {
        self.promote_next_for::<SoleLogicalPath>()
    }

    /// Initiate a key update: seal with the next sending generation from
    /// now on (RFC 9001 §6.1).
    ///
    /// The previous receiving generation, if it is still kept, is dropped: it
    /// has the Key Phase of the peer's answer, and a logical path that has
    /// received nothing of the current generation would take the answer for a
    /// packet of the previous one.
    #[must_use = "what happened is to be published in the lend"]
    pub(crate) fn initiate_update_for<PathKey>(&mut self) -> Option<Happened<KeyPhaseChanged>>
    where
        K: OneRttProtection<B, V, PathKey>,
    {
        let Self::Live(keys) = self else {
            debug_assert!(
                false,
                "initiating a key update of 1-RTT keys that are {self:?}"
            );
            return None;
        };
        keys.receive.discard_previous();
        keys.update_send();
        Some(Happened::new())
    }

    /// Initiate a key update for a single-path key.
    #[cfg(test)]
    #[must_use = "what happened is to be published in the lend"]
    pub(crate) fn initiate_update(&mut self) -> Option<Happened<KeyPhaseChanged>>
    where
        K: OneRttProtection<B, V, SoleLogicalPath>,
    {
        self.initiate_update_for::<SoleLogicalPath>()
    }
}

/// The 0-RTT keys a server reads with, as far as there are any.
pub enum ZeroRttReceiveKeys<'k, B: CryptoBackend, V: VersionProtection<B> = V1> {
    /// Whether 0-RTT is accepted is not decided yet: a 0-RTT packet waits.
    NotYet,
    /// The keys to read a 0-RTT packet with.
    Ready(&'k DirectionKeys<B, V>),
    /// None are to come: 0-RTT was not accepted, the keys were dropped, or
    /// this side is a client, which drops every 0-RTT packet (RFC 9001
    /// §5.6).
    Gone,
}

impl<B: CryptoBackend, V: VersionProtection<B>> fmt::Debug for ZeroRttReceiveKeys<'_, B, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotYet => "NotYet",
            Self::Ready(_) => "Ready",
            Self::Gone => "Gone",
        })
    }
}

/// A server's keys to read 0-RTT packets.
///
/// Whether 0-RTT is accepted is decided when the ServerHello is written;
/// until then a 0-RTT packet waits (RFC 9001 §4.1.4). Once a 1-RTT packet
/// has arrived the keys retire: 0-RTT packets that were reordered are still
/// read for a while, then the keys are dropped (§4.9.3). The keys are
/// boxed, as the Initial keys are.
///
/// `I` is the instant of the connection's clock.
pub enum ZeroRttReceiving<B: CryptoBackend, I, V: VersionProtection<B> = V1> {
    /// Not decided yet: the connection is made, and the ServerHello is not
    /// written.
    NotYet,
    /// 0-RTT was accepted and its packets are read.
    Open(Box<DirectionKeys<B, V>>),
    /// A 1-RTT packet has arrived: 0-RTT packets are still read until the
    /// instant, `None` while it is not set yet, then the keys are dropped
    /// (RFC 9001 §4.9.3).
    Retiring(Box<DirectionKeys<B, V>>, Option<I>),
    /// No 0-RTT packets are read: the client offered none, the server
    /// rejected it, or the keys are gone.
    None,
}

impl<B: CryptoBackend, I, V: VersionProtection<B>> fmt::Debug for ZeroRttReceiving<B, I, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotYet => "NotYet",
            Self::Open(_) => "Open",
            Self::Retiring(..) => "Retiring",
            Self::None => "None",
        })
    }
}

impl<B: CryptoBackend, I: Copy + Ord, V: VersionProtection<B>> ZeroRttReceiving<B, I, V> {
    test_util_pub! {
        /// The keys to read a 0-RTT packet with: not decided yet before the
        /// ServerHello is written, then the keys while they are kept.
        pub fn receive_keys(&self) -> ZeroRttReceiveKeys<'_, B, V> {
            match self {
                Self::NotYet => ZeroRttReceiveKeys::NotYet,
                Self::Open(keys) | Self::Retiring(keys, _) => ZeroRttReceiveKeys::Ready(keys),
                Self::None => ZeroRttReceiveKeys::Gone,
            }
        }
    }

    /// 0-RTT is accepted: open the level with its keys.
    ///
    /// It must not have been decided before. A level refused already, as
    /// when the connection closed before the ServerHello was written, stays
    /// refused. What happened, when the level opened.
    #[must_use = "what happened is to be published in the lend"]
    pub fn open(&mut self, keys: DirectionKeys<B, V>) -> Option<Happened<KeysInstalled<ZeroRtt>>> {
        match self {
            Self::NotYet => {
                *self = Self::Open(Box::new(keys));
                Some(Happened::new())
            }
            Self::None => None,
            Self::Open(_) | Self::Retiring(..) => {
                debug_assert!(false, "opening 0-RTT keys that are {self:?}");
                None
            }
        }
    }

    /// 0-RTT is not accepted: no 0-RTT packet is read, and those that wait
    /// are dropped (RFC 9001 §4.6.2). A level decided already stays as it
    /// is. What happened, when the level was not decided before: no keys
    /// are to come.
    #[must_use = "what happened is to be published in the lend"]
    pub fn refuse(&mut self) -> Option<Happened<KeysDiscarded<ZeroRtt>>> {
        let Self::NotYet = self else {
            return None;
        };
        *self = Self::None;
        Some(Happened::new())
    }

    /// A 1-RTT packet has arrived: the keys retire, until an instant still
    /// to be set (RFC 9001 §4.9.3). Keys that are not open stay as they are.
    /// What happened, when they were open.
    #[must_use = "what happened is to be published in the lend"]
    pub fn retire(&mut self) -> Option<Happened<KeysRetiring<ZeroRtt>>> {
        let Self::Open(_) = self else {
            return None;
        };
        let Self::Open(keys) = core::mem::replace(self, Self::None) else {
            unreachable!()
        };
        *self = Self::Retiring(keys, None);
        Some(Happened::new())
    }

    /// Whether the keys retire without an instant to drop them.
    pub fn awaits_deadline(&self) -> bool {
        matches!(self, Self::Retiring(_, None))
    }

    /// Drop the retiring keys at `at`; keys that have an instant keep it.
    pub fn set_deadline(&mut self, at: I) {
        if let Self::Retiring(_, deadline @ None) = self {
            *deadline = Some(at);
        }
    }

    /// The instant the keys are dropped, once it is set.
    pub fn deadline(&self) -> Option<I> {
        match self {
            Self::Retiring(_, deadline) => *deadline,
            Self::NotYet | Self::Open(_) | Self::None => None,
        }
    }

    /// Drop the keys; no 0-RTT packet is read any more. What happened, when
    /// the level was not without keys before.
    #[must_use = "what happened is to be published in the lend"]
    pub fn discard(&mut self) -> Option<Happened<KeysDiscarded<ZeroRtt>>> {
        let was = !matches!(self, Self::None);
        *self = Self::None;
        was.then(Happened::new)
    }
}

/// A client's keys to send 0-RTT packets. The keys are boxed, as the
/// Initial keys are.
pub enum ZeroRttSending<B: CryptoBackend, V: VersionProtection<B> = V1> {
    /// The client offered no 0-RTT.
    None,
    /// 0-RTT is offered and its packets are sent.
    Open(Box<DirectionKeys<B, V>>),
    /// No more 0-RTT packets are sent: the handshake has completed (RFC
    /// 9001 §4.9.3), the server rejected 0-RTT, or the connection closes.
    Closed,
}
state_debug!(ZeroRttSending<B, V> { None, Open(_), Closed });

impl<B: CryptoBackend, V: VersionProtection<B>> ZeroRttSending<B, V> {
    test_util_pub! {
        /// The keys to send a 0-RTT packet with, while there are any.
        pub fn send(&self) -> Option<&DirectionKeys<B, V>> {
            match self {
                Self::Open(keys) => Some(keys),
                Self::None | Self::Closed => None,
            }
        }
    }

    /// Open the level with the keys of the offered 0-RTT.
    ///
    /// It must not have been open before.
    pub fn open(&mut self, keys: DirectionKeys<B, V>) -> Happened<KeysInstalled<ZeroRtt>> {
        debug_assert!(
            matches!(self, Self::None),
            "opening 0-RTT keys that are {self:?}"
        );
        *self = Self::Open(Box::new(keys));
        Happened::new()
    }

    /// Stop sending 0-RTT packets. What happened, when they were sent.
    #[must_use = "what happened is to be published in the lend"]
    pub fn close(&mut self) -> Option<Happened<KeysDiscarded<ZeroRtt>>> {
        let open = matches!(self, Self::Open(_));
        if !matches!(self, Self::None) {
            *self = Self::Closed;
        }
        open.then(Happened::new)
    }
}
