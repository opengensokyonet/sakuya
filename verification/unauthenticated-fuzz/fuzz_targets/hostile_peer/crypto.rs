//! Deterministic cryptography, TLS configuration with 1-RTT secret capture,
//! and multi-generation 1-RTT packet protection for the hostile peer.

use std::{
    collections::hash_map::RandomState,
    ops::{Deref, DerefMut},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        handshake::{ClientHandshakeConfiguration, ClientHandshakeSettings},
        identity::NoClientCertificate,
        offering::PreferenceOffering,
        ticket::TakeOnceTicketMap,
    },
    clock::ManualClock,
    extension::alpn::{ProtocolName, ProtocolNameList},
    key_log::{KeyLog, KeyLogLabel},
    message::{HelloRandom, new_session_ticket::TicketLifetime},
    schedule::TrafficSecret,
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::{ServerHandshakeConfiguration, ServerHandshakeSettings},
        identity::CertifiedKey,
        layers::PassThroughLayers,
        peer::NoCertificateRequest,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
    verify::{
        AnchorStore, NoRevocationCheck, SpkiDistrustList, WebPkiVerifier,
        transparency::{EmbeddedSctPolicy, LogList, StaleLogListAction},
    },
};
use nitori_crypto::{
    Aead, AeadAlgorithm, AeadKeyLengthMismatchError, BadSignatureError, Digest, ExpandLength, Hash,
    HashAlgorithm, HeaderProtection, Hkdf, Hmac, Issuer, KeyExchange, KeyGenerationFailedError,
    KeyShare, NamedGroup, Random, RandomError, Secret, ServerShareError, SignatureScheme,
    SignatureVerify, Supported, TagMismatchError,
};
use nitori_crypto_aws_lc::{
    AwsLcAeadKey, AwsLcBackend, AwsLcHeaderProtectionCipher, AwsLcRunningHash,
    AwsLcStartedExchange, Ed25519SigningKey, FixedX25519,
};
use nitori_sync::MutexSynchronization;
use sakuya_packet_protection_multipath::MultipathKey;
use sakuya_packet_protection_v1::{
    backend::AEAD_TAG_LEN, header_protection::HeaderProtectionKey, packet_key::PacketKey,
    secret::next_traffic_secret,
};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::{KeyPhase, ShortPacketHeader, V1, codec::write_short_packet_header},
    packet_number::{PacketNumber, PacketNumberLength},
};
use time::UtcDateTime;

use super::memory;

/// Deterministic cryptographic backend combining `AwsLcBackend` for symmetric
/// and signature primitives, `FixedX25519` for key exchange, and a seeded
/// SplitMix64 counter for `Random`.
#[derive(Clone, Debug)]
pub struct FixedCrypto {
    rng: Arc<AtomicU64>,
    x25519: FixedX25519,
}

impl FixedCrypto {
    pub fn new(seed: u64, x25519_scalar: [u8; 32]) -> Self {
        Self {
            rng: memory::paused(|| Arc::new(AtomicU64::new(seed))),
            x25519: FixedX25519::new(x25519_scalar),
        }
    }

    fn next_u64(&self) -> u64 {
        let mut z = self
            .rng
            .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl Issuer for FixedCrypto {
    type Token = ();
}

impl Hash for FixedCrypto {
    type Running = AwsLcRunningHash;

    fn hash_algorithm(&self, algorithm: HashAlgorithm) -> Option<Supported<Self, HashAlgorithm>> {
        AwsLcBackend
            .hash_algorithm(algorithm)
            .map(|_| Supported::new((), algorithm))
    }

    fn start(&self, algorithm: Supported<Self, HashAlgorithm>) -> Self::Running {
        let inner = AwsLcBackend
            .hash_algorithm(algorithm.algorithm())
            .expect("supported hash algorithm");
        Hash::start(&AwsLcBackend, inner)
    }
}

impl Hmac for FixedCrypto {
    fn sign(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        key: &[u8],
        message: &[u8],
    ) -> Digest {
        let inner = AwsLcBackend
            .hash_algorithm(algorithm.algorithm())
            .expect("supported hash algorithm");
        Hmac::sign(&AwsLcBackend, inner, key, message)
    }

    fn verify(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        key: &[u8],
        message: &[u8],
        tag: &[u8],
    ) -> Result<(), TagMismatchError> {
        let inner = AwsLcBackend
            .hash_algorithm(algorithm.algorithm())
            .expect("supported hash algorithm");
        Hmac::verify(&AwsLcBackend, inner, key, message, tag)
    }
}

impl Hkdf for FixedCrypto {
    fn extract(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        salt: &[u8],
        ikm: &[u8],
    ) -> Secret {
        let inner = AwsLcBackend
            .hash_algorithm(algorithm.algorithm())
            .expect("supported hash algorithm");
        Hkdf::extract(&AwsLcBackend, inner, salt, ikm)
    }

    fn expand(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        prk: &Secret,
        info: &[&[u8]],
        len: ExpandLength,
    ) -> Secret {
        let inner = AwsLcBackend
            .hash_algorithm(algorithm.algorithm())
            .expect("supported hash algorithm");
        Hkdf::expand(&AwsLcBackend, inner, prk, info, len)
    }
}

impl Aead for FixedCrypto {
    type Key = AwsLcAeadKey;

    fn aead_algorithm(&self, algorithm: AeadAlgorithm) -> Option<Supported<Self, AeadAlgorithm>> {
        AwsLcBackend
            .aead_algorithm(algorithm)
            .map(|_| Supported::new((), algorithm))
    }

    fn aead_key(
        &self,
        algorithm: Supported<Self, AeadAlgorithm>,
        key: &[u8],
    ) -> Result<Self::Key, AeadKeyLengthMismatchError> {
        let inner = AwsLcBackend
            .aead_algorithm(algorithm.algorithm())
            .expect("supported AEAD algorithm");
        AwsLcBackend.aead_key(inner, key)
    }
}

impl HeaderProtection for FixedCrypto {
    type Cipher = AwsLcHeaderProtectionCipher;

    fn header_protection_cipher(
        &self,
        algorithm: Supported<Self, AeadAlgorithm>,
        key: &[u8],
    ) -> Result<Self::Cipher, AeadKeyLengthMismatchError> {
        let inner = AwsLcBackend
            .aead_algorithm(algorithm.algorithm())
            .expect("supported AEAD algorithm");
        AwsLcBackend.header_protection_cipher(inner, key)
    }
}

impl SignatureVerify for FixedCrypto {
    fn signature_schemes(&self) -> &[SignatureScheme] {
        AwsLcBackend.signature_schemes()
    }

    fn signature_scheme(
        &self,
        scheme: SignatureScheme,
    ) -> Option<Supported<Self, SignatureScheme>> {
        AwsLcBackend
            .signature_scheme(scheme)
            .map(|_| Supported::new((), scheme))
    }

    fn verify(
        &self,
        scheme: Supported<Self, SignatureScheme>,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), BadSignatureError> {
        let inner = AwsLcBackend
            .signature_scheme(scheme.algorithm())
            .expect("supported signature scheme");
        SignatureVerify::verify(&AwsLcBackend, inner, public_key, message, signature)
    }
}

impl KeyExchange for FixedCrypto {
    type Started = AwsLcStartedExchange;

    fn named_groups(&self) -> &[NamedGroup] {
        self.x25519.named_groups()
    }

    fn named_group(&self, group: NamedGroup) -> Option<Supported<Self, NamedGroup>> {
        self.x25519
            .named_group(group)
            .map(|_| Supported::new((), group))
    }

    fn server_share(
        &self,
        group: Supported<Self, NamedGroup>,
        client_share: &[u8],
    ) -> Result<(KeyShare, Secret), ServerShareError> {
        let inner = self
            .x25519
            .named_group(group.algorithm())
            .expect("supported X25519 group");
        self.x25519.server_share(inner, client_share)
    }

    fn start(
        &self,
        group: Supported<Self, NamedGroup>,
    ) -> Result<Self::Started, KeyGenerationFailedError> {
        let inner = self
            .x25519
            .named_group(group.algorithm())
            .expect("supported X25519 group");
        KeyExchange::start(&self.x25519, inner)
    }
}

impl Random for FixedCrypto {
    fn random<const N: usize>(&self) -> Result<[u8; N], RandomError> {
        let mut out = [0u8; N];
        let mut offset = 0;
        while offset < N {
            let chunk = self.next_u64().to_le_bytes();
            let take = (N - offset).min(chunk.len());
            out[offset..offset + take].copy_from_slice(&chunk[..take]);
            offset += take;
        }
        Ok(out)
    }
}

// ---- Cached test PKI & TLS configurations ----

pub type TlsSync = MutexSynchronization;
pub type TlsClock = Arc<ManualClock<TlsSync>>;

pub type FuzzVerifier = WebPkiVerifier<
    FixedCrypto,
    AnchorStore<TlsSync>,
    SpkiDistrustList<TlsSync>,
    NoRevocationCheck,
    EmbeddedSctPolicy<TlsSync>,
    TlsClock,
>;

pub type FuzzServerTickets =
    ZeroRttOnceTicketTable<&'static str, FixedCrypto, TlsClock, TlsSync, RandomState>;

pub type FuzzClientTickets = Arc<TakeOnceTicketMap<TlsClock, TlsSync, RandomState>>;

/// Captures 1-RTT application traffic secrets from `kasen_handshake::KeyLog`.
#[derive(Clone, Default)]
pub struct SecretCapture {
    inner: Arc<Mutex<CapturedSecrets>>,
}

#[derive(Default)]
struct CapturedSecrets {
    client_app_0: Option<Vec<u8>>,
    server_app_0: Option<Vec<u8>>,
}

impl SecretCapture {
    pub fn new() -> Self {
        memory::paused(|| Self {
            inner: Arc::new(Mutex::new(CapturedSecrets::default())),
        })
    }

    pub fn take_secrets(&self) -> Option<(TrafficSecret, TrafficSecret)> {
        memory::paused(|| {
            let guard = self.inner.lock().unwrap();
            let c = guard.client_app_0.as_ref()?;
            let s = guard.server_app_0.as_ref()?;
            Some((
                TrafficSecret::new(HashAlgorithm::Sha256, c).expect("SHA-256 secret"),
                TrafficSecret::new(HashAlgorithm::Sha256, s).expect("SHA-256 secret"),
            ))
        })
    }
}

impl KeyLog for SecretCapture {
    fn log(&self, label: KeyLogLabel, _client_random: &HelloRandom, secret: &[u8]) {
        memory::paused(|| {
            let mut guard = self.inner.lock().unwrap();
            match label {
                KeyLogLabel::ClientTrafficSecret0 => guard.client_app_0 = Some(secret.to_vec()),
                KeyLogLabel::ServerTrafficSecret0 => guard.server_app_0 = Some(secret.to_vec()),
                _ => {}
            }
        });
    }
}

pub type KasenServerConfig = ServerHandshakeConfiguration<
    FixedCrypto,
    PreferenceTable,
    FuzzServerTickets,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<Ed25519SigningKey>,
    NoCertificateRequest,
    TlsClock,
    SecretCapture,
    (),
    (),
>;

pub type KasenClientConfig = ClientHandshakeConfiguration<
    FixedCrypto,
    PreferenceOffering<TlsSync, RandomState>,
    FuzzClientTickets,
    FuzzVerifier,
    NoClientCertificate,
    TlsClock,
    SecretCapture,
    (),
>;

pub struct FuzzServerConfig(pub KasenServerConfig);
pub struct FuzzClientConfig(pub KasenClientConfig);

sakuya_test_support::handshake_types!(FuzzServerConfig, server KasenServerConfig);
sakuya_test_support::handshake_types!(FuzzClientConfig, client KasenClientConfig);

impl Deref for FuzzServerConfig {
    type Target = KasenServerConfig;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for FuzzServerConfig {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Deref for FuzzClientConfig {
    type Target = KasenClientConfig;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for FuzzClientConfig {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<C> sakuya_test_support::driving::TestHandshake<C> for FuzzServerConfig
where
    C: sakuya_connection::v1::handshake::HandshakeConnection + 'static,
    KasenServerConfig: sakuya_test_support::driving::TestHandshake<C>,
{
    fn run_direct(
        self,
        io: sakuya_connection_handshake::connection_io::HandshakeIo<C>,
    ) -> sakuya_test_support::driving::DirectFunction<C> {
        self.0.run_direct(io)
    }

    fn run_shared<S>(
        self,
        io: sakuya_connection_handshake::connection_io::SharedHandshakeIo<S>,
    ) -> sakuya_test_support::driving::SharedFunction
    where
        S: sakuya_connection::shared::SharedConnection<Composition = C> + 'static,
    {
        self.0.run_shared(io)
    }
}

impl<C> sakuya_test_support::driving::TestHandshake<C> for FuzzClientConfig
where
    C: sakuya_connection::v1::handshake::HandshakeConnection + 'static,
    KasenClientConfig: sakuya_test_support::driving::TestHandshake<C>,
{
    fn run_direct(
        self,
        io: sakuya_connection_handshake::connection_io::HandshakeIo<C>,
    ) -> sakuya_test_support::driving::DirectFunction<C> {
        self.0.run_direct(io)
    }

    fn run_shared<S>(
        self,
        io: sakuya_connection_handshake::connection_io::SharedHandshakeIo<S>,
    ) -> sakuya_test_support::driving::SharedFunction
    where
        S: sakuya_connection::shared::SharedConnection<Composition = C> + 'static,
    {
        self.0.run_shared(io)
    }
}

struct CachedPki {
    root_der: Vec<u8>,
    leaf_der: Bytes,
}

fn cached_pki() -> &'static CachedPki {
    static PKI: OnceLock<CachedPki> = OnceLock::new();
    PKI.get_or_init(|| {
        memory::paused(|| {
            let leaf_der = Bytes::from(sakuya_test_support::pki::leaf(2, 1, "example.com"));
            // Promote `Bytes` from unique to shared inside `paused` so its first
            // clone inside `server_tls_config` never charges the 24-byte shared
            // control block to a single SUT connection.
            let _ = leaf_der.clone();
            CachedPki {
                root_der: sakuya_test_support::pki::root(1),
                leaf_der,
            }
        })
    })
}

pub fn tls_now() -> UtcDateTime {
    UtcDateTime::UNIX_EPOCH + Duration::from_secs(1_793_750_400)
}

pub fn tls_clock() -> TlsClock {
    memory::paused(|| Arc::new(ManualClock::new(tls_now())))
}

fn alpn_h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).expect("valid ALPN")
}

pub fn server_tls_config(
    backend: FixedCrypto,
    clock: &TlsClock,
    key_log: SecretCapture,
) -> FuzzServerConfig {
    let pki = cached_pki();
    let tickets = ZeroRttOnceTicketTable::new(
        backend.clone(),
        Arc::clone(clock),
        2,
        TicketLifetime::new(3600).expect("valid lifetime"),
        true,
        16,
    );
    let mut targets = SniTargets::new();
    targets.insert("example.com", "web", vec![alpn_h3()]);
    FuzzServerConfig(ServerHandshakeConfiguration {
        backend,
        choice: PreferenceTable::new(
            vec![CipherSuite::TLS_AES_128_GCM_SHA256],
            vec![NamedGroup::X25519],
            GroupPreference::KeyShareFirst,
        ),
        tickets,
        layers: PassThroughLayers,
        targets,
        identity: CertifiedKey::new(vec![pki.leaf_der.clone()], sakuya_test_support::pki::key(2))
            .expect("valid test identity"),
        peer: NoCertificateRequest,
        clock: Arc::clone(clock),
        key_log,
        ticket_issue_failures: (),
        protocol_configuration: (),
        settings: ServerHandshakeSettings::default(),
    })
}

pub fn client_tls_config(
    backend: FixedCrypto,
    clock: &TlsClock,
    key_log: SecretCapture,
) -> FuzzClientConfig {
    let pki = cached_pki();
    let transparency = EmbeddedSctPolicy::with_list_age(
        LogList::new(Vec::new(), UtcDateTime::UNIX_EPOCH),
        Duration::ZERO,
        StaleLogListAction::SkipCheck,
    );
    let verifier = WebPkiVerifier::new(
        backend.clone(),
        AnchorStore::from_certificates([pki.root_der.as_slice()]).expect("valid anchor"),
        SpkiDistrustList::default(),
        NoRevocationCheck,
        transparency,
        Arc::clone(clock),
    );
    let tickets = Arc::new(TakeOnceTicketMap::new(
        Arc::clone(clock),
        Duration::from_secs(86_400),
        4,
    ));
    FuzzClientConfig(ClientHandshakeConfiguration {
        backend,
        offering: PreferenceOffering::new(
            vec![CipherSuite::TLS_AES_128_GCM_SHA256],
            vec![NamedGroup::X25519],
            vec![NamedGroup::X25519],
        )
        .expect("valid offering"),
        tickets,
        verifier,
        identity: NoClientCertificate,
        clock: Arc::clone(clock),
        key_log,
        protocol_configuration: (),
        target: ServerTarget::from_host_name("example.com").expect("valid SNI"),
        application_protocols: Some(ProtocolNameList::new(vec![alpn_h3()]).expect("valid ALPN")),
        settings: ClientHandshakeSettings::default(),
    })
}

// ---- Hostile-peer 1-RTT packet protection (single-path & multipath, multi-generation) ----

const AEAD: AeadAlgorithm = AeadAlgorithm::Aes128Gcm;

/// Multi-generation 1-RTT keys for one direction (either hostile-send or SUT-send).
pub struct OneRttDirection {
    hp: HeaderProtectionKey<AwsLcBackend, V1>,
    secrets: Vec<TrafficSecret>,
    single_keys: Vec<PacketKey<AwsLcBackend, V1>>,
    mp_keys: Vec<MultipathKey<AwsLcBackend, V1>>,
    multipath: bool,
}

impl OneRttDirection {
    pub fn new(initial: TrafficSecret, multipath: bool) -> Self {
        let hp = HeaderProtectionKey::derive(&AwsLcBackend, AEAD, &initial)
            .expect("AES-128-GCM HP supported");
        let single =
            PacketKey::derive(&AwsLcBackend, AEAD, &initial).expect("AES-128-GCM key supported");
        let mp = MultipathKey::derive(&AwsLcBackend, AEAD, &initial)
            .expect("AES-128-GCM MP key supported");
        Self {
            hp,
            secrets: vec![initial],
            single_keys: vec![single],
            mp_keys: vec![mp],
            multipath,
        }
    }

    pub fn ensure_generation(&mut self, generation: usize) {
        while self.secrets.len() <= generation {
            let prev = self.secrets.last().expect("at least generation 0");
            let next = next_traffic_secret(&AwsLcBackend, prev).expect("SHA-256 ku supported");
            let single = PacketKey::derive(&AwsLcBackend, AEAD, &next).expect("derive single");
            let mp = MultipathKey::derive(&AwsLcBackend, AEAD, &next).expect("derive mp");
            self.secrets.push(next);
            self.single_keys.push(single);
            self.mp_keys.push(mp);
        }
    }

    /// Seals a 1-RTT short header packet with arbitrary generation, key phase override,
    /// reserved bits, Fixed Bit clearing, packet number length, and optional AEAD tag corruption.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_short(
        &mut self,
        dcid: ConnectionId,
        path_id: PathId,
        packet_number: u64,
        pn_len: PacketNumberLength,
        generation: usize,
        key_phase_override: Option<KeyPhase>,
        reserved_bits: u8,
        clear_fixed_bit: bool,
        frames: &[u8],
        corrupt_tag: bool,
    ) -> Vec<u8> {
        self.ensure_generation(generation);
        let key_phase = key_phase_override.unwrap_or(if generation & 1 == 0 {
            KeyPhase::Zero
        } else {
            KeyPhase::One
        });
        // RFC 9001 §5.4.2 requires at least `pn_offset + 4 + 16` bytes for the
        // header-protection sample. Whenever `pn_len + frames.len() < 4`, upgrade
        // to a 4-byte PN instead of appending trailing 0x00 bytes (which would be
        // consumed as payload by length-less STREAM / DATAGRAM 0x30 frames).
        let pn_len = if pn_len.get() + frames.len() < 4 {
            PacketNumberLength::Four
        } else {
            pn_len
        };
        let header = ShortPacketHeader::new(false, key_phase, pn_len, dcid);
        let mut wire = Vec::with_capacity(1 + dcid.len() + 4 + frames.len() + AEAD_TAG_LEN + 4);
        write_short_packet_header(&mut wire, header);
        // Reserved bits occupy bits 3..=4 of the first byte (RFC 9000 §17.3.1).
        wire[0] |= (reserved_bits & 0b11) << 3;
        if clear_fixed_bit {
            wire[0] &= !0x40;
        }
        let pn_offset = wire.len();
        let pn_bytes = packet_number.to_be_bytes();
        wire.extend_from_slice(&pn_bytes[pn_bytes.len() - pn_len.get()..]);
        let payload_at = wire.len();
        wire.extend_from_slice(frames);
        wire.resize(wire.len() + AEAD_TAG_LEN, 0);
        let pn = PacketNumber::new(packet_number).expect("packet number in 62-bit range");
        if self.multipath {
            self.mp_keys[generation]
                .seal_on_path(path_id, pn, &mut wire, payload_at)
                .expect("seal multipath short packet");
        } else {
            self.single_keys[generation]
                .seal(pn, &mut wire, payload_at)
                .expect("seal single-path short packet");
        }
        if corrupt_tag && let Some(last) = wire.last_mut() {
            *last ^= 0xff;
        }
        self.hp.apply(&mut wire, pn_offset).expect("apply HP");
        wire
    }

    /// Attempts to open a 1-RTT short header packet sent by the SUT.
    ///
    /// Tries candidate generations matching the unprotected Key Phase bit around
    /// `hint_generation` (current, +1, -1, +2) so key updates initiated by the SUT
    /// are decoded automatically.
    pub fn open_short(
        &mut self,
        raw: &[u8],
        dcid_len: usize,
        path_id: PathId,
        largest_pn: Option<u64>,
        hint_generation: usize,
    ) -> Option<OpenedShortPacket> {
        let pn_offset = 1 + dcid_len;
        if raw.len() < pn_offset + 4 + AEAD_TAG_LEN {
            return None;
        }
        let mut buf = raw.to_vec();
        let trunc = self.hp.remove(&mut buf, pn_offset).ok()?;
        let first_byte = buf[0];
        let reserved_bits = (first_byte >> 3) & 0b11;
        let key_phase = if first_byte & 0x04 != 0 {
            KeyPhase::One
        } else {
            KeyPhase::Zero
        };
        let pn = trunc.decode(largest_pn.map(|p| PacketNumber::new(p).expect("62-bit PN")));
        let header_len = pn_offset + trunc.encoded_len().get();

        let target_parity = usize::from(key_phase == KeyPhase::One);
        let mut candidates = Vec::with_capacity(4);
        for g in [
            hint_generation,
            hint_generation + 1,
            hint_generation.saturating_sub(1),
            hint_generation + 2,
        ] {
            if g & 1 == target_parity && !candidates.contains(&g) {
                candidates.push(g);
            }
        }
        for g in candidates {
            self.ensure_generation(g);
            let mut attempt = buf.clone();
            let opened = if self.multipath {
                self.mp_keys[g].open_on_path(path_id, pn, &mut attempt, header_len)
            } else {
                self.single_keys[g].open(pn, &mut attempt, header_len)
            };
            if let Ok(plaintext) = opened {
                return Some(OpenedShortPacket {
                    fixed_bit: (first_byte & 0x40) != 0,
                    reserved_bits,
                    generation: g,
                    packet_number: pn.get(),
                    payload: plaintext.to_vec(),
                });
            }
        }
        None
    }
}

/// Decoded SUT 1-RTT packet used for wire-invariant inspection and ACK generation.
#[derive(Debug, Clone)]
pub struct OpenedShortPacket {
    pub fixed_bit: bool,
    pub reserved_bits: u8,
    pub generation: usize,
    pub packet_number: u64,
    pub payload: Vec<u8>,
}
