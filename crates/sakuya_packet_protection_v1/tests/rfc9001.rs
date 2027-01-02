//! The packet protection examples of RFC 9001 Appendix A, run through every
//! backend.

use std::cell::RefCell;
use std::rc::Rc;

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::{
    Aead, AeadAlgorithm, AeadInputTooLongError, AeadKey, AeadKeyLengthMismatchError, AeadOpenError,
    ExpandLength, Hash, HashAlgorithm, HeaderProtection, HeaderProtectionCipher, Hkdf, Issuer,
    Secret, Supported,
};

use sakuya_packet_protection_v1::backend::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, CryptoBackend, UnsupportedAlgorithmError,
};
use sakuya_packet_protection_v1::header_protection::{HeaderProtectionError, HeaderProtectionKey};
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, INITIAL_SALT, InitialSecrets};
use sakuya_packet_protection_v1::packet_key::{OpenPacketError, PacketKey, SealPacketError};
use sakuya_packet_protection_v1::packet_number::{PacketNumberLength, TruncatedPacketNumber};
use sakuya_packet_protection_v1::retry::{
    VerifyRetryIntegrityError, compute_retry_integrity_tag, verify_retry_integrity_tag,
};
use sakuya_packet_protection_v1::secret::next_traffic_secret;
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::packet_number::PacketNumber;

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert!(digits.len().is_multiple_of(2), "odd number of hex digits");
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn cid(text: &str) -> ConnectionId {
    ConnectionId::new(&hex(text)).unwrap()
}

fn pn(value: u64) -> PacketNumber {
    PacketNumber::new(value).unwrap()
}

/// What a [`Recording`] backend saw.
#[derive(Default)]
struct Log {
    expand_infos: Vec<Vec<u8>>,
    aead_keys: Vec<Vec<u8>>,
    header_protection_keys: Vec<Vec<u8>>,
    nonces: Vec<[u8; AEAD_NONCE_LEN]>,
}

/// Runs each named test case, a function generic over the backend, once with
/// every backend: as `ring::<case>` and `aws_lc::<case>`.
macro_rules! backend_tests {
    ($($case:ident),* $(,)?) => {
        mod ring {
            $(
                #[test]
                fn $case() {
                    super::$case(&nitori_crypto_ring::RingBackend);
                }
            )*
        }

        mod aws_lc {
            $(
                #[test]
                fn $case() {
                    super::$case(&nitori_crypto_aws_lc::AwsLcBackend);
                }
            )*
        }
    };
}

/// A backend, recording the inputs that derivation produces.
struct Recording<B> {
    inner: B,
    log: Rc<RefCell<Log>>,
}

impl<B> Recording<B> {
    fn new(inner: B) -> Self {
        Self {
            inner,
            log: Rc::default(),
        }
    }
}

struct RecordingAeadKey<K> {
    inner: K,
    log: Rc<RefCell<Log>>,
}

struct RecordingToken;

impl<B> Issuer for Recording<B> {
    type Token = RecordingToken;
}

impl<B: CryptoBackend> Hash for Recording<B> {
    type Running = B::Running;

    fn hash_algorithm(&self, algorithm: HashAlgorithm) -> Option<Supported<Self, HashAlgorithm>> {
        self.inner
            .hash_algorithm(algorithm)
            .map(|_| Supported::new(RecordingToken, algorithm))
    }

    fn start(&self, algorithm: Supported<Self, HashAlgorithm>) -> Self::Running {
        let inner = self
            .inner
            .hash_algorithm(algorithm.algorithm())
            .expect("inner supports hash algorithm");
        self.inner.start(inner)
    }
}

impl<B: CryptoBackend> Hkdf for Recording<B> {
    fn extract(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        salt: &[u8],
        ikm: &[u8],
    ) -> Secret {
        let inner = self
            .inner
            .hash_algorithm(algorithm.algorithm())
            .expect("inner supports hash algorithm");
        self.inner.extract(inner, salt, ikm)
    }

    fn expand(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        prk: &Secret,
        info: &[&[u8]],
        len: ExpandLength,
    ) -> Secret {
        self.log.borrow_mut().expand_infos.push(info.concat());
        let inner = self
            .inner
            .hash_algorithm(algorithm.algorithm())
            .expect("inner supports hash algorithm");
        self.inner.expand(inner, prk, info, len)
    }
}

impl<B: CryptoBackend> Aead for Recording<B> {
    type Key = RecordingAeadKey<B::Key>;

    fn aead_algorithm(&self, algorithm: AeadAlgorithm) -> Option<Supported<Self, AeadAlgorithm>> {
        self.inner
            .aead_algorithm(algorithm)
            .map(|_| Supported::new(RecordingToken, algorithm))
    }

    fn aead_key(
        &self,
        algorithm: Supported<Self, AeadAlgorithm>,
        key: &[u8],
    ) -> Result<Self::Key, AeadKeyLengthMismatchError> {
        self.log.borrow_mut().aead_keys.push(key.to_vec());
        let inner = self
            .inner
            .aead_algorithm(algorithm.algorithm())
            .expect("inner supports AEAD algorithm");
        Ok(RecordingAeadKey {
            inner: self.inner.aead_key(inner, key)?,
            log: Rc::clone(&self.log),
        })
    }
}

impl<B: CryptoBackend> HeaderProtection for Recording<B> {
    type Cipher = B::Cipher;

    fn header_protection_cipher(
        &self,
        algorithm: Supported<Self, AeadAlgorithm>,
        key: &[u8],
    ) -> Result<Self::Cipher, AeadKeyLengthMismatchError> {
        self.log
            .borrow_mut()
            .header_protection_keys
            .push(key.to_vec());
        let inner = self
            .inner
            .aead_algorithm(algorithm.algorithm())
            .expect("inner supports AEAD algorithm");
        self.inner.header_protection_cipher(inner, key)
    }
}

impl<K: AeadKey> AeadKey for RecordingAeadKey<K> {
    fn seal_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN], AeadInputTooLongError> {
        self.log.borrow_mut().nonces.push(*nonce);
        self.inner.seal_in_place(nonce, aad, in_out)
    }

    fn open_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<(), AeadOpenError> {
        self.log.borrow_mut().nonces.push(*nonce);
        self.inner.open_in_place(nonce, aad, in_out, tag)
    }
}

/// The key, IV and header protection key derived from `secret`, as the
/// backend received them.
fn derived_material<B: CryptoBackend + Clone>(
    backend: &B,
    aead: AeadAlgorithm,
    secret: &TrafficSecret,
) -> (Vec<u8>, [u8; 12], Vec<u8>) {
    let recording = Recording::new(backend.clone());
    let key = PacketKey::derive(&recording, aead, secret).unwrap();
    HeaderProtectionKey::derive(&recording, aead, secret).unwrap();
    // Packet number zero leaves the IV as the nonce.
    let mut packet = [0u8; 1 + AEAD_TAG_LEN];
    key.seal(PacketNumber::ZERO, &mut packet, 1).unwrap();
    let log = recording.log.borrow();
    (
        log.aead_keys[0].clone(),
        log.nonces[0],
        log.header_protection_keys[0].clone(),
    )
}

const CLIENT_DCID: &str = "8394c8f03e515708";

// RFC 9001 Appendix A.1.

fn a1_initial_secret<B: CryptoBackend + Clone>(backend: &B) {
    let sha256 = backend.hash_algorithm(HashAlgorithm::Sha256).unwrap();
    let initial_secret = backend.extract(sha256, &INITIAL_SALT, &hex(CLIENT_DCID));
    assert_eq!(
        initial_secret.as_bytes(),
        hex("7db5df06e7a69e432496adedb0085192 3595221596ae2ae9fb8115c1e9ed0a44")
    );
}

fn a1_client_and_server_initial_secrets<B: CryptoBackend + Clone>(backend: &B) {
    let recording = Recording::new(backend.clone());
    let secrets = InitialSecrets::derive(&recording, &cid(CLIENT_DCID)).unwrap();
    assert_eq!(secrets.client.hash(), HashAlgorithm::Sha256);
    assert_eq!(
        secrets.client.as_bytes(),
        hex("c00cf151ca5be075ed0ebfb5c80323c4 2d6b7db67881289af4008f1f6c357aea")
    );
    assert_eq!(
        secrets.server.as_bytes(),
        hex("3c199828fd139efd216c155ad844cc81 fb82fa8d7446fa7d78be803acdda951b")
    );
    let log = recording.log.borrow();
    assert_eq!(
        log.expand_infos,
        [
            hex("00200f746c73313320636c69656e7420696e00"),
            hex("00200f746c7331332073657276657220696e00"),
        ]
    );
}

fn a1_packet_protection_labels<B: CryptoBackend + Clone>(backend: &B) {
    let recording = Recording::new(backend.clone());
    let secrets = InitialSecrets::derive(backend, &cid(CLIENT_DCID)).unwrap();
    PacketKey::derive(&recording, INITIAL_AEAD, &secrets.client).unwrap();
    HeaderProtectionKey::derive(&recording, INITIAL_AEAD, &secrets.client).unwrap();
    let log = recording.log.borrow();
    assert_eq!(
        log.expand_infos,
        [
            hex("00100e746c7331332071756963206b657900"),
            hex("000c0d746c733133207175696320697600"),
            hex("00100d746c733133207175696320687000"),
        ]
    );
}

fn a1_client_keys<B: CryptoBackend + Clone>(backend: &B) {
    let secrets = InitialSecrets::derive(backend, &cid(CLIENT_DCID)).unwrap();
    let (key, iv, hp) = derived_material(backend, INITIAL_AEAD, &secrets.client);
    assert_eq!(key, hex("1f369613dd76d5467730efcbe3b1a22d"));
    assert_eq!(iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
    assert_eq!(hp, hex("9f50449e04a0e810283a1e9933adedd2"));
}

fn a1_server_keys<B: CryptoBackend + Clone>(backend: &B) {
    let secrets = InitialSecrets::derive(backend, &cid(CLIENT_DCID)).unwrap();
    let (key, iv, hp) = derived_material(backend, INITIAL_AEAD, &secrets.server);
    assert_eq!(key, hex("cf3a5331653c364c88f0f379b6067e37"));
    assert_eq!(iv.to_vec(), hex("0ac1493ca1905853b0bba03e"));
    assert_eq!(hp, hex("c206b8d9b9f0f37644430b490eeaa314"));
}

// RFC 9001 Appendix A.2.

const CLIENT_CRYPTO_FRAME: &str = "
    060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
    04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
    616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
    04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
    baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
    0d0010000e0403050306030203080408 050806002d00020101001c0002400100
    3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
    75300901100f088394c8f03e51570806 048000ffff";

const CLIENT_HEADER: &str = "c300000001088394c8f03e5157080000449e00000002";

const CLIENT_PACKET: &str = "
    c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
    d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
    1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
    8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
    30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
    457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
    4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
    4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
    485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
    059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
    7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
    9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
    be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
    68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
    c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
    f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
    291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
    25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
    14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
    ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
    e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
    c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
    203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
    cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
    fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
    a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
    90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
    162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
    40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
    6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
    8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
    be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
    54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
    760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
    f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
    056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
    7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
    e221af44860018ab0856972e194cd934";

/// Offset of the Packet Number field in both Initial examples.
const INITIAL_PN_OFFSET: usize = 18;

fn client_payload() -> Vec<u8> {
    let mut payload = hex(CLIENT_CRYPTO_FRAME);
    payload.resize(1162, 0);
    payload
}

fn client_keys<B: CryptoBackend>(backend: &B) -> (PacketKey<B>, HeaderProtectionKey<B>) {
    let secrets = InitialSecrets::derive(backend, &cid(CLIENT_DCID)).unwrap();
    (
        PacketKey::derive(backend, INITIAL_AEAD, &secrets.client).unwrap(),
        HeaderProtectionKey::derive(backend, INITIAL_AEAD, &secrets.client).unwrap(),
    )
}

fn a2_client_initial_mask<B: CryptoBackend + Clone>(backend: &B) {
    let aead = backend.aead_algorithm(INITIAL_AEAD).unwrap();
    let cipher = backend
        .header_protection_cipher(aead, &hex("9f50449e04a0e810283a1e9933adedd2"))
        .unwrap();
    let sample: [u8; 16] = hex("d1b1c98dd7689fb8ec11d242b123dc9b").try_into().unwrap();
    assert_eq!(cipher.mask(&sample).to_vec(), hex("437b9aec36"));
}

fn a2_client_initial_protect<B: CryptoBackend + Clone>(backend: &B) {
    let (key, hp) = client_keys(backend);
    let header = hex(CLIENT_HEADER);
    let mut packet = header.clone();
    packet.extend(client_payload());
    packet.extend([0; AEAD_TAG_LEN]);
    assert_eq!(packet.len(), 1200);

    key.seal(pn(2), &mut packet, header.len()).unwrap();
    hp.apply(&mut packet, INITIAL_PN_OFFSET).unwrap();
    assert_eq!(packet, hex(CLIENT_PACKET));
}

fn a2_client_initial_unprotect<B: CryptoBackend + Clone>(backend: &B) {
    let (key, hp) = client_keys(backend);
    let mut packet = hex(CLIENT_PACKET);

    let truncated = hp.remove(&mut packet, INITIAL_PN_OFFSET).unwrap();
    assert_eq!(truncated.encoded_len(), PacketNumberLength::Four);
    assert_eq!(truncated.as_bytes(), [0, 0, 0, 2]);
    let header_len = INITIAL_PN_OFFSET + truncated.encoded_len().get();
    assert_eq!(packet[..header_len], hex(CLIENT_HEADER));

    let packet_number = truncated.decode(None);
    assert_eq!(packet_number, pn(2));
    let payload = key.open(packet_number, &mut packet, header_len).unwrap();
    assert_eq!(payload, client_payload());
}

// RFC 9001 Appendix A.3.

const SERVER_PAYLOAD: &str = "
    02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
    88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
    0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
    020304";

const SERVER_HEADER: &str = "c1000000010008f067a5502a4262b50040750001";

const SERVER_PACKET: &str = "
    cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
    5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
    dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
    022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
    2158407dd074ee";

fn server_keys<B: CryptoBackend>(backend: &B) -> (PacketKey<B>, HeaderProtectionKey<B>) {
    let secrets = InitialSecrets::derive(backend, &cid(CLIENT_DCID)).unwrap();
    (
        PacketKey::derive(backend, INITIAL_AEAD, &secrets.server).unwrap(),
        HeaderProtectionKey::derive(backend, INITIAL_AEAD, &secrets.server).unwrap(),
    )
}

fn a3_server_initial_mask<B: CryptoBackend + Clone>(backend: &B) {
    let aead = backend.aead_algorithm(INITIAL_AEAD).unwrap();
    let cipher = backend
        .header_protection_cipher(aead, &hex("c206b8d9b9f0f37644430b490eeaa314"))
        .unwrap();
    let sample: [u8; 16] = hex("2cd0991cd25b0aac406a5816b6394100").try_into().unwrap();
    assert_eq!(cipher.mask(&sample).to_vec(), hex("2ec0d8356a"));
}

fn a3_server_initial_protect<B: CryptoBackend + Clone>(backend: &B) {
    let (key, hp) = server_keys(backend);
    let header = hex(SERVER_HEADER);
    let mut packet = header.clone();
    packet.extend(hex(SERVER_PAYLOAD));
    packet.extend([0; AEAD_TAG_LEN]);

    key.seal(pn(1), &mut packet, header.len()).unwrap();
    hp.apply(&mut packet, INITIAL_PN_OFFSET).unwrap();
    assert_eq!(packet, hex(SERVER_PACKET));
}

fn a3_server_initial_unprotect<B: CryptoBackend + Clone>(backend: &B) {
    let (key, hp) = server_keys(backend);
    let mut packet = hex(SERVER_PACKET);

    let truncated = hp.remove(&mut packet, INITIAL_PN_OFFSET).unwrap();
    assert_eq!(truncated.encoded_len(), PacketNumberLength::Two);
    assert_eq!(truncated.value(), 1);
    let header_len = INITIAL_PN_OFFSET + truncated.encoded_len().get();
    assert_eq!(packet[..header_len], hex(SERVER_HEADER));

    let packet_number = truncated.decode(None);
    assert_eq!(packet_number, pn(1));
    let payload = key.open(packet_number, &mut packet, header_len).unwrap();
    assert_eq!(payload, hex(SERVER_PAYLOAD));
}

// RFC 9001 Appendix A.4.

const RETRY_PACKET: &str = "
    ff000000010008f067a5502a4262b574 6f6b656e04a265ba2eff4d829058fb3f
    0f2496ba";

fn a4_retry_tag_compute<B: CryptoBackend + Clone>(backend: &B) {
    let packet = hex(RETRY_PACKET);
    let (retry_without_tag, tag) = packet.split_at(packet.len() - AEAD_TAG_LEN);
    let computed =
        compute_retry_integrity_tag(backend, &cid(CLIENT_DCID), retry_without_tag).unwrap();
    assert_eq!(computed, tag);
}

fn a4_retry_tag_verify<B: CryptoBackend + Clone>(backend: &B) {
    let packet = hex(RETRY_PACKET);
    verify_retry_integrity_tag(backend, &cid(CLIENT_DCID), &packet).unwrap();

    let mut corrupted = packet.clone();
    corrupted[10] ^= 0x01;
    assert!(matches!(
        verify_retry_integrity_tag(backend, &cid(CLIENT_DCID), &corrupted),
        Err(VerifyRetryIntegrityError::Authentication { .. })
    ));

    let other_odcid = cid("8394c8f03e515709");
    assert!(matches!(
        verify_retry_integrity_tag(backend, &other_odcid, &packet),
        Err(VerifyRetryIntegrityError::Authentication { .. })
    ));
}

fn retry_rejects_malformed_inputs<B: CryptoBackend + Clone>(backend: &B) {
    let packet = hex(RETRY_PACKET);
    assert!(matches!(
        verify_retry_integrity_tag(backend, &cid(CLIENT_DCID), &packet[..15]),
        Err(VerifyRetryIntegrityError::PacketTooShort { source }) if source.packet_len() == 15
    ));
    assert!(matches!(
        verify_retry_integrity_tag(backend, &cid(CLIENT_DCID), &[]),
        Err(VerifyRetryIntegrityError::PacketTooShort { source }) if source.packet_len() == 0
    ));
    // The shortest packet holds only a tag; it does not authenticate.
    assert!(matches!(
        verify_retry_integrity_tag(backend, &cid(CLIENT_DCID), &packet[..16]),
        Err(VerifyRetryIntegrityError::Authentication { .. })
    ));
}

// RFC 9001 Appendix A.5.

const CHACHA_SECRET: &str = "9ac312a7f877468ebe69422748ad00a1 5443f18203a07d6060f688f30f21632b";
const CHACHA_PN: u64 = 654_360_564;
const CHACHA_HEADER: &str = "4200bff4";
const CHACHA_PACKET: &str = "4cfe4189655e5cd55c41f69080575d7999c25a5bfb";

fn chacha_secret() -> TrafficSecret {
    TrafficSecret::new(HashAlgorithm::Sha256, &hex(CHACHA_SECRET)).unwrap()
}

fn a5_chacha20_keys<B: CryptoBackend + Clone>(backend: &B) {
    let (key, iv, hp) =
        derived_material(backend, AeadAlgorithm::ChaCha20Poly1305, &chacha_secret());
    assert_eq!(
        key,
        hex("c6d98ff3441c3fe1b2182094f69caa2e d4b716b65488960a7a984979fb23e1c8")
    );
    assert_eq!(iv.to_vec(), hex("e0459b3474bdd0e44a41c144"));
    assert_eq!(
        hp,
        hex("25a282b9e82f06f21f488917a4fc8f1b 73573685608597d0efcb076b0ab7a7a4")
    );
}

fn a5_key_update_secret<B: CryptoBackend + Clone>(backend: &B) {
    let recording = Recording::new(backend.clone());
    let next = next_traffic_secret(&recording, &chacha_secret()).unwrap();
    assert_eq!(next.hash(), HashAlgorithm::Sha256);
    assert_eq!(
        next.as_bytes(),
        hex("1223504755036d556342ee9361d25342 1a826c9ecdf3c7148684b36b714881f9")
    );
    // HkdfLabel for "quic ku" with a 32-byte output.
    assert_eq!(
        recording.log.borrow().expand_infos,
        [[&[0x00, 0x20, 0x0d][..], b"tls13 quic ku", &[0x00]].concat()]
    );
}

fn a5_chacha20_mask<B: CryptoBackend + Clone>(backend: &B) {
    let (_, _, hp) = derived_material(backend, AeadAlgorithm::ChaCha20Poly1305, &chacha_secret());
    let aead = backend
        .aead_algorithm(AeadAlgorithm::ChaCha20Poly1305)
        .unwrap();
    let cipher = backend.header_protection_cipher(aead, &hp).unwrap();
    let sample: [u8; 16] = hex("5e5cd55c41f69080575d7999c25a5bfb").try_into().unwrap();
    assert_eq!(cipher.mask(&sample).to_vec(), hex("aefefe7d03"));
}

fn a5_chacha20_short_header_protect<B: CryptoBackend + Clone>(backend: &B) {
    let secret = chacha_secret();
    let recording = Recording::new(backend.clone());
    let key = PacketKey::derive(&recording, AeadAlgorithm::ChaCha20Poly1305, &secret).unwrap();
    let hp =
        HeaderProtectionKey::derive(&recording, AeadAlgorithm::ChaCha20Poly1305, &secret).unwrap();
    let truncated = TruncatedPacketNumber::new(0x00bff4, PacketNumberLength::Three).unwrap();
    assert_eq!(truncated.as_bytes(), [0x00, 0xbf, 0xf4]);

    let header = hex(CHACHA_HEADER);
    let mut packet = header.clone();
    packet.push(0x01);
    packet.extend([0; AEAD_TAG_LEN]);
    key.seal(pn(CHACHA_PN), &mut packet, header.len()).unwrap();
    assert_eq!(
        recording.log.borrow().nonces,
        [<[u8; 12]>::try_from(hex("e0459b3474bdd0e46d417eb0")).unwrap()]
    );
    assert_eq!(
        packet[header.len()..],
        hex("655e5cd55c41f69080575d7999c25a5bfb")
    );

    hp.apply(&mut packet, 1).unwrap();
    assert_eq!(packet, hex(CHACHA_PACKET));
}

fn a5_chacha20_short_header_unprotect<B: CryptoBackend + Clone>(backend: &B) {
    let secret = chacha_secret();
    let key = PacketKey::derive(backend, AeadAlgorithm::ChaCha20Poly1305, &secret).unwrap();
    let hp =
        HeaderProtectionKey::derive(backend, AeadAlgorithm::ChaCha20Poly1305, &secret).unwrap();
    let mut packet = hex(CHACHA_PACKET);

    let truncated = hp.remove(&mut packet, 1).unwrap();
    assert_eq!(truncated.encoded_len(), PacketNumberLength::Three);
    assert_eq!(truncated.value(), 0x00bff4);
    assert_eq!(packet[..4], hex(CHACHA_HEADER));

    let packet_number = truncated.decode(Some(pn(CHACHA_PN - 1)));
    assert_eq!(packet_number, pn(CHACHA_PN));
    let payload = key.open(packet_number, &mut packet, 4).unwrap();
    assert_eq!(payload, [0x01]);
}

fn key_update_keeps_header_protection_key<B: CryptoBackend + Clone>(backend: &B) {
    let secret = chacha_secret();
    let aead = AeadAlgorithm::ChaCha20Poly1305;
    let next = next_traffic_secret(backend, &secret).unwrap();
    let old_key = PacketKey::derive(backend, aead, &secret).unwrap();
    let new_key = PacketKey::derive(backend, aead, &next).unwrap();
    let hp = HeaderProtectionKey::derive(backend, aead, &secret).unwrap();

    // The next generation's key and IV come from the next secret.
    let (key_bytes, iv, _) = derived_material(backend, aead, &next);
    let sha256 = backend.hash_algorithm(HashAlgorithm::Sha256).unwrap();
    let prk = Secret::new(next.as_bytes()).unwrap();
    let expected_key = backend.expand(
        sha256,
        &prk,
        &[&[0, 32, 14], b"tls13 quic key", &[0]],
        ExpandLength::new(32).unwrap(),
    );
    let expected_iv = backend.expand(
        sha256,
        &prk,
        &[&[0, 12, 13], b"tls13 quic iv", &[0]],
        ExpandLength::new(12).unwrap(),
    );
    assert_eq!(key_bytes, expected_key.as_bytes());
    assert_eq!(iv, expected_iv.as_bytes());

    // A packet sealed with the new key is unmasked with the unchanged header
    // protection key and opens only with the new key.
    let header = hex("4600bff5");
    let mut sealed = header.clone();
    sealed.extend([0x01, 0x00, 0x00]);
    sealed.extend([0; AEAD_TAG_LEN]);
    new_key
        .seal(pn(CHACHA_PN + 1), &mut sealed, header.len())
        .unwrap();
    hp.apply(&mut sealed, 1).unwrap();

    let mut packet = sealed.clone();
    let truncated = hp.remove(&mut packet, 1).unwrap();
    assert_eq!(packet[..4], header);
    let packet_number = truncated.decode(Some(pn(CHACHA_PN)));
    assert_eq!(packet_number, pn(CHACHA_PN + 1));
    assert!(matches!(
        old_key.open(packet_number, &mut packet, 4),
        Err(OpenPacketError::Authentication { .. })
    ));

    let mut packet = sealed.clone();
    hp.remove(&mut packet, 1).unwrap();
    assert_eq!(
        new_key.open(packet_number, &mut packet, 4).unwrap(),
        [0x01, 0x00, 0x00]
    );
}

// RFC 9001 §5.4.1: which bits of the first byte header protection covers. The
// masks of the Appendix A long header examples have their 0x10 bit clear, so
// those examples do not tell four protected bits from five.

fn header_protection_covers_four_bits_of_long_and_five_of_short_headers<
    B: CryptoBackend + Clone,
>(
    backend: &B,
) {
    let (_, hp) = client_keys(backend);
    for (first, protected) in [(0xc0u8, 0x0fu8), (0x40, 0x1f)] {
        let mut changed = 0;
        for sample in 0..=255u8 {
            let mut packet = vec![first];
            packet.resize(1 + 4 + 16, sample);
            hp.apply(&mut packet, 1).unwrap();
            assert_eq!(packet[0] & !protected, first & !protected);
            changed |= packet[0] ^ first;
        }
        assert_eq!(changed, protected, "{first:#x}");
    }
}

// Behaviour on failure.

fn failed_open_overwrites_payload<B: CryptoBackend + Clone>(backend: &B) {
    let (key, hp) = client_keys(backend);
    let received = hex(CLIENT_PACKET);
    let other_secrets = InitialSecrets::derive(backend, &cid("0001020304050607")).unwrap();
    let wrong_key = PacketKey::derive(backend, INITIAL_AEAD, &other_secrets.client).unwrap();

    let mut packet = received.clone();
    let truncated = hp.remove(&mut packet, INITIAL_PN_OFFSET).unwrap();
    let header_len = INITIAL_PN_OFFSET + truncated.encoded_len().get();
    let ciphertext_end = packet.len() - AEAD_TAG_LEN;
    assert!(matches!(
        wrong_key.open(pn(2), &mut packet, header_len),
        Err(OpenPacketError::Authentication { .. })
    ));
    // The ciphertext is gone: the backend zeroed the region it decrypted. The
    // header and the tag are untouched.
    assert_ne!(
        packet[header_len..ciphertext_end],
        received[header_len..ciphertext_end]
    );
    assert!(
        packet[header_len..ciphertext_end]
            .iter()
            .all(|&byte| byte == 0)
    );
    assert_eq!(packet[..header_len], hex(CLIENT_HEADER));
    assert_eq!(packet[ciphertext_end..], received[ciphertext_end..]);
    // Opening the same buffer with the right key now fails too.
    assert!(key.open(pn(2), &mut packet, header_len).is_err());

    // Rebuilt from the received datagram, the packet opens with the right key.
    let mut packet = received.clone();
    hp.remove(&mut packet, INITIAL_PN_OFFSET).unwrap();
    assert_eq!(
        key.open(pn(2), &mut packet, header_len).unwrap(),
        client_payload()
    );
}

fn failed_length_checks_leave_buffer_unchanged<B: CryptoBackend + Clone>(backend: &B) {
    let (key, hp) = client_keys(backend);
    let received = hex(CLIENT_PACKET);

    let mut short = received[..INITIAL_PN_OFFSET + 4 + 15].to_vec();
    assert!(matches!(
        hp.remove(&mut short, INITIAL_PN_OFFSET),
        Err(HeaderProtectionError::SampleOutOfBounds {
            pn_offset: INITIAL_PN_OFFSET,
            packet_len: 37
        })
    ));
    assert!(matches!(
        hp.apply(&mut short, INITIAL_PN_OFFSET),
        Err(HeaderProtectionError::SampleOutOfBounds { .. })
    ));
    assert_eq!(short, received[..37]);

    let mut packet = received.clone();
    assert!(matches!(
        hp.remove(&mut packet, 0),
        Err(HeaderProtectionError::PacketNumberOffsetZero)
    ));
    assert!(matches!(
        hp.remove(&mut packet, usize::MAX),
        Err(HeaderProtectionError::SampleOutOfBounds { .. })
    ));

    let mut tiny = received[..30].to_vec();
    assert!(matches!(
        key.open(pn(2), &mut tiny, 22),
        Err(OpenPacketError::PacketTooShort { .. })
    ));
    assert!(matches!(
        key.seal(pn(2), &mut tiny, 22),
        Err(SealPacketError::PacketTooShort { source })
            if (source.packet_len(), source.header_len()) == (30, 22)
    ));
    let mut tag_only = received[..16].to_vec();
    assert!(matches!(
        key.seal(pn(2), &mut tag_only, 1),
        Err(SealPacketError::PacketTooShort { .. })
    ));
    assert!(key.seal(pn(2), &mut tag_only, 0).is_ok());
    assert_eq!(tiny, received[..30]);
    assert_eq!(packet, received);
}

// Derivation lengths.

fn derivation_lengths_follow_the_cipher_suite<B: CryptoBackend + Clone>(backend: &B) {
    let suites = [
        (AeadAlgorithm::Aes128Gcm, HashAlgorithm::Sha256, 16, 32),
        (AeadAlgorithm::Aes256Gcm, HashAlgorithm::Sha384, 32, 48),
        (
            AeadAlgorithm::ChaCha20Poly1305,
            HashAlgorithm::Sha256,
            32,
            32,
        ),
    ];
    for (aead, hash, key_len, secret_len) in suites {
        assert_eq!(aead.key_len(), key_len);
        assert_eq!(hash.output_len(), secret_len);
        let secret = TrafficSecret::new(hash, &vec![0x5a; secret_len]).unwrap();
        assert_eq!(secret.as_bytes().len(), secret_len);
        assert_eq!(
            next_traffic_secret(backend, &secret)
                .unwrap()
                .as_bytes()
                .len(),
            secret_len
        );

        let (key, iv, hp) = derived_material(backend, aead, &secret);
        assert_eq!(key.len(), key_len, "{aead:?} key");
        assert_eq!(iv.len(), AEAD_NONCE_LEN, "{aead:?} iv");
        assert_eq!(hp.len(), key_len, "{aead:?} header protection key");

        // The derived keys protect a packet end to end.
        let packet_key = PacketKey::derive(backend, aead, &secret).unwrap();
        let hp_key = HeaderProtectionKey::derive(backend, aead, &secret).unwrap();
        let mut packet = vec![0x40, 0xaa, 0x07, 0x01, 0x00, 0x00, 0x00];
        packet.extend([0; AEAD_TAG_LEN]);
        let original = packet.clone();
        packet_key.seal(pn(7), &mut packet, 3).unwrap();
        hp_key.apply(&mut packet, 2).unwrap();
        let truncated = hp_key.remove(&mut packet, 2).unwrap();
        assert_eq!(truncated.decode(Some(pn(6))), pn(7));
        assert_eq!(
            packet_key.open(pn(7), &mut packet, 3).unwrap(),
            &original[3..7]
        );
    }
}

fn backend_rejects_wrong_lengths<B>(backend: &B)
where
    B: CryptoBackend<Key: core::fmt::Debug, Cipher: core::fmt::Debug>,
{
    let aes128 = backend.aead_algorithm(AeadAlgorithm::Aes128Gcm).unwrap();
    let error = backend.aead_key(aes128, &[0; 32]).unwrap_err();
    assert_eq!(
        (error.algorithm(), error.requested_len()),
        (AeadAlgorithm::Aes128Gcm, 32)
    );
    let chacha = backend
        .aead_algorithm(AeadAlgorithm::ChaCha20Poly1305)
        .unwrap();
    let error = backend.aead_key(chacha, &[0; 16]).unwrap_err();
    assert_eq!(
        (error.algorithm(), error.requested_len()),
        (AeadAlgorithm::ChaCha20Poly1305, 16)
    );
    let aes256 = backend.aead_algorithm(AeadAlgorithm::Aes256Gcm).unwrap();
    let error = backend
        .header_protection_cipher(aes256, &[0; 16])
        .unwrap_err();
    assert_eq!(
        (error.algorithm(), error.requested_len()),
        (AeadAlgorithm::Aes256Gcm, 16)
    );
}

/// RFC 9001 §5.8: the key and nonce of the Retry integrity tag are "quic key"
/// and "quic iv" of this secret.
fn retry_key_and_nonce_derive_from_published_secret<B: CryptoBackend + Clone>(backend: &B) {
    let secret = Secret::new(&[
        0xd9, 0xc9, 0x94, 0x3e, 0x61, 0x01, 0xfd, 0x20, 0x00, 0x21, 0x50, 0x6b, 0xcc, 0x02, 0x81,
        0x4c, 0x73, 0x03, 0x0f, 0x25, 0xc7, 0x9d, 0x71, 0xce, 0x87, 0x6e, 0xca, 0x87, 0x6e, 0x6f,
        0xca, 0x8e,
    ])
    .unwrap();
    let sha256 = backend.hash_algorithm(HashAlgorithm::Sha256).unwrap();
    let key = backend.expand(
        sha256,
        &secret,
        &[&[0, 16, 14], b"tls13 quic key", &[0]],
        ExpandLength::new(16).unwrap(),
    );
    let nonce = backend.expand(
        sha256,
        &secret,
        &[&[0, 12, 13], b"tls13 quic iv", &[0]],
        ExpandLength::new(12).unwrap(),
    );
    assert_eq!(
        key.as_bytes(),
        [
            0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68,
            0xc8, 0x4e,
        ]
    );
    assert_eq!(
        nonce.as_bytes(),
        [
            0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb
        ]
    );
}

backend_tests!(
    a1_initial_secret,
    a1_client_and_server_initial_secrets,
    a1_packet_protection_labels,
    a1_client_keys,
    a1_server_keys,
    a2_client_initial_mask,
    a2_client_initial_protect,
    a2_client_initial_unprotect,
    a3_server_initial_mask,
    a3_server_initial_protect,
    a3_server_initial_unprotect,
    a4_retry_tag_compute,
    a4_retry_tag_verify,
    retry_rejects_malformed_inputs,
    a5_chacha20_keys,
    a5_key_update_secret,
    a5_chacha20_mask,
    a5_chacha20_short_header_protect,
    a5_chacha20_short_header_unprotect,
    key_update_keeps_header_protection_key,
    header_protection_covers_four_bits_of_long_and_five_of_short_headers,
    failed_open_overwrites_payload,
    failed_length_checks_leave_buffer_unchanged,
    derivation_lengths_follow_the_cipher_suite,
    backend_rejects_wrong_lengths,
    retry_key_and_nonce_derive_from_published_secret,
);

/// The two backends agree on every operation, for inputs the RFC examples do
/// not cover.
#[test]
fn backends_agree() {
    use nitori_crypto_aws_lc::AwsLcBackend;
    use nitori_crypto_ring::RingBackend;

    let ring = RingBackend;
    let aws_lc = AwsLcBackend;
    let nonce = [0x5a; AEAD_NONCE_LEN];
    let aad = b"associated data of some length";
    let plaintext: Vec<u8> = (0..=199u8).collect();
    let sample = [0xc3; 16];

    for aead in [
        AeadAlgorithm::Aes128Gcm,
        AeadAlgorithm::Aes256Gcm,
        AeadAlgorithm::ChaCha20Poly1305,
    ] {
        let key_bytes: Vec<u8> = (0..aead.key_len() as u8).map(|i| i ^ 0x37).collect();
        let ring_aead = ring.aead_algorithm(aead).unwrap();
        let aws_lc_aead = aws_lc.aead_algorithm(aead).unwrap();
        let ring_key = ring.aead_key(ring_aead, &key_bytes).unwrap();
        let aws_lc_key = aws_lc.aead_key(aws_lc_aead, &key_bytes).unwrap();

        let mut by_ring = plaintext.clone();
        let ring_tag = ring_key.seal_in_place(&nonce, aad, &mut by_ring).unwrap();
        let mut by_aws_lc = plaintext.clone();
        let aws_lc_tag = aws_lc_key
            .seal_in_place(&nonce, aad, &mut by_aws_lc)
            .unwrap();
        assert_eq!(by_ring, by_aws_lc, "{aead:?} ciphertext");
        assert_eq!(ring_tag, aws_lc_tag, "{aead:?} tag");

        let mut opened = by_ring.clone();
        aws_lc_key
            .open_in_place(&nonce, aad, &mut opened, &ring_tag)
            .unwrap();
        assert_eq!(opened, plaintext, "{aead:?} aws-lc opens ring");
        let mut opened = by_aws_lc.clone();
        ring_key
            .open_in_place(&nonce, aad, &mut opened, &aws_lc_tag)
            .unwrap();
        assert_eq!(opened, plaintext, "{aead:?} ring opens aws-lc");

        assert_eq!(
            ring.header_protection_cipher(ring_aead, &key_bytes)
                .unwrap()
                .mask(&sample),
            aws_lc
                .header_protection_cipher(aws_lc_aead, &key_bytes)
                .unwrap()
                .mask(&sample),
            "{aead:?} header protection mask"
        );
    }

    for hash in [HashAlgorithm::Sha256, HashAlgorithm::Sha384] {
        let ring_hash = ring.hash_algorithm(hash).unwrap();
        let aws_lc_hash = aws_lc.hash_algorithm(hash).unwrap();
        let ring_prk = ring.extract(ring_hash, b"salt bytes", b"input keying material");
        let aws_lc_prk = aws_lc.extract(aws_lc_hash, b"salt bytes", b"input keying material");
        assert_eq!(
            ring_prk.as_bytes(),
            aws_lc_prk.as_bytes(),
            "{hash:?} extract"
        );

        let len = ExpandLength::new(64).unwrap();
        let by_ring = ring.expand(ring_hash, &ring_prk, &[b"label", b"context"], len);
        let by_aws_lc = aws_lc.expand(aws_lc_hash, &aws_lc_prk, &[b"label", b"context"], len);
        assert_eq!(by_ring.as_bytes(), by_aws_lc.as_bytes(), "{hash:?} expand");
    }
}

/// A backend supporting only SHA-256 and AES-GCM (omitting ChaCha20-Poly1305 and SHA-384).
struct AesSha256OnlyBackend<B>(B);

struct SubsetToken;

impl<B> Issuer for AesSha256OnlyBackend<B> {
    type Token = SubsetToken;
}

impl<B: CryptoBackend> Hash for AesSha256OnlyBackend<B> {
    type Running = B::Running;

    fn hash_algorithm(&self, algorithm: HashAlgorithm) -> Option<Supported<Self, HashAlgorithm>> {
        (algorithm == HashAlgorithm::Sha256).then(|| Supported::new(SubsetToken, algorithm))
    }

    fn start(&self, algorithm: Supported<Self, HashAlgorithm>) -> Self::Running {
        let inner = self.0.hash_algorithm(algorithm.algorithm()).unwrap();
        self.0.start(inner)
    }
}

impl<B: CryptoBackend> Hkdf for AesSha256OnlyBackend<B> {
    fn extract(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        salt: &[u8],
        ikm: &[u8],
    ) -> Secret {
        let inner = self.0.hash_algorithm(algorithm.algorithm()).unwrap();
        self.0.extract(inner, salt, ikm)
    }

    fn expand(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        prk: &Secret,
        info: &[&[u8]],
        len: ExpandLength,
    ) -> Secret {
        let inner = self.0.hash_algorithm(algorithm.algorithm()).unwrap();
        self.0.expand(inner, prk, info, len)
    }
}

impl<B: CryptoBackend> Aead for AesSha256OnlyBackend<B> {
    type Key = B::Key;

    fn aead_algorithm(&self, algorithm: AeadAlgorithm) -> Option<Supported<Self, AeadAlgorithm>> {
        matches!(
            algorithm,
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm
        )
        .then(|| Supported::new(SubsetToken, algorithm))
    }

    fn aead_key(
        &self,
        algorithm: Supported<Self, AeadAlgorithm>,
        key: &[u8],
    ) -> Result<Self::Key, AeadKeyLengthMismatchError> {
        let inner = self.0.aead_algorithm(algorithm.algorithm()).unwrap();
        self.0.aead_key(inner, key)
    }
}

impl<B: CryptoBackend> HeaderProtection for AesSha256OnlyBackend<B> {
    type Cipher = B::Cipher;

    fn header_protection_cipher(
        &self,
        algorithm: Supported<Self, AeadAlgorithm>,
        key: &[u8],
    ) -> Result<Self::Cipher, AeadKeyLengthMismatchError> {
        let inner = self.0.aead_algorithm(algorithm.algorithm()).unwrap();
        self.0.header_protection_cipher(inner, key)
    }
}

/// A backend supporting neither SHA-256 nor AES-128-GCM.
struct NoInitialSupportBackend<B>(B);

impl<B> Issuer for NoInitialSupportBackend<B> {
    type Token = SubsetToken;
}

impl<B: CryptoBackend> Hash for NoInitialSupportBackend<B> {
    type Running = B::Running;

    fn hash_algorithm(&self, algorithm: HashAlgorithm) -> Option<Supported<Self, HashAlgorithm>> {
        (algorithm == HashAlgorithm::Sha384).then(|| Supported::new(SubsetToken, algorithm))
    }

    fn start(&self, algorithm: Supported<Self, HashAlgorithm>) -> Self::Running {
        let inner = self.0.hash_algorithm(algorithm.algorithm()).unwrap();
        self.0.start(inner)
    }
}

impl<B: CryptoBackend> Hkdf for NoInitialSupportBackend<B> {
    fn extract(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        salt: &[u8],
        ikm: &[u8],
    ) -> Secret {
        let inner = self.0.hash_algorithm(algorithm.algorithm()).unwrap();
        self.0.extract(inner, salt, ikm)
    }

    fn expand(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        prk: &Secret,
        info: &[&[u8]],
        len: ExpandLength,
    ) -> Secret {
        let inner = self.0.hash_algorithm(algorithm.algorithm()).unwrap();
        self.0.expand(inner, prk, info, len)
    }
}

impl<B: CryptoBackend> Aead for NoInitialSupportBackend<B> {
    type Key = B::Key;

    fn aead_algorithm(&self, algorithm: AeadAlgorithm) -> Option<Supported<Self, AeadAlgorithm>> {
        (algorithm == AeadAlgorithm::Aes256Gcm).then(|| Supported::new(SubsetToken, algorithm))
    }

    fn aead_key(
        &self,
        algorithm: Supported<Self, AeadAlgorithm>,
        key: &[u8],
    ) -> Result<Self::Key, AeadKeyLengthMismatchError> {
        let inner = self.0.aead_algorithm(algorithm.algorithm()).unwrap();
        self.0.aead_key(inner, key)
    }
}

impl<B: CryptoBackend> HeaderProtection for NoInitialSupportBackend<B> {
    type Cipher = B::Cipher;

    fn header_protection_cipher(
        &self,
        algorithm: Supported<Self, AeadAlgorithm>,
        key: &[u8],
    ) -> Result<Self::Cipher, AeadKeyLengthMismatchError> {
        let inner = self.0.aead_algorithm(algorithm.algorithm()).unwrap();
        self.0.header_protection_cipher(inner, key)
    }
}

#[test]
fn unsupported_algorithms_return_error_instead_of_panicking() {
    let aes_sha256 = AesSha256OnlyBackend(nitori_crypto_aws_lc::AwsLcBackend);
    let sha256_secret = chacha_secret();
    let sha384_secret = TrafficSecret::new(HashAlgorithm::Sha384, &[0x5a; 48]).unwrap();

    assert_eq!(
        PacketKey::derive(&aes_sha256, AeadAlgorithm::ChaCha20Poly1305, &sha256_secret)
            .unwrap_err(),
        UnsupportedAlgorithmError::Aead {
            algorithm: AeadAlgorithm::ChaCha20Poly1305,
        }
    );
    assert_eq!(
        HeaderProtectionKey::derive(&aes_sha256, AeadAlgorithm::ChaCha20Poly1305, &sha256_secret)
            .unwrap_err(),
        UnsupportedAlgorithmError::Aead {
            algorithm: AeadAlgorithm::ChaCha20Poly1305,
        }
    );
    assert_eq!(
        PacketKey::derive(&aes_sha256, AeadAlgorithm::Aes256Gcm, &sha384_secret).unwrap_err(),
        UnsupportedAlgorithmError::Hash {
            algorithm: HashAlgorithm::Sha384,
        }
    );
    assert_eq!(
        HeaderProtectionKey::derive(&aes_sha256, AeadAlgorithm::Aes256Gcm, &sha384_secret)
            .unwrap_err(),
        UnsupportedAlgorithmError::Hash {
            algorithm: HashAlgorithm::Sha384,
        }
    );
    assert_eq!(
        next_traffic_secret(&aes_sha256, &sha384_secret).unwrap_err(),
        UnsupportedAlgorithmError::Hash {
            algorithm: HashAlgorithm::Sha384,
        }
    );

    let no_initial = NoInitialSupportBackend(nitori_crypto_aws_lc::AwsLcBackend);
    let dcid = cid(CLIENT_DCID);
    assert_eq!(
        InitialSecrets::derive(&no_initial, &dcid).unwrap_err(),
        UnsupportedAlgorithmError::Hash {
            algorithm: HashAlgorithm::Sha256,
        }
    );
    let retry_packet = hex(RETRY_PACKET);
    let (retry_without_tag, _) = retry_packet.split_at(retry_packet.len() - AEAD_TAG_LEN);
    assert_eq!(
        compute_retry_integrity_tag(&no_initial, &dcid, retry_without_tag).unwrap_err(),
        UnsupportedAlgorithmError::Aead {
            algorithm: AeadAlgorithm::Aes128Gcm,
        }
    );
    assert!(matches!(
        verify_retry_integrity_tag(&no_initial, &dcid, &retry_packet),
        Err(VerifyRetryIntegrityError::UnsupportedAlgorithm {
            source: UnsupportedAlgorithmError::Aead {
                algorithm: AeadAlgorithm::Aes128Gcm,
            },
        })
    ));
}
