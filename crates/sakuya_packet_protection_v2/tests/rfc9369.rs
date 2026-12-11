//! The packet protection examples of RFC 9369 Appendix A (A.1–A.5), plus
//! `V1OrV2` dispatch covering both QUIC v1 and v2, run through every backend.

use std::cell::RefCell;
use std::rc::Rc;

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::{
    Aead, AeadAlgorithm, AeadInputTooLongError, AeadKey, AeadKeyLengthMismatchError, AeadOpenError,
    ExpandLength, Hash, HashAlgorithm, HeaderProtection as NitoriHeaderProtection, Hkdf, Issuer,
    Secret, Supported,
};
use sakuya_packet_protection_v1::backend::{AEAD_NONCE_LEN, AEAD_TAG_LEN, CryptoBackend};
use sakuya_packet_protection_v1::header_protection::HeaderProtectionKey;
use sakuya_packet_protection_v1::initial::INITIAL_AEAD;
use sakuya_packet_protection_v1::packet_key::PacketKey;
use sakuya_packet_protection_v1::packet_number::{PacketNumberLength, TruncatedPacketNumber};
use sakuya_packet_protection_v1::secret::next_traffic_secret_for;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_packet_protection_v2::{INITIAL_SALT, RETRY_KEY, RETRY_NONCE, V1OrV2, V2};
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

#[derive(Default)]
struct Log {
    expand_infos: Vec<Vec<u8>>,
    aead_keys: Vec<Vec<u8>>,
    header_protection_keys: Vec<Vec<u8>>,
    nonces: Vec<[u8; AEAD_NONCE_LEN]>,
}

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

struct RecordingToken;

struct RecordingAeadKey<K> {
    inner: K,
    log: Rc<RefCell<Log>>,
}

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

impl<K: AeadKey> AeadKey for RecordingAeadKey<K> {
    fn seal_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN], AeadInputTooLongError> {
        self.log.borrow_mut().nonces.push(*nonce);
        self.inner.seal_in_place(nonce, aad, payload)
    }

    fn open_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        payload: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<(), AeadOpenError> {
        self.log.borrow_mut().nonces.push(*nonce);
        self.inner.open_in_place(nonce, aad, payload, tag)
    }
}

impl<B: CryptoBackend> NitoriHeaderProtection for Recording<B> {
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

const CLIENT_DCID_HEX: &str = "8394c8f03e515708";

fn a1_keys_and_labels<B: CryptoBackend + Clone>(backend: &B) {
    let client_dcid = cid(CLIENT_DCID_HEX);
    let rec = Recording::new(backend.clone());

    // Verify RFC 9369 A.1 salt & secrets for both V2 and V1OrV2::V2
    let version = V1OrV2::V2;
    let secrets = version.initial_secrets(&rec, &client_dcid).unwrap();
    let secrets_v2 = V2.initial_secrets(&rec, &client_dcid).unwrap();
    assert_eq!(secrets.client.as_bytes(), secrets_v2.client.as_bytes());
    assert_eq!(secrets.server.as_bytes(), secrets_v2.server.as_bytes());
    assert_eq!(
        secrets.client.as_bytes(),
        hex("14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b").as_slice()
    );
    assert_eq!(
        secrets.server.as_bytes(),
        hex("0263db1782731bf4588e7e4d93b7463907cb8cd8200b5da55a8bd488eafc37c1").as_slice()
    );

    let client_key = PacketKey::derive_for(version, &rec, INITIAL_AEAD, &secrets.client).unwrap();
    let _client_hp =
        HeaderProtectionKey::derive_for(version, &rec, INITIAL_AEAD, &secrets.client).unwrap();

    let server_key = PacketKey::derive_for(V2, &rec, INITIAL_AEAD, &secrets.server).unwrap();
    let _server_hp =
        HeaderProtectionKey::derive_for(V2, &rec, INITIAL_AEAD, &secrets.server).unwrap();

    {
        let log = rec.log.borrow();
        // Initial expansion labels: client in, server in (for V1OrV2::V2 and V2)
        assert_eq!(
            log.expand_infos[0],
            hex("00200f746c73313320636c69656e7420696e00")
        );
        assert_eq!(
            log.expand_infos[1],
            hex("00200f746c7331332073657276657220696e00")
        );
        assert_eq!(log.expand_infos[2], log.expand_infos[0]);
        assert_eq!(log.expand_infos[3], log.expand_infos[1]);
        // quicv2 key, quicv2 iv, quicv2 hp (client)
        assert_eq!(
            log.expand_infos[4],
            hex("001010746c73313320717569637632206b657900")
        );
        assert_eq!(
            log.expand_infos[5],
            hex("000c0f746c7331332071756963763220697600")
        );
        assert_eq!(
            log.expand_infos[6],
            hex("00100f746c7331332071756963763220687000")
        );

        // Client key & hp
        assert_eq!(log.aead_keys[0], hex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(
            log.header_protection_keys[0],
            hex("45b95e15235d6f45a6b19cbcb0294ba9")
        );
        // Server key & hp
        assert_eq!(log.aead_keys[1], hex("82db637861d55e1d011f19ea71d5d2a7"));
        assert_eq!(
            log.header_protection_keys[1],
            hex("edf6d05c83121201b436e16877593c3a")
        );
    }

    // Verify client and server IVs from RFC 9369 Appendix A.1 via pn(0) AEAD nonces
    let mut probe = vec![0u8; AEAD_TAG_LEN];
    client_key.seal(pn(0), &mut probe, 0).unwrap();
    server_key.seal(pn(0), &mut probe, 0).unwrap();
    {
        let log = rec.log.borrow();
        assert_eq!(log.nonces[0], hex("91f73e2351d8fa91660e909f").as_slice());
        assert_eq!(log.nonces[1], hex("dd13c276499c0249d3310652").as_slice());
    }

    // Also verify raw initial secret via HKDF-Extract(INITIAL_SALT, cid)
    let sha256 = rec.hash_algorithm(HashAlgorithm::Sha256).unwrap();
    let initial_secret = rec.extract(sha256, &INITIAL_SALT, client_dcid.as_bytes());
    assert_eq!(
        initial_secret.as_bytes(),
        hex("2062e8b3cd8d52092614b8071d0aa1fb7c2e3ac193f78b280e72d8f5751f6aba").as_slice()
    );
}

fn a2_client_initial<B: CryptoBackend>(backend: &B) {
    let client_dcid = cid(CLIENT_DCID_HEX);
    let secrets = V2.initial_secrets(backend, &client_dcid).unwrap();
    let key = PacketKey::derive_for(V2, backend, INITIAL_AEAD, &secrets.client).unwrap();
    let hp = HeaderProtectionKey::derive_for(V2, backend, INITIAL_AEAD, &secrets.client).unwrap();

    let header = hex("d36b3343cf088394c8f03e5157080000449e00000002");
    let mut payload = hex(
        "060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
         04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
         616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
         04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
         baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
         0d0010000e0403050306030203080408 050806002d00020101001c0002400100
         3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
         75300901100f088394c8f03e51570806 048000ffff",
    );
    payload.resize(1162, 0);

    let expected_packet = hex(
        "d76b3343cf088394c8f03e5157080000 449ea0c95e82ffe67b6abcdb4298b485
         dd04de806071bf03dceebfa162e75d6c 96058bdbfb127cdfcbf903388e99ad04
         9f9a3dd4425ae4d0992cfff18ecf0fdb 5a842d09747052f17ac2053d21f57c5d
         250f2c4f0e0202b70785b7946e992e58 a59ac52dea6774d4f03b55545243cf1a
         12834e3f249a78d395e0d18f4d766004 f1a2674802a747eaa901c3f10cda5500
         cb9122faa9f1df66c392079a1b40f0de 1c6054196a11cbea40afb6ef5253cd68
         18f6625efce3b6def6ba7e4b37a40f77 32e093daa7d52190935b8da58976ff33
         12ae50b187c1433c0f028edcc4c2838b 6a9bfc226ca4b4530e7a4ccee1bfa2a3
         d396ae5a3fb512384b2fdd851f784a65 e03f2c4fbe11a53c7777c023462239dd
         6f7521a3f6c7d5dd3ec9b3f233773d4b 46d23cc375eb198c63301c21801f6520
         bcfb7966fc49b393f0061d974a2706df 8c4a9449f11d7f3d2dcbb90c6b877045
         636e7c0c0fe4eb0f697545460c806910 d2c355f1d253bc9d2452aaa549e27a1f
         ac7cf4ed77f322e8fa894b6a83810a34 b361901751a6f5eb65a0326e07de7c12
         16ccce2d0193f958bb3850a833f7ae43 2b65bc5a53975c155aa4bcb4f7b2c4e5
         4df16efaf6ddea94e2c50b4cd1dfe060 17e0e9d02900cffe1935e0491d77ffb4
         fdf85290fdd893d577b1131a610ef6a5 c32b2ee0293617a37cbb08b847741c3b
         8017c25ca9052ca1079d8b78aebd4787 6d330a30f6a8c6d61dd1ab5589329de7
         14d19d61370f8149748c72f132f0fc99 f34d766c6938597040d8f9e2bb522ff9
         9c63a344d6a2ae8aa8e51b7b90a4a806 105fcbca31506c446151adfeceb51b91
         abfe43960977c87471cf9ad4074d30e1 0d6a7f03c63bd5d4317f68ff325ba3bd
         80bf4dc8b52a0ba031758022eb025cdd 770b44d6d6cf0670f4e990b22347a7db
         848265e3e5eb72dfe8299ad7481a4083 22cac55786e52f633b2fb6b614eaed18
         d703dd84045a274ae8bfa73379661388 d6991fe39b0d93debb41700b41f90a15
         c4d526250235ddcd6776fc77bc97e7a4 17ebcb31600d01e57f32162a8560cacc
         7e27a096d37a1a86952ec71bd89a3e9a 30a2a26162984d7740f81193e8238e61
         f6b5b984d4d3dfa033c1bb7e4f0037fe bf406d91c0dccf32acf423cfa1e70710
         10d3f270121b493ce85054ef58bada42 310138fe081adb04e2bd901f2f13458b
         3d6758158197107c14ebb193230cd115 7380aa79cae1374a7c1e5bbcb80ee23e
         06ebfde206bfb0fcbc0edc4ebec30966 1bdd908d532eb0c6adc38b7ca7331dce
         8dfce39ab71e7c32d318d136b6100671 a1ae6a6600e3899f31f0eed19e3417d1
         34b90c9058f8632c798d4490da498730 7cba922d61c39805d072b589bd52fdf1
         e86215c2d54e6670e07383a27bbffb5a ddf47d66aa85a0c6f9f32e59d85a44dd
         5d3b22dc2be80919b490437ae4f36a0a e55edf1d0b5cb4e9a3ecabee93dfc6e3
         8d209d0fa6536d27a5d6fbb17641cde2 7525d61093f1b28072d111b2b4ae5f89
         d5974ee12e5cf7d5da4d6a31123041f3 3e61407e76cffcdcfd7e19ba58cf4b53
         6f4c4938ae79324dc402894b44faf8af bab35282ab659d13c93f70412e85cb19
         9a37ddec600545473cfb5a05e08d0b20 9973b2172b4d21fb69745a262ccde96b
         a18b2faa745b6fe189cf772a9f84cbfc",
    );

    let header_len = header.len();
    let pn_offset = header_len - 4;
    let mut packet = Vec::with_capacity(header_len + payload.len() + AEAD_TAG_LEN);
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&payload);
    packet.resize(header_len + payload.len() + AEAD_TAG_LEN, 0);

    key.seal(pn(2), &mut packet, header_len).unwrap();
    hp.apply(&mut packet, pn_offset).unwrap();
    assert_eq!(packet, expected_packet);

    // Now unprotect using V1OrV2::V2
    let key_v12 =
        PacketKey::derive_for(V1OrV2::V2, backend, INITIAL_AEAD, &secrets.client).unwrap();
    let hp_v12 =
        HeaderProtectionKey::derive_for(V1OrV2::V2, backend, INITIAL_AEAD, &secrets.client)
            .unwrap();
    let truncated = hp_v12.remove(&mut packet, pn_offset).unwrap();
    assert_eq!(truncated.encoded_len(), PacketNumberLength::Four);
    let decoded_pn = truncated.decode(None);
    assert_eq!(decoded_pn, pn(2));
    assert_eq!(&packet[..header_len], &header);
    let opened = key_v12.open(decoded_pn, &mut packet, header_len).unwrap();
    assert_eq!(opened, payload.as_slice());
}

fn a3_server_initial<B: CryptoBackend>(backend: &B) {
    let client_dcid = cid(CLIENT_DCID_HEX);
    let secrets = V1OrV2::V2.initial_secrets(backend, &client_dcid).unwrap();
    let key = PacketKey::derive_for(V1OrV2::V2, backend, INITIAL_AEAD, &secrets.server).unwrap();
    let hp = HeaderProtectionKey::derive_for(V1OrV2::V2, backend, INITIAL_AEAD, &secrets.server)
        .unwrap();

    let header = hex("d16b3343cf0008f067a5502a4262b50040750001");
    let payload = hex(
        "02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
         88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
         0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
         020304",
    );
    let expected_packet = hex(
        "dc6b3343cf0008f067a5502a4262b500 4075d92faaf16f05d8a4398c47089698
         baeea26b91eb761d9b89237bbf872630 17915358230035f7fd3945d88965cf17
         f9af6e16886c61bfc703106fbaf3cb4c fa52382dd16a393e42757507698075b2
         c984c707f0a0812d8cd5a6881eaf21ce da98f4bd23f6fe1a3e2c43edd9ce7ca8
         4bed8521e2e140",
    );

    let header_len = header.len();
    let pn_offset = header_len - 2;
    let mut packet = Vec::with_capacity(header_len + payload.len() + AEAD_TAG_LEN);
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&payload);
    packet.resize(header_len + payload.len() + AEAD_TAG_LEN, 0);

    key.seal(pn(1), &mut packet, header_len).unwrap();
    hp.apply(&mut packet, pn_offset).unwrap();
    assert_eq!(packet, expected_packet);

    let key_v2 = PacketKey::derive_for(V2, backend, INITIAL_AEAD, &secrets.server).unwrap();
    let hp_v2 =
        HeaderProtectionKey::derive_for(V2, backend, INITIAL_AEAD, &secrets.server).unwrap();
    let truncated = hp_v2.remove(&mut packet, pn_offset).unwrap();
    assert_eq!(truncated.encoded_len(), PacketNumberLength::Two);
    let decoded_pn = truncated.decode(None);
    assert_eq!(decoded_pn, pn(1));
    assert_eq!(&packet[..header_len], &header);
    let opened = key_v2.open(decoded_pn, &mut packet, header_len).unwrap();
    assert_eq!(opened, payload.as_slice());
}

fn a4_retry<B: CryptoBackend + Clone>(backend: &B) {
    let client_dcid = cid(CLIENT_DCID_HEX);
    let retry_packet =
        hex("cf6b3343cf0008f067a5502a4262b574 6f6b656ec8646ce8bfe33952d9555436 65dcc7b6");
    let (retry_without_tag, expected_tag) =
        retry_packet.split_at(retry_packet.len() - AEAD_TAG_LEN);

    for compute_tag in [
        V2.compute_retry_integrity_tag(backend, &client_dcid, retry_without_tag)
            .unwrap(),
        V1OrV2::V2
            .compute_retry_integrity_tag(backend, &client_dcid, retry_without_tag)
            .unwrap(),
    ] {
        assert_eq!(compute_tag, expected_tag);
    }

    V2.verify_retry_integrity_tag(backend, &client_dcid, &retry_packet)
        .unwrap();
    V1OrV2::V2
        .verify_retry_integrity_tag(backend, &client_dcid, &retry_packet)
        .unwrap();

    // Tampered tag fails verification
    let mut bad = retry_packet.clone();
    bad[retry_packet.len() - 1] ^= 1;
    assert!(
        V2.verify_retry_integrity_tag(backend, &client_dcid, &bad)
            .is_err()
    );

    // RFC 9369 §3.3.3: RETRY_KEY and RETRY_NONCE derive from the published secret
    let retry_secret_bytes =
        hex("c4dd2484d681aefa4ff4d69c2c20299984a765a5d3c31982f38fc74162155e9f");
    let secret = TrafficSecret::new(HashAlgorithm::Sha256, &retry_secret_bytes).unwrap();
    let rec = Recording::new(backend.clone());
    let _ = PacketKey::derive_for(V2, &rec, INITIAL_AEAD, &secret).unwrap();
    let log = rec.log.borrow();
    assert_eq!(log.aead_keys[0], RETRY_KEY);
    // Extract the derived IV by encrypting 0 bytes at pn=0? Or derive via next/expand:
    // Actually `expand_infos` and `aead_keys` recorded key, and encrypting with pn=0 records IV directly!
    drop(log);
    let key = PacketKey::derive_for(V2, &rec, INITIAL_AEAD, &secret).unwrap();
    let mut buf = vec![0u8; AEAD_TAG_LEN];
    key.seal(pn(0), &mut buf, 0).unwrap();
    assert_eq!(rec.log.borrow().nonces[0], RETRY_NONCE);
}

fn a5_chacha20_short_header<B: CryptoBackend + Clone>(backend: &B) {
    let secret_bytes = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    let secret = TrafficSecret::new(HashAlgorithm::Sha256, &secret_bytes).unwrap();

    let rec = Recording::new(backend.clone());
    let key = PacketKey::derive_for(V2, &rec, AeadAlgorithm::ChaCha20Poly1305, &secret).unwrap();
    let hp = HeaderProtectionKey::derive_for(V2, &rec, AeadAlgorithm::ChaCha20Poly1305, &secret)
        .unwrap();
    let ku = V2.next_traffic_secret(&rec, &secret).unwrap();
    assert_eq!(
        ku.as_bytes(),
        hex("c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88").as_slice()
    );
    assert_eq!(
        next_traffic_secret_for(V1OrV2::V2, backend, &secret)
            .unwrap()
            .as_bytes(),
        ku.as_bytes()
    );

    let packet_number = pn(654_360_564);
    let truncated = TruncatedPacketNumber::encode(packet_number, Some(pn(654_311_424))).unwrap();
    assert_eq!(truncated.as_bytes(), hex("00bff4").as_slice());

    let header = hex("4200bff4");
    let plaintext = hex("01");
    let expected_packet = hex("5558b1c60ae7b6b932bc27d786f4bc2bb20f2162ba");

    let header_len = header.len();
    let pn_offset = 1;
    let mut packet = Vec::with_capacity(header_len + plaintext.len() + AEAD_TAG_LEN);
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&plaintext);
    packet.resize(header_len + plaintext.len() + AEAD_TAG_LEN, 0);

    key.seal(packet_number, &mut packet, header_len).unwrap();
    assert_eq!(
        &packet[header_len..],
        hex("0ae7b6b932bc27d786f4bc2bb20f2162ba").as_slice()
    );
    hp.apply(&mut packet, pn_offset).unwrap();
    assert_eq!(packet, expected_packet);

    {
        let log = rec.log.borrow();
        assert_eq!(
            log.aead_keys[0],
            hex("3bfcddd72bcf02541d7fa0dd1f5f9eeea817e09a6963a0e6c7df0f9a1bab90f2")
        );
        assert_eq!(
            log.header_protection_keys[0],
            hex("d659760d2ba434a226fd37b35c69e2da8211d10c4f12538787d65645d5d1b8e2")
        );
        assert_eq!(log.nonces[0], hex("a6b5bc6ab7dafce328ff4a29").as_slice());
    }

    let removed = hp.remove(&mut packet, pn_offset).unwrap();
    assert_eq!(removed.encoded_len(), PacketNumberLength::Three);
    assert_eq!(removed.decode(Some(pn(654_311_424))), packet_number);
    let opened = key.open(packet_number, &mut packet, header_len).unwrap();
    assert_eq!(opened, plaintext.as_slice());
}

fn v1_or_v2_dispatches_v1_too<B: CryptoBackend>(backend: &B) {
    use sakuya_wire_v1::header::V1;

    let client_dcid = cid(CLIENT_DCID_HEX);
    let secrets = V1OrV2::V1.initial_secrets(backend, &client_dcid).unwrap();
    let v1_secrets = V1.initial_secrets(backend, &client_dcid).unwrap();
    assert_eq!(secrets.client.as_bytes(), v1_secrets.client.as_bytes());
    assert_eq!(secrets.server.as_bytes(), v1_secrets.server.as_bytes());

    let key = PacketKey::derive_for(V1OrV2::V1, backend, INITIAL_AEAD, &secrets.client).unwrap();
    let hp = HeaderProtectionKey::derive_for(V1OrV2::V1, backend, INITIAL_AEAD, &secrets.client)
        .unwrap();
    assert_eq!(key.version(), V1OrV2::V1);
    assert_eq!(hp.version(), V1OrV2::V1);

    let mut packet = vec![0xc3, 0, 0, 0, 1, 8];
    packet.extend_from_slice(client_dcid.as_bytes());
    packet.extend_from_slice(&[0, 0, 0x40, 24, 0, 0, 0, 2]);
    let header_len = packet.len();
    let pn_offset = header_len - 4;
    packet.push(0x01); // PING
    packet.resize(header_len + 4 + AEAD_TAG_LEN, 0);
    let mut v1_packet = packet.clone();

    key.seal(pn(2), &mut packet, header_len).unwrap();
    hp.apply(&mut packet, pn_offset).unwrap();

    let v1_key = PacketKey::derive(backend, INITIAL_AEAD, &v1_secrets.client).unwrap();
    let v1_hp = HeaderProtectionKey::derive(backend, INITIAL_AEAD, &v1_secrets.client).unwrap();
    v1_key.seal(pn(2), &mut v1_packet, header_len).unwrap();
    v1_hp.apply(&mut v1_packet, pn_offset).unwrap();
    assert_eq!(packet, v1_packet);

    let truncated = hp.remove(&mut packet, pn_offset).unwrap();
    let decoded = truncated.decode(None);
    assert_eq!(decoded, pn(2));
    let opened = key.open(decoded, &mut packet, header_len).unwrap();
    assert_eq!(opened[0], 0x01);

    // Retry tag via V1OrV2::V1 matches V1
    let retry_without_tag = b"\xff\x00\x00\x00\x01\x00\x04\x01\x02\x03\x04tok";
    assert_eq!(
        V1OrV2::V1
            .compute_retry_integrity_tag(backend, &client_dcid, retry_without_tag)
            .unwrap(),
        V1.compute_retry_integrity_tag(backend, &client_dcid, retry_without_tag)
            .unwrap(),
    );
}

backend_tests!(
    a1_keys_and_labels,
    a2_client_initial,
    a3_server_initial,
    a4_retry,
    a5_chacha20_short_header,
    v1_or_v2_dispatches_v1_too,
);
