use core::fmt::Debug;

use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_packet_protection_v1::{
    backend::{CryptoBackend, UnsupportedAlgorithmError},
    initial::InitialSecrets,
    packet_key::PacketKey,
    retry::VerifyRetryIntegrityError,
    secret::next_traffic_secret_for,
    version::{VersionCryptoLabels, VersionProtection},
};
use sakuya_wire::version::Version;
use sakuya_wire_v1::{
    header::{LongHeaderVersion, LongPacketType, V1, VersionRecognizer},
    parameters::ParameterSpace,
    transport_parameters::TransportParameterSpace,
};
use sakuya_wire_version_negotiation::VersionInformation;

use super::*;
use crate::suite::{ServerNegotiation, VersionNegotiationError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TwoVersions {
    One,
    Alt,
}

#[derive(Clone, Copy, Debug, Default)]
struct TwoVersionsRecognizer;

impl TwoVersions {
    const ALT_WIRE: Version = Version::new(0x5147_4f31);
}

impl LongHeaderVersion for TwoVersions {
    fn version(self) -> Version {
        match self {
            Self::One => V1.version(),
            Self::Alt => Self::ALT_WIRE,
        }
    }

    fn encode_long_packet_type(self, packet_type: LongPacketType) -> u8 {
        V1.encode_long_packet_type(packet_type)
    }

    fn decode_long_packet_type(self, type_bits: u8) -> LongPacketType {
        V1.decode_long_packet_type(type_bits)
    }
}

impl VersionRecognizer for TwoVersionsRecognizer {
    type Version = TwoVersions;

    fn recognize(&self, version: Version) -> Option<TwoVersions> {
        if version == V1.version() {
            Some(TwoVersions::One)
        } else if version == TwoVersions::ALT_WIRE {
            Some(TwoVersions::Alt)
        } else {
            None
        }
    }
}

const ALT_SALT: [u8; 20] = [0xab; 20];
const ALT_RETRY_KEY: [u8; 16] = [0xcd; 16];
const ALT_RETRY_NONCE: [u8; 12] = [0xef; 12];

impl VersionCryptoLabels for TwoVersions {
    fn initial_salt(self) -> &'static [u8; 20] {
        match self {
            Self::One => V1.initial_salt(),
            Self::Alt => &ALT_SALT,
        }
    }

    fn key_label(self) -> &'static [u8] {
        match self {
            Self::One => V1.key_label(),
            Self::Alt => b"altv key",
        }
    }

    fn iv_label(self) -> &'static [u8] {
        match self {
            Self::One => V1.iv_label(),
            Self::Alt => b"altv iv",
        }
    }

    fn hp_label(self) -> &'static [u8] {
        match self {
            Self::One => V1.hp_label(),
            Self::Alt => b"altv hp",
        }
    }

    fn ku_label(self) -> &'static [u8] {
        match self {
            Self::One => V1.ku_label(),
            Self::Alt => b"altv ku",
        }
    }

    fn retry_key(self) -> &'static [u8; 16] {
        match self {
            Self::One => V1.retry_key(),
            Self::Alt => &ALT_RETRY_KEY,
        }
    }

    fn retry_nonce(self) -> &'static [u8; 12] {
        match self {
            Self::One => V1.retry_nonce(),
            Self::Alt => &ALT_RETRY_NONCE,
        }
    }
}

impl<B: CryptoBackend> VersionProtection<B> for TwoVersions {
    type PacketKey = PacketKey<B, TwoVersions>;
    type HeaderKey =
        sakuya_packet_protection_v1::header_protection::HeaderProtectionKey<B, TwoVersions>;

    fn initial_secrets(
        self,
        backend: &B,
        client_dcid: &ConnectionId,
    ) -> Result<InitialSecrets, UnsupportedAlgorithmError> {
        InitialSecrets::derive_for(self, backend, client_dcid)
    }

    fn next_traffic_secret(
        self,
        backend: &B,
        secret: &kasen_handshake::schedule::TrafficSecret,
    ) -> Result<kasen_handshake::schedule::TrafficSecret, UnsupportedAlgorithmError> {
        next_traffic_secret_for(self, backend, secret)
    }

    fn compute_retry_integrity_tag(
        self,
        _: &B,
        _: &ConnectionId,
        _: &[u8],
    ) -> Result<[u8; 16], UnsupportedAlgorithmError> {
        unreachable!()
    }

    fn verify_retry_integrity_tag(
        self,
        _: &B,
        _: &ConnectionId,
        _: &[u8],
    ) -> Result<(), VerifyRetryIntegrityError> {
        unreachable!()
    }
}

struct DummyTwoSuite;
impl VersionSuite for DummyTwoSuite {
    type Version = TwoVersions;
    type Recognizer = TwoVersionsRecognizer;
    type ServerArgs = ();
    type ClientArgs = bool;
    type Error = VersionNegotiationError;

    fn original_version(_: &bool) -> TwoVersions {
        TwoVersions::One
    }

    fn compatible_targets(original: TwoVersions, _: &bool) -> smallvec::SmallVec<[TwoVersions; 4]> {
        smallvec![original, TwoVersions::Alt]
    }

    fn reacted_to_vn(reacted: &bool) -> bool {
        *reacted
    }

    fn local_client(_: &bool) -> Option<VersionInformation> {
        let _ = TransportParameterSpace::ERROR_CODE;
        None
    }

    fn negotiate_server(
        _: &(),
        original: TwoVersions,
        _: Option<&VersionInformation>,
        _: &crate::FullyDeployedVersions,
    ) -> Result<ServerNegotiation<TwoVersions>, VersionNegotiationError> {
        Ok(ServerNegotiation {
            negotiated: original,
            local_info: None,
        })
    }

    fn validate_client(
        _: &bool,
        _: TwoVersions,
        _: TwoVersions,
        _: Option<&VersionInformation>,
    ) -> Result<(), VersionNegotiationError> {
        Ok(())
    }
}

#[test]
fn client_keeps_candidates_on_original_initial_and_switches_on_target_initial() {
    let dcid = ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    let mut keys = NegotiatedInitialKeys::<AwsLcBackend, DummyTwoSuite>::new_client(
        &AwsLcBackend,
        &dcid,
        TwoVersions::One,
        &[TwoVersions::One, TwoVersions::Alt],
        false,
    );
    assert_eq!(keys.original_version(), TwoVersions::One);
    assert_eq!(keys.current_send_version(), Some(TwoVersions::One));
    assert!(keys.accepts_version_negotiation());
    assert!(keys.receive_keys_for(TwoVersions::One).is_some());
    assert!(keys.receive_keys_for(TwoVersions::Alt).is_some());

    // RFC 9368 §2.3: opening an ACK-only Initial with `original` keeps candidates.
    assert!(!keys.on_server_initial_opened(TwoVersions::One));
    assert_eq!(keys.current_send_version(), Some(TwoVersions::One));
    assert!(keys.receive_keys_for(TwoVersions::Alt).is_some());

    // Opening an Initial with `Alt` switches sending keys and drops `One`.
    assert!(keys.on_server_initial_opened(TwoVersions::Alt));
    assert_eq!(keys.current_send_version(), Some(TwoVersions::Alt));
    assert_eq!(keys.negotiated_version(), TwoVersions::Alt);
    assert!(keys.receive_keys_for(TwoVersions::Alt).is_some());
    assert!(keys.receive_keys_for(TwoVersions::One).is_none());
    assert!(!keys.accepts_version_negotiation());

    keys.on_server_initial_crypto();
    assert_eq!(keys.active_version(), TwoVersions::Alt);
    assert_eq!(keys.current_send_version(), Some(TwoVersions::Alt));
    assert!(keys.receive_keys_for(TwoVersions::One).is_none());
    assert!(keys.receive_keys_for(TwoVersions::Alt).is_some());

    // Retry resets back to `original` and restores both candidates.
    let retry_dcid = ConnectionId::new(&[9, 9, 9, 9, 9, 9, 9, 9]).unwrap();
    keys.on_retry(&AwsLcBackend, &retry_dcid, Role::Client);
    assert_eq!(keys.current_send_version(), Some(TwoVersions::One));
    assert!(keys.receive_keys_for(TwoVersions::One).is_some());
    assert!(keys.receive_keys_for(TwoVersions::Alt).is_some());
    assert!(keys.accepts_version_negotiation());
}

#[test]
fn original_initial_crypto_locks_only_the_still_negotiating_client() {
    let dcid = ConnectionId::new(&[1; 8]).unwrap();
    for reacted_to_vn in [false, true] {
        let mut keys = NegotiatedInitialKeys::<AwsLcBackend, DummyTwoSuite>::new_client(
            &AwsLcBackend,
            &dcid,
            TwoVersions::One,
            &[TwoVersions::Alt, TwoVersions::One],
            reacted_to_vn,
        );
        assert!(!keys.on_server_initial_opened(TwoVersions::One));
        assert!(keys.receive_keys_for(TwoVersions::Alt).is_some());
        keys.on_server_initial_crypto();
        assert_eq!(keys.negotiated, Some(TwoVersions::One));
        assert!(!keys.accepts_version_negotiation());
        assert!(keys.receive_keys_for(TwoVersions::Alt).is_none());
        assert!(keys.receive_keys_for(TwoVersions::One).is_some());
        keys.on_server_initial_crypto();
        assert!(!keys.on_server_initial_opened(TwoVersions::Alt));
        assert_eq!(keys.current_send_version(), Some(TwoVersions::One));
        assert!(keys.receive_keys_for(TwoVersions::Alt).is_none());
        assert!(keys.receive_keys_for(TwoVersions::One).is_some());
    }
}

#[test]
fn initial_crypto_does_not_select_a_version_after_sending_keys_are_gone() {
    let dcid = ConnectionId::new(&[2; 8]).unwrap();
    let mut client = NegotiatedInitialKeys::<AwsLcBackend, DummyTwoSuite>::new_client(
        &AwsLcBackend,
        &dcid,
        TwoVersions::One,
        &[TwoVersions::One, TwoVersions::Alt],
        false,
    );
    assert!(client.keep_receive_only().is_some());
    client.on_server_initial_crypto();
    assert_eq!(client.negotiated, None);
    assert!(client.send_keys().is_none());
    assert!(client.receive_keys_for(TwoVersions::One).is_some());
    assert!(client.receive_keys_for(TwoVersions::Alt).is_some());
    assert!(client.discard().is_some());
    client.on_server_initial_crypto();
    assert_eq!(client.negotiated, None);
    assert!(!client.has_receive_keys());
}

#[test]
fn client_vn_reaction_disables_accepting_second_vn() {
    let dcid = ConnectionId::new(&[1, 2, 3, 4]).unwrap();
    let keys = NegotiatedInitialKeys::<AwsLcBackend, DummyTwoSuite>::new_client(
        &AwsLcBackend,
        &dcid,
        TwoVersions::One,
        &[TwoVersions::One],
        true,
    );
    assert!(!keys.accepts_version_negotiation());
}

#[test]
fn server_retains_dual_receive_keys_until_discard() {
    let dcid = ConnectionId::new(&[8, 7, 6, 5, 4, 3, 2, 1]).unwrap();
    let mut keys = NegotiatedInitialKeys::<AwsLcBackend, DummyTwoSuite>::new_server(
        &AwsLcBackend,
        &dcid,
        TwoVersions::One,
    );
    assert_eq!(keys.original_version(), TwoVersions::One);
    assert_eq!(keys.current_send_version(), Some(TwoVersions::One));
    assert!(!keys.accepts_version_negotiation());

    keys.on_server_initial_crypto();
    assert_eq!(keys.negotiated, None);
    assert!(keys.on_server_negotiated(&AwsLcBackend, &dcid, TwoVersions::Alt));
    keys.on_server_initial_crypto();
    assert_eq!(keys.current_send_version(), Some(TwoVersions::Alt));
    assert_eq!(keys.negotiated_version(), TwoVersions::Alt);
    // RFC 9369 §4.1: both original and negotiated Initial receive keys remain live.
    assert!(keys.receive_keys_for(TwoVersions::One).is_some());
    assert!(keys.receive_keys_for(TwoVersions::Alt).is_some());

    assert!(keys.keep_receive_only().is_some());
    assert!(keys.send_keys().is_none());
    assert!(keys.receive_keys_for(TwoVersions::One).is_some());
    assert!(keys.receive_keys_for(TwoVersions::Alt).is_some());
    assert_eq!(keys.negotiated_version(), TwoVersions::Alt);

    assert!(keys.discard().is_some());
    assert!(!keys.has_receive_keys());
    assert!(keys.receive_keys_for(TwoVersions::One).is_none());
    assert!(keys.receive_keys_for(TwoVersions::Alt).is_none());
    assert!(keys.discard().is_none());
}

#[test]
fn active_version_persists_after_keep_receive_only_and_discard() {
    let dcid = ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();

    let mut server = NegotiatedInitialKeys::<AwsLcBackend, DummyTwoSuite>::new_server(
        &AwsLcBackend,
        &dcid,
        TwoVersions::One,
    );
    assert_eq!(server.active_version(), TwoVersions::One);
    assert!(server.on_server_negotiated(&AwsLcBackend, &dcid, TwoVersions::Alt));
    assert_eq!(server.active_version(), TwoVersions::Alt);
    assert!(server.keep_receive_only().is_some());
    assert_eq!(server.active_version(), TwoVersions::Alt);
    assert!(server.discard().is_some());
    assert_eq!(server.active_version(), TwoVersions::Alt);

    let mut client = NegotiatedInitialKeys::<AwsLcBackend, DummyTwoSuite>::new_client(
        &AwsLcBackend,
        &dcid,
        TwoVersions::One,
        &[TwoVersions::One, TwoVersions::Alt],
        false,
    );
    assert_eq!(client.active_version(), TwoVersions::One);
    assert!(client.on_server_initial_opened(TwoVersions::Alt));
    assert_eq!(client.active_version(), TwoVersions::Alt);
    assert!(client.keep_receive_only().is_some());
    assert_eq!(client.active_version(), TwoVersions::Alt);
    assert!(client.discard().is_some());
    assert_eq!(client.active_version(), TwoVersions::Alt);
}
