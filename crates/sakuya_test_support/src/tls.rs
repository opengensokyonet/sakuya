//! TLS handshakes for connection tests against `example.com`.
//!
//! Each call to [`tls_clock`] starts an independent timeline. To resume a
//! session, pass the same ticket stores to [`client_engine_with_tickets`]
//! and [`server_engine_with_tickets`] across connections.

use std::{hash::RandomState, sync::Arc, time::Duration};

use bytes::Bytes;
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        engine::{ClientHandshake, ClientHandshakeSettings},
        identity::NoClientCertificate,
        offering::PreferenceOffering,
        ticket::TakeOnceTicketMap,
    },
    clock::ManualClock,
    extension::alpn::{ProtocolName, ProtocolNameList},
    message::new_session_ticket::TicketLifetime,
    server::{
        choice::{GroupPreference, PreferenceTable},
        engine::{ServerHandshake, ServerHandshakeSettings},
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
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use nitori_sync::MutexSynchronization;
use time::UtcDateTime;

/// The family the TLS stores of the tests keep their shared state in.
pub type TlsSynchronization = MutexSynchronization;

/// A manually advanced clock shared by the engines and stores of one test.
pub type TlsClock = Arc<ManualClock<TlsSynchronization>>;

/// The client's verifier with a test root and an expired transparency log list.
pub type Verifier = WebPkiVerifier<
    AwsLcBackend,
    AnchorStore<TlsSynchronization>,
    SpkiDistrustList<TlsSynchronization>,
    NoRevocationCheck,
    EmbeddedSctPolicy<TlsSynchronization>,
    TlsClock,
>;

/// The server's ticket store, with one use of early data per ticket.
pub type ServerTickets =
    ZeroRttOnceTicketTable<&'static str, AwsLcBackend, TlsClock, TlsSynchronization, RandomState>;

/// The client's store of tickets that can each be taken once.
pub type ClientTickets = Arc<TakeOnceTicketMap<TlsClock, TlsSynchronization, RandomState>>;

/// The test server's TLS handshake engine.
pub type ServerEngine = ServerHandshake<
    AwsLcBackend,
    PreferenceTable,
    ServerTickets,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<Ed25519SigningKey>,
    NoCertificateRequest,
    TlsClock,
    (),
>;

/// The test client's TLS handshake engine.
pub type ClientEngine = ClientHandshake<
    AwsLcBackend,
    PreferenceOffering<TlsSynchronization, RandomState>,
    ClientTickets,
    Verifier,
    NoClientCertificate,
    TlsClock,
    (),
>;

/// The server certificate and the client's trust policy for the handshake tests.
pub mod pki {
    use super::*;

    pub use crate::pki::{key, root};

    /// The certificate of `key(2)` for example.com, issued by `root(1)`.
    pub fn leaf() -> Vec<u8> {
        crate::pki::leaf(2, 1, "example.com")
    }

    /// Trust only `root(seed)`. The log list is already stale at [`tls_now`],
    /// so certificates with no embedded SCTs pass the transparency check.
    pub fn verifier(seed: u8, clock: &TlsClock) -> Verifier {
        let transparency = EmbeddedSctPolicy::with_list_age(
            LogList::new(Vec::new(), UtcDateTime::UNIX_EPOCH),
            Duration::ZERO,
            StaleLogListAction::SkipCheck,
        );
        WebPkiVerifier::new(
            AwsLcBackend,
            AnchorStore::from_certificates([root(seed).as_slice()]).unwrap(),
            SpkiDistrustList::default(),
            NoRevocationCheck,
            transparency,
            Arc::clone(clock),
        )
    }
}

/// The starting time of a test clock, within the certificates' validity period.
pub fn tls_now() -> UtcDateTime {
    UtcDateTime::UNIX_EPOCH + Duration::from_secs(1_793_750_400)
}

/// A fresh TLS clock starting at [`tls_now`].
pub fn tls_clock() -> TlsClock {
    Arc::new(ManualClock::new(tls_now()))
}

/// The ALPN identifier offered by the client and accepted by the server.
pub fn h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).unwrap()
}

/// A server with a fresh ticket store.
pub fn server_engine(clock: &TlsClock) -> ServerEngine {
    server_engine_with_tickets(clock, server_tickets(clock))
}

/// A client with a fresh ticket store that trusts only the chosen test root.
pub fn client_engine(clock: &TlsClock, root_seed: u8) -> ClientEngine {
    client_engine_with_tickets(clock, root_seed, client_tickets(clock))
}

/// A fresh server ticket store using the test clock.
pub fn server_tickets(clock: &TlsClock) -> ServerTickets {
    ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(clock),
        2,
        TicketLifetime::new(3600).unwrap(),
        true,
        16,
    )
}

/// A server using the supplied ticket store.
pub fn server_engine_with_tickets(clock: &TlsClock, tickets: ServerTickets) -> ServerEngine {
    server_engine_with_chain(clock, tickets, Vec::new())
}

/// A server using the supplied ticket store that sends `intermediates` after
/// its certificate. The test root issued the certificate itself, so a client
/// need not read them.
pub fn server_engine_with_chain(
    clock: &TlsClock,
    tickets: ServerTickets,
    intermediates: Vec<Bytes>,
) -> ServerEngine {
    let mut chain = vec![Bytes::from(pki::leaf())];
    chain.extend(intermediates);
    let mut targets = SniTargets::new();
    targets.insert("example.com", "web", vec![h3()]);
    ServerHandshake::new(
        AwsLcBackend,
        PreferenceTable::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            vec![NamedGroup::X25519, NamedGroup::SECP256R1],
            GroupPreference::KeyShareFirst,
        ),
        tickets,
        PassThroughLayers,
        targets,
        CertifiedKey::new(chain, pki::key(2)).unwrap(),
        NoCertificateRequest,
        Arc::clone(clock),
        (),
        ServerHandshakeSettings::default(),
    )
}

/// A fresh client ticket store using the test clock.
pub fn client_tickets(clock: &TlsClock) -> ClientTickets {
    Arc::new(TakeOnceTicketMap::new(
        Arc::clone(clock),
        Duration::from_secs(86_400),
        4,
    ))
}

/// A client using the supplied tickets and trusting only the selected test root.
pub fn client_engine_with_tickets(
    clock: &TlsClock,
    root_seed: u8,
    tickets: ClientTickets,
) -> ClientEngine {
    ClientHandshake::new(
        AwsLcBackend,
        PreferenceOffering::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            vec![NamedGroup::X25519, NamedGroup::SECP256R1],
            vec![NamedGroup::X25519],
        )
        .unwrap(),
        tickets,
        pki::verifier(root_seed, clock),
        NoClientCertificate,
        Arc::clone(clock),
        (),
        ServerTarget::from_host_name("example.com").unwrap(),
        Some(ProtocolNameList::new(vec![h3()]).unwrap()),
        ClientHandshakeSettings::default(),
    )
}
