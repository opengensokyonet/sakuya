use std::{hash::RandomState, sync::Arc};

use kasen_handshake::{
    client::{
        engine::ClientHandshake, identity::NoClientCertificate, offering::PreferenceOffering,
        ticket::TakeOnceTicketMap,
    },
    clock::ManualClock,
    server::{
        choice::PreferenceTable, engine::ServerHandshake, identity::CertifiedKey,
        layers::PassThroughLayers, peer::NoCertificateRequest, targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
    verify::{
        AnchorStore, NoRevocationCheck, SpkiDistrustList, WebPkiVerifier,
        transparency::EmbeddedSctPolicy,
    },
};
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use nitori_sync::MutexSynchronization;

/// The family the TLS stores of the tests keep their shared state in.
pub type TlsSynchronization = MutexSynchronization;

pub type Verifier = WebPkiVerifier<
    AwsLcBackend,
    AnchorStore<TlsSynchronization>,
    SpkiDistrustList<TlsSynchronization>,
    NoRevocationCheck,
    EmbeddedSctPolicy<TlsSynchronization>,
    Arc<ManualClock<TlsSynchronization>>,
>;

// ---- the engines ----

pub type ServerTickets = ZeroRttOnceTicketTable<
    &'static str,
    AwsLcBackend,
    Arc<ManualClock<TlsSynchronization>>,
    TlsSynchronization,
    RandomState,
>;
pub type ClientTickets =
    Arc<TakeOnceTicketMap<Arc<ManualClock<TlsSynchronization>>, TlsSynchronization, RandomState>>;

pub type ServerEngine = ServerHandshake<
    AwsLcBackend,
    PreferenceTable,
    ServerTickets,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<Ed25519SigningKey>,
    NoCertificateRequest,
    Arc<ManualClock<TlsSynchronization>>,
    (),
>;

pub type ClientEngine = ClientHandshake<
    AwsLcBackend,
    PreferenceOffering<TlsSynchronization, RandomState>,
    ClientTickets,
    Verifier,
    NoClientCertificate,
    Arc<ManualClock<TlsSynchronization>>,
    (),
>;
