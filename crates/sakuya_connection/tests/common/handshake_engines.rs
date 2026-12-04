//! TLS engines that share ticket stores across connections.

use super::*;

pub(crate) fn server_tickets(clock: &Arc<ManualClock<TlsSynchronization>>) -> ServerTickets {
    ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(clock),
        2,
        TicketLifetime::new(3600).unwrap(),
        true,
        16,
    )
}

pub(crate) fn server_engine_with_tickets(
    clock: &Arc<ManualClock<TlsSynchronization>>,
    tickets: ServerTickets,
) -> ServerEngine {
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
        CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
        NoCertificateRequest,
        Arc::clone(clock),
        (),
        ServerHandshakeSettings::default(),
    )
}

pub(crate) fn client_tickets(clock: &Arc<ManualClock<TlsSynchronization>>) -> ClientTickets {
    Arc::new(TakeOnceTicketMap::new(
        Arc::clone(clock),
        Duration::from_secs(86_400),
        4,
    ))
}

pub(crate) fn client_engine_with_tickets(
    clock: &Arc<ManualClock<TlsSynchronization>>,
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
