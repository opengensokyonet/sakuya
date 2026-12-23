#![allow(dead_code)]

use std::{
    hash::RandomState,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        engine::ClientHandshakeSettings,
        handshake::ClientHandshakeConfiguration,
        identity::NoClientCertificate,
        offering::PreferenceOffering,
        ticket::{ClientTicketStore, StoredTicket, TakeOnceTicketMap},
    },
    engine::ResumptionScope,
    extension::alpn::{ProtocolName, ProtocolNameList},
};
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::AwsLcBackend;
pub use sakuya_test_support::tls::{
    ServerConfiguration, ServerTickets, TlsClock, TlsSynchronization, Verifier,
    server_configuration, server_configuration_with_tickets, server_tickets, tls_clock,
};
use sakuya_test_support::tls::{h3, pki};

pub type InnerClientTickets = TakeOnceTicketMap<TlsClock, TlsSynchronization, RandomState>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketOp {
    Store,
    Take,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketAccess {
    pub op: TicketOp,
    pub target: ServerTarget,
    pub scope: ResumptionScope,
    pub hit: bool,
}

pub struct ObservedTicketStore {
    inner: InnerClientTickets,
    events: Mutex<Vec<TicketAccess>>,
}

impl ObservedTicketStore {
    pub fn new(clock: &TlsClock) -> Arc<Self> {
        Arc::new(Self {
            inner: TakeOnceTicketMap::new(Arc::clone(clock), Duration::from_secs(86_400), 8),
            events: Mutex::new(Vec::new()),
        })
    }

    pub fn events(&self) -> Vec<TicketAccess> {
        self.events.lock().unwrap().clone()
    }

    pub fn clear_events(&self) {
        self.events.lock().unwrap().clear();
    }

    pub fn take_raw(&self, target: &ServerTarget, scope: &ResumptionScope) -> Option<StoredTicket> {
        self.inner.take(target, scope)
    }

    pub fn store_raw(&self, target: &ServerTarget, scope: &ResumptionScope, ticket: StoredTicket) {
        self.inner.store(target, scope, ticket);
    }
}

impl ClientTicketStore for ObservedTicketStore {
    fn take(&self, target: &ServerTarget, scope: &ResumptionScope) -> Option<StoredTicket> {
        let ticket = self.inner.take(target, scope);
        self.events.lock().unwrap().push(TicketAccess {
            op: TicketOp::Take,
            target: target.clone(),
            scope: scope.clone(),
            hit: ticket.is_some(),
        });
        ticket
    }

    fn store(&self, target: &ServerTarget, scope: &ResumptionScope, ticket: StoredTicket) {
        self.events.lock().unwrap().push(TicketAccess {
            op: TicketOp::Store,
            target: target.clone(),
            scope: scope.clone(),
            hit: true,
        });
        self.inner.store(target, scope, ticket);
    }
}

pub type ClientTickets = Arc<ObservedTicketStore>;

/// Names the types of the client's handshakes in the choices of its connections.
pub struct ClientHandshakes;
sakuya_test_support::handshake_types!(ClientHandshakes, client ClientConfiguration);

pub type ClientConfiguration = ClientHandshakeConfiguration<
    AwsLcBackend,
    PreferenceOffering<TlsSynchronization, RandomState>,
    ClientTickets,
    Verifier,
    NoClientCertificate,
    TlsClock,
    (),
    (),
>;

pub fn client_tickets(clock: &TlsClock) -> ClientTickets {
    ObservedTicketStore::new(clock)
}

pub fn client_configuration_with_tickets(
    clock: &TlsClock,
    tickets: ClientTickets,
) -> ClientConfiguration {
    client_configuration_with_protocols(clock, tickets, vec![h3()])
}

/// Keep h3 as the first choice and make the ClientHello span several Initials.
pub fn client_configuration_with_large_hello(clock: &TlsClock) -> ClientConfiguration {
    let mut protocols = vec![h3()];
    for i in 0..15u8 {
        let mut name = vec![b'x'; 200];
        name[0] = b'a' + i;
        protocols.push(ProtocolName::new(Bytes::from(name)).unwrap());
    }
    client_configuration_with_protocols(clock, client_tickets(clock), protocols)
}

fn client_configuration_with_protocols(
    clock: &TlsClock,
    tickets: ClientTickets,
    protocols: Vec<ProtocolName<Bytes>>,
) -> ClientConfiguration {
    let verifier = pki::verifier(1, clock);
    ClientHandshakeConfiguration {
        backend: AwsLcBackend,
        offering: PreferenceOffering::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            vec![NamedGroup::X25519, NamedGroup::SECP256R1],
            vec![NamedGroup::X25519],
        )
        .unwrap(),
        tickets,
        verifier,
        identity: NoClientCertificate,
        clock: Arc::clone(clock),
        key_log: (),
        target: ServerTarget::from_host_name("example.com").unwrap(),
        application_protocols: Some(ProtocolNameList::new(protocols).unwrap()),
        protocol_configuration: (),
        settings: ClientHandshakeSettings::default(),
    }
}

pub fn client_configuration(clock: &TlsClock) -> ClientConfiguration {
    client_configuration_with_tickets(clock, client_tickets(clock))
}
