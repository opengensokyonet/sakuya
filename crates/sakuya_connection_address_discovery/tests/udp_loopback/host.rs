//! A server endpoint and a client endpoint on UDP sockets of the loopback
//! interface, with address discovery in their connections.

use core::{fmt, net::Ipv4Addr, time::Duration};
use std::{
    hash::RandomState,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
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
    clock::SystemClock,
    extension::alpn::{ProtocolName, ProtocolNameList},
    message::new_session_ticket::TicketLifetime,
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::{ServerHandshakeConfiguration, ServerHandshakeSettings},
        identity::CertifiedKey,
        layers::PassThroughLayers,
        peer::NoCertificateRequest,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
    verify::AnchorStore,
};
use nitori_clock_tokio::TokioClock;
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use nitori_sync::MutexSynchronization;
use sakuya_connection::v1::{self, retry::ContinueOnRetry};
use sakuya_connection_address_discovery::{
    self as address_discovery, AddressDiscoveryConnectionArgs,
};
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_endpoint_v1::{
    address_token::{AeadAddressTokens, AeadNewTokenIssuer},
    choices::EndpointChoices,
    client_token::BoundedAddressTokenStore,
    config::{
        ClientConfig, ClientCryptoReceiveCapacities, EndpointConfig, ServerConnectionConfig,
        ServerCryptoReceiveCapacities,
    },
    part::PassThroughPart,
    role::{AcceptingServer, ClientConnectionChoices, ConnectingClient, ServerConnectionChoices},
};
use sakuya_recovery_v1::loss::LossThresholds;
use sakuya_test_support::{
    driving::{ClientHandshakeConfig, Configured, ServerHandshakeConfig},
    pki,
    verify::{TestRootsVerifier, test_roots_verifier},
};
use sakuya_udp_tokio::{UdpBinding, UdpBindingConfig, UdpBindingRequest, UdpLink, UdpLinkDriver};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, Sum, list};
use sakuya_wire_address_discovery::AddressDiscovery;
use sakuya_wire_v1::{
    connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    transport_parameters::{TransportParameters, integer::MaxIdleTimeout},
};

/// The endpoints of the test: UDP on tokio.
pub(super) struct Udp;

pub(super) type UdpSynchronization =
    sakuya_endpoint_v1::synchronization::RefCellEndpointSynchronization<std::hash::RandomState>;

impl EndpointChoices for Udp {
    type Links = Sum![UdpLink<TokioClock>];
    type Clock = TokioClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator<
        CountingConnectionIds,
    >;
    type Recognizer = ConnectionIdLengths;
    type Synchronization = UdpSynchronization;
}

/// Connection IDs of eight bytes from a counter shared by the endpoint,
/// with tokens from the same count.
#[derive(Clone)]
pub(super) struct CountingConnectionIds(Arc<AtomicU64>);

impl ConnectionIdGenerator for CountingConnectionIds {
    type Config = Self;

    fn new(config: &Self) -> Self {
        config.clone()
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        let n = self.0.fetch_add(1, Ordering::Relaxed);
        let cid = NonEmptyCid::try_from(&n.to_be_bytes()[..]).expect("eight bytes");
        let mut token = [0; 16];
        token[..8].copy_from_slice(&n.to_be_bytes());
        (cid, StatelessResetToken::new(token))
    }

    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

/// The application's error type for closing.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct AppClose(pub(super) u32);
impl fmt::Display for AppClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the application closed with {}", self.0)
    }
}
impl std::error::Error for AppClose {}
impl v1::close::ApplicationClose for AppClose {
    fn code(&self) -> sakuya_wire_v1::application_error::ApplicationErrorCode {
        sakuya_wire_v1::application_error::ApplicationErrorCode::new(VarInt::from_u32(self.0))
    }
}

/// What the tests choose of version 1: their application error, and the
/// default of everything else; the endpoint fixes the rest.
pub(super) struct Mine;
sakuya_test_support::handshake_types!(Mine, server ServerConfiguration, client ClientConfiguration);

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T> for Mine {
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Mine {}

/// The choices of the server's connections.
pub(super) type ServerChoices =
    ServerConnectionChoices<Udp, Mine, AeadNewTokenIssuer<AwsLcBackend>>;
/// The choices of the client's connections.
pub(super) type ClientChoices = ClientConnectionChoices<Udp, Mine, ClientTokens, ContinueOnRetry>;

pub(super) type Parts = List![v1::Part, address_discovery::Part];
pub(super) type EndpointParts = List![v1::Part, PassThroughPart<address_discovery::Part>];

pub(super) struct ServerComposition;
pub(super) struct ClientComposition;
sakuya_connection::composition!(impl for ServerComposition: server ServerChoices, [v1::Part, address_discovery::Part]);
sakuya_connection::composition!(impl for ClientComposition: client ClientChoices, [v1::Part, address_discovery::Part]);

pub(super) type Server =
    AcceptingServer<ServerComposition, EndpointParts, AeadAddressTokens<AwsLcBackend>>;
/// Where the client keeps the address validation tokens servers give it.
pub(super) type ClientTokens = BoundedAddressTokenStore<ServerTarget, UdpSynchronization>;
pub(super) type Client =
    ConnectingClient<ClientComposition, EndpointParts, ClientTokens, ContinueOnRetry>;

// ---- the handshakes ----

/// The family the TLS stores keep their shared state in.
pub(super) type TlsSynchronization = MutexSynchronization;

pub(super) type ServerConfiguration = ServerHandshakeConfiguration<
    AwsLcBackend,
    PreferenceTable,
    ZeroRttOnceTicketTable<
        &'static str,
        AwsLcBackend,
        SystemClock,
        TlsSynchronization,
        RandomState,
    >,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<Ed25519SigningKey>,
    NoCertificateRequest,
    SystemClock,
    (),
    (),
    (),
>;

pub(super) type ClientConfiguration = ClientHandshakeConfiguration<
    AwsLcBackend,
    PreferenceOffering<TlsSynchronization, RandomState>,
    Arc<TakeOnceTicketMap<SystemClock, TlsSynchronization, RandomState>>,
    TestRootsVerifier<AwsLcBackend, SystemClock, TlsSynchronization>,
    NoClientCertificate,
    SystemClock,
    (),
    (),
>;

fn h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).unwrap()
}

/// Makes each server connection's handshake configuration afresh.
#[derive(Clone)]
pub(super) struct ServerStarts;

impl ServerHandshakeConfig for ServerStarts {
    type Start = ServerConfiguration;

    fn start(&self) -> ServerConfiguration {
        let mut targets = SniTargets::new();
        targets.insert("example.com", "web", vec![h3()]);
        ServerHandshakeConfiguration {
            backend: AwsLcBackend,
            choice: PreferenceTable::new(
                vec![CipherSuite::TLS_AES_128_GCM_SHA256],
                vec![NamedGroup::X25519],
                GroupPreference::KeyShareFirst,
            ),
            tickets: ZeroRttOnceTicketTable::new(
                AwsLcBackend,
                SystemClock,
                2,
                TicketLifetime::new(3600).unwrap(),
                false,
                16,
            ),
            layers: PassThroughLayers,
            targets,
            identity: CertifiedKey::new(
                vec![Bytes::from(pki::leaf(2, 1, "example.com"))],
                pki::key(2),
            )
            .unwrap(),
            peer: NoCertificateRequest,
            clock: SystemClock,
            key_log: (),
            ticket_issue_failures: (),
            protocol_configuration: (),
            settings: ServerHandshakeSettings::default(),
        }
    }
}

/// Makes each client connection's handshake configuration, which trusts the
/// test root.
#[derive(Clone)]
pub(super) struct ClientStarts {
    tickets: Arc<TakeOnceTicketMap<SystemClock, TlsSynchronization, RandomState>>,
}

impl ClientHandshakeConfig for ClientStarts {
    type ServerName = ServerTarget;
    type Start = ClientConfiguration;

    fn start(&self, server_name: &ServerTarget) -> ClientConfiguration {
        let roots = AnchorStore::from_certificates([pki::root(1).as_slice()]).unwrap();
        ClientHandshakeConfiguration {
            backend: AwsLcBackend,
            offering: PreferenceOffering::new(
                vec![CipherSuite::TLS_AES_128_GCM_SHA256],
                vec![NamedGroup::X25519],
                vec![NamedGroup::X25519],
            )
            .unwrap(),
            tickets: Arc::clone(&self.tickets),
            verifier: test_roots_verifier(AwsLcBackend, roots, SystemClock),
            identity: NoClientCertificate,
            clock: SystemClock,
            key_log: (),
            target: server_name.clone(),
            application_protocols: Some(ProtocolNameList::new(vec![h3()]).unwrap()),
            protocol_configuration: (),
            settings: ClientHandshakeSettings::default(),
        }
    }
}

// ---- the configurations ----

macro_rules! v1_config {
    ($t:ty) => {{
        let mut parameters = TransportParameters::<Vec<u8>>::new();
        parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
        sakuya_endpoint_v1::v1::ConnectionConfig::<$t, Parts> {
            transport_parameters: parameters.known,
            ..Default::default()
        }
    }};
}

fn thresholds() -> LossThresholds {
    LossThresholds::recommended(Duration::from_millis(1)).unwrap()
}

pub(super) fn endpoint_config() -> EndpointConfig<Udp> {
    EndpointConfig {
        clock: TokioClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids:
            sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator::new(
                CountingConnectionIds(Arc::new(AtomicU64::new(0x5e5e_0000_0000_0000))),
                sakuya_endpoint_v1::issuer::generator::ConnectionIdLimits {
                    total: core::num::NonZeroUsize::new(1024).unwrap(),
                    attempts: core::num::NonZeroUsize::new(1).unwrap(),
                },
            ),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    }
}

fn takes_part(participation: AddressDiscovery) -> AddressDiscoveryConnectionArgs {
    AddressDiscoveryConnectionArgs {
        participation: Some(participation),
    }
}

/// A server that tells its clients which address it sees them at.
pub(super) fn server_config()
-> Configured<ServerConnectionConfig<ServerChoices, EndpointParts>, ServerStarts> {
    Configured::new(
        ServerStarts,
        ServerConnectionConfig::new(
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![
                v1_config!(ServerChoices),
                takes_part(AddressDiscovery::Provides)
            ],
        )
        .unwrap(),
    )
}

/// A client that wants to know its address.
pub(super) fn client_config() -> Configured<
    ClientConfig<ClientChoices, EndpointParts, ClientTokens, ContinueOnRetry>,
    ClientStarts,
> {
    Configured::new(
        ClientStarts {
            tickets: Arc::new(TakeOnceTicketMap::new(
                SystemClock,
                Duration::from_secs(86_400),
                4,
            )),
        },
        ClientConfig::new(
            ClientCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 64 * 1024 + 4,
                one_rtt: 16 * 1024 + 4,
            },
            thresholds(),
            list![
                v1_config!(ClientChoices),
                takes_part(AddressDiscovery::Receives)
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap(),
    )
}

pub(super) fn bind() -> UdpBinding<TokioClock> {
    UdpLinkDriver::new(TokioClock)
        .expect("the interfaces are read")
        .bind(
            &UdpBindingRequest::address(Ipv4Addr::LOCALHOST.into(), 0),
            UdpBindingConfig::default(),
        )
        .expect("a loopback socket binds")
}
