//! Shared harness for `loopback` and `loopback_multipath` integration tests.
//!
//! Deliberately declares no `sakuya_connection::composition!` invocations so each
//! integration test binary expands only the compositions its cases exercise.

pub use core::{
    fmt,
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    num::{NonZeroU32, NonZeroUsize},
    time::Duration,
};
pub use std::{
    cell::RefCell,
    hash::RandomState,
    pin::pin,
    rc::Rc,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

pub use bytes::Bytes;
pub use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        engine::{ClientHandshakeSettings, EarlyDataOutcome},
        handshake::ClientHandshakeConfiguration,
        identity::NoClientCertificate,
        offering::PreferenceOffering,
        ticket::{ClientTicketStore, StoredTicket, TakeOnceTicketMap},
    },
    clock::SystemClock,
    engine::ResumptionScope,
    extension::alpn::{ProtocolName, ProtocolNameList},
    key_log::{KeyLog, KeyLogLabel},
    message::HelloRandom,
    message::{MessageLimits, new_session_ticket::TicketLifetime},
    server::{
        choice::{GroupPreference, PreferenceTable},
        engine::ServerHandshakeSettings,
        handshake::ServerHandshakeConfiguration,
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
pub use nitori_clock_tokio::TokioClock;
pub use nitori_crypto::NamedGroup;
pub use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
pub use nitori_hetero::{
    list::{List, list},
    sum::Sum,
};
pub use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
pub use sakuya_connection::connection_id::local::{
    ConnectionIdIssuer, LocalConnectionIdStrategy, NewConnectionIdIntent, NewConnectionIdSummary,
    RetiredByPeerViolationError, SequenceMapLocalConnectionIdStrategy,
};
pub use sakuya_connection::feedback::InjectSummary;
pub use sakuya_connection::frame_source::FrameSource;
pub use sakuya_connection::prelude::*;
pub use sakuya_connection::v1::application_handles::connection::ConnectionHandle;
pub use sakuya_connection::v1::retry::ContinueOnRetry;
pub use sakuya_connection::v1::{
    self, close::LocalCloseCause, crypto::InitialWindow, first_flight::DEFAULT_MAX_RETAINED_BYTES,
};
pub use sakuya_connection::write::{
    OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied,
};
pub use sakuya_datagram_routing_v1::route::recognizer::{
    ConnectionIdGenerator, ConnectionIdLengths,
};
pub use sakuya_endpoint_v1::role::{ClientConnectionChoices, ServerConnectionChoices};
pub use sakuya_endpoint_v1::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AddressTokens, AeadAddressTokens,
        AeadNewTokenIssuer, TokenOutcome,
    },
    choices::{EndpointChoices, PeerOf},
    client_token::BoundedAddressTokenStore,
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, EndpointConfig,
        ServerConnectionConfig, ServerCryptoReceiveCapacities,
    },
    endpoint::{AddBindingError, BindingHandleConnectError, Endpoint},
    incoming::{
        InitialReceiveSettings, RefuseError, RetryError,
        registered::{ReadyInput, RegisteredInput},
    },
    outgoing::StartOutgoingError,
    retry::{CapacityFraction, EncodeStatelessRetryError, LoadStatelessRetryPolicy},
    role::{AcceptingServer, ConnectingClient},
    stateless_check::ReturnedToken,
};
pub use sakuya_link::{
    ConnectingLinkBinding as _, EcnMarking, Link as _, OutgoingDatagram, PeerAddressCodec,
};
pub use sakuya_packet_protection_v1::retry::verify_retry_integrity_tag;
pub use sakuya_recovery_v1::loss::{LossThresholds, PacketThreshold, RECOMMENDED_TIME_THRESHOLD};
pub use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
pub use sakuya_recovery_v1::receive_journals::MaxAckRanges;
pub use sakuya_stream_v1::connection::{
    CloseReason, ImmediateClose, LayerEnd, TransportImmediateClose,
};
pub use sakuya_stream_v1::send_options::destination::Unfulfilled;
pub use sakuya_test_support::driving::{
    ClientHandshakeConfig, Configured, Direct, ServerHandshakeConfig, share,
};
pub use sakuya_udp_tokio::{
    UdpBinding, UdpBindingConfig, UdpBindingRequest, UdpLink, UdpLinkDriver,
};
pub use sakuya_var_int::VarInt;
pub use sakuya_wire_v1::connection_id::{
    ConnectionId, ConnectionIdLength, NonEmptyCid, StatelessResetToken,
};
pub use sakuya_wire_v1::frame::write::InFlightClass;
pub use sakuya_wire_v1::stream_count::StreamCount;
pub use sakuya_wire_v1::{
    transport_error::TransportErrorCode,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni, InitialMaxStreamsBidi,
            InitialMaxStreamsUni, MaxIdleTimeout,
        },
    },
};
pub use time::UtcDateTime;

pub use super::udp::{
    CountingConnectionIds, DEADLINE, Links, UdpSynchronization, aead_tokens, bind, counted_ids,
    run, thresholds, within,
};

// ---- the endpoint's choices ----

/// The endpoints of the tests: UDP on tokio.
pub struct Udp;

#[path = "../../loopback/host.rs"]
pub mod host;
pub use host::{Attempts, HostPlan, Listening, client_endpoint, listen, server, server_on};

#[cfg(all(feature = "test-util", feature = "passthrough_experiment"))]
#[path = "../../loopback/host_queue.rs"]
pub mod host_queue;

impl EndpointChoices for Udp {
    #[cfg(all(feature = "test-util", feature = "passthrough_experiment"))]
    type Unmatched = host_queue::Receiver;
    type Links = Links;
    type Clock = TokioClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator<
        CountingConnectionIds,
    >;
    type Recognizer = ConnectionIdLengths;
    /// The family of `std` locks, as an endpoint on several threads has,
    /// though the tests run on one.
    type Synchronization = UdpSynchronization;
}

// ---- the connections' choices ----

/// The application's error type for closing.
#[derive(Debug, PartialEq, Eq)]
pub struct AppClose(pub u32);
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
pub struct Mine;
sakuya_test_support::handshake_types!(Mine, server ServerConfiguration, client ClientConfiguration);

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T> for Mine {
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Mine {}

/// The choices of the server's connections.
pub type ServerChoices = ServerConnectionChoices<Udp, Mine, AeadNewTokenIssuer<AwsLcBackend>>;
/// The choices of the client's connections.
pub type ClientChoices = ClientConnectionChoices<Udp, Mine, ClientTokens, ContinueOnRetry>;

pub type Parts = List![v1::Part];
/// Where the client keeps the address validation tokens servers give it.
pub type ClientTokens = BoundedAddressTokenStore<ServerTarget, UdpSynchronization>;

// ---- the handshakes ----

/// The family the TLS stores keep their shared state in: the endpoint's.
pub type TlsSynchronization = sakuya_endpoint_v1::choices::SynchronizationOf<Udp>;

pub type Verifier = WebPkiVerifier<
    AwsLcBackend,
    AnchorStore<TlsSynchronization>,
    SpkiDistrustList<TlsSynchronization>,
    NoRevocationCheck,
    EmbeddedSctPolicy<TlsSynchronization>,
    SystemClock,
>;

pub type ServerConfiguration = ServerHandshakeConfiguration<
    AwsLcBackend,
    PreferenceTable,
    ServerTickets,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<Ed25519SigningKey>,
    NoCertificateRequest,
    SystemClock,
    (),
    (),
    (),
>;

pub type ClientConfiguration = ClientHandshakeConfiguration<
    AwsLcBackend,
    PreferenceOffering<TlsSynchronization, RandomState>,
    Arc<WatchedTickets>,
    Verifier,
    NoClientCertificate,
    SystemClock,
    Arc<RecordedLabels>,
    (),
>;

pub fn h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).unwrap()
}

pub type ServerTickets = ZeroRttOnceTicketTable<
    &'static str,
    AwsLcBackend,
    SystemClock,
    TlsSynchronization,
    RandomState,
>;

/// Makes each server connection's handshake configuration afresh, on one table
/// of tickets that the handshakes share (a clone of the table shares it).
#[derive(Clone)]
pub struct ServerStarts {
    pub tickets: ServerTickets,
}

impl ServerStarts {
    /// Configurations whose table of tickets allows 0-RTT when `early_data` is set.
    pub fn new(early_data: bool) -> Self {
        Self {
            tickets: ZeroRttOnceTicketTable::new(
                AwsLcBackend,
                SystemClock,
                2,
                TicketLifetime::new(3600).unwrap(),
                early_data,
                16,
            ),
        }
    }
}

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
            tickets: self.tickets.clone(),
            layers: PassThroughLayers,
            targets,
            identity: CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
            peer: NoCertificateRequest,
            clock: SystemClock,
            key_log: (),
            ticket_issue_failures: (),
            protocol_configuration: (),
            settings: ServerHandshakeSettings::default(),
        }
    }
}

/// The labels the client's handshakes logged a secret under.
#[derive(Default)]
pub struct RecordedLabels(Mutex<Vec<KeyLogLabel>>);

impl KeyLog for RecordedLabels {
    fn log(&self, label: KeyLogLabel, _: &HelloRandom, _: &[u8]) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(label);
    }
}

impl RecordedLabels {
    pub fn has(&self, label: KeyLogLabel) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&label)
    }
}

/// Makes each client connection's handshake configuration, which logs to
/// `labels`.
#[derive(Clone)]
pub struct ClientStarts {
    pub labels: Arc<RecordedLabels>,
    pub tickets: Arc<WatchedTickets>,
}

impl ClientStarts {
    /// Configurations logging to `labels`, with a store of tickets of their own.
    pub fn new(labels: &Arc<RecordedLabels>) -> Self {
        Self {
            labels: Arc::clone(labels),
            tickets: Arc::new(WatchedTickets {
                tickets: TakeOnceTicketMap::new(SystemClock, Duration::from_secs(86_400), 4),
                stored: tokio::sync::watch::Sender::new(0),
            }),
        }
    }
}

/// The client's tickets, counting the ones stored: a connection that is to
/// be resumed waits for a ticket before it closes.
pub struct WatchedTickets {
    pub tickets: TakeOnceTicketMap<SystemClock, TlsSynchronization, RandomState>,
    pub stored: tokio::sync::watch::Sender<usize>,
}

impl ClientTicketStore for WatchedTickets {
    fn take(&self, target: &ServerTarget, scope: &ResumptionScope) -> Option<StoredTicket> {
        self.tickets.take(target, scope)
    }

    fn store(&self, target: &ServerTarget, scope: &ResumptionScope, ticket: StoredTicket) {
        self.tickets.store(target, scope, ticket);
        self.stored.send_modify(|stored| *stored += 1);
    }
}

impl ClientHandshakeConfig for ClientStarts {
    type ServerName = ServerTarget;
    type Start = ClientConfiguration;

    fn start(&self, server_name: &ServerTarget) -> ClientConfiguration {
        ClientHandshakeConfiguration {
            backend: AwsLcBackend,
            offering: PreferenceOffering::new(
                vec![CipherSuite::TLS_AES_128_GCM_SHA256],
                vec![NamedGroup::X25519],
                vec![NamedGroup::X25519],
            )
            .unwrap(),
            tickets: Arc::clone(&self.tickets),
            verifier: pki::verifier(1),
            identity: NoClientCertificate,
            clock: SystemClock,
            key_log: Arc::clone(&self.labels),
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
pub(crate) use v1_config;

/// The configuration of a connection's version 1 with `max_data` as its
/// initial maximum data and the stream limits of a connection that moves data.
macro_rules! v1_config_flowing {
    ($t:ty, $max_data:expr) => {
        v1_config_flowing!($t, $max_data, 2)
    };
    ($t:ty, $max_data:expr, $connection_id_limit:expr) => {{
        let mut parameters = TransportParameters::<Vec<u8>>::new();
        parameters
            .set(ActiveConnectionIdLimit::new(VarInt::from_u32($connection_id_limit)).unwrap());
        parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
        parameters.set(InitialMaxData::new(VarInt::from_u32($max_data)));
        parameters.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(
            1 << 20,
        )));
        parameters.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
            1 << 20,
        )));
        parameters.set(InitialMaxStreamDataUni::new(VarInt::from_u32(1 << 20)));
        parameters.set(InitialMaxStreamsBidi::new(StreamCount::new(100).unwrap()));
        parameters.set(InitialMaxStreamsUni::new(StreamCount::new(100).unwrap()));
        sakuya_endpoint_v1::v1::ConnectionConfig::<$t, Parts> {
            transport_parameters: parameters.known,
            ..Default::default()
        }
    }};
}
pub(crate) use v1_config_flowing;

pub fn endpoint_config() -> EndpointConfig<Udp> {
    EndpointConfig {
        clock: TokioClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids: counted_ids(Arc::new(AtomicU64::new(0x5e5e_0000_0000_0000))),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    }
}

pub type StandardPlan<Tk> =
    HostPlan<Configured<ServerConnectionConfig<ServerChoices, Parts>, ServerStarts>, Tk>;

pub fn server_config() -> HostPlan {
    server_config_with(aead_tokens())
}

pub fn server_config_with<Tk>(tokens: Tk) -> StandardPlan<Tk> {
    server_config_on(
        ServerStarts::new(false),
        tokens,
        list![v1_config!(ServerChoices)],
    )
}

/// A server that moves data and lets clients resume with 0-RTT, with
/// `max_data` as its initial maximum data.
pub fn resuming_server_config<Tk>(
    starts: ServerStarts,
    tokens: Tk,
    max_data: u32,
) -> StandardPlan<Tk> {
    server_config_on(
        starts,
        tokens,
        list![v1_config_flowing!(ServerChoices, max_data)],
    )
}

/// A server as [`resuming_server_config`] makes it, which lets the client
/// keep `connection_id_limit` connection IDs of its own.
pub fn resuming_server_config_with_limit<Tk>(
    starts: ServerStarts,
    tokens: Tk,
    max_data: u32,
    connection_id_limit: u32,
) -> StandardPlan<Tk> {
    server_config_on(
        starts,
        tokens,
        list![v1_config_flowing!(
            ServerChoices,
            max_data,
            connection_id_limit
        )],
    )
}

pub fn server_config_on<Tk>(
    starts: ServerStarts,
    tokens: Tk,
    versions: List![sakuya_endpoint_v1::v1::ConnectionConfig<ServerChoices, Parts>],
) -> StandardPlan<Tk> {
    let connection = Configured::new(
        starts,
        ServerConnectionConfig::new(
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            versions,
        )
        .unwrap(),
    );
    HostPlan::new(
        connection,
        tokens,
        LoadStatelessRetryPolicy::new(
            CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
        ),
    )
}

pub fn client_config(
    labels: &Arc<RecordedLabels>,
) -> Configured<ClientConfig<ClientChoices, Parts, ClientTokens, ContinueOnRetry>, ClientStarts> {
    client_config_with(labels, thresholds())
}

pub fn client_config_with(
    labels: &Arc<RecordedLabels>,
    thresholds: LossThresholds,
) -> Configured<ClientConfig<ClientChoices, Parts, ClientTokens, ContinueOnRetry>, ClientStarts> {
    client_config_on(
        ClientStarts::new(labels),
        thresholds,
        list![v1_config!(ClientChoices)],
    )
}

/// A client that moves data and offers 0-RTT when its starts hold a ticket.
pub fn resuming_client_config(
    starts: ClientStarts,
) -> Configured<ClientConfig<ClientChoices, Parts, ClientTokens, ContinueOnRetry>, ClientStarts> {
    client_config_on(
        starts,
        thresholds(),
        list![v1_config_flowing!(ClientChoices, 16 << 20)],
    )
}

pub fn client_config_on(
    starts: ClientStarts,
    thresholds: LossThresholds,
    versions: List![sakuya_endpoint_v1::v1::ConnectionConfig<ClientChoices, Parts>],
) -> Configured<ClientConfig<ClientChoices, Parts, ClientTokens, ContinueOnRetry>, ClientStarts> {
    Configured::new(
        starts,
        ClientConfig::new(
            ClientCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 64 * 1024 + 4,
                one_rtt: 16 * 1024 + 4,
            },
            thresholds,
            versions,
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap(),
    )
}

// ---- running ----

/// What a server connection made with `$config` runs its handshake with.
macro_rules! server_tls {
    ($config:expr) => {{ ServerHandshakeConfig::start($config.handshake()) }};
}
pub(crate) use server_tls;

/// What a connection to `example.com` made with `$config` runs its
/// handshake with.
macro_rules! client_tls {
    ($config:expr) => {{
        ClientHandshakeConfig::start(
            $config.handshake(),
            &ServerTarget::from_host_name("example.com").unwrap(),
        )
    }};
}
pub(crate) use client_tls;

/// Run the transport and the matching external handshake on the same task.
macro_rules! spawn_connection {
    ($started:expr, $tls:expr) => {{
        let started = share($started, $tls, |driver| Rc::new(RefCell::new(driver)));
        let handle = ConnectionHandle::new(started.connection);
        (handle, tokio::task::spawn_local(started.driver))
    }};
}
pub(crate) use spawn_connection;

pub async fn registered<Tk: AddressTokens<PeerOf<Udp>>>(
    attempts: &mut Attempts<Tk>,
) -> RegisteredInput<Udp, Tk> {
    within("a registered attempt", attempts.recv())
        .await
        .expect("the server is running")
}

pub async fn ready<Tk: AddressTokens<PeerOf<Udp>>>(
    attempts: &mut Attempts<Tk>,
) -> ReadyInput<Udp, Tk> {
    let input = registered(attempts).await;
    within("the Initial arrives", input.initial_arrived())
        .await
        .unwrap()
}

/// What the tests read a first ClientHello with: the window the default
/// parser asks for, and otherwise what a connection has by default.
pub fn receive_settings() -> InitialReceiveSettings {
    let window = InitialWindow::server_message_requirement(&MessageLimits::default());
    InitialReceiveSettings {
        window: InitialWindow::check(window, window).unwrap(),
        max_ack_ranges: MaxAckRanges::DEFAULT,
        max_held_inputs: 16,
        max_held_input_bytes: 256 << 10,
        keep_first_flight_layout: false,
        max_retained_bytes: DEFAULT_MAX_RETAINED_BYTES,
    }
}

pub async fn send_on(link: &UdpLink<TokioClock>, payload: Bytes) {
    let batch = [OutgoingDatagram {
        payload: &payload,
        ecn: EcnMarking::NotEct,
    }];
    within("the datagram is sent", link.send(&batch))
        .await
        .unwrap();
}

// ---- 0-RTT ----

/// What the client sends in 0-RTT.
pub const EARLY_REQUEST: &[u8] = b"a request in 0-RTT";
/// What the server answers.
pub const EARLY_ANSWER: &[u8] = b"an answer to 0-RTT";

/// Take the link before selecting the client's role and configuration.
macro_rules! connect {
    ($role:ty, $config:expr, $handle:expr, $address:expr) => {{
        let link = within("the client takes a link", $handle.connect_link($address))
            .await
            .unwrap();
        let outgoing = link.configure::<$role>(
            $config.clone(),
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        spawn_connection!(outgoing.start().unwrap(), client_tls!($config))
    }};
}
pub(crate) use connect;

macro_rules! start_server {
    ($input:expr, $config:expr) => {
        start_server!($input, $config, Server)
    };
    ($input:expr, $config:expr, $role:ty) => {
        spawn_connection!(
            $input.start::<$role>($config.clone()).unwrap(),
            server_tls!($config)
        )
    };
}
pub(crate) use start_server;

/// Read the first ClientHello of an attempt before choosing a configuration.
macro_rules! read_client_hello {
    ($input:expr) => {
        read_client_hello!($input, Server)
    };
    ($input:expr, $role:ty) => {
        $input
            .receive::<$role>(receive_settings())
            .read_client_hello(MessageLimits::default())
    };
}
pub(crate) use read_client_hello;

/// Start an attempt whose first ClientHello was read; the reading chose the
/// role.
macro_rules! start_read_server {
    ($input:expr, $config:expr) => {
        spawn_connection!($input.start($config.clone()).unwrap(), server_tls!($config))
    };
}
pub(crate) use start_read_server;

/// A first connection from `client_handle` to `address`, which ends after
/// the client stored a ticket: what the second connection resumes.
macro_rules! first_connection {
    ($client:ty, $config:expr, $client_handle:expr, $server:ident, $incoming:expr, $stored:expr) => {{
        let (client_conn, client_driver) =
            connect!($client, $config, $client_handle, $server.address);
        let input = ready(&mut $incoming).await;
        let (server_conn, server_driver) = start_server!(input, $server.connection);
        within(
            "the client's handshake completes",
            client_conn.handshake_completed(),
        )
        .await
        .expect("the client's handshake completed");
        within(
            "the server's handshake completes",
            server_conn.handshake_completed(),
        )
        .await
        .expect("the server's handshake completed");
        // the server's NewSessionTicket comes after its Finished
        within(
            "a ticket is stored",
            $stored.wait_for(|stored| *stored >= 1),
        )
        .await
        .unwrap();
        client_conn.close(AppClose(1));
        within("the client's close", client_conn.closed()).await;
        within("the server's close", server_conn.closed()).await;
        within("the client's connection ends", client_driver)
            .await
            .unwrap();
        within("the server's connection ends", server_driver)
            .await
            .unwrap();
    }};
}
pub(crate) use first_connection;

/// The client writes `EARLY_REQUEST` on a new stream of `layer` and ends it,
/// and reads the answer to its end.
macro_rules! request_and_read_answer {
    ($layer:expr) => {{
        let (mut writer, mut reader) = within("a stream opens", $layer.open_bi())
            .await
            .expect("the early layer opens a stream");
        within(
            "the request is written",
            writer.write_all_unpin(Bytes::from_static(EARLY_REQUEST), ()),
        )
        .await
        .expect("the request is written");
        writer.close().expect("the request ends");
        let mut answer = Vec::new();
        while let Some(nitori_io::ChunkSegment {
            chunk,
            metadata: (),
        }) = within(
            "the answer is read",
            reader.read_chunk_unpin(NonZeroUsize::new(1024).unwrap()),
        )
        .await
        .expect("the answer is read")
        {
            answer.extend_from_slice(&chunk);
        }
        answer
    }};
}
pub(crate) use request_and_read_answer;

/// The server accepts a stream on `layer`, reads the request to its end and
/// answers with `EARLY_ANSWER`.
macro_rules! read_request_and_answer {
    ($layer:expr) => {{
        let (mut writer, mut reader) = within("a stream is accepted", $layer.accept_bi())
            .await
            .expect("the layer accepts a stream");
        let mut request = Vec::new();
        while let Some(nitori_io::ChunkSegment {
            chunk,
            metadata: (),
        }) = within(
            "the request is read",
            reader.read_chunk_unpin(NonZeroUsize::new(1024).unwrap()),
        )
        .await
        .expect("the request is read")
        {
            request.extend_from_slice(&chunk);
        }
        within(
            "the answer is written",
            writer.write_all_unpin(Bytes::from_static(EARLY_ANSWER), ()),
        )
        .await
        .expect("the answer is written");
        writer.close().expect("the answer ends");
        request
    }};
}
pub(crate) use read_request_and_answer;

// ---- the certificates ----

/// The certificates and keys of the tests: Ed25519, signed with
/// nitori_crypto_aws_lc.
pub mod pki {
    use super::*;

    pub use sakuya_test_support::pki::{key, root};

    /// The certificate of `key(2)` for example.com, issued by `root(1)`.
    pub fn leaf() -> Vec<u8> {
        sakuya_test_support::pki::leaf(2, 1, "example.com")
    }

    /// The client's verifier: it trusts `root(seed)` alone, and skips the
    /// check of certificate transparency, as the certificates carry no
    /// SCTs.
    pub fn verifier(seed: u8) -> Verifier {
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
            SystemClock,
        )
    }
}
