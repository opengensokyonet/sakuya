//! Shared harness for QUIC v2 and Compatible Version Negotiation UDP loopback tests.
//!
//! Deliberately declares no `sakuya_connection::composition!` invocations so each
//! integration test binary expands only the compositions its cases exercise.

pub mod host;
pub mod support;

pub use core::{
    fmt,
    future::Future,
    marker::PhantomData,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    time::Duration,
};
pub use std::{
    cell::RefCell,
    hash::RandomState,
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
        checks::encrypted_extensions::EarlyDataOutcome,
        handshake::{ClientHandshakeConfiguration, ClientHandshakeSettings},
        identity::NoClientCertificate,
        offering::PreferenceOffering,
        ticket::{ClientTicketStore, StoredTicket, TakeOnceTicketMap},
    },
    clock::SystemClock,
    extension::alpn::{ProtocolName, ProtocolNameList},
    message::{MessageLimits, new_session_ticket::TicketLifetime},
    resumption::ResumptionScope,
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
pub use nitori_clock_tokio::TokioClock;
pub use nitori_crypto::NamedGroup;
pub use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
pub use nitori_hetero::list::{List, list};
pub use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
pub use sakuya_connection::{
    clock::InstantOf,
    part::TransportParameterPosition,
    prelude::*,
    v1::{
        self,
        advancing::version_resumption_scope,
        application_handles::connection::ConnectionHandle,
        common_choices::CommonHostChoices,
        crypto::InitialWindow,
        events::{
            ConnectionClosed, ConnectionEvents, ConnectionState, EventInitiator, EventsStart,
            KeyChange, LostPacket, NoPartEvents, PacketEvents, PlainPacket, RecoveryMetrics,
            SharedEvents, StreamDataMoved, StreamStateChange,
        },
        first_flight::DEFAULT_MAX_RETAINED_BYTES,
        receive::DropReason,
        retry::ContinueOnRetry,
        state_choices::{StateHostChoices, StateMakerChoices},
    },
};
pub use sakuya_connection_v2::{
    CompatibleV1V2, CompatibleV1V2ClientArgs, CompatibleV1V2Part, CompatibleV1V2ServerArgs, OnlyV2,
    OnlyV2ClientArgs, OnlyV2Part, OnlyV2ServerArgs, select_vn_version,
};
pub use sakuya_connection_version_negotiation::{
    self as vn, OnlyV1, OnlyV1ClientArgs, OnlyV1ServerArgs,
};
pub use sakuya_datagram_routing_v1::route::recognizer::{
    ConnectionIdGenerator, ConnectionIdLengths,
};
pub use sakuya_endpoint_v1::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AddressTokens, AeadAddressTokens,
        AeadNewTokenIssuer, NewTokenAddress,
    },
    choices::{EndpointChoices, PeerOf},
    client_token::{AddressTokenStore, BoundedAddressTokenStore},
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, EndpointConfig,
        ServerConnectionConfig, ServerCryptoReceiveCapacities,
    },
    endpoint::Endpoint,
    incoming::InitialReceiveSettings,
    outgoing::ClientConfigOf,
    retry::{PresentedToken, StatelessRetryDecision, StatelessRetryInput, StatelessRetryPolicy},
    role::{
        AcceptingServer, AcceptingServerRole, ClientConnectionChoices, ConnectingClient,
        ConnectingClientRole, ServerConnectionChoices,
    },
    stateless_check::ReturnedToken,
    unmatched::{RoutingConfig, queue::QueuedReceiver},
    version_negotiation_part::{
        VersionNegotiationClientConfig, VersionNegotiationPart, VersionNegotiationServerConfig,
    },
};
pub use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer, V2};
pub use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
pub use sakuya_stream_v1::connection::{CloseReason, ImmediateClose, TransportImmediateClose};
pub use sakuya_test_support::{
    driving::{ClientHandshakeConfig, Configured, ServerHandshakeConfig},
    pki as shared_pki,
};
pub use sakuya_udp_tokio::{
    UdpBinding, UdpBindingConfig, UdpBindingRequest, UdpLink, UdpLinkDriver,
};
pub use sakuya_var_int::VarInt;
pub use sakuya_wire::{parts::Lookup, version::Version};
pub use sakuya_wire_v1::{
    connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    encryption_level::EncryptionLevel,
    header::{V1, VERSION as V1_VERSION},
    parameters::ParametersOf,
    stream_id::StreamId,
    transport_error::TransportErrorCode,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni, InitialMaxStreamsBidi,
            InitialMaxStreamsUni, MaxIdleTimeout,
        },
    },
};
pub use sakuya_wire_v2::VERSION as V2_VERSION;
pub use sakuya_wire_version_negotiation::{VERSION_NEGOTIATION_ERROR, VersionInformation};

pub use super::udp::{
    AppClose, CountingConnectionIds, DEADLINE, Links, TestConnectionIds, UdpSynchronization,
    aead_tokens, bind, run, thresholds, within,
};
pub use support::*;

// `ConnectionIdLengths` is the recognizer for CIDs, `$recognizer` is VersionRecognizer.
macro_rules! define_udp_endpoint {
    ($name:ident, $recognizer:ty) => {
        pub struct $name;

        impl sakuya_endpoint_v1::choices::EndpointChoices for $name {
            type Links = crate::common::udp::Links;
            type Clock = nitori_clock_tokio::TokioClock;
            type Crypto = nitori_crypto_aws_lc::AwsLcBackend;
            type Random = nitori_crypto_aws_lc::AwsLcBackend;
            type WallClock = kasen_handshake::clock::SystemClock;
            type ConnectionIds = crate::common::udp::TestConnectionIds;
            type Recognizer = sakuya_datagram_routing_v1::route::recognizer::ConnectionIdLengths;
            type Synchronization = crate::common::udp::UdpSynchronization;
            type VersionRecognizer = $recognizer;
        }
    };
}
pub(crate) use define_udp_endpoint;

define_udp_endpoint!(UdpV1, V1);
define_udp_endpoint!(UdpV2, V2);
define_udp_endpoint!(UdpV1V2, V1OrV2Recognizer);

pub type ServerChoicesV1 =
    ServerConnectionChoices<UdpV1, ObservedHost, AeadNewTokenIssuer<AwsLcBackend>>;
pub type ServerChoicesV2 =
    ServerConnectionChoices<UdpV2, ObservedHost, AeadNewTokenIssuer<AwsLcBackend>>;
pub type ServerChoicesCompat =
    ServerConnectionChoices<UdpV1V2, ObservedHost, AeadNewTokenIssuer<AwsLcBackend>>;
pub type ClientChoicesV1 =
    ClientConnectionChoices<UdpV1, ObservedHost, WatchedAddressTokens, ContinueOnRetry>;
pub type ClientChoicesV2 =
    ClientConnectionChoices<UdpV2, ObservedHost, WatchedAddressTokens, ContinueOnRetry>;
pub type ClientChoicesCompat =
    ClientConnectionChoices<UdpV1V2, ObservedHost, WatchedAddressTokens, ContinueOnRetry>;

pub type PartsPureV1 = List![v1::Part];
pub type PartsOnlyV1 = List![VersionNegotiationPart<OnlyV1>];
pub type PartsOnlyV2 = List![VersionNegotiationPart<OnlyV2>];
pub type PartsCompat = List![VersionNegotiationPart<CompatibleV1V2>];

pub fn endpoint_config<E>() -> EndpointConfig<E>
where
    E: EndpointChoices<
            Clock = TokioClock,
            Crypto = AwsLcBackend,
            Random = AwsLcBackend,
            WallClock = SystemClock,
            ConnectionIds = TestConnectionIds,
            Recognizer = ConnectionIdLengths,
        >,
{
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

pub fn server_conn_capacities() -> ServerCryptoReceiveCapacities {
    ServerCryptoReceiveCapacities {
        initial: 16 * 1024 + 4,
        handshake: 4096,
    }
}

pub fn client_conn_capacities() -> ClientCryptoReceiveCapacities {
    ClientCryptoReceiveCapacities {
        initial: 16 * 1024 + 4,
        handshake: 64 * 1024 + 4,
        one_rtt: 16 * 1024 + 4,
    }
}

macro_rules! base_v1_config {
    ($events:expr) => {{
        let mut parameters =
            sakuya_wire_v1::transport_parameters::TransportParameters::<Vec<u8>>::new();
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::ActiveConnectionIdLimit::new(
                sakuya_var_int::VarInt::from_u32(4),
            )
            .unwrap(),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::MaxIdleTimeout::new(
                sakuya_var_int::VarInt::from_u32(30_000),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxData::new(
                sakuya_var_int::VarInt::from_u32(16 << 20),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamDataBidiLocal::new(
                sakuya_var_int::VarInt::from_u32(4 << 20),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamDataBidiRemote::new(
                sakuya_var_int::VarInt::from_u32(4 << 20),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamDataUni::new(
                sakuya_var_int::VarInt::from_u32(1 << 20),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamsBidi::new(
                sakuya_wire_v1::stream_count::StreamCount::new(100).unwrap(),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamsUni::new(
                sakuya_wire_v1::stream_count::StreamCount::new(100).unwrap(),
            ),
        );
        sakuya_endpoint_v1::v1::ConnectionConfig {
            transport_parameters: parameters.known,
            events: crate::common::vn::support::ObservedEventsConfig($events),
            ..Default::default()
        }
    }};
}
pub(crate) use base_v1_config;

pub struct ServerPlan<C> {
    pub connection: C,
    pub routing: RoutingConfig,
    pub tokens: host::Tokens,
    pub policy: TestRetryPolicy,
}

macro_rules! server_plan {
    ($starts:expr, $capacities:expr, $loss:expr, $parts:expr, $tokens:expr, $policy:expr $(,)?) => {
        crate::common::vn::ServerPlan {
            connection: sakuya_test_support::driving::Configured::new(
                $starts,
                sakuya_endpoint_v1::config::ServerConnectionConfig::new($capacities, $loss, $parts)
                    .unwrap(),
            ),
            routing: sakuya_endpoint_v1::unmatched::RoutingConfig::default(),
            tokens: $tokens,
            policy: $policy,
        }
    };
}
pub(crate) use server_plan;

pub type ServerSettings<E, S> = Configured<
    ServerConnectionConfig<
        <S as AcceptingServerRole<E>>::Choices,
        <S as AcceptingServerRole<E>>::Parts,
    >,
    ServerStarts,
>;

pub struct RunningServer<E: EndpointChoices, C>
where
    host::Tokens: AddressTokens<PeerOf<E>>,
{
    pub endpoint: Endpoint<E>,
    pub attempts: host::Attempts<E>,
    pub connection: C,
    pub address: SocketAddr,
    pub service: tokio::task::JoinHandle<()>,
    pub driver: tokio::task::JoinHandle<()>,
}

pub fn spawn_server<E, S>(
    plan: ServerPlan<ServerSettings<E, S>>,
    declarations: BindingDeclarations,
) -> RunningServer<E, ServerSettings<E, S>>
where
    E: EndpointChoices<
            Links = Links,
            Unmatched = QueuedReceiver<E>,
            Clock = TokioClock,
            Crypto = AwsLcBackend,
            Random = AwsLcBackend,
            WallClock = SystemClock,
            ConnectionIds = TestConnectionIds,
            Recognizer = ConnectionIdLengths,
            Synchronization = UdpSynchronization,
        >,
    S: AcceptingServerRole<E, Tokens = host::Tokens>,
{
    let host::Listening {
        endpoint,
        attempts,
        service,
    } = host::listen(
        endpoint_config::<E>(),
        plan.routing,
        plan.tokens,
        plan.policy,
    );
    let service = tokio::task::spawn_local(service);
    let socket = bind();
    let address = socket.local_address();
    let (_handle, driver) = endpoint
        .add_accepting_binding(socket, declarations)
        .unwrap();
    let driver = tokio::task::spawn_local(async move {
        let _ = driver.await;
    });
    RunningServer {
        endpoint,
        address,
        attempts,
        connection: plan.connection,
        service,
        driver,
    }
}

pub type SpawnedClient<E, C> = (
    Endpoint<E>,
    sakuya_endpoint_v1::endpoint::BindingHandle<UdpBinding<TokioClock>, E>,
    Configured<ClientConfigOf<C, E>, ClientStarts>,
    tokio::task::JoinHandle<()>,
);

pub fn spawn_client<E, C>(
    config: Configured<ClientConfigOf<C, E>, ClientStarts>,
) -> SpawnedClient<E, C>
where
    E: EndpointChoices<
            Links = Links,
            Unmatched = QueuedReceiver<E>,
            Clock = TokioClock,
            Crypto = AwsLcBackend,
            Random = AwsLcBackend,
            WallClock = SystemClock,
            ConnectionIds = TestConnectionIds,
            Recognizer = ConnectionIdLengths,
            Synchronization = UdpSynchronization,
        >,
    C: ConnectingClientRole<E>,
{
    let endpoint = host::client(endpoint_config::<E>());
    let (handle, driver) = endpoint
        .add_connect_only_binding(bind(), BindingDeclarations::default())
        .unwrap();
    let driver = tokio::task::spawn_local(async move {
        let _ = driver.await;
    });
    (endpoint, handle, config, driver)
}

/// What a server connection made with `$config` runs its handshake with.
macro_rules! server_tls {
    ($config:expr) => {{ sakuya_test_support::driving::ServerHandshakeConfig::start($config.handshake()) }};
}
pub(crate) use server_tls;

/// What a connection to `example.com` made with `$config` runs its
/// handshake with.
macro_rules! client_tls {
    ($config:expr) => {{
        sakuya_test_support::driving::ClientHandshakeConfig::start(
            $config.handshake(),
            &kasen_handshake::client::ServerTarget::from_host_name("example.com").unwrap(),
        )
    }};
}
pub(crate) use client_tls;

macro_rules! drive_connection {
    ($started:expr, $tls:expr) => {{
        let shared = sakuya_test_support::driving::share($started, $tls, |driver| {
            ::std::rc::Rc::new(::std::cell::RefCell::new(driver))
        });
        let handle = sakuya_connection::v1::application_handles::connection::ConnectionHandle::new(
            shared.connection,
        );
        let driver = tokio::task::spawn_local(shared.driver);
        (handle, driver)
    }};
}
pub(crate) use drive_connection;

macro_rules! exchange_bidi_streams {
    ($client_conn:expr, $server_conn:expr) => {{
        use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
        use sakuya_connection::v1::application_handles::{
            established_layer::{AcceptStreams as _, OpenStreams as _},
            stream::StreamWrite as _,
        };
        let client_layer =
            crate::common::udp::within("client established", $client_conn.established())
                .await
                .expect("client established");
        let server_layer =
            crate::common::udp::within("server established", $server_conn.established())
                .await
                .expect("server established");

        let (mut cw, mut cr) = crate::common::udp::within("client open_bi", client_layer.open_bi())
            .await
            .expect("open_bi");

        crate::common::udp::within(
            "client writes request",
            cw.write_all_unpin(bytes::Bytes::from_static(b"hello-quic-v2"), ()),
        )
        .await
        .unwrap();
        cw.close().unwrap();

        let (mut sw, mut sr) =
            crate::common::udp::within("server accept_bi", server_layer.accept_bi())
                .await
                .expect("accept_bi");

        let mut received = Vec::new();
        while let Some(chunk) = crate::common::udp::within(
            "server reads",
            sr.read_chunk_unpin(core::num::NonZeroUsize::new(64).unwrap()),
        )
        .await
        .unwrap()
        {
            received.extend_from_slice(chunk.chunk.as_ref());
        }
        assert_eq!(received, b"hello-quic-v2");

        crate::common::udp::within(
            "server writes response",
            sw.write_all_unpin(bytes::Bytes::from_static(b"ack-from-server"), ()),
        )
        .await
        .unwrap();
        sw.close().unwrap();

        let mut reply = Vec::new();
        while let Some(chunk) = crate::common::udp::within(
            "client reads",
            cr.read_chunk_unpin(core::num::NonZeroUsize::new(64).unwrap()),
        )
        .await
        .unwrap()
        {
            reply.extend_from_slice(chunk.chunk.as_ref());
        }
        assert_eq!(reply, b"ack-from-server");
    }};
}
pub(crate) use exchange_bidi_streams;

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
