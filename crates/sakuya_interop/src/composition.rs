//! The composition of the programs' endpoints and connections: UDP on
//! tokio, QUIC v1 or compatible v1/v2 negotiation, the handshake
//! configurations with the runner's certificates, and the key log.
//!
//! It follows `sakuya_test_support`'s `tests/first_connection.rs`, with
//! the hq-interop ALPN, the runner's ECDSA certificate on the server, a
//! client that takes the server's key from its leaf certificate without
//! verifying the chain ([`crate::verify`]), random connection IDs and
//! larger limits. The DATAGRAM and reliable stream reset extensions are
//! parts of every connection; each announces its transport parameter
//! only in the test case for it ([`Extensions`]). Only `v2` uses the
//! compatible version negotiation root and advertises `version_information`.

use core::{
    fmt,
    num::{NonZeroU32, NonZeroU64},
    time::Duration,
};
use std::{
    hash::RandomState,
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(test)]
pub(crate) use crate::loopback::{bind as bind_client, bind as bind_server};
use bytes::Bytes;
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        handshake::{
            ClientHandshakeConfiguration, ClientHandshakeSettings, SharedClientAlertError,
        },
        offering::PreferenceOffering,
        ticket::{ClientTicketStore, StoredTicket, TakeOnceTicketMap},
    },
    clock::SystemClock,
    extension::alpn::{ProtocolName, ProtocolNameList},
    key_log::{KeyLog, KeyLogLabel},
    message::{HelloRandom, new_session_ticket::TicketLifetime},
    resumption::ResumptionScope,
    schedule::Exporter,
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::{
            ServerHandshakeConfiguration, ServerHandshakeSettings, SharedServerAlertError,
        },
        identity::CertifiedKey,
        layers::PassThroughLayers,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
};
use nitori_clock_tokio::TokioClock;
use nitori_crypto::{NamedGroup, Random as _, SignatureScheme, SigningKey};
use nitori_crypto_aws_lc::{AwsLcBackend, EcdsaSigningKey};
use nitori_hetero::{
    list::{List, list},
    sum::Sum,
};
use rustls_pki_types::{PrivateKeyDer, pem::PemObject as _};
use sakuya_connection::v1;
use sakuya_connection::v1::aead_usage::KeyUpdateThreshold;
use sakuya_connection::v1::retry::ContinueOnRetry;
use sakuya_connection_datagram::{self as datagram, DatagramConnectionArgs};
use sakuya_connection_reset_stream_at as reset_stream_at;
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_endpoint_v1::part::PassThroughPart;
use sakuya_endpoint_v1::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens, AeadNewTokenIssuer,
    },
    choices::EndpointChoices,
    client_token::BoundedAddressTokenStore,
    config::{
        ClientConfig, ClientCryptoReceiveCapacities, EndpointConfig, ServerConnectionConfig,
        ServerCryptoReceiveCapacities,
    },
    retry::{
        LoadStatelessRetryPolicy, StatelessRetryDecision, StatelessRetryInput, StatelessRetryPolicy,
    },
    role::{AcceptingServer, ClientConnectionChoices, ConnectingClient, ServerConnectionChoices},
};
use sakuya_qlog_v1::{QlogConfig, QlogWriter};
use sakuya_recovery_v1::loss::LossThresholds;
#[cfg(test)]
use sakuya_test_support::network::MemoryLink as UdpLink;
#[cfg(not(test))]
use sakuya_udp_tokio::UdpLink;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
            InitialMaxStreamDataUni, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
        preferred_address::PreferredAddressFamilies,
    },
};
use snafu::{ResultExt as _, Snafu};
use tokio::sync::watch;

use crate::{hq, key_log::KeyLogFile, verify::LeafKeyVerifier};

// ---- the endpoint's choices ----

pub(crate) type Links = Sum![UdpLink<TokioClock>];
type UdpSynchronization = crate::TlsSynchronization;

macro_rules! udp_endpoint {
    ($recognizer:ty) => {
        /// The endpoints of the programs: UDP on tokio.
        pub(crate) struct Udp;

        impl EndpointChoices for Udp {
            type Links = Links;
            type VersionRecognizer = $recognizer;
            type Clock = TokioClock;
            type Crypto = AwsLcBackend;
            type Random = AwsLcBackend;
            type WallClock = SystemClock;
            type ConnectionIds =
                sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator<
                    RandomConnectionIds,
                >;
            type Recognizer = ConnectionIdLengths;
            /// The family of `std` locks: the programs spawn locally, yet keep the
            /// composition an endpoint on several threads would have.
            type Synchronization = UdpSynchronization;
        }

        /// Routing and identity settings shared by both programs.
        pub(crate) fn endpoint_config() -> EndpointConfig<Udp> {
            EndpointConfig {
                clock: TokioClock,
                crypto: AwsLcBackend,
                random: AwsLcBackend,
                wall_clock: SystemClock,
                connection_ids:
                    sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator::new(
                        RandomConnectionIds,
                        sakuya_endpoint_v1::issuer::generator::ConnectionIdLimits {
                            total: core::num::NonZeroUsize::new(4096).unwrap(),
                            attempts: core::num::NonZeroUsize::new(3).unwrap(),
                        },
                    ),
                // invariant: 8 is a valid length
                recognizer: ConnectionIdLengths::new([
                    ConnectionIdLength::new(CID_LENGTH.into()).expect("a length")
                ]),
            }
        }
    };
}

udp_endpoint!(sakuya_wire_v1::header::V1);

/// The length of the connection IDs this side issues.
const CID_LENGTH: u8 = 8;

/// Connection IDs and stateless reset tokens drawn at random.
#[derive(Clone)]
pub(crate) struct RandomConnectionIds;

impl ConnectionIdGenerator for RandomConnectionIds {
    type Config = Self;

    fn new(_: &Self) -> Self {
        Self
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        // invariant: the operating system's generator does not fail on
        // Linux once the system is up
        let bytes: [u8; CID_LENGTH as usize] = AwsLcBackend.random().expect("random bytes");
        let token: [u8; 16] = AwsLcBackend.random().expect("random bytes");
        (
            NonEmptyCid::try_from(&bytes[..]).expect("eight bytes"),
            StatelessResetToken::new(token),
        )
    }

    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

// ---- the connections' choices ----

/// The application's reason for closing a connection: an application error
/// code.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HqCloseError(
    /// HQ application error code sent to the peer.
    pub(crate) u32,
);

impl fmt::Display for HqCloseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the application closed with {}", self.0)
    }
}

impl std::error::Error for HqCloseError {}

impl v1::close::ApplicationClose for HqCloseError {
    fn code(&self) -> ApplicationErrorCode {
        ApplicationErrorCode::new(VarInt::from_u32(self.0))
    }
}

pub(crate) type ServerTokens = AeadAddressTokens<AwsLcBackend>;
/// Where the client keeps the address validation tokens servers give it.
pub(crate) type ClientTokens = BoundedAddressTokenStore<ServerTarget, UdpSynchronization>;

macro_rules! hq_composition {
    ($root:ident, $endpoint:ty, $qlog:ty) => {
        /// The programs' choices: their application error, qlog
        /// for the connections' events, written where `QLOGDIR` says, and the
        /// default of everything else. The endpoint fixes the rest
        /// ([`ServerChoices`], [`ClientChoices`]).
        pub(crate) struct InteropChoices;

        sakuya_connection_defaults::host_choices!(impl for InteropChoices {
            common {
                type ApplicationError = HqCloseError;
                type Events<L> = QlogWriter<QlogWriterParts, TokioClock>;
            }
        });

        impl v1::common_choices::ServerHandshakeTypes for InteropChoices {
            type Exporter = Exporter<AwsLcBackend>;
            type AlertError =
                SharedServerAlertError<PassThroughLayers, SniTargets<Files>, CertifiedKey<SharedKey>>;
            type Target = Files;
        }

        impl v1::common_choices::ClientHandshakeTypes for InteropChoices {
            type Exporter = Exporter<AwsLcBackend>;
            type AlertError = SharedClientAlertError<LeafKeyVerifier>;
        }

        /// The choices of the server's connections.
        pub(crate) type ServerChoices =
            ServerConnectionChoices<Udp, InteropChoices, AeadNewTokenIssuer<AwsLcBackend>>;
        /// The choices of the client's connections.
        pub(crate) type ClientChoices =
            ClientConnectionChoices<Udp, InteropChoices, ClientTokens, ContinueOnRetry>;

        /// The parts of the connections: the root, and the two extensions.
        pub(crate) type Parts = List![$root, datagram::Part, reset_stream_at::Part];
        /// The endpoint's parts for [`Parts`]: the root, and the two extensions,
        /// configured with what their connections are given.
        pub(crate) type EndpointParts = List![
            $endpoint,
            PassThroughPart<datagram::Part>,
            PassThroughPart<reset_stream_at::Part>
        ];
        /// The parts of qlog's writer for [`Parts`]: the root, and the two
        /// extensions.
        pub(crate) type QlogWriterParts = List![
            $qlog,
            sakuya_connection_datagram::qlog::Part,
            sakuya_connection_reset_stream_at::qlog::Part
        ];
        pub(crate) struct ServerComposition;
        pub(crate) struct ClientComposition;

        sakuya_connection::composition!(impl Send for ServerComposition: server ServerChoices, [$root, datagram::Part, reset_stream_at::Part]);
        sakuya_connection::composition!(impl Send for ClientComposition: client ClientChoices, [$root, datagram::Part, reset_stream_at::Part]);

        pub(crate) type Server = AcceptingServer<ServerComposition, EndpointParts, ServerTokens>;
        pub(crate) type Client =
            ConnectingClient<ClientComposition, EndpointParts, ClientTokens, ContinueOnRetry>;
    };
}

use v1::Part;
hq_composition!(Part, v1::Part, v1::Part);

/// The stateless Retry policy of the server: always for the `retry` test
/// case, otherwise under load.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RetryPolicy {
    always: bool,
    load: LoadStatelessRetryPolicy,
}

impl<Peer> StatelessRetryPolicy<Peer> for RetryPolicy {
    fn decide(&self, input: &StatelessRetryInput<'_, Peer>) -> StatelessRetryDecision {
        if self.always {
            StatelessRetryDecision::SendRetry
        } else {
            self.load.decide(input)
        }
    }
}

// ---- the key log ----

/// The key log of the programs: the file `SSLKEYLOGFILE` names, or none.
#[derive(Clone, Debug, Default)]
pub(crate) struct OptionalKeyLog(Option<Arc<KeyLogFile>>);

impl OptionalKeyLog {
    /// The key log appending to `path`, or none without a path.
    pub(crate) fn open(path: Option<&Path>) -> std::io::Result<Self> {
        path.map(KeyLogFile::append_to)
            .transpose()
            .map(|file| Self(file.map(Arc::new)))
    }
}

impl KeyLog for OptionalKeyLog {
    fn log(&self, label: KeyLogLabel, client_random: &HelloRandom, secret: &[u8]) {
        if let Some(file) = &self.0 {
            file.log(label, client_random, secret);
        }
    }
}

// ---- the handshakes ----

/// The signing key of the server's certificate, shared by the handshakes of
/// its connections.
#[derive(Clone, Debug)]
pub(crate) struct SharedKey(Arc<EcdsaSigningKey>);

impl SigningKey for SharedKey {
    type Error = <EcdsaSigningKey as SigningKey>::Error;
    type Signing<'a> = <EcdsaSigningKey as SigningKey>::Signing<'a>;

    fn schemes(&self) -> &[SignatureScheme] {
        self.0.schemes()
    }

    fn sign<'a>(&'a self, scheme: SignatureScheme, message: &'a [u8]) -> Self::Signing<'a> {
        self.0.sign(scheme, message)
    }
}

/// The one target of the server: every name gets its files.
///
/// A type of its own rather than a `&'static str`: with a borrowed target,
/// the compiler does not see that the task running the handshake is `Send`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Files;

/// The server's session tickets, in memory; every connection's handshake
/// holds a clone, and clones share the table.
type ServerTickets =
    ZeroRttOnceTicketTable<Files, AwsLcBackend, SystemClock, TlsSynchronization, RandomState>;

/// The family the TLS stores keep their shared state in: the endpoint's.
pub(crate) type TlsSynchronization = sakuya_endpoint_v1::choices::SynchronizationOf<Udp>;

pub(crate) type ServerConfiguration = ServerHandshakeConfiguration<
    AwsLcBackend,
    PreferenceTable,
    ServerTickets,
    PassThroughLayers,
    SniTargets<Files>,
    CertifiedKey<SharedKey>,
    SystemClock,
    OptionalKeyLog,
    (),
    (),
>;

pub(crate) type ClientConfiguration = ClientHandshakeConfiguration<
    AwsLcBackend,
    PreferenceOffering<TlsSynchronization, RandomState>,
    Arc<WatchedTicketStore>,
    LeafKeyVerifier,
    SystemClock,
    OptionalKeyLog,
    (),
>;

fn alpn() -> ProtocolName<Bytes> {
    // invariant: the name is between 1 and 255 bytes
    ProtocolName::new(Bytes::from_static(hq::ALPN)).expect("a protocol name")
}

/// The cipher suites to offer: all three of QUIC, or ChaCha20 alone.
pub(crate) fn cipher_suites(chacha20_only: bool) -> Vec<CipherSuite> {
    if chacha20_only {
        vec![CipherSuite::TLS_CHACHA20_POLY1305_SHA256]
    } else {
        vec![
            CipherSuite::TLS_AES_128_GCM_SHA256,
            CipherSuite::TLS_AES_256_GCM_SHA384,
            CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
        ]
    }
}

fn groups() -> Vec<NamedGroup> {
    vec![NamedGroup::X25519, NamedGroup::SECP256R1]
}

/// Makes what each server connection runs its handshake with.
#[derive(Clone)]
pub(crate) struct ServerStarts {
    chain: Vec<Bytes>,
    key: SharedKey,
    cipher_suites: Vec<CipherSuite>,
    tickets: ServerTickets,
    key_log: OptionalKeyLog,
}

/// The server's certificate cannot be loaded.
#[derive(Debug, Snafu)]
pub enum CertificateError {
    /// A file cannot be read.
    #[snafu(display("cannot read {path}"))]
    Read {
        /// The file.
        path: String,
        /// Why.
        source: std::io::Error,
    },
    /// The chain cannot be read.
    #[snafu(display("the certificate chain cannot be read"))]
    Chain {
        /// Why.
        source: kasen_handshake::server::identity::PemChainError,
    },
    /// The private key is not PEM.
    #[snafu(display("the private key is not PEM"))]
    KeyPem {
        /// Why.
        source: rustls_pki_types::pem::Error,
    },
    /// The private key is not an ECDSA key.
    #[snafu(display("the private key is not an ECDSA key"))]
    Key {
        /// Why.
        source: nitori_crypto_aws_lc::EcdsaKeyDerError,
    },
}

fn read(path: &Path) -> Result<Vec<u8>, CertificateError> {
    std::fs::read(path).context(ReadSnafu {
        path: path.display().to_string(),
    })
}

impl ServerStarts {
    /// The configurations presenting the chain in `certs/cert.pem` with the key
    /// in `certs/priv.key`, issuing session tickets that allow 0-RTT when
    /// `early_data`.
    pub(crate) fn load(
        certs: &Path,
        cipher_suites: Vec<CipherSuite>,
        early_data: bool,
        key_log: OptionalKeyLog,
    ) -> Result<Self, CertificateError> {
        let chain_pem = read(&certs.join("cert.pem"))?;
        let key_pem = read(&certs.join("priv.key"))?;
        let key = PrivateKeyDer::from_pem_slice(&key_pem).context(KeyPemSnafu)?;
        let key = EcdsaSigningKey::from_der(&key).context(KeySnafu)?;
        let chain = CertifiedKey::from_pem_chain(&chain_pem, ())
            .context(ChainSnafu)?
            .certificates()
            .to_vec();
        Ok(Self {
            chain,
            key: SharedKey(Arc::new(key)),
            cipher_suites,
            tickets: ZeroRttOnceTicketTable::new(
                AwsLcBackend,
                SystemClock,
                2,
                // invariant: an hour is within a week
                TicketLifetime::new(3600).expect("a ticket lifetime"),
                early_data,
                1024,
            ),
            key_log,
        })
    }

    /// The configuration of one connection's handshake.
    pub(crate) fn start(&self) -> ServerConfiguration {
        // Clients send the runner's host names, or an address, or no SNI:
        // every name gets the one target.
        let mut targets = SniTargets::new();
        targets.set_fallback(Files, vec![alpn()]);
        ServerHandshakeConfiguration {
            backend: AwsLcBackend,
            choice: PreferenceTable::new(
                self.cipher_suites.clone(),
                groups(),
                GroupPreference::KeyShareFirst,
            ),
            tickets: self.tickets.clone(),
            layers: PassThroughLayers,
            targets,
            // invariant: `load` read at least one certificate
            identity: CertifiedKey::new(self.chain.clone(), self.key.clone()).expect("a chain"),
            clock: SystemClock,
            key_log: self.key_log.clone(),
            ticket_issue_failures: (),
            protocol_configuration: (),
            settings: ServerHandshakeSettings::default(),
        }
    }
}

/// Makes what each client connection runs its handshake with. It takes the
/// server's key from its leaf certificate without verifying the chain
/// ([`LeafKeyVerifier`]).
#[derive(Clone)]
pub(crate) struct ClientStarts {
    verifier: LeafKeyVerifier,
    cipher_suites: Vec<CipherSuite>,
    tickets: Arc<WatchedTicketStore>,
    key_log: OptionalKeyLog,
}

impl ClientStarts {
    /// Configurations offering `cipher_suites` with `key_log`. The client
    /// enables early data only for the `zerortt` test case.
    pub(crate) fn new(cipher_suites: Vec<CipherSuite>, key_log: OptionalKeyLog) -> Self {
        Self {
            verifier: LeafKeyVerifier::new(),
            cipher_suites,
            tickets: Arc::new(WatchedTicketStore::new(TakeOnceTicketMap::new(
                SystemClock,
                Duration::from_secs(86_400),
                4,
            ))),
            key_log,
        }
    }

    /// The number of tickets the handshakes have stored so far, which changes
    /// with each one a server sends.
    pub(crate) fn tickets_stored(&self) -> watch::Receiver<usize> {
        self.tickets.stored.subscribe()
    }

    /// The configuration of the handshake of one connection to `server_name`.
    pub(crate) fn start(&self, server_name: &ServerTarget) -> ClientConfiguration {
        ClientHandshakeConfiguration {
            backend: AwsLcBackend,
            // invariant: the key share group is one of the groups
            offering: PreferenceOffering::new(
                self.cipher_suites.clone(),
                groups(),
                vec![NamedGroup::X25519],
            )
            .expect("an offering"),
            tickets: Arc::clone(&self.tickets),
            verifier: self.verifier.clone(),
            clock: SystemClock,
            key_log: self.key_log.clone(),
            target: server_name.clone(),
            // invariant: one protocol name
            application_protocols: Some(
                ProtocolNameList::new(vec![alpn()]).expect("a protocol list"),
            ),
            protocol_configuration: (),
            settings: ClientHandshakeSettings::default(),
        }
    }
}

/// The client's tickets, in memory, counting the ones stored: a connection
/// that is to be resumed waits for a ticket before it closes.
pub(crate) struct WatchedTicketStore {
    tickets: TakeOnceTicketMap<SystemClock, TlsSynchronization, RandomState>,
    stored: watch::Sender<usize>,
}

impl WatchedTicketStore {
    fn new(tickets: TakeOnceTicketMap<SystemClock, TlsSynchronization, RandomState>) -> Self {
        Self {
            tickets,
            stored: watch::Sender::new(0),
        }
    }
}

impl ClientTicketStore for WatchedTicketStore {
    fn take(&self, target: &ServerTarget, scope: &ResumptionScope) -> Option<StoredTicket> {
        self.tickets.take(target, scope)
    }

    fn store(&self, target: &ServerTarget, scope: &ResumptionScope, ticket: StoredTicket) {
        self.tickets.store(target, scope, ticket);
        self.stored.send_modify(|stored| *stored += 1);
    }
}

// ---- the configurations ----

/// Shared transport settings for both versions and roles, with the
/// transport parameters both sides send: room for the runner's regular
/// transfers and for many streams, and no unidirectional
/// streams of the peer; the stream set raises the limits as the
/// application reads. Only the 25 MiB crosstraffic measurement exceeds
/// the initial stream credit. For the regular transfers a bidirectional
/// stream takes a whole file at once: a
/// peer may give up on a write its stream's credit holds back for a few
/// seconds (mvfst's HTTP/0.9 server resets the stream after 5 s), and the
/// stream set raises a stream's limit only once half of it was read.
macro_rules! v1_config {
    ($t:ty,$qlog:expr,$parts:ty) => {{
        let mut parameters = TransportParameters::<Vec<u8>>::new();
        parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
        parameters.set(InitialMaxData::new(VarInt::from_u32(16 << 20)));
        parameters.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(
            16 << 20,
        )));
        parameters.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
            16 << 20,
        )));
        parameters.set(InitialMaxStreamDataUni::new(VarInt::from_u32(1 << 20)));
        // invariant: 100 is below 2^60
        parameters.set(InitialMaxStreamsBidi::new(
            StreamCount::new(100).expect("a stream count"),
        ));
        sakuya_endpoint_v1::v1::ConnectionConfig::<$t, $parts> {
            transport_parameters: parameters.known,
            events: QlogConfig {
                dir: $qlog,
                clock: Some(TokioClock),
            },
            ..Default::default()
        }
    }};
}

/// Which extensions a side announces: those of the test case it runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Extensions {
    /// `max_datagram_frame_size`, the recommended 65535.
    pub(crate) datagram: bool,
    /// `reset_stream_at`.
    pub(crate) reset_stream_at: bool,
}

impl Extensions {
    /// What the DATAGRAM extension is given: its parameter when it is
    /// announced, and the default queues.
    fn datagram<C: Default>(self) -> DatagramConnectionArgs<C> {
        DatagramConnectionArgs {
            transport_parameters: list![self.datagram.then(|| {
                sakuya_wire_datagram::MaxDatagramFrameSize::new(VarInt::from(
                    datagram::RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE,
                ))
            })],
            queues: C::default(),
            resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
        }
    }

    /// What the reliable stream reset extension is given: its parameter
    /// when it is announced.
    fn reset_stream_at(self) -> reset_stream_at::ResetStreamAtConnectionArgs {
        reset_stream_at::ResetStreamAtConnectionArgs {
            transport_parameters: list![
                self.reset_stream_at
                    .then_some(sakuya_wire_reset_stream_at::ResetStreamAt)
            ],
            resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
        }
    }
}

fn thresholds() -> LossThresholds {
    // invariant: the recommended thresholds hold for a granularity of 1 ms
    LossThresholds::recommended(Duration::from_millis(1)).expect("thresholds")
}

/// How many packets sealed with one generation of 1-RTT keys make the
/// client initiate a key update under `keyupdate`: the runner's transfer of
/// 3 MB has the client seal far more ACK packets than that.
pub(crate) const KEY_UPDATE_AFTER: NonZeroU64 = NonZeroU64::new(100).unwrap();

// Keep transport limits and admission identical for all protocol lists.
macro_rules! connection_configs {
    ($server_parts:ty, $server_endpoint:ty, $client_parts:ty, $client_endpoint:ty, $server_root:path, $client_root:path $(, $extra:expr)?) => {
        /// The host keeps the admission policy apart from the connection settings.
        pub(crate) struct ServerSettings {
            pub(crate) connection: ServerConnectionConfig<ServerChoices, $server_endpoint>,
            pub(crate) tokens: ServerTokens,
            pub(crate) retry_policy: RetryPolicy,
        }

        /// The server's configuration.
        ///
        /// With `preferred`, the server gives that preferred address; the server
        /// binds it as well.
        pub(crate) fn server_config(
            always_retry: bool,
            extensions: Extensions,
            preferred: Option<PreferredAddressFamilies>,
            qlog_dir: Option<PathBuf>,
        ) -> ServerSettings {
            // invariant: the system's generator gives a key, and the defaults are
            // consistent
            let tokens = AeadAddressTokens::new(
                AwsLcBackend,
                AddressTokenKey::generate(&AwsLcBackend).expect("a token key"),
                AddressTokenLifetimes::default(),
                Default::default(),
            )
            .expect("an address token component");
            let load = LoadStatelessRetryPolicy::new(
                sakuya_endpoint_v1::retry::CapacityFraction::new(1, NonZeroU32::new(2).expect("two"))
                    .expect("a half"),
            );
            let mut connection = ServerConnectionConfig::<ServerChoices, $server_endpoint>::new(
                ServerCryptoReceiveCapacities {
                    initial: 16 * 1024 + 4,
                    handshake: 4096,
                },
                thresholds(),
                list![$server_root(v1_config!(ServerChoices, qlog_dir, $server_parts)), extensions.datagram(), extensions.reset_stream_at() $(,$extra)?],
            )
            .expect("a consistent server configuration");
            connection.preferred_address =
                preferred.map(sakuya_endpoint_v1::config::PreferredAddressConfig::Required);
            ServerSettings {
                connection,
                tokens,
                retry_policy: RetryPolicy {
                    always: always_retry,
                    load,
                },
            }
        }

        /// The client role's configuration; with `update_keys`, the client
        /// initiates a 1-RTT key update once [`KEY_UPDATE_AFTER`] packets were
        /// sealed with a generation.
        pub(crate) fn client_config(
            extensions: Extensions,
            update_keys: bool,
            qlog_dir: Option<PathBuf>,
        ) -> ClientConfig<ClientChoices, $client_endpoint, ClientTokens, ContinueOnRetry> {
            let mut v1 = v1_config!(ClientChoices, qlog_dir, $client_parts);
            if update_keys {
                v1.key_update = KeyUpdateThreshold {
                    after_packets: Some(KEY_UPDATE_AFTER),
                };
            }
            ClientConfig::new(
                ClientCryptoReceiveCapacities {
                    initial: 16 * 1024 + 4,
                    // the amplificationlimit test's chain of nine certificates
                    handshake: 64 * 1024 + 4,
                    one_rtt: 16 * 1024 + 4,
                },
                thresholds(),
                list![$client_root(v1), extensions.datagram(), extensions.reset_stream_at() $(,$extra)?],
                ClientTokens::new(),
                ContinueOnRetry,
            )
            .expect("a consistent client configuration")
        }
    };
}

connection_configs!(
    Parts,
    EndpointParts,
    Parts,
    EndpointParts,
    core::convert::identity,
    core::convert::identity
);

#[cfg(not(test))]
mod udp;
#[cfg(not(test))]
pub(crate) use udp::{bind_client, bind_server};

pub(crate) mod grease;
pub(crate) fn routing() -> sakuya_endpoint_v1::unmatched::RoutingConfig {
    Default::default()
}

pub(crate) mod v2;
