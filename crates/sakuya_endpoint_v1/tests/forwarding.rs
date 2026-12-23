//! The proof of concept of passthrough forwarding: one endpoint on one UDP
//! socket is the server of some connections and, without being their
//! server, forwards the datagrams of others to another server.
//!
//! The Relay endpoint reads each first ClientHello before it answers
//! anything. For the name it serves, a.example, it starts local I/O.
//! For b.example it hands the connection off: it opens a UDP socket of its
//! own to the backend for the connection, builds the first flight it read
//! again from the layout, and from then on forwards the datagrams as they
//! are, the client's to the backend from that socket and the backend's to
//! the client from the Relay's socket. The client's handshake is with the
//! backend, which presents a certificate for b.example only.
//!
//! The client sends to the backend's connection IDs once it knows them, and
//! those come to the Relay's socket too. The backend gives the Relay each
//! connection ID before it may issue it: before starting a connection it
//! offers the Relay a batch over a TCP connection, the Relay registers them
//! for the connection that arrived from the socket the offer names and
//! acknowledges, and only then does the backend start, with a generator
//! that issues from that batch alone.
//!
//! It is an experiment: the designed passthrough forwarding goes with the
//! Relay layer of nested ECH, and rewrites the client's Initial CRYPTO into
//! the middle ClientHello. Here there is no ECH, so the middle ClientHello
//! is the one the client sent and the first flight is built with the same
//! CRYPTO data; later datagrams are forwarded as they are.

#![cfg(target_os = "linux")]
#![recursion_limit = "512"]

use core::{
    fmt,
    future::{Future, poll_fn},
    net::{Ipv4Addr, SocketAddr},
    num::{NonZeroU32, NonZeroUsize},
    pin::pin,
    task::Poll,
    time::Duration,
};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, VecDeque},
    hash::RandomState,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use futures_util::Stream as _;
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
    message::{MessageLimits, new_session_ticket::TicketLifetime},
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
use nitori_clock_tokio::TokioClock;
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use nitori_hetero::{
    list::{List, list},
    sum::{Sum, Sum1},
};
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use nitori_sync::MutexSynchronization;
use sakuya_connection::connection_driver::ConnectionDriver;
use sakuya_connection::prelude::*;
use sakuya_connection::v1::{
    self,
    application_handles::connection::ConnectionHandle,
    crypto::InitialWindow,
    first_flight::{DEFAULT_MAX_RETAINED_BYTES, InitialPacketLayout, PacketLayout},
    retry::ContinueOnRetry,
};
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_endpoint_v1::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens, AeadNewTokenIssuer,
    },
    choices::EndpointChoices,
    client_token::BoundedAddressTokenStore,
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, EndpointConfig,
        ServerConnectionConfig, ServerCryptoReceiveCapacities,
    },
    incoming::InitialReceiveSettings,
    passthrough::PassthroughHandoff,
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
    role::ServerConnectionChoices,
    role::{AcceptingServer, ClientConnectionChoices, ConnectingClient},
    unmatched::RoutingConfig,
};
use sakuya_link::{EcnMarking, Link as _, OutgoingDatagram};
use sakuya_packet_protection_v1::{
    backend::AEAD_TAG_LEN,
    header_protection::HeaderProtectionKey,
    initial::{INITIAL_AEAD, InitialSecrets},
    packet_key::PacketKey,
    packet_number::TruncatedPacketNumber,
};
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_test_support::driving::{
    self, ClientHandshakeConfig, Configured, ServerHandshakeConfig,
};
use sakuya_udp_tokio::{UdpBinding, UdpBindingConfig, UdpBindingRequest, UdpLink, UdpLinkDriver};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::connection_id::{
    ConnectionId, ConnectionIdLength, NonEmptyCid, StatelessResetToken,
};
use sakuya_wire_v1::{
    frame::{
        crypto::{CryptoFrame, codec::write_crypto_frame},
        padding::{PaddingRun, codec::write_padding_run},
        ping::{PingFrame, codec::write_ping_frame},
    },
    header::{LongPacketHeader, codec::write_long_packet_header},
};
use time::UtcDateTime;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, oneshot},
    task::JoinSet,
};

#[path = "common/vn/host.rs"]
mod host;

/// How long any step may take.
const DEADLINE: Duration = Duration::from_secs(5);

/// How long the Relay keeps forwarding a connection after the last
/// datagram in either direction.
const IDLE: Duration = Duration::from_secs(1);

/// How many connection IDs the backend gives the Relay for each
/// connection: its first, and those it may issue later.
const BATCH: usize = 8;

// ---- the endpoints' choices ----

/// The endpoints of the tests: UDP on tokio.
struct Udp;

type Links = Sum![UdpLink<TokioClock>];
type UdpSynchronization =
    sakuya_endpoint_v1::synchronization::RefCellEndpointSynchronization<RandomState>;

impl EndpointChoices for Udp {
    type Links = Links;
    type Clock = TokioClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds =
        sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator<Ids>;
    type Recognizer = ConnectionIdLengths;
    type Synchronization = UdpSynchronization;
}

/// Connection IDs of eight bytes, with tokens from the same bytes: from a
/// counter the endpoint shares, or, for a connection given them, from a
/// list prepared beforehand.
#[derive(Clone)]
enum Ids {
    /// From the counter.
    Counting(Arc<AtomicU64>),
    /// From the list; how many it gave is counted in the cell.
    Prepared(VecDeque<NonEmptyCid>, Arc<AtomicUsize>),
}

impl ConnectionIdGenerator for Ids {
    type Config = Self;

    fn new(config: &Self) -> Self {
        config.clone()
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        let cid = match self {
            Self::Counting(next) => counted(next.fetch_add(1, Ordering::Relaxed)),
            Self::Prepared(list, given) => {
                given.fetch_add(1, Ordering::Relaxed);
                list.pop_front()
                    .expect("the backend gave the Relay enough connection IDs")
            }
        };
        let mut token = [0; 16];
        token[..8].copy_from_slice(cid.as_bytes());
        (cid, StatelessResetToken::new(token))
    }

    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

/// The connection ID of the count `n`.
fn counted(n: u64) -> NonEmptyCid {
    NonEmptyCid::try_from(&n.to_be_bytes()[..]).expect("eight bytes")
}

// ---- the connections' choices ----

/// The application's error type for closing.
#[derive(Debug, PartialEq, Eq)]
struct AppClose(u32);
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
/// default of everything else.
struct Mine;
sakuya_test_support::handshake_types!(Mine, server ServerConfiguration, client ClientConfiguration);

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T> for Mine {
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Mine {}

type ServerChoices = ServerConnectionChoices<Udp, Mine, AeadNewTokenIssuer<AwsLcBackend>>;
type ClientChoices = ClientConnectionChoices<Udp, Mine, ClientTokens, ContinueOnRetry>;

type Parts = List![v1::Part];
struct ServerComposition;
struct ClientComposition;
sakuya_connection::composition!(impl for ServerComposition: ServerChoices => sakuya_v1_test_server);
sakuya_connection::composition!(impl for ClientComposition: ClientChoices => sakuya_v1_test_client);

type Server = AcceptingServer<ServerComposition, Parts, AeadAddressTokens<AwsLcBackend>>;
type ClientTokens = BoundedAddressTokenStore<ServerTarget, UdpSynchronization>;
type Client = ConnectingClient<ClientComposition, Parts, ClientTokens, ContinueOnRetry>;

/// A server's connection of the tests.
type ServerConnection = ConnectionDriver<ServerComposition>;
/// A client's connection of the tests.
type ClientConnection = ConnectionDriver<ClientComposition>;

type Settings = Configured<ServerConnectionConfig<ServerChoices, Parts>, ServerStarts>;

type ServerHandle = ConnectionHandle<Rc<RefCell<ServerConnection>>>;
type ClientHandle = ConnectionHandle<Rc<RefCell<ClientConnection>>>;

// ---- the handshakes ----

/// The family the TLS stores keep their shared state in.
type TlsSynchronization = MutexSynchronization;

type Verifier = WebPkiVerifier<
    AwsLcBackend,
    AnchorStore<TlsSynchronization>,
    SpkiDistrustList<TlsSynchronization>,
    NoRevocationCheck,
    EmbeddedSctPolicy<TlsSynchronization>,
    SystemClock,
>;

type ServerConfiguration = ServerHandshakeConfiguration<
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

type ClientConfiguration = ClientHandshakeConfiguration<
    AwsLcBackend,
    PreferenceOffering<TlsSynchronization, RandomState>,
    Arc<TakeOnceTicketMap<SystemClock, TlsSynchronization, RandomState>>,
    Verifier,
    NoClientCertificate,
    SystemClock,
    (),
    (),
>;

fn h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).unwrap()
}

/// Makes each server connection's handshake configuration for `name`, with a
/// certificate of `key(seed)` for that name alone.
#[derive(Clone)]
struct ServerStarts {
    name: &'static str,
    seed: u8,
}

impl ServerHandshakeConfig for ServerStarts {
    type Start = ServerConfiguration;

    fn start(&self) -> ServerConfiguration {
        let mut targets = SniTargets::new();
        targets.insert(self.name, "web", vec![h3()]);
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
                vec![Bytes::from(pki::leaf(self.name, self.seed))],
                pki::key(self.seed),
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

/// Makes each client connection's handshake configuration, which trusts
/// `root(1)`.
#[derive(Clone)]
struct ClientStarts {
    tickets: Arc<TakeOnceTicketMap<SystemClock, TlsSynchronization, RandomState>>,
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
            key_log: (),
            target: server_name.clone(),
            application_protocols: Some(ProtocolNameList::new(vec![h3()]).unwrap()),
            protocol_configuration: (),
            settings: ClientHandshakeSettings::default(),
        }
    }
}

// ---- the configurations ----

/// The default configuration of version 1, whose transport parameters let
/// the peer open streams.
macro_rules! v1_config {
    ($t:ty) => {
        sakuya_endpoint_v1::v1::ConnectionConfig::<$t, Parts>::default()
    };
}

fn thresholds() -> LossThresholds {
    LossThresholds::recommended(Duration::from_millis(1)).unwrap()
}

/// An endpoint's configuration, its connection IDs counted from `first`.
fn endpoint_config(first: u64) -> EndpointConfig<Udp> {
    EndpointConfig {
        clock: TokioClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids:
            sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator::new(
                Ids::Counting(Arc::new(AtomicU64::new(first))),
                sakuya_endpoint_v1::issuer::generator::ConnectionIdLimits {
                    total: core::num::NonZeroUsize::new(1024).unwrap(),
                    attempts: core::num::NonZeroUsize::new(1).unwrap(),
                },
            ),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    }
}

fn server_config(starts: ServerStarts) -> Settings {
    Configured::new(
        starts,
        ServerConnectionConfig::new(
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![v1_config!(ServerChoices)],
        )
        .unwrap(),
    )
}

fn listen(first: u64) -> host::Listening<Udp, impl Future<Output = ()>> {
    host::listen(
        endpoint_config(first),
        RoutingConfig::default(),
        AeadAddressTokens::new(
            AwsLcBackend,
            AddressTokenKey::generate(&AwsLcBackend).unwrap(),
            AddressTokenLifetimes::default(),
            Default::default(),
        )
        .unwrap(),
        LoadStatelessRetryPolicy::new(
            CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
        ),
    )
}

fn client_config()
-> Configured<ClientConfig<ClientChoices, Parts, ClientTokens, ContinueOnRetry>, ClientStarts> {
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
            list![v1_config!(ClientChoices)],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap(),
    )
}

// ---- running ----

fn run(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds");
    tokio::task::LocalSet::new().block_on(&runtime, test);
}

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("{what} within {DEADLINE:?}"))
}

async fn drain(mut tasks: JoinSet<()>) {
    while let Some(result) = tasks.join_next().await {
        result.expect("a loopback task panicked");
    }
}

/// Waits until `done` holds.
async fn until(what: &str, done: impl Fn() -> bool) {
    within(what, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

fn bind() -> UdpBinding<TokioClock> {
    UdpLinkDriver::new(TokioClock)
        .expect("the interfaces are read")
        .bind(
            &UdpBindingRequest::address(Ipv4Addr::LOCALHOST.into(), 0),
            UdpBindingConfig::default(),
        )
        .expect("a loopback socket binds")
}

// ---- the Relay ----

/// What the Relay's tasks share, and what the test reads of them.
#[derive(Default)]
struct RelayState {
    /// How many incoming connections the Relay endpoint gave.
    incomings: Cell<usize>,
    /// The connections the Relay started.
    started: RefCell<Vec<ServerHandle>>,
    /// The connections being forwarded, by the Relay's socket to the
    /// backend for each: where the offers of the backend's connection IDs
    /// for it go.
    forwarding: RefCell<HashMap<SocketAddr, mpsc::UnboundedSender<Offer>>>,
    /// The client's first destination connection ID of each connection
    /// handed off.
    handed_off: RefCell<Vec<ConnectionId>>,
    /// The datagrams the Relay forwarded from clients to the backend.
    forwarded: RefCell<Vec<Bytes>>,
}

/// Connection IDs the backend offers for one connection, to be registered
/// before `registered` is told.
struct Offer {
    ids: Vec<NonEmptyCid>,
    registered: oneshot::Sender<()>,
}

/// The Relay's application: it reads each first ClientHello, starts the
/// connections for a.example, hands those for b.example off and forwards
/// them to `backend`, and answers nothing else.
async fn relay(
    mut incoming: host::Attempts<Udp>,
    config: Settings,
    backend: SocketAddr,
    state: Rc<RelayState>,
) {
    let config = Rc::new(config);
    let mut tasks = JoinSet::new();
    while let Some(input) = incoming.recv().await {
        let config = Rc::clone(&config);
        state.incomings.set(state.incomings.get() + 1);
        let state = Rc::clone(&state);
        tasks.spawn_local(async move {
            let Ok(ready) = input.initial_arrived().await else {
                return;
            };
            let limits = MessageLimits::default();
            let window = InitialWindow::server_message_requirement(&limits);
            let input = ready.receive::<Server>(InitialReceiveSettings {
                window: InitialWindow::check(window, window).unwrap(),
                max_ack_ranges: MaxAckRanges::DEFAULT,
                max_held_inputs: 16,
                max_held_input_bytes: 256 << 10,
                keep_first_flight_layout: true,
                max_retained_bytes: DEFAULT_MAX_RETAINED_BYTES,
            });
            let Ok(input) = input.read_client_hello(limits).await else {
                return;
            };
            let name = input
                .first_client_hello()
                .expect("the default parser recorded the ClientHello")
                .client_hello()
                .server_name()
                .map(|name| name.host_name().clone());
            match name.as_deref() {
                Some(b"a.example") => {
                    let configuration = config.handshake().start();
                    let shared = driving::share(
                        input.start(config.config.clone()).unwrap(),
                        configuration,
                        |driver| Rc::new(RefCell::new(driver)),
                    );
                    state
                        .started
                        .borrow_mut()
                        .push(ConnectionHandle::new(shared.connection));
                    let _ = shared.driver.await;
                }
                Some(b"b.example") => {
                    let handoff = input.into_passthrough_handoff().unwrap();
                    forward(handoff, backend, state).await;
                }
                _ => {}
            }
        });
    }
    drain(tasks).await;
}

/// What the forwarding of one connection waits for next.
enum Event {
    Offer(Offer),
    FromClient(Bytes),
    FromBackend(usize),
    Idle,
}

/// Forwards the connection `handoff` gives to `backend` from a socket of
/// its own, until it is idle for [`IDLE`].
async fn forward(handoff: PassthroughHandoff<Udp>, backend: SocketAddr, state: Rc<RelayState>) {
    let socket = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    socket.connect(backend).await.unwrap();
    let own = socket.local_addr().unwrap();
    let (offers_sender, mut offers) = mpsc::unbounded_channel();
    state.forwarding.borrow_mut().insert(own, offers_sender);
    state.handed_off.borrow_mut().push(handoff.client_dcid);
    for datagram in rebuild_first_flight(&handoff) {
        socket.send(&datagram).await.unwrap();
    }
    let PassthroughHandoff { link, receiver, .. } = handoff;
    let registrar = receiver.registrar();
    // a receive in progress goes on across the other events: dropping it
    // could leave a datagram it was judging to the other candidates
    let mut from_client = pin!(futures_util::stream::unfold(
        receiver,
        |mut receiver| async {
            let datagram = receiver.recv().await;
            Some((datagram, receiver))
        }
    ));
    let mut buffer = vec![0; 65_536];
    let mut idle = pin!(tokio::time::sleep(IDLE));
    loop {
        let event = poll_fn(|cx| {
            if let Poll::Ready(Some(offer)) = offers.poll_recv(cx) {
                return Poll::Ready(Event::Offer(offer));
            }
            if let Poll::Ready(Some(datagram)) = from_client.as_mut().poll_next(cx) {
                return Poll::Ready(Event::FromClient(Bytes::copy_from_slice(
                    datagram.payload(),
                )));
            }
            let mut read = ReadBuf::new(&mut buffer);
            if let Poll::Ready(result) = socket.poll_recv(cx, &mut read) {
                result.unwrap();
                return Poll::Ready(Event::FromBackend(read.filled().len()));
            }
            if idle.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Event::Idle);
            }
            Poll::Pending
        })
        .await;
        match event {
            Event::Offer(offer) => {
                for id in offer.ids {
                    registrar.register(id);
                }
                let _ = offer.registered.send(());
            }
            Event::FromClient(datagram) => {
                state.forwarded.borrow_mut().push(datagram.clone());
                socket.send(&datagram).await.unwrap();
            }
            Event::FromBackend(len) => {
                let batch = [OutgoingDatagram {
                    payload: &buffer[..len],
                    ecn: EcnMarking::NotEct,
                }];
                link.send(&batch).await.unwrap();
            }
            Event::Idle => break,
        }
        idle.as_mut().reset(tokio::time::Instant::now() + IDLE);
    }
    state.forwarding.borrow_mut().remove(&own);
    // dropping the receiver revokes the registrations under the client's
    // first destination connection ID and the backend's connection IDs
}

/// The Relay's end of the channel with the backend: each offer names the
/// Relay's socket a connection arrived at the backend from and the
/// connection IDs for it; the Relay registers them and answers 1, or 0 for
/// a socket it does not forward from.
async fn control(listener: TcpListener, state: Rc<RelayState>) {
    let (mut stream, _) = listener.accept().await.unwrap();
    loop {
        // the IPv4 address and the port of the socket, and the count of
        // eight-byte connection IDs that follow
        let mut head = [0; 7];
        if stream.read_exact(&mut head).await.is_err() {
            return;
        }
        let socket = SocketAddr::from((
            Ipv4Addr::new(head[0], head[1], head[2], head[3]),
            u16::from_be_bytes([head[4], head[5]]),
        ));
        let mut ids = vec![0; 8 * usize::from(head[6])];
        stream.read_exact(&mut ids).await.unwrap();
        let ids = ids
            .chunks(8)
            .map(|id| NonEmptyCid::new(ConnectionId::new(id).unwrap()).unwrap())
            .collect();
        let entry = state.forwarding.borrow().get(&socket).cloned();
        let answer = match entry {
            Some(entry) => {
                let (registered, done) = oneshot::channel();
                let _ = entry.send(Offer { ids, registered });
                u8::from(done.await.is_ok())
            }
            None => 0,
        };
        stream.write_all(&[answer]).await.unwrap();
    }
}

/// The datagrams of the first flight `handoff` read, built again from its
/// layout: each Initial packet with its packet number, length and CRYPTO
/// data, each 0-RTT packet as it arrived.
fn rebuild_first_flight(handoff: &PassthroughHandoff<Udp>) -> Vec<Vec<u8>> {
    let secrets = InitialSecrets::derive(&AwsLcBackend, &handoff.client_dcid).unwrap();
    let keys = (
        PacketKey::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client).unwrap(),
        HeaderProtectionKey::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client).unwrap(),
    );
    let crypto = handoff.client_hello.encoded().encoded();
    let token = handoff.layout.token().cloned().unwrap_or_default();
    handoff
        .layout
        .datagrams()
        .iter()
        .map(|datagram| {
            let mut bytes = Vec::with_capacity(datagram.size());
            for packet in datagram.packets() {
                match packet {
                    PacketLayout::Initial(initial) => {
                        bytes.extend(rebuild_initial(handoff, &token, crypto, initial, &keys))
                    }
                    PacketLayout::ZeroRtt(index) => {
                        bytes.extend_from_slice(&handoff.zero_rtt[*index])
                    }
                }
            }
            bytes
        })
        .filter(|datagram| !datagram.is_empty())
        .collect()
}

/// The Initial packet `initial` describes, protected with the client's
/// Initial `keys`: its CRYPTO frames carry the ranges of `crypto` it
/// carried, with a PING if it had one, padded to its length.
fn rebuild_initial(
    handoff: &PassthroughHandoff<Udp>,
    token: &Bytes,
    crypto: &Bytes,
    initial: &InitialPacketLayout,
    (packet_key, header_key): &(PacketKey<AwsLcBackend>, HeaderProtectionKey<AwsLcBackend>),
) -> Vec<u8> {
    let pn_length = initial.packet_number_length();
    let bits = 8 * pn_length.get();
    let truncated = TruncatedPacketNumber::new(
        (initial.packet_number().get() & ((1 << bits) - 1)) as u32,
        pn_length,
    )
    .unwrap();
    let header = |length| {
        LongPacketHeader::initial(
            handoff.client_dcid,
            handoff.client_scid,
            VarIntWidth::shortest(VarInt::try_from(token.len()).unwrap()),
            token.clone(),
            pn_length,
            length,
        )
        .unwrap()
    };
    // a two-byte Length field, whose value makes the packet as long as it
    // was
    let length_offset =
        header(VarIntField::new(VarInt::ZERO, VarIntWidth::Two).unwrap()).length_offset();
    let length = initial.length() - length_offset - 2;
    let header =
        header(VarIntField::new(VarInt::try_from(length).unwrap(), VarIntWidth::Two).unwrap());
    let pn_offset = header.packet_number_offset();
    let mut packet = Vec::with_capacity(initial.length());
    write_long_packet_header(&mut packet, header);
    packet.extend_from_slice(truncated.as_bytes());
    let header_len = packet.len();
    for range in initial.crypto() {
        let data = crypto.slice(range.start as usize..range.end as usize);
        let frame = CryptoFrame::new(
            VarIntField::shortest(VarInt::try_from(range.start).unwrap()),
            VarIntWidth::shortest(VarInt::try_from(data.len()).unwrap()),
            data,
        )
        .unwrap();
        write_crypto_frame(&mut packet, frame);
    }
    if initial.ping() {
        write_ping_frame(&mut packet, PingFrame);
    }
    if let Some(padding) = NonZeroUsize::new(initial.length() - AEAD_TAG_LEN - packet.len()) {
        write_padding_run(&mut packet, PaddingRun::new(padding));
    }
    packet.resize(initial.length(), 0);
    packet_key
        .seal(initial.packet_number(), &mut packet, header_len)
        .unwrap();
    header_key.apply(&mut packet, pn_offset).unwrap();
    packet
}

// ---- the backend ----

/// A connection the backend started, with the connection IDs it was given
/// and how many of them it generated.
type BackendConnection = (ServerHandle, Vec<NonEmptyCid>, Arc<AtomicUsize>);

/// What the backend's task shares with the test.
#[derive(Default)]
struct BackendState {
    /// The connections the backend started, each with the connection IDs
    /// it was given and how many of them it generated.
    started: RefCell<Vec<BackendConnection>>,
}

/// The backend's application: before starting each connection, it offers
/// the Relay [`BATCH`] connection IDs for it, and starts only once the
/// Relay registered them, with a generator that issues from them alone.
async fn backend(
    mut incoming: host::Attempts<Udp>,
    config: Settings,
    mut control: TcpStream,
    state: Rc<BackendState>,
) {
    let mut next = 0xbbbb_0000_0000_0000_u64;
    let mut tasks = JoinSet::new();
    while let Some(input) = incoming.recv().await {
        let mut input = input
            .initial_arrived()
            .await
            .expect("the backend receives the forwarded Initial");
        let Sum1::V0(SocketAddr::V4(relay_side)) = input.facts().peer else {
            panic!("the Relay forwards from an IPv4 socket");
        };
        let ids: Vec<NonEmptyCid> = (0..BATCH as u64).map(|n| counted(next + n)).collect();
        next += BATCH as u64;
        let mut offer = Vec::new();
        offer.extend(relay_side.ip().octets());
        offer.extend(relay_side.port().to_be_bytes());
        offer.push(BATCH as u8);
        for id in &ids {
            offer.extend_from_slice(id.as_bytes());
        }
        control.write_all(&offer).await.unwrap();
        let mut answer = [0];
        control.read_exact(&mut answer).await.unwrap();
        if answer != [1] {
            continue;
        }
        let given = Arc::new(AtomicUsize::new(0));
        input.use_connection_ids(
            sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator::new(
                Ids::Prepared(ids.iter().copied().collect(), Arc::clone(&given)),
                sakuya_endpoint_v1::issuer::generator::ConnectionIdLimits {
                    total: core::num::NonZeroUsize::new(ids.len()).unwrap(),
                    attempts: core::num::NonZeroUsize::new(1).unwrap(),
                },
            ),
        );
        let started = input.start::<Server>(config.clone()).unwrap();
        let shared = driving::share(started, config.handshake().start(), |driver| {
            Rc::new(RefCell::new(driver))
        });
        state
            .started
            .borrow_mut()
            .push((ConnectionHandle::new(shared.connection), ids, given));
        tasks.spawn_local(async move {
            let _ = shared.driver.await;
        });
    }
    drop(control);
    drain(tasks).await;
}

// ---- the streams ----

/// Answers the first bidirectional stream the peer opens with what it
/// sent.
async fn echo(handle: &ServerHandle) {
    let layer = handle.established().await.unwrap();
    let (mut writer, mut reader) = layer.accept_bi().await.unwrap();
    let mut received = Vec::new();
    while let Some(nitori_io::ChunkSegment {
        chunk,
        metadata: (),
    }) = reader
        .read_chunk_unpin(NonZeroUsize::new(64 * 1024).unwrap())
        .await
        .unwrap()
    {
        received.extend_from_slice(&chunk);
    }
    writer
        .write_all_unpin(Bytes::from(received), ())
        .await
        .unwrap();
    writer.close().unwrap();
}

/// Sends `message` on a bidirectional stream and gives back the answer.
async fn ask(handle: &ClientHandle, message: &'static [u8]) -> Vec<u8> {
    let layer = handle.established().await.unwrap();
    let (mut writer, mut reader) = layer.open_bi().await.unwrap();
    writer
        .write_all_unpin(Bytes::from_static(message), ())
        .await
        .unwrap();
    writer.close().unwrap();
    let mut answer = Vec::new();
    while let Some(nitori_io::ChunkSegment {
        chunk,
        metadata: (),
    }) = reader
        .read_chunk_unpin(NonZeroUsize::new(64 * 1024).unwrap())
        .await
        .unwrap()
    {
        answer.extend_from_slice(&chunk);
    }
    answer
}

/// A datagram whose packet is a short header to `dcid`, which does not
/// open.
fn short_header(dcid: &ConnectionId) -> Vec<u8> {
    let mut datagram = vec![0x40];
    datagram.extend_from_slice(dcid.as_bytes());
    datagram.resize(64, 0x5b);
    datagram
}

#[test]
fn a_relay_serves_one_connection_and_forwards_another_on_the_same_socket() {
    run(async {
        let mut tasks = JoinSet::new();
        // the backend, for b.example
        let backend_config = server_config(ServerStarts {
            name: "b.example",
            seed: 3,
        });
        let host::Listening {
            endpoint: backend_endpoint,
            attempts: backend_attempts,
            service: backend_service,
        } = listen(0xb000_0000_0000_0000);
        tasks.spawn_local(backend_service);
        let backend_socket = bind();
        let backend_address = backend_socket.local_address();
        let (_backend_binding, backend_driver) = backend_endpoint
            .add_accepting_binding(backend_socket, BindingDeclarations::default())
            .unwrap();
        tasks.spawn_local(async move {
            let _ = backend_driver.await;
        });

        // the Relay, which serves a.example and forwards the rest
        let relay_config = server_config(ServerStarts {
            name: "a.example",
            seed: 2,
        });
        let host::Listening {
            endpoint: relay_endpoint,
            attempts: relay_attempts,
            service: relay_service,
        } = listen(0xa000_0000_0000_0000);
        tasks.spawn_local(relay_service);
        let relay_socket = bind();
        let relay_address = relay_socket.local_address();
        let (_relay_binding, relay_driver) = relay_endpoint
            .add_accepting_binding(relay_socket, BindingDeclarations::default())
            .unwrap();
        tasks.spawn_local(async move {
            let _ = relay_driver.await;
        });
        let relay_state = Rc::new(RelayState::default());
        tasks.spawn_local(relay(
            relay_attempts,
            relay_config,
            backend_address,
            Rc::clone(&relay_state),
        ));

        // the channel over which the backend gives the Relay its
        // connection IDs
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let control_address = listener.local_addr().unwrap();
        tasks.spawn_local(control(listener, Rc::clone(&relay_state)));
        let backend_state = Rc::new(BackendState::default());
        tasks.spawn_local(backend(
            backend_attempts,
            backend_config,
            TcpStream::connect(control_address).await.unwrap(),
            Rc::clone(&backend_state),
        ));

        // two clients connect to the Relay's one socket at once
        let config = client_config();
        let client = host::client(endpoint_config(0xc000_0000_0000_0000));
        let (client_binding, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        tasks.spawn_local(async move {
            let _ = client_driver.await;
        });
        let mut clients = Vec::new();
        for name in ["a.example", "b.example"] {
            let target = ServerTarget::from_host_name(name).unwrap();
            let outgoing = within(
                "the client takes a link",
                client_binding.connect_link(relay_address),
            )
            .await
            .unwrap()
            .configure::<Client>(config.clone(), target.clone());
            let configuration = config.handshake().start(&target);
            let shared = driving::share(outgoing.start().unwrap(), configuration, |driver| {
                Rc::new(RefCell::new(driver))
            });
            clients.push(ConnectionHandle::new(shared.connection));
            tasks.spawn_local(async move {
                let _ = shared.driver.await;
            });
        }
        let [served, forwarded]: [ClientHandle; 2] = clients.try_into().ok().unwrap();

        // Each client completes its handshake: the one for a.example with
        // the Relay, the one for b.example with the backend, whose
        // certificate is for b.example alone. Had the Relay answered the
        // second as its server even once, the client would have taken the
        // Relay's connection ID and dropped the backend's packets (RFC 9000
        // §7.2).
        within(
            "the served handshake completes",
            served.handshake_completed(),
        )
        .await
        .unwrap();
        within(
            "the forwarded handshake completes",
            forwarded.handshake_completed(),
        )
        .await
        .unwrap();
        assert_eq!(relay_state.started.borrow().len(), 1);
        assert_eq!(backend_state.started.borrow().len(), 1);
        assert_eq!(relay_state.handed_off.borrow().len(), 1);
        assert_eq!(relay_state.incomings.get(), 2);

        // each carries a stream both ways
        let relay_side = relay_state.started.borrow()[0].clone();
        let backend_side = backend_state.started.borrow()[0].0.clone();
        let (answer_a, ()) = within("the served stream", async {
            futures_util::future::join(ask(&served, b"to a.example"), echo(&relay_side)).await
        })
        .await;
        let (answer_b, ()) = within("the forwarded stream", async {
            futures_util::future::join(ask(&forwarded, b"to b.example"), echo(&backend_side)).await
        })
        .await;
        assert_eq!(answer_a, b"to a.example");
        assert_eq!(answer_b, b"to b.example");

        // The backend issued connection IDs after its first, each from the
        // batch the Relay registered before the backend started; a
        // datagram to one of them comes to the Relay's socket and is
        // forwarded.
        let (ids, given) = {
            let started = backend_state.started.borrow();
            (started[0].1.clone(), Arc::clone(&started[0].2))
        };
        until("the backend issues a later connection ID", || {
            given.load(Ordering::Relaxed) >= 2
        })
        .await;
        let probe = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let to_issued = short_header(&ids[1].get());
        probe.send_to(&to_issued, relay_address).await.unwrap();
        until("the Relay forwards a datagram to an issued ID", || {
            relay_state
                .forwarded
                .borrow()
                .iter()
                .any(|datagram| datagram[..] == to_issued[..])
        })
        .await;
        // Once the connection ends and the forwarding is idle, the Relay
        // revokes its registrations: the one under the client's first
        // destination connection ID, and the backend's batch.
        let registered = relay_endpoint.registration_count();
        forwarded.close(AppClose(7));
        within("the forwarded connection closes", forwarded.closed()).await;
        until("the forwarding ends", || {
            relay_state.forwarding.borrow().is_empty()
        })
        .await;
        until("the Relay revokes the forwarding's registrations", || {
            relay_endpoint.registration_count() == registered - 1 - BATCH
        })
        .await;

        served.close(AppClose(7));
        within("the served connection closes", served.closed()).await;
        relay_endpoint.close();
        backend_endpoint.close();
        client.close();
        within("the relay, backend and clients stop", drain(tasks)).await;
    });
}

mod pki {
    use super::*;

    pub use sakuya_test_support::pki::{key, root};

    /// The certificate of `key(seed)` for `host`, issued by `root(1)`.
    pub fn leaf(host: &str, seed: u8) -> Vec<u8> {
        sakuya_test_support::pki::leaf(seed, 1, host)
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
