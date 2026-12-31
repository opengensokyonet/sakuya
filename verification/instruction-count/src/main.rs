//! One download between a client and a server endpoint on the network in
//! memory, in one process and on one thread, for callgrind to count the
//! instructions of.
//!
//! `instruction-count <bytes>`: the client connects, opens a bidirectional
//! stream and sends a short request with its end; the server answers with
//! `bytes` bytes and its end; the client reads the whole answer and closes.
//! The network loses and reorders nothing and delays every datagram by
//! [`DELAY`], on tokio's paused clock. One line of JSON on standard output
//! gives the datagrams each side sent.
//!
//! Every future of the server is polled inside `poll_server_side` and every
//! future of the client inside `poll_client_side`, so that the inclusive
//! cost of the two functions splits the count between the sides. Queueing a
//! datagram in the network counts for its sender.

#![recursion_limit = "512"]

use core::{
    fmt,
    future::Future,
    hint::black_box,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
    time::Duration,
};
use std::{cell::RefCell, hash::RandomState, rc::Rc};

use bytes::Bytes;
use kasen_handshake::{client::ServerTarget, clock::SystemClock};
use nitori_clock_tokio::TokioClock;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::prelude::*;
use sakuya_connection::v1::{
    self, application_handles::connection::ConnectionHandle, retry::ContinueOnRetry,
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
    endpoint::Endpoint,
    issuer::generator::{ConnectionIdLimits, DeduplicatingConnectionIdGenerator},
    quota::ServerQuotas,
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
    role::{AcceptingServer, ClientConnectionChoices, ConnectingClient, ServerConnectionChoices},
    unmatched::{
        RoutingConfig,
        admission::{Admission, ServerLoad},
        queue::queued,
        serving::{InitialService, initial_server},
    },
    v1::ConnectionConfig,
};
use sakuya_recovery_v1::loss::LossThresholds;
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose};
use sakuya_test_support::{
    driving::{self, SharedStart},
    network::{
        Direction, DirectionImpairments, Impairments, MemoryBinding, MemoryLink, MemoryNetwork,
    },
    tls,
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, Sum, list};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken},
};
use tokio::task::{JoinHandle, spawn_local};

/// The one-way delay of the network.
const DELAY: Duration = Duration::from_millis(5);

/// How long, on the paused clock, the run may take.
const DEADLINE: Duration = Duration::from_secs(600);

/// The server writes the answer in pieces of this size, and the client reads
/// at most this much at once.
const CHUNK: usize = 64 * 1024;

const REQUEST: &[u8] = b"GET /";

fn main() {
    let len: usize = std::env::args()
        .nth(1)
        .and_then(|arg| arg.parse().ok())
        .expect("usage: instruction-count <bytes>");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("a runtime builds");
    tokio::task::LocalSet::new().block_on(&runtime, run(len));
}

async fn run(len: usize) {
    let server_address = SocketAddr::from(([10, 0, 0, 1], 443));
    let client_address = SocketAddr::from(([10, 0, 0, 2], 50_000));
    let delayed = DirectionImpairments {
        delay: DELAY,
        ..DirectionImpairments::default()
    };
    // a link of this network takes datagrams of up to 1452 bytes
    let network = MemoryNetwork::new(TokioClock, 0, server_address, Impairments::both(delayed));
    let clock = tls::tls_clock();

    // Generated before either side runs: the first random bytes of a process
    // make aws-lc seed its generator from CPU jitter, which takes millions of
    // instructions, not the same number in every run.
    let token_key = AddressTokenKey::generate(&AwsLcBackend).expect("a token key");

    // the server first: it listens before the client sends
    let server = spawn_server_side(serve(
        network.bind(server_address),
        clock.clone(),
        token_key,
        len,
    ));
    let client = spawn_client_side(fetch(
        network.bind(client_address),
        server_address,
        clock,
        len,
    ));
    tokio::time::timeout(DEADLINE, async {
        client.await.expect("the client succeeds");
        server.await.expect("the server succeeds");
    })
    .await
    .expect("the download ends");

    for direction in [Direction::ToServer, Direction::ToClient] {
        assert!(network.dropped(direction).is_empty(), "nothing is lost");
    }
    println!(
        r#"{{"bytes":{len},"server_datagrams":{},"client_datagrams":{}}}"#,
        network.fates(Direction::ToClient).len(),
        network.fates(Direction::ToServer).len(),
    );
}

// ==== the two sides ====

type Task = Pin<Box<dyn Future<Output = ()>>>;

// The two functions differ in what they pass to `black_box`, so that they
// are not merged into one, and they use it after the poll, so that the poll
// is not a tail call.

#[inline(never)]
fn poll_server_side(future: Pin<&mut dyn Future<Output = ()>>, cx: &mut Context<'_>) -> Poll<()> {
    let poll = future.poll(cx);
    black_box("server");
    poll
}

#[inline(never)]
fn poll_client_side(future: Pin<&mut dyn Future<Output = ()>>, cx: &mut Context<'_>) -> Poll<()> {
    let poll = future.poll(cx);
    black_box("client");
    poll
}

struct ServerSide(Task);

impl Future for ServerSide {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        poll_server_side(self.0.as_mut(), cx)
    }
}

struct ClientSide(Task);

impl Future for ClientSide {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        poll_client_side(self.0.as_mut(), cx)
    }
}

fn spawn_server_side(future: impl Future<Output = ()> + 'static) -> JoinHandle<()> {
    spawn_local(ServerSide(Box::pin(future)))
}

fn spawn_client_side(future: impl Future<Output = ()> + 'static) -> JoinHandle<()> {
    spawn_local(ClientSide(Box::pin(future)))
}

/// Accepts one connection, answers its request with `len` bytes and waits
/// for the client to close.
async fn serve(
    binding: MemoryBinding<TokioClock>,
    clock: tls::TlsClock,
    token_key: AddressTokenKey,
    len: usize,
) {
    let quotas = ServerQuotas::default();
    let queues = queued::<InMemory>(quotas.version_negotiation_queue_capacity);
    let endpoint = Endpoint::new(endpoint_config(), RoutingConfig::default(), queues.receiver)
        .expect("a server endpoint");
    let (_handle, binding_driver) = endpoint
        .add_accepting_binding(binding, BindingDeclarations::default())
        .expect("the endpoint takes the binding");
    let binding_driver = spawn_server_side(async move {
        let _ = binding_driver.await;
    });

    let tokens = AeadAddressTokens::<AwsLcBackend>::new(
        AwsLcBackend,
        token_key,
        AddressTokenLifetimes::default(),
        Default::default(),
    )
    .expect("address tokens");
    let InitialService {
        server: mut initials,
        ..
    } = initial_server(
        queues.initials,
        Admission::new(tokens, quotas.used_new_tokens_capacity),
        LoadStatelessRetryPolicy::new(
            CapacityFraction::new(1, NonZeroU32::new(2).expect("two")).expect("a half"),
        ),
        quotas.retry_send_set_capacity,
    );
    let capacity = quotas.incoming_queue_capacity;
    let input = initials
        .next(|| ServerLoad {
            waiting: 0,
            capacity,
        })
        .await
        .expect("an attempt arrives")
        .expect("the attempt is admitted")
        .initial_arrived()
        .await
        .expect("its first Initial arrives");

    let config = ServerConnectionConfig::<ServerChoices, Parts>::new(
        ServerCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 4096,
        },
        thresholds(),
        list![ConnectionConfig::<ServerChoices, Parts>::default()],
    )
    .expect("a server configuration");
    let SharedStart { connection, driver } = driving::share(
        input
            .start::<Server>(config)
            .expect("the connection starts"),
        tls::server_configuration(&clock),
        |driver| Rc::new(RefCell::new(driver)),
    );
    let connection = ConnectionHandle::new(connection).unwrap();
    let driver = spawn_server_side(async move {
        let _ = driver.await;
    });

    let (mut writer, mut reader) = connection
        .established()
        .await
        .expect("the server's handshake completes")
        .accept_bi()
        .await
        .expect("the client's stream is accepted");
    let mut request = 0;
    while let Some(segment) = reader
        .read_chunk_unpin(NonZeroUsize::new(CHUNK).expect("not zero"))
        .await
        .expect("the request is read")
    {
        request += segment.chunk.len();
    }
    assert_eq!(request, REQUEST.len());

    let chunk = Bytes::from(vec![0x5a; CHUNK]);
    let mut left = len;
    while left > 0 {
        let take = left.min(CHUNK);
        writer
            .write_all_unpin(chunk.slice(..take), ())
            .await
            .expect("the answer is written");
        left -= take;
    }
    writer.close().expect("the answer ends");

    match connection.closed().await {
        CloseReason::Peer(ImmediateClose::Application(close)) => {
            assert_eq!(close.code.get(), VarInt::from_u32(0));
        }
        other => panic!("the server closes for the client's reason, not {other:?}"),
    }
    driver.await.expect("the server's connection ends");
    endpoint.close();
    binding_driver.await.expect("the server's binding ends");
}

/// Connects, asks, reads the `len` bytes of the answer and closes.
async fn fetch(
    binding: MemoryBinding<TokioClock>,
    server: SocketAddr,
    clock: tls::TlsClock,
    len: usize,
) {
    let receiver =
        queued::<InMemory>(ServerQuotas::default().version_negotiation_queue_capacity).receiver;
    let endpoint = Endpoint::new(endpoint_config(), RoutingConfig::default(), receiver)
        .expect("a client endpoint");
    let (handle, binding_driver) = endpoint
        .add_connect_only_binding(binding, BindingDeclarations::default())
        .expect("the endpoint takes the binding");
    let binding_driver = spawn_client_side(async move {
        let _ = binding_driver.await;
    });

    let config = ClientConfig::new(
        ClientCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 64 * 1024 + 4,
            one_rtt: 16 * 1024 + 4,
        },
        thresholds(),
        list![ConnectionConfig::<ClientChoices, Parts>::default()],
        ClientTokens::new(),
        ContinueOnRetry,
    )
    .expect("a client configuration");
    let handshake = tls::client_configuration(&clock, 1);
    let target = handshake.target.clone();
    let link = handle.connect_link(server).await.expect("a link");
    let SharedStart { connection, driver } = driving::share(
        link.configure::<Client>(config, target)
            .start()
            .expect("the connection starts"),
        handshake,
        |driver| Rc::new(RefCell::new(driver)),
    );
    let connection = ConnectionHandle::new(connection).unwrap();
    let driver = spawn_client_side(async move {
        let _ = driver.await;
    });

    let (mut writer, mut reader) = connection
        .established()
        .await
        .expect("the client's handshake completes")
        .try_open_bi()
        .expect("the server grants streams");
    writer
        .write_all_unpin(Bytes::from_static(REQUEST), ())
        .await
        .expect("the request is written");
    writer.close().expect("the request ends");
    let mut received = 0;
    while let Some(segment) = reader
        .read_chunk_unpin(NonZeroUsize::new(CHUNK).expect("not zero"))
        .await
        .expect("the answer is read")
    {
        received += segment.chunk.len();
    }
    assert_eq!(received, len, "the whole answer arrives");

    connection.close(AppClose(0));
    connection.closed().await;
    driver.await.expect("the client's connection ends");
    endpoint.close();
    binding_driver.await.expect("the client's binding ends");
}

// ==== the composition ====

/// The endpoints: the network in memory, on tokio's clock.
struct InMemory;

impl EndpointChoices for InMemory {
    type Links = Sum![MemoryLink<TokioClock>];
    type Clock = TokioClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = DeduplicatingConnectionIdGenerator<CountingConnectionIds>;
    type Recognizer = ConnectionIdLengths;
    type Synchronization = Synchronization;
}

type Synchronization =
    sakuya_endpoint_v1::synchronization::RefCellEndpointSynchronization<RandomState>;

/// Connection IDs of eight bytes from a counter, with tokens from the same
/// count.
#[derive(Clone)]
struct CountingConnectionIds;

impl ConnectionIdGenerator for CountingConnectionIds {
    type Config = Self;

    fn new(_: &Self) -> Self {
        Self
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        static NEXT: AtomicU64 = AtomicU64::new(0x5e5e_0000_0000_0000);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let cid = NonEmptyCid::try_from(&n.to_be_bytes()[..]).expect("eight bytes");
        let mut token = [0; 16];
        token[..8].copy_from_slice(&n.to_be_bytes());
        (cid, StatelessResetToken::new(token))
    }

    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

fn endpoint_config() -> EndpointConfig<InMemory> {
    EndpointConfig {
        clock: TokioClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids: DeduplicatingConnectionIdGenerator::new(
            CountingConnectionIds,
            ConnectionIdLimits {
                total: NonZeroUsize::new(1024).expect("not zero"),
                attempts: NonZeroUsize::new(1).expect("not zero"),
            },
        ),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::new(8).expect("a length")]),
    }
}

/// The application's reason for closing.
#[derive(Debug)]
struct AppClose(u32);

impl fmt::Display for AppClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the application closed with {}", self.0)
    }
}

impl std::error::Error for AppClose {}

impl v1::close::ApplicationClose for AppClose {
    fn code(&self) -> ApplicationErrorCode {
        ApplicationErrorCode::new(VarInt::from_u32(self.0))
    }
}

/// The application's error type, and the default of everything else, as in
/// the configurations of the connections: their events go to the receiver
/// that records nothing.
struct Mine;
sakuya_test_support::handshake_types!(
    Mine,
    server tls::KasenServerConfiguration,
    client tls::KasenClientConfiguration
);

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T> for Mine {
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Mine {}

type ServerChoices = ServerConnectionChoices<InMemory, Mine, AeadNewTokenIssuer<AwsLcBackend>>;
type ClientChoices = ClientConnectionChoices<InMemory, Mine, ClientTokens, ContinueOnRetry>;

type Parts = List![v1::Part];

struct ServerComposition;
struct ClientComposition;

sakuya_connection::composition!(impl for ServerComposition: server ServerChoices, [v1::Part]);
sakuya_connection::composition!(impl for ClientComposition: client ClientChoices, [v1::Part]);

type Server = AcceptingServer<ServerComposition, Parts, AeadAddressTokens<AwsLcBackend>>;
type ClientTokens = BoundedAddressTokenStore<ServerTarget, Synchronization>;
type Client = ConnectingClient<ClientComposition, Parts, ClientTokens, ContinueOnRetry>;

fn thresholds() -> LossThresholds {
    LossThresholds::recommended(Duration::from_millis(1)).expect("thresholds")
}
