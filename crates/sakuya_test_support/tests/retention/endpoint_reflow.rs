//! Verifies that an endpoint's reflow byte quotas (`unclaimed`, `incoming`,
//! and `late_initial`) return to zero after datagrams are handed off to a
//! connection, refused, dropped, or drained on shutdown.

use core::{
    fmt,
    future::poll_fn,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    pin::pin,
    task::Poll,
    time::Duration,
};
use std::{
    hash::RandomState,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use bytes::Bytes;
use futures_util::StreamExt as _;
use kasen_handshake::{
    cipher_suite::CipherSuite,
    clock::SystemClock,
    extension::alpn::ProtocolName,
    message::{MessageLimits, new_session_ticket::TicketLifetime},
    server::{
        choice::{GroupPreference, PreferenceTable},
        engine::{ServerHandshake, ServerHandshakeSettings},
        identity::CertifiedKey,
        layers::PassThroughLayers,
        peer::NoCertificateRequest,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
};
use nitori_clock_tokio::TokioClock;
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use sakuya_connection::v1;
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_endpoint_v1::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens, AeadNewTokenIssuer,
    },
    choices::EndpointChoices,
    config::{BindingDeclarations, EndpointConfig, ServerConfig, ServerCryptoReceiveCapacities},
    endpoint::{Endpoint, QuotaUsedBytes},
    handshake::ServerHandshakeConfig,
    incoming::{Incoming, TerminableIncoming},
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
    role::{AcceptingServer, NoClient, ServerConnectionChoices},
    synchronization::RefCellEndpointSynchronization,
};
use sakuya_link::{ConnectingLinkBinding as _, EcnMarking, Link as _, OutgoingDatagram};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::loss::LossThresholds;
use sakuya_test_support::pki;
use sakuya_udp_tokio::{UdpBinding, UdpBindingConfig, UdpLink};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, Sum, list};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    connection_id::{ConnectionId, ConnectionIdLength, StatelessResetToken},
    transport_parameters::{TransportParameters, integer::MaxIdleTimeout},
};

use super::retention::within;

const INITIAL_LEN: usize = 1200;

struct Udp;

type UdpSynchronization = RefCellEndpointSynchronization<RandomState>;

impl EndpointChoices for Udp {
    type Links = Sum![UdpLink<TokioClock>];
    type Bindings = List![UdpBinding<TokioClock>];
    type Clock = TokioClock;
    type Crypto = RingBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = CountingConnectionIds;
    type Recognizer = ConnectionIdLengths;
    type Synchronization = UdpSynchronization;
}

#[derive(Clone)]
struct CountingConnectionIds(Arc<AtomicU64>);

impl ConnectionIdGenerator for CountingConnectionIds {
    type Config = Self;

    fn new(config: &Self) -> Self {
        config.clone()
    }

    fn generate(&mut self) -> (ConnectionId, StatelessResetToken) {
        let n = self.0.fetch_add(1, Ordering::Relaxed);
        let cid = ConnectionId::new(&n.to_be_bytes()).expect("eight bytes");
        let mut token = [0; 16];
        token[..8].copy_from_slice(&n.to_be_bytes());
        (cid, StatelessResetToken::new(token))
    }

    fn stateless_reset_token(_: &Self, _: &ConnectionId) -> Option<StatelessResetToken> {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
struct AppClose(u32);

impl fmt::Display for AppClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "app close {}", self.0)
    }
}

impl std::error::Error for AppClose {}

impl v1::close::ApplicationClose for AppClose {
    fn code(&self) -> ApplicationErrorCode {
        ApplicationErrorCode::new(VarInt::from_u32(self.0))
    }
}

struct Mine;

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T> for Mine {
    type ApplicationError = AppClose;
}

impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Mine {}

type ServerChoices =
    ServerConnectionChoices<Udp, Mine, ServerStarts, AeadNewTokenIssuer<AwsLcBackend>>;
type Parts = List![v1::Part];
sakuya_connection::composition!(impl for Mine: ServerChoices => sakuya_v1_test_server);

type Server = AcceptingServer<
    Mine,
    Parts,
    ServerStarts,
    AeadAddressTokens<AwsLcBackend>,
    LoadStatelessRetryPolicy,
>;

type ServerTickets = ZeroRttOnceTicketTable<
    &'static str,
    AwsLcBackend,
    SystemClock,
    UdpSynchronization,
    RandomState,
>;

#[derive(Clone)]
struct ServerStarts {
    tickets: ServerTickets,
}

impl ServerStarts {
    fn new() -> Self {
        Self {
            tickets: ZeroRttOnceTicketTable::new(
                AwsLcBackend,
                SystemClock,
                2,
                TicketLifetime::new(3600).unwrap(),
                false,
                16,
            ),
        }
    }
}

type ServerEngine = ServerHandshake<
    AwsLcBackend,
    PreferenceTable,
    ServerTickets,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<Ed25519SigningKey>,
    NoCertificateRequest,
    SystemClock,
    (),
>;

impl ServerHandshakeConfig for ServerStarts {
    type Start = ServerEngine;

    fn start(&self) -> ServerEngine {
        let mut targets = SniTargets::new();
        targets.insert(
            "example.com",
            "web",
            vec![ProtocolName::new(Bytes::from_static(b"h3")).unwrap()],
        );
        ServerHandshake::new(
            AwsLcBackend,
            PreferenceTable::new(
                vec![CipherSuite::TLS_AES_128_GCM_SHA256],
                vec![NamedGroup::X25519],
                GroupPreference::KeyShareFirst,
            ),
            self.tickets.clone(),
            PassThroughLayers,
            targets,
            CertifiedKey::new(
                vec![Bytes::from(pki::leaf(2, 1, "example.com"))],
                pki::key(2),
            )
            .unwrap(),
            NoCertificateRequest,
            SystemClock,
            (),
            ServerHandshakeSettings::default(),
        )
    }

    fn limits(&self) -> MessageLimits {
        ServerHandshakeSettings::default().limits
    }

    fn requests_client_certificate(&self) -> bool {
        false
    }
}

fn bind() -> UdpBinding<TokioClock> {
    UdpBinding::bind(
        UdpBindingConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        TokioClock,
    )
    .expect("a loopback socket binds")
}

fn make_server() -> (
    Endpoint<Udp, Server, NoClient>,
    SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let mut parameters = TransportParameters::<Vec<u8>>::new();
    parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
    let server_config = ServerConfig::new(
        ServerStarts::new(),
        ServerCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 4096,
        },
        LossThresholds::recommended(Duration::from_millis(1)).unwrap(),
        list![
            sakuya_endpoint_v1::v1::ConnectionConfig::<ServerChoices, Parts> {
                transport_parameters: parameters.known,
                ..Default::default()
            }
        ],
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
    .unwrap();
    let config = EndpointConfig {
        server: server_config,
        client: (),
        clock: TokioClock,
        crypto: RingBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids: CountingConnectionIds(Arc::new(AtomicU64::new(0x5e5e_0000_0000_0000))),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    };
    let (endpoint, reflow) = Endpoint::<Udp, Server, NoClient>::new(config).unwrap();
    let socket = bind();
    let address = socket.local_address();
    let (_handle, driver) = endpoint
        .add_accepting_binding(socket, BindingDeclarations::default())
        .unwrap();
    let reflow_task = tokio::task::spawn_local(reflow);
    let driver_task = tokio::task::spawn_local(driver);
    (endpoint, address, reflow_task, driver_task)
}

fn long_packet(initial: bool, dcid: &[u8], scid: &[u8], token: &[u8], len: usize) -> Bytes {
    let mut packet = vec![if initial { 0xc0 } else { 0xd0 }, 0, 0, 0, 1];
    packet.push(dcid.len() as u8);
    packet.extend_from_slice(dcid);
    packet.push(scid.len() as u8);
    packet.extend_from_slice(scid);
    if initial {
        packet.extend([0x40 | (token.len() >> 8) as u8, token.len() as u8]);
        packet.extend_from_slice(token);
    }
    let rest = len - packet.len() - 2;
    packet.extend([0x40 | (rest >> 8) as u8, rest as u8]);
    packet.resize(len, 0x2c);
    Bytes::from(packet)
}

async fn send_on(link: &UdpLink<TokioClock>, payload: Bytes) {
    let batch = [OutgoingDatagram {
        payload: &payload,
        ecn: EcnMarking::NotEct,
    }];
    within(link.send(&batch)).await.unwrap();
}

async fn next_half(
    incoming: &mut sakuya_endpoint_v1::incoming::IncomingStream<Udp, Server>,
) -> TerminableIncoming<Udp, Server> {
    let Some(Incoming::Terminable(half)) = within(incoming.next()).await else {
        panic!("the server endpoint ended before an incoming connection arrived");
    };
    half
}

/// Waits up to the timeout until `predicate` holds, returning the last state
/// in failure diagnostics.
async fn wait_until<T: PartialEq + core::fmt::Debug>(
    what: &str,
    expected: T,
    mut read: impl FnMut() -> T,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let current = read();
        if current == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: timed out waiting for {expected:?}, last observed {current:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn assert_quotas_zero(endpoint: &Endpoint<Udp, Server, NoClient>, context: &str) {
    wait_until(
        context,
        QuotaUsedBytes {
            unclaimed: 0,
            incoming: 0,
            late_initial: 0,
        },
        || endpoint.quota_used_bytes(),
    )
    .await;
}

/// Covers all three reflow/incoming byte accounting classes returning to zero:
/// 1. Handing an incoming connection (with queued receiver datagrams) off via `accept()`;
/// 2. Dropping an incoming connection (and reflowed unclaimed copies);
/// 3. Late Initials delivered to a 0-RTT incoming connection, dropped on invalid token,
///    and cleared when the reflow driver shuts down.
pub async fn run_reflow_quota_zero_checks() {
    let (endpoint, address, reflow_task, driver_task) = make_server();
    let mut incoming = endpoint.incoming();
    let peer = bind();
    let link = within(peer.connect(address)).await.unwrap();
    let scid = [0x5c; 4];

    // 1. Hand-off to connection (`accept()`) releases both `unclaimed` and `incoming`.
    let dcid_accept = [0x11; 8];
    send_on(
        &link,
        long_packet(true, &dcid_accept, &scid, &[], INITIAL_LEN),
    )
    .await;
    let half = next_half(&mut incoming).await;
    // A second datagram (< MIN_DATAGRAM_SIZE) still enters the incoming receiver
    // (`incoming` quota) and creates an unclaimed candidate copy (`unclaimed` quota);
    // once handed off, any unclaimed copy is released by `StatelessCheck::TooSmall`
    // without spawning another incoming connection.
    send_on(&link, long_packet(true, &dcid_accept, &scid, &[], 600)).await;
    wait_until("incoming quota tracks queued datagram", true, || {
        endpoint.quota_used_bytes().incoming > INITIAL_LEN
    })
    .await;
    let driver = half.accept().expect("incoming connection accepts");
    let conn_task = tokio::task::spawn_local(async move {
        let _ = driver.await;
    });
    assert_quotas_zero(&endpoint, "after accept() hand-off").await;
    conn_task.abort();
    let _ = conn_task.await;

    // 2. Dropping an unaccepted incoming connection releases `incoming` and any
    //    unclaimed candidate copy once the reflow driver discards/processes it.
    let dcid_drop = [0x22; 8];
    send_on(
        &link,
        long_packet(true, &dcid_drop, &scid, &[], INITIAL_LEN),
    )
    .await;
    let half = next_half(&mut incoming).await;
    send_on(
        &link,
        long_packet(true, &dcid_drop, &scid, &[], INITIAL_LEN),
    )
    .await;
    wait_until("second datagram enters incoming receiver", true, || {
        endpoint.quota_used_bytes().incoming > INITIAL_LEN
    })
    .await;
    drop(half);
    // The second datagram reflows into a new incoming connection (empty token);
    // consume and drop it so `incoming` and `unclaimed` both drain to zero.
    let reflowed = next_half(&mut incoming).await;
    drop(reflowed);
    assert_quotas_zero(
        &endpoint,
        "after dropping incoming and reflowed connections",
    )
    .await;

    // 3a. Late Initial for a 0-RTT incoming connection: an undersized Initial
    //     (< MIN_DATAGRAM_SIZE) is dropped by the reflow driver while keeping `half`
    //     alive, and a 1200-byte Initial is handed over.
    let dcid_zero_rtt = [0x33; 8];
    send_on(&link, long_packet(false, &dcid_zero_rtt, &scid, &[], 120)).await;
    let half = next_half(&mut incoming).await;
    assert!(half.facts().born_from_zero_rtt);
    let mut arrived = pin!(half.initial_arrived());
    // Drive `initial_arrived()` once so it registers its wait and sends nothing yet.
    assert!(
        tokio::time::timeout(Duration::from_millis(20), arrived.as_mut())
            .await
            .is_err()
    );

    // Undersized late Initial (< 1200 B) -> dropped by reflow driver -> `late_initial` and
    // `unclaimed` return to 0 while `arrived` stays pending.
    send_on(&link, long_packet(true, &dcid_zero_rtt, &scid, &[], 600)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(80), arrived.as_mut())
            .await
            .is_err()
    );
    wait_until(
        "dropped late Initial returns late_initial and unclaimed to zero",
        (0, 0),
        || {
            let used = endpoint.quota_used_bytes();
            (used.unclaimed, used.late_initial)
        },
    )
    .await;

    // Valid 1200-byte Initial -> delivered to `half` -> all quotas return to 0 once dropped.
    send_on(
        &link,
        long_packet(true, &dcid_zero_rtt, &scid, &[], INITIAL_LEN),
    )
    .await;
    let half = within(arrived).await.expect("late Initial completes");
    drop(half);
    assert_quotas_zero(
        &endpoint,
        "after late Initial is delivered and half dropped",
    )
    .await;

    // 3b. Pending late Initial cleared when `ReflowDriver` drops / endpoint closes.
    let dcid_close = [0x44; 8];
    send_on(&link, long_packet(false, &dcid_close, &scid, &[], 120)).await;
    let half_close = next_half(&mut incoming).await;
    let mut arrived_close = Box::pin(half_close.initial_arrived());
    assert!(
        tokio::time::timeout(Duration::from_millis(20), arrived_close.as_mut())
            .await
            .is_err()
    );
    send_on(
        &link,
        long_packet(true, &dcid_close, &scid, &[], INITIAL_LEN),
    )
    .await;
    wait_until("late Initial arrives in incoming receiver", true, || {
        endpoint.quota_used_bytes().incoming > 120
    })
    .await;
    // Poll `initial_arrived` once so it moves the Initial into `LateInitials`,
    // then abort `reflow_task` before it polls `LateInitials::poll_pop`.
    let polled = poll_fn(|cx| Poll::Ready(arrived_close.as_mut().poll(cx))).await;
    assert!(polled.is_pending());
    assert_eq!(endpoint.quota_used_bytes().late_initial, INITIAL_LEN);
    drop(incoming);
    endpoint.close();
    reflow_task.abort();
    let _ = reflow_task.await;
    drop(arrived_close);
    assert_quotas_zero(&endpoint, "after endpoint close and reflow shutdown").await;
    within(driver_task).await.unwrap();
}
