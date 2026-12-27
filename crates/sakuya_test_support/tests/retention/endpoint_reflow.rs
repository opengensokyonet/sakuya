//! Verifies that the unclaimed and incoming byte quotas return to zero
//! after handoff, drop, or shutdown.

use core::{
    fmt,
    future::poll_fn,
    net::{Ipv4Addr, SocketAddr},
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
use kasen_handshake::{
    cipher_suite::CipherSuite,
    clock::SystemClock,
    extension::alpn::ProtocolName,
    message::new_session_ticket::TicketLifetime,
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::{ServerHandshakeConfiguration, ServerHandshakeSettings},
        identity::CertifiedKey,
        layers::PassThroughLayers,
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
    address_token::{AeadAddressTokens, AeadNewTokenIssuer},
    choices::EndpointChoices,
    config::{
        BindingDeclarations, EndpointConfig, ServerConnectionConfig, ServerCryptoReceiveCapacities,
    },
    endpoint::Endpoint,
    role::{AcceptingServer, ServerConnectionChoices},
    synchronization::RefCellEndpointSynchronization,
};
use sakuya_link::{ConnectingLinkBinding as _, EcnMarking, Link as _, OutgoingDatagram};
use sakuya_recovery_v1::loss::LossThresholds;
use sakuya_test_support::{
    driving::{Configured, ServerHandshakeConfig},
    pki,
};
use sakuya_udp_tokio::{UdpBinding, UdpBindingConfig, UdpBindingRequest, UdpLink, UdpLinkDriver};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, Sum, list};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    transport_parameters::{TransportParameters, integer::MaxIdleTimeout},
};

use super::retention::within;

const INITIAL_LEN: usize = 1200;

#[path = "../host/admission.rs"]
mod admission;
type TestEndpoint = Udp;

struct Udp;

type UdpSynchronization = RefCellEndpointSynchronization<RandomState>;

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

#[derive(Clone)]
struct CountingConnectionIds(Arc<AtomicU64>);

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
sakuya_test_support::handshake_types!(Mine, server ServerConfiguration);

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T> for Mine {
    type ApplicationError = AppClose;
}

impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Mine {}

type ServerChoices = ServerConnectionChoices<Udp, Mine, AeadNewTokenIssuer<AwsLcBackend>>;
type Parts = List![v1::Part];
sakuya_connection::composition!(impl for Mine: ServerChoices => sakuya_v1_test_server);

type Server = AcceptingServer<Mine, Parts, AeadAddressTokens<AwsLcBackend>>;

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

type ServerConfiguration = ServerHandshakeConfiguration<
    AwsLcBackend,
    PreferenceTable,
    ServerTickets,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<Ed25519SigningKey>,
    SystemClock,
    (),
    (),
    (),
>;

impl ServerHandshakeConfig for ServerStarts {
    type Start = ServerConfiguration;

    fn start(&self) -> ServerConfiguration {
        let mut targets = SniTargets::new();
        targets.insert(
            "example.com",
            "web",
            vec![ProtocolName::new(Bytes::from_static(b"h3")).unwrap()],
        );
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
            identity: CertifiedKey::new(
                vec![Bytes::from(pki::leaf(2, 1, "example.com"))],
                pki::key(2),
            )
            .unwrap(),
            clock: SystemClock,
            key_log: (),
            ticket_issue_failures: (),
            protocol_configuration: (),
            settings: ServerHandshakeSettings::default(),
        }
    }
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

struct RunningServer {
    endpoint: Endpoint<Udp>,
    config: Configured<ServerConnectionConfig<ServerChoices, Parts>, ServerStarts>,
    incoming: admission::Incoming,
    address: SocketAddr,
    admission_task: tokio::task::JoinHandle<()>,
    driver_task: tokio::task::JoinHandle<()>,
}

fn make_server() -> RunningServer {
    let mut parameters = TransportParameters::<Vec<u8>>::new();
    parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
    let server_config = Configured::new(
        ServerStarts::new(),
        ServerConnectionConfig::new(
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
        )
        .unwrap(),
    );
    let config = EndpointConfig {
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
    };
    let admission::Listening {
        endpoint,
        incoming,
        driver: admission,
    } = admission::listen(config);
    let socket = bind();
    let address = socket.local_address();
    let (_handle, driver) = endpoint
        .add_accepting_binding(socket, BindingDeclarations::default())
        .unwrap();
    let admission_task = tokio::task::spawn_local(admission);
    let driver_task = tokio::task::spawn_local(async move {
        let _ = driver.await;
    });
    RunningServer {
        endpoint,
        config: server_config,
        incoming,
        address,
        admission_task,
        driver_task,
    }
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

async fn next_attempt(incoming: &mut admission::Incoming) -> admission::Attempt {
    within(incoming.next())
        .await
        .expect("the server admits an attempt")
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

async fn assert_quotas_zero(endpoint: &Endpoint<Udp>, context: &str) {
    wait_until(context, (0, 0), || {
        let used = endpoint.quota_used_bytes();
        (used.unclaimed, used.incoming)
    })
    .await;
}

/// Checks handoff to a connection, release of unclaimed copies, and
/// delivery of late Initials with and without a running host admission task.
pub async fn run_reflow_quota_zero_checks() {
    let RunningServer {
        endpoint,
        config,
        mut incoming,
        address,
        admission_task,
        driver_task,
    } = make_server();
    let peer = bind();
    let link = within(peer.connect(address)).await.unwrap();
    let scid = [0x5c; 4];

    let overhead = sakuya_endpoint_v1::incoming::taken_datagram_overhead::<Udp>();

    // 1. Hand-off to connection (`start()`) releases both `unclaimed` and `incoming`.
    let dcid_start = [0x11; 8];
    send_on(
        &link,
        long_packet(true, &dcid_start, &scid, &[], INITIAL_LEN),
    )
    .await;
    let input = next_attempt(&mut incoming).await;
    assert_eq!(endpoint.quota_used_bytes().incoming, INITIAL_LEN + overhead);
    // A second datagram (< MIN_DATAGRAM_SIZE) still enters the incoming receiver
    // (`incoming` quota). The attempt claims it as it is delivered, so no
    // unclaimed copy stays.
    send_on(&link, long_packet(true, &dcid_start, &scid, &[], 600)).await;
    wait_until("incoming quota tracks queued datagram", true, || {
        endpoint.quota_used_bytes().incoming > INITIAL_LEN + overhead
    })
    .await;
    let configuration = config.handshake().start();
    let started = within(input.initial_arrived())
        .await
        .expect("the Initial is already present")
        .start::<Server>(config.config)
        .expect("incoming connection starts");
    let driver = sakuya_test_support::driving::Direct::new(started, configuration);
    let conn_task = tokio::task::spawn_local(async move {
        let _ = driver.await;
    });
    assert_quotas_zero(&endpoint, "after start() hand-off").await;
    conn_task.abort();
    let _ = conn_task.await;

    // 2. Dropping a registered input releases `incoming` with what it was
    //    delivered, which makes no new attempt.
    let dcid_drop = [0x22; 8];
    send_on(
        &link,
        long_packet(true, &dcid_drop, &scid, &[], INITIAL_LEN),
    )
    .await;
    let input = next_attempt(&mut incoming).await;
    assert_eq!(endpoint.quota_used_bytes().incoming, INITIAL_LEN + overhead);
    send_on(
        &link,
        long_packet(true, &dcid_drop, &scid, &[], INITIAL_LEN),
    )
    .await;
    wait_until("second datagram enters incoming receiver", true, || {
        endpoint.quota_used_bytes().incoming > INITIAL_LEN + overhead
    })
    .await;
    assert_eq!(endpoint.quota_used_bytes().unclaimed, 0);
    drop(input);
    assert_eq!(endpoint.quota_used_bytes().incoming, 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), incoming.next())
            .await
            .is_err(),
        "a datagram of the dropped attempt made another"
    );
    assert_quotas_zero(&endpoint, "after dropping the incoming connection").await;

    // 3a. The incoming connection can decide on a queued Initial in
    // one poll. A short Initial leaves it waiting for the next one.
    let dcid_zero_rtt = [0x33; 8];
    let early_len = 120;
    send_on(
        &link,
        long_packet(false, &dcid_zero_rtt, &scid, &[], early_len),
    )
    .await;
    let input = next_attempt(&mut incoming).await;
    assert!(input.facts().born_from_zero_rtt);
    assert_eq!(endpoint.quota_used_bytes().incoming, early_len + overhead);
    let mut arrived = pin!(input.initial_arrived());
    assert!(
        poll_fn(|cx| Poll::Ready(arrived.as_mut().poll(cx)))
            .await
            .is_pending()
    );

    send_on(&link, long_packet(true, &dcid_zero_rtt, &scid, &[], 600)).await;
    wait_until("the short Initial is queued", true, || {
        endpoint.quota_used_bytes().incoming > early_len + overhead
    })
    .await;
    assert!(
        poll_fn(|cx| Poll::Ready(arrived.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    let used = endpoint.quota_used_bytes();
    assert_eq!(used.incoming, early_len + overhead);
    assert_eq!(used.unclaimed, 0);

    send_on(
        &link,
        long_packet(true, &dcid_zero_rtt, &scid, &[], INITIAL_LEN),
    )
    .await;
    wait_until("the Initial reaches the receive area", true, || {
        endpoint.quota_used_bytes().incoming > early_len + overhead
    })
    .await;
    let Poll::Ready(result) = poll_fn(|cx| Poll::Ready(arrived.as_mut().poll(cx))).await else {
        panic!("the incoming connection must check a queued Initial in place");
    };
    let input = result.expect("late Initial completes");
    let delivered = endpoint.quota_used_bytes();
    assert_eq!(
        delivered.incoming,
        early_len + overhead + INITIAL_LEN + overhead
    );
    assert_eq!(delivered.unclaimed, 0);
    drop(input);
    assert_eq!(endpoint.quota_used_bytes().incoming, 0);

    // 3b. Once the application holds the incoming connection, dropping
    // the host admission task does not end its wait for an Initial.
    let dcid_close = [0x44; 8];
    send_on(
        &link,
        long_packet(false, &dcid_close, &scid, &[], early_len),
    )
    .await;
    let input = next_attempt(&mut incoming).await;
    let mut arrived = pin!(input.initial_arrived());
    assert!(
        poll_fn(|cx| Poll::Ready(arrived.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    admission_task.abort();
    assert!(within(admission_task).await.unwrap_err().is_cancelled());
    assert!(
        poll_fn(|cx| Poll::Ready(arrived.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    send_on(
        &link,
        long_packet(true, &dcid_close, &scid, &[], INITIAL_LEN),
    )
    .await;
    let input = within(arrived)
        .await
        .expect("late Initial after admission shutdown");
    assert_eq!(
        endpoint.quota_used_bytes().incoming,
        early_len + overhead + INITIAL_LEN + overhead
    );
    drop(input);
    assert_eq!(endpoint.quota_used_bytes().incoming, 0);
    drop(incoming);
    endpoint.close();
    assert_quotas_zero(&endpoint, "after endpoint close and admission shutdown").await;
    within(driver_task).await.unwrap();
}
