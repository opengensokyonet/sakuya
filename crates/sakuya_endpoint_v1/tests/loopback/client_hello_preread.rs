//! Reading a fragmented ClientHello before starting server I/O (audit #17).

use super::*;
use core::{cell::Cell, future::poll_fn, pin::Pin, task::Poll};
use std::{collections::VecDeque, sync::atomic::AtomicUsize};

use bytes::BufMut as _;
use sakuya_connection::v1::keys::DirectionKeys;
use sakuya_endpoint_v1::{
    quota::ServerQuotas,
    retry::{StatelessRetryDecision, StatelessRetryInput, StatelessRetryPolicy},
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_var_int::{VarIntField, VarIntWidth};
use sakuya_wire_v1::{
    frame::crypto::{CryptoFrame, codec::write_crypto_frame},
    header::{LongPacketHeader, codec::write_long_packet_header},
    packet_number::{PacketNumber, PacketNumberLength},
};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

#[cfg(feature = "test-util")]
#[path = "client_hello_preread/stopped.rs"]
mod stopped;

#[path = "client_hello_preread/continuation.rs"]
mod continuation;

#[path = "client_hello_preread/first_message.rs"]
mod first_message;

#[path = "client_hello_preread/certificates.rs"]
mod certificates;

const QUIET: Duration = Duration::from_millis(250);
const BLOCK: usize = 16 * 1024;
/// A receive area with room for one block and its records.
const AREA: usize = BLOCK + 2048;
const NUMBER_LEN: PacketNumberLength = PacketNumberLength::Four;
const TAG_LEN: usize = 16;

type CountingPlan = HostPlan<
    Configured<ServerConnectionConfig<ServerChoices, Parts>, ServerStarts>,
    AeadAddressTokens<AwsLcBackend>,
    CountingRetryPolicy,
>;

#[derive(Clone)]
struct CountingRetryPolicy {
    calls: Arc<AtomicUsize>,
    inner: LoadStatelessRetryPolicy,
}

impl CountingRetryPolicy {
    fn new(calls: Arc<AtomicUsize>) -> Self {
        Self {
            calls,
            inner: LoadStatelessRetryPolicy::default(),
        }
    }
}

impl<Peer> StatelessRetryPolicy<Peer> for CountingRetryPolicy {
    fn decide(&self, input: &StatelessRetryInput<'_, Peer>) -> StatelessRetryDecision {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.inner.decide(input)
    }
}

fn counting_server_config(calls: Arc<AtomicUsize>, quotas: ServerQuotas) -> CountingPlan {
    let mut plan = HostPlan::new(
        server_config().connection,
        aead_tokens(),
        CountingRetryPolicy::new(calls),
    );
    plan.routing.incoming_byte_capacity = quotas.incoming_queue_byte_capacity;
    plan.routing.unclaimed_byte_capacity = quotas.unclaimed_byte_capacity;
    plan.limits = quotas;
    plan
}

struct CountingServerRunning {
    endpoint: Endpoint<Udp>,
    connection: Configured<ServerConnectionConfig<ServerChoices, Parts>, ServerStarts>,
    attempts: Attempts,
    address: SocketAddr,
    drivers: (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>),
}

fn spawn_counting_server(config: CountingPlan) -> CountingServerRunning {
    let Listening {
        endpoint,
        connection,
        attempts,
        service,
    } = listen(endpoint_config(), config);
    let service = tokio::task::spawn_local(service);
    let socket = bind();
    let address = socket.local_address();
    let (_handle, driver) = endpoint
        .add_accepting_binding(socket, BindingDeclarations::default())
        .unwrap();
    let driver = tokio::task::spawn_local(async move {
        let _ = driver.await;
    });
    CountingServerRunning {
        endpoint,
        address,
        connection,
        attempts,
        drivers: (service, driver),
    }
}

async fn quiet<T>(what: &str, future: impl Future<Output = T>) {
    if tokio::time::timeout(QUIET, future).await.is_ok() {
        panic!("{what} within {QUIET:?}");
    }
}

async fn poll_once<F: Future + Unpin>(mut future: F) -> Poll<F::Output> {
    poll_fn(|cx| Poll::Ready(Pin::new(&mut future).poll(cx))).await
}

/// Client handshake config whose ClientHello carries enough ALPN entries to
/// span multiple Initial UDP datagrams while negotiating `h3`.
#[derive(Clone)]
struct LargeClientHelloStarts {
    labels: Arc<RecordedLabels>,
    tickets: Arc<WatchedTickets>,
}

impl LargeClientHelloStarts {
    fn new(labels: &Arc<RecordedLabels>) -> Self {
        Self {
            labels: Arc::clone(labels),
            tickets: Arc::new(WatchedTickets {
                tickets: TakeOnceTicketMap::new(SystemClock, Duration::from_secs(86_400), 4),
                stored: tokio::sync::watch::Sender::new(0),
            }),
        }
    }
}

impl ClientHandshakeConfig for LargeClientHelloStarts {
    type ServerName = ServerTarget;
    type Start = ClientConfiguration;

    fn start(&self, server_name: &ServerTarget) -> ClientConfiguration {
        let mut protocols = vec![h3()];
        for i in 0..15u8 {
            let mut name = vec![b'x'; 200];
            name[0] = b'a' + i;
            protocols.push(ProtocolName::new(Bytes::from(name)).unwrap());
        }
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
            application_protocols: Some(ProtocolNameList::new(protocols).unwrap()),
            protocol_configuration: (),
            settings: ClientHandshakeSettings::default(),
        }
    }
}

fn large_client_config(
    labels: &Arc<RecordedLabels>,
) -> Configured<
    ClientConfig<ClientChoices, Parts, ClientTokens, ContinueOnRetry>,
    LargeClientHelloStarts,
> {
    Configured::new(
        LargeClientHelloStarts::new(labels),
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

struct HoldContinuationsRelay {
    relay_addr: SocketAddr,
    client_datagrams: Arc<AtomicUsize>,
    server_datagrams: Arc<AtomicUsize>,
    release: Arc<Notify>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl HoldContinuationsRelay {
    fn abort(self) {
        for task in self.tasks {
            task.abort();
        }
    }
}

async fn spawn_hold_continuations_relay(server_addr: SocketAddr) -> HoldContinuationsRelay {
    let client_facing = Arc::new(
        UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap(),
    );
    let server_facing = Arc::new(
        UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap(),
    );
    let relay_addr = client_facing.local_addr().unwrap();
    server_facing.connect(server_addr).await.unwrap();

    let client_datagrams = Arc::new(AtomicUsize::new(0));
    let server_datagrams = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());
    let client_addr = Rc::new(Cell::new(None::<SocketAddr>));
    let buffered = Rc::new(RefCell::new(Some(VecDeque::<Vec<u8>>::new())));

    let c2s = {
        let cf = Arc::clone(&client_facing);
        let sf = Arc::clone(&server_facing);
        let count = Arc::clone(&client_datagrams);
        let addr = Rc::clone(&client_addr);
        let buf_queue = Rc::clone(&buffered);
        tokio::task::spawn_local(async move {
            let mut cbuf = vec![0u8; 4096];
            while let Ok((n, peer)) = cf.recv_from(&mut cbuf).await {
                addr.set(Some(peer));
                let seq = count.fetch_add(1, Ordering::Relaxed);
                let pkt = cbuf[..n].to_vec();
                let should_send = {
                    let mut guard = buf_queue.borrow_mut();
                    match guard.as_mut() {
                        Some(_) if seq == 0 => true,
                        Some(q) => {
                            q.push_back(pkt.clone());
                            false
                        }
                        None => true,
                    }
                };
                if should_send {
                    let _ = sf.send(&pkt).await;
                }
            }
        })
    };

    let flusher = {
        let sf = Arc::clone(&server_facing);
        let wait = Arc::clone(&release);
        let buf_queue = Rc::clone(&buffered);
        tokio::task::spawn_local(async move {
            wait.notified().await;
            let pending = buf_queue.borrow_mut().take();
            if let Some(mut q) = pending {
                while let Some(pkt) = q.pop_front() {
                    let _ = sf.send(&pkt).await;
                }
            }
        })
    };

    let s2c = {
        let count = Arc::clone(&server_datagrams);
        let cf = Arc::clone(&client_facing);
        let sf = Arc::clone(&server_facing);
        let addr = Rc::clone(&client_addr);
        tokio::task::spawn_local(async move {
            let mut sbuf = vec![0u8; 4096];
            while let Ok(n) = sf.recv(&mut sbuf).await {
                count.fetch_add(1, Ordering::Relaxed);
                if let Some(peer) = addr.get() {
                    let _ = cf.send_to(&sbuf[..n], peer).await;
                }
            }
        })
    };

    HoldContinuationsRelay {
        relay_addr,
        client_datagrams,
        server_datagrams,
        release,
        tasks: vec![c2s, flusher, s2c],
    }
}

fn minimal_client_hello() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x5a; 32]);
    body.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend_from_slice(&[0x00, 0x0f, 0xfa, 0xfa, 0x00, 0x00]);
    // supported_versions with TLS 1.3 alone.
    body.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    body.extend_from_slice(&[0x1a, 0x1a, 0x00, 0x00]);
    let len = u8::try_from(body.len()).unwrap();
    [&[0x01, 0x00, 0x00, len][..], &body].concat()
}

fn sealed_initial_datagram(
    dcid: &[u8],
    scid: &[u8],
    number: u32,
    crypto_offset: u64,
    crypto_data: &[u8],
) -> Bytes {
    let dcid_id = ConnectionId::new(dcid).unwrap();
    let scid_id = ConnectionId::new(scid).unwrap();
    let secrets = InitialSecrets::derive(&AwsLcBackend, &dcid_id).unwrap();
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client);

    let mut payload = Vec::new();
    let offset = VarIntField::shortest(VarInt::try_from(crypto_offset).unwrap());
    write_crypto_frame(
        &mut payload,
        CryptoFrame::new(offset, VarIntWidth::One, crypto_data).unwrap(),
    );

    let base_header = LongPacketHeader::initial(
        dcid_id,
        scid_id,
        VarIntWidth::One,
        Bytes::new(),
        NUMBER_LEN,
        VarIntField::new(
            VarInt::try_from(NUMBER_LEN.get() + payload.len() + TAG_LEN).unwrap(),
            VarIntWidth::Two,
        )
        .unwrap(),
    )
    .unwrap();
    let number_at = base_header.packet_number_offset();
    let min_size = number_at + NUMBER_LEN.get() + payload.len() + TAG_LEN;
    let padding = MIN_DATAGRAM_SIZE.saturating_sub(min_size);

    let header = LongPacketHeader::initial(
        dcid_id,
        scid_id,
        VarIntWidth::One,
        Bytes::new(),
        NUMBER_LEN,
        VarIntField::new(
            VarInt::try_from(NUMBER_LEN.get() + payload.len() + padding + TAG_LEN).unwrap(),
            VarIntWidth::Two,
        )
        .unwrap(),
    )
    .unwrap();

    let mut wire = Vec::with_capacity(MIN_DATAGRAM_SIZE);
    write_long_packet_header(&mut wire, header);
    wire.put_u32(number);
    let payload_at = wire.len();
    wire.extend_from_slice(&payload);
    wire.resize(wire.len() + padding + TAG_LEN, 0);
    keys.packet()
        .seal(
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut wire,
            payload_at,
        )
        .unwrap();
    keys.header().apply(&mut wire, number_at).unwrap();
    Bytes::from(wire)
}

#[test]
fn fragmented_client_hello_preread_claims_continuations_once_and_starts_io() {
    run(async {
        let retry_calls = Arc::new(AtomicUsize::new(0));
        let CountingServerRunning {
            endpoint: server,
            address: server_addr,
            drivers: server_drivers,
            connection,
            attempts: mut incoming,
        } = spawn_counting_server(counting_server_config(
            Arc::clone(&retry_calls),
            ServerQuotas::default(),
        ));
        let relay = spawn_hold_continuations_relay(server_addr).await;

        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = large_client_config(&labels);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let (client_conn, client_task) =
            connect!(Client, settings, client_handle, relay.relay_addr);

        let input = ready(&mut incoming).await;
        assert!(!input.facts().born_from_zero_rtt);
        assert_eq!(retry_calls.load(Ordering::Relaxed), 1);

        // Start read_client_hello before continuations arrive: it must stay Pending.
        let mut reading = pin!(read_client_hello!(input));
        assert!(
            poll_once(reading.as_mut()).await.is_pending(),
            "first Initial datagram alone cannot complete ClientHello"
        );
        assert_eq!(retry_calls.load(Ordering::Relaxed), 1);

        // Release continuation Initial datagrams while read_client_hello is waiting.
        relay.release.notify_one();
        let input = within("read_client_hello completes", reading)
            .await
            .expect("fragmented ClientHello reads cleanly");
        let hello = input.first_client_hello().unwrap();
        assert!(
            relay.client_datagrams.load(Ordering::Relaxed) >= 2,
            "ClientHello must span at least 2 Initial datagrams"
        );
        assert!(hello.encoded().encoded().len() > 2500);
        assert_eq!(
            hello
                .client_hello()
                .server_name()
                .map(|name| name.host_name().as_ref()),
            Some(&b"example.com"[..])
        );
        // Continuations are claimed by the existing registration without reflowing
        // back through stateless check or spawning another incoming connection.
        assert_eq!(retry_calls.load(Ordering::Relaxed), 1);
        quiet(
            "second incoming connection from continuations",
            incoming.recv(),
        )
        .await;

        let (server_conn, server_task) = start_read_server!(input, connection);

        within(
            "client handshake completes",
            client_conn.handshake_completed(),
        )
        .await
        .expect("client handshake completes");
        within(
            "server handshake completes",
            server_conn.handshake_completed(),
        )
        .await
        .expect("server handshake completes");
        assert_eq!(retry_calls.load(Ordering::Relaxed), 1);

        client_conn.close(AppClose(7));
        within("client close", client_conn.closed()).await;
        within("server close", server_conn.closed()).await;
        within("client task ends", client_task).await.unwrap();
        within("server task ends", server_task).await.unwrap();

        relay.abort();
        drop(incoming);
        server.close();
        client.close();
        let (server_service, server_driver) = server_drivers;
        within("server admission ends", server_service)
            .await
            .unwrap();
        within("server driver ends", server_driver).await.unwrap();
        within("client driver ends", client_driver).await.unwrap();
    });
}

#[test]
fn closing_returns_an_incoming_connection_with_a_partial_client_hello() {
    use super::incoming_attempts::close_and_check_waker_release;
    use sakuya_endpoint_v1::incoming::{InitialInputError, ReadClientHelloError};

    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let relay = spawn_hold_continuations_relay(server.address).await;
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = large_client_config(&labels);
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(driver);
        let (connection, task) = connect!(Client, settings, handle, relay.relay_addr);
        let input = ready(&mut incoming).await;
        let facts = input.facts().clone();
        assert!(!facts.born_from_zero_rtt);
        // Only the first datagram can reach the server. Keep the rest
        // at the relay until both the pending read and the refusal finish.
        within("the relay holds the continuation", async {
            while relay.client_datagrams.load(Ordering::Relaxed) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(server.endpoint.registration_count(), 1);
        #[cfg(feature = "test-util")]
        assert!(server.endpoint.quota_used_bytes().incoming >= MIN_DATAGRAM_SIZE);
        let reading = read_client_hello!(input);
        let Err(ReadClientHelloError::InitialInput {
            input,
            source: InitialInputError::EndpointClosed { .. },
        }) = close_and_check_waker_release(reading, || server.endpoint.close())
        else {
            panic!("close must return the incoming connection while reading ClientHello");
        };
        assert_eq!(input.facts(), &facts);
        assert_refused(input.refuse(not_now())).await;
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(server.endpoint.registration_count(), 0);
        #[cfg(feature = "test-util")]
        assert_eq!(server.endpoint.quota_used_bytes().incoming, 0);
        assert!(matches!(
            within("the client sees the refusal", connection.closed()).await,
            CloseReason::Peer(ImmediateClose::Transport(close))
                if close.code == TransportErrorCode::CONNECTION_REFUSED
        ));
        within("the client connection ends", task).await.unwrap();
        relay.abort();
        client.close();
        drop(incoming);
        let (server_service, server_driver) = server.drivers;
        within("both endpoints stop", async {
            server_service.await.unwrap();
            server_driver.await.unwrap();
            client_driver.await.unwrap();
        })
        .await;
    });
}

#[test]
fn pre_birth_queued_fragmented_client_hello_triggers_stateless_check_once() {
    run(async {
        let retry_calls = Arc::new(AtomicUsize::new(0));
        let plan = counting_server_config(Arc::clone(&retry_calls), ServerQuotas::default());
        use sakuya_endpoint_v1::unmatched::admission::{Admission, InitialDisposition, ServerLoad};
        let (server, mut inputs) = new_tokens::manual_input();
        let admission = Admission::<Udp, _>::new(plan.tokens, plan.limits.used_new_tokens_capacity);
        let socket = bind();
        let server_addr = socket.local_address();
        let (_handle, server_driver) = server
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let server_driver = tokio::task::spawn_local(server_driver);

        let peer = bind();
        let link = within("peer link", peer.connect(server_addr))
            .await
            .unwrap();
        let hello = minimal_client_hello();
        let split = 20;
        let dcid = [0x17; 8];
        let scid = [0x42; 4];

        // Queue both fragments before the admission task runs so the second goes through
        // `offer_to_existing_entries` after the first publishes the entry.
        send_on(
            &link,
            sealed_initial_datagram(&dcid, &scid, 0, 0, &hello[..split]),
        )
        .await;
        send_on(
            &link,
            sealed_initial_datagram(&dcid, &scid, 1, split as u64, &hello[split..]),
        )
        .await;
        let first = within("first unclaimed fragment", inputs.next())
            .await
            .unwrap()
            .take();
        let second = within("second unclaimed fragment", inputs.next())
            .await
            .unwrap()
            .take();
        let load = ServerLoad {
            waiting: 0,
            capacity: plan.limits.incoming_queue_capacity,
        };
        let InitialDisposition::Continue(input) =
            admission.process(first, &plan.policy, load).unwrap()
        else {
            panic!("expected the first registration");
        };
        assert!(matches!(
            admission.process(second, &plan.policy, load).unwrap(),
            InitialDisposition::Offered
        ));
        let reading = read_client_hello!(input.initial_arrived().await.unwrap());
        let input = within("read_client_hello", reading)
            .await
            .expect("pre-birth continuation is delivered and claimed");
        let parsed = input.first_client_hello().unwrap();
        assert_eq!(parsed.encoded().encoded(), hello.as_slice());
        assert_eq!(retry_calls.load(Ordering::Relaxed), 1);
        quiet("duplicate incoming from continuation", inputs.next()).await;

        drop(input);
        drop(inputs);
        server.close();
        within("server driver ends", server_driver).await.unwrap();
    });
}

#[test]
fn cancelling_fragmented_client_hello_preread_releases_initial_registration_and_quotas() {
    run(async {
        let retry_calls = Arc::new(AtomicUsize::new(0));
        let quotas = ServerQuotas {
            // Tight budget: enough for one registered attempt + one queued receive block.
            incoming_queue_byte_capacity: MIN_DATAGRAM_SIZE + AREA,
            unclaimed_byte_capacity: MIN_DATAGRAM_SIZE * 2,
            ..ServerQuotas::default()
        };
        let CountingServerRunning {
            endpoint: server,
            address: server_addr,
            drivers: server_drivers,
            connection,
            attempts: mut incoming,
        } = spawn_counting_server(counting_server_config(Arc::clone(&retry_calls), quotas));

        let peer = bind();
        let link = within("peer link", peer.connect(server_addr))
            .await
            .unwrap();
        let hello = minimal_client_hello();
        let dcid = [0x17; 8];
        let scid_first = [0x51; 4];

        // Send only the first Initial fragment and cancel `read_client_hello` mid-wait.
        send_on(
            &link,
            sealed_initial_datagram(&dcid, &scid_first, 0, 0, &hello[..20]),
        )
        .await;
        let input = ready(&mut incoming).await;
        assert_eq!(retry_calls.load(Ordering::Relaxed), 1);

        {
            let mut reading = pin!(read_client_hello!(input));
            assert!(
                poll_once(reading.as_mut()).await.is_pending(),
                "partial ClientHello must wait for continuation"
            );
            // Exiting this block cancels the future and drops the receive-only connection it owns.
        }

        // Sending a new complete Initial to the *same* DCID must succeed with clean
        // registration and quotas (neither routed to a stale entry nor refused).
        let scid_second = [0x52; 4];
        send_on(
            &link,
            sealed_initial_datagram(&dcid, &scid_second, 0, 0, &hello),
        )
        .await;
        let second_input = ready(&mut incoming).await;
        let reading = read_client_hello!(second_input);
        let second_input = within("second read_client_hello", reading)
            .await
            .expect("new connection on same DCID reads cleanly");
        let parsed = second_input.first_client_hello().unwrap();
        assert_eq!(parsed.encoded().encoded(), hello.as_slice());
        assert_eq!(retry_calls.load(Ordering::Relaxed), 2);
        let counts = server.dropped_input_counts();
        assert_eq!(counts.incoming_queue_bytes_full, 0);
        assert_eq!(counts.unclaimed_bytes_full, 0);
        drop(second_input);

        // Verify a full real client/server handshake still works cleanly afterwards.
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let (client_conn, client_task) = connect!(Client, settings, client_handle, server_addr);
        let third_input = ready(&mut incoming).await;
        let reading = read_client_hello!(third_input);
        let third_input = within("third read_client_hello", reading).await.unwrap();
        let (server_conn, server_task) = start_read_server!(third_input, connection);
        within(
            "client handshake completes",
            client_conn.handshake_completed(),
        )
        .await
        .expect("client handshake completes");
        within(
            "server handshake completes",
            server_conn.handshake_completed(),
        )
        .await
        .expect("server handshake completes");

        client_conn.close(AppClose(7));
        within("client close", client_conn.closed()).await;
        within("server close", server_conn.closed()).await;
        within("client task ends", client_task).await.unwrap();
        within("server task ends", server_task).await.unwrap();

        drop(incoming);
        server.close();
        client.close();
        let (server_service, server_driver) = server_drivers;
        within("server admission ends", server_service)
            .await
            .unwrap();
        within("server driver ends", server_driver).await.unwrap();
        within("client driver ends", client_driver).await.unwrap();
    });
}
