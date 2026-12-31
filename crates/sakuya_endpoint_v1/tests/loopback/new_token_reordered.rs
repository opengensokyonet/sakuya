//! A real NEW_TOKEN and a ticket, then early data before the next Initial.
use super::*;
#[cfg(all(feature = "test-util", feature = "passthrough_experiment"))]
const TAKEN: usize = sakuya_endpoint_v1::incoming::taken_datagram_overhead::<Udp>();

use sakuya_connection::{
    clock::LinkIdOf,
    composition::__private::nitori_driver::driver::ViewField,
    kind::{Connection, LinkEntry, SendSide},
    role::ActiveLinkPath,
    share::SoleLogicalPath,
    v1::{
        amplification::AddressValidation, driver_declarations::KeyAddress, handshake::Started,
        link::LinkFacts,
    },
};
use sakuya_endpoint_v1::{
    address_token::{ExactTokenAddressPolicy, NewTokenAddress, TokenAddressPolicy, TokenKind},
    client_token::AddressTokenStore,
};
use sakuya_wire::version::Version;
use sakuya_wire_v1::header::VERSION;
use tokio::sync::watch;

/// Observe normal insertion without consuming a token to check readiness.
#[derive(Clone)]
struct WatchedStore {
    tokens: ClientTokens,
    inserted: watch::Sender<Option<Bytes>>,
}

impl AddressTokenStore for WatchedStore {
    type ServerName = ServerTarget;

    fn insert(&self, target: ServerTarget, version: Version, token: Bytes) {
        self.tokens.insert(target, version, token.clone());
        if version == VERSION {
            let _ = self.inserted.send_replace(Some(token));
        }
    }

    fn take(&self, target: &ServerTarget, version: Version) -> Option<Bytes> {
        self.tokens.take(target, version)
    }
}

type ObservedChoices = ClientConnectionChoices<Udp, Mine, WatchedStore, ContinueOnRetry>;
struct ObservedComposition;
sakuya_connection::composition!(impl Send for ObservedComposition: ObservedChoices => sakuya_v1_test_client);
type ObservedClient = ConnectingClient<ObservedComposition, Parts, WatchedStore, ContinueOnRetry>;

/// Keep the standard address policy. Count comparisons separately from
/// the endpoint's decision to admit a previously unused token.
#[derive(Clone, Default)]
struct AddressChecks(Arc<Mutex<Vec<TokenKind>>>);

impl TokenAddressPolicy<PeerOf<Udp>> for AddressChecks {
    fn matches(&self, kind: TokenKind, issued: &PeerOf<Udp>, current: &PeerOf<Udp>) -> bool {
        self.0.lock().unwrap().push(kind);
        ExactTokenAddressPolicy.matches(kind, issued, current)
    }
}

#[cfg(all(feature = "test-util", feature = "passthrough_experiment"))]
#[path = "host_admission.rs"]
mod host_admission;

type ObservedServer = ServerWithTokens<AeadAddressTokens<AwsLcBackend, AddressChecks>>;

#[test]
fn waiting_for_the_initial_validates_the_address_with_a_new_token_before_handshake() {
    resume(false);
}

#[cfg(all(feature = "test-util", feature = "passthrough_experiment"))]
#[test]
fn queued_zero_rtt_and_initial_resume_through_one_registration_after_preread() {
    resume(true);
}

fn resume(queued: bool) {
    run(async {
        let checks = AddressChecks::default();
        let tokens = AeadAddressTokens::new(
            AwsLcBackend,
            AddressTokenKey::generate(&AwsLcBackend).unwrap(),
            AddressTokenLifetimes::default(),
            checks.clone(),
        )
        .unwrap();
        let config = resuming_server_config(ServerStarts::new(true), tokens, 16 << 20);
        let Listening {
            endpoint: server,
            connection,
            attempts: mut incoming,
            service,
        } = listen(endpoint_config(), config);
        // Pause only this host task. The binding keeps routing the next batch
        // to the same queues and the admission record stays alive.
        let (pause, paused) = tokio::sync::oneshot::channel();
        let accepting = tokio::task::spawn_local(select(paused, Box::pin(service)));
        let socket = bind();
        let server_addr = socket.local_address();
        let (_binding, driver) = server
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let server_driver = tokio::task::spawn_local(driver);

        let starts = ClientStarts::new(&Arc::new(RecordedLabels::default()));
        let mut tickets = starts.tickets.stored.subscribe();
        let (inserted, mut issued) = watch::channel(None);
        let config = observed_config(starts, inserted);
        let client = client_endpoint(endpoint_config());
        let socket = bind();
        let client_addr = socket.local_address();
        let (handle, driver) = client
            .add_connect_only_binding(socket, BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(driver);

        // Keep the first connection open until both stores have been updated.
        let (first_client, client_task) = connect!(ObservedClient, config, handle, server_addr);
        let input = registered(&mut incoming).await;
        let input = within("first Initial", input.initial_arrived())
            .await
            .unwrap();
        assert_eq!(input.facts().token, ReturnedToken::Absent);
        let (first_server, server_task) = start_server!(input, connection, ObservedServer);
        within("first handshake, ticket and NEW_TOKEN", async {
            first_client.handshake_completed().await.unwrap();
            first_server.handshake_completed().await.unwrap();
            tickets.wait_for(|count| *count > 0).await.unwrap();
            issued.wait_for(Option::is_some).await.unwrap();
        })
        .await;
        let token = issued.borrow().clone().unwrap();
        assert!(!token.is_empty());
        first_client.close(AppClose(1));
        within("first connection closes", async {
            first_client.closed().await;
            first_server.closed().await;
            client_task.await.unwrap();
            server_task.await.unwrap();
        })
        .await;

        pause.send(()).unwrap();
        let Either::Left((Ok(()), server_service)) =
            within("pause server admission", accepting).await.unwrap()
        else {
            panic!("admission ended during the first connection");
        };
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let front = UdpSocket::bind(local).await.unwrap();
        let back = UdpSocket::bind(local).await.unwrap();
        front.connect(client_addr).await.unwrap();
        back.connect(server_addr).await.unwrap();
        let (client_conn, client_task) =
            connect!(ObservedClient, config, handle, front.local_addr().unwrap());
        let early = within("client offers early data", client_conn.early())
            .await
            .unwrap()
            .unwrap();
        let held = within("resuming Initial", receive(&front)).await;
        let initial = first_packet(&held);
        let TypeFields::Initial {
            token: returned, ..
        } = initial.fields()
        else {
            panic!("expected the client's Initial");
        };
        assert!(*returned == token.as_ref(), "expected the stored NEW_TOKEN");

        // Start writing after the Initial has left the client. Forward
        // only the separate 0-RTT datagram of this same attempt first.
        let (mut writer, _reader) = within("open early stream", early.open_bi()).await.unwrap();
        within(
            "write early request",
            writer.write_all_unpin(Bytes::from_static(EARLY_REQUEST), ()),
        )
        .await
        .unwrap();
        writer.close().unwrap();
        let data = within("client 0-RTT", receive(&front)).await;
        let packet = first_packet(&data);
        assert_eq!(packet.packet_type(), LongPacketType::ZeroRtt);
        assert_eq!(packet.dcid(), initial.dcid());
        assert_eq!(packet.scid(), initial.scid());
        let send = async |packet: &[u8]| {
            let sent = within("send a datagram to the server", back.send(packet))
                .await
                .unwrap();
            assert_eq!(sent, packet.len());
        };
        #[cfg(all(feature = "test-util", feature = "passthrough_experiment"))]
        if queued {
            assert_eq!(server.registration_count(), 0);
            assert_eq!(server.quota_used_bytes().unclaimed, 0);
            assert_eq!(server.quota_used_bytes().incoming, 0);
        }
        send(&data).await;
        #[cfg(all(feature = "test-util", feature = "passthrough_experiment"))]
        if queued {
            let wait_for_bytes = async |expected: usize| {
                within("bytes awaiting admission", async {
                    while server.quota_used_bytes().unclaimed < expected {
                        tokio::task::yield_now().await;
                    }
                })
                .await;
                let bytes = server.quota_used_bytes();
                assert_eq!(bytes.unclaimed, expected);
                assert_eq!(bytes.incoming, 0);
                assert_eq!(server.registration_count(), 0);
            };
            wait_for_bytes(data.len()).await;
            send(&held).await;
            wait_for_bytes(data.len() + held.len()).await;
            assert!(checks.0.lock().unwrap().is_empty());
        }

        let server_service = tokio::task::spawn_local(server_service);
        let input = registered(&mut incoming).await;
        assert!(input.facts().born_from_zero_rtt);
        assert_eq!(input.facts().token, ReturnedToken::Absent);
        assert!(checks.0.lock().unwrap().is_empty());
        let mut waiting = pin!(input.initial_arrived());
        let checked = if queued {
            #[cfg(feature = "passthrough_experiment")]
            assert_eq!(server.registration_count(), 1);
            // Admission handled the whole batch before yielding. The second
            // datagram should already be waiting in the first receiver.
            use futures_util::FutureExt as _;
            waiting
                .as_mut()
                .now_or_never()
                .expect("Initial already forwarded on recheck")
                .unwrap()
        } else {
            let first_poll =
                core::future::poll_fn(|cx| core::task::Poll::Ready(waiting.as_mut().poll(cx)))
                    .await;
            assert!(first_poll.is_pending());
            assert!(checks.0.lock().unwrap().is_empty());
            send(&held).await;
            within("check the late Initial", waiting).await.unwrap()
        };
        assert!(checked.facts().born_from_zero_rtt);
        assert_eq!(checked.facts().version, VERSION);
        assert_eq!(checks.0.lock().unwrap().as_slice(), &[TokenKind::NewToken]);
        assert_eq!(
            checked.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        let tls = server_tls!(connection);
        #[cfg(all(feature = "test-util", feature = "passthrough_experiment"))]
        let started = if queued {
            let bytes = server.quota_used_bytes();
            assert_eq!(bytes.unclaimed, 0);
            assert_eq!(bytes.incoming, data.len() + held.len() + 2 * TAKEN);
            let read = within(
                "read the whole ClientHello",
                read_client_hello!(checked, ObservedServer),
            )
            .await
            .unwrap();
            let hello = read.first_client_hello().unwrap();
            assert_eq!(
                hello
                    .client_hello()
                    .server_name()
                    .map(|name| name.host_name().as_ref()),
                Some(&b"example.com"[..])
            );
            assert_eq!(server.registration_count(), 1);
            assert_eq!(server.quota_used_bytes().incoming, 0);
            assert_eq!(checks.0.lock().unwrap().as_slice(), &[TokenKind::NewToken]);
            read.start(connection.config).unwrap()
        } else {
            checked.start::<ObservedServer>(connection.config).unwrap()
        };
        #[cfg(not(all(feature = "test-util", feature = "passthrough_experiment")))]
        let started = checked.start::<ObservedServer>(connection.config).unwrap();
        finish_resumption(started, tls, client_conn, client_task, front, back, queued).await;
        assert_eq!(checks.0.lock().unwrap().as_slice(), &[TokenKind::NewToken]);
        {
            let mut next = pin!(incoming.recv());
            let extra =
                core::future::poll_fn(|cx| core::task::Poll::Ready(next.as_mut().poll(cx))).await;
            assert!(
                extra.is_pending(),
                "the attempt produced another connection"
            );
        }
        #[cfg(all(feature = "test-util", feature = "passthrough_experiment"))]
        if queued {
            assert_eq!(server.quota_used_bytes().incoming, 0);
            assert_eq!(server.quota_used_bytes().unclaimed, 0);
            assert_eq!(server.registration_count(), 0);
            assert_eq!(server.dropped_input_counts(), Default::default());
        }
        drop(incoming);
        client.close();
        server.close();
        within("endpoint drivers stop", async {
            server_service.await.unwrap();
            let _ = server_driver.await.unwrap();
            client_driver.await.unwrap();
        })
        .await;
    });
}

fn observed_config(
    starts: ClientStarts,
    inserted: watch::Sender<Option<Bytes>>,
) -> Configured<ClientConfig<ObservedChoices, Parts, WatchedStore, ContinueOnRetry>, ClientStarts> {
    Configured::new(
        starts,
        ClientConfig::new(
            ClientCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 64 * 1024 + 4,
                one_rtt: 16 * 1024 + 4,
            },
            thresholds(),
            list![v1_config_flowing!(ObservedChoices, 16 << 20)],
            WatchedStore {
                tokens: ClientTokens::new(),
                inserted,
            },
            ContinueOnRetry,
        )
        .unwrap(),
    )
}

type ObservedHandle = ConnectionHandle<
    Rc<RefCell<sakuya_connection::connection_driver::Connection<ObservedComposition>>>,
>;

async fn finish_resumption<T>(
    started: Started<ServerComposition>,
    tls: ServerConfiguration,
    client_conn: ObservedHandle,
    client_task: tokio::task::JoinHandle<T>,
    front: UdpSocket,
    back: UdpSocket,
    queued: bool,
) {
    let started = share(started, tls, |driver| Rc::new(RefCell::new(driver)));
    let shared = started.connection;
    let server_conn = ConnectionHandle::new(shared.clone()).unwrap();
    let server_task = tokio::task::spawn_local(started.driver);
    let layer = within("server early layer", server_conn.early())
        .await
        .unwrap()
        .unwrap();

    // No server datagram of this attempt has reached the client. A Handshake packet
    // from the client cannot yet have validated the first link.
    {
        type Root = Connection<ServerChoices, Parts>;
        let mut driver = shared.borrow_mut();
        let link = driver
            .operate(
                &SendSide::<ServerChoices, Parts>::at(SoleLogicalPath),
                |view| {
                    ViewField::<ActiveLinkPath<LinkIdOf<ServerChoices>>>::field(&view)
                        .link()
                        .cloned()
                },
            )
            .unwrap()
            .flatten()
            .expect("the first link is active");
        let entry = KeyAddress::<Root, _>::child::<LinkEntry<ServerChoices, Parts>, _>(link);
        let validation = driver
            .operate(&entry, |view| {
                ViewField::<LinkFacts>::field(&view).validation
            })
            .unwrap()
            .unwrap();
        assert_eq!(validation, AddressValidation::Validated);
    }
    let (_answer, mut request) = within("the original early stream", layer.accept_bi())
        .await
        .unwrap();
    let mut bytes = Vec::new();
    if queued {
        // No retransmission can supply the request body. The FIN may
        // travel separately, so check EOF as the relay runs below.
        within("request body before relaying later packets", async {
            while bytes.len() < EARLY_REQUEST.len() {
                let segment = request
                    .read_chunk_unpin(NonZeroUsize::new(1024).unwrap())
                    .await
                    .unwrap()
                    .expect("request ended before its body");
                bytes.extend_from_slice(&segment.chunk);
            }
        })
        .await;
        assert_eq!(bytes, EARLY_REQUEST);
    }
    let to_server = pin!(forward(&front, &back));
    let to_client = pin!(forward(&back, &front));
    let exchange = async {
        while let Some(segment) = request
            .read_chunk_unpin(NonZeroUsize::new(1024).unwrap())
            .await
            .unwrap()
        {
            bytes.extend_from_slice(&segment.chunk);
        }
        assert_eq!(bytes, EARLY_REQUEST);
        let facts = client_conn.handshake_completed().await.unwrap();
        assert_eq!(facts.early_data, EarlyDataOutcome::Accepted);
        assert!(server_conn.handshake_completed().await.unwrap().resumed);
        client_conn.close(AppClose(7));
        client_conn.closed().await;
        server_conn.closed().await;
        client_task.await.unwrap();
        server_task.await.unwrap();
    };
    let relay = select(to_server, to_client);
    assert!(matches!(
        within("exchange and shutdown", select(pin!(exchange), relay)).await,
        Either::Left(((), _))
    ));
}
