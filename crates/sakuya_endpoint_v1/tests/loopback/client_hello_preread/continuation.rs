//! The host can listen, receive and reply before choosing a handshake configuration.

use super::*;
use core::task::Context;
use sakuya_connection::v1::{
    crypto::InitialWindow,
    first_flight::{InitialReader, ReadFirstFlightError},
};
use sakuya_endpoint_v1::incoming::{InitialRead, InitialReceiveSettings, ReadClientHelloError};

const FIRST_ID: u64 = 0x5e5e_0000_0000_0000;

struct ListeningOnly {
    endpoint: Endpoint<Udp>,
    address: SocketAddr,
    attempts: Attempts,
    generated: Arc<AtomicU64>,
    tasks: [tokio::task::JoinHandle<()>; 2],
}

impl ListeningOnly {
    fn new(queue_bytes: usize) -> Self {
        let mut plan = HostPlan::new(
            (),
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
        );
        plan.routing.receive_queue_byte_capacity = queue_bytes;
        let generated = Arc::new(AtomicU64::new(FIRST_ID));
        let mut config = endpoint_config();
        config.connection_ids = counted_ids(Arc::clone(&generated));
        let Listening {
            endpoint,
            connection: (),
            attempts,
            service,
        } = listen(config, plan);
        let socket = bind();
        let address = socket.local_address();
        let (_binding, driver) = endpoint
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let tasks = [
            tokio::task::spawn_local(service),
            tokio::task::spawn_local(async move {
                let _ = driver.await;
            }),
        ];
        Self {
            endpoint,
            address,
            attempts,
            generated,
            tasks,
        }
    }

    async fn ready(&mut self) -> ReadyInput<Udp, AeadAddressTokens<AwsLcBackend>> {
        let input = registered(&mut self.attempts).await;
        within("the Initial is admitted", input.initial_arrived())
            .await
            .unwrap()
    }

    async fn stop(self) {
        self.endpoint.close();
        drop(self.attempts);
        within("the listening server stops", async {
            for task in self.tasks {
                task.await.unwrap();
            }
        })
        .await;
    }
}

fn grants() -> InitialReceiveSettings {
    InitialReceiveSettings {
        window: InitialWindow::check(4096, 4096).unwrap(),
        max_ack_ranges: MaxAckRanges::DEFAULT,
        max_held_inputs: 1,
        max_held_input_bytes: MIN_DATAGRAM_SIZE,
        keep_first_flight_layout: false,
        max_retained_bytes: 0,
    }
}

#[test]
fn only_choose_the_server_configuration_after_reading_a_fragmented_hello() {
    run(async {
        let mut server = ListeningOnly::new(AREA);
        let relay = spawn_hold_continuations_relay(server.address).await;
        let client = client_endpoint(endpoint_config());
        let labels = Arc::new(RecordedLabels::default());
        let settings = large_client_config(&labels);
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);
        let (client_conn, client_task) = connect!(Client, settings, handle, relay.relay_addr);

        let ready = server.ready().await;
        let facts = ready.facts().clone();
        let receiving = ready.receive::<Server>(grants());
        let limits = MessageLimits::default();
        let required = InitialWindow::server_message_requirement(&limits);
        #[cfg(feature = "test-util")]
        let charged = server.endpoint.quota_used_bytes();
        let Err(ReadClientHelloError::Capacity {
            input: mut receiving,
            source,
        }) = within(
            "the default reader needs more space",
            receiving.read_client_hello(limits),
        )
        .await
        else {
            panic!("the small window cannot cover the default ClientHello limit")
        };
        assert_eq!(source.capacity(), grants().window.capacity());
        assert_eq!(source.minimum(), required);
        assert_eq!(receiving.facts(), &facts);
        #[cfg(feature = "test-util")]
        assert_eq!(server.endpoint.quota_used_bytes(), charged);

        let window = InitialWindow::check(required, required).unwrap();
        assert!(receiving.ensure_initial_window(window).unwrap());
        assert!(!receiving.ensure_initial_window(grants().window).unwrap());
        assert!(
            receiving
                .ensure_receive_queue_byte_capacity(2 * BLOCK)
                .unwrap()
        );
        let mut reading = pin!(receiving.read_client_hello(limits));
        assert!(poll_once(reading.as_mut()).await.is_pending());
        assert_eq!(relay.server_datagrams.load(Ordering::Relaxed), 0);
        relay.release.notify_one();
        let mut input = within("the remaining ClientHello fragments arrive", reading)
            .await
            .unwrap();
        let hello = input.first_client_hello().unwrap();
        assert!(hello.encoded().encoded().len() > 2500);
        assert_eq!(input.facts(), &facts);
        assert_eq!(input.settings().window, window);
        assert_eq!(input.settings().max_held_inputs, 1);
        assert!(!input.ensure_receive_queue_byte_capacity(2 * BLOCK).unwrap());
        let larger = InitialWindow::check(2 * BLOCK, required).unwrap();
        assert!(input.ensure_initial_window(larger).unwrap());
        quiet(
            "a second registration for this attempt",
            server.attempts.recv(),
        )
        .await;
        assert_eq!(server.generated.load(Ordering::Relaxed), FIRST_ID);
        assert_eq!(relay.server_datagrams.load(Ordering::Relaxed), 0);

        let mut config = Configured::new(
            ServerStarts::new(false),
            ServerConnectionConfig::<ServerChoices, Parts>::new(
                ServerCryptoReceiveCapacities {
                    initial: larger.capacity(),
                    handshake: 8192,
                },
                thresholds(),
                list![v1_config!(ServerChoices)],
            )
            .unwrap(),
        );
        let part = config.part_mut::<v1::Part, _>();
        part.max_held_inputs = 8;
        part.max_held_input_bytes = 2 * BLOCK;
        assert_eq!(server.generated.load(Ordering::Relaxed), FIRST_ID);
        let (server_conn, server_task) =
            spawn_connection!(input.start(config.clone()).unwrap(), server_tls!(config));
        within("both handshakes complete and the connections end", async {
            client_conn.handshake_completed().await.unwrap();
            server_conn.handshake_completed().await.unwrap();
            assert!(relay.server_datagrams.load(Ordering::Relaxed) > 0);
            assert_ne!(server.generated.load(Ordering::Relaxed), FIRST_ID);
            client_conn.close(AppClose(7));
            client_conn.closed().await;
            server_conn.closed().await;
            client_task.await.unwrap();
            server_task.await.unwrap();
        })
        .await;
        for task in relay.tasks {
            task.abort();
            if let Err(error) = task.await {
                assert!(error.is_cancelled());
            }
        }
        client.close();
        let _ = within("the client binding stops", driver).await.unwrap();
        server.stop().await;
    });
}

#[test]
fn the_host_reads_ordered_bytes_across_datagrams_and_refuses_without_configuration() {
    run(async {
        let mut server = ListeningOnly::new(0);
        let peer = bind();
        let link = within("peer link", peer.connect(server.address))
            .await
            .unwrap();
        let hello = minimal_client_hello();
        let split = 20;
        let dcid = [0x17; 8];
        let scid = [0x42; 4];
        send_on(
            &link,
            sealed_initial_datagram(&dcid, &scid, 0, 0, &hello[..split]),
        )
        .await;
        let mut receiving = server.ready().await.receive::<Server>(grants());
        assert!(
            receiving
                .ensure_receive_queue_byte_capacity(usize::MAX)
                .is_err()
        );
        assert!(receiving.ensure_receive_queue_byte_capacity(AREA).unwrap());

        // The fixture supplies the message length. No second TLS parser is needed.
        let progress = Cell::new(0);
        let mut bytes = Vec::new();
        let mut reading = pin!(receiving.read_initial_with(|mut input, cx| loop {
            let mut chunk = [0; 7];
            let Poll::Ready(n) = input.poll_read(cx, &mut &mut chunk[..]) else {
                return Poll::Pending;
            };
            assert_ne!(n, 0);
            bytes.extend_from_slice(&chunk[..n]);
            progress.set(bytes.len());
            if bytes.len() >= hello.len() {
                return Poll::Ready(std::mem::take(&mut bytes));
            }
        }));
        assert!(poll_once(reading.as_mut()).await.is_pending());
        assert_eq!(progress.get(), split);
        send_on(
            &link,
            sealed_initial_datagram(&dcid, &scid, 1, split.try_into().unwrap(), &hello[split..]),
        )
        .await;
        let InitialRead { output, input } =
            within("the existing registration receives the rest", reading)
                .await
                .unwrap();
        assert_eq!(output, hello);
        assert!(server.attempts.is_empty());
        quiet("a server datagram before refusal", link.recv()).await;
        assert!(
            within("the host refuses", input.refuse(not_now()))
                .await
                .is_ok()
        );
        let answer = within("the close arrives", link.recv()).await.unwrap();
        assert!(!answer.payload().is_empty());
        server.stop().await;
    });
}

#[test]
fn a_host_that_kept_its_progress_raises_the_retained_limit_and_reads_on() {
    run(async {
        let mut server = ListeningOnly::new(AREA);
        let peer = bind();
        let link = within("peer link", peer.connect(server.address))
            .await
            .unwrap();
        let hello = minimal_client_hello();
        let split = 20;
        let scid = [0x42; 4];
        for (id, keep_first_flight_layout) in [(0x17, true), (0x18, false)] {
            let dcid = [id; 8];
            let part = |number, range: core::ops::Range<usize>| {
                let offset = range.start.try_into().unwrap();
                sealed_initial_datagram(&dcid, &scid, number, offset, &hello[range])
            };
            send_on(&link, part(0, 0..split)).await;
            let settings = InitialReceiveSettings {
                keep_first_flight_layout,
                ..grants()
            };
            let mut receiving = server.ready().await.receive::<Server>(settings);
            let mut bytes = Vec::new();
            let mut read = |mut input: InitialReader<'_, _>, cx: &mut Context<'_>| loop {
                let mut chunk = [0; 7];
                let Poll::Ready(n) = input.poll_read(cx, &mut &mut chunk[..]) else {
                    return Poll::Pending;
                };
                bytes.extend_from_slice(&chunk[..n]);
                if bytes.len() >= hello.len() {
                    return Poll::Ready(bytes.len());
                }
            };
            if keep_first_flight_layout {
                // The record of the first datagram already passes the limit.
                let Err(ReadClientHelloError::FirstFlight {
                    input,
                    source:
                        ReadFirstFlightError::RetainedBytesExceeded {
                            retained_bytes,
                            max_retained_bytes: 0,
                        },
                }) = within(
                    "the reading stops at its limit",
                    receiving.read_initial_with(&mut read),
                )
                .await
                else {
                    panic!("the reading has no room for what it retains")
                };
                receiving = input;
                assert!(!receiving.ensure_max_retained_bytes(0));
                assert!(receiving.ensure_max_retained_bytes(4 * retained_bytes));
                assert!(!receiving.ensure_max_retained_bytes(retained_bytes));
                assert_eq!(receiving.settings().max_retained_bytes, 4 * retained_bytes);
            }
            {
                let mut reading = pin!(receiving.read_initial_with(&mut read));
                assert!(poll_once(reading.as_mut()).await.is_pending());
                // The same bytes again complete nothing.
                send_on(&link, part(1, 0..split)).await;
                send_on(&link, part(2, split..hello.len())).await;
                let InitialRead { output, .. } = within("the rest arrives", reading).await.unwrap();
                assert_eq!(output, hello.len());
            }
            assert_eq!(bytes, hello);
        }
        server.stop().await;
    });
}

#[test]
fn retry_then_return_the_retried_input_for_refusal_without_configuration() {
    run(async {
        let mut server = ListeningOnly::new(AREA);
        let client = client_endpoint(endpoint_config());
        let labels = Arc::new(RecordedLabels::default());
        let settings = client_config(&labels);
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);
        let (connection, task) = connect!(Client, settings, handle, server.address);
        let ready = server.ready().await;
        assert_eq!(ready.facts().token, ReturnedToken::Absent);
        assert!(within("Retry is sent", ready.retry()).await.is_ok());
        let retried = server.ready().await;
        assert!(matches!(retried.facts().token, ReturnedToken::Retry { .. }));
        let id = retried.first_link_id().clone();
        let facts = retried.facts().clone();
        let Err(RetryError::AlreadyRetried(retried)) =
            within("a second Retry is rejected", retried.retry()).await
        else {
            panic!("a second Retry must return the retried attempt")
        };
        assert_eq!(retried.facts(), &facts);
        assert_eq!(retried.first_link_id(), &id);
        assert!(
            within("refuse the retried attempt", retried.refuse(not_now()))
                .await
                .is_ok()
        );
        assert!(matches!(
            within("the client sees the refusal", connection.closed()).await,
            CloseReason::Peer(ImmediateClose::Transport(close))
                if close.code == TransportErrorCode::CONNECTION_REFUSED
        ));
        assert!(!labels.has(KeyLogLabel::ClientTrafficSecret0));
        within("the client connection ends", task).await.unwrap();
        client.close();
        let _ = within("the client binding stops", driver).await.unwrap();
        server.stop().await;
    });
}
