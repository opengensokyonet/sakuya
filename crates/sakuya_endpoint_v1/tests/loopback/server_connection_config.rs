//! Per-connection server settings chosen by the host.

use std::sync::atomic::AtomicUsize;

use nitori_hetero::list::Lookup;
use sakuya_endpoint_v1::config::{
    EndpointRole, InvalidEndpointConfigError, ServerConnectionConfig,
};
use sakuya_endpoint_v1::incoming::{PassthroughHandoffError, StartIncomingError};
use sakuya_endpoint_v1::retry::{
    StatelessRetryDecision, StatelessRetryInput, StatelessRetryPolicy,
};

use super::*;

/// Wrapper with an explicit `Clone` counter to prove that the endpoint
/// does not clone endpoint-level `RetryPolicy` per incoming connection.
struct TrackedRetryPolicy {
    inner: LoadStatelessRetryPolicy,
    clones: Arc<AtomicUsize>,
}

impl Clone for TrackedRetryPolicy {
    fn clone(&self) -> Self {
        self.clones.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: self.inner,
            clones: Arc::clone(&self.clones),
        }
    }
}

impl StatelessRetryPolicy<PeerOf<Udp>> for TrackedRetryPolicy {
    fn decide(&self, input: &StatelessRetryInput<'_, PeerOf<Udp>>) -> StatelessRetryDecision {
        self.inner.decide(input)
    }
}

/// Count validation calls on the original token component itself. A
/// clone still validates real tokens but has its own call counter.
struct TrackedTokens {
    inner: AeadAddressTokens<AwsLcBackend>,
    clones: Arc<AtomicUsize>,
    validations: Arc<AtomicUsize>,
}

impl Clone for TrackedTokens {
    fn clone(&self) -> Self {
        self.clones.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: self.inner.clone(),
            clones: Arc::clone(&self.clones),
            validations: Arc::default(),
        }
    }
}

impl AddressTokens<PeerOf<Udp>> for TrackedTokens {
    type NewTokenIssuer = AeadNewTokenIssuer<AwsLcBackend>;

    fn new_token_issuer(&self) -> Self::NewTokenIssuer {
        AddressTokens::<PeerOf<Udp>>::new_token_issuer(&self.inner)
    }

    fn binds(&self, peer: &PeerOf<Udp>) -> bool {
        self.inner.binds(peer)
    }

    fn issue_retry(
        &self,
        peer: &PeerOf<Udp>,
        original_dcid: &ConnectionId,
        version: sakuya_wire::version::Version,
        now: UtcDateTime,
    ) -> Result<Bytes, nitori_crypto::RandomError> {
        self.inner.issue_retry(peer, original_dcid, version, now)
    }

    fn validate(
        &self,
        token: &[u8],
        peer: &PeerOf<Udp>,
        version: sakuya_wire::version::Version,
        now: UtcDateTime,
    ) -> TokenOutcome {
        self.validations.fetch_add(1, Ordering::Relaxed);
        self.inner.validate(token, peer, version, now)
    }
}

#[test]
fn server_connection_config_constructs_validates_and_updates_fields() {
    let small_capacities = ServerCryptoReceiveCapacities {
        initial: 0,
        handshake: 4096,
    };
    let minimum_capacities = ServerCryptoReceiveCapacities {
        initial: 4096,
        handshake: 4096,
    };
    let larger_capacities = ServerCryptoReceiveCapacities {
        initial: 32 * 1024,
        handshake: 128 * 1024,
    };

    assert!(matches!(
        ServerConnectionConfig::<ServerChoices, Parts>::new(
            small_capacities,
            thresholds(),
            list![v1_config!(ServerChoices)],
        ),
        Err(InvalidEndpointConfigError::CryptoReceiveCapacity {
            role: EndpointRole::Server,
            ..
        })
    ));

    let mut connection = ServerConnectionConfig::<ServerChoices, Parts>::new(
        larger_capacities,
        thresholds(),
        list![v1_config!(ServerChoices)],
    )
    .unwrap();
    assert_eq!(connection.crypto_receive(), Some(larger_capacities));

    assert!(matches!(
        connection.set_crypto_receive(small_capacities),
        Err(InvalidEndpointConfigError::CryptoReceiveCapacity {
            role: EndpointRole::Server,
            ..
        })
    ));
    assert_eq!(connection.crypto_receive(), Some(larger_capacities));

    // Only QUIC's own minimum is checked here: what a handshake reads is
    // known when its handshake is configured.
    let below_minimum = ServerCryptoReceiveCapacities {
        handshake: 4095,
        ..minimum_capacities
    };
    assert!(matches!(
        connection.set_crypto_receive(below_minimum),
        Err(InvalidEndpointConfigError::CryptoReceiveCapacity {
            role: EndpointRole::Server,
            ..
        })
    ));
    assert_eq!(connection.crypto_receive(), Some(larger_capacities));
    connection.set_crypto_receive(minimum_capacities).unwrap();
    assert_eq!(connection.crypto_receive(), Some(minimum_capacities));

    let custom_capacities = ServerCryptoReceiveCapacities {
        initial: 24 * 1024,
        handshake: 96 * 1024,
    };
    connection.set_crypto_receive(custom_capacities).unwrap();
    assert_eq!(connection.crypto_receive(), Some(custom_capacities));

    let fine = LossThresholds::new(
        PacketThreshold::RECOMMENDED,
        RECOMMENDED_TIME_THRESHOLD,
        Duration::from_micros(100),
        Duration::from_micros(100),
    )
    .unwrap();
    connection.set_loss_thresholds(fine);
    assert_eq!(connection.loss_thresholds(), &fine);

    *Lookup::<Option<InitialMaxStreamsBidi>, _>::get_mut(
        &mut connection.part_mut::<v1::Part, _>().transport_parameters,
    ) = Some(InitialMaxStreamsBidi::new(StreamCount::new(4).unwrap()));
    assert_eq!(
        Lookup::<Option<InitialMaxStreamsBidi>, _>::get(
            &connection.part::<v1::Part, _>().transport_parameters,
        )
        .map(|value| value.get().get()),
        Some(4)
    );

    let server_config = HostPlan::new(
        connection,
        aead_tokens(),
        LoadStatelessRetryPolicy::new(
            CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
        ),
    );
    assert_eq!(
        server_config.routing.offered_versions,
        vec![sakuya_wire_v1::header::VERSION]
    );
    assert_eq!(
        server_config.routing.receive_queue_byte_capacity,
        256 * 1024
    );
}

#[test]
fn a_config_chosen_after_preread_can_raise_the_initial_window() {
    start_after_preread(32 * 1024, 32 * 1024 + 4);
}

#[test]
fn a_config_chosen_after_preread_does_not_lower_the_initial_window() {
    start_after_preread(16 * 1024, 4096);
}

/// Preread a ClientHello in a window of 16 KiB and a header, then start with
/// a configuration whose Initial window is `initial`. The handshake reads a
/// ClientHello of up to `body_limit`, and only runs in a window for that.
fn start_after_preread(body_limit: u32, initial: usize) {
    struct LimitedHandshake {
        starts: ServerStarts,
        limits: MessageLimits,
    }

    impl ServerHandshakeConfig for LimitedHandshake {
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
                tickets: self.starts.tickets.clone(),
                layers: PassThroughLayers,
                targets,
                identity: CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
                peer: NoCertificateRequest,
                clock: SystemClock,
                key_log: (),
                ticket_issue_failures: (),
                protocol_configuration: (),
                settings: ServerHandshakeSettings {
                    limits: self.limits,
                    ..Default::default()
                },
            }
        }
    }

    run(async {
        let read = receive_settings();
        assert_eq!(read.window.capacity(), 16 * 1024 + 4);
        let starts = ServerStarts::new(false);
        let limits = MessageLimits {
            client_hello: kasen_handshake::message::MessageLimit::new(body_limit).unwrap(),
            ..Default::default()
        };
        let connection = Configured::new(
            LimitedHandshake { starts, limits },
            ServerConnectionConfig::<ServerChoices, Parts>::new(
                ServerCryptoReceiveCapacities {
                    initial,
                    handshake: 4096,
                },
                thresholds(),
                list![v1_config!(ServerChoices)],
            )
            .unwrap(),
        );
        let config = HostPlan::new(
            connection,
            aead_tokens(),
            LoadStatelessRetryPolicy::default(),
        );
        let Listening {
            endpoint: server,
            connection: config,
            attempts: mut incoming,
            service,
        } = listen(endpoint_config(), config);
        let server_service = tokio::task::spawn_local(service);
        let socket = bind();
        let address = socket.local_address();
        let (_binding, driver) = server
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let server_driver = tokio::task::spawn_local(driver);

        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(driver);
        let (connection, task) = connect!(Client, settings, handle, address);
        let input = registered(&mut incoming).await;
        let input = within("the Initial arrives", input.initial_arrived())
            .await
            .unwrap();
        let input = within("read the complete ClientHello", read_client_hello!(input))
            .await
            .unwrap();
        assert!(input.first_client_hello().is_some());
        let (server_conn, server_task) = start_read_server!(input, config);
        within("both handshakes complete", async {
            connection.handshake_completed().await.unwrap();
            server_conn.handshake_completed().await.unwrap();
        })
        .await;
        connection.close(AppClose(0));
        within("both connections end", async {
            connection.closed().await;
            server_conn.closed().await;
            task.await.unwrap();
            server_task.await.unwrap();
        })
        .await;
        drop(incoming);
        server.close();
        client.close();
        within("both endpoints stop", async {
            server_service.await.unwrap();
            server_driver.await.unwrap();
            client_driver.await.unwrap();
        })
        .await;
    });
}

#[test]
fn a_start_with_too_fine_granularity_gives_the_attempt_and_the_configuration_back() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = resuming_client_config(ClientStarts::new(&labels));
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let (client_conn, client_task) = connect!(Client, settings, client_handle, server.address);
        let mut input = ready(&mut incoming).await;
        input.use_zero_length_local_cid().unwrap();

        let fine = Duration::from_micros(100);
        let fine = LossThresholds::new(
            PacketThreshold::RECOMMENDED,
            RECOMMENDED_TIME_THRESHOLD,
            fine,
            fine,
        )
        .unwrap();
        let mut config = server.connection.clone();
        config.set_loss_thresholds(fine);
        let Err(StartIncomingError::TimerGranularity {
            input,
            mut config,
            source,
        }) = input.start::<Server>(config)
        else {
            panic!("the server started with thresholds finer than its clock");
        };
        assert_eq!(source.clock_granularity(), Duration::from_millis(1));

        config.set_loss_thresholds(thresholds());
        let (server_conn, server_task) = spawn_connection!(
            input.start::<Server>(config).unwrap(),
            server_tls!(server.connection)
        );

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

        client_conn.close(AppClose(7));
        within("the client's close", client_conn.closed()).await;
        within("the server's close", server_conn.closed()).await;
        within("the client's connection ends", client_task)
            .await
            .unwrap();
        within("the server's connection ends", server_task)
            .await
            .unwrap();

        drop(incoming);
        server.endpoint.close();
        client.close();
        let (service, driver) = server.drivers;
        within("the server's drivers end", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[test]
fn only_a_read_that_keeps_the_layout_can_be_handed_off() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = resuming_client_config(ClientStarts::new(&labels));
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let (client1_conn, client1_task) =
            connect!(Client, settings, client_handle, server.address);

        let input = ready(&mut incoming)
            .await
            .receive::<Server>(InitialReceiveSettings {
                keep_first_flight_layout: true,
                ..receive_settings()
            });
        let input = within(
            "the ClientHello is read",
            input.read_client_hello(MessageLimits::default()),
        )
        .await
        .unwrap();
        let handoff = input
            .into_passthrough_handoff()
            .expect("reading with keep_first_flight_layout produces a layout");
        drop(handoff);
        // Contrast: without enabling it, PassthroughHandoffError::NoLayout is produced.
        let (client2_conn, client2_task) =
            connect!(Client, settings, client_handle, server.address);
        let input2 = ready(&mut incoming).await;
        let input2 = within("the second ClientHello is read", read_client_hello!(input2))
            .await
            .unwrap();
        assert!(matches!(
            input2.into_passthrough_handoff(),
            Err(PassthroughHandoffError::NoLayout(_))
        ));

        client1_conn.close(AppClose(0));
        client2_conn.close(AppClose(0));
        within("first client connection ends", client1_task)
            .await
            .unwrap();
        within("second client connection ends", client2_task)
            .await
            .unwrap();

        drop(incoming);
        server.endpoint.close();
        client.close();
        let (service, driver) = server.drivers;
        within("the server's drivers end", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[test]
fn one_connection_starts_with_parts_of_its_own() {
    run(async {
        // Default server_config uses v1_config! with 0 bidi streams allowed.
        let server = server();
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = resuming_client_config(ClientStarts::new(&labels));
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let (client_conn, client_task) = connect!(Client, settings, client_handle, server.address);
        let input = ready(&mut incoming).await;

        let mut config = server.connection.clone();
        let v1 = config.part_mut::<v1::Part, _>();
        *Lookup::<Option<InitialMaxData>, _>::get_mut(&mut v1.transport_parameters) =
            Some(InitialMaxData::new(VarInt::from_u32(1 << 20)));
        *Lookup::<Option<InitialMaxStreamDataBidiRemote>, _>::get_mut(
            &mut v1.transport_parameters,
        ) = Some(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
            1 << 20,
        )));
        *Lookup::<Option<InitialMaxStreamDataBidiLocal>, _>::get_mut(
            &mut v1.transport_parameters,
        ) = Some(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(
            1 << 20,
        )));
        *Lookup::<Option<InitialMaxStreamsBidi>, _>::get_mut(&mut v1.transport_parameters) =
            Some(InitialMaxStreamsBidi::new(StreamCount::new(1).unwrap()));

        let (server_conn, server_task) = spawn_connection!(
            input.start::<Server>(config).unwrap(),
            server_tls!(server.connection)
        );
        let client_layer = within("the client's layer", client_conn.established())
            .await
            .expect("the client's handshake completed");
        let client_exchange =
            tokio::task::spawn_local(async move { request_and_read_answer!(client_layer) });
        let server_layer = within("the server's layer", server_conn.established())
            .await
            .expect("the server's handshake completed");
        let request = read_request_and_answer!(server_layer);
        assert_eq!(request, EARLY_REQUEST);
        let answer = within("the client's exchange", client_exchange)
            .await
            .unwrap();
        assert_eq!(answer, EARLY_ANSWER);

        client_conn.close(AppClose(7));
        within("the client's close", client_conn.closed()).await;
        within("the server's close", server_conn.closed()).await;
        within("the client's connection ends", client_task)
            .await
            .unwrap();
        within("the server's connection ends", server_task)
            .await
            .unwrap();

        drop(incoming);
        server.endpoint.close();
        client.close();
        let (service, driver) = server.drivers;
        within("the server's drivers end", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[test]
fn incoming_connection_does_not_clone_endpoint_retry_policy() {
    use nitori_hetero::sum::inject;
    use sakuya_endpoint_v1::address_token::{NewTokenAddress, NewTokenIssuer as _};

    run(async {
        let clones = Arc::new(AtomicUsize::new(0));
        let token_clones = Arc::new(AtomicUsize::new(0));
        let validations = Arc::new(AtomicUsize::new(0));
        let tokens = TrackedTokens {
            inner: aead_tokens(),
            clones: Arc::clone(&token_clones),
            validations: Arc::clone(&validations),
        };
        let issuer = tokens.new_token_issuer();
        let config = HostPlan::new(
            server_config().connection,
            tokens,
            TrackedRetryPolicy {
                inner: LoadStatelessRetryPolicy::new(
                    CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
                ),
                clones: Arc::clone(&clones),
            },
        );

        let Listening {
            endpoint,
            connection: _,
            attempts: mut incoming,
            service,
        } = listen(endpoint_config(), config);
        let service = tokio::task::spawn_local(service);
        let socket = bind();
        let address = socket.local_address();
        let (_handle, driver) = endpoint
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);

        // Setup transfers the policy and tokens without cloning either.
        assert_eq!(clones.load(Ordering::Relaxed), 0);
        assert_eq!(token_clones.load(Ordering::Relaxed), 0);

        let peer = bind();
        let address_to_validate: PeerOf<Udp> = inject(peer.local_address());
        let token = issuer
            .issue(
                &address_to_validate,
                sakuya_wire_v1::header::VERSION,
                UtcDateTime::now(),
            )
            .unwrap();
        let link = within("a link to the server", peer.connect(address))
            .await
            .unwrap();
        send_on(
            &link,
            initial_with_token(&[0x0a; 8], &[0x5c; 4], &token, 1200),
        )
        .await;
        let input1 = registered(&mut incoming)
            .await
            .initial_arrived()
            .await
            .unwrap();
        assert_eq!(
            input1.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        assert_eq!(validations.load(Ordering::Relaxed), 1);

        send_on(&link, long_packet(true, &[0x0b; 8], &[0x5d; 4], 1200)).await;
        let input2 = registered(&mut incoming)
            .await
            .initial_arrived()
            .await
            .unwrap();

        // The same token arrives late on a different attempt. The same
        // component checks it and the earlier acceptance still counts.
        let dcid = [0x0c; 8];
        let scid = [0x5e; 4];
        send_on(&link, long_packet(false, &dcid, &scid, 120)).await;
        let early = registered(&mut incoming).await;
        assert!(early.facts().born_from_zero_rtt);
        assert_eq!(validations.load(Ordering::Relaxed), 1);
        send_on(&link, initial_with_token(&dcid, &scid, &token, 1200)).await;
        let late = within("the Initial after 0-RTT", early.initial_arrived())
            .await
            .unwrap();
        assert_eq!(late.facts().token, ReturnedToken::InvalidNewToken);
        assert_eq!(validations.load(Ordering::Relaxed), 2);
        assert_eq!(token_clones.load(Ordering::Relaxed), 0);
        assert_eq!(
            clones.load(Ordering::Relaxed),
            0,
            "an attempt must not clone the endpoint-level RetryPolicy"
        );
        drop((input1, input2, late, incoming));

        endpoint.close();
        within("the server's admission task ends", service)
            .await
            .unwrap();
        within("the server's binding driver ends", driver)
            .await
            .unwrap();
    });
}

#[test]
fn later_windows_can_wait_and_are_checked_against_the_quic_minimum() {
    use kasen_handshake::crypto_stream::CryptoLevel::{Handshake, OneRtt};
    use sakuya_connection::v1::crypto::CryptoWindowState::{Pending, Refused};

    let mut server = ServerConnectionConfig::<ServerChoices, Parts>::new_initial(
        5000,
        thresholds(),
        list![v1_config!(ServerChoices)],
    )
    .unwrap();
    let before = server.checked_crypto_receive();
    assert_eq!(server.initial_capacity(), 5000);
    assert_eq!(server.crypto_receive(), None);
    assert_eq!(before.window_state(Handshake), Pending);
    assert_eq!(before.window_state(OneRtt), Refused);
    let mut grant = ServerCryptoReceiveCapacities {
        initial: 5000,
        handshake: 4095,
    };
    assert!(server.set_crypto_receive(grant).is_err());
    assert_eq!(server.checked_crypto_receive(), before);
    grant.handshake += 1;
    server.set_crypto_receive(grant).unwrap();
    assert_eq!(server.crypto_receive(), Some(grant));

    let mut client = ClientConfig::<ClientChoices, Parts, _, _>::new_initial(
        4096,
        thresholds(),
        list![v1_config!(ClientChoices)],
        ClientTokens::new(),
        ContinueOnRetry,
    )
    .unwrap();
    assert_eq!(
        client.checked_crypto_receive().window_state(OneRtt),
        Pending
    );
    let mut grant = ClientCryptoReceiveCapacities {
        initial: 4096,
        handshake: 4096,
        one_rtt: 4095,
    };
    assert!(client.set_crypto_receive(grant).is_err());
    assert_eq!(client.crypto_receive(), None);
    grant.one_rtt += 1;
    client.set_crypto_receive(grant).unwrap();
    assert_eq!(client.crypto_receive(), Some(grant));
}
