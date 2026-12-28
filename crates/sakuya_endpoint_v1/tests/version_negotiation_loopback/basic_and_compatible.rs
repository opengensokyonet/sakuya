//! Scenarios 1 & 2:
//! - A v2-only (`OnlyV2`) server with a client limited to v2, and `OnlyV1` <->
//!   `v1::Part`: UDP loopback handshakes + streams.
//! - Zero-RTT compatible `v1 -> v2` and `v2 -> v1` negotiation over UDP loopback,
//!   including distinct `offered_versions`, `RoutingConfig::fully_deployed_versions`,
//!   and `BindingDeclarations::fully_deployed_versions`.

use super::*;

// The packet task can acknowledge the client's Initial before the host
// gets to process its parameters. RFC 9369 §4.1 allows these responses in
// the original version. Every CRYPTO frame must use the negotiated version.
fn check_first_flight(log: &ObservedEventsLog, original: Version, chosen: Version) {
    use super::support::Content;

    let replies = &log.received_long_packets;
    let first = replies.first().expect("server replied");
    let first_chosen = replies
        .iter()
        .position(|p| p.version == chosen)
        .expect("server selected the negotiated version");
    for packet in &replies[..first_chosen] {
        assert_eq!(packet.version, original, "{replies:?}");
        assert_eq!(packet.level, EncryptionLevel::Initial, "{replies:?}");
        assert_eq!(packet.content, Content::AckOnly, "{replies:?}");
    }
    assert!(
        replies[first_chosen..]
            .iter()
            .all(|packet| packet.version == chosen),
        "server switched back after negotiating {chosen:?}: {replies:?}"
    );
    let hello = replies[first_chosen..]
        .iter()
        .find(|packet| packet.content == Content::Crypto)
        .expect("server sent CRYPTO at Initial");
    assert_eq!(
        hello.sent_before_receipt, first.sent_before_receipt,
        "the server's first CRYPTO required another flight: {replies:?}"
    );
}

#[test]
fn only_v2_server_and_client_handshake_and_exchange_streams_over_udp() {
    only_v2_handshake_with_binding_deployment(vec![V1_VERSION, V2_VERSION, V1_VERSION]);
}

#[test]
fn only_v2_advertises_an_explicitly_empty_binding_deployment_without_prior_vn() {
    only_v2_handshake_with_binding_deployment(vec![]);
}

fn only_v2_handshake_with_binding_deployment(deployed: Vec<Version>) {
    run(async {
        let s_log = ObservedEventsLog::new_handle();
        let c_log = ObservedEventsLog::new_handle();

        let mut s_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(
                    base_v1_config!(Some(Arc::clone(&s_log))),
                    OnlyV2ServerArgs,
                )
                .with_route_versions([V2_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        s_cfg.routing.offered_versions = vec![V2_VERSION];
        assert_eq!(s_cfg.routing.offered_versions, vec![V2_VERSION]);

        s_cfg.routing.fully_deployed_versions = Some(vec![V2_VERSION]);
        let server = spawn_server::<UdpV2, ServerOnlyV2>(
            s_cfg,
            BindingDeclarations {
                fully_deployed_versions: Some(deployed.clone()),
                ..Default::default()
            },
        );
        let mut incoming = server.attempts;

        let c_cfg = Configured::new(
            ClientStarts::new(),
            ClientConfig::new(
                client_conn_capacities(),
                thresholds(),
                list![VersionNegotiationClientConfig::new(
                    base_v1_config!(Some(Arc::clone(&c_log))),
                    v2_only_client_args(),
                )],
                WatchedAddressTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let (client, client_handle, client_config, client_driver) =
            spawn_client::<UdpV1V2, ClientCompat>(c_cfg);

        let outgoing = within(
            "client takes link",
            client_handle.connect_link(server.address),
        )
        .await
        .unwrap()
        .configure::<ClientCompat>(
            client_config.clone(),
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        let (client_conn, client_task) =
            drive_connection!(outgoing.start().unwrap(), client_tls!(client_config));

        let input = within("incoming", incoming.recv())
            .await
            .expect("server ended before incoming arrived");
        let input = within("the first Initial", input.initial_arrived())
            .await
            .unwrap();
        assert_eq!(input.facts().version, V2_VERSION);

        let (server_conn, server_task) = drive_connection!(
            input
                .start::<ServerOnlyV2>(server.connection.clone())
                .unwrap(),
            server_tls!(server.connection)
        );

        within("client handshake", client_conn.handshake_completed())
            .await
            .expect("client handshake");
        within("server handshake", server_conn.handshake_completed())
            .await
            .expect("server handshake");

        exchange_bidi_streams!(&client_conn, &server_conn);

        {
            let c = c_log.lock().unwrap();
            let s = s_log.lock().unwrap();
            assert!(
                c.sent_long_packets
                    .iter()
                    .all(|(_, ver)| *ver == V2_VERSION),
                "client sent non-v2 long packet: {:?}",
                c.sent_long_packets
            );
            assert!(
                s.sent_long_packets
                    .iter()
                    .all(|(_, ver)| *ver == V2_VERSION),
                "server sent non-v2 long packet: {:?}",
                s.sent_long_packets
            );
            let client_remote_vi = c.remote_vi.last().unwrap().as_ref().unwrap();
            assert_eq!(client_remote_vi.chosen_version(), V2_VERSION);
            assert_eq!(client_remote_vi.available_versions(), deployed.as_slice());
            assert_eq!(
                client_versions(&c.versions),
                [(vec![V2_VERSION], V2_VERSION)]
            );
            assert_eq!(
                server_versions(&s.versions),
                [(vec![V2_VERSION], V2_VERSION)]
            );
        }

        client_conn.close(AppClose(1));
        within("client closed", client_conn.closed()).await;
        within("server closed", server_conn.closed()).await;
        within("client task", client_task).await.unwrap();
        within("server task", server_task).await.unwrap();

        drop(incoming);
        server.endpoint.close();
        client.close();
        within("server service", server.service).await.unwrap();
        within("server driver", server.driver).await.unwrap();
        within("client driver", client_driver).await.unwrap();
    });
}

#[test]
fn compatible_v1_to_v2_upgrades_zero_rtt_and_reflects_binding_fully_deployed_versions() {
    check_compatible_deployment(Some(vec![V1_VERSION]), BindingDeclarations::default());
}

#[test]
fn a_binding_offering_both_versions_still_advertises_only_v1_by_default() {
    check_compatible_deployment(
        None,
        BindingDeclarations {
            offered_versions: Some(vec![V2_VERSION, V1_VERSION]),
            ..Default::default()
        },
    );
}

fn check_compatible_deployment(deployed: Option<Vec<Version>>, second: BindingDeclarations) {
    run(async {
        let s_log = ObservedEventsLog::new_handle();
        let extra_deployed = Version::new(0x0000_0002);
        let server_deployed = vec![V1_VERSION];
        let binding_override_deployed = vec![V2_VERSION, V1_VERSION, extra_deployed];

        let mut s_cfg: ServerPlan<ServerSettings<UdpV1V2, ServerCompat>> = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(
                    base_v1_config!(Some(Arc::clone(&s_log))),
                    CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
                )
                .with_route_versions([V2_VERSION, V1_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        if deployed.is_some() {
            s_cfg.routing.offered_versions = vec![V2_VERSION, V1_VERSION];
        }
        s_cfg.routing.fully_deployed_versions = deployed;

        let host::Listening {
            endpoint: server,
            attempts: mut incoming,
            service,
        } = host::listen(
            endpoint_config::<UdpV1V2>(),
            s_cfg.routing,
            s_cfg.tokens,
            s_cfg.policy,
        );
        let server_service = tokio::task::spawn_local(service);

        // Binding 1: declares custom `fully_deployed_versions`.
        let sock1 = bind();
        let addr1 = sock1.local_address();
        let (_h1, drv1) = server
            .add_accepting_binding(
                sock1,
                BindingDeclarations {
                    accepts_clear_quic_bit: false,
                    transport_validated: false,
                    offered_versions: None,
                    fully_deployed_versions: Some(binding_override_deployed.clone()),
                },
            )
            .unwrap();
        let drv1 = tokio::task::spawn_local(drv1);

        // The second binding inherits the server deployment, regardless of offer.
        let sock2 = bind();
        let addr2 = sock2.local_address();
        let (_h2, drv2) = server.add_accepting_binding(sock2, second).unwrap();
        let drv2 = tokio::task::spawn_local(drv2);

        let c_cfg = Configured::new(
            ClientStarts::new(),
            ClientConfig::new(
                client_conn_capacities(),
                thresholds(),
                list![VersionNegotiationClientConfig::new(
                    base_v1_config!(None),
                    CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2])
                        .unwrap(),
                )],
                WatchedAddressTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let (client, client_handle, client_config, client_driver) =
            spawn_client::<UdpV1V2, ClientCompat>(c_cfg);

        // Connection 1 -> Binding 1 (override).
        let c1_log = ObservedEventsLog::new_handle();
        let mut out1 = within("connect to binding 1", client_handle.connect_link(addr1))
            .await
            .unwrap()
            .configure::<ClientCompat>(
                client_config.clone(),
                ServerTarget::from_host_name("example.com").unwrap(),
            );
        out1.config_mut()
            .part_mut::<VersionNegotiationPart<CompatibleV1V2>, _>()
            .connection
            .events = ObservedEventsConfig(Some(Arc::clone(&c1_log)));
        let (c1_conn, c1_task) =
            drive_connection!(out1.start().unwrap(), client_tls!(client_config));

        let input1 = within("incoming1", incoming.recv())
            .await
            .expect("server ended before incoming arrived");
        let input1 = within("the first Initial", input1.initial_arrived())
            .await
            .unwrap();
        assert_eq!(input1.facts().version, V1_VERSION);
        assert_eq!(
            input1.fully_deployed_versions(),
            binding_override_deployed.as_slice()
        );

        let (s1_conn, s1_task) = drive_connection!(
            input1
                .start::<ServerCompat>(s_cfg.connection.clone())
                .unwrap(),
            server_tls!(s_cfg.connection)
        );

        exchange_bidi_streams!(&c1_conn, &s1_conn);

        {
            let log = c1_log.lock().unwrap();
            assert_eq!(
                log.sent_long_packets
                    .iter()
                    .find(|(lvl, _)| *lvl == EncryptionLevel::Initial)
                    .map(|(_, v)| *v),
                Some(V1_VERSION),
                "first Initial must be V1"
            );
            check_first_flight(&log, V1_VERSION, V2_VERSION);
            assert!(
                log.sent_long_packets
                    .iter()
                    .any(|(lvl, v)| *lvl == EncryptionLevel::Handshake && *v == V2_VERSION),
                "client must send Handshake in V2: {:?}",
                log.sent_long_packets
            );
            let server_vi = log.remote_vi.last().unwrap().as_ref().unwrap();
            assert_eq!(server_vi.chosen_version(), V2_VERSION);
            assert_eq!(
                server_vi.available_versions(),
                binding_override_deployed.as_slice()
            );
            assert_eq!(
                client_versions(&log.versions),
                [
                    (vec![V1_VERSION, V2_VERSION], V1_VERSION),
                    (vec![V1_VERSION, V2_VERSION], V2_VERSION),
                ]
            );
            // Of the deployed versions, the server reports those it can read.
            assert_eq!(
                server_versions(&s_log.lock().unwrap().versions),
                [(vec![V2_VERSION, V1_VERSION], V2_VERSION)]
            );
        }

        // The second connection sees the inherited deployment.
        let c2_log = ObservedEventsLog::new_handle();
        let mut out2 = within("connect to binding 2", client_handle.connect_link(addr2))
            .await
            .unwrap()
            .configure::<ClientCompat>(
                client_config.clone(),
                ServerTarget::from_host_name("example.com").unwrap(),
            );
        out2.config_mut()
            .part_mut::<VersionNegotiationPart<CompatibleV1V2>, _>()
            .connection
            .events = ObservedEventsConfig(Some(Arc::clone(&c2_log)));
        let (c2_conn, c2_task) =
            drive_connection!(out2.start().unwrap(), client_tls!(client_config));

        let input2 = within("incoming2", incoming.recv())
            .await
            .expect("server ended before incoming arrived");
        let input2 = within("the first Initial", input2.initial_arrived())
            .await
            .unwrap();
        assert_eq!(input2.fully_deployed_versions(), server_deployed.as_slice());
        let (s2_conn, s2_task) = drive_connection!(
            input2
                .start::<ServerCompat>(s_cfg.connection.clone())
                .unwrap(),
            server_tls!(s_cfg.connection)
        );

        within("c2 handshake", c2_conn.handshake_completed())
            .await
            .unwrap();
        within("s2 handshake", s2_conn.handshake_completed())
            .await
            .unwrap();
        {
            let log = c2_log.lock().unwrap();
            let server_vi = log.remote_vi.last().unwrap().as_ref().unwrap();
            assert_eq!(server_vi.chosen_version(), V2_VERSION);
            assert_eq!(server_vi.available_versions(), server_deployed.as_slice());
            assert_eq!(
                client_versions(&log.versions),
                [
                    (vec![V1_VERSION, V2_VERSION], V1_VERSION),
                    (vec![V1_VERSION, V2_VERSION], V2_VERSION),
                ]
            );
            // The version in use is reported though it is not deployed.
            assert_eq!(
                server_versions(&s_log.lock().unwrap().versions[1..]),
                [(vec![V1_VERSION, V2_VERSION], V2_VERSION)]
            );
        }

        c1_conn.close(AppClose(10));
        c2_conn.close(AppClose(11));
        within("c1 closed", c1_conn.closed()).await;
        within("s1 closed", s1_conn.closed()).await;
        within("c2 closed", c2_conn.closed()).await;
        within("s2 closed", s2_conn.closed()).await;
        within("c1 task", c1_task).await.unwrap();
        within("s1 task", s1_task).await.unwrap();
        within("c2 task", c2_task).await.unwrap();
        within("s2 task", s2_task).await.unwrap();

        drop(incoming);
        server.close();
        client.close();
        within("server service", server_service).await.unwrap();
        within("drv1", drv1).await.unwrap();
        within("drv2", drv2).await.unwrap();
        within("client driver", client_driver).await.unwrap();
    });
}

#[test]
fn compatible_v2_to_v1_downgrades_zero_rtt_and_exchanges_streams() {
    use sakuya_endpoint_v1::part::{
        ConnectionFacts, CoreFacts, EndpointBasePart, EndpointMarker, EndpointPart,
        PartConnectionArgsOf, RootStart,
    };
    use smallvec::SmallVec;

    // The real version-negotiating root consumes its start values first.
    // Keep the original connection composition and inspect what remains.
    type Root = VersionNegotiationPart<CompatibleV1V2>;
    type Protocol = List![CompatibleV1V2Part];
    struct CheckStart;

    impl EndpointMarker for CheckStart {
        type Connection = CompatibleV1V2Part;
    }

    impl EndpointPart<ClientChoicesCompat, Protocol> for CheckStart {
        type Config = <Root as EndpointPart<ClientChoicesCompat, Protocol>>::Config;
    }
    impl EndpointBasePart<ClientChoicesCompat, Protocol> for CheckStart {
        fn connection_args(
            config: Self::Config,
            facts: &ConnectionFacts<ClientChoicesCompat, V1OrV2>,
            core: CoreFacts<ClientChoicesCompat, V1OrV2>,
        ) -> RootStart<ClientChoicesCompat, PartConnectionArgsOf<Self, ClientChoicesCompat, Protocol>>
        {
            let args = <Root as EndpointBasePart<ClientChoicesCompat, Protocol>>::connection_args(
                config, facts, core,
            );
            assert_eq!(facts.client_initial_version(), V2_VERSION);
            assert_eq!(facts.original_version(), None);
            assert_eq!(facts.fully_deployed_versions(), None);
            args
        }

        fn original_version(config: &Self::Config) -> Version {
            <Root as EndpointBasePart<ClientChoicesCompat, Protocol>>::original_version(config)
        }

        fn route_versions(config: &Self::Config) -> SmallVec<[Version; 2]> {
            <Root as EndpointBasePart<ClientChoicesCompat, Protocol>>::route_versions(config)
        }
    }

    type CheckedClient = ConnectingClient<
        ClientCompatComp,
        List![CheckStart],
        WatchedAddressTokens,
        ContinueOnRetry,
    >;

    run(async {
        let s_log = ObservedEventsLog::new_handle();
        let c_log = ObservedEventsLog::new_handle();

        let mut s_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(
                    base_v1_config!(Some(Arc::clone(&s_log))),
                    CompatibleV1V2ServerArgs::new(vec![V1OrV2::V1]).unwrap(),
                )
                .with_route_versions([V2_VERSION, V1_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        s_cfg.routing.offered_versions = vec![V2_VERSION, V1_VERSION];
        s_cfg.routing.fully_deployed_versions = Some(vec![V1_VERSION]);

        let server = spawn_server::<UdpV1V2, ServerCompat>(s_cfg, BindingDeclarations::default());
        let mut incoming = server.attempts;

        let c_cfg = Configured::new(
            ClientStarts::new(),
            ClientConfig::new(
                client_conn_capacities(),
                thresholds(),
                list![VersionNegotiationClientConfig::new(
                    base_v1_config!(Some(Arc::clone(&c_log))),
                    CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2, V1OrV2::V1])
                        .unwrap(),
                )],
                WatchedAddressTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let (client, client_handle, client_config, client_driver) =
            spawn_client::<UdpV1V2, CheckedClient>(c_cfg);

        let outgoing = within(
            "connect v2 -> v1",
            client_handle.connect_link(server.address),
        )
        .await
        .unwrap()
        .configure::<CheckedClient>(
            client_config.clone(),
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        let (c_conn, c_task) =
            drive_connection!(outgoing.start().unwrap(), client_tls!(client_config));

        let input = within("incoming", incoming.recv())
            .await
            .expect("server ended before incoming arrived");
        let input = within("the first Initial", input.initial_arrived())
            .await
            .unwrap();
        assert_eq!(input.facts().version, V2_VERSION);
        let (s_conn, s_task) = drive_connection!(
            input
                .start::<ServerCompat>(server.connection.clone())
                .unwrap(),
            server_tls!(server.connection)
        );

        exchange_bidi_streams!(&c_conn, &s_conn);

        {
            let log = c_log.lock().unwrap();
            assert_eq!(
                log.sent_long_packets
                    .iter()
                    .find(|(lvl, _)| *lvl == EncryptionLevel::Initial)
                    .map(|(_, v)| *v),
                Some(V2_VERSION),
                "client first Initial must be V2"
            );
            check_first_flight(&log, V2_VERSION, V1_VERSION);
            assert!(
                log.sent_long_packets
                    .iter()
                    .any(|(lvl, v)| *lvl == EncryptionLevel::Handshake && *v == V1_VERSION),
                "client must downgrade to V1 for Handshake: {:?}",
                log.sent_long_packets
            );
            let server_vi = log.remote_vi.last().unwrap().as_ref().unwrap();
            assert_eq!(server_vi.chosen_version(), V1_VERSION);
            assert_eq!(
                client_versions(&log.versions),
                [
                    (vec![V2_VERSION, V1_VERSION], V2_VERSION),
                    (vec![V2_VERSION, V1_VERSION], V1_VERSION),
                ]
            );
            assert_eq!(
                server_versions(&s_log.lock().unwrap().versions),
                // v2 is in use and not advertised.
                [(vec![V1_VERSION, V2_VERSION], V1_VERSION)]
            );
        }

        c_conn.close(AppClose(4));
        within("c closed", c_conn.closed()).await;
        within("s closed", s_conn.closed()).await;
        within("c task", c_task).await.unwrap();
        within("s task", s_task).await.unwrap();
        drop(incoming);
        server.endpoint.close();
        client.close();
        within("s service", server.service).await.unwrap();
        within("s driver", server.driver).await.unwrap();
        within("c driver", client_driver).await.unwrap();
    });
}

#[test]
fn a_queued_version_reply_keeps_the_offer_after_the_binding_driver_stops() {
    use core::{
        future::poll_fn,
        sync::atomic::AtomicBool,
        task::{Context, Poll, Waker},
    };
    use sakuya_wire::header::codec::{read_long_header, read_version_negotiation};
    use sakuya_wire_v1::{connection_id::ConnectionId, header::is_reserved_version};
    use std::task::Wake;
    use tokio::net::UdpSocket;

    struct Posted(AtomicBool);

    impl Wake for Posted {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    run(async {
        use sakuya_endpoint_v1::{
            quota::ServerQuotas,
            unmatched::{queue::queued, serving::serve_versions},
        };

        let limits = ServerQuotas::default();
        let queues = queued::<UdpV1V2>(limits.version_negotiation_queue_capacity);
        let routing = RoutingConfig {
            offered_versions: vec![V1_VERSION],
            ..Default::default()
        };
        let endpoint =
            Endpoint::new(endpoint_config::<UdpV1V2>(), routing, queues.receiver).unwrap();
        let versions = serve_versions(
            queues.versions,
            AwsLcBackend,
            limits.version_negotiation_send_set_capacity,
        );
        let mut replies = Box::pin(versions.replies.run());
        let binding = bind();
        let address = binding.local_address();
        let (_handle, driver) = endpoint
            .add_accepting_binding(
                binding,
                BindingDeclarations {
                    offered_versions: Some(vec![V2_VERSION, V1_VERSION]),
                    ..Default::default()
                },
            )
            .unwrap();

        // Arm the response queue. The only input is a datagram of an
        // unsupported version. Keep replies suspended until the driver drops.
        let posted = Arc::new(Posted(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&posted));
        assert!(
            replies
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(!posted.0.load(Ordering::Acquire));
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let mut packet = super::security_regressions::build_unencrypted_long_packet(
            V1,
            true,
            ConnectionId::new(&[0x71; 8]).unwrap(),
            ConnectionId::new(&[0x72; 8]).unwrap(),
            1200,
        );
        packet[1..5].copy_from_slice(&Version::new(0x1a2a_3a4a).to_be_bytes());
        assert_eq!(peer.send_to(&packet, address).await.unwrap(), packet.len());
        let mut driver = Box::pin(driver);
        within(
            "the binding posts the response",
            poll_fn(|cx| {
                assert!(driver.as_mut().poll(cx).is_pending());
                if posted.0.load(Ordering::Acquire) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        )
        .await;
        drop(driver);

        let replies = tokio::task::spawn_local(replies);
        let mut bytes = [0; 1500];
        let (len, source) = within("the queued reply", peer.recv_from(&mut bytes))
            .await
            .unwrap();
        assert_eq!(source, address);
        let mut input = &bytes[..len];
        let header = read_long_header(&mut input).unwrap();
        let reply = read_version_negotiation(&mut input, header).unwrap();
        let mut versions = reply.supported_versions();
        assert_eq!(versions.next(), Some(V2_VERSION));
        assert_eq!(versions.next(), Some(V1_VERSION));
        assert!(is_reserved_version(versions.next().unwrap()));
        assert_eq!(versions.next(), None);
        endpoint.close();
        let report = within("version replies stop", replies).await.unwrap();
        assert_eq!(report.sends.sent, 1);
        assert_eq!(report.sends.failed, 0);
        assert_eq!(report.queue_full, 0);
    });
}
