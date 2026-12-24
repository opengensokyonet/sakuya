//! Scenario 5: Incompatible Version Negotiation reconnect & RFC 9368 §4 / §8
//! downgrade checks:
//! - Client sending V1 Initial to an `OnlyV2` server (`VersionRecognizer = V2`)
//!   receives Version Negotiation listing `[V2, reserved]` and closes with
//!   `CloseReason::VersionNegotiation { versions }`.
//! - Reconnect using `Outgoing::with_version_negotiation_args` and
//!   `CompatibleV1V2ClientArgs::reacting_to_version_negotiation`:
//!   - (a) succeeds to the `OnlyV2` server;
//!   - (b) fails with `VERSION_NEGOTIATION_ERROR` (`0x11`) when a server advertises
//!     `fully_deployed = [V2, V1]` in `version_information` yet negotiates `V1`;
//!   - (c) succeeds against a pure RFC 9000 `v1::Part` server (RFC 9368 §8 exemption).

use super::*;

#[test]
fn incompatible_vn_reconnect_succeeds_detects_downgrade_and_allows_rfc9368_section8() {
    run(async {
        let c_log = ObservedEventsLog::new_handle();
        // Setup Server A: OnlyV2 (VersionRecognizer = V2).
        let mut s_v2_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(base_v1_config!(None), OnlyV2ServerArgs,)
                    .with_route_versions([V2_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        s_v2_cfg.routing.offered_versions = vec![V2_VERSION];
        let server_v2 =
            spawn_server::<UdpV2, ServerOnlyV2>(s_v2_cfg, BindingDeclarations::default());
        let mut incoming_v2 = server_v2.attempts;

        let c_cfg = Configured::new(
            ClientStarts::new(),
            ClientConfig::new(
                client_conn_capacities(),
                thresholds(),
                list![VersionNegotiationClientConfig::new(
                    base_v1_config!(Some(Arc::clone(&c_log))),
                    CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1])
                        .unwrap(),
                )],
                WatchedAddressTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let (client, client_handle, client_config, client_driver) =
            spawn_client::<UdpV1V2, ClientCompat>(c_cfg);
        let target = ServerTarget::from_host_name("example.com").unwrap();

        // 1) Client sends V1 Initial to OnlyV2 server -> VN response -> CloseReason::VersionNegotiation.
        let out1 = within("connect 1", client_handle.connect_link(server_v2.address))
            .await
            .unwrap()
            .configure::<ClientCompat>(client_config.clone(), target.clone());
        let (c1_conn, c1_task) =
            drive_connection!(out1.start().unwrap(), client_tls!(client_config));

        let CloseReason::VersionNegotiation { versions } =
            within("client closes on VN", c1_conn.closed()).await
        else {
            panic!("expected CloseReason::VersionNegotiation");
        };
        assert!(
            versions.contains(&V2_VERSION),
            "VN must offer V2: {versions:?}"
        );
        within("c1 task", c1_task).await.unwrap();
        // A connection that ends on Version Negotiation has reported its
        // versions.
        assert_eq!(
            client_versions(&c_log.lock().unwrap().versions),
            [(vec![V2_VERSION, V1_VERSION], V1_VERSION)]
        );

        let selected = select_vn_version(&[V1OrV2::V2, V1OrV2::V1], &versions)
            .expect("client selects V2 from VN versions");
        assert_eq!(selected, V1OrV2::V2);

        // 2a) Second `connect` via `Outgoing::with_version_negotiation_args` -> succeeds to OnlyV2.
        let preference = vec![V2_VERSION, V1_VERSION];
        let out2 = within("connect 2a", client_handle.connect_link(server_v2.address))
            .await
            .unwrap()
            .configure::<ClientCompat>(client_config.clone(), target.clone())
            .with_version_negotiation_args(
                CompatibleV1V2ClientArgs::new(selected, vec![V1OrV2::V2, V1OrV2::V1])
                    .unwrap()
                    .reacting_to_version_negotiation(preference.clone())
                    .unwrap(),
            );
        assert!(out2.version_negotiation_args().reacted_to_vn());
        assert_eq!(
            out2.version_negotiation_args().version_preference(),
            Some(preference.as_slice())
        );

        let (c2_conn, c2_task) =
            drive_connection!(out2.start().unwrap(), client_tls!(client_config));

        let input_v2 = within("incoming v2", incoming_v2.recv())
            .await
            .expect("server ended before incoming arrived");
        let input_v2 = within("the first Initial", input_v2.initial_arrived())
            .await
            .unwrap();
        assert_eq!(input_v2.facts().version, V2_VERSION);
        let (s2_conn, s2_task) = drive_connection!(
            input_v2
                .start::<ServerOnlyV2>(server_v2.connection.clone())
                .unwrap(),
            server_tls!(server_v2.connection)
        );

        exchange_bidi_streams!(&c2_conn, &s2_conn);

        c2_conn.close(AppClose(50));
        within("c2 closed", c2_conn.closed()).await;
        within("s2 closed", s2_conn.closed()).await;
        within("c2 task", c2_task).await.unwrap();
        within("s2 task", s2_task).await.unwrap();
        drop(incoming_v2);
        server_v2.endpoint.close();
        within("s_v2 service", server_v2.service).await.unwrap();
        within("s_v2 driver", server_v2.driver).await.unwrap();

        // 2b) Downgrade detection (RFC 9368 §4):
        //     Client reacting to VN with `original = V1, acceptable = [V2, V1]`
        //     connects to a server that advertises `fully_deployed = [V2, V1]` in
        //     `version_information`, but selects/negotiates only `V1`!
        let mut s_dg_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(
                    base_v1_config!(None),
                    CompatibleV1V2ServerArgs::with_fully_deployed(
                        vec![V1OrV2::V1],
                        vec![V2_VERSION, V1_VERSION],
                    )
                    .unwrap(),
                )
                .with_route_versions([V2_VERSION, V1_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        s_dg_cfg.routing.offered_versions = vec![V2_VERSION, V1_VERSION];
        s_dg_cfg.routing.fully_deployed_versions = Some(vec![V2_VERSION, V1_VERSION]);
        let server_dg =
            spawn_server::<UdpV1V2, ServerCompat>(s_dg_cfg, BindingDeclarations::default());
        let mut incoming_dg = server_dg.attempts;

        let out_dg = within(
            "connect 2b downgrade",
            client_handle.connect_link(server_dg.address),
        )
        .await
        .unwrap()
        .configure::<ClientCompat>(client_config.clone(), target.clone())
        .with_version_negotiation_args(
            CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1])
                .unwrap()
                .reacting_to_version_negotiation(preference.clone())
                .unwrap(),
        );
        let (c_dg_conn, c_dg_task) =
            drive_connection!(out_dg.start().unwrap(), client_tls!(client_config));

        let input_dg = within("incoming dg", incoming_dg.recv())
            .await
            .expect("server ended before incoming arrived");
        let input_dg = within("the first Initial", input_dg.initial_arrived())
            .await
            .unwrap();
        let (s_dg_conn, s_dg_task) = drive_connection!(
            input_dg
                .start::<ServerCompat>(server_dg.connection.clone())
                .unwrap(),
            server_tls!(server_dg.connection)
        );

        let dg_reason = within("client closes on downgrade", c_dg_conn.closed()).await;
        match dg_reason {
            CloseReason::Local(cause) => {
                let imm = cause.immediate_close().expect("transport immediate close");
                let ImmediateClose::Transport(t) = imm else {
                    panic!("expected transport close, got {imm:?}");
                };
                assert_eq!(t.code, VERSION_NEGOTIATION_ERROR);
            }
            other => panic!("expected Local close with VERSION_NEGOTIATION_ERROR, got {other:?}"),
        }
        within("server_dg sees close", s_dg_conn.closed()).await;
        within("c_dg task", c_dg_task).await.unwrap();
        within("s_dg task", s_dg_task).await.unwrap();
        drop(incoming_dg);
        server_dg.endpoint.close();
        within("s_dg service", server_dg.service).await.unwrap();
        within("s_dg driver", server_dg.driver).await.unwrap();

        // 2c) RFC 9368 §8 exemption:
        //     Client reacting to VN with `original = V1, acceptable = [V2, V1]`
        //     connects to a pure RFC 9000 `v1::Part` server (which omits `version_information`)
        //     -> handshake and stream exchange succeed!
        let s_v1_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![base_v1_config!(None)],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        let server_v1 =
            spawn_server::<UdpV1, ServerPureV1>(s_v1_cfg, BindingDeclarations::default());
        let mut incoming_v1 = server_v1.attempts;

        let out_v1 = within(
            "connect 2c pure v1",
            client_handle.connect_link(server_v1.address),
        )
        .await
        .unwrap()
        .configure::<ClientCompat>(client_config.clone(), target)
        .with_version_negotiation_args(
            CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1])
                .unwrap()
                .reacting_to_version_negotiation(preference.clone())
                .unwrap(),
        );
        let (c_v1_conn, c_v1_task) =
            drive_connection!(out_v1.start().unwrap(), client_tls!(client_config));

        let input_v1 = within("incoming v1", incoming_v1.recv())
            .await
            .expect("server ended before incoming arrived");
        let input_v1 = within("the first Initial", input_v1.initial_arrived())
            .await
            .unwrap();
        let (s_v1_conn, s_v1_task) = drive_connection!(
            input_v1
                .start::<ServerPureV1>(server_v1.connection.clone())
                .unwrap(),
            server_tls!(server_v1.connection)
        );

        exchange_bidi_streams!(&c_v1_conn, &s_v1_conn);

        c_v1_conn.close(AppClose(51));
        within("c_v1 closed", c_v1_conn.closed()).await;
        within("s_v1 closed", s_v1_conn.closed()).await;
        within("c_v1 task", c_v1_task).await.unwrap();
        within("s_v1 task", s_v1_task).await.unwrap();
        drop(incoming_v1);
        server_v1.endpoint.close();
        client.close();
        within("s_v1 service", server_v1.service).await.unwrap();
        within("s_v1 driver", server_v1.driver).await.unwrap();
        within("c driver", client_driver).await.unwrap();
    });
}

#[test]
fn a_server_that_rejects_the_offer_reports_the_version_in_use() {
    run(async {
        let s_log = ObservedEventsLog::new_handle();
        let c_log = ObservedEventsLog::new_handle();
        // The server reads v1 but negotiates v2 alone, which the client does
        // not offer.
        let mut s_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(
                    base_v1_config!(Some(Arc::clone(&s_log))),
                    CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2]).unwrap(),
                )
                .with_route_versions([V2_VERSION, V1_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        s_cfg.routing.offered_versions = vec![V2_VERSION, V1_VERSION];
        let server = spawn_server::<UdpV1V2, ServerCompat>(s_cfg, BindingDeclarations::default());
        let mut incoming = server.attempts;

        let c_cfg = Configured::new(
            ClientStarts::new(),
            ClientConfig::new(
                client_conn_capacities(),
                thresholds(),
                list![VersionNegotiationClientConfig::new(
                    base_v1_config!(Some(Arc::clone(&c_log))),
                    CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1]).unwrap(),
                )],
                WatchedAddressTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let (client, client_handle, client_config, client_driver) =
            spawn_client::<UdpV1V2, ClientCompat>(c_cfg);
        let outgoing = within("connect", client_handle.connect_link(server.address))
            .await
            .unwrap()
            .configure::<ClientCompat>(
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
        let (s_conn, s_task) = drive_connection!(
            input
                .start::<ServerCompat>(server.connection.clone())
                .unwrap(),
            server_tls!(server.connection)
        );

        let CloseReason::Local(cause) = within("server closes", s_conn.closed()).await else {
            panic!("expected a local close");
        };
        let Some(ImmediateClose::Transport(close)) = cause.immediate_close() else {
            panic!("expected a transport close, got {cause:?}");
        };
        assert_eq!(close.code, VERSION_NEGOTIATION_ERROR);
        within("client closed", c_conn.closed()).await;
        within("client task", c_task).await.unwrap();
        within("server task", s_task).await.unwrap();

        assert_eq!(
            client_versions(&c_log.lock().unwrap().versions),
            [(vec![V1_VERSION], V1_VERSION)]
        );
        assert_eq!(
            server_versions(&s_log.lock().unwrap().versions),
            [(vec![V1_VERSION], V1_VERSION)]
        );

        drop(incoming);
        server.endpoint.close();
        client.close();
        within("server service", server.service).await.unwrap();
        within("server driver", server.driver).await.unwrap();
        within("client driver", client_driver).await.unwrap();
    });
}
