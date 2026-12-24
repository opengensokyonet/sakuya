//! Interoperability between `OnlyV1` version-negotiation part and pure `v1::Part`
//! over UDP loopback in both directions, and version negotiation that starts
//! with the tag admitted by the endpoint.
//!
//! The server with `OnlyV1`'s rules is the composition of `admitted_version`,
//! whose recognizer accepts v1 unless a test on the same thread turns that off.

#![cfg(target_os = "linux")]
#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

mod common;
use common::vn::*;

struct ServerPureV1Comp;
struct ClientPureV1Comp;
struct ClientOnlyV1Comp;

sakuya_connection::composition!(impl Send for ServerPureV1Comp: ServerChoicesV1 => sakuya_v1_test_server);
sakuya_connection::composition!(impl Send for ClientPureV1Comp: ClientChoicesV1 => sakuya_v1_test_client);
sakuya_connection::composition!(
    impl Send for ClientOnlyV1Comp: client ClientChoicesV1,
    [vn::Part<OnlyV1>]
);

type ServerPureV1 = AcceptingServer<ServerPureV1Comp, PartsPureV1, AeadAddressTokens<AwsLcBackend>>;
type ClientPureV1 =
    ConnectingClient<ClientPureV1Comp, PartsPureV1, WatchedAddressTokens, ContinueOnRetry>;
type ClientOnlyV1 =
    ConnectingClient<ClientOnlyV1Comp, PartsOnlyV1, WatchedAddressTokens, ContinueOnRetry>;

#[path = "version_negotiation_loopback/admitted_version.rs"]
mod admitted_version;

#[test]
fn only_v1_interoperates_with_pure_v1_part_over_udp_both_directions() {
    run(async {
        let s1_log = ObservedEventsLog::new_handle();
        let c1_log = ObservedEventsLog::new_handle();
        let s2_log = ObservedEventsLog::new_handle();
        let c2_log = ObservedEventsLog::new_handle();
        // Direction A: Pure v1::Part client -> server with OnlyV1's rules.
        let s_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![VersionNegotiationServerConfig::new(
                base_v1_config!(Some(Arc::clone(&s1_log))),
                OnlyV1ServerArgs,
            )],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        let server = spawn_server::<admitted_version::Udp, admitted_version::ServerRole>(
            s_cfg,
            BindingDeclarations::default(),
        );
        let mut incoming = server.attempts;

        let c_cfg = Configured::new(
            ClientStarts::new(),
            ClientConfig::new(
                client_conn_capacities(),
                thresholds(),
                list![base_v1_config!(Some(Arc::clone(&c1_log)))],
                WatchedAddressTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let (client, client_handle, client_config, client_driver) =
            spawn_client::<UdpV1, ClientPureV1>(c_cfg);

        let outgoing = within(
            "connect pure v1 -> OnlyV1",
            client_handle.connect_link(server.address),
        )
        .await
        .unwrap()
        .configure::<ClientPureV1>(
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
        assert_eq!(input.facts().version, V1_VERSION);
        let (s_conn, s_task) = drive_connection!(
            input
                .start::<admitted_version::ServerRole>(server.connection.clone())
                .unwrap(),
            server_tls!(server.connection)
        );

        exchange_bidi_streams!(&c_conn, &s_conn);

        c_conn.close(AppClose(2));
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
        assert_eq!(
            client_versions(&c1_log.lock().unwrap().versions),
            [(vec![V1_VERSION], V1_VERSION)]
        );
        assert_eq!(
            server_versions(&s1_log.lock().unwrap().versions),
            [(vec![V1_VERSION], V1_VERSION)]
        );

        // Direction B: OnlyV1 client -> Pure v1::Part server.
        let s2_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![base_v1_config!(Some(Arc::clone(&s2_log)))],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        let server2 = spawn_server::<UdpV1, ServerPureV1>(s2_cfg, BindingDeclarations::default());
        let mut incoming2 = server2.attempts;

        let c2_cfg = Configured::new(
            ClientStarts::new(),
            ClientConfig::new(
                client_conn_capacities(),
                thresholds(),
                list![VersionNegotiationClientConfig::new(
                    base_v1_config!(Some(Arc::clone(&c2_log))),
                    OnlyV1ClientArgs::new(),
                )],
                WatchedAddressTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let (client2, client2_handle, client2_config, client2_driver) =
            spawn_client::<UdpV1, ClientOnlyV1>(c2_cfg);

        let outgoing2 = within(
            "connect OnlyV1 -> pure v1",
            client2_handle.connect_link(server2.address),
        )
        .await
        .unwrap()
        .configure::<ClientOnlyV1>(
            client2_config.clone(),
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        let (c2_conn, c2_task) =
            drive_connection!(outgoing2.start().unwrap(), client_tls!(client2_config));

        let input2 = within("incoming2", incoming2.recv())
            .await
            .expect("server ended before incoming arrived");
        let input2 = within("the first Initial", input2.initial_arrived())
            .await
            .unwrap();
        assert_eq!(input2.facts().version, V1_VERSION);
        let (s2_conn, s2_task) = drive_connection!(
            input2
                .start::<ServerPureV1>(server2.connection.clone())
                .unwrap(),
            server_tls!(server2.connection)
        );

        exchange_bidi_streams!(&c2_conn, &s2_conn);

        c2_conn.close(AppClose(3));
        within("c2 closed", c2_conn.closed()).await;
        within("s2 closed", s2_conn.closed()).await;
        within("c2 task", c2_task).await.unwrap();
        within("s2 task", s2_task).await.unwrap();
        drop(incoming2);
        server2.endpoint.close();
        client2.close();
        within("s2 service", server2.service).await.unwrap();
        within("s2 driver", server2.driver).await.unwrap();
        within("c2 driver", client2_driver).await.unwrap();
        assert_eq!(
            client_versions(&c2_log.lock().unwrap().versions),
            [(vec![V1_VERSION], V1_VERSION)]
        );
        assert_eq!(
            server_versions(&s2_log.lock().unwrap().versions),
            [(vec![V1_VERSION], V1_VERSION)]
        );
    });
}
