//! What a connection runs its handshake with comes from the application, not
//! from the types or the configuration the endpoint makes the connection with.

use super::*;

/// A configuration that knows only the server `name` and presents its
/// certificate, which has the key made from `seed`.
fn configuration_for(name: &str, seed: u8) -> ServerConfiguration {
    let mut targets = SniTargets::new();
    targets.insert(name, "web", vec![h3()]);
    let leaf = sakuya_test_support::pki::leaf(seed, 1, name);
    ServerHandshakeConfiguration {
        backend: AwsLcBackend,
        choice: PreferenceTable::new(
            vec![CipherSuite::TLS_AES_128_GCM_SHA256],
            vec![NamedGroup::X25519],
            GroupPreference::KeyShareFirst,
        ),
        tickets: ServerStarts::new(false).tickets,
        layers: PassThroughLayers,
        targets,
        identity: CertifiedKey::new(vec![Bytes::from(leaf)], pki::key(seed)).unwrap(),
        peer: NoCertificateRequest,
        clock: SystemClock,
        key_log: (),
        ticket_issue_failures: (),
        protocol_configuration: (),
        settings: ServerHandshakeSettings::default(),
    }
}

#[test]
fn connections_of_one_role_and_configuration_present_the_certificates_the_host_chose() {
    run(async {
        let mut server = server_on(server_config());
        let config = server.connection.config;
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&Arc::default());
        let (binding, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);

        let mut connections = Vec::new();
        for name in ["example.com", "example.org"] {
            let target = ServerTarget::from_host_name(name).unwrap();
            let link = within("take a link", binding.connect_link(server.address))
                .await
                .unwrap();
            // The client accepts only a certificate of the name it asked for.
            let configuration = settings.handshake().start(&target);
            let outgoing = link.configure::<Client>(settings.clone(), target);
            let (client_conn, client_task) =
                spawn_connection!(outgoing.start().unwrap(), configuration);

            let input = ready(&mut server.attempts).await;
            let read = within("read the ClientHello", read_client_hello!(input))
                .await
                .unwrap();
            let asked = read
                .first_client_hello()
                .unwrap()
                .client_hello()
                .server_name()
                .map(|name| name.host_name().clone());
            let configuration = match asked.as_deref() {
                Some(b"example.com") => configuration_for("example.com", 2),
                Some(b"example.org") => configuration_for("example.org", 3),
                other => panic!("the client asked for {other:?}"),
            };
            let (server_conn, server_task) =
                spawn_connection!(read.start(config.clone()).unwrap(), configuration);
            connections.push((client_conn, client_task, server_conn, server_task));
        }

        for (client_conn, client_task, server_conn, server_task) in connections {
            within("a pair of connections", async {
                client_conn.handshake_completed().await.unwrap();
                server_conn.handshake_completed().await.unwrap();
                client_conn.close(AppClose(1));
                client_task.await.unwrap();
                server_task.await.unwrap();
            })
            .await;
        }
        drop(server.attempts);
        server.endpoint.close();
        client.close();
        within("the endpoints stop", async {
            server.drivers.0.await.unwrap();
            server.drivers.1.await.unwrap();
            let _ = driver.await.unwrap();
        })
        .await;
    });
}
