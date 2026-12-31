//! Explicit per-connection `use_zero_length_local_cid()` occupancy on one local end.

use sakuya_endpoint_v1::zero_length::ZeroLengthLocalCidInUseError;

use super::*;

#[test]
fn second_connection_on_same_local_end_is_rejected_until_first_releases() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;

        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        // First outgoing connection occupies zero-length local CIDs on the binding's local end.
        let mut first = within(
            "the client takes a link for the first connection",
            client_handle.connect_link(server.address),
        )
        .await
        .unwrap()
        .configure::<Client>(
            settings.clone(),
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        first.use_zero_length_local_cid().unwrap();
        let (first_conn, first_task) =
            spawn_connection!(first.start().unwrap(), client_tls!(settings));

        let input1 = ready(&mut incoming).await;
        let (server_conn1, server_task1) = spawn_connection!(
            input1.start::<Server>(server.connection.clone()).unwrap(),
            server_tls!(server.connection)
        );

        within(
            "the first client handshake completes with zero-length local CID",
            first_conn.handshake_completed(),
        )
        .await
        .expect("the first client handshake completed");
        within(
            "the first server handshake completes",
            server_conn1.handshake_completed(),
        )
        .await
        .expect("the first server handshake completed");

        // While the first connection holds the local end, a second connection on the same
        // local end is rejected with ZeroLengthLocalCidInUseError.
        let mut second = within(
            "the client takes a link for the second connection",
            client_handle.connect_link(server.address),
        )
        .await
        .unwrap()
        .configure::<Client>(
            settings.clone(),
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        assert!(matches!(
            second.use_zero_length_local_cid(),
            Err(ZeroLengthLocalCidInUseError)
        ));
        drop(second);

        // Close and release the first connection so its ZeroLengthRegistration is dropped.
        first_conn.close(AppClose(7));
        within("the first client closes", first_conn.closed()).await;
        within("the first server closes", server_conn1.closed()).await;
        within("the first client task ends", first_task)
            .await
            .unwrap();
        within("the first server task ends", server_task1)
            .await
            .unwrap();
        drop(first_conn);
        drop(server_conn1);

        // Once the first connection has released the local end, a new connection can acquire it.
        let mut third = within(
            "the client takes a link for the third connection",
            client_handle.connect_link(server.address),
        )
        .await
        .unwrap()
        .configure::<Client>(
            settings.clone(),
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        third.use_zero_length_local_cid().unwrap();
        let (third_conn, third_task) =
            spawn_connection!(third.start().unwrap(), client_tls!(settings));

        let input3 = ready(&mut incoming).await;
        let (server_conn3, server_task3) = spawn_connection!(
            input3.start::<Server>(server.connection.clone()).unwrap(),
            server_tls!(server.connection)
        );

        within(
            "the third client handshake completes with zero-length local CID",
            third_conn.handshake_completed(),
        )
        .await
        .expect("the third client handshake completed");
        within(
            "the third server handshake completes",
            server_conn3.handshake_completed(),
        )
        .await
        .expect("the third server handshake completed");

        third_conn.close(AppClose(8));
        within("the third client closes", third_conn.closed()).await;
        within("the third server closes", server_conn3.closed()).await;
        within("the third client task ends", third_task)
            .await
            .unwrap();
        within("the third server task ends", server_task3)
            .await
            .unwrap();

        drop(incoming);
        server.endpoint.close();
        client.close();
        let (server_service, server_driver) = server.drivers;
        within("the server admission task ends", server_service)
            .await
            .unwrap();
        within("the server binding driver ends", server_driver)
            .await
            .unwrap();
        within("the client binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[test]
fn a_finished_connection_frees_its_local_end_and_its_link_while_its_future_and_handles_stay() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;

        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let outgoing = || async {
            within(
                "the client takes a link",
                client_handle.connect_link(server.address),
            )
            .await
            .unwrap()
            .configure::<Client>(
                settings.clone(),
                ServerTarget::from_host_name("example.com").unwrap(),
            )
        };
        let mut first = outgoing().await;
        first.use_zero_length_local_cid().unwrap();
        let link = sakuya_link::Link::id(first.link()).clone();
        let started = share(first.start().unwrap(), client_tls!(settings), |driver| {
            Rc::new(RefCell::new(driver))
        });
        let connection = ConnectionHandle::new(started.connection).unwrap();
        // The task gives the finished future back: dropping it drops the
        // connection's tree in any case.
        #[expect(
            clippy::async_yields_async,
            reason = "the finished future is given back to be kept, not to be awaited"
        )]
        let task = tokio::task::spawn_local(async move {
            let mut driver = started.driver;
            (&mut driver).await;
            driver
        });

        let input = ready(&mut incoming).await;
        let (server_connection, server_task) = spawn_connection!(
            input.start::<Server>(server.connection.clone()).unwrap(),
            server_tls!(server.connection)
        );
        within("the client completes", connection.handshake_completed())
            .await
            .expect("the client handshake completed");
        within(
            "the server completes",
            server_connection.handshake_completed(),
        )
        .await
        .expect("the server handshake completed");
        assert!(client_handle.dispatched_link(&link).is_ok());

        connection.close(AppClose(7));
        let finished = within("the client task ends", task).await.unwrap();
        within("the server task ends", server_task).await.unwrap();

        // The binding's driver lets the unused link go once it runs.
        within("the client binding lets the link go", async {
            while client_handle.dispatched_link(&link).is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        outgoing()
            .await
            .use_zero_length_local_cid()
            .expect("the finished connection freed the local end");
        drop((finished, connection));

        drop(incoming);
        server.endpoint.close();
        client.close();
        let (server_service, server_driver) = server.drivers;
        within("the server admission task ends", server_service)
            .await
            .unwrap();
        within("the server binding driver ends", server_driver)
            .await
            .unwrap();
        within("the client binding driver ends", client_driver)
            .await
            .unwrap();
    });
}
