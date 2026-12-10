//! Explicit per-connection `use_zero_length_local_cid()` occupancy on one local end.

use sakuya_endpoint_v1::zero_length::ZeroLengthLocalCidInUseError;

use super::*;

#[test]
fn second_connection_on_same_local_end_is_rejected_until_first_releases() {
    run(async {
        let server = server();
        let mut incoming = server.endpoint.incoming();

        let labels = Arc::new(RecordedLabels::default());
        let (client, client_reflow) =
            Endpoint::<Udp, NoServer, Client>::new(endpoint_config((), client_config(&labels)))
                .unwrap();
        let client_reflow = tokio::task::spawn_local(client_reflow);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        // First outgoing connection occupies zero-length local CIDs on the binding's local end.
        let mut first = within(
            "the client takes a link for the first connection",
            client_handle.connect(
                server.address,
                ServerTarget::from_host_name("example.com").unwrap(),
            ),
        )
        .await
        .unwrap();
        first.use_zero_length_local_cid().unwrap();
        let first_driver = Rc::new(RefCell::new(first.start().unwrap()));
        let first_conn = ConnectionHandle::new(first_driver.clone());
        let first_task = tokio::task::spawn_local(SharedConnectionDriver::new(first_driver));

        let Some(Incoming::Terminable(half1)) =
            within("the server accepts the first connection", incoming.next()).await
        else {
            panic!("the server endpoint ends before the first connection arrives");
        };
        let server_driver1 = Rc::new(RefCell::new(half1.accept().unwrap()));
        let server_conn1 = ConnectionHandle::new(server_driver1.clone());
        let server_task1 = tokio::task::spawn_local(SharedConnectionDriver::new(server_driver1));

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
            client_handle.connect(
                server.address,
                ServerTarget::from_host_name("example.com").unwrap(),
            ),
        )
        .await
        .unwrap();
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
            client_handle.connect(
                server.address,
                ServerTarget::from_host_name("example.com").unwrap(),
            ),
        )
        .await
        .unwrap();
        third.use_zero_length_local_cid().unwrap();
        let third_driver = Rc::new(RefCell::new(third.start().unwrap()));
        let third_conn = ConnectionHandle::new(third_driver.clone());
        let third_task = tokio::task::spawn_local(SharedConnectionDriver::new(third_driver));

        let Some(Incoming::Terminable(half3)) =
            within("the server accepts the third connection", incoming.next()).await
        else {
            panic!("the server endpoint ends before the third connection arrives");
        };
        let server_driver3 = Rc::new(RefCell::new(half3.accept().unwrap()));
        let server_conn3 = ConnectionHandle::new(server_driver3.clone());
        let server_task3 = tokio::task::spawn_local(SharedConnectionDriver::new(server_driver3));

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
        let (server_reflow, server_driver) = server.drivers;
        within("the server reflow driver ends", server_reflow)
            .await
            .unwrap();
        within("the server binding driver ends", server_driver)
            .await
            .unwrap();
        within("the client binding driver ends", client_driver)
            .await
            .unwrap();
        within("the client reflow driver ends", client_reflow)
            .await
            .unwrap();
    });
}
