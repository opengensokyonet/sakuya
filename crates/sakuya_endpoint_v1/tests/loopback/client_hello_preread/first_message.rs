//! A handshake that starts from a connection learns first whether its first
//! message is still to come, and whether the windows hold what it reads.

use super::*;
use kasen_handshake::{
    crypto_stream::CryptoLevel,
    message::MessageLimit,
    server::{self, handshake::ServerHandshakeConfigurationError},
};
use sakuya_connection::v1::{
    crypto::{CryptoCapacityError, InitialWindow},
    handshake::Started,
};
use sakuya_connection_handshake::connection_io::{HandshakeIo, SharedHandshakeIo};
use sakuya_endpoint_v1::incoming::InitialRead;

use super::super::handshake_function::{assert_short, mistake, spawn_beside_transport};

/// Share the connection of `$started`: the connection, and the access to it
/// that a handshake function takes.
macro_rules! shared {
    ($started:expr) => {{
        let Started { driver, handshake } = $started;
        let connection = Rc::new(RefCell::new(driver));
        let handle = ConnectionHandle::new(Rc::clone(&connection));
        let io = SharedHandshakeIo::new(HandshakeIo::new(handshake), handle);
        (connection, io)
    }};
}

/// A client and an attempt it made at `$server`; ends after both sides
/// completed the handshake on the connection, the access to it and the
/// configuration that `$start` gives.
macro_rules! complete_with {
    (|$input:ident, $server:ident| $start:expr) => {
        run(async {
            let mut $server = server_on(server_config());
            let client = client_endpoint(endpoint_config());
            let settings = client_config(&Arc::default());
            let (binding, driver) = client
                .add_connect_only_binding(bind(), BindingDeclarations::default())
                .unwrap();
            let driver = tokio::task::spawn_local(driver);
            let (client_conn, client_task) = connect!(Client, settings, binding, $server.address);
            let $input = ready(&mut $server.attempts).await;
            let (connection, io, configuration) = $start;
            let (server_conn, server_task) =
                spawn_beside_transport!(connection, server::handshake(io, configuration));
            within("both handshakes complete", async {
                client_conn.handshake_completed().await.unwrap();
                server_conn.handshake_completed().await.unwrap();
                client_conn.close(AppClose(1));
                client_task.await.unwrap();
                server_task.await.unwrap();
            })
            .await;
            $server.endpoint.close();
            client.close();
            within("the endpoints stop", async {
                $server.drivers.0.await.unwrap();
                $server.drivers.1.await.unwrap();
                let _ = driver.await.unwrap();
            })
            .await;
        });
    };
}

#[test]
fn a_message_read_and_not_recorded_fails_the_handshake_at_once() {
    run(async {
        let mut server = server_on(server_config());
        let peer = bind();
        let link = within("peer link", peer.connect(server.address))
            .await
            .unwrap();
        let hello = minimal_client_hello();
        send_on(
            &link,
            sealed_initial_datagram(&[0x17; 8], &[0x42; 4], 0, 0, &hello),
        )
        .await;
        let receiving = ready(&mut server.attempts)
            .await
            .receive::<Server>(receive_settings());
        // One byte is enough: the handshake cannot read the message again.
        let InitialRead { input, output } = within(
            "the reader takes a byte",
            receiving.read_initial_with(|mut input, cx| {
                let mut byte = [0; 1];
                input.poll_read(cx, &mut &mut byte[..]).map(|_| byte[0])
            }),
        )
        .await
        .unwrap();
        assert_eq!(output, hello[0]);
        assert!(input.first_client_hello().is_none());

        let started = input.start(server.connection.clone()).unwrap();
        assert!(started.handshake.first_message_read_elsewhere());
        let (_connection, mut io) = shared!(started);
        let mut configuration = server_tls!(server.connection);
        for _ in 0..2 {
            let returned = mistake(server::handshake(io, configuration));
            assert_eq!(
                returned.source,
                ServerHandshakeConfigurationError::FirstMessageReadElsewhere
            );
            (io, configuration) = (returned.io, returned.config);
        }
        quiet("a datagram from the server", link.recv()).await;
        server.endpoint.close();
    });
}

#[test]
fn a_reader_that_took_nothing_leaves_the_message_to_the_handshake() {
    complete_with!(|input, server| {
        let InitialRead { input, output: () } = within(
            "the reader ends without reading",
            input
                .receive::<Server>(receive_settings())
                .read_initial_with(|_, _| Poll::Ready(())),
        )
        .await
        .unwrap();
        assert!(input.first_client_hello().is_none());
        let started = input.start(server.connection.clone()).unwrap();
        assert!(!started.handshake.first_message_read_elsewhere());
        let (connection, io) = shared!(started);
        (connection, io, server_tls!(server.connection))
    });
}

#[test]
fn a_server_raises_the_window_its_first_message_does_not_fit_and_goes_on() {
    complete_with!(|input, server| {
        let (connection, io) = shared!(input.start::<Server>(server.connection.clone()).unwrap());
        let mut configuration = server_tls!(server.connection);
        configuration.settings.limits.client_hello = MessageLimit::new(32 * 1024).unwrap();
        let returned = mistake(server::handshake(io, configuration));
        let needed = 32 * 1024 + 4;
        assert_short(
            returned.source,
            CryptoCapacityError {
                level: CryptoLevel::Initial,
                capacity: 16 * 1024 + 4,
                minimum: needed,
            },
        );
        let mut io = returned.io;
        let window = InitialWindow::check(needed, needed).unwrap();
        assert_eq!(io.ensure_initial_window(window), Ok(true));
        (connection, io, returned.config)
    });
}
