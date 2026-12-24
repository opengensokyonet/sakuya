//! A handshake that starts from a connection learns first whether its first
//! message is still to come, and whether the windows hold what it reads.

use super::*;
use core::task::{Context, Waker};
use kasen_handshake::{engine::CryptoLevel, message::MessageLimit};
use sakuya_connection::{
    shared::SharedConnectionDriver,
    v1::{
        crypto::{HandshakeWindow, InitialWindow},
        handshake::{Started, transport::ServerEarlyLayer},
    },
};
use sakuya_connection_handshake::quic::{self, HandshakeRunError};
use sakuya_endpoint_v1::incoming::InitialRead;

/// A client and an attempt it made at `$server`; ends after both sides
/// completed the handshake that `$start` begins.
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
            let (transport, mut flow) = $start;
            let connection = Rc::new(RefCell::new(transport));
            let transport = SharedConnectionDriver::new(connection.clone());
            let server_conn = ConnectionHandle::new(connection);
            let handle = server_conn.clone();
            let server_task = tokio::task::spawn_local(async move {
                let (_, result) =
                    futures_util::future::join(transport, flow.run_shared(&handle)).await;
                result.unwrap();
            });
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

        let Started {
            mut driver,
            handshake,
        } = input.start(server.connection.clone()).unwrap();
        assert!(handshake.first_message_read_elsewhere());
        let starts = server.connection.handshake();
        // The windows are too small for this ClientHello, which does not matter
        // any more: raising them would not let the handshake go on.
        let limits = MessageLimits {
            client_hello: MessageLimit::new(32 * 1024).unwrap(),
            ..starts.limits()
        };
        let mut flow: quic::ServerHandshake<ServerComposition, _> =
            quic::ServerHandshake::new(handshake, starts.start(), limits);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..2 {
            assert!(matches!(
                flow.poll(&mut driver, &mut cx),
                Poll::Ready(Err(HandshakeRunError::FirstMessageReadElsewhere))
            ));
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
        let starts = server.connection.handshake();
        (
            started.driver,
            quic::ServerHandshake::new(started.handshake, starts.start(), starts.limits()),
        )
    });
}

#[test]
fn a_server_raises_the_window_its_first_message_does_not_fit_and_goes_on() {
    complete_with!(|input, server| {
        let mut started = input.start::<Server>(server.connection.clone()).unwrap();
        let starts = server.connection.handshake();
        let limits = MessageLimits {
            client_hello: MessageLimit::new(32 * 1024).unwrap(),
            ..starts.limits()
        };
        let mut flow = quic::ServerHandshake::new(started.handshake, starts.start(), limits);
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Err(HandshakeRunError::Capacity { source })) =
            flow.poll(&mut started.driver, &mut cx)
        else {
            panic!("the Initial window is too small for the ClientHello limit");
        };
        assert_eq!(source.level, CryptoLevel::Initial);
        assert_eq!(source.capacity, 16 * 1024 + 4);
        assert_eq!(source.minimum, 32 * 1024 + 4);
        flow.set_windows(
            InitialWindow::check(source.minimum, source.minimum).unwrap(),
            HandshakeWindow::check(4096, 0).unwrap(),
            ServerEarlyLayer::Enable,
        )
        .unwrap();
        (started.driver, flow)
    });
}
