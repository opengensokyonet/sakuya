//! Start both real UDP connections with only the Initial window. The
//! handshakes grant the later levels when installing their keys.

use kasen_handshake::{
    client as tls_client,
    crypto_stream::CryptoLevel::{self, Handshake, Initial, OneRtt},
    server as tls_server,
};
use sakuya_connection::{
    shared::SharedConnectionDriver,
    v1::{
        crypto::{
            CryptoCapacityError,
            CryptoWindowState::{Open, Pending, Refused},
            HandshakeWindow, OneRttWindow,
        },
        handshake::transport::ServerEarlyLayer,
    },
};
use sakuya_connection_handshake::connection_io::{HandshakeIo, SharedHandshakeIo};

use super::{
    handshake_function::{assert_short, mistake, spawn_beside_transport},
    *,
};

fn staged_client(
    starts: ClientStarts,
) -> Configured<ClientConfig<ClientChoices, Parts, ClientTokens, ContinueOnRetry>, ClientStarts> {
    let initial = InitialWindow::client_message_requirement(&MessageLimits::default());
    Configured::new(
        starts,
        ClientConfig::new_initial(
            initial,
            thresholds(),
            list![v1_config!(ClientChoices)],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap(),
    )
}

/// A client whose connection opens all the `windows` as it is made.
fn opened_client(
    starts: ClientStarts,
    windows: ClientCryptoReceiveCapacities,
) -> Configured<ClientConfig<ClientChoices, Parts, ClientTokens, ContinueOnRetry>, ClientStarts> {
    Configured::new(
        starts,
        ClientConfig::new(
            windows,
            thresholds(),
            list![v1_config!(ClientChoices)],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .expect("the configuration holds to QUIC's minimum"),
    )
}

#[test]
fn initial_only_connections_complete_the_handshake_and_receive_a_ticket() {
    complete_after(Short::Nothing);
}

#[test]
fn a_client_can_correct_both_later_grants_before_sending_its_hello() {
    complete_after(Short::ClientGrants);
}

#[test]
fn a_server_can_correct_its_initial_grant_before_reading_the_hello() {
    complete_after(Short::ServerInitial);
}

#[test]
fn a_client_can_raise_both_later_windows_its_connection_opened() {
    complete_after(Short::ClientOpenWindows);
}

#[test]
fn a_server_can_raise_the_handshake_window_its_connection_opened() {
    complete_after(Short::ServerOpenHandshake);
}

/// What is smaller at first than the handshake needs or is given, and
/// is then corrected on the same connection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Short {
    Nothing,
    /// The later windows the client's handshake is given, each in turn.
    ClientGrants,
    /// The later windows the client's connection opens as it is made.
    ClientOpenWindows,
    /// The server's Initial window.
    ServerInitial,
    /// The Handshake window the server's connection opens as it is made. The
    /// handshake is given more, as for one that asks for a certificate.
    ServerOpenHandshake,
}

/// QUIC's minimum, which is less than a handshake needs.
const MINIMUM: usize = 4096;

/// Complete a handshake that starts with `short`, and receive a ticket.
fn complete_after(short: Short) {
    run(async {
        let starts = ServerStarts::new(false);
        let server_need = InitialWindow::server_message_requirement(&MessageLimits::default());
        // The configuration holds to QUIC's minimum, not to the handshake's.
        let server_initial = if short == Short::ServerInitial {
            server_need - 1
        } else {
            server_need
        };
        let connection = Configured::new(
            starts,
            if short == Short::ServerOpenHandshake {
                ServerConnectionConfig::new(
                    ServerCryptoReceiveCapacities {
                        initial: server_initial,
                        handshake: MINIMUM,
                    },
                    thresholds(),
                    list![v1_config!(ServerChoices)],
                )
            } else {
                ServerConnectionConfig::new_initial(
                    server_initial,
                    thresholds(),
                    list![v1_config!(ServerChoices)],
                )
            }
            .unwrap(),
        );
        let server_windows = connection.checked_crypto_receive();
        assert_eq!(
            server_windows.window_state(Handshake),
            if short == Short::ServerOpenHandshake {
                Open { capacity: MINIMUM }
            } else {
                Pending
            }
        );
        assert_eq!(server_windows.window_state(OneRtt), Refused);
        let mut server = server_on(HostPlan::new(
            connection,
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
        ));

        let starts = ClientStarts::new(&Arc::default());
        let mut stored = starts.tickets.stored.subscribe();
        let settings = if short == Short::ClientOpenWindows {
            let initial = InitialWindow::client_message_requirement(&MessageLimits::default());
            opened_client(
                starts,
                ClientCryptoReceiveCapacities {
                    initial,
                    handshake: MINIMUM,
                    one_rtt: MINIMUM,
                },
            )
        } else {
            staged_client(starts)
        };
        let client_windows = settings.checked_crypto_receive();
        let later = if short == Short::ClientOpenWindows {
            Open { capacity: MINIMUM }
        } else {
            Pending
        };
        assert_eq!(client_windows.window_state(Handshake), later);
        assert_eq!(client_windows.window_state(OneRtt), later);
        let mut configuration = client_tls!(settings);
        let limits = configuration.settings.limits;
        let need = ClientCryptoReceiveCapacities {
            initial: settings.initial_capacity(),
            handshake: HandshakeWindow::client_message_requirement(&limits),
            one_rtt: OneRttWindow::client_message_requirement(&limits),
        };
        let client = client_endpoint(endpoint_config());
        let (binding, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let binding_task = tokio::task::spawn_local(driver);
        let outgoing = within("take the client link", binding.connect_link(server.address))
            .await
            .unwrap()
            .configure::<Client>(
                settings.config,
                ServerTarget::from_host_name("example.com").unwrap(),
            );
        let started = outgoing.start().unwrap();
        let connection = Rc::new(RefCell::new(started.driver));
        let handshake = HandshakeWindow::check(need.handshake, need.handshake).unwrap();
        let tickets = OneRttWindow::check(need.one_rtt, need.one_rtt).unwrap();
        let mut io = HandshakeIo::new(started.handshake);
        if short != Short::ClientOpenWindows {
            io.set_one_rtt_window(tickets);
            io.set_handshake_window(if short == Short::ClientGrants {
                HandshakeWindow::check(need.handshake - 1, 0).unwrap()
            } else {
                handshake
            });
        }
        let mut io = SharedHandshakeIo::new(io, ConnectionHandle::new(Rc::clone(&connection)));
        if matches!(short, Short::ClientGrants | Short::ClientOpenWindows) {
            let mut returned = mistake(tls_client::handshake(io, configuration));
            assert_short(
                returned.source,
                CryptoCapacityError {
                    level: Handshake,
                    capacity: match later {
                        Open { capacity } => capacity,
                        _ => need.handshake - 1,
                    },
                    minimum: need.handshake,
                },
            );
            let windows = returned.io.io_mut();
            windows.set_handshake_window(handshake);
            windows.set_one_rtt_window(OneRttWindow::check(need.one_rtt - 1, 0).unwrap());
            let mut returned = mistake(tls_client::handshake(returned.io, returned.config));
            assert_short(
                returned.source,
                CryptoCapacityError {
                    level: OneRtt,
                    capacity: need.one_rtt - 1,
                    minimum: need.one_rtt,
                },
            );
            returned.io.io_mut().set_one_rtt_window(tickets);
            (io, configuration) = (returned.io, returned.config);
        }
        let (client_conn, client_task) =
            spawn_beside_transport!(connection, tls_client::handshake(io, configuration));

        let started = ready(&mut server.attempts)
            .await
            .start::<Server>(server.connection.clone())
            .unwrap();
        let connection = Rc::new(RefCell::new(started.driver));
        let mut io = HandshakeIo::new(started.handshake);
        let handshake = if short == Short::ServerOpenHandshake {
            2 * MINIMUM
        } else {
            MINIMUM
        };
        io.set_handshake_window(HandshakeWindow::check(handshake, 0).unwrap());
        let mut io = SharedHandshakeIo::new(io, ConnectionHandle::new(Rc::clone(&connection)));
        let mut configuration = server_tls!(server.connection);
        if short == Short::ServerInitial {
            let returned = mistake(tls_server::handshake(io, configuration));
            assert_short(
                returned.source,
                CryptoCapacityError {
                    level: Initial,
                    capacity: server_need - 1,
                    minimum: server_need,
                },
            );
            (io, configuration) = (returned.io, returned.config);
            let initial = InitialWindow::check(server_need, server_need).unwrap();
            assert_eq!(io.ensure_initial_window(initial), Ok(true));
        }
        let (server_conn, server_task) =
            spawn_beside_transport!(connection, tls_server::handshake(io, configuration));

        within("client handshake", client_conn.handshake_completed())
            .await
            .unwrap();
        within("server handshake", server_conn.handshake_completed())
            .await
            .unwrap();
        within("read a 1-RTT ticket", stored.wait_for(|count| *count > 0))
            .await
            .unwrap();
        client_conn.close(AppClose(1));
        within("client transport and reader", client_task)
            .await
            .unwrap();
        within("server transport and reader", server_task)
            .await
            .unwrap();
        server.endpoint.close();
        client.close();
        within("server admission", server.drivers.0).await.unwrap();
        within("server binding", server.drivers.1).await.unwrap();
        within("client binding", binding_task).await.unwrap();
    });
}

#[test]
fn a_later_window_that_is_not_open_can_be_corrected() {
    first_flight(Handshake, ShortWindow::Grant);
    first_flight(OneRtt, ShortWindow::Grant);
}

#[test]
fn an_open_later_window_that_is_too_small_can_be_raised() {
    first_flight(Handshake, ShortWindow::Open);
    first_flight(OneRtt, ShortWindow::Open);
}

/// A window is only raised: a grant smaller than the open one is no error.
#[test]
fn an_open_later_window_is_kept_when_the_handshake_is_given_a_smaller_one() {
    first_flight(Handshake, ShortWindow::GrantBelowOpen);
    first_flight(OneRtt, ShortWindow::GrantBelowOpen);
}

/// Where the window is that holds QUIC's minimum but not what the handshake
/// reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ShortWindow {
    /// The connection opened it as it was made.
    Open,
    /// The handshake is given it for a level that is not open.
    Grant,
    /// The handshake is given it for a level the connection opened with enough.
    GrantBelowOpen,
}

/// Start a client with a window for `level` that is short as `short` says.
/// Unless the connection has enough, the handshake comes back until it is given
/// more.
/// Then it sends the first flight. The peer is a plain socket, so it shows
/// whatever the client sends.
fn first_flight(level: CryptoLevel, short: ShortWindow) {
    use futures_util::future::{Either, select};

    run(async move {
        let starts = ClientStarts::new(&Arc::default());
        let limits = MessageLimits::default();
        let need = ClientCryptoReceiveCapacities {
            initial: InitialWindow::client_message_requirement(&limits),
            handshake: HandshakeWindow::client_message_requirement(&limits),
            one_rtt: OneRttWindow::client_message_requirement(&limits),
        };
        let mut windows = need;
        let (window, minimum) = match level {
            Handshake => (&mut windows.handshake, need.handshake),
            OneRtt => (&mut windows.one_rtt, need.one_rtt),
            Initial => unreachable!("every connection opens Initial"),
        };
        *window = MINIMUM;
        let settings = match short {
            ShortWindow::Open => opened_client(starts, windows),
            ShortWindow::Grant => staged_client(starts),
            ShortWindow::GrantBelowOpen => opened_client(starts, need),
        };
        let target = ServerTarget::from_host_name("example.com").unwrap();
        let mut configuration = settings.handshake().start(&target);

        let peer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let client = client_endpoint(endpoint_config());
        let (binding, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let binding_task = tokio::task::spawn_local(driver);
        let started = within(
            "take the client link",
            binding.connect_link(peer.local_addr().unwrap()),
        )
        .await
        .unwrap()
        .configure::<Client>(settings.config, target)
        .start()
        .unwrap();

        let connection = Rc::new(RefCell::new(started.driver));
        let mut io = HandshakeIo::new(started.handshake);
        if short != ShortWindow::Open {
            io.set_handshake_window(HandshakeWindow::check(windows.handshake, 0).unwrap());
            io.set_one_rtt_window(OneRttWindow::check(windows.one_rtt, 0).unwrap());
        }
        let mut io = SharedHandshakeIo::new(io, ConnectionHandle::new(Rc::clone(&connection)));
        let mut transport = SharedConnectionDriver::new(connection);
        let mut packet = [0; 2048];
        if short != ShortWindow::GrantBelowOpen {
            let returned = mistake(tls_client::handshake(io, configuration));
            assert_short(
                returned.source,
                CryptoCapacityError {
                    level,
                    capacity: MINIMUM,
                    minimum,
                },
            );
            // Nothing was written, so there is nothing to send.
            let received = pin!(peer.recv_from(&mut packet));
            let sent = select(&mut transport, received);
            let quiet = tokio::time::timeout(Duration::from_millis(200), sent).await;
            assert!(quiet.is_err(), "the client sent something or stopped");
            (io, configuration) = (returned.io, returned.config);
            let windows = io.io_mut();
            windows.set_handshake_window(
                HandshakeWindow::check(need.handshake, need.handshake).unwrap(),
            );
            windows.set_one_rtt_window(OneRttWindow::check(need.one_rtt, need.one_rtt).unwrap());
        }
        let handshake = tls_client::handshake(io, configuration);
        {
            // The connection goes with the block, so that the endpoint can stop.
            let running = pin!(futures_util::future::join(transport, handshake));
            let received = pin!(peer.recv_from(&mut packet));
            let Either::Right((received, _)) =
                within("the first flight", select(running, received)).await
            else {
                panic!("the client stopped before it sent its first flight");
            };
            received.unwrap();
        }

        client.close();
        within("client binding", binding_task).await.unwrap();
    });
}

#[test]
fn defer_waits_for_establishment_unless_the_server_accepts_early_data() {
    use futures_util::{
        FutureExt as _,
        future::{Either, select},
    };

    run(async {
        let mut server = server_on(resuming_server_config(
            ServerStarts::new(true),
            aead_tokens(),
            16 << 20,
        ));
        let starts = ClientStarts::new(&Arc::default());
        let mut stored = starts.tickets.stored.subscribe();
        let settings = resuming_client_config(starts);
        let client = client_endpoint(endpoint_config());
        let (binding, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let binding_task = tokio::task::spawn_local(driver);

        for resume in [false, true] {
            let link = within("take the client link", binding.connect_link(server.address))
                .await
                .unwrap();
            let outgoing = link.configure::<Client>(
                settings.clone(),
                ServerTarget::from_host_name("example.com").unwrap(),
            );
            let shared = share(outgoing.start().unwrap(), client_tls!(settings), |driver| {
                Rc::new(RefCell::new(driver))
            });
            let client_conn = ConnectionHandle::new(shared.connection);

            // Pause the client after its first flight. It cannot return a
            // Finished while we inspect the server's early-layer decision.
            let incoming = pin!(ready(&mut server.attempts));
            let Either::Left((input, client_driver)) =
                within("first flight", select(incoming, shared.driver)).await
            else {
                panic!("the client stopped before its first flight arrived");
            };
            let started = input.start::<Server>(server.connection.clone()).unwrap();
            let connection = Rc::new(RefCell::new(started.driver));
            let mut io = HandshakeIo::new(started.handshake);
            io.set_server_early_layer(ServerEarlyLayer::Defer);
            let io = SharedHandshakeIo::new(io, ConnectionHandle::new(Rc::clone(&connection)));
            let (server_conn, server_task) = spawn_beside_transport!(
                connection,
                tls_server::handshake(io, server_tls!(server.connection))
            );
            let early = within("early decision before Finished", server_conn.early())
                .await
                .unwrap();
            assert_eq!(early.is_some(), resume);
            assert!(server_conn.handshake_completed().now_or_never().is_none());
            assert!(server_conn.established().now_or_never().is_none());

            let client_task = tokio::task::spawn_local(client_driver);
            let (requester, responder) = if resume {
                let requester = within("client early layer", client_conn.early())
                    .await
                    .unwrap()
                    .expect("the ticket allows early data");
                (requester, early.expect("the server accepted early data"))
            } else {
                let requester = within("client layer", client_conn.established())
                    .await
                    .unwrap();
                let responder = within("deferred layer", server_conn.established())
                    .await
                    .unwrap();
                (requester, responder)
            };
            let exchange =
                tokio::task::spawn_local(async move { request_and_read_answer!(requester) });
            assert_eq!(read_request_and_answer!(responder), EARLY_REQUEST);
            assert_eq!(within("answer", exchange).await.unwrap(), EARLY_ANSWER);

            let facts = within("client handshake", client_conn.handshake_completed())
                .await
                .unwrap();
            let peer = within("server handshake", server_conn.handshake_completed())
                .await
                .unwrap();
            assert_eq!(peer.resumed, resume);
            if resume {
                assert_eq!(facts.early_data, EarlyDataOutcome::Accepted);
            } else {
                assert_eq!(facts.early_data, EarlyDataOutcome::NotOffered);
                assert!(matches!(server_conn.early().now_or_never(), Some(Ok(None))));
                within("ticket for resumption", stored.wait_for(|count| *count > 0))
                    .await
                    .unwrap();
            }
            client_conn.close(AppClose(1));
            within("client transport and reader", client_task)
                .await
                .unwrap();
            within("server transport and reader", server_task)
                .await
                .unwrap();
        }

        server.endpoint.close();
        client.close();
        within("server admission", server.drivers.0).await.unwrap();
        within("server binding", server.drivers.1).await.unwrap();
        within("client binding", binding_task).await.unwrap();
    });
}
