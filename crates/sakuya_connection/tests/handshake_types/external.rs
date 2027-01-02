//! A host runs a handshake function of its own, made of kasen's public checks,
//! on the public access of a shared connection. It differs from kasen's in the
//! exporter: the application makes its own. The peer uses the regular server.

use std::{cell::RefCell, pin::pin, rc::Rc, sync::Arc, task::Poll};

use bytes::Bytes;
use kasen_handshake::{
    client::{
        ServerTarget,
        checks::{
            certificate::AuthenticatedServer,
            client_hello::{ClientHelloInput, client_hello},
            encrypted_extensions::{EarlyDataOutcome, ServerAuthentication},
            new_session_ticket::{TicketOrigin, check_post_handshake_message},
            server_hello::{AcceptedServerHello, ServerReply},
        },
        handshake::{
            ClientAlertError, ClientHandshakeCapability as _, ClientHandshakeConfiguration,
            ClientTransportExt as _, ServerIdentity, SharedClientAlertError, check_configuration,
        },
        ticket::ClientTicketStore as _,
    },
    clock::Clock as _,
    crypto_stream::{CryptoInputExt as _, CryptoLevel, CryptoOutputExt as _},
    handshake::HandshakeError,
    message::{
        HandshakeMessage, MessageLimits, ReceivedMessageType,
        codec::read_expected_handshake_message,
    },
    schedule::{ClientFinishedToSend, VerifiedServerFinished},
    verify::CertificateVerifier,
};
use nitori_call::LentAccess;
use nitori_crypto::HashAlgorithm;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_hetero::list;
use nitori_io::calls::{WriteAllError, WriteAllExt as _};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionComposition,
    connection_driver::ConnectionDriver,
    prelude::*,
    v1::{
        self,
        amplification::AddressValidation,
        application_handles::connection::{ClientHandshakeFacts, ConnectionHandle},
        close::LocalCloseCause,
        common_choices::ClientHandshakeTypes,
        crypto::{
            CryptoReceiveCapacities, CryptoWindowError, CryptoWindowState, HandshakeWindow,
            InitialWindow, OneRttWindow,
        },
        first_flight::FirstFlight,
        handshake::transport::{ClientTransport as _, Transport as _},
        handshake_done::ClientOnlyStart,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_handshake::connection_io::{
    ConnectionFamily, HandshakeConnectionError, HandshakeConnectionErrorOf, HandshakeIo,
    SharedHandshakeIo,
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_test_support::{
    common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms},
    connection_driver::{ServerChoices, ServerDriver},
    driving,
    tls::{KasenClientConfiguration, Verifier},
};

use crate::{
    common,
    fixtures::{
        CLIENT_CID, CLIENT_DCID, PATH, Routing, SERVER_CID, args, arrived, cid,
        client_configuration_with_tickets, client_tickets, first_local, link, poll_now, ready,
        server_capacities, server_configuration, tls_clock,
    },
};

include!("../common/choices.rs");

// The connection only knows these types. There is no value of this type: the
// application chooses how to run its handshake.
pub(crate) enum ApplicationHandshake {}

// The exporter of the application's own handshake, with nothing of kasen's
// key schedule. The token tells which value the connection handed out.
pub(crate) struct ApplicationExporter(Arc<()>);

impl ClientHandshakeTypes for ApplicationHandshake {
    type Exporter = ApplicationExporter;
    type AlertError = SharedClientAlertError<Verifier>;
}

choices!(
    HostChoices,
    v1::Client<ApplicationHandshake, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents
);
type Parts = sakuya_wire::parts::List![v1::Part];
struct HostClient;
sakuya_connection::composition!(impl for HostClient: HostChoices => sakuya_v1_test_client);

type Family = ConnectionFamily<HostClient>;
type ConnectionFailure = HandshakeConnectionErrorOf<HostClient>;
type Failure =
    HandshakeError<ClientAlertError<<Verifier as CertificateVerifier>::Error>, ConnectionFailure>;

fn alert(source: impl Into<ClientAlertError<<Verifier as CertificateVerifier>::Error>>) -> Failure {
    HandshakeError::Alert {
        source: source.into(),
    }
}

fn transport(source: ConnectionFailure) -> Failure {
    HandshakeError::Transport { source }
}

async fn read_message(
    io: &mut impl LentAccess<Family = Family>,
    limits: MessageLimits,
    hash: Option<HashAlgorithm>,
    expected: ReceivedMessageType,
) -> Result<HandshakeMessage, Failure> {
    read_expected_handshake_message(io, limits, hash, &[expected])
        .await
        .map_err(|error| match error.split_host_error() {
            Ok(source) => alert(ClientAlertError::Message { source }),
            Err(error) => transport(Family::convert_read_error(error)),
        })
}

async fn write_message(
    io: &mut impl LentAccess<Family = Family>,
    message: &[u8],
) -> Result<(), Failure> {
    io.write_all(message, ())
        .await
        .map_err(|error| match error {
            WriteAllError::WriteZero { source } => {
                alert(ClientAlertError::OutputStopped { source })
            }
            WriteAllError::Receiver { source, .. } => {
                transport(Family::convert_write_error(source))
            }
        })
}

fn move_to(io: &mut impl LentAccess<Family = Family>, level: CryptoLevel) -> Result<(), Failure> {
    io.move_output_to(level);
    io.move_input_to(level)
        .map_err(|error| transport(Family::convert_level_error(error)))
}

/// The host's handshake: one with a certificate and the client's first group,
/// which gives the connection `exporter`. It ends with the connection.
///
/// It opens the windows of the later levels itself, with what the connection
/// is given for them.
async fn application_handshake(
    mut io: impl LentAccess<Family = Family>,
    config: KasenClientConfiguration,
    handshake_window: HandshakeWindow,
    one_rtt_window: OneRttWindow,
    exporter: ApplicationExporter,
) -> Failure {
    let Err(error) = run(&mut io, config, handshake_window, one_rtt_window, exporter).await;
    // A host that meets other peers closes the connection with the alert.
    assert!(
        matches!(error, HandshakeError::Transport { .. }),
        "the regular server gives no reason for an alert"
    );
    error
}

async fn run(
    io: &mut impl LentAccess<Family = Family>,
    config: KasenClientConfiguration,
    handshake_window: HandshakeWindow,
    one_rtt_window: OneRttWindow,
    exporter: ApplicationExporter,
) -> Result<!, Failure> {
    let offer = check_configuration(io, &config)
        .expect("the host gave every window")
        .offer;
    let ClientHandshakeConfiguration {
        backend,
        tickets,
        verifier,
        clock,
        target,
        application_protocols,
        settings,
        ..
    } = config;
    let limits = settings.limits;
    let scope = io.resumption_scope();
    let ticket = core::iter::from_fn(|| tickets.take(&target, &scope))
        .find(|ticket| verifier.allow_resumption(&target, &ticket.identity));
    let input = ClientHelloInput {
        target,
        offer,
        transport_parameters: io.local(),
        application_protocols,
        ticket,
        early_data: settings.early_data,
    };
    let hello = client_hello(backend, input, &clock).map_err(alert)?;
    assert!(hello.early_data.is_none());
    write_message(io, &hello.encoded).await?;
    io.with(|view| {
        view.into_pin()
            .get_mut()
            .interact(|quic| quic.early_data(None))
    })
    .expect("the connection is open")
    .unwrap();

    let reply = read_message(io, limits, None, ReceivedMessageType::ServerHello).await?;
    let ServerReply::ServerHello(accepted) = hello.sent.check_reply(&reply).map_err(alert)? else {
        panic!("the ordinary peer shares the client's first group")
    };
    let AcceptedServerHello { keys, checked } = accepted;
    let minimum = limits.client_receive_window(CryptoLevel::Handshake);
    io.with(|view| {
        view.into_pin().get_mut().interact(|quic| {
            // The ServerHello has been read already. A locally checked grant
            // can still fall short of this connection's requirement.
            let small = HandshakeWindow::check(minimum - 1, 0).unwrap();
            assert!(matches!(
                quic.check_handshake_window(small),
                Err(CryptoWindowError::Insufficient { source })
                    if source.level() == CryptoLevel::Handshake && source.minimum() == minimum
            ));
            quic.check_handshake_window(handshake_window).unwrap();
            assert_eq!(
                quic.window_state(CryptoLevel::Handshake),
                CryptoWindowState::Pending
            );
            quic.enable_handshake(handshake_window, keys.aead, &keys.secrets)
                .unwrap();
            assert_eq!(
                quic.window_state(CryptoLevel::Handshake),
                CryptoWindowState::Open { capacity: minimum }
            );
            // The level is in use: it is raised, and never lowered.
            let raised = HandshakeWindow::check(minimum * 2, 0).unwrap();
            assert_eq!(quic.ensure_handshake_window(raised), Ok(true));
            assert_eq!(quic.ensure_handshake_window(handshake_window), Ok(false));
            assert_eq!(
                quic.window_state(CryptoLevel::Handshake),
                CryptoWindowState::Open {
                    capacity: minimum * 2
                }
            );
        })
    })
    .expect("the connection is open");
    move_to(io, CryptoLevel::Handshake)?;

    let suite = *checked.suite();
    let hash = suite.hash().algorithm();
    let message = read_message(
        io,
        limits,
        Some(hash),
        ReceivedMessageType::EncryptedExtensions,
    )
    .await?;
    let checked = checked
        .check_encrypted_extensions(&message)
        .map_err(alert)?;
    let target = checked.offered().target().clone();
    let extensions = checked.into_parts();
    let scope = io
        .peer(&extensions.peer_transport_parameters)
        .map_err(transport)?;
    let ServerAuthentication::Certificate(awaiting) = extensions.authentication else {
        panic!("the client offered no ticket")
    };
    let message = read_message(io, limits, Some(hash), ReceivedMessageType::Certificate).await?;
    let awaiting = awaiting
        .certificate(&verifier, &message)
        .await
        .map_err(alert)?;
    let message = read_message(
        io,
        limits,
        Some(hash),
        ReceivedMessageType::CertificateVerify,
    )
    .await?;
    let AuthenticatedServer {
        handshake,
        identity,
        ..
    } = awaiting.certificate_verify(&message).map_err(alert)?;
    let message = read_message(io, limits, Some(hash), ReceivedMessageType::Finished).await?;
    let VerifiedServerFinished {
        main,
        one_rtt: secrets,
    } = handshake
        .server_finished(&message)
        .map_err(|source| alert(ClientAlertError::Finished { source }))?;
    let origin = TicketOrigin {
        suite: suite.suite(),
        application_protocol: extensions.application_protocol.clone(),
        transport_parameters: extensions.peer_transport_parameters,
        identity: identity.clone(),
        authenticated_at: clock.now(),
    };
    let facts = ClientHandshakeFacts {
        identity: ServerIdentity::Verified(identity),
        application_protocol: extensions.application_protocol,
        early_data: extensions.early_data,
    };
    let ClientFinishedToSend {
        resumption,
        finished,
    } = main.client_finished();
    write_message(io, finished.encoded()).await?;
    let minimum = limits.client_receive_window(CryptoLevel::OneRtt);
    io.with(|view| {
        view.into_pin().get_mut().interact(|quic| {
            // Keep the one-use secrets and exporter until the corrected
            // budget has been checked against the same connection.
            let small = OneRttWindow::check(minimum - 1, 0).unwrap();
            assert!(matches!(
                quic.check_one_rtt_window(small),
                Err(CryptoWindowError::Insufficient { source })
                    if source.level() == CryptoLevel::OneRtt && source.minimum() == minimum
            ));
            quic.check_one_rtt_window(one_rtt_window).unwrap();
            assert_eq!(
                quic.window_state(CryptoLevel::OneRtt),
                CryptoWindowState::Pending
            );
            assert_eq!(quic.ensure_one_rtt_window(one_rtt_window), Ok(true));
            assert_eq!(
                quic.window_state(CryptoLevel::OneRtt),
                CryptoWindowState::Open { capacity: minimum }
            );
            let raised = OneRttWindow::check(minimum * 2, 0).unwrap();
            assert_eq!(quic.ensure_one_rtt_window(raised), Ok(true));
            // The window given on completion is smaller, and lowers nothing.
            quic.complete_client(one_rtt_window, secrets, exporter, facts)
                .unwrap();
            assert_eq!(quic.ensure_one_rtt_window(one_rtt_window), Ok(false));
            assert_eq!(
                quic.window_state(CryptoLevel::OneRtt),
                CryptoWindowState::Open {
                    capacity: minimum * 2
                }
            );
        })
    })
    .expect("the connection is open");

    move_to(io, CryptoLevel::OneRtt)?;
    io.with(|view| {
        view.into_pin().get_mut().interact(|quic| {
            assert_eq!(
                quic.ensure_handshake_window(handshake_window),
                Err(CryptoWindowError::Left {
                    level: CryptoLevel::Handshake
                })
            );
        })
    })
    .expect("the connection is open");
    loop {
        let message = read_message(
            io,
            limits,
            Some(hash),
            ReceivedMessageType::NewSessionTicket,
        )
        .await?;
        if let Some(ticket) = check_post_handshake_message(&message)? {
            let ticket = ticket.stored_ticket(&resumption, &origin, clock.now());
            tickets.store(&target, &scope, ticket);
        }
    }
}

#[test]
fn a_hosts_own_function_exchanges_authenticated_crypto_and_receives_a_ticket() {
    common::reset_links();
    common::reset_close_policy();
    common::events::reset();
    advance_to(ms(0));
    let clock = tls_clock();
    let tickets = client_tickets(&clock);
    let limits = MessageLimits::default();
    let initial = InitialWindow::client_message_requirement(&limits);
    let hs = HandshakeWindow::client_message_requirement(&limits);
    let post = OneRttWindow::client_message_requirement(&limits);
    let (client_link, server_link) = (link(), link());
    let (client_route, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let config = client_configuration_with_tickets(&clock, 1, tickets.clone()).0;
    let client_args = args::<HostChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        CryptoReceiveCapacities::client_initial_for(
            InitialWindow::check(initial, initial).unwrap(),
            hs,
            post,
        ),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &client_route,
        first_local(&CLIENT_CID, 0xc1),
    );
    let started = HostClient::connection(
        TestClock,
        list![client_args],
        PATH,
        TestLink(client_link.clone()),
    );
    let shared = Rc::new(RefCell::new(started.connection));
    let mut driver = ConnectionDriver::new(shared.clone()).unwrap();
    let handle = ConnectionHandle::new(shared).unwrap();
    let outer = Outer::new();
    let task = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert!(common::take_sent().is_empty());
    let mut io = HandshakeIo::new(started.handshake);
    let scope = io
        .with_handle(&handle)
        .interact(|quic| {
            assert_eq!(
                quic.window_state(CryptoLevel::Initial),
                CryptoWindowState::Open { capacity: initial }
            );
            assert_eq!(
                quic.window_state(CryptoLevel::Handshake),
                CryptoWindowState::Pending
            );
            assert_eq!(
                quic.window_state(CryptoLevel::OneRtt),
                CryptoWindowState::Pending
            );
            assert!(matches!(
                quic.ensure_one_rtt_window(OneRttWindow::check(post, post).unwrap()),
                Err(CryptoWindowError::NotEnabled { source })
                    if source.level() == CryptoLevel::Handshake
            ));
            quic.resumption_scope()
        })
        .unwrap();
    let handshake_window = HandshakeWindow::check(hs, hs).unwrap();
    let one_rtt_window = OneRttWindow::check(post, post).unwrap();
    io.set_handshake_window(handshake_window);
    io.set_one_rtt_window(one_rtt_window);
    let exporter = Arc::new(());
    let mut function = pin!(application_handshake(
        SharedHandshakeIo::new(io, handle.clone()),
        config,
        handshake_window,
        one_rtt_window,
        ApplicationExporter(Arc::clone(&exporter)),
    ));
    let mut wakes = task.wakes();
    assert!(task.poll(&mut function).is_pending());
    assert!(outer.poll(&mut driver).is_pending());
    let first = common::take_sent();
    assert!(!first.is_empty());
    let (server_route, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server_args = args::<ServerChoices, Parts>(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(
            first
                .into_iter()
                .map(|(_, bytes)| arrived(bytes, &server_link))
                .collect(),
        ),
        receiver,
        &server_route,
        first_local(&SERVER_CID, 0x5e),
    );
    let started = ServerDriver::connection(
        TestClock,
        list![server_args],
        PATH,
        TestLink(server_link.clone()),
    );
    let mut server = driving::share(started, server_configuration(&clock), |driver| {
        Rc::new(RefCell::new(driver))
    });
    let peer = ConnectionHandle::new(server.connection).unwrap();
    let server_task = Outer::new();
    let mut exchange = || {
        advance_to(common::now() + ms(1));
        assert!(outer.poll(&mut driver).is_pending());
        for (_, data) in common::take_sent() {
            server_route.deliver(data, &server_link);
        }
        assert!(server_task.poll(&mut server.driver).is_pending());
        for (_, data) in common::take_sent() {
            client_route.deliver(data, &client_link);
        }
        assert!(outer.poll(&mut driver).is_pending());
        for (_, data) in common::take_sent() {
            server_route.deliver(data, &server_link);
        }
    };

    // The function is polled again only once the CRYPTO input woke it.
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let mut received = false;
    for _ in 0..200 {
        exchange();
        if task.wakes() == wakes {
            continue;
        }
        wakes = task.wakes();
        assert!(task.poll(&mut function).is_pending());
        if tickets.take(&target, &scope).is_some() {
            received = true;
            break;
        }
    }
    assert!(received, "the client never received the server's ticket");
    let facts = ready(handle.handshake_completed()).unwrap();
    assert!(matches!(facts.identity, ServerIdentity::Verified(_)));
    assert_eq!(facts.early_data, EarlyDataOutcome::NotOffered);
    let held = ready(handle.exporter()).expect("the connection is open");
    assert!(Arc::ptr_eq(&held.0, &exporter));
    assert!(matches!(
        poll_now(peer.handshake_completed()),
        Poll::Ready(Ok(_))
    ));

    assert!(poll_now(handle.closed()).is_pending());
    let wakes = task.wakes();
    handle.close(common::AppClose(23));
    assert!(
        matches!(poll_now(handle.closed()), Poll::Ready(CloseReason::Local(reason))
        if matches!(&*reason, LocalCloseCause::Application(common::AppClose(23))))
    );
    // The driver tells the function's task when it next runs.
    assert!(outer.poll(&mut driver).is_pending());
    assert!(task.wakes() > wakes);
    assert!(matches!(
        task.poll(&mut function),
        Poll::Ready(HandshakeError::Transport {
            source: HandshakeConnectionError::Closed { .. }
        })
    ));
}
