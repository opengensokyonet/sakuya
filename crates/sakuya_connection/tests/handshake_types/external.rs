//! A host drives the public kasen steps against QUIC without using the
//! default client handshake adapter. The peer uses the regular server.

use std::{
    cell::RefCell,
    num::NonZeroUsize,
    pin::{Pin, pin},
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::{Buf, BufMut, Bytes};
use kasen_handshake::{
    client::{
        ServerTarget,
        engine::{
            ClientHandshakeSteps, ClientTransport, EarlyDataOutcome, ReadEncryptedExtensionsStep,
            ReadServerFinishedStep, ReadServerHelloStep, ReadTicketsStep, ServerHelloReadOutcome,
            ServerIdentity, WriteClientFinishedStep, WriteClientHelloStep,
        },
        ticket::ClientTicketStore as _,
    },
    engine::{CryptoInput, CryptoLevel, CryptoOutput, ResumptionScope},
    extension::OpaqueData,
    message::MessageLimits,
};
use nitori_call::{LentCall, ReceiverFamily};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_hetero::list;
use nitori_io::{Read, ReadSegment, Write, WriteSegment};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionComposition, ConnectionDriver},
    error::ConnectionErrorOf,
    prelude::*,
    shared::SharedConnectionDriver,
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
        handshake::{
            Handshake, HandshakeAccessError,
            transport::{ClientTransport as _, HandshakeOperationError, Transport as _},
        },
        handshake_done::ClientOnlyStart,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_test_support::{
    common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms},
    connection_driver::{ServerChoices, ServerDriver},
    driving,
};

use crate::{
    common,
    fixtures::{
        CLIENT_CID, CLIENT_DCID, ClientEngine, PATH, Routing, SERVER_CID, args, arrived, cid,
        client_engine_with_tickets, client_tickets, first_local, link, poll_now, ready,
        server_capacities, server_engine, tls_clock,
    },
};

include!("../common/choices.rs");

// The connection only knows these types. There is no value of this type and
// no ClientHandshakeSteps impl for it: the application chooses how and when
// to use its engine.
pub(crate) enum ApplicationHandshake {}

// The exporter of the application's own handshake, with nothing of kasen's
// key schedule. The token tells which value the connection handed out.
pub(crate) struct ApplicationExporter(Arc<()>);

impl ClientHandshakeTypes for ApplicationHandshake {
    type Exporter = ApplicationExporter;
    type AlertError = <ClientEngine as ClientHandshakeSteps>::AlertError;
}

choices!(
    HostChoices,
    v1::Client<ApplicationHandshake, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents
);
type Parts = sakuya_wire::parts::List![v1::Part];
struct HostClient;
sakuya_connection::composition!(impl for HostClient: client HostChoices, [v1::Part]);

type Error = HandshakeOperationError<ConnectionErrorOf<Parts>>;
type Handle = ConnectionHandle<Rc<RefCell<ConnectionDriver<HostClient>>>>;

// The TLS call only borrows these references during a poll. No driver
// borrow survives a transport operation. Access errors fail this test.
struct Host;
struct View<'v> {
    handshake: &'v mut Handshake<HostClient>,
    connection: &'v Handle,
}

impl ReceiverFamily for Host {
    type ReceiverView<'v> = View<'v>;
}

impl Read for Host {
    type Error = Error;
    type Metadata = ();

    fn poll_read<'v, B: BufMut + ?Sized>(
        view: Pin<&mut View<'v>>,
        cx: &mut Context<'_>,
        bytes: &mut B,
    ) -> Poll<Result<Option<ReadSegment<()>>, Error>>
    where
        Self: 'v,
    {
        let host = view.get_mut();
        host.handshake
            .interact_shared(host.connection, |quic| quic.poll_read(cx, bytes))
            .unwrap()
            .map(|n| {
                Ok(NonZeroUsize::new(n).map(|count| ReadSegment {
                    count,
                    metadata: (),
                }))
            })
    }
}

impl Write<()> for Host {
    type Error = Error;
    type Report = ();

    fn poll_write<'v, B: Buf + ?Sized>(
        view: Pin<&mut View<'v>>,
        _: &mut Context<'_>,
        bytes: &mut B,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, Error>>
    where
        Self: 'v,
    {
        let host = view.get_mut();
        let count = host
            .handshake
            .interact_shared(host.connection, |quic| quic.write(bytes))
            .unwrap()
            .map_err(|source| Error::Protocol { source })?;
        Poll::Ready(Ok(
            NonZeroUsize::new(count).map(|count| WriteSegment { count, report: () })
        ))
    }
}

impl CryptoInput for Host {
    type LevelError = Error;

    fn move_input_to<'v>(view: Pin<&mut View<'v>>, level: CryptoLevel) -> Result<(), Error>
    where
        Self: 'v,
    {
        let host = view.get_mut();
        host.handshake
            .interact_shared(host.connection, |quic| quic.move_input_to(level))
            .unwrap()
            .map_err(|source| Error::Protocol { source })
    }
}

impl CryptoOutput for Host {
    fn move_output_to<'v>(view: Pin<&mut View<'v>>, level: CryptoLevel)
    where
        Self: 'v,
    {
        let host = view.get_mut();
        host.handshake
            .interact_shared(host.connection, |quic| quic.move_output_to(level))
            .unwrap();
    }
}

impl ClientTransport for Host {
    type Error = Error;

    fn local<'v>(view: Pin<&mut View<'v>>) -> OpaqueData<Bytes>
    where
        Self: 'v,
    {
        let host = view.get_mut();
        host.handshake
            .interact_shared(host.connection, |quic| quic.client_parameters())
            .unwrap()
            .unwrap()
    }

    fn resumption_scope<'v>(view: Pin<&mut View<'v>>) -> ResumptionScope
    where
        Self: 'v,
    {
        let host = view.get_mut();
        host.handshake
            .interact_shared(host.connection, |quic| quic.resumption_scope())
            .unwrap()
    }

    fn peer<'v>(view: Pin<&mut View<'v>>, parameters: &[u8]) -> Result<ResumptionScope, Error>
    where
        Self: 'v,
    {
        let host = view.get_mut();
        host.handshake
            .interact_shared(host.connection, |quic| quic.server_parameters(parameters))
            .unwrap()
    }
}

#[test]
fn the_owner_exchanges_authenticated_crypto_and_receives_a_ticket() {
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
    let engine = client_engine_with_tickets(&clock, 1, tickets.clone());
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
    let mut handshake = started.handshake;
    let shared = Rc::new(RefCell::new(started.driver));
    let handle = ConnectionHandle::new(shared.clone());
    let mut driver = SharedConnectionDriver::new(shared);
    let outer = Outer::new();
    let engine_task = Outer::new();
    let mut cx = Context::from_waker(engine_task.waker());
    assert!(outer.poll(&mut driver).is_pending());
    assert!(common::take_sent().is_empty());
    let scope = handshake
        .interact_shared(&handle, |quic| {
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

    macro_rules! poll_step {
        ($call:ident) => {{
            let mut view = View {
                handshake: &mut handshake,
                connection: &handle,
            };
            $call
                .as_mut()
                .poll_return_with_views(Pin::new(&mut view), &mut cx)
        }};
    }
    let mut hello = pin!(LentCall::<Host, _>::new(WriteClientHelloStep::new(engine,)));
    let Poll::Ready(Ok((offer, sent))) = poll_step!(hello) else {
        panic!("the client must write its first message without waiting for a peer");
    };
    assert!(offer.is_none());
    handshake
        .interact_shared(&handle, |quic| quic.early_data(offer))
        .unwrap()
        .unwrap();
    let mut response = pin!(LentCall::<Host, _>::new(
        ReadServerHelloStep::<ClientEngine>::new(sent),
    ));
    assert!(poll_step!(response).is_pending());
    let wakes = engine_task.wakes();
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
    let mut server = driving::share(started, server_engine(&clock), |driver| {
        Rc::new(RefCell::new(driver))
    });
    let peer = ConnectionHandle::new(server.connection);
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

    // A pending engine step must receive a real wake from the CRYPTO input.
    macro_rules! finish_step {
        ($step:ident, $before:expr) => {{
            let mut before = $before;
            let mut left = 100;
            loop {
                assert!(left > 0, "the engine did not finish {}", stringify!($step));
                left -= 1;
                if engine_task.wakes() == before {
                    exchange();
                    continue;
                }
                before = engine_task.wakes();
                if let Poll::Ready(result) = poll_step!($step) {
                    break result.unwrap();
                }
            }
        }};
    }
    let ServerHelloReadOutcome::ServerHello(hello, state) = finish_step!(response, wakes) else {
        panic!("the ordinary peer shares the client's first group")
    };
    handshake
        .interact_shared(&handle, |quic| {
            // The engine has already read ServerHello. A locally checked
            // grant can still fall short of this connection's requirement.
            let small = HandshakeWindow::check(hs - 1, 0).unwrap();
            assert!(matches!(
                quic.check_handshake_window(small),
                Err(CryptoWindowError::Insufficient { source })
                    if source.level == CryptoLevel::Handshake && source.minimum == hs
            ));
            let grant = HandshakeWindow::check(hs, hs).unwrap();
            quic.check_handshake_window(grant).unwrap();
            assert_eq!(
                quic.window_state(CryptoLevel::Handshake),
                CryptoWindowState::Pending
            );
            quic.enable_handshake(grant, hello.aead, &hello.secrets)
                .unwrap();
            assert_eq!(
                quic.window_state(CryptoLevel::Handshake),
                CryptoWindowState::Open { capacity: hs }
            );
            // The level is in use: it is raised, and never lowered.
            let raised = HandshakeWindow::check(hs * 2, 0).unwrap();
            assert_eq!(quic.ensure_handshake_window(raised), Ok(true));
            assert_eq!(quic.ensure_handshake_window(grant), Ok(false));
            assert_eq!(
                quic.window_state(CryptoLevel::Handshake),
                CryptoWindowState::Open { capacity: hs * 2 }
            );
        })
        .unwrap();

    macro_rules! step {
        ($op:expr) => {{
            let mut call = pin!(LentCall::<Host, _>::new($op));
            let before = engine_task.wakes();
            match poll_step!(call) {
                Poll::Ready(result) => result.unwrap(),
                Poll::Pending => finish_step!(call, before),
            }
        }};
    }
    let (extensions, state) = step!(ReadEncryptedExtensionsStep::<ClientEngine>::new(state));
    let (finished, state) = step!(ReadServerFinishedStep::<ClientEngine>::new(state));
    let state = step!(WriteClientFinishedStep::<ClientEngine>::new(state));
    assert!(matches!(finished.identity, ServerIdentity::Verified(_)));
    let facts = ClientHandshakeFacts {
        identity: finished.identity,
        application_protocol: extensions.application_protocol,
        early_data: extensions.early_data,
    };
    assert_eq!(facts.early_data, EarlyDataOutcome::NotOffered);
    let exporter = Arc::new(());
    handshake
        .interact_shared(&handle, |quic| {
            // Keep the one-use secrets and exporter until the corrected
            // budget has been checked against the same connection.
            let small = OneRttWindow::check(post - 1, 0).unwrap();
            assert!(matches!(
                quic.check_one_rtt_window(small),
                Err(CryptoWindowError::Insufficient { source })
                    if source.level == CryptoLevel::OneRtt && source.minimum == post
            ));
            let grant = OneRttWindow::check(post, post).unwrap();
            quic.check_one_rtt_window(grant).unwrap();
            assert_eq!(
                quic.window_state(CryptoLevel::OneRtt),
                CryptoWindowState::Pending
            );
            assert_eq!(quic.ensure_one_rtt_window(grant), Ok(true));
            assert_eq!(
                quic.window_state(CryptoLevel::OneRtt),
                CryptoWindowState::Open { capacity: post }
            );
            let raised = OneRttWindow::check(post * 2, 0).unwrap();
            assert_eq!(quic.ensure_one_rtt_window(raised), Ok(true));
            // The window given on completion is smaller, and lowers nothing.
            quic.complete_client(
                grant,
                finished.secrets,
                ApplicationExporter(Arc::clone(&exporter)),
                facts.clone(),
            )
            .unwrap();
            assert_eq!(quic.ensure_one_rtt_window(grant), Ok(false));
            assert_eq!(
                quic.window_state(CryptoLevel::OneRtt),
                CryptoWindowState::Open { capacity: post * 2 }
            );
        })
        .unwrap();
    assert!(handshake.is_complete());
    assert_eq!(ready(handle.handshake_completed()).unwrap(), facts);
    let held = ready(handle.exporter())
        .unwrap()
        .expect("the connection is open");
    assert!(Arc::ptr_eq(&held.0, &exporter));

    let target = ServerTarget::from_host_name("example.com").unwrap();
    let mut reader = pin!(LentCall::<Host, _>::new(
        ReadTicketsStep::<ClientEngine>::new(state),
    ));
    let mut before = engine_task.wakes();
    assert!(poll_step!(reader).is_pending());
    // Reading tickets begins with leaving Handshake.
    handshake
        .interact_shared(&handle, |quic| {
            let late = HandshakeWindow::check(hs * 4, 0).unwrap();
            assert_eq!(
                quic.ensure_handshake_window(late),
                Err(CryptoWindowError::Left {
                    level: CryptoLevel::Handshake
                })
            );
        })
        .unwrap();
    for _ in 0..100 {
        exchange();
        if engine_task.wakes() == before {
            continue;
        }
        before = engine_task.wakes();
        assert!(poll_step!(reader).is_pending());
        if tickets.take(&target, &scope).is_some() {
            assert!(matches!(
                poll_now(peer.handshake_completed()),
                Poll::Ready(Ok(_))
            ));
            assert!(poll_now(handle.closed()).is_pending());
            handle.close(common::AppClose(23));
            assert!(
                matches!(poll_now(handle.closed()), Poll::Ready(CloseReason::Local(reason))
                if matches!(&*reason, LocalCloseCause::Application(common::AppClose(23))))
            );
            assert!(matches!(
                handshake.interact_shared(&handle, |_| ()),
                Err(HandshakeAccessError::Closed)
            ));
            return;
        }
    }
    panic!("the client never received the server's ticket");
}
