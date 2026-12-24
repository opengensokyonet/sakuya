//! Two connections, each with a kasen handshake function beside its driver.

use std::{
    cell::RefCell,
    future::{Future, poll_fn},
    hash::RandomState,
    pin::Pin,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use bytes::{BufMut as _, Bytes};
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        handshake::{
            ClientHandshakeConfiguration, ClientHandshakeSettings, SharedClientAlertError,
        },
        identity::NoClientCertificate,
        offering::PreferenceOffering,
    },
    crypto_stream::CryptoLevel,
    extension::alpn::ProtocolNameList,
    handshake::{HandshakeError, RunHandshakeError},
    message::MessageLimits,
    schedule::Exporter,
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::{
            ServerHandshakeConfiguration, ServerHandshakeSettings, SharedServerAlertError,
            TicketIssueError, TicketIssueFailureObserver,
        },
        identity::CertifiedKey,
        layers::PassThroughLayers,
        peer::NoCertificateRequest,
        targets::SniTargets,
        ticket::{Issuing, TicketPolicy, TicketSlot},
    },
};
use nitori_crypto::{NamedGroup, Signature, SignatureScheme, SigningKey};
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use nitori_hetero::list;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionComposition, ConnectionDriver},
    shared::SharedConnectionDriver,
    v1::{
        self, CloseCauseOf,
        amplification::AddressValidation,
        application_handles::connection::ConnectionHandle,
        common_choices::{ClientHandshakeTypes, ServerHandshakeTypes},
        crypto::{CryptoReceiveCapacities, HandshakeWindow, OneRttWindow},
        first_flight::{FirstFlight, FirstFlightReadState, read_initial_with_for},
        handshake::{Started, transport::ServerEarlyLayer},
        handshake_done::ClientOnlyStart,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::{connection_id::ConnectionId, transport_parameters::integer::InitialMaxData};

use super::{
    super::{HandshakeConnectionErrorOf, HandshakeIo, SharedHandshakeIo},
    fixtures::{
        CLIENT_CID, CLIENT_DCID, ClientTickets, PATH, Routing, SERVER_CID, ServerTickets, TlsClock,
        TlsSynchronization, Verifier, args, arrived, cid, client_capacities, first_local, h3, link,
        pki, poll_now, server_capacities,
    },
};
use crate::common::{self, Outer, TestClock, TestLink, TestReceiver, advance_to, ms};
use crate::first_flight::read_first_flight;

include!("../../../../sakuya_connection/tests/common/choices.rs");

/// Names the types of the functions' results. There is no value of it.
pub(crate) enum Functions {}

impl ClientHandshakeTypes for Functions {
    type Exporter = Exporter<AwsLcBackend>;
    type AlertError = ClientAlert;
}

impl ServerHandshakeTypes for Functions {
    type Exporter = Exporter<AwsLcBackend>;
    type AlertError = ServerAlert;
    type Target = &'static str;
}

choices!(
    HostClientChoices,
    v1::Client<Functions, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents
);
choices!(
    HostServerChoices,
    v1::Server<Functions, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);
pub(crate) type Parts = sakuya_wire::parts::List![v1::Part];
pub(crate) struct HostClient;
pub(crate) struct HostServer;
sakuya_connection::composition!(impl for HostClient: HostClientChoices => sakuya_v1_test_client);
sakuya_connection::composition!(impl for HostServer: HostServerChoices => sakuya_v1_test_server);

pub(crate) type ClientAlert = SharedClientAlertError<Verifier>;
pub(crate) type ServerAlert =
    SharedServerAlertError<PassThroughLayers, SniTargets<&'static str>, CertifiedKey<GatedKey>>;
pub(crate) type ClientCause = CloseCauseOf<HostClientChoices, Parts>;
pub(crate) type ServerCause = CloseCauseOf<HostServerChoices, Parts>;

pub(crate) type Shared<C> = Rc<RefCell<ConnectionDriver<C>>>;
pub(crate) type ClientEnd =
    Result<(), HandshakeError<ClientAlert, HandshakeConnectionErrorOf<HostClient>>>;
pub(crate) type ServerEnd =
    Result<(), HandshakeError<ServerAlert, HandshakeConnectionErrorOf<HostServer>>>;

pub(crate) type ClientConfiguration = ClientHandshakeConfiguration<
    AwsLcBackend,
    PreferenceOffering<TlsSynchronization, RandomState>,
    ClientTickets,
    Verifier,
    NoClientCertificate,
    TlsClock,
    (),
    (),
>;
pub(crate) type ServerConfiguration = ServerHandshakeConfiguration<
    AwsLcBackend,
    PreferenceTable,
    ServerTickets,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<GatedKey>,
    NoCertificateRequest,
    TlsClock,
    (),
    Arc<TicketFailures>,
    (),
>;

type SealError =
    <<<ServerTickets as TicketPolicy<&'static str>>::Issuing as Issuing>::Slot as TicketSlot>::Error;

/// Keeps why tickets could not be issued.
#[derive(Default)]
pub(crate) struct TicketFailures(pub(crate) Mutex<Vec<TicketIssueError<SealError>>>);

impl TicketIssueFailureObserver<SealError> for TicketFailures {
    fn ticket_issue_failed(&self, error: TicketIssueError<SealError>) {
        self.0.lock().unwrap().push(error);
    }
}

/// Holds signatures back until it opens.
#[derive(Default)]
pub(crate) struct Gate(Mutex<GateState>);

#[derive(Default)]
struct GateState {
    shut: bool,
    waiter: Option<Waker>,
}

impl Gate {
    pub(crate) fn shut() -> Arc<Self> {
        Arc::new(Self(Mutex::new(GateState {
            shut: true,
            waiter: None,
        })))
    }

    pub(crate) fn has_waiter(&self) -> bool {
        self.0.lock().unwrap().waiter.is_some()
    }

    pub(crate) fn open(&self) {
        let mut state = self.0.lock().unwrap();
        state.shut = false;
        if let Some(waiter) = state.waiter.take() {
            waiter.wake();
        }
    }
}

thread_local! {
    static AT_SIGNATURE: RefCell<Option<Box<dyn Fn()>>> = const { RefCell::new(None) };
}

/// Runs `f` whenever a [`GatedKey`] is asked for a signature, and whenever
/// that is polled. This ends with the next [`reset`].
pub(crate) fn at_signature(f: impl Fn() + 'static) {
    AT_SIGNATURE.set(Some(Box::new(f)));
}

fn signature_asked() {
    AT_SIGNATURE.with_borrow(|f| {
        if let Some(f) = f {
            f();
        }
    });
}

/// A key somewhere else, which answers when its gate is open.
pub(crate) struct GatedKey {
    key: Ed25519SigningKey,
    gate: Arc<Gate>,
}

impl SigningKey for GatedKey {
    type Error = <Ed25519SigningKey as SigningKey>::Error;
    type Signing<'a> = Pin<Box<dyn Future<Output = Result<Signature, Self::Error>> + Send + 'a>>;

    fn schemes(&self) -> &[SignatureScheme] {
        self.key.schemes()
    }

    fn sign<'a>(&'a self, scheme: SignatureScheme, message: &'a [u8]) -> Self::Signing<'a> {
        signature_asked();
        Box::pin(async move {
            poll_fn(|cx| {
                signature_asked();
                let mut state = self.gate.0.lock().unwrap();
                if state.shut {
                    state.waiter = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(())
            })
            .await;
            self.key.sign(scheme, message).await
        })
    }
}

pub(crate) fn client_configuration(
    clock: &TlsClock,
    tickets: ClientTickets,
    root_seed: u8,
) -> ClientConfiguration {
    ClientHandshakeConfiguration {
        backend: AwsLcBackend,
        offering: PreferenceOffering::new(
            vec![CipherSuite::TLS_AES_128_GCM_SHA256],
            vec![NamedGroup::X25519, NamedGroup::SECP256R1],
            vec![NamedGroup::X25519],
        )
        .unwrap(),
        tickets,
        verifier: pki::verifier(root_seed, clock),
        identity: NoClientCertificate,
        clock: Arc::clone(clock),
        key_log: (),
        protocol_configuration: (),
        target: ServerTarget::from_host_name("example.com").unwrap(),
        application_protocols: Some(ProtocolNameList::new(vec![h3()]).unwrap()),
        settings: ClientHandshakeSettings::default(),
    }
}

/// A server that uses `group` alone: the client sends a share for X25519.
pub(crate) fn server_configuration(
    clock: &TlsClock,
    tickets: ServerTickets,
    group: NamedGroup,
    gate: Arc<Gate>,
) -> ServerConfiguration {
    let mut targets = SniTargets::new();
    targets.insert("example.com", "web", vec![h3()]);
    let key = GatedKey {
        key: pki::key(2),
        gate,
    };
    ServerHandshakeConfiguration {
        backend: AwsLcBackend,
        choice: PreferenceTable::new(
            vec![CipherSuite::TLS_AES_128_GCM_SHA256],
            vec![group],
            GroupPreference::KeyShareFirst,
        ),
        tickets,
        layers: PassThroughLayers,
        targets,
        identity: CertifiedKey::new(vec![Bytes::from(pki::leaf())], key).unwrap(),
        peer: NoCertificateRequest,
        clock: Arc::clone(clock),
        key_log: (),
        ticket_issue_failures: Arc::default(),
        protocol_configuration: (),
        settings: ServerHandshakeSettings::default(),
    }
}

/// Counts the wakes of a task.
#[derive(Default)]
pub(crate) struct Wakes(AtomicUsize);

impl Wakes {
    pub(crate) fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A future polled when it was woken.
pub(crate) struct Task<O> {
    future: Pin<Box<dyn Future<Output = O>>>,
    wakes: Arc<Wakes>,
    seen: Option<usize>,
    pub(crate) output: Option<O>,
}

impl<O> Task<O> {
    pub(crate) fn new(future: impl Future<Output = O> + 'static) -> Self {
        Self {
            future: Box::pin(future),
            wakes: Arc::default(),
            seen: None,
            output: None,
        }
    }

    /// Moves the future to another task, which polls it at once. Gives what
    /// counted the wakes of the former one.
    pub(crate) fn hand_over(&mut self) -> Arc<Wakes> {
        let former = std::mem::take(&mut self.wakes);
        self.wake();
        former
    }

    /// Polls the task also when nothing it waits for woke it.
    pub(crate) fn wake(&mut self) {
        self.seen = None;
        self.turn();
    }

    pub(crate) fn turn(&mut self) {
        while self.output.is_none() {
            let wakes = self.wakes.count();
            if self.seen.replace(wakes) == Some(wakes) {
                return;
            }
            let waker = Waker::from(Arc::clone(&self.wakes));
            if let Poll::Ready(output) = self.future.as_mut().poll(&mut Context::from_waker(&waker))
            {
                self.output = Some(output);
            }
        }
    }
}

/// One end of the network.
pub(crate) struct Peer<C: ConnectionComposition> {
    pub(crate) shared: Shared<C>,
    pub(crate) handle: ConnectionHandle<Shared<C>>,
    routing: Routing,
    link: common::TestLinkId,
    /// Polls the driver; `None` once it ended or was dropped.
    pub(crate) drive: Option<Box<dyn FnMut() -> bool>>,
}

impl<C: ConnectionComposition> Peer<C> {
    /// Polls the driver, and gives what it sent.
    pub(crate) fn poll(&mut self) -> Vec<Bytes> {
        if let Some(drive) = &mut self.drive
            && drive()
        {
            self.drive = None;
        }
        common::take_sent()
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect()
    }

    pub(crate) fn deliver(&self, datagrams: Vec<Bytes>) {
        for datagram in datagrams {
            self.routing.deliver(datagram, &self.link);
        }
    }
}

macro_rules! peer {
    ($started:expr, $routing:expr, $link:expr) => {{
        let Started { driver, handshake } = $started;
        let shared = Rc::new(RefCell::new(driver));
        let mut driver = SharedConnectionDriver::new(Rc::clone(&shared));
        let outer = Outer::new();
        let peer = Peer {
            handle: ConnectionHandle::new(Rc::clone(&shared)),
            shared,
            routing: $routing,
            link: $link,
            drive: Some(Box::new(move || outer.poll(&mut driver).is_ready())),
        };
        (peer, HandshakeIo::new(handshake))
    }};
}

pub(crate) fn start_client(
    capacities: CryptoReceiveCapacities,
) -> (Peer<HostClient>, HandshakeIo<HostClient>) {
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let args = args::<HostClientChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        capacities,
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    let started = HostClient::connection(TestClock, list![args], PATH, TestLink(link.clone()));
    peer!(started, routing, link)
}

/// What is read of the client's first flight before the connection is made.
#[derive(Clone, Copy, Default)]
pub(crate) enum FirstRead {
    #[default]
    Nothing,
    /// The first ClientHello, which goes with the connection.
    ClientHello,
    /// As many bytes of it, and nothing of them goes with the connection.
    Bytes(usize),
}

/// How the server's end differs from the usual one.
#[derive(Clone, Copy)]
pub(crate) struct ServerStart {
    pub(crate) first_read: FirstRead,
    /// Its `initial_max_data`.
    pub(crate) max_data: Option<u32>,
    pub(crate) early_layer: ServerEarlyLayer,
    /// The destination connection ID the server says the client chose.
    pub(crate) original: Option<ConnectionId>,
}

impl Default for ServerStart {
    fn default() -> Self {
        Self {
            first_read: FirstRead::Nothing,
            max_data: None,
            early_layer: ServerEarlyLayer::Enable,
            original: None,
        }
    }
}

pub(crate) fn start_server(
    capacities: CryptoReceiveCapacities,
    first: Vec<Bytes>,
    start: ServerStart,
) -> (Peer<HostServer>, HandshakeIo<HostServer>) {
    let link = link();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let datagrams = first.into_iter().map(|bytes| arrived(bytes, &link));
    let read_state = || {
        FirstFlightReadState::<HostServerChoices>::new(
            &AwsLcBackend,
            &cid(&CLIENT_DCID),
            &capacities,
            MaxAckRanges::DEFAULT,
            16,
            64 << 10,
        )
    };
    let flight = match start.first_read {
        FirstRead::Nothing => FirstFlight::Datagrams(datagrams.collect()),
        FirstRead::ClientHello => {
            let mut read = read_state();
            assert!(matches!(
                poll_now(read_first_flight::<HostServerChoices, Parts, _, _>(
                    &mut read,
                    datagrams,
                    &mut receiver,
                    MessageLimits::default(),
                )),
                Poll::Ready(Ok(()))
            ));
            assert!(read.first_client_hello().is_some());
            FirstFlight::Read(read)
        }
        FirstRead::Bytes(count) => {
            let mut read = read_state();
            assert!(matches!(
                poll_now(read_initial_with_for::<
                    HostServerChoices,
                    Parts,
                    _,
                    _,
                    _,
                    _,
                    (),
                >(
                    &mut read,
                    sakuya_wire_v1::header::V1,
                    datagrams,
                    &mut receiver,
                    |mut input, cx| {
                        let mut taken = Vec::new();
                        let polled = input.poll_read(cx, &mut (&mut taken).limit(count));
                        assert_eq!(polled, Poll::Ready(count));
                        Poll::Ready(())
                    },
                )),
                Poll::Ready(Ok(()))
            ));
            FirstFlight::Read(read)
        }
    };
    let mut args = args::<HostServerChoices, Parts>(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        capacities,
        flight,
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    );
    args.common.original_destination_connection_id = start.original;
    if let Some(max_data) = start.max_data {
        *Lookup::<Option<InitialMaxData>, _>::get_mut(&mut args.common.transport_parameters) =
            Some(InitialMaxData::new(VarInt::from_u32(max_data)));
    }
    let started = HostServer::connection(TestClock, list![args], PATH, TestLink(link.clone()));
    let (peer, mut io) = peer!(started, routing, link);
    io.set_server_early_layer(start.early_layer);
    (peer, io)
}

pub(crate) fn ran<R, F, E>(
    result: Result<(), RunHandshakeError<R, F, E>>,
) -> Result<(), HandshakeError<F, E>> {
    result.map_err(|error| match error {
        RunHandshakeError::Configuration { .. } => panic!("the configuration has no mistake"),
        RunHandshakeError::Handshake { source } => source,
    })
}

pub(crate) fn client_task(
    peer: &Peer<HostClient>,
    io: HandshakeIo<HostClient>,
    config: ClientConfiguration,
) -> Task<ClientEnd> {
    let io = SharedHandshakeIo::new(io, peer.handle.clone());
    Task::new(async move { ran(kasen_handshake::client::handshake(io, config).await) })
}

pub(crate) fn server_task(
    peer: &Peer<HostServer>,
    io: HandshakeIo<HostServer>,
    config: ServerConfiguration,
) -> Task<ServerEnd> {
    let io = SharedHandshakeIo::new(io, peer.handle.clone());
    Task::new(async move { ran(kasen_handshake::server::handshake(io, config).await) })
}

/// Both connections with their functions.
pub(crate) struct World {
    pub(crate) client: Peer<HostClient>,
    pub(crate) client_task: Task<ClientEnd>,
    pub(crate) server: Peer<HostServer>,
    pub(crate) server_task: Task<ServerEnd>,
}

pub(crate) fn reset() {
    common::reset_links();
    common::reset_close_policy();
    common::events::reset();
    AT_SIGNATURE.set(None);
    advance_to(ms(0));
}

impl World {
    pub(crate) fn connect(client: ClientConfiguration, server: ServerConfiguration) -> Self {
        Self::connect_with(client, server, ServerStart::default(), |_| ())
    }

    /// `early` runs once the client's
    /// ClientHello is written, before its connection sends it.
    pub(crate) fn connect_with(
        client_config: ClientConfiguration,
        server_config: ServerConfiguration,
        start: ServerStart,
        early: impl FnOnce(&Peer<HostClient>),
    ) -> Self {
        reset();
        // The client opens its levels with what its host gives the function,
        // the server with what its connection was made with.
        let windows = client_capacities();
        let (mut client, mut io) = start_client(CryptoReceiveCapacities::client_initial(
            windows.initial_window(),
        ));
        let capacity = |level| windows.capacity(level).expect("a client's level");
        io.set_handshake_window(
            HandshakeWindow::check(capacity(CryptoLevel::Handshake), 0).unwrap(),
        );
        io.set_one_rtt_window(OneRttWindow::check(capacity(CryptoLevel::OneRtt), 0).unwrap());
        let mut client_task = client_task(&client, io, client_config);
        client_task.turn();
        assert!(client_task.output.is_none(), "{:?}", client_task.output);
        early(&client);
        let first = client.poll();
        assert!(!first.is_empty());
        let (server, io) = start_server(server_capacities(), first, start);
        let server_task = server_task(&server, io, server_config);
        Self {
            client,
            client_task,
            server,
            server_task,
        }
    }

    /// Runs the server alone, and holds back what it sends.
    pub(crate) fn server_alone(&mut self) -> Vec<Bytes> {
        let mut held = Vec::new();
        for _ in 0..5 {
            advance_to(common::now() + ms(1));
            self.server_task.turn();
            held.append(&mut self.server.poll());
        }
        held
    }

    pub(crate) fn step(&mut self) {
        advance_to(common::now() + ms(1));
        self.server_task.turn();
        let sent = self.server.poll();
        self.client.deliver(sent);
        self.client_task.turn();
        let sent = self.client.poll();
        self.server.deliver(sent);
    }

    /// Lets both sides take note of what happened.
    pub(crate) fn settle(&mut self) {
        for _ in 0..3 {
            self.step();
        }
    }

    pub(crate) fn until(&mut self, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
        for _ in 0..2000 {
            if done(self) {
                return;
            }
            self.step();
        }
        panic!(
            "not within two seconds: {what}; client {:?}, server {:?}",
            self.client_task.output, self.server_task.output
        );
    }
}
