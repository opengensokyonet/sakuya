//! Two endpoints carry an additional path between them, each with its own
//! connection driving it: the client opens the path through its
//! connection handle, or a component asks for its link path, and both ends
//! validate it, use it and abandon it.
//!
//! Each link of the client goes through a relay of its own: the relay
//! forwards every datagram between the client and the server, keeps a copy
//! of it, and can hold what the server sends or send it from another
//! address of its own. The server sees the relay's upstream socket as the
//! client's address on that link. The test reads what was relayed with the
//! receiver's 1-RTT keys.

use super::*;
use sakuya_connection::{
    clock::LinkIdOf,
    composition::__private::nitori_driver::request::NodeRequest,
    connection_id::DestinationConnectionIdStrategy,
    role::LinkPathInitialRole,
    send_strategy::LinkPathRoleKind,
    v1::connection_ids::{PathDestinationConnectionIdsOf, ResetTokenRegistrarOf},
};
use sakuya_connection_multipath::application::{
    AbandonPaths as _, OpenPaths as _, PathValidated as _,
};
use sakuya_endpoint_v1::{choices::LinkOf, endpoint::BindingHandle};
use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;
use tokio::net::UdpSocket;

use sakuya_connection_grease_quic_bit as grease;
#[derive(Default)]
pub struct Clear;
impl grease::QuicBitPolicy for Clear {
    fn select_quic_bit<K: sakuya_connection::layer::LogicalPathKey>(
        &mut self,
        _: &grease::QuicBitContext<'_, K>,
        _: &impl nitori_crypto::Random,
    ) -> Result<bool, nitori_crypto::RandomError> {
        Ok(false)
    }
}
impl grease::GreaseQuicBitChoices for Host {
    type QuicBitPolicy = Clear;
}

type BitParts<T> = List![v1::Part, mp::Part, grease::Part<T>];
type Parts = BitParts<ClientChoices>;
type EndpointParts<T> = List![
    v1::Part,
    PassThroughPart<mp::Part>,
    PassThroughPart<grease::Part<T>>
];
type Server = AcceptingServer<
    ServerComposition,
    EndpointParts<ServerChoices>,
    AeadAddressTokens<AwsLcBackend>,
>;
type Client = ConnectingClient<
    ClientComposition,
    EndpointParts<ClientChoices>,
    ClientTokens,
    ContinueOnRetry,
>;
struct ClientComposition;
struct ServerComposition;
sakuya_connection::composition!(impl Send for ClientComposition: client ClientChoices, [v1::Part,mp::Part,grease::Part<ClientChoices>]);
sakuya_connection::composition!(impl Send for ServerComposition: server ServerChoices, [v1::Part,mp::Part,grease::Part<ServerChoices>]);
type ClientState = Transport<ClientComposition>;
type RunningClient = v1::continuation::Running<Rc<RefCell<ClientState>>>;
type ServerState = Transport<ServerComposition>;

fn links(server: &RefCell<ServerState>, path: PathId) -> Vec<SeenLink> {
    fn read(server: &RefCell<ServerState>, path: PathId) -> Option<Vec<SeenLink>> {
        type Parts = BitParts<ServerChoices>;
        type ServerPath = LogicalPath<ServerChoices, Parts>;
        read_server_links!(server, path)
    }
    read(server, path).expect("the logical path is prepared")
}

fn compatible_binding() -> BindingDeclarations {
    BindingDeclarations {
        accepts_clear_quic_bit: true,
        ..Default::default()
    }
}

type ServerKeys = OneRttKeys<
    AwsLcBackend,
    InstantOf<ServerChoices>,
    VersionOf<Parts>,
    OneRttKeyOf<AwsLcBackend, Parts>,
>;
type ClientRole = LinkPathRoleKind;
type ClientHandle = ConnectionHandle<Rc<RefCell<ClientState>>>;
type ServerHandle = ConnectionHandle<Rc<RefCell<ServerState>>>;
type ServerEndpoint = Endpoint<Udp>;

/// The IDs of the paths a relayed packet may be on.
const PATHS: usize = 4;
/// Where the packet number starts in a short header: both endpoints issue
/// IDs of eight bytes.
const NUMBER_OFFSET: usize = 9;

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn client_config(
    paths: MultipathConnectionArgs,
) -> Configured<
    ClientConfig<ClientChoices, EndpointParts<ClientChoices>, ClientTokens, ContinueOnRetry>,
    ClientStarts,
> {
    Configured::new(
        ClientStarts::new(&Arc::new(RecordedLabels::default())),
        ClientConfig::new(
            ClientCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 64 * 1024 + 4,
                one_rtt: 16 * 1024 + 4,
            },
            thresholds(),
            list![
                v1_config_flowing!(ClientChoices, 16 << 20),
                paths,
                grease::GreaseQuicBitConnectionArgs::enabled()
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap(),
    )
}

// ---- the relay ----

/// Which socket of the relay a datagram from the server went to the client
/// from, or that the relay held it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Via {
    Near,
    Alt,
    Held,
}

#[derive(Default)]
struct Relayed {
    /// What the client sent, in order.
    up: Vec<Bytes>,
    /// What the server sent, in order.
    down: Vec<(Bytes, Via)>,
    /// Hold what the server sends instead of forwarding it.
    hold: bool,
    /// Forward what the server sends from the other address.
    from_alt: bool,
}

/// A relay between one link of the client and the server.
struct Relay {
    /// The address the client's link goes to.
    near: SocketAddr,
    /// Another address of the relay toward the client.
    alt: SocketAddr,
    /// The address the server sees the client at.
    far: SocketAddr,
    relayed: Rc<RefCell<Relayed>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Relay {
    /// Starts a relay between the client's socket at `client` and the
    /// server at `server`.
    async fn start(client: SocketAddr, server: SocketAddr) -> Self {
        let near = Rc::new(UdpSocket::bind(loopback()).await.unwrap());
        let alt = Rc::new(UdpSocket::bind(loopback()).await.unwrap());
        let far = Rc::new(UdpSocket::bind(loopback()).await.unwrap());
        far.connect(server).await.unwrap();
        let relayed = Rc::new(RefCell::new(Relayed::default()));
        let up = |from: &Rc<UdpSocket>| {
            let (from, far, relayed) = (Rc::clone(from), Rc::clone(&far), Rc::clone(&relayed));
            tokio::task::spawn_local(async move {
                let mut buffer = vec![0; 65536];
                loop {
                    // A socket may report an earlier send's failure.
                    let Ok((len, _)) = from.recv_from(&mut buffer).await else {
                        continue;
                    };
                    let datagram = Bytes::copy_from_slice(&buffer[..len]);
                    relayed.borrow_mut().up.push(datagram.clone());
                    let _ = far.send(&datagram).await;
                }
            })
        };
        let tasks = vec![up(&near), up(&alt), {
            let (near, alt, far, relayed) = (
                Rc::clone(&near),
                Rc::clone(&alt),
                Rc::clone(&far),
                Rc::clone(&relayed),
            );
            tokio::task::spawn_local(async move {
                let mut buffer = vec![0; 65536];
                loop {
                    let Ok(len) = far.recv(&mut buffer).await else {
                        continue;
                    };
                    let datagram = Bytes::copy_from_slice(&buffer[..len]);
                    let via = {
                        let mut relayed = relayed.borrow_mut();
                        let via = match (relayed.hold, relayed.from_alt) {
                            (true, _) => Via::Held,
                            (false, false) => Via::Near,
                            (false, true) => Via::Alt,
                        };
                        relayed.down.push((datagram.clone(), via));
                        via
                    };
                    let socket = match via {
                        Via::Held => continue,
                        Via::Near => &near,
                        Via::Alt => &alt,
                    };
                    let _ = socket.send_to(&datagram, client).await;
                }
            })
        }];
        Self {
            near: near.local_addr().unwrap(),
            alt: alt.local_addr().unwrap(),
            far: far.local_addr().unwrap(),
            relayed,
            tasks,
        }
    }

    fn hold(&self, hold: bool) {
        self.relayed.borrow_mut().hold = hold;
    }

    fn send_from_alt(&self) {
        self.relayed.borrow_mut().from_alt = true;
    }

    fn up(&self) -> Vec<Bytes> {
        self.relayed.borrow().up.clone()
    }

    fn down(&self) -> Vec<(Bytes, Via)> {
        self.relayed.borrow().down.clone()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

// ---- reading what was relayed ----

/// What a relayed frame was, as far as the tests look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    PathChallenge,
    PathResponse,
    Ping,
    Stream,
    PathAbandon {
        path: PathId,
        error: TransportErrorCode,
    },
    Other,
}

/// A relayed packet with a short header.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Read {
    path: PathId,
    len: usize,
    frames: Vec<Seen>,
}

/// Opens a datagram with one short-header packet with the 1-RTT keys
/// `$keys` the connection `$state` receives with, trying each path's
/// packet number space; `None` for a long header, or before the keys.
macro_rules! open_relayed {
    ($state:expr, $choices:ty, $keys:ty, $datagram:expr, $largest:expr) => {{
        use core::marker::PhantomData;
        use nitori_hetero::sum::Sum3;
        use sakuya_wire_multipath::frame::Frame as MultipathFrame;
        use sakuya_wire_v1::frame::{FrameRun, set::Frames};

        type Parts = BitParts<$choices>;
        type Root = Connection<$choices, Parts>;
        let datagram: &[u8] = $datagram;
        let largest: &mut [Option<PacketNumber>; PATHS] = $largest;
        if datagram.first().is_none_or(|first| first & 0x80 != 0) {
            None
        } else {
            $state
                .borrow_mut()
                .operate(&KeyAddress::<Root, _>::here(), |view| {
                    let keys = ViewField::<$keys>::field(&view).receive()?;
                    let mut wire = datagram.to_vec();
                    let truncated = keys.header().remove(&mut wire, NUMBER_OFFSET).ok()?;
                    let header_len = NUMBER_OFFSET + truncated.encoded_len().get();
                    (0..PATHS).find_map(|index| {
                        let path = PathId::new(u32::try_from(index).unwrap());
                        let number = truncated.decode(largest[index]);
                        let mut wire = wire.clone();
                        let payload = keys
                            .current()
                            .packet()
                            .open(&path, number, &mut wire, header_len)
                            .ok()?;
                        let frames = Frames::new(&*payload, PhantomData::<Parts>)
                            .map(|frame| match frame.unwrap() {
                                Sum3::V0(FrameRun::PathChallenge(_)) => Seen::PathChallenge,
                                Sum3::V0(FrameRun::PathResponse(_)) => Seen::PathResponse,
                                Sum3::V0(FrameRun::Ping(_)) => Seen::Ping,
                                Sum3::V0(FrameRun::Stream(_)) => Seen::Stream,
                                Sum3::V1(MultipathFrame::PathAbandon(abandon)) => {
                                    Seen::PathAbandon {
                                        path: abandon.path_id().get(),
                                        error: abandon.error_code().get(),
                                    }
                                }
                                _ => Seen::Other,
                            })
                            .collect();
                        largest[index] =
                            Some(largest[index].map_or(number, |last| last.max(number)));
                        Some(Read {
                            path,
                            len: datagram.len(),
                            frames,
                        })
                    })
                })
                .unwrap()
                .unwrap()
        }
    }};
}

/// What the server received of the client's datagrams `up`.
fn read_up(server: &RefCell<ServerState>, up: &[Bytes]) -> Vec<Read> {
    let mut largest = [None; PATHS];
    up.iter()
        .filter_map(|datagram| {
            open_relayed!(server, ServerChoices, ServerKeys, datagram, &mut largest)
        })
        .collect()
}

/// What the client received of the server's datagrams `down`, held ones
/// included.
fn read_down(client: &RefCell<ClientState>, down: &[(Bytes, Via)]) -> Vec<(Read, Via)> {
    let mut largest = [None; PATHS];
    down.iter()
        .filter_map(|(datagram, via)| {
            open_relayed!(client, ClientChoices, Keys, datagram, &mut largest)
                .map(|read| (read, *via))
        })
        .collect()
}

fn has(reads: &[Read], path: PathId, frame: Seen) -> bool {
    reads
        .iter()
        .any(|read| read.path == path && read.frames.contains(&frame))
}

// ---- the connections ----

/// Whether the connection `$state` knows a connection ID of its peer for
/// `$path`, which it can open the path with.
macro_rules! peer_ids_known {
    ($state:expr, $choices:ty, $path:expr) => {{
        type Parts = BitParts<$choices>;
        type PathOf = LogicalPath<$choices, Parts>;
        type Side = sakuya_connection::kind::SendSide<$choices, Parts>;
        type Links = Under<PacketNumbers, List![Ref<LinkPathExpiry<InstantOf<$choices>>>]>;
        let mut driver = $state.borrow_mut();
        let link = driver
            .lend::<PathOf, Links, _>(&PathOf::at(PathId::ZERO), |links| {
                links.iter().map(|(link, _)| link.clone()).next()
            })
            .unwrap()
            .flatten()
            .expect("the connection has its link path on path zero");
        driver
            .operate(&Side::at($path), |view| {
                let ids = ViewField::<PathDestinationConnectionIdsOf<$choices>>::field(&view);
                DestinationConnectionIdStrategy::<
                    LinkIdOf<$choices>,
                    InstantOf<$choices>,
                    ResetTokenRegistrarOf<$choices>,
                >::offer(ids.destination(), &link)
                .next()
                .is_some()
            })
            .unwrap()
            .unwrap_or(false)
    }};
}

/// A link path of the client.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ClientLinkPath {
    peer: SocketAddr,
    role: ClientRole,
    validation: AddressValidation,
}

/// The client's link paths on `path`; none once the path ended.
fn client_links(client: &RefCell<ClientState>, path: PathId) -> Vec<ClientLinkPath> {
    type ClientPath = LogicalPath<ClientChoices, Parts>;
    type ReadLinks = Under<PacketNumbers, List![Ref<LinkPathExpiry<InstantOf<ClientChoices>>>]>;
    type Root = Connection<ClientChoices, Parts>;
    let mut driver = client.borrow_mut();
    let Some(members) = driver
        .lend::<ClientPath, ReadLinks, _>(&ClientPath::at(path), |links| {
            links
                .iter()
                .map(|(link, list_pat![expiry])| (link.clone(), expiry.is_settling()))
                .collect::<Vec<_>>()
        })
        .unwrap()
    else {
        return Vec::new();
    };
    members
        .into_iter()
        .map(|(link, is_settling)| {
            let role = derive_path_link_role!(driver, ClientChoices, path, &link, is_settling);
            let peer = link.peer.extract();
            let entry = KeyAddress::<Root, _>::child::<LinkEntry<ClientChoices, Parts>, _>(link);
            let validation = driver
                .operate(&entry, |view| {
                    ViewField::<LinkFacts>::field(&view).validation
                })
                .unwrap()
                .unwrap();
            ClientLinkPath {
                peer,
                role,
                validation,
            }
        })
        .collect()
}

/// When the server's wait for a usable path ends, if it waits.
fn server_waits_until(server: &RefCell<ServerState>) -> Option<InstantOf<ServerChoices>> {
    use sakuya_connection::v1::path_availability::driver::PathAvailabilityOf;
    type Parts = BitParts<ServerChoices>;
    server
        .borrow_mut()
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |view| ViewField::<PathAvailabilityOf<ServerChoices, Parts>>::field(&view).deadline(),
        )
        .unwrap()
        .unwrap()
}

/// Polls `condition` every millisecond until it holds.
async fn until(what: &str, mut condition: impl FnMut() -> bool) {
    within(what, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

/// Claims `$path` on the connection `$state` and asks for its first link
/// path over `$link`, as a component of the connection would: with the
/// role, prepayment, validation and following of the peer's address given,
/// and with a recovery layer when `$recovery`.
macro_rules! claim_with_link_path {
    (
        $state:expr, $choices:ty, $path:expr, $link:expr,
        role: $role:expr,
        prepayment: $prepayment:expr,
        validation: $validation:expr,
        follows_peer: $follows:expr,
        recovery: $recovery:expr $(,)?
    ) => {{
        use sakuya_connection::kind::{
            ConnectionRequest, LinkPathRequest, LinkPathStart, LogicalPathAdmissions, Open,
            RecoveryStart, StartInitialPath,
        };
        type Parts = BitParts<$choices>;
        type Root = Connection<$choices, Parts>;
        let link: LinkOf<Udp> = $link;
        let path: PathId = $path;
        let id = link.id().clone();
        $state.borrow_mut().with_driver(|entry| {
            entry
                .operate(&Open::<$choices, Parts>::at(), |view| {
                    type Claim = List![PathTableOf<$choices>, LogicalPathAdmissions<Parts>];
                    let list_pat![table, admissions] = view.into_fields::<Claim>();
                    table
                        .claim(path, &admissions.paths)
                        .expect("the path is prepared");
                })
                .unwrap()
                .expect("the connection is open");
            entry
                .test_lend::<Root, StartInitialPath<$choices, Parts>, _>(
                    &KeyAddress::here(),
                    |list_pat![requests, link_requests]| {
                        requests.push(NodeRequest::new(
                            KeyAddress::here(),
                            ConnectionRequest::AddLinkPath {
                                path,
                                link: id.clone(),
                                start: LinkPathStart {
                                    link,
                                    role: $role,
                                    peer_switched_local_id: false,
                                    amplification_prepayment: $prepayment,
                                    validation: $validation,
                                    peer_address_may_change: $follows,
                                },
                            },
                        ));
                        if $recovery {
                            link_requests.push(NodeRequest::new(
                                LogicalPath::<$choices, Parts>::below(
                                    path,
                                    KeyAddress::child::<
                                        sakuya_connection::kind::LinkPath<$choices, Parts>,
                                        _,
                                    >(id),
                                ),
                                LinkPathRequest::AddRecovery(RecoveryStart::default()),
                            ));
                        }
                    },
                )
                .unwrap()
                .expect("the connection is live");
        });
    }};
}

/// Two endpoints with a connection between them, its handshake confirmed
/// and each end's connection IDs for the other paths known to the other.
struct Ends {
    /// Kept for the endpoint to go on.
    _server: ServerEndpoint,
    server_binding: BindingHandle<UdpBinding<TokioClock>, Udp>,
    client: Endpoint<Udp>,
    address: SocketAddr,
    client_state: Rc<RefCell<ClientState>>,
    client_running: Rc<RefCell<RunningClient>>,
    server_state: Rc<RefCell<ServerState>>,
    client_conn: ClientHandle,
    server_conn: ServerHandle,
    /// The relay of the client's first link.
    initial: Relay,
    _incoming: Attempts,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Ends {
    async fn start(server_paths: MultipathConnectionArgs) -> Self {
        type Parts = BitParts<ServerChoices>;
        let server_config = Configured::new(
            ServerStarts::new(false),
            ServerConnectionConfig::<ServerChoices, EndpointParts<ServerChoices>>::new(
                ServerCryptoReceiveCapacities {
                    initial: 16 * 1024 + 4,
                    handshake: 4096,
                },
                thresholds(),
                list![
                    v1_config_flowing!(ServerChoices, 16 << 20),
                    server_paths,
                    grease::GreaseQuicBitConnectionArgs::enabled()
                ],
            )
            .unwrap(),
        );
        let plan = HostPlan::new(
            server_config,
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
        );
        let Listening {
            endpoint: server,
            connection,
            attempts: mut incoming,
            service,
        } = listen(endpoint_config(), plan);
        let mut tasks = vec![tokio::task::spawn_local(service)];
        let socket = bind();
        let address = socket.local_address();
        let (server_binding, server_driver) = server
            .add_accepting_binding(socket, compatible_binding())
            .unwrap();
        tasks.push(tokio::task::spawn_local(async move {
            let _ = server_driver.await;
        }));
        let client = client_endpoint(endpoint_config());
        let socket = bind();
        let local = socket.local_address();
        let (handle, client_driver) = client
            .add_connect_only_binding(socket, compatible_binding())
            .unwrap();
        tasks.push(tokio::task::spawn_local(async move {
            let _ = client_driver.await;
        }));
        let initial = Relay::start(local, address).await;
        let settings = client_config(paths());
        let outgoing = within(
            "the client takes its first link",
            handle.connect_link(initial.near),
        )
        .await
        .unwrap()
        .configure::<Client>(
            settings.clone(),
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        // The probe and the task must use the same polling right.
        use sakuya_connection::connection_driver::ConnectionDriver;
        use sakuya_connection_handshake::connection_io::{HandshakeIo, SharedHandshakeIo};
        use sakuya_test_support::driving::TestHandshake as _;
        let started = outgoing.start().unwrap();
        let client_state = Rc::new(RefCell::new(started.connection));
        let driver = ConnectionDriver::new(Rc::clone(&client_state)).unwrap();
        let client_running = Rc::new(RefCell::new(RunningClient::new(driver)));
        let client_conn = ConnectionHandle::new(Rc::clone(&client_state)).unwrap();
        let handshake = client_tls!(settings).run_shared(SharedHandshakeIo::new(
            HandshakeIo::new(started.handshake),
            client_conn.clone(),
        ));
        let running = Rc::clone(&client_running);
        tasks.push(tokio::task::spawn_local(async move {
            let transport = std::future::poll_fn(|cx| {
                std::pin::Pin::new(running.borrow_mut().test_driver()).poll(cx)
            });
            let _ = futures_util::future::join(transport, handshake).await;
        }));
        let input = registered(&mut incoming)
            .await
            .initial_arrived()
            .await
            .unwrap();
        let started = share(
            input.start::<Server>(connection.clone()).unwrap(),
            server_tls!(connection),
            |driver| Rc::new(RefCell::new(driver)),
        );
        let server_state = started.connection;
        tasks.push(tokio::task::spawn_local(async move {
            let _ = started.driver.await;
        }));
        let ends = Self {
            _server: server,
            server_binding,
            client,
            address,
            client_conn,
            client_running,
            server_conn: ConnectionHandle::new(server_state.clone()).unwrap(),
            client_state,
            server_state,
            initial,
            _incoming: incoming,
            tasks,
        };
        within("client established", ends.client_conn.established())
            .await
            .unwrap();
        within("server established", ends.server_conn.established())
            .await
            .unwrap();
        until("each end knows the other's IDs for path one", || {
            peer_ids_known!(ends.client_state, ClientChoices, EXTRA)
                && peer_ids_known!(ends.server_state, ServerChoices, EXTRA)
        })
        .await;
        ends
    }

    /// A binding of the client's own, with a relay of its own between it
    /// and the server.
    async fn relayed_binding(&self) -> (BindingHandle<UdpBinding<TokioClock>, Udp>, Relay) {
        let socket = bind();
        let local = socket.local_address();
        let (handle, driver) = self
            .client
            .add_connect_only_binding(socket, compatible_binding())
            .unwrap();
        // The binding receives until the endpoint closes; the test ends
        // first.
        drop(tokio::task::spawn_local(driver));
        let relay = Relay::start(local, self.address).await;
        (handle, relay)
    }

    /// A link of the client on a binding of its own, through a relay of
    /// its own to the server, and the relay.
    async fn relayed_link(&self) -> (LinkOf<Udp>, Relay) {
        let (handle, relay) = self.relayed_binding().await;
        let link = self.client_link(&handle, relay.near).await;
        (link, relay)
    }

    /// A link of the client on the binding `handle` to `to`.
    async fn client_link(
        &self,
        handle: &BindingHandle<UdpBinding<TokioClock>, Udp>,
        to: SocketAddr,
    ) -> LinkOf<Udp> {
        let outgoing = within("the client takes a link", handle.connect_link(to))
            .await
            .unwrap();
        outgoing.link().clone()
    }

    /// The client's request on a new stream, and the server's answer.
    async fn exchange(&self) {
        let layer = within("client established", self.client_conn.established())
            .await
            .unwrap();
        let request = tokio::task::spawn_local(async move { request_and_read_answer!(layer) });
        let layer = within("server established", self.server_conn.established())
            .await
            .unwrap();
        assert_eq!(read_request_and_answer!(layer), EARLY_REQUEST);
        assert_eq!(
            within("client receives response", request).await.unwrap(),
            EARLY_ANSWER
        );
    }
}

impl Drop for Ends {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

// The tests use the macros above, so they come after them.
#[path = "two_ends/abandoning.rs"]
mod abandoning;
#[path = "two_ends/following.rs"]
mod following;
#[path = "two_ends/opening.rs"]
mod opening;
#[path = "two_ends/prepayment.rs"]
mod prepayment;
#[path = "two_ends/waiting.rs"]
mod waiting;
