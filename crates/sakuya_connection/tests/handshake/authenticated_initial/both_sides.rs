use frunk_core::indices::{Here, There};
use nitori_driver::structure::Share;
use sakuya_connection::dispatch::ReceivedProtection;
use sakuya_connection::{
    kind::{Established, LinkPath},
    part::ConnectionPart,
    start::PartStart,
    v1::{
        advancing::{
            ConnectionExporter, client_driver::RunClientHandshake,
            server_driver::RunServerHandshake,
        },
        application_handles::connection::{ConnectionHandleStateOf, ExporterOf},
        close::CloseReasonRecord,
        confirmation::HandshakeConfirmation,
        dispatch::core_driver::{ReceiveCrypto, receive_crypto},
        handshake_done::HandshakeDoneSource,
        keys::{HandshakeKeys, OneRttKeys},
        parameters::NoParameters,
    },
};
use sakuya_var_int::{VarIntField, VarIntWidth};
use sakuya_wire_v1::frame::crypto::CryptoFrame;

use super::*;

choices!(
    CapturedServer,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents,
    sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>,
    v1::streams::owned::OwnedStreamSetFamily,
    ObservedCryptoSendBuffer
);

type P = HList![v1::Part, watch::Part];
type Client = Connection<CapturedClient, P>;
type Server = Connection<CapturedServer, P>;
type ClientPath = LogicalPath<CapturedClient, P>;
type ServerPath = LogicalPath<CapturedServer, P>;
type ClientLayer = Established<CapturedClient, P>;
type ServerLayer = Established<CapturedServer, P>;

type Next2<I> = There<There<I>>;
type Next4<I> = Next2<Next2<I>>;
type Next8<I> = Next4<Next4<I>>;
type MaxUdp = Next2<There<Here>>;
type MaxAck = Next8<Next2<There<Here>>>;
type Slot14 = Next8<Next4<Next2<Here>>>;
type InitialSource = There<Slot14>;
type RetrySource = There<InitialSource>;
type Check = HList![
    ((
        Slot14,
        Next4<Here>,
        Next4<There<Here>>,
        Next4<Next2<Here>>,
        Next4<Next2<There<Here>>>,
        Next8<Here>,
        Next8<There<Here>>,
    ),),
    NoParameters
];
type ClientCall = RunClientHandshake<
    CapturedClient,
    P,
    Here,
    InitialSource,
    Here,
    RetrySource,
    MaxUdp,
    MaxAck,
    Check,
>;
type ServerCall = RunServerHandshake<
    CapturedServer,
    P,
    Here,
    InitialSource,
    common::TestNewTokenIssuer,
    MaxUdp,
    MaxAck,
>;

impl PartStart<CapturedClient, P> for watch::Part {}
impl PartStart<CapturedServer, P> for watch::Part {}
impl<L> ConnectionPart<CapturedClient, P, L> for watch::Part {
    type Args = ();
    type Shares = HList![Share<Client, HNil, HList![ClientCall]>];
}
impl<L> ConnectionPart<CapturedServer, P, L> for watch::Part {
    type Args = ();
    type Shares = HList![Share<Server, HNil, HList![ServerCall]>];
}

struct ClientRun;
struct ServerRun;
type ClientParts = DriverPartsOf<CapturedClient, P, ClientRun>;
type ServerParts = DriverPartsOf<CapturedServer, P, ServerRun>;
nitori_driver::composition!(impl for ClientRun: Client, ClientParts, TestClock, ConnectionPriority);
nitori_driver::composition!(impl for ServerRun: Server, ServerParts, TestClock, ConnectionPriority);

macro_rules! learn_initial {
    ($driver:expr, $root:ty, $path:ty, $choices:ty, $link:expr, $sender:expr) => {{
        let root = KeyAddress::<$root, $root>::here();
        let path = KeyAddress::<$root, $root>::child::<$path, _>(SoleLogicalPath);
        $driver
            .operate::<$root, HList![Requests<NodeRequest<$root, $root>>], _, _, _>(
                &root,
                |hlist_pat![requests]| {
                    requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                    ))
                },
            )
            .unwrap()
            .unwrap();
        let result = $driver
            .operate::<$path, OpenPacketNeeds<$choices>, _, _, _>(&path, |needs| {
                open_packet::<$choices, _, EmptyPos>(
                    needs,
                    initial_packet($link, $sender, false),
                    Some(LinkPathRole::Active),
                )
            })
            .unwrap()
            .unwrap()
            .unwrap();
        let Opening::Opened(opened) = result else {
            panic!("the peer's Initial did not open");
        };
        $driver
            .operate::<$path, NotePeerConnectionId<$choices>, _, _, _>(&path, |needs| {
                note_peer_connection_id::<$choices, _>(needs, &opened)
            })
            .unwrap()
            .unwrap();
    }};
}

macro_rules! transfer {
    ($capture:expr, $driver:expr, $root:ty, $choices:ty) => {{
        type Receiver = CryptoReceiver<CryptoReceiveBufferOf<$choices>>;
        $driver
            .operate::<$root, Mut<Receiver>, _, _, _>(&KeyAddress::here(), |receiver| {
                $capture.deliver(receiver)
            })
            .unwrap()
            .expect("the peer root exists")
    }};
}

macro_rules! completed {
    ($driver:expr, $root:ty, $choices:ty) => {
        $driver
            .operate::<$root, HList![
                Ref<OneRttKeys<RingBackend, Duration>>,
                Ref<ConnectionExporter<ExporterOf<$choices>>>,
                Ref<ConnectionHandleStateOf<$choices, P>>,
                Ref<CloseReasonRecord<CloseCauseOf<$choices, P>>>,
            ], _, _, _>(
                &KeyAddress::here(),
                |hlist_pat![keys, exporter, handle, closed]| {
                    assert!(
                        !closed.is_written(),
                        "handshake closed: {:?}",
                        closed.reason()
                    );
                    matches!(keys, OneRttKeys::Live(_))
                        && exporter.exporter().is_some()
                        && handle.latest_layer().is_some()
                },
            )
            .unwrap()
            .unwrap()
    };
}

#[test]
fn native_client_and_server_complete_their_handshake_through_the_crypto_bridge() {
    common::reset_links();
    advance_to(ms(0));
    let clock = tls_clock();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
    let (client_start, client_args) = args::<CapturedClient, P>(
        HandshakeStart::new(client_engine(&clock, 1), MessageLimits::default()),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        client_receiver,
        &client_routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let (mut client, client_capture) = CryptoCapture::during_build(|| {
        Driver::<ClientRun>::new(
            TestClock,
            hlist![client_start, ()],
            hlist![client_args, (), ()],
            ConnectionPriority::Normal,
        )
    });
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (server_start, server_args) = args::<CapturedServer, P>(
        HandshakeStart::new(server_engine(&clock), MessageLimits::default()),
        v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        server_receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let (mut server, server_capture) = CryptoCapture::during_build(|| {
        Driver::<ServerRun>::new(
            TestClock,
            hlist![server_start, ()],
            hlist![server_args, (), ()],
            ConnectionPriority::Normal,
        )
    });

    let link = TestLink(link());
    learn_initial!(
        server,
        Server,
        ServerPath,
        CapturedServer,
        &link,
        Role::Client
    );
    let client_outer = Outer::new();
    let server_outer = Outer::new();
    assert!(client_outer.poll(&mut client).is_pending());
    type ServerLink = LinkPath<CapturedServer, P>;
    let root = KeyAddress::<Server, Server>::here();
    let server_link = KeyAddress::<Server, Server>::below::<ServerPath, _, _>(
        SoleLogicalPath,
        KeyAddress::<ServerPath, ServerPath>::child::<ServerLink, _>(link.id().clone()),
    );
    server
        .operate::<Server, Requests<NodeRequest<Server, Server>>, _, _, _>(&root, |requests| {
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path: SoleLogicalPath,
                    link: link.id().clone(),
                    start: LinkPathStart {
                        link: Some(link.clone()),
                        role: LinkPathRole::Active,
                        peer_switched_local_id: false,
                    },
                },
            ));
        })
        .unwrap()
        .unwrap();
    let hello = client_capture.0.take();
    assert!(!hello.is_empty());
    let packet = DispatchFacts::new(
        ReceivedProtection::Initial,
        cid(&CLIENT_DCID),
        ms(0),
        link.id().clone(),
    );
    // Deliver the ClientHello through the native frame operation, including
    // a repeat of the same ranges before the server TLS call reads them.
    for _ in 0..2 {
        for captured in &hello {
            assert_eq!(captured.level, CryptoLevel::Initial);
            let frame = CryptoFrame::new(
                VarIntField::shortest(captured.offset),
                VarIntWidth::shortest(VarInt::try_from(captured.bytes.len()).unwrap()),
                captured.bytes.clone(),
            )
            .unwrap();
            server
                .operate::<ServerLink, ReceiveCrypto<CapturedServer, P>, _, _, _>(
                    &server_link,
                    |needs| receive_crypto::<CapturedServer, P, _>(needs, frame, &packet),
                )
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }
    assert!(server_outer.poll(&mut server).is_pending());
    learn_initial!(
        client,
        Client,
        ClientPath,
        CapturedClient,
        &link,
        Role::Server
    );
    assert!(transfer!(server_capture, client, Client, CapturedClient) > 0);

    assert!(client_outer.poll(&mut client).is_pending());
    assert!(transfer!(client_capture, server, Server, CapturedServer) > 0);
    assert!(server_outer.poll(&mut server).is_pending());
    transfer!(server_capture, client, Client, CapturedClient);
    assert!(client_outer.poll(&mut client).is_pending());

    assert!(completed!(client, Client, CapturedClient));
    assert!(completed!(server, Server, CapturedServer));
    let client_layer = KeyAddress::<Client, Client>::child::<ClientLayer, _>(());
    let server_layer = KeyAddress::<Server, Server>::child::<ServerLayer, _>(());
    assert_eq!(
        client.operate::<ClientLayer, HNil, _, _, _>(&client_layer, |_| ()),
        Ok(Some(()))
    );
    assert_eq!(
        server.operate::<ServerLayer, HNil, _, _, _>(&server_layer, |_| ()),
        Ok(Some(()))
    );

    server
        .operate::<Server, HList![
            Ref<HandshakeConfirmation>,
            Ref<HandshakeDoneSource>,
            Ref<HandshakeKeys<RingBackend>>,
            Ref<CryptoSender<ObservedCryptoSendBuffer>>,
        ], _, _, _>(
            &KeyAddress::here(),
            |hlist_pat![confirmed, done, keys, sender]| {
                assert_eq!(*confirmed, HandshakeConfirmation::Confirmed);
                assert!(done.is_waiting());
                assert!(matches!(keys, HandshakeKeys::Discarded));
                assert!(sender.is_discarded(CryptoLevel::Handshake));
            },
        )
        .unwrap()
        .unwrap();
}
