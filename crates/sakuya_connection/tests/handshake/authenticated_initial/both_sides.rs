use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use sakuya_connection::dispatch::ReceivedProtection;
use sakuya_connection::{
    kind::{Established, LinkPath},
    part::TransportParameterPosition,
    start::PartStart,
    v1::{
        advancing::{client_driver::RunClientHandshake, server_driver::RunServerHandshake},
        confirmation::HandshakeConfirmation,
        dispatch::core_driver::receive_crypto,
        keys::{HandshakeKeys, OneRttKeys},
        parameters::NoParameters,
    },
};
use sakuya_var_int::{VarIntField, VarIntWidth};
use sakuya_wire::parts::In;
use sakuya_wire_v1::{
    frame::crypto::CryptoFrame,
    transport_parameters::{
        connection_id::{
            InitialSourceConnectionId, OriginalDestinationConnectionId, RetrySourceConnectionId,
        },
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni, InitialMaxStreamsBidi,
            InitialMaxStreamsUni, MaxAckDelay, MaxUdpPayloadSize,
        },
    },
};

use super::*;

choices!(
    pub CapturedServer,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents,
    sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>,
    v1::streams::owned::OwnedStreamSetFamily,
    ObservedCryptoSendBuffer
);

type P = sakuya_wire::parts::List![v1::Part, watch::Part];
type Client = Connection<CapturedClient, P>;
type Server = Connection<CapturedServer, P>;
type ClientPath = LogicalPath<CapturedClient, P>;
type ServerPath = LogicalPath<CapturedServer, P>;
type ClientLayer = Established<CapturedClient, P>;
type ServerLayer = Established<CapturedServer, P>;

impl PartStart<CapturedClient, P> for watch::Part {}
impl sakuya_connection::connection_driver::PartKeeps<CapturedClient, P> for watch::Part {
    type Kept = ();
}
impl<Q: nitori_driver::call::Composition>
    sakuya_connection::connection_driver::RetainPart<CapturedClient, P, Q> for watch::Part
{
    fn retain(_: &mut nitori_driver::driver::Driver<Q>) {}
}
impl PartStart<CapturedServer, P> for watch::Part {}
impl sakuya_connection::connection_driver::PartKeeps<CapturedServer, P> for watch::Part {
    type Kept = ();
}
impl<Q: nitori_driver::call::Composition>
    sakuya_connection::connection_driver::RetainPart<CapturedServer, P, Q> for watch::Part
{
    fn retain(_: &mut nitori_driver::driver::Driver<Q>) {}
}
type ParamIndex<Param> = <P as TransportParameterPosition<v1::Part, Param>>::Index;
type MaxUdp = ParamIndex<MaxUdpPayloadSize>;
type MaxAck = ParamIndex<MaxAckDelay>;
type InitialSource = ParamIndex<InitialSourceConnectionId>;
type OriginalDestination = ParamIndex<OriginalDestinationConnectionId>;
type RetrySource = ParamIndex<RetrySourceConnectionId>;
type Check = sakuya_wire::parts::List![
    ((
        ParamIndex<ActiveConnectionIdLimit>,
        ParamIndex<InitialMaxData>,
        ParamIndex<InitialMaxStreamDataBidiLocal>,
        ParamIndex<InitialMaxStreamDataBidiRemote>,
        ParamIndex<InitialMaxStreamDataUni>,
        ParamIndex<InitialMaxStreamsBidi>,
        ParamIndex<InitialMaxStreamsUni>,
    ),),
    NoParameters
];
type ClientCall = RunClientHandshake<
    CapturedClient,
    P,
    In<0>,
    InitialSource,
    OriginalDestination,
    RetrySource,
    MaxUdp,
    MaxAck,
    Check,
>;
type ServerCall = RunServerHandshake<
    CapturedServer,
    P,
    In<0>,
    InitialSource,
    common::TestNewTokenIssuer,
    MaxUdp,
    MaxAck,
>;

pub struct ClientRun;
pub struct ServerRun;
crate::native_composition::native_composition! {
    mod client_views for ClientRun, CapturedClient, P;
    side client;
    watch [watch::Part];
    watch_handshake [ClientCall];

    operations {}
}

crate::native_composition::native_composition! {
    mod server_views for ServerRun, CapturedServer, P;
    watch [watch::Part];
    watch_handshake [ServerCall];

    operations {
        receive_test_crypto [ReceiveTestCrypto] on [kind::LogicalPath<Choices, Protocol>] needs [
            Cap<ReceiveCryptoFrame<Choices, Protocol>>
        ];
    }
}

macro_rules! learn_initial {
    ($driver:expr, $root:ty, $path:ty, $choices:ty, $views:ident, $link:expr, $sender:expr) => {{
        let root = KeyAddress::<$root, $root>::here();
        let path = KeyAddress::<$root, $root>::child::<$path, _>(SoleLogicalPath);
        $driver
            .operate(&root, |$views::RootView { requests, .. }| {
                requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ))
            })
            .unwrap()
            .unwrap();
        let result = $driver
            .operate(&path, |view: $views::LogicalPathView<'_>| {
                let nitori_hetero::list_pat![
                    initial, handshake, one_rtt, early, received, phases, peer, usage,
                ] = view.into_fields::<nitori_hetero::List![
                    decl::InitialKeys<AwsLcBackend>,
                    decl::HandshakeKeys<AwsLcBackend>,
                    decl::OneRttKeys<AwsLcBackend, Duration>,
                    <<$choices as v1::common_choices::V1Choices>::Side as decl::StateSide>::OwnZeroRttKeys<
                        AwsLcBackend, Duration,
                    >,
                    decl::PathReceiveJournals<Duration>,
                    decl::KeyPhaseNumbers,
                    decl::PeerHandshakeConnectionId,
                    decl::AeadUsage,
                ]>();
                open_packet::<$choices, _, EmptyPos>(
                    nitori_hetero::list![
                        &*initial, &*handshake, &*one_rtt, &*early, &*received, &*phases, &*peer, usage,
                    ],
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
            .operate(&path, |view: $views::LogicalPathView<'_>| {
                note_peer_connection_id::<$choices, EmptyPos>(
                    view.into_fields::<nitori_hetero::List![
                        decl::PeerHandshakeConnectionId, decl::ConnectionIdsOf<$choices>,
                    ]>(),
                    &opened,
                )
            })
            .unwrap()
            .unwrap();
    }};
}

macro_rules! transfer {
    ($capture:expr, $driver:expr, $views:ident, $choices:ty) => {{
        $driver
            .operate(&KeyAddress::here(), |view: $views::RootView<'_>| {
                let receiver = ViewField::<
                    decl::CryptoReceiver<decl::CryptoReceiveBufferOf<$choices>>,
                >::into_field(view);
                $capture.deliver(receiver)
            })
            .unwrap()
            .expect("the peer root exists")
    }};
}

macro_rules! completed {
    ($driver:expr, $views:ident, $choices:ty) => {
        $driver
            .operate(
                &KeyAddress::here(),
                |view: $views::RootView<'_>| {
                    let nitori_hetero::list_pat![keys, exporter, handle, closed] = view.into_fields::<nitori_hetero::List![
                        decl::OneRttKeys<AwsLcBackend, Duration>,
                        decl::ConnectionExporter<decl::ExporterOf<$choices>>,
                        decl::ConnectionHandleStateOf<$choices, P>,
                        decl::CloseReasonRecord<decl::CloseCauseOf<$choices, P>>,
                    ]>();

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
            nitori_hetero::list![client_start, ()],
            nitori_hetero::list![client_args, (), ()],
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
            nitori_hetero::list![server_start, ()],
            nitori_hetero::list![server_args, (), ()],
            ConnectionPriority::Normal,
        )
    });

    let link = TestLink(link());
    learn_initial!(
        server,
        Server,
        ServerPath,
        CapturedServer,
        server_views,
        &link,
        Role::Client
    );
    let client_outer = Outer::new();
    let server_outer = Outer::new();
    assert!(client_outer.poll(&mut client).is_pending());
    let root = KeyAddress::<Server, Server>::here();
    let path = KeyAddress::<Server, Server>::child::<ServerPath, _>(SoleLogicalPath);
    server
        .operate(&root, |server_views::RootView { requests, .. }| {
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path: SoleLogicalPath,
                    link: link.id().clone(),
                    start: LinkPathStart {
                        link: link.clone(),
                        role: LinkPathRole::Active,
                        peer_switched_local_id: false,
                    },
                },
            ));
        })
        .unwrap()
        .unwrap();
    let server_link = KeyAddress::<Server, Server>::below::<ServerPath, _, _>(
        SoleLogicalPath,
        KeyAddress::<ServerPath, ServerPath>::child::<LinkPath<CapturedServer, P>, _>(
            link.id().clone(),
        ),
    );
    server.operate(&server_link, |_| ()).unwrap().unwrap();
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
                &captured.bytes[..],
            )
            .unwrap();
            server
                .operate_named()
                .receive_test_crypto(&path, |mut loan| {
                    receive_crypto::<CapturedServer, P>(&mut loan, frame, &packet)
                })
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
        client_views,
        &link,
        Role::Server
    );
    assert!(transfer!(server_capture, client, client_views, CapturedClient) > 0);

    assert!(client_outer.poll(&mut client).is_pending());
    assert!(transfer!(client_capture, server, server_views, CapturedServer) > 0);
    assert!(server_outer.poll(&mut server).is_pending());
    transfer!(server_capture, client, client_views, CapturedClient);
    assert!(client_outer.poll(&mut client).is_pending());

    assert!(completed!(client, client_views, CapturedClient));
    assert!(completed!(server, server_views, CapturedServer));
    let client_layer = KeyAddress::<Client, Client>::child::<ClientLayer, _>(());
    let server_layer = KeyAddress::<Server, Server>::child::<ServerLayer, _>(());
    assert_eq!(client.operate(&client_layer, |_| ()), Ok(Some(())));
    assert_eq!(server.operate(&server_layer, |_| ()), Ok(Some(())));

    server
        .operate(&KeyAddress::here(), |view: server_views::RootView<'_>| {
            let nitori_hetero::list_pat![confirmed, done, keys, sender] = view
                .into_fields::<nitori_hetero::List![
                    decl::HandshakeConfirmation,
                    v1::handshake_done::HandshakeDoneSource,
                    decl::HandshakeKeys<AwsLcBackend>,
                    decl::CryptoSender<decl::CryptoSendBufferOf<CapturedServer>>,
                ]>();

            assert_eq!(*confirmed, HandshakeConfirmation::Confirmed);
            assert!(done.is_waiting());
            assert!(matches!(keys, HandshakeKeys::Discarded));
            assert!(sender.is_discarded(CryptoLevel::Handshake));
        })
        .unwrap()
        .unwrap();
}
