use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use sakuya_connection::dispatch::ReceivedProtection;
use sakuya_connection::{
    connection_driver::ConnectionComposition,
    kind::{Established, LinkPath},
    start::PartStart,
    v1::{
        confirmation::HandshakeConfirmation,
        dispatch::core_driver::receive_crypto,
        handshake::Started,
        keys::{HandshakeKeys, OneRttKeys},
    },
};
use sakuya_connection_handshake::connection_io::HandshakeIo;
use sakuya_test_support::driving::TestHandshake as _;
use sakuya_var_int::{VarIntField, VarIntWidth};
use sakuya_wire_v1::frame::crypto::CryptoFrame;

use super::*;

choices!(
    pub CapturedServer,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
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
    type Remains = ();
}
impl<Q: nitori_driver::call::Composition>
    sakuya_connection::connection_driver::RetainPart<CapturedClient, P, Q> for watch::Part
{
    fn retain(
        _: &mut nitori_driver::driver::Driver<Q>,
    ) -> sakuya_connection::connection_driver::Retained<()> {
        sakuya_connection::connection_driver::Retained::new()
    }
}
impl PartStart<CapturedServer, P> for watch::Part {}
impl sakuya_connection::connection_driver::PartKeeps<CapturedServer, P> for watch::Part {
    type Remains = ();
}
impl<Q: nitori_driver::call::Composition>
    sakuya_connection::connection_driver::RetainPart<CapturedServer, P, Q> for watch::Part
{
    fn retain(
        _: &mut nitori_driver::driver::Driver<Q>,
    ) -> sakuya_connection::connection_driver::Retained<()> {
        sakuya_connection::connection_driver::Retained::new()
    }
}

pub struct ClientRun;
pub struct ServerRun;
crate::native_composition::native_composition! {
    mod client_views for ClientRun, CapturedClient, P;
    side client;
    watch [watch::Part];
    external [HostHandshake];

    operations {
        handshake_access [HostHandshake] on [kind::Open<Choices, Protocol>] needs [
            Cap<HandshakeBatch<
                Choices, Protocol, Q, ClientOnlyState<common::TestTokenSink, ContinueOnRetry>,
                ZeroRttSending<
                    <Choices as StateMakerChoices>::Crypto,
                    sakuya_connection::protocol::VersionOf<Protocol>,
                >,
                NoNewTokens,
                WriteParametersCapability, ResumeParametersCapability,
            >>
        ];
        learn_peer_id [LearnPeerId] on [kind::SendSide<Choices, Protocol>] needs [List![
            Mut<PeerHandshakeConnectionId>,
            Mut<PathDestinationConnectionIdsOf<Choices>>,
        ]];
    }
}

crate::native_composition::native_composition! {
    mod server_views for ServerRun, CapturedServer, P;
    watch [watch::Part];
    external [HostHandshake];

    operations {
        handshake_access [HostHandshake] on [kind::Open<Choices, Protocol>] needs [Cap<DeclaredHandshakeBatch>];
        learn_peer_id [LearnPeerId] on [kind::SendSide<Choices, Protocol>] needs [List![
            Mut<PeerHandshakeConnectionId>,
            Mut<PathDestinationConnectionIdsOf<Choices>>,
        ]];
        receive_test_crypto [ReceiveTestCrypto] on [kind::LogicalPath<Choices, Protocol>] needs [
            Cap<ReceiveCryptoFrame<Choices, Protocol>>
        ];
    }
}

macro_rules! learn_initial {
    ($driver:expr, $root:ty, $path:ty, $choices:ty, $views:ident, $link:expr, $sender:expr) => {{
        let root = KeyAddress::<$root, $root>::here();
        let path = <$path>::at(SoleLogicalPath);
        let peer = $driver
            .operate(&root, |view: $views::RootView<'_>| {
                *ViewField::<decl::PeerHandshakeConnectionId>::field(&view)
            })
            .unwrap()
            .unwrap();
        let result = $driver
            .operate(&path, |view: $views::LogicalPathView<'_>| {
                let nitori_hetero::list_pat![
                    initial, handshake, one_rtt, early, received, phases, usage,
                ] = view.into_fields::<nitori_hetero::List![
                    decl::InitialKeySlot<sakuya_connection::v1::keys::InitialKeys<AwsLcBackend>>,
                    decl::HandshakeKeys<AwsLcBackend>,
                    decl::OneRttKeys<AwsLcBackend, Duration>,
                    <<$choices as v1::common_choices::V1Choices>::Side as decl::StateSide>::OwnZeroRttKeys<
                        AwsLcBackend, Duration, sakuya_wire_v1::header::V1,
                    >,
                    decl::PathReceiveJournals<Duration>,
                    decl::KeyPhaseNumbers,
                    decl::AeadUsage,
                ]>();
                open_packet::<$choices, _, EmptyPos>(
                    nitori_hetero::list![
                        &*initial, &*handshake, &*one_rtt, &*early, &*received, &*phases, &peer, usage,
                    ],
                    initial_packet($link, $sender, false),
                    Some(sakuya_connection::send_strategy::LinkPathRoleKind::Active),
                )
            })
            .unwrap()
            .unwrap()
            .unwrap();
        let Opening::Opened(opened) = result else {
            panic!("the peer's Initial did not open");
        };
        let side = sakuya_connection::kind::SendSide::<$choices, _>::at(SoleLogicalPath);
        $driver
            .operate_named(|mut operations| {
                operations.learn_peer_id(&side, |nitori_hetero::list_pat![peer, ids]| {
                    note_peer_connection_id::<$choices, EmptyPos, sakuya_wire_v1::header::V1>(
                        nitori_hetero::list![peer, ids],
                        &opened,
                    )
                })
            })
            .unwrap()
            .unwrap()
            .unwrap();
    }};
}

macro_rules! transfer {
    ($capture:expr, $driver:expr, $views:ident, $choices:ty) => {{
        $driver
            .operate(
                &sakuya_connection::kind::Open::<$choices, P>::at(),
                |view: $views::OpenView<'_>| {
                    let receiver = ViewField::<
                        decl::CryptoReceiver<decl::CryptoReceiveBufferOf<$choices>>,
                    >::into_field(view);
                    $capture.deliver(receiver)
                },
            )
            .unwrap()
            .expect("the peer open node exists")
    }};
}

macro_rules! completed {
    ($driver:expr, $views:ident, $choices:ty) => {{
        let driver = &mut $driver;
        let has_exporter = driver
            .operate(
                &sakuya_connection::kind::Open::<$choices, P>::at(),
                |view: $views::OpenView<'_>| {
                    nitori_driver::driver::ViewField::<
                        decl::ConnectionExporter<decl::ExporterOf<$choices>>,
                    >::into_field(view)
                        .exporter()
                        .is_some()
                },
            )
            .unwrap()
            .unwrap_or(false);
        driver
            .operate(
                &KeyAddress::here(),
                |view: $views::RootView<'_>| {
                    let nitori_hetero::list_pat![keys, handle, closed] = view.into_fields::<nitori_hetero::List![
                        decl::OneRttKeys<AwsLcBackend, Duration>,
                        decl::ConnectionHandleStateOf<$choices, P>,
                        decl::CloseReasonRecord<decl::CloseCauseOf<$choices, P>>,
                    ]>();

                    assert!(
                        !closed.is_written(),
                        "handshake closed: {:?}",
                        closed.reason()
                    );
                    matches!(keys, OneRttKeys::Live(_))
                        && has_exporter
                        && handle.latest_layer().is_some()
                },
            )
            .unwrap()
            .unwrap()
    }};
}

#[test]
fn native_client_and_server_complete_their_handshake_through_the_crypto_bridge() {
    common::reset_links();
    advance_to(ms(0));
    let clock = tls_clock();
    let link = TestLink(link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
    let client_args = args::<CapturedClient, P>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        client_receiver,
        &client_routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    let (
        Started {
            connection,
            handshake,
        },
        client_capture,
    ) = CryptoCapture::during_build(|| {
        ClientRun::connection(
            TestClock,
            nitori_hetero::list![client_args, ()],
            SoleLogicalPath,
            link.clone(),
        )
    });
    let mut client =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let mut client_flow = client_configuration(&clock, 1).run_direct(HandshakeIo::new(handshake));
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server_args = args::<CapturedServer, P>(
        v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        server_receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    );
    let (
        Started {
            connection,
            handshake,
        },
        server_capture,
    ) = CryptoCapture::during_build(|| {
        ServerRun::connection(
            TestClock,
            nitori_hetero::list![server_args, ()],
            SoleLogicalPath,
            link.clone(),
        )
    });
    let mut server =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let mut server_flow = server_configuration(&clock).run_direct(HandshakeIo::new(handshake));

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
    // Only the external handshakes run. Neither transport may consume
    // a captured range or send HANDSHAKE_DONE ahead of our assertions.
    let mut client_cx = std::task::Context::from_waker(client_outer.waker());
    let mut server_cx = std::task::Context::from_waker(server_outer.waker());
    assert!(client_flow(&mut client, &mut client_cx).is_pending());
    let path = ServerPath::at(SoleLogicalPath);
    let server_link = ServerPath::below(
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
                .operate_named(|mut operations| {
                    operations.receive_test_crypto(&path, |mut loan| {
                        receive_crypto::<CapturedServer, P>(&mut loan, frame, &packet)
                    })
                })
                .unwrap()
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }
    assert!(server_flow(&mut server, &mut server_cx).is_pending());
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

    assert!(client_flow(&mut client, &mut client_cx).is_pending());
    assert!(transfer!(client_capture, server, server_views, CapturedServer) > 0);
    assert!(server_flow(&mut server, &mut server_cx).is_ready());
    transfer!(server_capture, client, client_views, CapturedClient);
    assert!(client_flow(&mut client, &mut client_cx).is_pending());

    assert!(completed!(client, client_views, CapturedClient));
    assert!(completed!(server, server_views, CapturedServer));
    let client_layer = ClientLayer::at();
    let server_layer = ServerLayer::at();
    assert_eq!(
        server.lend::<Server, sakuya_connection::v1::driver_declarations::Cap<
            sakuya_connection::v1::confirmation::HandshakeConfirmation,
        >, _>(&KeyAddress::here(), |state| state),
        Ok(Some(HandshakeConfirmation::Confirmed))
    );
    assert_eq!(client.operate(&client_layer, |_| ()), Ok(Some(())));
    assert_eq!(server.operate(&server_layer, |_| ()), Ok(Some(())));

    server
        .operate(
            &sakuya_connection::kind::Open::<CapturedServer, P>::at(),
            |view: server_views::OpenView<'_>| {
                let nitori_hetero::list_pat![done, keys, sender] = view
                    .into_fields::<nitori_hetero::List![
                        v1::handshake_done::HandshakeDoneSource,
                        decl::HandshakeKeys<AwsLcBackend>,
                        decl::CryptoSender<decl::CryptoSendBufferOf<CapturedServer>>,
                    ]>();

                assert!(done.is_waiting());
                assert!(matches!(keys, HandshakeKeys::Discarded));
                assert!(sender.is_discarded(CryptoLevel::Handshake));
            },
        )
        .unwrap()
        .unwrap();
}
