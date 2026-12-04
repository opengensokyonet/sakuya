//! Advance the native server from a ClientHello parsed with its first flight.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{driver::Driver, request::NodeRequest, structure::KeyAddress};
use sakuya_connection::{
    kind::{Connection, ConnectionPriority, ConnectionRequest},
    share::SoleLogicalPath,
    start::PartStart,
    v1::{
        advancing::server_driver::RunServerHandshake,
        first_flight::{FirstFlightReadState, read_first_flight},
    },
};
use sakuya_wire::parts::{In, Next};
use sakuya_wire_v1::transport_parameters::connection_id::InitialSourceConnectionId;

use sakuya_test_support::legacy_handshake::{
    ClientChoices as LegacyClientChoices, Parts as LegacyParts, client_connection,
};

use super::*;

type ProtocolParts = sakuya_wire::parts::List![v1::Part, watch::Part];
type Root = Connection<ServerChoices, ProtocolParts>;

impl PartStart<ServerChoices, ProtocolParts> for watch::Part {}
impl sakuya_connection::connection_driver::PartKeeps<ServerChoices, ProtocolParts> for watch::Part {
    type Kept = ();
}
impl<Q: nitori_driver::call::Composition>
    sakuya_connection::connection_driver::RetainPart<ServerChoices, ProtocolParts, Q>
    for watch::Part
{
    fn retain(_: &mut nitori_driver::driver::Driver<Q>) {}
}

// The 17 v1 slots start with a three-item segment followed by two
// seven-item segments. The watch part contributes no parameters.
type MaxUdp = Next<In<0>>;
type MaxAck = Next<Next<In<1>>>;
type InitialSource = Next<Next<In<5>>>;
type ServerHello = RunServerHandshake<
    ServerChoices,
    ProtocolParts,
    In<0>,
    InitialSource,
    common::TestNewTokenIssuer,
    MaxUdp,
    MaxAck,
>;

pub struct ServerHelloChoices;
crate::native_composition::native_composition! {
    mod views for ServerHelloChoices, ServerChoices, ProtocolParts;
    watch [watch::Part];
    watch_handshake [ServerHello];

    operations {}
}

#[test]
fn the_native_server_writes_its_first_hello_from_the_read_client_flight() {
    common::reset_links();
    advance_to(ms(0));
    let clock = tls_clock();
    let client_dcid = cid(&CLIENT_DCID);
    let client_id = cid(&CLIENT_CID);
    let server_id = cid(&SERVER_CID);
    let (client_routing, client_receiver) = Routing::new(&[client_dcid]);
    let client_args = args::<LegacyClientChoices, LegacyParts>(
        HandshakeStart::new(client_engine(&clock, 1), MessageLimits::default()),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        client_receiver,
        &client_routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    let mut client = client_connection(client_args, link());
    assert!(Outer::new().poll(&mut client).is_pending());
    let sent = common::take_sent();
    assert!(!sent.is_empty(), "the client sent its first flight");

    let server_link = link();
    let (server_routing, mut receiver) = Routing::new(&[client_dcid, server_id]);
    let limits = MessageLimits::default();
    let mut read = FirstFlightReadState::<ServerChoices>::new(
        &RingBackend,
        &client_dcid,
        &server_capacities(),
        MaxAckRanges::DEFAULT,
        16,
    );
    let datagrams = sent
        .into_iter()
        .map(|(_, payload)| arrived(payload, &server_link));
    assert!(matches!(
        poll_now(
            read_first_flight::<ServerChoices, ProtocolParts, _, _, _, _>(
                &mut read,
                datagrams,
                &mut receiver,
                limits,
            )
        ),
        Poll::Ready(Ok(()))
    ));
    let (start, args) = args::<ServerChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&clock), limits),
        v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Read(read),
        receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    assert!(start.first_client_hello.is_some());
    let mut driver = Driver::<ServerHelloChoices>::new(
        TestClock,
        nitori_hetero::list![start, ()],
        nitori_hetero::list![args, (), ()],
        ConnectionPriority::Normal,
    );

    // Building the first logical path transfers the pre-read peer CID
    // into the root before the server validates its transport parameters.
    driver
        .operate(
            &KeyAddress::here(),
            |views::RootView { requests, .. }| {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ));
            },
        )
        .unwrap()
        .unwrap();

    let observe = |driver: &mut Driver<ServerHelloChoices>| {
        driver
            .operate(&KeyAddress::here(), |view: views::RootView<'_>| {
                let nitori_hetero::list_pat![sender, local, peer, closed, keys, early] = view
                    .into_fields::<nitori_hetero::List![
                        decl::CryptoSender<decl::CryptoSendBufferOf<ServerChoices>>,
                        decl::LocalTransportParameters<v1::Part>,
                        decl::PeerTransportParameters<decl::TransportParameterSlots<ProtocolParts>>,
                        decl::CloseReasonRecord<decl::CloseCauseOf<ServerChoices, ProtocolParts>>,
                        decl::HandshakeKeys<RingBackend>,
                        v1::keys::ZeroRttReceiving<RingBackend, Duration>,
                    ]>();

                assert!(!closed.is_written(), "server closed: {:?}", closed.reason());
                let local_id = local
                    .sent()
                    .and_then(|slots| {
                        *sakuya_wire::parts::Lookup::<Option<InitialSourceConnectionId>, _>::get(
                            slots,
                        )
                    })
                    .map(InitialSourceConnectionId::get);
                let peer_id = peer
                    .known()
                    .and_then(|slots| {
                        *sakuya_wire::parts::Lookup::<Option<InitialSourceConnectionId>, _>::get(
                            slots,
                        )
                    })
                    .map(InitialSourceConnectionId::get);
                (
                    sender.has_unsent(CryptoLevel::Initial),
                    local_id,
                    peer_id,
                    keys.send().is_some(),
                    keys.receive().is_some(),
                    matches!(early, v1::keys::ZeroRttReceiving::None),
                )
            })
            .unwrap()
            .expect("the root exists")
    };
    assert_eq!(
        observe(&mut driver),
        (false, None, None, false, false, false)
    );
    let task = Outer::new();
    assert!(task.poll(&mut driver).is_pending());
    assert_eq!(
        observe(&mut driver),
        (true, Some(server_id), Some(client_id), true, true, true)
    );
    type Layer = sakuya_connection::kind::Established<ServerChoices, ProtocolParts>;
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    assert_eq!(driver.operate(&layer, |_| ()), Ok(Some(())));
    assert!(task.poll(&mut driver).is_pending());
    driver
        .operate(&KeyAddress::here(), |view: views::RootView<'_>| {
            let nitori_hetero::list_pat![sender, keys] = view.into_fields::<nitori_hetero::List![
                decl::CryptoSender<decl::CryptoSendBufferOf<ServerChoices>>,
                decl::OneRttKeys<RingBackend, Duration>,
            ]>();

            assert!(sender.has_unsent(CryptoLevel::Handshake));
            assert!(keys.send().is_some());
            assert!(keys.receive().is_none());
        })
        .unwrap()
        .unwrap();
}
