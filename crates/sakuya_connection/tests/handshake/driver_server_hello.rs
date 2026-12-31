//! Advance the native server from a ClientHello parsed with its first flight.

use kasen_handshake::crypto_stream::CryptoLevel;
use kasen_handshake::server::handshake::FirstMessage;
use sakuya_connection::{
    share::SoleLogicalPath,
    v1::{driver_declarations as decl, first_flight::FirstFlightReadState, handshake::Started},
};
use sakuya_connection_handshake::connection_io::HandshakeIo;
use sakuya_connection_handshake::first_flight::read_first_flight;
use sakuya_test_support::driving::TestHandshake as _;
use sakuya_v1_test_server::Protocol as ProtocolParts;
use sakuya_wire_v1::transport_parameters::connection_id::InitialSourceConnectionId;

use super::*;

type ServerHelloChoices = sakuya_v1_test_server::Composition<ServerChoices>;

#[test]
fn the_native_server_writes_its_first_hello_from_the_read_client_flight() {
    common::reset_links();
    advance_to(ms(0));
    let clock = tls_clock();
    let client_dcid = cid(&CLIENT_DCID);
    let client_id = cid(&CLIENT_CID);
    let server_id = cid(&SERVER_CID);
    let (client_routing, client_receiver) = Routing::new(&[client_dcid]);
    let mut client = first_flight_client(&clock, &client_routing, client_receiver);
    assert!(Outer::new().poll(&mut client).is_pending());
    let sent = common::take_sent();
    assert!(!sent.is_empty(), "the client sent its first flight");

    let server_link = link();
    let (server_routing, mut receiver) = Routing::new(&[client_dcid, server_id]);
    let limits = MessageLimits::default();
    let mut read = FirstFlightReadState::<ServerChoices>::new(
        &AwsLcBackend,
        &client_dcid,
        &server_capacities(),
        MaxAckRanges::DEFAULT,
        16,
        64 << 10,
    );
    let datagrams = sent
        .into_iter()
        .map(|(_, payload)| arrived(payload, &server_link));
    assert!(matches!(
        poll_now(read_first_flight::<ServerChoices, ProtocolParts, _, _>(
            &mut read,
            datagrams,
            &mut receiver,
            limits,
        )),
        Poll::Ready(Ok(()))
    ));
    let (start, args) = args::<ServerChoices, ProtocolParts>(
        v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Read(read),
        receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    assert!(matches!(start.open.first_message, FirstMessage::Read(_)));
    // Building the first path transfers the pre-read peer CID into the
    // root before the server validates its transport parameters.
    let Started {
        connection,
        handshake,
    } = sakuya_connection::connection_driver::Connection::<ServerHelloChoices>::start(
        TestClock,
        nitori_hetero::list![start],
        nitori_hetero::list![args, ()],
        SoleLogicalPath,
        TestLink(server_link),
    );
    let mut driver =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let mut flow = server_configuration(&clock).run_direct(HandshakeIo::new(handshake));

    let observe =
        |driver: &mut sakuya_connection::connection_driver::ExclusiveDriver<ServerHelloChoices>| {
            driver
            .operate(&sakuya_connection::kind::Open::<ServerChoices, ProtocolParts>::at(), |view| {
                let nitori_hetero::list_pat![sender, local, peer, closed, keys, early] = view
                    .into_fields::<nitori_hetero::List![
                        decl::CryptoSender<decl::CryptoSendBufferOf<ServerChoices>>,
                        decl::LocalTransportParameters<v1::Part>,
                        decl::PeerTransportParameters<decl::TransportParameterSlots<ProtocolParts>>,
                        decl::CloseReasonRecord<decl::CloseCauseOf<ServerChoices, ProtocolParts>>,
                        decl::HandshakeKeys<AwsLcBackend>,
                        v1::keys::ZeroRttReceiving<AwsLcBackend, Duration>,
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
            .expect("the connection is open")
        };
    assert_eq!(
        observe(&mut driver),
        (false, None, None, false, false, false)
    );
    // Poll only the host handshake. The transport must not take the
    // queued CRYPTO before the test inspects both encryption levels.
    let task = Outer::new();
    let mut cx = std::task::Context::from_waker(task.waker());
    assert!(flow(&mut driver, &mut cx).is_pending());
    assert_eq!(
        observe(&mut driver),
        (true, Some(server_id), Some(client_id), true, true, true)
    );
    type Layer = sakuya_connection::kind::Established<ServerChoices, ProtocolParts>;
    let layer = Layer::at();
    assert_eq!(driver.operate(&layer, |_| ()), Ok(Some(())));
    assert!(flow(&mut driver, &mut cx).is_pending());
    driver
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, ProtocolParts>::at(),
            |view| {
                let nitori_hetero::list_pat![sender, keys] = view
                    .into_fields::<nitori_hetero::List![
                        decl::CryptoSender<decl::CryptoSendBufferOf<ServerChoices>>,
                        decl::OneRttKeys<AwsLcBackend, Duration>,
                    ]>();

                assert!(sender.has_unsent(CryptoLevel::Handshake));
                assert!(keys.send().is_some());
                assert!(keys.receive().is_none());
            },
        )
        .unwrap()
        .unwrap();
}
