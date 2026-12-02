use sakuya_test_support::legacy_handshake::{
    ClientChoices as LegacyClientChoices, Parts as LegacyParts, client_connection,
};

use super::*;
use sakuya_test_support::connection_driver::{
    ServerChoices, ServerDriver, ServerLinkEntryView, ServerLogicalPathView, ServerRootView,
};

use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{driver::Driver, request::NodeRequest, structure::KeyAddress};
use sakuya_connection::{
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, LinkEntry, LinkPathStart, LogicalPath,
    },
    share::SoleLogicalPath,
    v1::{
        first_flight::{FirstFlightReadState, read_first_flight},
        key_phase::KeyPhaseNumbers,
    },
};
use sakuya_datagram_routing_v1::claim::queue::{DatagramDeliveryPoster, DatagramDeliveryQueue};

#[test]
fn the_driver_keeps_the_read_first_flight_and_moves_the_initial_receiver_to_the_path() {
    type ProtocolParts = sakuya_wire::parts::List![v1::Part];
    type Root = Connection<ServerChoices, ProtocolParts>;
    type Entry = LinkEntry<ServerChoices, ProtocolParts>;
    type Path = LogicalPath<ServerChoices, ProtocolParts>;

    common::reset_links();
    advance_to(ms(0));
    let clock = tls_clock();
    let client_dcid = cid(&CLIENT_DCID);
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
    let flight_bytes: usize = sent.iter().map(|(_, datagram)| datagram.len()).sum();

    let server_link = link();
    let (server_routing, mut server_receiver) = Routing::new(&[client_dcid, cid(&SERVER_CID)]);
    let receiver_poster = server_receiver.poster();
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
    let limits = MessageLimits::default();
    assert!(matches!(
        poll_now(read_first_flight::<ServerChoices, Parts, _, _, _, _>(
            &mut read,
            datagrams,
            &mut server_receiver,
            limits,
        )),
        Poll::Ready(Ok(()))
    ));
    let hello_len = read.first_client_hello().unwrap().encoded().encoded().len();
    let old_args = args::<ServerChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&clock), limits),
        v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Read(read),
        server_receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    );
    let (start, args) = old_args.into_driver_inputs();
    assert!(start.first_client_hello.is_some());
    let mut driver = Driver::<ServerDriver>::new(
        TestClock,
        nitori_hetero::list![start],
        nitori_hetero::list![args, false, ()],
        ConnectionPriority::Normal,
    );
    assert!(!receiver_poster.is_closed());

    let later_link = link();
    driver
        .operate(
            &KeyAddress::here(),
            |ServerRootView {
                 crypto_receiver: crypto,
                 first_flight: first,
                 requests,
                 ..
             }| {
                // A fresh receiver would still wait for data at offset zero.
                let following = b"after the ClientHello";
                crypto
                    .receive_frame(
                        CryptoLevel::Initial,
                        VarInt::try_from(hello_len).unwrap(),
                        Bytes::from_static(following),
                    )
                    .unwrap();
                let mut received = Vec::new();
                assert_eq!(crypto.read_into(&mut received), following.len());
                assert_eq!(received.as_slice(), &following[..]);

                let journals = first.take_initial_journals().unwrap();
                assert_eq!(journals.ranges()[0].start().get(), 0);
                assert!(first.take_initial_journals().is_none());
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ));
                for link in [&server_link, &later_link] {
                    requests.push(NodeRequest::new(
                        KeyAddress::here(),
                        ConnectionRequest::AddLinkPath {
                            path: SoleLogicalPath,
                            link: link.clone(),
                            start: LinkPathStart {
                                link: Some(TestLink(link.clone())),
                                role: LinkPathRole::Candidate,
                                peer_switched_local_id: false,
                            },
                        },
                    ));
                }
            },
        )
        .unwrap()
        .unwrap();

    for (link, credit) in [(server_link, flight_bytes as u64 * 3), (later_link, 0)] {
        let address = KeyAddress::<Root, Root>::child::<Entry, _>(link);
        driver
            .operate(
                &address,
                |ServerLinkEntryView {
                     anti_amplification: limit,
                     link_facts: facts,
                     ..
                 }| {
                    assert_eq!(limit.credit(facts.validation), Some(credit));
                },
            )
            .unwrap()
            .unwrap();
    }

    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    driver
        .operate(
            &path,
            |ServerLogicalPathView {
                 path_input: _,
                 key_phase_numbers: key_phase,
                 ..
             }| { assert_eq!(*key_phase, KeyPhaseNumbers::new()) },
        )
        .unwrap()
        .expect("the first logical path kept its input");
    assert!(!receiver_poster.is_closed());
    driver
        .operate(
            &KeyAddress::here(),
            |ServerRootView {
                 peer_handshake_connection_id: peer,
                 requests,
                 ..
             }| {
                assert_eq!(peer.get(), Some(cid(&CLIENT_CID)));
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::EndLogicalPath(SoleLogicalPath),
                ));
            },
        )
        .unwrap()
        .unwrap();
    assert!(receiver_poster.is_closed(), "the path owned the receiver");
}
