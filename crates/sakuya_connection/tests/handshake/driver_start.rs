use super::*;

use frunk_core::{hlist, hlist_pat};
use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{
    driver::Driver,
    need::{Mut, Ref, Requests},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, LinkEntry, LinkPathStart, LogicalPath,
    },
    part::DriverPartsOf,
    share::SoleLogicalPath,
    v1::{
        amplification::AntiAmplification,
        connection_ids::PeerHandshakeConnectionId,
        crypto::CryptoReceiver,
        first_flight::{FirstFlightReadState, FirstFlightStart, read_first_flight},
        input::LogicalPathInput,
        key_phase::KeyPhaseNumbers,
        link::LinkFacts,
        state_choices::CryptoReceiveBufferOf,
    },
};
use sakuya_datagram_routing_v1::claim::queue::{DatagramDeliveryPoster, DatagramDeliveryQueue};

#[test]
fn the_driver_keeps_the_read_first_flight_and_moves_the_initial_receiver_to_the_path() {
    type ProtocolParts = HList![v1::Part];
    type Root = Connection<ServerChoices, ProtocolParts>;
    type Entry = LinkEntry<ServerChoices, ProtocolParts>;
    type Path = LogicalPath<ServerChoices, ProtocolParts>;
    type DriverParts = DriverPartsOf<ServerChoices, ProtocolParts, DriverChoices>;
    struct DriverChoices;
    nitori_driver::composition!(impl for DriverChoices: Root, DriverParts, TestClock, ConnectionPriority);

    common::reset_links();
    advance_to(ms(0));
    let clock = tls_clock();
    let client_dcid = cid(&CLIENT_DCID);
    let (client_routing, client_receiver) = Routing::new(&[client_dcid]);
    let client_args = args::<ClientChoices, Parts>(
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
        poll_now(read_first_flight::<ServerChoices, Parts, _, _, _, _, _>(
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
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        hlist![start],
        hlist![args, ()],
        ConnectionPriority::Normal,
    );
    assert!(!receiver_poster.is_closed());

    let later_link = link();
    type RootNeeds = HList![
        Mut<CryptoReceiver<CryptoReceiveBufferOf<ServerChoices>>>,
        Mut<FirstFlightStart<ServerChoices>>,
        Requests<NodeRequest<Root, Root>>,
    ];
    driver
        .operate::<Root, RootNeeds, _, _, _>(
            &KeyAddress::here(),
            |hlist_pat![crypto, first, requests]| {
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
            .operate::<Entry, HList![Ref<AntiAmplification>, Ref<LinkFacts>], _, _, _>(
                &address,
                |hlist_pat![limit, facts]| {
                    assert_eq!(limit.credit(facts.validation), Some(credit));
                },
            )
            .unwrap()
            .unwrap();
    }

    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    driver
        .operate::<Path, HList![
            Ref<LogicalPathInput<TestLink, TestReceiver>>,
            Ref<KeyPhaseNumbers>
        ], _, _, _>(&path, |hlist_pat![_, key_phase]| {
            assert_eq!(*key_phase, KeyPhaseNumbers::new())
        })
        .unwrap()
        .expect("the first logical path kept its input");
    assert!(!receiver_poster.is_closed());
    type Ending = HList![
        Ref<PeerHandshakeConnectionId>,
        Requests<NodeRequest<Root, Root>>
    ];
    driver
        .operate::<Root, Ending, _, _, _>(&KeyAddress::here(), |hlist_pat![peer, requests]| {
            assert_eq!(peer.get(), Some(cid(&CLIENT_CID)));
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::EndLogicalPath(SoleLogicalPath),
            ));
        })
        .unwrap()
        .unwrap();
    assert!(receiver_poster.is_closed(), "the path owned the receiver");
}
