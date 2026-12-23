use super::*;
use kasen_handshake::server::handshake::FirstMessage;
use sakuya_test_support::connection_driver::{ReceiveFirstFlight, ServerChoices, ServerDriver};

use kasen_handshake::crypto_stream::CryptoLevel;
use nitori_driver::{driver::ViewField, request::NodeRequest, structure::KeyAddress};
use sakuya_connection::{
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, LinkEntry, LinkPathStart, LogicalPath,
    },
    share::SoleLogicalPath,
    v1::{first_flight::FirstFlightReadState, key_phase::KeyPhaseNumbers},
};
use sakuya_connection_handshake::first_flight::read_first_flight;
use sakuya_datagram_routing_v1::claim::queue::{DatagramDeliveryPoster, DatagramDeliveryQueue};

#[test]
fn abandoning_the_initial_path_start_releases_just_its_receiver() {
    use sakuya_connection::start::PartStarts;

    type Protocol = sakuya_wire::parts::List![v1::Part];
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let poster = receiver.poster();
    let input = args::<ServerChoices, Protocol>(
        v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    );
    let (starts, _config) =
        <Protocol as PartStarts<ServerChoices, Protocol>>::split_inputs(nitori_hetero::list![
            input
        ]);
    let nodes = <Protocol as PartStarts<ServerChoices, Protocol>>::split_starts(starts);
    assert!(!poster.is_closed());
    drop(nodes.initial_path);
    assert!(poster.is_closed());

    let nitori_hetero::list_pat![open] = nodes.open;
    assert!(matches!(open.first_message, FirstMessage::NotRead));
    let nitori_hetero::list_pat![root] = nodes.root;
    assert!(root.initial_keys.is_none());
}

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
    let mut client = first_flight_client(&clock, &client_routing, client_receiver);
    assert!(Outer::new().poll(&mut client).is_pending());
    let sent = common::take_sent();
    assert!(!sent.is_empty(), "the client sent its first flight");
    let flight_bytes: usize = sent.iter().map(|(_, datagram)| datagram.len()).sum();

    let server_link = link();
    let (server_routing, mut server_receiver) = Routing::new(&[client_dcid, cid(&SERVER_CID)]);
    let receiver_poster = server_receiver.poster();
    let initial_ranges = MaxAckRanges::new(core::num::NonZeroUsize::new(7).unwrap());
    let mut read = FirstFlightReadState::<ServerChoices>::new(
        &AwsLcBackend,
        &client_dcid,
        &server_capacities(),
        initial_ranges,
        13,
        48 << 10,
    );
    let datagrams = sent
        .into_iter()
        .map(|(_, payload)| arrived(payload, &server_link));
    let limits = MessageLimits::default();
    assert!(matches!(
        poll_now(read_first_flight::<ServerChoices, Parts, _, _>(
            &mut read,
            datagrams,
            &mut server_receiver,
            limits,
        )),
        Poll::Ready(Ok(()))
    ));
    let hello_len = read.first_client_hello().unwrap().encoded().encoded().len();
    let mut old_args = args::<ServerChoices, ProtocolParts>(
        v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        // Only Initial was in use before acceptance. The host now
        // allows larger handshake messages, including client certificates.
        v1::crypto::CryptoReceiveCapacities::server(limits, true, 32 * 1024, 64 * 1024 + 4)
            .unwrap(),
        FirstFlight::Read(read),
        server_receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    );
    // The first flight keeps its receive history. It must not replace
    // the limits supplied for subsequent arrivals and other spaces.
    old_args.state.max_ack_ranges = MaxAckRanges::DEFAULT;
    old_args.initial_destination_registration = Some(());
    old_args.max_held_inputs = 0;
    old_args.max_held_input_bytes = 0;
    let (start, args) = old_args.into_driver_inputs();
    assert!(matches!(start.open.first_message, FirstMessage::Read(_)));
    assert_eq!(
        args.state.crypto_receive.capacity(CryptoLevel::Initial),
        Some(32 * 1024)
    );
    assert_eq!(
        args.state.crypto_receive.capacity(CryptoLevel::Handshake),
        Some(64 * 1024 + 4)
    );
    assert_eq!(args.state.max_ack_ranges, MaxAckRanges::DEFAULT);
    assert_eq!(args.max_held_inputs, 0);
    assert_eq!(args.max_held_input_bytes, 0);
    let sakuya_connection::kind::BeforeInitialPath {
        mut driver,
        initial,
    } = sakuya_connection::kind::driver_before_initial_path::<ServerDriver, _, _>(
        TestClock,
        nitori_hetero::list![start],
        nitori_hetero::list![args, false, ()],
        ConnectionPriority::Normal,
    );
    assert!(!receiver_poster.is_closed());

    let later_link = link();
    driver
        .run_scoped::<_, ReceiveFirstFlight, _>(
            &sakuya_connection::kind::Open::<ServerChoices, ProtocolParts>::at(),
            |nitori_hetero::list_pat![crypto, requests]| {
                // A fresh receiver would still wait for data at offset zero.
                let following = b"after the ClientHello";
                crypto
                    .receive_frame(
                        CryptoLevel::Initial,
                        VarInt::try_from(hello_len).unwrap(),
                        following,
                    )
                    .unwrap();
                let mut received = Vec::new();
                assert_eq!(crypto.read_into(&mut received), following.len());
                assert_eq!(received.as_slice(), &following[..]);

                // Initial now accepts more at the same read offset. The
                // Handshake window is the one supplied at acceptance.
                let initial_end = hello_len + following.len() + 32 * 1024;
                crypto
                    .receive_frame(
                        CryptoLevel::Initial,
                        VarInt::try_from(initial_end - 1).unwrap(),
                        b"x",
                    )
                    .unwrap();
                assert_eq!(
                    crypto.receive_frame(
                        CryptoLevel::Initial,
                        VarInt::try_from(initial_end).unwrap(),
                        b"x",
                    ),
                    Err(v1::crypto::CryptoFrameError::BufferExceeded {
                        level: CryptoLevel::Initial,
                    })
                );
                crypto
                    .receive_frame(
                        CryptoLevel::Handshake,
                        VarInt::from_u32(64 * 1024 + 3),
                        b"x",
                    )
                    .unwrap();
                assert_eq!(
                    crypto.receive_frame(
                        CryptoLevel::Handshake,
                        VarInt::from_u32(64 * 1024 + 4),
                        b"x",
                    ),
                    Err(v1::crypto::CryptoFrameError::BufferExceeded {
                        level: CryptoLevel::Handshake,
                    })
                );

                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    initial.path.request(SoleLogicalPath),
                ));
                let candidate = |link: &common::TestLinkId, prepayment| LinkPathStart {
                    link: TestLink(link.clone()),
                    role: sakuya_connection::role::LinkPathInitialRole::Candidate {
                        activate_on_validation: false,
                    },
                    peer_switched_local_id: false,
                    amplification_prepayment: prepayment,
                    validation: None,
                    peer_address_may_change: false,
                };
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    initial.link.request(
                        SoleLogicalPath,
                        server_link.clone(),
                        candidate(&server_link, 17),
                    ),
                ));
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::AddLinkPath {
                        path: SoleLogicalPath,
                        link: later_link.clone(),
                        start: candidate(&later_link, 23),
                    },
                ));
            },
        )
        .unwrap()
        .unwrap();

    for (link, credit) in [
        (server_link, flight_bytes as u64 * 3 + 17),
        (later_link, 23),
    ] {
        let address = KeyAddress::<Root, Root>::child::<Entry, _>(link);
        driver
            .operate(&address, |view| {
                let nitori_hetero::list_pat![limit, facts] =
                    view.into_fields::<nitori_hetero::List![
                        v1::amplification::AntiAmplification,
                        v1::link::LinkFacts
                    ]>();
                assert_eq!(limit.credit(facts.validation), Some(credit));
            })
            .unwrap()
            .unwrap();
    }

    let path = Path::at(SoleLogicalPath);
    driver
        .operate(&path, |view| {
            let key_phase = ViewField::<v1::key_phase::KeyPhaseNumbers>::field(&view);
            assert_eq!(*key_phase, KeyPhaseNumbers::new());
            let journals = ViewField::<
                v1::driver_declarations::PathReceiveJournals<std::time::Duration>,
            >::into_field(view);
            let initial = journals
                .spaces_mut()
                .get(sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::Initial)
                .unwrap();
            assert_eq!(initial.ranges()[0].start().get(), 0);
        })
        .unwrap()
        .expect("the first logical path kept its input");
    assert!(!receiver_poster.is_closed());
    driver
        .operate(&KeyAddress::<Root, Root>::here(), |view| {
            let peer = ViewField::<v1::connection_ids::PeerHandshakeConnectionId>::field(&view);
            assert_eq!(peer.get(), Some(cid(&CLIENT_CID)));
        })
        .unwrap()
        .unwrap();
    let is_registered = |driver: &mut nitori_driver::driver::Driver<ServerDriver>| {
        driver
            .operate(&KeyAddress::<Root, Root>::here(), |view| {
                ViewField::<v1::connection_ids::InitialDestinationRegistration<()>>::field(&view)
                    .is_registered()
            })
            .unwrap()
            .unwrap()
    };
    assert!(is_registered(&mut driver));
    driver
        .operate(&KeyAddress::here(), |view| {
            let requests = view.requests;
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::EndLogicalPath(SoleLogicalPath),
            ));
        })
        .unwrap()
        .unwrap();
    drop(driver.take_ended().expect("the path ended"));
    assert!(receiver_poster.is_closed(), "the path owned the receiver");
    assert!(
        !is_registered(&mut driver),
        "the registration ends with the path whose receiver it leads to"
    );
}
