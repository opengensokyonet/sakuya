//! Refresh live recovery timers when peer transport parameters become known.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use sakuya_connection::{
    kind::LinkEntry,
    v1::{recovery::RecoveryPeerLimits, spaces::DEFAULT_MAX_ACK_DELAY},
};
use sakuya_recovery_v1::{
    loss_detection::InFlightCharge, packet_number_space::PacketNumberSpaceKind::ApplicationData,
};
use sakuya_wire_v1::packet_number::PacketNumber;

use super::{
    send_recovery::{
        LinkEntryView, LinkNode, Path, ProtocolParts, RecoveryNode, RecoveryView, Root, RootView,
        SendChoices,
    },
    *,
};

#[test]
fn known_peer_ack_delay_refreshes_the_probe_timeouts_of_all_active_links() {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let args = args::<RecordingChoices, ProtocolParts>(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::Validated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    );
    let events = Rc::clone(&args.state.recovery.events);
    let (start, args) = args.into_driver_inputs();
    let sakuya_connection::kind::BeforeInitialPath {
        mut driver,
        initial,
    } = sakuya_connection::kind::driver_before_initial_path::<SendChoices, _, _>(
        TestClock,
        list![start, ()],
        list![args, (), ()],
        ConnectionPriority::Normal,
    );

    let root = KeyAddress::<Root, Root>::here();
    let links = [link(), link(), link()];
    let paths = [
        sakuya_wire::parts::list![0],
        sakuya_wire::parts::list![1],
        sakuya_wire::parts::list![2],
    ];
    let items = [
        (paths[0], &links[2], ms(30)),
        (paths[1], &links[0], ms(10)),
        (paths[2], &links[1], ms(20)),
    ];
    driver
        .operate_named()
        .path_requests(
            &root,
            |nitori_hetero::list_pat![root_requests, link_requests]| {
                // Application Data PTO is eligible only after confirmation.
                root_requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::test_end_handshake(),
                ));
                root_requests.push(NodeRequest::new(
                    root.clone(),
                    initial.path.request(paths[0]),
                ));
                for path in &paths[1..] {
                    root_requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLogicalPath(*path),
                    ));
                }
                // The first timeout belongs to the middle recovery. Its
                // peers are in the opposite order from key allocation.
                let mut first_link = Some(initial.link);
                for (path_key, link, rtt) in items {
                    let start = LinkPathStart {
                        link: TestLink(link.clone()),
                        role: sakuya_connection::role::LinkPathInitialRole::Active,
                        peer_switched_local_id: false,
                        amplification_prepayment: 0,
                        validation: None,
                        peer_address_may_change: false,
                    };
                    let request = match first_link.take() {
                        Some(first) => first.request(path_key, link.clone(), start),
                        None => ConnectionRequest::AddLinkPath {
                            path: path_key,
                            link: link.clone(),
                            start,
                        },
                    };
                    root_requests.push(NodeRequest::new(root.clone(), request));
                    let path = Path::below(
                        path_key,
                        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
                    );
                    link_requests.push(NodeRequest::new(
                        path,
                        LinkPathRequest::AddRecovery(RecoveryStart {
                            initial_rtt: Some(rtt),
                        }),
                    ));
                }
            },
        )
        .unwrap()
        .unwrap();

    type Entry = LinkEntry<RecordingChoices, ProtocolParts>;
    let recoveries = [
        (paths[1], &links[0]),
        (paths[2], &links[1]),
        (paths[0], &links[2]),
    ]
    .map(|(path_key, link)| {
        let entry = KeyAddress::<Root, Root>::child::<Entry, _>(link.clone());
        driver
            .operate(&entry, |view: LinkEntryView<'_>| {
                let facts = ViewField::<decl::LinkFacts>::into_field(view);

                facts.validation = AddressValidation::Validated;
            })
            .unwrap()
            .unwrap();
        Path::below(
            path_key,
            KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
                link.clone(),
                KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
            ),
        )
    });
    for (index, recovery) in recoveries.iter().enumerate() {
        driver
            .operate(recovery, |view: RecoveryView<'_>| {
                let nitori_hetero::list_pat![losses, congestion] = view
                    .into_fields::<nitori_hetero::List![
                        decl::RecoveryLossDetection<RecordingChoices, ProtocolParts>,
                        decl::LinkPathCongestionState<Duration>,
                    ]>();

                losses.0.get_mut(ApplicationData).unwrap().accept(
                    PacketNumber::try_from(index as u64).unwrap(),
                    ms(0),
                    true,
                    false,
                    Some(InFlightCharge {
                        bytes: 300,
                        app_limited: false,
                        path_challenge_past_window: false,
                        sent_state: (),
                    }),
                );
                congestion.add_in_flight(300);
            })
            .unwrap()
            .unwrap();
    }

    let notify = |driver: &mut Driver<SendChoices>| {
        driver
            .operate_named()
            .peer_parameters_known(&root, |mut firing| firing.fire(()))
            .unwrap()
            .unwrap();
    };
    let deadlines = |driver: &mut Driver<SendChoices>| {
        recoveries.each_ref().map(|recovery| {
            driver
                .operate(recovery, |view: RecoveryView<'_>| {
                    let waker = ViewField::<decl::ProbeTimeout<Duration>>::waker(&view);
                    ViewField::<decl::TimerTable<TestClock, ConnectionPriority>>::field(&view)
                        .get(&waker)
                })
                .unwrap()
                .unwrap()
        })
    };
    // Arm the timers with the default delay after seeding the flight records.
    notify(&mut driver);
    let before = deadlines(&mut driver);
    let [Some(first), Some(second), Some(third)] = before else {
        panic!("all three Application Data PTOs must be armed");
    };
    assert!(first < second && second < third);

    let max_ack_delay = ms(75);
    driver
        .operate(&root, |view: RootView<'_>| {
            let limits = ViewField::<decl::RecoveryPeerLimits>::into_field(view);

            assert_eq!(*limits, RecoveryPeerLimits::default());
            *limits = RecoveryPeerLimits {
                max_ack_delay: Some(max_ack_delay),
                max_udp_payload: Some(1350),
            };
        })
        .unwrap()
        .unwrap();
    assert_eq!(deadlines(&mut driver), before);

    notify(&mut driver);
    let increase = max_ack_delay - DEFAULT_MAX_ACK_DELAY;
    assert_eq!(
        deadlines(&mut driver),
        [first, second, third].map(|before| Some(before + increase)),
    );

    // Run earlier wakes before recording what the first PTO lends.
    let first_expiry = first + increase;
    let outer = Outer::new();
    advance_to(first_expiry - ms(1));
    assert!(outer.poll(&mut driver).is_pending());
    events.borrow_mut().clear();
    advance_to(first_expiry);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        recoveries.each_ref().map(|recovery| {
            driver
                .operate(recovery, |view: RecoveryView<'_>| {
                    ViewField::<decl::ProbeTimeout<Duration>>::field(&view).backoff()
                })
                .unwrap()
                .unwrap()
        }),
        [1, 0, 0],
    );
    let expected = FactoryEvent::CongestionLent {
        at: first_expiry,
        peers: vec![links[2].clone(), links[1].clone()],
    };
    let recorded = events.borrow();
    assert!(
        !recorded.is_empty(),
        "the expired recovery must lend congestion"
    );
    for event in recorded.iter() {
        assert_eq!(event, &expected);
    }
}
