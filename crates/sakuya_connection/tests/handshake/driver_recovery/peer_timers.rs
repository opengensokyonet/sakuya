//! Refresh live recovery timers when peer transport parameters become known.

use sakuya_connection::{
    kind::LinkEntry,
    v1::{
        confirmation::HandshakeConfirmation, recovery::RecoveryPeerLimits,
        spaces::DEFAULT_MAX_ACK_DELAY,
    },
};
use sakuya_recovery_v1::{
    loss_detection::InFlightCharge, packet_number_space::PacketNumberSpaceKind::ApplicationData,
};
use sakuya_wire_v1::packet_number::PacketNumber;

use super::*;

#[test]
fn known_peer_ack_delay_refreshes_the_probe_timeouts_of_all_active_links() {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let args = args::<RecordingChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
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
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        list![start],
        list![args, ()],
        ConnectionPriority::Normal,
    );

    let root = KeyAddress::<Root, Root>::here();
    let links = [link(), link(), link()];
    driver
        .operate_named()
        .path_requests(
            &root,
            |crate::native_composition::PathRequestsLoan {
                 confirmation,
                 root_requests,
                 link_requests,
             }| {
                // Application Data PTO is eligible only after confirmation.
                *confirmation = HandshakeConfirmation::Confirmed;
                root_requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ));
                // The first timeout belongs to the middle recovery. Its
                // peers are in the opposite order from key allocation.
                for (link, rtt) in [
                    (&links[2], ms(30)),
                    (&links[0], ms(10)),
                    (&links[1], ms(20)),
                ] {
                    root_requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLinkPath {
                            path: SoleLogicalPath,
                            link: link.clone(),
                            start: LinkPathStart {
                                link: TestLink(link.clone()),
                                role: LinkPathRole::Active,
                                peer_switched_local_id: false,
                            },
                        },
                    ));
                    let path = KeyAddress::<Root, Root>::below::<Path, _, _>(
                        SoleLogicalPath,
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
    let recoveries = links.each_ref().map(|link| {
        let entry = KeyAddress::<Root, Root>::child::<Entry, _>(link.clone());
        driver
            .operate(
                &entry,
                |LinkEntryView {
                     link_facts: facts, ..
                 }| {
                    facts.validation = AddressValidation::Validated;
                },
            )
            .unwrap()
            .unwrap();
        KeyAddress::<Root, Root>::below::<Path, _, _>(
            SoleLogicalPath,
            KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
                link.clone(),
                KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
            ),
        )
    });
    for (index, recovery) in recoveries.iter().enumerate() {
        driver
            .operate(
                recovery,
                |RecoveryView {
                     loss_detection: losses,
                     link_path_congestion: congestion,
                     ..
                 }| {
                    losses.0.get_mut(ApplicationData).unwrap().accept(
                        PacketNumber::try_from(index as u64).unwrap(),
                        ms(0),
                        true,
                        false,
                        Some(InFlightCharge {
                            bytes: 300,
                            app_limited: false,
                            sent_state: (),
                        }),
                    );
                    congestion.add_in_flight(300);
                },
            )
            .unwrap()
            .unwrap();
    }

    let notify = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate_named()
            .peer_parameters_known(&root, |mut phases| {
                phases.notify(|mut firing| firing.fire(())).unwrap();
            })
            .unwrap()
            .unwrap();
    };
    let deadlines = |driver: &mut Driver<DriverChoices>| {
        recoveries.each_ref().map(|recovery| {
            driver
                .operate(recovery, |view: RecoveryView<'_>| {
                    view.parent
                        .parent
                        .parent
                        .timers
                        .get(&view.wakers.probe_timeout)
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
        .operate(
            &root,
            |RootView {
                 recovery_peer_limits: limits,
                 ..
             }| {
                assert_eq!(*limits, RecoveryPeerLimits::default());
                *limits = RecoveryPeerLimits {
                    max_ack_delay: Some(max_ack_delay),
                    max_udp_payload: Some(1350),
                };
            },
        )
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
                    view.probe_timeout.backoff()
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
