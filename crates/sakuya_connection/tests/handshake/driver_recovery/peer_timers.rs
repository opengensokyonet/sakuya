//! Refresh live recovery timers when peer transport parameters become known.

use nitori_driver::need::{Ref, WakerOf};
use nitori_driver_timer::TimerTable;
use sakuya_connection::{
    kind::LinkEntry,
    v1::{
        component_events::PeerTransportParametersKnown,
        confirmation::HandshakeConfirmation,
        link::LinkFacts,
        loss_detection::RecoveryLossDetection,
        pto::ProbeTimeout,
        recovery::{LinkPathCongestionState, RecoveryPeerLimits},
        spaces::DEFAULT_MAX_ACK_DELAY,
    },
};
use sakuya_recovery_v1::{
    loss_detection::InFlightCharge, packet_number_space::PacketNumberSpaceKind::ApplicationData,
};
use sakuya_wire_v1::packet_number::PacketNumber;

use super::*;

#[test]
fn known_peer_ack_delay_refreshes_both_active_probe_timeouts() {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<RecordingChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::Validated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        hlist![start],
        hlist![args, ()],
        ConnectionPriority::Normal,
    );

    let root = KeyAddress::<Root, Root>::here();
    let links = [link(), link()];
    type Add = HList![
        Mut<HandshakeConfirmation>,
        Requests<NodeRequest<Root, Root>>,
        Requests<NodeRequest<Root, LinkNode>>,
    ];
    driver
        .operate::<Root, Add, _, _, _>(
            &root,
            |hlist_pat![confirmation, root_requests, link_requests]| {
                // Application Data PTO is eligible only after confirmation.
                *confirmation = HandshakeConfirmation::Confirmed;
                root_requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ));
                for (link, rtt) in links.iter().zip([ms(10), ms(20)]) {
                    root_requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLinkPath {
                            path: SoleLogicalPath,
                            link: link.clone(),
                            start: LinkPathStart {
                                link: Some(TestLink(link.clone())),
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
            .operate::<Entry, Mut<LinkFacts>, _, _, _>(&entry, |facts| {
                facts.validation = AddressValidation::Validated;
            })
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
    type Losses = RecoveryLossDetection<RecordingChoices, ProtocolParts>;
    type Congestion = LinkPathCongestionState<Duration>;
    for (index, recovery) in recoveries.iter().enumerate() {
        driver
            .operate::<RecoveryNode, HList![Mut<Losses>, Mut<Congestion>], _, _, _>(
                recovery,
                |hlist_pat![losses, congestion]| {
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

    type Known = Cap<PeerTransportParametersKnown>;
    let notify = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate::<Root, Known, _, _, _>(&root, |mut known| known.fire(()))
            .unwrap()
            .unwrap();
    };
    type Timers = TimerTable<TestClock, ConnectionPriority>;
    type Pto = ProbeTimeout<Duration>;
    let deadlines = |driver: &mut Driver<DriverChoices>| {
        recoveries.each_ref().map(|recovery| {
            driver
                .operate::<RecoveryNode, HList![Ref<Timers>, WakerOf<Pto>], _, _, _>(
                    recovery,
                    |hlist_pat![timers, waker]| timers.get(&waker),
                )
                .unwrap()
                .unwrap()
        })
    };
    // Arm both timers with the default delay after seeding the flight records.
    notify(&mut driver);
    let before = deadlines(&mut driver);
    let [Some(first), Some(second)] = before else {
        panic!("both Application Data PTOs must be armed");
    };
    assert!(first < second, "the second link has a greater initial RTT");

    let max_ack_delay = ms(75);
    driver
        .operate::<Root, Mut<RecoveryPeerLimits>, _, _, _>(&root, |limits| {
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
        [Some(first + increase), Some(second + increase)]
    );
}
