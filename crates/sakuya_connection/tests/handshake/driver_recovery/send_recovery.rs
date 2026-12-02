//! Exercise recovery selection and ECN hold in the native send driver's loans.

use nitori_hetero::List;
use sakuya_connection::{
    part::{ConnectionPart, DriverPart},
    share::PathKey,
    start::PartStart,
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::Initial;

use super::*;

type Watch = crate::watch::Part<List![u32]>;
type ProtocolParts = List![v1::Part, Watch];
type Root = Connection<RecordingChoices, ProtocolParts>;
type Path = LogicalPath<RecordingChoices, ProtocolParts>;
type LinkNode = LinkPath<RecordingChoices, ProtocolParts>;
type RecoveryNode = Recovery<RecordingChoices, ProtocolParts>;
type Parts = DriverPartsOf<RecordingChoices, ProtocolParts, SendChoices>;
struct SendChoices;

impl nitori_driver::id::Numbered for Watch {
    type Number = <crate::HandshakeWatchNumber as nitori_driver::id::Numbered>::Number;
}

impl PartStart<RecordingChoices, ProtocolParts> for Watch {}
impl<L> ConnectionPart<RecordingChoices, ProtocolParts, L> for Watch {
    type Args = ();
    type Shares = nitori_hetero::list::List0;
}

macro_rules! test_send_loans {
    (operations [$($callback:tt)+] ($($state:tt)*) ()) => {
        pub(super) fn measure_recovery(
            driver: &mut Driver<SendChoices>,
            at: &KeyAddress<Root, LinkNode>,
        ) -> usize {
            let path = driver
                .run_scoped::<LinkNode, ReadDatagramFacts, _>(at, |path| path)
                .unwrap()
                .expect("the link path has a link entry");
            driver
                .run_scoped::<LinkNode, BorrowSendRecovery, _>(at, |recovery| {
                    let recovery = recovery.expect("the link path has a recovery");
                    let bytes_in_flight = recovery.state.flight.bytes_in_flight();
                    recovery.measure(&path, ms(0));
                    bytes_in_flight
                })
                .unwrap()
                .expect("the link path exists")
        }

        pub(super) fn hold_ecn(
            driver: &mut Driver<SendChoices>,
            at: &KeyAddress<Root, LinkNode>,
        ) -> bool {
            driver
                .run_scoped::<LinkNode, BorrowPlanAndFill, _>(at, |fields| fields.hold_ecn)
                .unwrap()
                .expect("the link path exists")
        }

        $($callback)+! { $($state)* => [] }
    };
}

crate::native_composition::native_composition! {
    mod send_views for SendChoices, RecordingChoices, ProtocolParts, Parts;
    protocol_empty [Watch];
    shares [[crate::native_composition::empty_share]]
    content_empty [DriverPart<Watch, RecordingChoices, ProtocolParts>];
    operations {
        [crate::native_composition::path_requests](SendChoices),
        [test_send_loans](),
    }
}
use send_views::RecoveryView;

struct SendRecoveryFixture {
    driver: Driver<SendChoices>,
    events: Rc<RefCell<Vec<FactoryEvent>>>,
    peers: [TestLinkId; 3],
    current_path: KeyAddress<Root, LinkNode>,
    recoveries: [KeyAddress<Root, RecoveryNode>; 4],
}

fn fixture() -> SendRecoveryFixture {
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
    let mut driver = Driver::<SendChoices>::new(
        TestClock,
        list![start, ()],
        list![args, (), ()],
        ConnectionPriority::Normal,
    );

    let [
        current,
        first_allocated_peer,
        last_allocated_peer,
        off_path_peer,
    ] = [link(), link(), link(), link()];
    let primary: PathKey<ProtocolParts> = list![1];
    let other: PathKey<ProtocolParts> = list![2];
    let root = KeyAddress::<Root, Root>::here();
    let address = |path, link: &TestLinkId| {
        KeyAddress::<Root, Root>::below::<Path, _, _>(
            path,
            KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
        )
    };
    let registered = [
        (&primary, &last_allocated_peer),
        (&primary, &current),
        (&primary, &first_allocated_peer),
        (&other, &off_path_peer),
    ];
    driver
        .operate_named()
        .path_requests(
            &root,
            |crate::native_composition::PathRequestsLoan {
                 root_requests,
                 link_requests,
                 ..
             }| {
                for path in [primary, other] {
                    root_requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLogicalPath(path),
                    ));
                }
                for (path, link) in registered {
                    root_requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLinkPath {
                            path: *path,
                            link: link.clone(),
                            start: LinkPathStart {
                                link: TestLink(link.clone()),
                                role: LinkPathRole::Active,
                                peer_switched_local_id: false,
                            },
                        },
                    ));
                    link_requests.push(NodeRequest::new(
                        address(*path, link),
                        LinkPathRequest::AddRecovery(RecoveryStart {
                            initial_rtt: Some(ms(10)),
                        }),
                    ));
                }
            },
        )
        .unwrap()
        .unwrap();

    let current_path = address(primary, &current);
    let recoveries = [
        (&primary, &current),
        (&primary, &last_allocated_peer),
        (&primary, &first_allocated_peer),
        (&other, &off_path_peer),
    ]
    .map(|(path, link)| {
        KeyAddress::<Root, Root>::below::<Path, _, _>(
            *path,
            KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
                link.clone(),
                KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
            ),
        )
    });
    SendRecoveryFixture {
        driver,
        events,
        peers: [last_allocated_peer, first_allocated_peer, off_path_peer],
        current_path,
        recoveries,
    }
}

#[test]
fn the_sender_measures_its_own_recovery_and_passes_peers_in_tree_order() {
    let SendRecoveryFixture {
        mut driver,
        events,
        peers,
        current_path,
        recoveries,
    } = fixture();
    for (index, recovery) in recoveries.iter().enumerate() {
        driver
            .operate(
                recovery,
                |RecoveryView {
                     link_path_congestion,
                     ..
                 }| {
                    link_path_congestion.add_in_flight(1200 * (index + 1));
                },
            )
            .unwrap()
            .unwrap();
    }
    events.borrow_mut().clear();
    assert_eq!(
        send_views::measure_recovery(&mut driver, &current_path),
        1200
    );
    assert_eq!(
        events.borrow().as_slice(),
        &[FactoryEvent::CongestionLent {
            at: ms(0),
            peers: peers.to_vec(),
        }]
    );
}

#[test]
fn the_sender_holds_ecn_only_for_another_link_on_its_logical_path() {
    let SendRecoveryFixture {
        mut driver,
        current_path,
        recoveries: [current, first_sibling, second_sibling, other_path],
        ..
    } = fixture();
    assert!(!send_views::hold_ecn(&mut driver, &current_path));

    for (recovery, should_hold) in [
        (current, false),
        (first_sibling, true),
        (second_sibling, true),
        (other_path, false),
    ] {
        driver
            .operate(&recovery, |RecoveryView { ecn, .. }| {
                ecn.on_accepted(Initial, EcnMarking::Ect0);
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            send_views::hold_ecn(&mut driver, &current_path),
            should_hold,
            "{recovery:?}"
        );
        driver
            .operate(&recovery, |RecoveryView { ecn, .. }| {
                ecn.on_acknowledged(Initial, 1);
            })
            .unwrap()
            .unwrap();
    }
}
