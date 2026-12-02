//! Build both recovery layers through the actual version 1 shares.
use std::{cell::RefCell, fmt::Debug, rc::Rc, time::Duration};

use kasen_handshake::message::MessageLimits;
use nitori_driver::{driver::Driver, request::NodeRequest, structure::KeyAddress};
use nitori_hetero::list;
use sakuya_connection::{
    clock::ConnectionChoices,
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, LinkPath, LinkPathRequest,
        LinkPathStart, LogicalPath, Recovery, RecoveryStart,
    },
    layer::NodeKey,
    part::DriverPartsOf,
    role::LinkPathRole,
    share::SoleLogicalPath,
    v1::{
        self, MakerChoices,
        advancing::HandshakeStart,
        amplification::AddressValidation,
        common_choices::{CommonHostChoices, V1Choices},
        first_flight::FirstFlight,
        new_token::ServerOnlyStart,
        recovery::OtherCongestionParts,
        state_choices::{StateHostChoices, StateMakerChoices},
    },
};
use sakuya_link::Link;
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::{
    congestion::CongestionController,
    factory::{
        LendCongestion, NewRenoRecoveryFactory, NewRenoRecoveryFactoryConfig, PacedNewReno,
        RecoveryFactory,
    },
    pacing::{Pacer, PacingInput},
    pmtu::{PmtuPolicy, PmtuProbeFailure},
};

use super::{
    CLIENT_DCID, Outer, Routing, SERVER_CID, ServerChoices, TestClock, TestLink, TestReceiver,
    advance_to, args, cid, common, first_local, link, ms, server_capacities, server_engine,
    tls_clock,
};
use common::TestLinkId;

#[derive(Debug, PartialEq, Eq)]
enum FactoryEvent {
    Constructed,
    Created {
        link: TestLinkId,
        initial_rtt: Option<Duration>,
    },
    CongestionLent {
        at: Duration,
        peers: Vec<TestLinkId>,
    },
    PmtuDeadline {
        link: TestLinkId,
        at: Duration,
    },
}

#[derive(Clone, Default)]
struct RecordingConfig {
    inner: NewRenoRecoveryFactoryConfig,
    events: Rc<RefCell<Vec<FactoryEvent>>>,
}

struct RecordingFactory<V> {
    inner: NewRenoRecoveryFactory<V>,
    events: Rc<RefCell<Vec<FactoryEvent>>>,
}

struct RecordingPmtu {
    link: TestLinkId,
    deadline: Option<Duration>,
    events: Rc<RefCell<Vec<FactoryEvent>>>,
}

impl PmtuPolicy<TestLink> for RecordingPmtu {
    fn conclusion(&self) -> usize {
        1200
    }

    fn on_datagram_start(&mut self, _: &TestLink, _: Option<usize>) -> bool {
        false
    }

    fn probe_size(&self) -> Option<usize> {
        None
    }

    fn on_probe_acked(&mut self, _: usize, _: Duration) -> bool {
        false
    }

    fn on_probe_failed(&mut self, _: usize, _: PmtuProbeFailure, _: Duration) -> bool {
        false
    }

    fn on_packets(
        &mut self,
        _: impl Iterator<Item = usize>,
        _: impl Iterator<Item = usize>,
        _: Duration,
    ) -> bool {
        false
    }

    fn next_deadline(&self) -> Option<Duration> {
        self.deadline
    }

    fn on_deadline(&mut self, now: Duration) -> bool {
        let deadline = self.deadline.take().expect("the policy had a deadline");
        assert!(now >= deadline);
        self.events.borrow_mut().push(FactoryEvent::PmtuDeadline {
            link: self.link.clone(),
            at: now,
        });
        true
    }
}

impl<V> RecoveryFactory<TestLink> for RecordingFactory<V> {
    type Config = RecordingConfig;
    type Via = V;
    type Rtt = <NewRenoRecoveryFactory<V> as RecoveryFactory<TestLink>>::Rtt;
    type CongestionPart = <NewRenoRecoveryFactory<V> as RecoveryFactory<TestLink>>::CongestionPart;
    type Pmtu = RecordingPmtu;

    fn new(config: &RecordingConfig) -> Self {
        config.events.borrow_mut().push(FactoryEvent::Constructed);
        Self {
            inner: RecoveryFactory::<TestLink>::new(&config.inner),
            events: Rc::clone(&config.events),
        }
    }

    fn create(
        &mut self,
        link: &TestLink,
        initial_rtt: Option<Duration>,
    ) -> (Self::Rtt, Self::CongestionPart, Self::Pmtu) {
        self.events.borrow_mut().push(FactoryEvent::Created {
            link: link.id().clone(),
            initial_rtt,
        });
        let (rtt, mut congestion, _) = self.inner.create(link, initial_rtt);
        if let Some(smoothed_rtt) = initial_rtt {
            let window = congestion.window();
            congestion.refill(
                Duration::ZERO,
                PacingInput {
                    window,
                    smoothed_rtt,
                    max_datagram_size: 1200,
                },
            );
            congestion.on_charged(congestion.allowance());
        }
        let pmtu = RecordingPmtu {
            link: link.id().clone(),
            deadline: Some(ms(40)),
            events: Rc::clone(&self.events),
        };
        (rtt, congestion, pmtu)
    }
}

type TestPeers<'a> = OtherCongestionParts<'a, SoleLogicalPath, TestLinkId, PacedNewReno<Duration>>;

impl<'p, V> LendCongestion<Duration, TestPeers<'p>> for RecordingFactory<V>
where
    NewRenoRecoveryFactory<V>: LendCongestion<Duration, TestPeers<'p>>,
{
    type Part = <NewRenoRecoveryFactory<V> as LendCongestion<Duration, TestPeers<'p>>>::Part;
    type SentState =
        <NewRenoRecoveryFactory<V> as LendCongestion<Duration, TestPeers<'p>>>::SentState;
    type LossState =
        <NewRenoRecoveryFactory<V> as LendCongestion<Duration, TestPeers<'p>>>::LossState;
    type Access<'a>
        = <NewRenoRecoveryFactory<V> as LendCongestion<Duration, TestPeers<'p>>>::Access<'a>
    where
        Self: 'a,
        TestPeers<'p>: 'a;

    fn lend<'a>(
        &'a mut self,
        this: &'a mut Self::Part,
        others: &'a TestPeers<'p>,
    ) -> Self::Access<'a> {
        let mut peers = Vec::new();
        others.each(|key, _, _| {
            let NodeKey::Recovery(SoleLogicalPath, peer) = key else {
                panic!("congestion peers are recovery nodes");
            };
            peers.push(peer.clone());
        });
        self.events.borrow_mut().push(FactoryEvent::CongestionLent {
            at: common::now(),
            peers,
        });
        self.inner.lend(this, others)
    }

    fn next_deadline(&self, this: &Self::Part) -> Option<Duration> {
        self.inner.next_deadline(this)
    }
}

struct RecordingChoices;
impl ConnectionChoices for RecordingChoices {
    type Clock = TestClock;
    type Link = TestLink;
}
impl V1Choices for RecordingChoices {
    type Side = <ServerChoices as V1Choices>::Side;
    type Host = Self;
}
impl StateMakerChoices for RecordingChoices {
    type Crypto = RingBackend;
    type ResetTokenRegistry = common::TestResetTokenRegistry;
    type ConnectionIdIssuer = common::TestConnectionIdIssuer;
}
impl MakerChoices for RecordingChoices {
    type Receiver = TestReceiver;
}
impl CommonHostChoices<RecordingChoices> for RecordingChoices {
    type ApplicationError = common::AppClose;
    type ImmediateClosePolicy = common::TestImmediateClosePolicy;
}
impl StateHostChoices<RecordingChoices> for RecordingChoices {
    type Recovery<V: Clone + Eq + Debug + 'static> = RecordingFactory<V>;
    type DestinationConnectionIds = common::TestDestinationConnectionIds;
    type LocalConnectionIds = common::TestLocalConnectionIds;
    type MigrationPolicy = common::TestMigrationPolicy;
}

type ProtocolParts = sakuya_wire::parts::List![v1::Part];
type Root = Connection<RecordingChoices, ProtocolParts>;
type Path = LogicalPath<RecordingChoices, ProtocolParts>;
type LinkNode = LinkPath<RecordingChoices, ProtocolParts>;
type RecoveryNode = Recovery<RecordingChoices, ProtocolParts>;
type DriverParts = DriverPartsOf<RecordingChoices, ProtocolParts, DriverChoices>;
struct DriverChoices;

macro_rules! recovery_operations {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [BorrowTestLinkRole] [&'a mut LinkPathRole<Duration>] on [LinkNode] {
                    |root, at, context| {
                        Some(<$q as nitori_driver::driver::OperationView<LinkNode>>::view(root, at, context)?.role)
                    }
                }
                scoped set_link_role [SetLinkRole] [SetLinkRoleLoan<'a>] on [LinkNode] {
                    phases { role => [BorrowTestLinkRole], changed => [FireLinkPathRoleChanged] }
                }
                scoped [BorrowTestInitialKeys] [&'a mut v1::keys::InitialKeys<RingBackend>] on [Root] {
                    |root, at, context| {
                        Some(<$q as nitori_driver::driver::OperationView<Root>>::view(root, at, context)?.initial_keys)
                    }
                }
                scoped discard_initial_keys [DiscardInitialKeys] [DiscardInitialKeysLoan<'a>] on [Root] {
                    phases { keys => [BorrowTestInitialKeys], discarded => [FireInitialKeysDiscarded] }
                }
                scoped peer_parameters_known [PeerParametersKnown] [PeerParametersKnownLoan<'a>] on [Root] {
                    phases { notify => [FirePeerTransportParametersKnown] }
                }
                scoped receive_ack [ReceiveAck] [ReceiveAckLoan<'a>] on [Path] {
                    phases { run => [AckOperation] }
                }
                scoped receive_path_validation [ReceivePathValidation] [ReceivePathValidationLoan<'a>] on [Path] {
                    phases { run => [ReceivePathValidationFrames] }
                }
                scoped request_link_path [TestLinkAdmission] [TestLinkAdmissionLoan<'a>] on [Path] {
                    phases { run => [AdmitReceiveLink] }
                }
                scoped evaluate_datagram [TestDatagramConditions] [TestDatagramConditionsLoan<'a>] on [LinkNode] {
                    phases { run => [LinkPathSendWork] }
                }
                scoped [BorrowEarlyDataSeed] [
                    (&'a mut v1::keys::ZeroRttReceiving<RingBackend, Duration>, &'a mut v1::idle::IdleTimeout<Duration>)
                ] on [Root] {
                    |root, at, context| {
                        let view = <$q as nitori_driver::driver::OperationView<Root>>::view(root, at, context)?;
                        Some((view.own_zero_rtt_keys, view.idle_timeout))
                    }
                }
                scoped seed_early_data [SeedEarlyData] [SeedEarlyDataLoan<'a>] on [Root] {
                    phases { fields => [BorrowEarlyDataSeed], installed => [FireZeroRttKeysInstalled] }
                }
                scoped begin_zero_rtt_retirement [RetireTestEarlyKeys] [
                    nitori_driver::need::View<'a,
                        v1::keys::BeginZeroRttRetirement<RecordingChoices, ProtocolParts>,
                        nitori_driver::need::EmptyPos,
                    >
                ] on [Root] {
                    |root, _at, context| {
                        let root = root.into_parts();
                        use nitori_driver::{
                            driver::{child_storage_ref, root_context, waker_source},
                            };
                        use nitori_hetero::list_pat;
                        let source = waker_source(&root);
                        let list_pat![_, _, paths] = root.children.into_read();
                        let rtts = paths.iter().flat_map(|(_, path)| {
                            child_storage_ref::<Path, LinkNode, _, _>(path).iter().flat_map(|(_, link)| {
                                child_storage_ref::<LinkNode, RecoveryNode, _, _>(link).as_ref().into_iter()
                                    .map(|recovery| &recovery.data.rtt)
                            })
                        }).collect();
                        let data = root.data;
                        let waker = source.component(&data.own_zero_rtt_keys);
                        Some(list![
                            &mut data.own_zero_rtt_keys, &data.recovery_thresholds,
                            &data.recovery_peer_limits, &data.idle_timeout, rtts,
                            &mut data.timers, waker, root_context::<$q>(context).clock,
                        ])
                    }
                }
            ]
        }
    };
}
crate::native_composition::native_composition! {
    mod views for DriverChoices, RecordingChoices, ProtocolParts, DriverParts;
    shares []
    operations {
        [crate::native_composition::path_requests](DriverChoices),
        [recovery_operations](DriverChoices),
    }
}
use views::RootView;
#[cfg(feature = "test-util")]
use views::{LinkEntryView, LinkPathView, LogicalPathView, RecoveryView};

struct RecoveryFactoryFixture {
    driver: Driver<DriverChoices>,
    routing: Routing,
    events: Rc<RefCell<Vec<FactoryEvent>>>,
    first: TestLinkId,
    second: TestLinkId,
}

fn recovery_factory_fixture() -> RecoveryFactoryFixture {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let args = args::<RecordingChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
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
    assert_eq!(events.borrow().as_slice(), &[FactoryEvent::Constructed]);

    let first = link();
    let second = link();
    driver
        .operate(&KeyAddress::here(), |RootView { requests, .. }| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::AddLogicalPath(SoleLogicalPath),
            ));
            for (link, role) in [
                (&first, LinkPathRole::Settling(ms(100))),
                (&second, LinkPathRole::Active),
            ] {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::AddLinkPath {
                        path: SoleLogicalPath,
                        link: link.clone(),
                        start: LinkPathStart {
                            link: TestLink(link.clone()),
                            role,
                            peer_switched_local_id: false,
                        },
                    },
                ));
            }
        })
        .unwrap()
        .unwrap();
    assert_eq!(events.borrow().as_slice(), &[FactoryEvent::Constructed]);

    RecoveryFactoryFixture {
        driver,
        routing,
        events,
        first,
        second,
    }
}

fn add_recovery_layers<'a>(
    driver: &mut Driver<DriverChoices>,
    layers: impl IntoIterator<Item = (&'a TestLinkId, Option<Duration>)>,
) {
    driver
        .operate_named()
        .path_requests(
            &KeyAddress::here(),
            |crate::native_composition::PathRequestsLoan {
                 link_requests: requests,
                 ..
             }| {
                for (link, initial_rtt) in layers {
                    let path = KeyAddress::<Root, Root>::below::<Path, _, _>(
                        SoleLogicalPath,
                        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
                    );
                    requests.push(NodeRequest::new(
                        path,
                        LinkPathRequest::AddRecovery(RecoveryStart { initial_rtt }),
                    ));
                }
            },
        )
        .unwrap()
        .unwrap();
}

#[test]
#[should_panic(expected = "recovery layer already exists on the link path")]
fn a_connection_factory_cannot_add_recovery_twice_to_one_link_path() {
    let RecoveryFactoryFixture {
        mut driver,
        routing: _routing,
        first,
        ..
    } = recovery_factory_fixture();
    add_recovery_layers(&mut driver, [(&first, None), (&first, Some(ms(97)))]);
}

#[test]
fn one_connection_factory_creates_recovery_once_for_each_link_path() {
    let RecoveryFactoryFixture {
        mut driver,
        routing: _routing,
        events,
        first,
        second,
    } = recovery_factory_fixture();
    add_recovery_layers(&mut driver, [(&first, None), (&second, Some(ms(32)))]);
    assert_eq!(
        events.borrow().as_slice(),
        &[
            FactoryEvent::Constructed,
            FactoryEvent::Created {
                link: first.clone(),
                initial_rtt: None,
            },
            FactoryEvent::Created {
                link: second.clone(),
                initial_rtt: Some(ms(32)),
            },
        ],
    );

    for link in [first.clone(), second.clone()] {
        let recovery = KeyAddress::<Root, Root>::below::<Path, _, _>(
            SoleLogicalPath,
            KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
                link,
                KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
            ),
        );
        assert_eq!(driver.operate(&recovery, |_| ()), Ok(Some(())),);
    }
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());

    advance_to(ms(10));
    assert!(outer.poll(&mut driver).is_pending());
    let recorded = events.borrow();
    assert_eq!(
        recorded.last(),
        Some(&FactoryEvent::CongestionLent {
            at: ms(10),
            peers: vec![first.clone()]
        }),
    );
    drop(recorded);

    let first_path = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(first),
    );
    driver
        .operate_named()
        .path_requests(
            &KeyAddress::here(),
            |crate::native_composition::PathRequestsLoan {
                 link_requests: requests,
                 ..
             }| {
                requests.push(NodeRequest::new(
                    first_path.clone(),
                    LinkPathRequest::EndRecovery,
                ));
            },
        )
        .unwrap()
        .unwrap();

    advance_to(ms(40));
    assert!(outer.poll(&mut driver).is_pending());
    let expiries: Vec<_> = events
        .borrow()
        .iter()
        .filter_map(|event| match event {
            FactoryEvent::PmtuDeadline { link, at } => Some((link.clone(), *at)),
            _ => None,
        })
        .collect();
    assert_eq!(expiries, [(second, ms(40))]);
    assert_eq!(driver.operate(&first_path, |_| ()), Ok(Some(())));

    driver
        .operate_named()
        .set_link_role(&first_path, |mut phases| {
            phases.role(|role| *role = LinkPathRole::Settling(ms(120)));
            phases.changed(|mut firing| firing.fire(())).unwrap();
        })
        .unwrap()
        .unwrap();

    advance_to(ms(100));
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(driver.operate(&first_path, |_| ()), Ok(Some(())));
    advance_to(ms(120));
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(driver.operate(&first_path, |_| ()), Ok(None));
}

#[cfg(feature = "test-util")]
#[test]
fn discarding_initial_keys_retires_its_space_and_releases_its_in_flight_charge() {
    use PacketNumberSpaceKind::{ApplicationData, Handshake, Initial as InitialSpace};
    use sakuya_recovery_v1::{
        loss_detection::InFlightCharge, packet_number_space::PacketNumberSpaceKind,
    };
    use sakuya_wire_v1::packet_number::PacketNumber;

    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<RecordingChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        list![start],
        list![args, ()],
        ConnectionPriority::Normal,
    );

    let link = link();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let link_path = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    let recovery = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
            link.clone(),
            KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
        ),
    );
    driver
        .operate_named()
        .path_requests(
            &KeyAddress::here(),
            |crate::native_composition::PathRequestsLoan {
                 root_requests: root,
                 link_requests,
                 ..
             }| {
                root.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ));
                root.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::AddLinkPath {
                        path: SoleLogicalPath,
                        link: link.clone(),
                        start: LinkPathStart {
                            link: TestLink(link),
                            role: LinkPathRole::Active,
                            peer_switched_local_id: false,
                        },
                    },
                ));
                link_requests.push(NodeRequest::new(
                    link_path,
                    LinkPathRequest::AddRecovery(RecoveryStart {
                        initial_rtt: Some(ms(10)),
                    }),
                ));
            },
        )
        .unwrap()
        .unwrap();

    driver
        .operate(
            &recovery,
            |RecoveryView {
                 loss_detection: losses,
                 link_path_congestion: congestion,
                 probe_timeout: pto,
                 ..
             }| {
                // Supply the accounting left by a link that accepted one
                // packet in each space, without running the packet sender.
                for (space, bytes) in [(InitialSpace, 1200), (ApplicationData, 300)] {
                    losses.0.get_mut(space).unwrap().accept(
                        PacketNumber::ZERO,
                        ms(0),
                        true,
                        false,
                        Some(InFlightCharge {
                            bytes,
                            app_limited: false,
                            sent_state: (),
                        }),
                    );
                    congestion.add_in_flight(bytes);
                }
                pto.expired(ms(0));
            },
        )
        .unwrap()
        .unwrap();

    let path_spaces = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(
                &path,
                |LogicalPathView {
                     packet_numbers: numbers,
                     ..
                 }| {
                    [InitialSpace, Handshake, ApplicationData]
                        .map(|space| numbers.0.get(space).is_some())
                },
            )
            .unwrap()
            .unwrap()
    };
    let recovery_state = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(
                &recovery,
                |RecoveryView {
                     loss_detection: losses,
                     link_path_congestion: congestion,
                     probe_timeout: pto,
                     ..
                 }| {
                    (
                        losses.0.get(InitialSpace).is_some(),
                        losses.0.get(Handshake).is_some(),
                        losses.0.get(ApplicationData).unwrap().outstanding().len(),
                        congestion.bytes_in_flight(),
                        pto.backoff(),
                    )
                },
            )
            .unwrap()
            .unwrap()
    };
    assert_eq!(path_spaces(&mut driver), [true, true, true]);
    assert_eq!(recovery_state(&mut driver), (true, true, 1, 1500, 1));

    driver
        .operate_named()
        .discard_initial_keys(&KeyAddress::here(), |mut phases| {
            phases.keys(|keys| assert!(keys.discard().is_some()));
            phases.discarded(|mut firing| firing.fire(())).unwrap();
        })
        .unwrap()
        .unwrap();

    assert_eq!(path_spaces(&mut driver), [false, true, true]);
    assert_eq!(recovery_state(&mut driver), (false, true, 1, 300, 0));
}

#[cfg(feature = "test-util")]
#[path = "driver_recovery/zero_rtt_retirement.rs"]
mod zero_rtt_retirement;

#[cfg(feature = "test-util")]
#[path = "driver_recovery/peer_timers.rs"]
mod peer_timers;

#[cfg(feature = "test-util")]
#[path = "driver_recovery/native_ack.rs"]
mod native_ack;

#[cfg(feature = "test-util")]
#[path = "driver_recovery/send_conditions.rs"]
mod send_conditions;

#[cfg(feature = "test-util")]
#[path = "driver_recovery/accepted_datagrams.rs"]
mod accepted_datagrams;

#[cfg(feature = "test-util")]
#[path = "driver_recovery/close_roles.rs"]
mod close_roles;

#[cfg(feature = "test-util")]
#[path = "driver_recovery/link_admission.rs"]
mod link_admission;
