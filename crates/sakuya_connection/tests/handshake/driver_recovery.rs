//! Build both recovery layers through the actual version 1 shares.
use std::{cell::RefCell, fmt::Debug, rc::Rc, time::Duration};

use frunk_core::{HList, hlist, hlist::HNil, hlist_pat};
use kasen_handshake::message::MessageLimits;
use nitori_driver::{
    driver::Driver,
    need::{Cap, Mut, Plus, Requests},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, LinkPath, LinkPathRequest,
        LinkPathStart, LogicalPath, Recovery, RecoveryStart,
    },
    layer::NodeKey,
    part::DriverPartsOf,
    role::{LinkPathRole, LinkPathRoleChanged},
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

type ProtocolParts = HList![v1::Part];
type Root = Connection<RecordingChoices, ProtocolParts>;
type Path = LogicalPath<RecordingChoices, ProtocolParts>;
type LinkNode = LinkPath<RecordingChoices, ProtocolParts>;
type RecoveryNode = Recovery<RecordingChoices, ProtocolParts>;
type DriverParts = DriverPartsOf<RecordingChoices, ProtocolParts, DriverChoices>;
struct DriverChoices;
nitori_driver::composition!(impl for DriverChoices: Root, DriverParts, TestClock, ConnectionPriority);

#[test]
fn one_connection_factory_creates_recovery_once_for_each_link_path() {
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
        hlist![start],
        hlist![args, ()],
        ConnectionPriority::Normal,
    );
    assert_eq!(events.borrow().as_slice(), &[FactoryEvent::Constructed]);

    let first = link();
    let second = link();
    driver
        .operate::<Root, HList![Requests<NodeRequest<Root, Root>>], _, _, _>(
            &KeyAddress::here(),
            |hlist_pat![requests]| {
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
                                link: Some(TestLink(link.clone())),
                                role,
                                peer_switched_local_id: false,
                            },
                        },
                    ));
                }
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(events.borrow().as_slice(), &[FactoryEvent::Constructed]);

    driver
        .operate::<Root, HList![Requests<NodeRequest<Root, LinkNode>>], _, _, _>(
            &KeyAddress::here(),
            |hlist_pat![requests]| {
                for (link, initial_rtt) in [
                    (&first, None),
                    (&first, Some(ms(97))),
                    (&second, Some(ms(32))),
                ] {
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
        assert_eq!(
            driver.operate::<RecoveryNode, HNil, _, _, _>(&recovery, |_| ()),
            Ok(Some(())),
        );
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
        .operate::<Root, HList![Requests<NodeRequest<Root, LinkNode>>], _, _, _>(
            &KeyAddress::here(),
            |hlist_pat![requests]| {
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
    assert_eq!(
        driver.operate::<LinkNode, HNil, _, _, _>(&first_path, |_| ()),
        Ok(Some(()))
    );

    type UpdateRole = Plus<HList![Mut<LinkPathRole<Duration>>, Cap<LinkPathRoleChanged>]>;
    driver
        .operate::<LinkNode, UpdateRole, _, _, _>(&first_path, |mut needs| {
            *needs.take::<Mut<LinkPathRole<Duration>>, _>() = LinkPathRole::Settling(ms(120));
            needs.take::<Cap<LinkPathRoleChanged>, _>().fire(());
        })
        .unwrap()
        .unwrap();

    advance_to(ms(100));
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        driver.operate::<LinkNode, HNil, _, _, _>(&first_path, |_| ()),
        Ok(Some(()))
    );
    advance_to(ms(120));
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        driver.operate::<LinkNode, HNil, _, _, _>(&first_path, |_| ()),
        Ok(None)
    );
}

mod probe_timeout {
    use super::*;
    use crate::{CLIENT_CID, ClientChoices, ContinueOnRetry, client_capacities, client_engine};
    use nitori_driver::{
        component::{ArgsOf, Build, Component, ComponentView, Part, PartList},
        id::Numbered,
        need::{Clock, Mut, Pos, Ref, View, WakerOf, Wakes},
        structure::Share,
    };
    use nitori_driver_timer::TimerTable;
    use sakuya_connection::{
        part::DriverPart,
        v1::{
            handshake_done::ClientOnlyStart, pto::ProbeTimeout, recovery::LinkPathCongestionState,
            send::PendingProbePings,
        },
    };

    type Root = Connection<ClientChoices, ProtocolParts>;
    type Path = LogicalPath<ClientChoices, ProtocolParts>;
    type LinkNode = LinkPath<ClientChoices, ProtocolParts>;
    type RecoveryNode = Recovery<ClientChoices, ProtocolParts>;
    type Timers = TimerTable<TestClock, ConnectionPriority>;
    type Pto = ProbeTimeout<Duration>;
    type InFlight = LinkPathCongestionState<Duration>;
    type Probes = HList![Ref<InFlight>, Ref<PendingProbePings>];

    #[derive(Numbered)]
    struct Receive;
    #[derive(Numbered)]
    struct ReceivePart;

    impl<L> Part<L> for ReceivePart {
        type Args = ();
        type Shares = HList![Share<RecoveryNode, HList![Receive]>];
    }

    impl<L: PartList<L>> Build<ReceivePart, L, RecoveryNode> for Receive {
        fn build<P: Pos>(
            _: &mut RecoveryStart,
            _: &(),
            _: &ArgsOf<L>,
            _: View<'_, HNil, P>,
        ) -> Self {
            Self
        }
    }

    impl<L: PartList<L>> Component<ReceivePart, L, RecoveryNode> for Receive {
        type Needs = HList![Mut<Pto>, Clock<TestClock>];

        fn wake<P: Pos>(hlist_pat![_, pto, clock]: ComponentView<'_, Self, Self::Needs, P>) {
            // A receive operation has moved the start of the current PTO.
            pto.set_anti_deadlock_since(Some(clock.now()));
        }
    }

    type Parts = HList![
        DriverPart<v1::Part, ClientChoices, ProtocolParts>,
        ReceivePart,
        nitori_driver_timer::Part<DriverChoices>,
    ];
    struct DriverChoices;
    nitori_driver::composition!(impl for DriverChoices: Root, Parts, TestClock, ConnectionPriority);

    #[test]
    fn a_queued_probe_timeout_rechecks_the_deadline_after_receive() {
        common::reset_links();
        advance_to(ms(0));
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
        let (start, args) = args::<ClientChoices, ProtocolParts>(
            HandshakeStart::new(client_engine(&tls_clock(), 1), MessageLimits::default()),
            ClientOnlyStart::new(
                bytes::Bytes::new(),
                common::TestTokenSink,
                ContinueOnRetry,
                (),
            ),
            AddressValidation::Validated,
            client_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &routing,
            first_local(&CLIENT_CID, 0xc1),
        )
        .into_driver_inputs();
        let mut driver = Driver::<DriverChoices>::new(
            TestClock,
            hlist![start],
            hlist![args, (), ()],
            ConnectionPriority::Normal,
        );
        let link = link();
        let path = KeyAddress::<Root, Root>::below::<Path, _, _>(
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
        type Add = HList![
            Requests<NodeRequest<Root, Root>>,
            Requests<NodeRequest<Root, LinkNode>>
        ];
        driver
            .operate::<Root, Add, _, _, _>(&KeyAddress::here(), |hlist_pat![root, link_path]| {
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
                            link: Some(TestLink(link)),
                            role: LinkPathRole::Active,
                            peer_switched_local_id: false,
                        },
                    },
                ));
                link_path.push(NodeRequest::new(
                    path,
                    LinkPathRequest::AddRecovery(RecoveryStart {
                        initial_rtt: Some(ms(10)),
                    }),
                ));
            })
            .unwrap()
            .unwrap();

        let outer = Outer::new();
        assert!(outer.poll(&mut driver).is_pending());
        type Read = HList![Ref<Pto>, Ref<Timers>, WakerOf<Pto>];
        let read = |driver: &mut Driver<DriverChoices>| {
            driver
                .operate::<RecoveryNode, Read, _, _, _>(
                    &recovery,
                    |hlist_pat![pto, timers, waker]| (pto.backoff(), timers.get(&waker)),
                )
                .unwrap()
                .unwrap()
        };
        let probes = |driver: &mut Driver<DriverChoices>| {
            driver
                .operate::<RecoveryNode, Probes, _, _, _>(&recovery, |hlist_pat![state, pings]| {
                    (
                        state.probe_permits(),
                        pings.is_pending(
                            sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::Initial,
                        ),
                    )
                })
                .unwrap()
                .unwrap()
        };
        let (backoff, first) = read(&mut driver);
        assert_eq!(backoff, 0);
        let first = first.expect("the client's anti-deadlock PTO was armed");

        advance_to(first);
        type Wake = HList![
            Mut<Timers>,
            WakerOf<Pto>,
            WakerOf<Receive>,
            Wakes<ConnectionPriority>
        ];
        driver
            .operate::<RecoveryNode, Wake, _, _, _>(
                &recovery,
                |hlist_pat![timers, pto, receive, wakes]| {
                    // The table has dispatched the first expiry.
                    timers.clear(&pto);
                    wakes.wake(&pto, ConnectionPriority::Timer);
                    wakes.wake(&receive, ConnectionPriority::Receive);
                },
            )
            .unwrap()
            .unwrap();
        assert!(outer.poll(&mut driver).is_pending());
        let (backoff, reset) = read(&mut driver);
        assert_eq!(backoff, 0);
        let reset = reset.expect("the new deadline was armed");
        assert_eq!(reset, first + first);
        assert_eq!(probes(&mut driver), (0, false));

        advance_to(reset);
        assert!(outer.poll(&mut driver).is_pending());
        assert_eq!(read(&mut driver), (1, Some(reset + first * 2)));
        assert_eq!(probes(&mut driver), (2, true));
    }
}

#[cfg(feature = "test-util")]
#[test]
fn discarding_initial_keys_retires_its_space_and_releases_its_in_flight_charge() {
    use PacketNumberSpaceKind::{ApplicationData, Handshake, Initial as InitialSpace};
    use nitori_driver::need::Ref;
    use sakuya_connection::v1::{
        component_events::{KeysDiscarded, level::Initial},
        keys::InitialKeys,
        loss_detection::RecoveryLossDetection,
        pto::ProbeTimeout,
        recovery::LinkPathCongestionState,
        spaces::PacketNumbers,
    };
    use sakuya_recovery_v1::{
        loss_detection::InFlightCharge, packet_number_space::PacketNumberSpaceKind,
    };
    use sakuya_wire_v1::packet_number::PacketNumber;

    type Losses = RecoveryLossDetection<RecordingChoices, ProtocolParts>;
    type Congestion = LinkPathCongestionState<Duration>;
    type Pto = ProbeTimeout<Duration>;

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
        hlist![start],
        hlist![args, ()],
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
    type Add = HList![
        Requests<NodeRequest<Root, Root>>,
        Requests<NodeRequest<Root, LinkNode>>
    ];
    driver
        .operate::<Root, Add, _, _, _>(&KeyAddress::here(), |hlist_pat![root, link_requests]| {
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
                        link: Some(TestLink(link)),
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
        })
        .unwrap()
        .unwrap();

    type Seed = HList![Mut<Losses>, Mut<Congestion>, Mut<Pto>];
    driver
        .operate::<RecoveryNode, Seed, _, _, _>(&recovery, |hlist_pat![losses, congestion, pto]| {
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
        })
        .unwrap()
        .unwrap();

    let path_spaces = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate::<Path, HList![Ref<PacketNumbers>], _, _, _>(&path, |hlist_pat![numbers]| {
                [InitialSpace, Handshake, ApplicationData]
                    .map(|space| numbers.0.get(space).is_some())
            })
            .unwrap()
            .unwrap()
    };
    let recovery_state = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate::<RecoveryNode, HList![Ref<Losses>, Ref<Congestion>, Ref<Pto>], _, _, _>(
                &recovery,
                |hlist_pat![losses, congestion, pto]| {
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

    type Keys = Mut<InitialKeys<RingBackend>>;
    type Discarded = Cap<KeysDiscarded<Initial>>;
    driver
        .operate::<Root, Plus<HList![Keys, Discarded]>, _, _, _>(
            &KeyAddress::here(),
            |mut needs| {
                assert!(needs.take::<Keys, _>().discard().is_some());
                needs.take::<Discarded, _>().fire(());
            },
        )
        .unwrap()
        .unwrap();

    assert_eq!(path_spaces(&mut driver), [false, true, true]);
    assert_eq!(recovery_state(&mut driver), (false, true, 1, 300, 0));
}

#[cfg(feature = "test-util")]
mod zero_rtt_retirement {
    use kasen_handshake::schedule::TrafficSecret;
    use nitori_crypto::{AeadAlgorithm, HashAlgorithm};
    use nitori_driver::need::{EmptyPos, KeyedBy, Pos, Ref, WakerOf};
    use nitori_driver_timer::TimerTable;
    use sakuya_connection::v1::{
        component_events::{KeysInstalled, level::ZeroRtt},
        idle::IdleTimeout,
        keys::{
            BeginZeroRttRetirement, DirectionKeys, ZeroRttReceiveKeys, ZeroRttReceiving,
            begin_zero_rtt_retirement,
        },
    };

    use super::*;

    // The recovery nodes are keyed by logical path and link. The remaining
    // needs are flat loans whose positions do not affect their view types.
    struct Recoveries;
    impl Pos for Recoveries {
        type Shape = KeyedBy<(SoleLogicalPath, TestLinkId)>;
    }

    type BeginPosition = HList![
        EmptyPos, EmptyPos, EmptyPos, EmptyPos, Recoveries, EmptyPos, EmptyPos, EmptyPos
    ];

    #[test]
    fn the_server_keeps_zero_rtt_receive_keys_for_three_ptos_once() {
        type Keys = ZeroRttReceiving<RingBackend, Duration>;
        type Timers = TimerTable<TestClock, ConnectionPriority>;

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
            hlist![start],
            hlist![args, ()],
            ConnectionPriority::Normal,
        );
        let here = KeyAddress::here();

        type Seed = HList![
            Mut<Keys>,
            Mut<IdleTimeout<Duration>>,
            Cap<KeysInstalled<ZeroRtt>>
        ];
        driver
            .operate::<Root, Seed, _, _, _>(&here, |hlist_pat![keys, idle, mut installed]| {
                let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
                let derived =
                    DirectionKeys::derive(&RingBackend, AeadAlgorithm::Aes128Gcm, &secret);
                assert!(keys.open(derived).is_some());
                installed.fire(());
                // With no recoveries, this is the PTO used to choose the
                // retirement delay.
                idle.set_probe_timeout(ms(40));
            })
            .unwrap()
            .unwrap();

        let begin = |driver: &mut Driver<DriverChoices>| {
            driver
                .operate::<Root, BeginZeroRttRetirement<RecordingChoices, ProtocolParts>, _, _, _>(
                    &here,
                    |needs| {
                        begin_zero_rtt_retirement::<RecordingChoices, ProtocolParts, BeginPosition>(
                            needs,
                        )
                    },
                )
                .unwrap()
                .unwrap();
        };
        type Observe = HList![Ref<Keys>, Ref<Timers>, WakerOf<Keys>];
        let observe = |driver: &mut Driver<DriverChoices>| {
            driver
                .operate::<Root, Observe, _, _, _>(&here, |hlist_pat![keys, table, waker]| {
                    (
                        matches!(keys, Keys::Retiring(..)),
                        matches!(keys.receive_keys(), ZeroRttReceiveKeys::Ready(_)),
                        keys.deadline(),
                        table.get(&waker),
                    )
                })
                .unwrap()
                .unwrap()
        };

        assert_eq!(observe(&mut driver), (false, true, None, None));
        begin(&mut driver);
        let deadline = Some(ms(120));
        assert_eq!(observe(&mut driver), (true, true, deadline, deadline));
        let outer = Outer::new();
        assert!(outer.poll(&mut driver).is_pending());

        advance_to(ms(50));
        begin(&mut driver);
        assert_eq!(observe(&mut driver), (true, true, deadline, deadline));
        advance_to(ms(119));
        assert!(outer.poll(&mut driver).is_pending());
        assert_eq!(observe(&mut driver), (true, true, deadline, deadline));

        advance_to(ms(120));
        assert!(outer.poll(&mut driver).is_pending());
        assert_eq!(observe(&mut driver), (false, false, None, None));
        driver
            .operate::<Root, HList![Ref<Keys>], _, _, _>(&here, |hlist_pat![keys]| {
                assert!(matches!(keys, Keys::None));
            })
            .unwrap()
            .unwrap();
    }
}
