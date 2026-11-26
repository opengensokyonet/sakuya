//! Build both recovery layers through the actual version 1 shares.
use std::{cell::RefCell, fmt::Debug, rc::Rc, time::Duration};

use frunk_core::{HList, hlist, hlist::HNil, hlist_pat};
use kasen_handshake::message::MessageLimits;
use nitori_driver::{driver::Driver, need::Requests, request::NodeRequest, structure::KeyAddress};
use sakuya_connection::{
    clock::ConnectionChoices,
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, LinkPath, LinkPathRequest,
        LinkPathStart, LogicalPath, Recovery, RecoveryStart,
    },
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
        state_choices::{StateHostChoices, StateMakerChoices},
    },
};
use sakuya_link::Link;
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::factory::{
    NewRenoRecoveryFactory, NewRenoRecoveryFactoryConfig, RecoveryFactory,
};

use super::{
    CLIENT_DCID, Routing, SERVER_CID, ServerChoices, TestClock, TestLink, TestReceiver, advance_to,
    args, cid, common, first_local, link, ms, server_capacities, server_engine, tls_clock,
};
use common::TestLinkId;

#[derive(Debug, PartialEq, Eq)]
enum FactoryEvent {
    Constructed,
    Created {
        link: TestLinkId,
        initial_rtt: Option<Duration>,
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

impl<V> RecoveryFactory<TestLink> for RecordingFactory<V> {
    type Config = RecordingConfig;
    type Via = V;
    type Rtt = <NewRenoRecoveryFactory<V> as RecoveryFactory<TestLink>>::Rtt;
    type CongestionPart = <NewRenoRecoveryFactory<V> as RecoveryFactory<TestLink>>::CongestionPart;
    type Pmtu = <NewRenoRecoveryFactory<V> as RecoveryFactory<TestLink>>::Pmtu;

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
        self.inner.create(link, initial_rtt)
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

    for link in [first, second] {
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
}
