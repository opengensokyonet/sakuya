//! Exercise recovery selection and ECN hold in the native send driver's loans.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use nitori_hetero::List;
use sakuya_connection::{
    protocol::{Protocol, ProtocolStep},
    share::{LogicalPathSpec, PathKey, SoleLogicalPath},
    start::PartStart,
    v1::keys::{OneRttProtection, OneRttProtectionSpec, SingleSpaceOneRtt},
};
use sakuya_link::EcnMarking;
use sakuya_packet_protection_v1::{
    backend::{CryptoBackend, UnsupportedAlgorithmError},
    packet_key::{OpenPacketError, SealPacketError},
    version::VersionProtection,
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::Initial;
use sakuya_wire_v1::packet_number::PacketNumber;

use super::*;

pub struct U32LogicalPath;

impl LogicalPathSpec for U32LogicalPath {
    type Key = List![u32];
    type LinkPathIdentifier<Id: Clone + Eq + core::fmt::Debug + 'static> = (Self::Key, Id);

    fn initial_key() -> Self::Key {
        sakuya_wire::parts::list![0]
    }

    fn link_path_identifier<Id: Clone + Eq + core::fmt::Debug + 'static>(
        path: &Self::Key,
        link: &Id,
    ) -> Self::LinkPathIdentifier<Id> {
        (*path, link.clone())
    }
}

pub struct U32OneRttKey<B: CryptoBackend, V: VersionProtection<B>>(SingleSpaceOneRtt<B, V>);

impl<B: CryptoBackend, V: VersionProtection<B>> OneRttProtection<B, V, List![u32]>
    for U32OneRttKey<B, V>
{
    fn derive(
        version: V,
        backend: &B,
        aead: nitori_crypto::AeadAlgorithm,
        secret: &kasen_handshake::schedule::TrafficSecret,
    ) -> Result<Self, UnsupportedAlgorithmError> {
        <SingleSpaceOneRtt<B, V> as OneRttProtection<B, V, SoleLogicalPath>>::derive(
            version, backend, aead, secret,
        )
        .map(Self)
    }

    fn version(&self) -> V {
        <SingleSpaceOneRtt<B, V> as OneRttProtection<B, V, SoleLogicalPath>>::version(&self.0)
    }

    fn open<'p>(
        &self,
        _: &List![u32],
        packet_number: PacketNumber,
        packet: &'p mut [u8],
        header_len: usize,
    ) -> Result<&'p mut [u8], OpenPacketError> {
        self.0
            .open(&SoleLogicalPath, packet_number, packet, header_len)
    }

    fn seal(
        &self,
        _: &List![u32],
        packet_number: PacketNumber,
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), SealPacketError> {
        self.0
            .seal(&SoleLogicalPath, packet_number, packet, header_len)
    }
}

pub struct U32OneRttProtectionSpec;

impl OneRttProtectionSpec<List![u32]> for U32OneRttProtectionSpec {
    type Key<B: CryptoBackend, V: VersionProtection<B>> = U32OneRttKey<B, V>;
}

pub struct WithU32LogicalPath<Prev>(core::marker::PhantomData<fn() -> Prev>);

impl<Prev: Protocol> Protocol for WithU32LogicalPath<Prev> {
    type StreamResets = Prev::StreamResets;
    type LogicalPath = U32LogicalPath;
    type OneRttProtection = U32OneRttProtectionSpec;
    type ApplicationAck = Prev::ApplicationAck;
    type ConnectionIdFrames = Prev::ConnectionIdFrames;
}

impl<Prev: Protocol> ProtocolStep<Prev> for crate::watch::Part<List![u32]> {
    type Output = WithU32LogicalPath<Prev>;
}

type Watch = crate::watch::Part<List![u32]>;
type ProtocolParts = List![v1::Part, Watch];
type Root = Connection<RecordingChoices, ProtocolParts>;
type Path = LogicalPath<RecordingChoices, ProtocolParts>;
type LinkNode = LinkPath<RecordingChoices, ProtocolParts>;
type RecoveryNode = Recovery<RecordingChoices, ProtocolParts>;
pub struct SendChoices;

impl nitori_driver::id::Numbered for Watch {
    type Number = <crate::HandshakeWatchNumber as nitori_driver::id::Numbered>::Number;
}

impl PartStart<RecordingChoices, ProtocolParts> for Watch {}
impl sakuya_connection::connection_driver::PartKeeps<RecordingChoices, ProtocolParts> for Watch {
    type Kept = ();
}
impl<Q: nitori_driver::call::Composition>
    sakuya_connection::connection_driver::RetainPart<RecordingChoices, ProtocolParts, Q> for Watch
{
    fn retain(_: &mut nitori_driver::driver::Driver<Q>) {}
}
crate::native_composition::native_composition! {
    mod send_views for SendChoices, RecordingChoices, ProtocolParts;
    watch [Watch];

    operations {
        path_requests [PathRequests] on [kind::Connection<Choices, Protocol>] needs [List![
            Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>>>,
            Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::LinkPath<Choices, Protocol>>>,
            Mut<HandshakeConfirmation>,
        ]];
    }
}
use send_views::{RecoveryView, RunLinkPathSend};

fn measure_recovery(driver: &mut Driver<SendChoices>, at: &KeyAddress<Root, LinkNode>) -> usize {
    let path = driver
        .run_scoped::<LinkNode, RunLinkPathSend, _>(at, |mut loan| loan.path_facts(|path| path))
        .unwrap()
        .expect("the link path has a link entry");
    driver
        .run_scoped::<LinkNode, RunLinkPathSend, _>(at, |mut loan| {
            loan.send_recovery(|recovery| {
                let recovery = recovery.expect("the link path has a recovery");
                let bytes_in_flight = recovery.state.flight.bytes_in_flight();
                recovery.measure(&path, ms(0));
                bytes_in_flight
            })
        })
        .unwrap()
        .expect("the link path exists")
}

fn hold_ecn(driver: &mut Driver<SendChoices>, at: &KeyAddress<Root, LinkNode>) -> bool {
    driver
        .run_scoped::<LinkNode, RunLinkPathSend, _>(at, |mut loan| {
            loan.plan_and_fill_fields(|fields| fields.hold_ecn)
        })
        .unwrap()
        .expect("the link path exists")
}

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
            |nitori_hetero::list_pat![root_requests, link_requests, _]| {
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
            .operate(recovery, |view: RecoveryView<'_>| {
                let link_path_congestion =
                    ViewField::<decl::LinkPathCongestionState<Duration>>::into_field(view);

                link_path_congestion.add_in_flight(1200 * (index + 1));
            })
            .unwrap()
            .unwrap();
    }
    events.borrow_mut().clear();
    assert_eq!(measure_recovery(&mut driver, &current_path), 1200);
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
    assert!(!hold_ecn(&mut driver, &current_path));

    for (recovery, should_hold) in [
        (current, false),
        (first_sibling, true),
        (second_sibling, true),
        (other_path, false),
    ] {
        driver
            .operate(&recovery, |view: RecoveryView<'_>| {
                let ecn = ViewField::<decl::LinkPathEcnState<Duration>>::into_field(view);

                ecn.on_accepted(Initial, EcnMarking::Ect0);
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            hold_ecn(&mut driver, &current_path),
            should_hold,
            "{recovery:?}"
        );
        driver
            .operate(&recovery, |view: RecoveryView<'_>| {
                let ecn = ViewField::<decl::LinkPathEcnState<Duration>>::into_field(view);

                ecn.on_acknowledged(Initial, 1);
            })
            .unwrap()
            .unwrap();
    }
}

#[cfg(feature = "test-util")]
#[test]
fn reset_on_a_draining_logical_path_checks_the_other_logical_paths() {
    use sakuya_connection::v1::input::driver::{ReceiveQueuePhases as _, ResetSignal};

    let SendRecoveryFixture {
        mut driver,
        peers,
        current_path,
        ..
    } = fixture();
    let [first, second, other] = peers;
    let primary_key = list![1];
    let primary = KeyAddress::<Root, Root>::child::<Path, _>(primary_key);
    let link_at = |key, over| {
        KeyAddress::<Root, Root>::below::<Path, _, _>(
            key,
            KeyAddress::<Path, Path>::child::<LinkNode, _>(over),
        )
    };
    let primary_links = [
        current_path,
        link_at(primary_key, first),
        link_at(primary_key, second),
    ];
    let other_link = link_at(list![2], other);
    let drain = |driver: &mut Driver<SendChoices>, link| {
        driver
            .operate(link, |view: send_views::LinkPathView<'_>| {
                let _ = ViewField::<LinkPathRole<Duration>>::into_field(view).drain(ms(100));
            })
            .unwrap()
            .unwrap();
    };
    for link in &primary_links {
        drain(&mut driver, link);
    }

    let reset_received = |driver: &mut Driver<SendChoices>| {
        driver
            .run_scoped::<Path, send_views::ReceiveBatch, _>(&primary, |mut receive| {
                receive.reset_received(std::task::Waker::noop())
            })
            .unwrap()
            .unwrap()
    };
    assert!(!reset_received(&mut driver));
    driver
        .operate(&primary, |view: send_views::LogicalPathView<'_>| {
            ResetSignal {
                signal: ViewField::<decl::PathResetSignal>::field(&view),
            }
            .mark_received();
        })
        .unwrap()
        .unwrap();
    assert!(reset_received(&mut driver));

    drain(&mut driver, &other_link);
    assert!(!reset_received(&mut driver));
}
