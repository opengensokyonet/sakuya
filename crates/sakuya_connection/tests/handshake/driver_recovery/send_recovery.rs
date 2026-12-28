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

#[path = "send_recovery/availability.rs"]
mod availability;

#[path = "send_recovery/reservations.rs"]
mod reservations;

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

impl<V> OneRttProtectionSpec<List![u32], V> for U32OneRttProtectionSpec {
    type Key<B: CryptoBackend>
        = U32OneRttKey<B, V>
    where
        V: VersionProtection<B>;
}

pub struct WithU32LogicalPath<Prev>(core::marker::PhantomData<fn() -> Prev>);

impl<Prev: Protocol> Protocol for WithU32LogicalPath<Prev> {
    type Version = Prev::Version;
    type StreamResets = Prev::StreamResets;
    type LogicalPath = U32LogicalPath;
    type OneRttProtection = U32OneRttProtectionSpec;
    type ApplicationAck = Prev::ApplicationAck;
    type ConnectionIdFrames = Prev::ConnectionIdFrames;
    type QuicBit = Prev::QuicBit;
}

impl<Prev: Protocol> ProtocolStep<Prev> for crate::watch::Part<List![u32]> {
    type Output = WithU32LogicalPath<Prev>;
}

type Watch = crate::watch::Part<List![u32]>;
pub(super) type ProtocolParts = List![v1::Part, Watch];
pub(super) type Root = Connection<RecordingChoices, ProtocolParts>;
pub(super) type Path = LogicalPath<RecordingChoices, ProtocolParts>;
pub(super) type LinkNode = LinkPath<RecordingChoices, ProtocolParts>;
pub(super) type RecoveryNode = Recovery<RecordingChoices, ProtocolParts>;
pub struct SendChoices;

impl nitori_driver::id::Numbered for Watch {
    type Number = <crate::HandshakeWatchNumber as nitori_driver::id::Numbered>::Number;
}

impl PartStart<RecordingChoices, ProtocolParts> for Watch {}
impl sakuya_connection::connection_driver::PartKeeps<RecordingChoices, ProtocolParts> for Watch {
    type Remains = ();
}
impl<Q: nitori_driver::call::Composition>
    sakuya_connection::connection_driver::RetainPart<RecordingChoices, ProtocolParts, Q> for Watch
{
    fn retain(
        _: &mut nitori_driver::driver::Driver<Q>,
    ) -> sakuya_connection::connection_driver::Retained<()> {
        sakuya_connection::connection_driver::Retained::new()
    }
}
crate::native_composition::native_composition! {
    mod send_views for SendChoices, RecordingChoices, ProtocolParts;
    watch [Watch];

    operations {
        ack_on_target [AckOnTarget] on [kind::LogicalPath<Choices, Protocol>] needs [EachChild<
            DatagramAcceptance, PathEntryKey<Protocol>,
            EachChild<PathEntryKey<Protocol>, PacketNumbers, Cap<AckCapability>>
        >];
        deliver_to_entry [DeliverToEntry] on [kind::LogicalPath<Choices, Protocol>] needs [EachChild<
            DatagramAcceptance, PathEntryKey<Protocol>, List![
                Under<PathEntryKey<Protocol>, Mut<PathDestinationConnectionIdsOf<Choices>>>,
                Defer<ConnectionIdDeadlinesChanged>,
                Defer<DestinationConnectionIdsChanged>,
            ]
        >];
        retire_on_target [RetireOnTarget] on [kind::LogicalPath<Choices, Protocol>] needs [EachChild<
            DatagramAcceptance, PathEntryKey<Protocol>, EachChild<
                PathEntryKey<Protocol>, PathLocalConnectionIdsOf<Choices>, SequentialNeeds<List![
                    List![
                        Mut<PathLocalConnectionIdsOf<Choices>>,
                        Under<DatagramAcceptance, Mut<LocalConnectionIdIssuer<<Choices as StateMakerChoices>::ConnectionIdIssuer>>>,
                        Defer<ConnectionIdDeadlinesChanged>,
                    ],
                    Fire<LocalConnectionIdsChanged>,
                ]>
            >
        >];
        stage_then_close [StageThenClose] on [kind::Open<Choices, Protocol>] needs [SequentialNeeds<List![
            List![
                Mut<ConnectionIdFactoryStateOf<Choices, Protocol>>,
                Mut<LogicalPathAdmissions<Protocol>>,
                Ref<LocalTransportParameters<Part>>,
                Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>>>,
                Mut<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
            ],
            Fire<CloseReasonWritten>,
        ]>];
        stage_ids [StageIds] on [kind::Open<Choices, Protocol>] needs [List![
            Mut<ConnectionIdFactoryStateOf<Choices, Protocol>>,
            Mut<LogicalPathAdmissions<Protocol>>,
            Ref<LocalTransportParameters<Part>>,
            Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>>>,
        ]];
        entry_ids [EntryIds] on [kind::SendSide<Choices, Protocol>] needs [Mut<PathDestinationConnectionIdsOf<Choices>>];
        prepared_ids [PreparedIds] on [kind::LogicalPath<Choices, Protocol>] needs [List![
            Ref<PathEntryKey<Protocol>>,
            Under<PathEntryKey<Protocol>, Ref<PathDestinationConnectionIdsOf<Choices>>>,
            Ref<PathLocalConnectionIdsOf<Choices>>,
        ]];
        path_requests [PathRequests] on [kind::Connection<Choices, Protocol>] needs [List![
            Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>>>,
            Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::LinkPath<Choices, Protocol>>>,
        ]];
        peer_parameters_known [PeerParametersKnown] on [kind::Connection<Choices, Protocol>]
            needs [Fire<PeerTransportParametersKnown>];
    }
}
pub(super) use send_views::{LinkEntryView, RecoveryView, RootView, RunLinkPathSend};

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
                .expect("the path has its send side")
        })
        .unwrap()
        .expect("the link path exists")
}

struct SendRecoveryFixture {
    driver: Driver<SendChoices>,
    initial_path: sakuya_connection::kind::InitialLogicalPath<RecordingChoices, ProtocolParts>,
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
        Path::below(
            path,
            KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
        )
    };
    let registered = [
        (&primary, &last_allocated_peer, false),
        (&primary, &current, true),
        (&primary, &first_allocated_peer, false),
        (&other, &off_path_peer, true),
    ];
    driver
        .operate_named()
        .path_requests(
            &root,
            |nitori_hetero::list_pat![root_requests, link_requests]| {
                for path in [primary, other] {
                    root_requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLogicalPath(path),
                    ));
                }
                let mut first_link = Some(initial.link);
                for (path, link, active) in registered {
                    let start = LinkPathStart {
                        link: TestLink(link.clone()),
                        role: if active {
                            LinkPathInitialRole::Active
                        } else {
                            LinkPathInitialRole::Candidate {
                                activate_on_validation: false,
                            }
                        },
                        peer_switched_local_id: false,
                        amplification_prepayment: 0,
                        validation: None,
                        peer_address_may_change: false,
                    };
                    let request = match first_link.take() {
                        Some(first) => first.request(*path, link.clone(), start),
                        None => ConnectionRequest::AddLinkPath {
                            path: *path,
                            link: link.clone(),
                            start,
                        },
                    };
                    root_requests.push(NodeRequest::new(root.clone(), request));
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
        Path::below(
            *path,
            KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
                link.clone(),
                KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
            ),
        )
    });
    SendRecoveryFixture {
        driver,
        initial_path: initial.path,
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
        ..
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
    use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::ApplicationData;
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

                ecn.on_accepted(ApplicationData, EcnMarking::Ect0);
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

                ecn.on_acknowledged(ApplicationData, 1);
            })
            .unwrap()
            .unwrap();
    }
}

#[cfg(feature = "test-util")]
/// One fill loan lends an extension writer the filled path's logical-path
/// columns and another logical path's, both exclusive at once.
#[test]
fn a_fill_loan_lends_an_extension_writer_its_own_path_and_another_at_once() {
    let SendRecoveryFixture {
        mut driver,
        current_path,
        ..
    } = fixture();
    let (primary, other): (PathKey<ProtocolParts>, PathKey<ProtocolParts>) = (list![1], list![2]);
    let seen = driver
        .run_scoped::<LinkNode, RunLinkPathSend, _>(&current_path, |mut loan| {
            loan.plan_and_fill_fields(|fields| {
                let mut writer = fields.writer;
                let mut extension = writer.lend_extension(|slots| slots);
                let paths = &mut extension.paths;
                // The filled path is not among the others.
                let own_among_others = paths.others.path_mut(&primary).is_some();
                let [theirs, again] = paths.others.paths_mut(&other, &other);
                let theirs = theirs.expect("the other logical path is lent");
                let own = &mut paths.own;
                // Both exclusive at once, and distinct.
                let distinct = !core::ptr::eq(&*own.journals, &*theirs.journals)
                    && !core::ptr::eq(&*own.obligations, &*theirs.obligations)
                    && !core::ptr::eq(&*own.local_ids, &*theirs.local_ids);
                (
                    own_among_others,
                    again.is_none(),
                    distinct,
                    own.ids.is_some(),
                    theirs.ids.is_some(),
                )
            })
            .expect("the path has its send side")
        })
        .unwrap()
        .expect("the link path exists");
    assert_eq!(seen, (false, true, true, true, true));
}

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
    let primary = Path::at(primary_key);
    let link_at =
        |key, over| Path::below(key, KeyAddress::<Path, Path>::child::<LinkNode, _>(over));
    let primary_links = [
        current_path,
        link_at(primary_key, first),
        link_at(primary_key, second),
    ];
    let other_link = link_at(list![2], other);
    let drain = |driver: &mut Driver<SendChoices>, link| {
        driver
            .operate(link, |view: send_views::LinkPathView<'_>| {
                let _ = ViewField::<decl::LinkPathExpiry<Duration>>::into_field(view)
                    .enter_close(ms(100));
            })
            .unwrap()
            .unwrap();
    };
    for link in &primary_links {
        drain(&mut driver, link);
    }
    driver
        .operate(&KeyAddress::here(), |view: send_views::RootView<'_>| {
            view.requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::EndSendSide(primary_key),
            ));
            view.requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::test_end_open(),
            ));
        })
        .unwrap()
        .unwrap();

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
                signal: ViewField::<
                    decl::PathResetSignal<
                        <RecordingChoices as sakuya_connection::v1::state_choices::StateMakerChoices>::ResetTokenRegistry,
                    >,
                >::field(&view),
            }
            .mark_received();
        })
        .unwrap()
        .unwrap();
    assert!(reset_received(&mut driver));

    drain(&mut driver, &other_link);
    driver
        .operate(&KeyAddress::here(), |view: send_views::RootView<'_>| {
            view.requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::EndSendSide(list![2]),
            ));
        })
        .unwrap()
        .unwrap();
    assert!(!reset_received(&mut driver));
}

#[test]
fn only_the_first_link_inherits_validation_before_the_initial_path_exists() {
    type Entry = sakuya_connection::kind::LinkEntry<RecordingChoices, ProtocolParts>;

    let SendRecoveryFixture {
        mut driver,
        peers: [first_registered, later, other_path],
        ..
    } = fixture();
    assert_eq!(
        driver.operate(&Path::at(U32LogicalPath::initial_key()), |_| ()),
        Ok(None)
    );
    for (link, expected) in [
        (first_registered, AddressValidation::Validated),
        (later, AddressValidation::NotValidated),
        (other_path, AddressValidation::NotValidated),
    ] {
        let entry = KeyAddress::<Root, Root>::child::<Entry, _>(link);
        assert_eq!(
            driver
                .operate(&entry, |view: send_views::LinkEntryView<'_>| {
                    ViewField::<decl::LinkFacts>::into_field(view).validation
                })
                .unwrap(),
            Some(expected)
        );
    }
}

#[test]
fn additional_paths_never_start_the_handshake_packet_number_spaces() {
    use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::{
        ApplicationData, Handshake,
    };

    let SendRecoveryFixture {
        mut driver,
        initial_path,
        recoveries,
        ..
    } = fixture();
    // The handshake key slots still exist and the two nonzero paths
    // were built first. Neither is the owner of the first flight.
    for key in [1, 2] {
        driver
            .operate(
                &Path::at(list![key]),
                |view: send_views::LogicalPathView<'_>| {
                    let numbers = ViewField::<decl::PacketNumbers>::field(&view);
                    assert!(numbers.0.get(Initial).is_none());
                    assert!(numbers.0.get(Handshake).is_none());
                    assert!(numbers.0.get(ApplicationData).is_some());
                    #[cfg(feature = "test-util")]
                    {
                        let sent = ViewField::<
                            decl::PathSendJournalsOf<RecordingChoices, ProtocolParts>,
                        >::into_field(view);
                        assert!(sent.journals_mut().get(Initial).is_none());
                        assert!(sent.journals_mut().get(Handshake).is_none());
                    }
                },
            )
            .unwrap()
            .unwrap();
    }
    for address in &recoveries {
        driver
            .operate(address, |view: RecoveryView<'_>| {
                let losses = ViewField::<
                    decl::RecoveryLossDetection<RecordingChoices, ProtocolParts>,
                >::field(&view);
                assert!(losses.0.get(Initial).is_none());
                assert!(losses.0.get(Handshake).is_none());
                assert!(losses.0.get(ApplicationData).is_some());
            })
            .unwrap()
            .unwrap();
    }
    driver
        .operate_named()
        .path_requests(
            &KeyAddress::here(),
            |nitori_hetero::list_pat![requests, _]| {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    initial_path.request(list![0]),
                ));
            },
        )
        .unwrap()
        .unwrap();
    driver
        .operate(
            &Path::at(list![0]),
            |view: send_views::LogicalPathView<'_>| {
                let numbers = ViewField::<decl::PacketNumbers>::field(&view);
                assert!(numbers.0.get(Initial).is_some());
                assert!(numbers.0.get(Handshake).is_some());
                assert!(numbers.0.get(ApplicationData).is_some());
            },
        )
        .unwrap()
        .unwrap();
}

#[cfg(feature = "test-util")]
#[test]
fn an_ack_on_a_different_logical_path_settles_only_the_target_packet_zero() {
    use sakuya_connection::{
        dispatch::{DispatchFacts, ReceivedProtection},
        feedback::InjectSummary,
        v1::{dispatch::frames_driver::receive_ack_on_path, feedback::ProbePingSummary},
    };
    use sakuya_recovery_v1::{
        packet_number_space::PacketNumberSpaceKind::ApplicationData,
        send_journals::{PacketSendAttempt, SendJournals},
    };
    use sakuya_var_int::{VarInt, VarIntField};
    use sakuya_wire_v1::frame::ack::AckFrame;
    let SendRecoveryFixture {
        mut driver,
        peers: [first, _, second],
        recoveries,
        ..
    } = fixture();
    let sent_at = ms(1);
    for (key, link, recovery) in [(1, &first, &recoveries[1]), (2, &second, &recoveries[3])] {
        let path = list![key];
        driver.operate(&Path::at(path), |view: send_views::LogicalPathView<'_>| {
            let send = ViewField::<decl::PathSendJournalsOf<RecordingChoices, ProtocolParts>>::into_field(view);
            let journal = &mut send.journals_mut().application_data;
            let mut attempt = journal.start_attempt((path, link.clone()));
            assert_eq!(attempt.packet_number(), PacketNumber::ZERO);
            attempt.record_frame(InjectSummary::inject_summary(ProbePingSummary), true, true);
            let sealed = attempt.seal(1200, false, EcnMarking::NotEct).unwrap();
            journal.sent(sealed, sent_at);
        }).unwrap().unwrap();
        driver.operate(recovery, |view: RecoveryView<'_>| {
            let loss = ViewField::<decl::RecoveryLossDetection<RecordingChoices, ProtocolParts>>::into_field(view);
            loss.0.get_mut(ApplicationData).unwrap().accept(PacketNumber::ZERO, sent_at, true, false, None);
        }).unwrap().unwrap();
    }
    let carrier = Path::at(list![1]);
    advance_to(ms(8));
    let facts = DispatchFacts::new(
        ReceivedProtection::OneRtt { key_generation: 0 },
        cid(&SERVER_CID),
        ms(8),
        (list![1], first),
    );
    let ack = AckFrame::from_packet_ranges(
        [PacketNumber::ZERO..=PacketNumber::ZERO],
        VarIntField::shortest(VarInt::ZERO),
        None,
    )
    .unwrap();
    let acknowledge = |driver: &mut Driver<SendChoices>, target| {
        driver.operate_named().ack_on_target(&carrier, |entries| {
            receive_ack_on_path::<RecordingChoices, ProtocolParts, send_views::AckCapability, _>(
                entries, &list![target], &ack, &facts,
            )
        }).unwrap().unwrap().unwrap()
    };
    assert_eq!(acknowledge(&mut driver, 42), None);
    assert_eq!(acknowledge(&mut driver, 2), Some(()));
    for (key, expected) in [(1, None), (2, Some(PacketNumber::ZERO))] {
        driver
            .operate(
                &Path::at(list![key]),
                |view: send_views::LogicalPathView<'_>| {
                    let numbers = ViewField::<decl::PacketNumbers>::field(&view);
                    assert_eq!(numbers.0.application_data.largest_acked(), expected);
                },
            )
            .unwrap()
            .unwrap();
    }
}
