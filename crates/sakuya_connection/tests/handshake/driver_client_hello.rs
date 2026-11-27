//! Write the first ClientHello through the native driver.

use frunk_core::{
    coproduct::Coproduct,
    hlist,
    hlist::Selector,
    hlist_pat,
    indices::{Here, There},
};
use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{
    capability::{Contribute, Contributed, DispatchRun, PartContribution},
    driver::Driver,
    id::Numbered,
    need::{Cap, EmptyPos, Mut, Plus, Pos, Ref, Requests, View},
    request::NodeRequest,
    structure::{KeyAddress, Share},
};
use sakuya_connection::{
    feedback::{FrameFeedback, SummaryFeedback},
    frame_source::FrameSourceKinds,
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, Established, LinkPath, LinkPathStart,
        LogicalPath, StartInitialPath, start_initial_path,
    },
    part::{ConnectionPart, DriverPart, DriverPartsOf},
    send_strategy::{
        DatagramFillPlan, PlannedDatagram, PlannedPacketKind, SendIntentPart, SendStrategyTypes,
    },
    share::SoleLogicalPath,
    start::PartStart,
    v1::{
        CloseCauseOf,
        advancing::client_driver::RunClientHandshake,
        close::CloseReasonRecord,
        component_events::CloseReasonWritten,
        crypto::{CryptoLevelMoveError, CryptoReceiver, send::CryptoSender},
        keys::HandshakeKeys,
        parameters::{LocalTransportParameters, NoParameters},
        send::{
            CryptoIntent, SendTypes,
            pending_driver::{DriverContents, GatherDriverContent},
        },
        send_planning::{
            DriverLinkPathPlannerOf, PathOverheadNeeds, PublisherOf, SendStrategyCore,
            SendStrategyOf, SendStrategyPublisher, path_packet_overheads, poll_datagram_plan,
        },
        sending::conditions_driver::{EvaluateDatagramNeeds, evaluate_datagram},
        state_choices::{CryptoReceiveBufferOf, CryptoSendBufferOf},
    },
};
use sakuya_wire_v1::transport_parameters::connection_id::InitialSourceConnectionId;

use super::*;

type ProtocolParts = HList![v1::Part, watch::Part];
type Root = Connection<ClientChoices, ProtocolParts>;
type Layer = Established<ClientChoices, ProtocolParts>;
type DriverParts = DriverPartsOf<ClientChoices, ProtocolParts, ClientHelloChoices>;

#[derive(Numbered)]
pub struct ClientHelloWatchNumber;

impl Numbered for watch::Part {
    type Number = <ClientHelloWatchNumber as Numbered>::Number;
}
impl PartStart<ClientChoices, ProtocolParts> for watch::Part {}

type Next2<I> = There<There<I>>;
type Next4<I> = Next2<Next2<I>>;
type Next8<I> = Next4<Next4<I>>;
type MaxUdp = Next2<There<Here>>;
type MaxAck = Next8<Next2<There<Here>>>;
type Slot14 = Next8<Next4<Next2<Here>>>;
type InitialSource = There<Slot14>;
type RetrySource = There<InitialSource>;

// Only v1 supplies parameters in this test composition. The source
// connection IDs are slots 15 and 16; the original destination is slot 0.
// ZeroRttLimitSlots takes the active CID limit and the six flow limits.
type Check = HList![
    ((
        Slot14,
        Next4<Here>,
        Next4<There<Here>>,
        Next4<Next2<Here>>,
        Next4<Next2<There<Here>>>,
        Next8<Here>,
        Next8<There<Here>>,
    ),),
    NoParameters
];
type ClientHandshake = RunClientHandshake<
    ClientChoices,
    ProtocolParts,
    Here,
    InitialSource,
    Here,
    RetrySource,
    MaxUdp,
    MaxAck,
    Check,
>;

impl<L> ConnectionPart<ClientChoices, ProtocolParts, L> for watch::Part {
    type Args = ();
    type Shares = HList![Share<Root, HNil, HList![ClientHandshake]>];
}

type Contributions = HList![
    PartContribution<
        DriverPart<v1::Part, ClientChoices, ProtocolParts>,
        DriverContents,
        GatherDriverContent<ClientChoices, ProtocolParts, Here>,
    >,
    PartContribution<
        DriverPart<v1::Part, ClientChoices, ProtocolParts>,
        FrameFeedback,
        RetryFeedback,
    >
];

struct RetryFeedback;
type RetrySummary =
    <<v1::Part as SendIntentPart>::FrameSources as FrameSourceKinds>::Summaries<Duration>;
impl Contribute<FrameFeedback> for RetryFeedback {
    type Needs = HNil;
    type Piece<'t> = Self;

    fn assemble<'t, I: Pos>(_: View<'t, HNil, I>) -> Self::Piece<'t> {
        Self
    }
}

impl
    DispatchRun<
        FrameFeedback,
        SummaryFeedback<'_, RetrySummary>,
        (
            Duration,
            sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
        ),
        (),
    > for RetryFeedback
{
    fn dispatch_run(
        &mut self,
        _: SummaryFeedback<'_, RetrySummary>,
        _: (
            Duration,
            sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
        ),
    ) {
        panic!("the fixture has not sealed a datagram");
    }
}

struct ClientHelloChoices;
nitori_driver::composition!(
    impl for ClientHelloChoices: Root, DriverParts, TestClock, ConnectionPriority, Contributions
);

fn client_driver() -> Driver<ClientHelloChoices> {
    common::reset_links();
    advance_to(ms(0));
    let first_id = cid(&CLIENT_CID);
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), first_id]);
    let (start, args) = args::<ClientChoices, ProtocolParts>(
        HandshakeStart::new(client_engine(&tls_clock(), 1), MessageLimits::default()),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    Driver::<ClientHelloChoices>::new(
        TestClock,
        hlist![start, ()],
        hlist![args, (), ()],
        ConnectionPriority::Normal,
    )
}

#[test]
fn the_native_client_takes_only_its_first_valid_retry() {
    use bytes::BytesMut;
    use sakuya_connection::v1::{
        connection_ids::InitialDestinationConnectionIds,
        input::driver::{ReceiveUnprotected, receive_unprotected},
    };
    use sakuya_packet_protection_v1::retry::compute_retry_integrity_tag;
    use sakuya_wire_v1::{
        connection_id::ConnectionIdLength, header::codec::write_retry_packet_without_tag,
        protected_packet::into_packets,
    };

    let mut driver = client_driver();
    let over = link();
    let root = KeyAddress::<Root, Root>::here();
    type Path = LogicalPath<ClientChoices, ProtocolParts>;
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    driver
        .operate::<Root, StartInitialPath<ClientChoices, ProtocolParts>, _, _, _>(&root, |needs| {
            start_initial_path::<ClientChoices, ProtocolParts, EmptyPos>(
                needs,
                SoleLogicalPath,
                TestLink(over.clone()),
            );
        })
        .unwrap()
        .unwrap();
    let original = cid(&CLIENT_DCID);
    let source = cid(&SERVER_CID);
    let retry_source = |driver: &mut Driver<ClientHelloChoices>| {
        driver
            .operate::<Root, Ref<InitialDestinationConnectionIds>, _, _, _>(
                &root,
                InitialDestinationConnectionIds::retry_source,
            )
            .unwrap()
            .unwrap()
    };
    let receive = |driver: &mut Driver<ClientHelloChoices>, source, valid| {
        let mut wire = Vec::new();
        write_retry_packet_without_tag(&mut wire, 0, cid(&CLIENT_CID), source, b"retry-token");
        let mut tag = compute_retry_integrity_tag(&RingBackend, &original, &wire);
        if !valid {
            tag[0] ^= 1;
        }
        wire.extend_from_slice(&tag);
        let packet = into_packets(BytesMut::from(wire.as_slice()), ConnectionIdLength::ZERO)
            .next()
            .unwrap()
            .unwrap();
        assert!(driver.operate::<Path, ReceiveUnprotected<ClientChoices, ProtocolParts, ClientHelloChoices>, _, _, _>(
            &path, |needs| receive_unprotected::<ClientChoices, ProtocolParts, ClientHelloChoices, _, _>(needs, packet, &over, ms(10)),
        ).unwrap().unwrap().is_continue());
    };
    receive(&mut driver, source, false);
    assert_eq!(retry_source(&mut driver), None);
    receive(&mut driver, source, true);
    assert_eq!(retry_source(&mut driver), Some(source));
    receive(&mut driver, cid(&[0x42; 8]), true);
    assert_eq!(retry_source(&mut driver), Some(source));
}

#[test]
fn the_native_client_writes_its_first_hello_and_sends_its_first_local_id() {
    let mut driver = client_driver();
    let first_id = cid(&CLIENT_CID);
    type Path = LogicalPath<ClientChoices, ProtocolParts>;
    type LinkNode = LinkPath<ClientChoices, ProtocolParts>;
    type RecoveryNode = sakuya_connection::kind::Recovery<ClientChoices, ProtocolParts>;
    let link = link();
    let root = KeyAddress::<Root, Root>::here();
    let link_path = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    driver
        .operate::<Root, StartInitialPath<ClientChoices, ProtocolParts>, _, _, _>(&root, |needs| {
            start_initial_path::<ClientChoices, ProtocolParts, EmptyPos>(
                needs,
                SoleLogicalPath,
                TestLink(link.clone()),
            )
        })
        .unwrap()
        .unwrap();
    let recovery = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
            link,
            KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
        ),
    );
    assert_eq!(
        driver.operate::<RecoveryNode, HNil, _, _, _>(&recovery, |_| ()),
        Ok(Some(()))
    );

    type Needs = HList![
        Ref<CryptoSender<CryptoSendBufferOf<ClientChoices>>>,
        Ref<LocalTransportParameters<v1::Part>>,
        Ref<HandshakeKeys<RingBackend>>,
        Ref<CloseReasonRecord<CloseCauseOf<ClientChoices, ProtocolParts>>>,
    ];
    let observe = |driver: &mut Driver<ClientHelloChoices>| {
        driver
            .operate::<Root, Needs, _, _, _>(
                &KeyAddress::here(),
                |hlist_pat![sender, parameters, handshake, closed]| {
                    assert!(matches!(handshake, HandshakeKeys::NotYet));
                    let source_id = parameters
                        .sent()
                        .and_then(|slots| {
                            *Selector::<Option<InitialSourceConnectionId>, _>::get(slots)
                        })
                        .map(InitialSourceConnectionId::get);
                    (
                        sender.has_unsent(CryptoLevel::Initial),
                        source_id,
                        closed.is_written(),
                    )
                },
            )
            .unwrap()
            .expect("the root exists")
    };

    assert_eq!(observe(&mut driver), (false, None, false));
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(observe(&mut driver), (true, Some(first_id), false));
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    assert_eq!(
        driver.operate::<Layer, HNil, _, _, _>(&layer, |_| ()),
        Ok(None)
    );

    let limits = driver
        .operate::<LinkNode, EvaluateDatagramNeeds<ClientChoices, ProtocolParts>, _, _, _>(
            &link_path,
            |needs| evaluate_datagram::<ClientChoices, ProtocolParts, _>(needs, ms(0)),
        )
        .unwrap()
        .unwrap()
        .expect("the initial link still has an entry")
        .limits;
    type PlannerNeeds = HList![
        Mut<DriverLinkPathPlannerOf<ClientChoices, ProtocolParts>>,
        Mut<SendStrategyCore<SendStrategyOf<ClientChoices, ProtocolParts>>>,
        Mut<SendStrategyPublisher<PublisherOf<ClientChoices, ProtocolParts>>>,
        Contributed<DriverContents, ClientHelloChoices>,
        PathOverheadNeeds<ClientChoices, ProtocolParts>,
    ];
    driver
        .operate::<LinkNode, PlannerNeeds, _, _, _>(
            &link_path,
            |hlist_pat![planner, core, publisher, contents, header]| {
                let max_len = limits.capacity_for(sakuya_wire_v1::frame::write::FlightClass::AckOnly);
                let (_, overheads) =
                    path_packet_overheads::<ClientChoices, ProtocolParts, EmptyPos>(header, max_len);
                assert!(overheads.initial.is_some());
                assert!(overheads.expands_every_initial);
                assert!(overheads.handshake.is_none());
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                let Poll::Ready(PlannedDatagram::Fill(plan)) =
                    poll_datagram_plan::<ClientChoices, ProtocolParts, ClientHelloChoices>(
                        planner, core, publisher, contents, limits, overheads, &mut cx,
                    )
                else {
                    panic!("ClientHello should make an Initial datagram ready");
                };
                let first = plan.leading_content().expect("the plan has a first frame");
                assert_eq!(first.packet, PlannedPacketKind::Initial);
                type Types = SendTypes<ClientChoices, ProtocolParts>;
                let crypto = Coproduct::Inl(Coproduct::inject(CryptoIntent::new(
                    CryptoLevel::Initial,
                    VarInt::ZERO,
                )));
                assert!(first.source == Types::frame_source(&crypto));
            },
        )
        .unwrap()
        .expect("the active link path exists");
}

#[test]
fn closing_wakes_the_waiting_handshake_and_stops_it_reading_crypto() {
    type Record = CloseReasonRecord<CloseCauseOf<ClientChoices, ProtocolParts>>;
    type Crypto = CryptoReceiver<CryptoReceiveBufferOf<ClientChoices>>;
    let mut driver = client_driver();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());

    let wakes = outer.wakes();
    driver
        .operate::<Root, Plus<HList![Mut<Record>, Cap<CloseReasonWritten>]>, _, _, _>(
            &KeyAddress::here(),
            |mut needs| {
                assert!(
                    needs
                        .take::<Mut<Record>, _>()
                        .record(CloseReason::IdleTimeout)
                        .is_some()
                );
                needs.take::<Cap<CloseReasonWritten>, _>().fire(());
            },
        )
        .unwrap()
        .expect("the root exists");
    assert!(outer.wakes() > wakes);
    assert!(outer.poll(&mut driver).is_pending());

    driver
        .operate::<Root, Mut<Crypto>, _, _, _>(&KeyAddress::here(), |receiver| {
            receiver
                .receive_frame(
                    CryptoLevel::Initial,
                    VarInt::ZERO,
                    Bytes::from_static(&[2, 0, 0, 1]),
                )
                .unwrap();
        })
        .unwrap()
        .expect("the root exists");
    assert!(outer.poll(&mut driver).is_pending());
    driver
        .operate::<Root, Mut<Crypto>, _, _, _>(&KeyAddress::here(), |receiver| {
            assert!(matches!(
                receiver.move_input_to(CryptoLevel::Handshake),
                Err(CryptoLevelMoveError::UnreadBytes { .. })
            ));
        })
        .unwrap()
        .expect("the root exists");
}

#[test]
fn an_application_close_ends_the_client_before_its_first_flight() {
    use std::task::{Context, Waker};

    use nitori_driver::driver::OperateError;
    use sakuya_connection::v1::close_request::{
        ApplicationCloseNeeds, CloseRequestCell, poll_application_close,
    };

    let mut driver = client_driver();
    let root = KeyAddress::<Root, Root>::here();
    type Sender = CryptoSender<CryptoSendBufferOf<ClientChoices>>;
    type Close = CloseRequestCell<common::AppClose>;
    driver
        .operate::<Root, HList![Ref<Sender>, Ref<Close>], _, _, _>(
            &root,
            |hlist_pat![sender, close]| {
                assert!(!sender.has_unsent(CryptoLevel::Initial));
                close.request(common::AppClose(42));
            },
        )
        .unwrap()
        .expect("the client root exists before polling");

    let mut cx = Context::from_waker(Waker::noop());
    driver
        .operate::<Root, ApplicationCloseNeeds<ClientChoices, ProtocolParts>, _, _, _>(
            &root,
            |needs| poll_application_close::<ClientChoices, ProtocolParts, _>(needs, &mut cx),
        )
        .unwrap()
        .expect("the application close was consumed at the root");
    assert_eq!(
        driver.operate::<Root, HNil, _, _, _>(&root, |_| ()),
        Err(OperateError::Ended)
    );
    assert_eq!(Outer::new().poll(&mut driver), Poll::Ready(()));
    assert!(common::take_sent().is_empty());
}

#[test]
fn a_closing_client_link_seals_one_initial_datagram() {
    use std::sync::Arc;

    use sakuya_connection::{
        feedback::{FeedbackSummaryOf, InjectSummary},
        v1::{
            close::LocalCloseCause,
            close_packet::{
                ClosePacket,
                seal_driver::{SealCloseNeeds, seal_close},
            },
            feedback::ProbePingSummary,
            input::driver::{NoteClosingDatagram, note_closing_datagram},
            sending::{
                DatagramBatchOf,
                close_copies_driver::{FillCloseCopies, poll_close_copies},
            },
            spaces::{PathSendJournals, SendJournalsOf},
        },
    };
    use sakuya_link::EcnMarking;
    use sakuya_recovery_v1::{
        packet_number_space::PacketNumberSpaceKind::Initial,
        send_journals::{PacketSendAttempt, SendJournals},
    };
    use sakuya_wire_v1::{
        packet_number::PacketNumber,
        protected_packet::{Packet, ProtectedPacket, into_packets},
    };

    let mut driver = client_driver();
    let root = KeyAddress::<Root, Root>::here();
    type Path = LogicalPath<ClientChoices, ProtocolParts>;
    type LinkNode = LinkPath<ClientChoices, ProtocolParts>;
    let link = link();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let link_path = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    type Record = CloseReasonRecord<CloseCauseOf<ClientChoices, ProtocolParts>>;
    driver
        .operate::<Root, HList![Mut<Record>, Requests<NodeRequest<Root, Root>>], _, _, _>(
            &root,
            |hlist_pat![close, requests]| {
                let cause = LocalCloseCause::Application(common::AppClose(42));
                assert!(close.record(CloseReason::Local(Arc::new(cause))).is_some());
                requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ));
                requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLinkPath {
                        path: SoleLogicalPath,
                        link: link.clone(),
                        start: LinkPathStart {
                            link: Some(TestLink(link.clone())),
                            role: LinkPathRole::Closing(ms(100)),
                            peer_switched_local_id: false,
                        },
                    },
                ));
            },
        )
        .unwrap()
        .unwrap();

    type Journals = PathSendJournals<SendJournalsOf<ClientChoices, ProtocolParts>>;
    type Summary = FeedbackSummaryOf<ClientChoices, ProtocolParts>;
    let next = driver
        .operate::<Path, Mut<Journals>, _, _, _>(&path, |journals| {
            let initial = journals.journals_mut().get_mut(Initial).unwrap();
            let mut attempt = initial.start_attempt(link.clone());
            assert_eq!(attempt.packet_number(), PacketNumber::ZERO);
            attempt.record_frame(Summary::inject_summary(ProbePingSummary), true, true);
            let sealed = attempt
                .seal(MIN_DATAGRAM_SIZE, false, EcnMarking::NotEct)
                .unwrap();
            initial.sent(sealed, ms(0));
            initial.next_packet_number()
        })
        .unwrap()
        .unwrap();

    let seal = |driver: &mut Driver<ClientHelloChoices>| {
        driver
            .operate::<LinkNode, SealCloseNeeds<ClientChoices, ProtocolParts>, _, _, _>(
                &link_path,
                |needs| seal_close::<ClientChoices, ProtocolParts, _>(needs, ms(1)),
            )
            .unwrap()
            .expect("the closing link path exists")
    };
    let stored = |driver: &mut Driver<ClientHelloChoices>| {
        driver
            .operate::<LinkNode, Ref<ClosePacket>, _, _, _>(&link_path, |close| {
                close
                    .sealed()
                    .map(|sealed| (sealed.packet_number(Initial), sealed.datagram().clone()))
            })
            .unwrap()
            .unwrap()
    };
    assert_eq!(stored(&mut driver), None);
    assert_eq!(seal(&mut driver), Some(()));
    let (number, datagram) = stored(&mut driver).unwrap();
    assert_eq!(number, Some(next));
    assert_eq!(datagram.len(), MIN_DATAGRAM_SIZE);
    let destination = cid(&CLIENT_DCID);
    let mut packets = into_packets(datagram.clone(), destination.length());
    let Some(Ok(Packet::Protected(ProtectedPacket::Initial(header, _)))) = packets.next() else {
        panic!("the stored close datagram has a protected Initial");
    };
    assert_eq!(header.dcid(), &destination);
    assert_eq!(header.scid(), &cid(&CLIENT_CID));
    assert!(packets.next().is_none());

    assert_eq!(seal(&mut driver), None);
    assert_eq!(stored(&mut driver), Some((number, datagram.clone())));

    type Batch = DatagramBatchOf<ClientChoices, ProtocolParts, ()>;
    let mut batch = Batch::new(core::num::NonZeroUsize::MIN);
    let poll_close = |driver: &mut Driver<ClientHelloChoices>, batch: &mut Batch| {
        driver
            .operate::<LinkNode, FillCloseCopies<ClientChoices, ProtocolParts>, _, _, _>(
                &link_path,
                |needs| {
                    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                    poll_close_copies::<ClientChoices, ProtocolParts, (), _>(needs, batch, &mut cx)
                },
            )
            .unwrap()
            .unwrap()
    };
    assert!(poll_close(&mut driver, &mut batch).is_ready());
    assert_eq!(batch.datagrams().next(), Some(datagram.as_ref()));
    assert!(batch.take_first().is_some());
    assert!(poll_close(&mut driver, &mut batch).is_pending());

    driver
        .operate::<Path, NoteClosingDatagram<ClientChoices>, _, _, _>(&path, |needs| {
            note_closing_datagram::<ClientChoices, _>(needs, &link);
        })
        .unwrap()
        .unwrap();
    assert!(poll_close(&mut driver, &mut batch).is_ready());
    assert_eq!(batch.datagrams().next(), Some(datagram.as_ref()));
}
