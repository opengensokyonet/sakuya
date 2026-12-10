//! Write the first ClientHello through the native driver.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{driver::Driver, need::EmptyPos, request::NodeRequest, structure::KeyAddress};
use sakuya_connection::{
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, Established, LinkPath, LinkPathStart,
        LogicalPath, start_initial_path,
    },
    part::TransportParameterPosition,
    send_strategy::{DatagramFillPlan, PlannedDatagram, PlannedPacketKind, SendStrategyTypes},
    share::SoleLogicalPath,
    start::PartStart,
    v1::{
        advancing::client_driver::RunClientHandshake,
        crypto::CryptoLevelMoveError,
        keys::HandshakeKeys,
        parameters::NoParameters,
        send::{CryptoIntent, SendTypes},
        send_planning::poll_datagram_plan,
    },
};
use sakuya_wire::parts::{Alternative, In, Sum2};
use sakuya_wire_v1::transport_parameters::{
    connection_id::{
        InitialSourceConnectionId, OriginalDestinationConnectionId, RetrySourceConnectionId,
    },
    integer::{
        ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
        InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni, InitialMaxStreamsBidi,
        InitialMaxStreamsUni, MaxAckDelay, MaxUdpPayloadSize,
    },
};

use super::*;

#[path = "driver_client_hello/handover.rs"]
mod handover;

type ProtocolParts = sakuya_wire::parts::List![v1::Part, watch::Part];
type Root = Connection<ClientChoices, ProtocolParts>;
type Layer = Established<ClientChoices, ProtocolParts>;

impl PartStart<ClientChoices, ProtocolParts> for watch::Part {}
impl sakuya_connection::connection_driver::PartKeeps<ClientChoices, ProtocolParts> for watch::Part {
    type Kept = ();
}
impl<Q: nitori_driver::call::Composition>
    sakuya_connection::connection_driver::RetainPart<ClientChoices, ProtocolParts, Q>
    for watch::Part
{
    fn retain(_: &mut nitori_driver::driver::Driver<Q>) {}
}

type ParamIndex<P> = <ProtocolParts as TransportParameterPosition<v1::Part, P>>::Index;
type MaxUdp = ParamIndex<MaxUdpPayloadSize>;
type MaxAck = ParamIndex<MaxAckDelay>;
type InitialSource = ParamIndex<InitialSourceConnectionId>;
type OriginalDestination = ParamIndex<OriginalDestinationConnectionId>;
type RetrySource = ParamIndex<RetrySourceConnectionId>;
type Check = sakuya_wire::parts::List![
    ((
        ParamIndex<ActiveConnectionIdLimit>,
        ParamIndex<InitialMaxData>,
        ParamIndex<InitialMaxStreamDataBidiLocal>,
        ParamIndex<InitialMaxStreamDataBidiRemote>,
        ParamIndex<InitialMaxStreamDataUni>,
        ParamIndex<InitialMaxStreamsBidi>,
        ParamIndex<InitialMaxStreamsUni>,
    ),),
    NoParameters
];
type ClientHandshake = RunClientHandshake<
    ClientChoices,
    ProtocolParts,
    In<0>,
    InitialSource,
    OriginalDestination,
    RetrySource,
    MaxUdp,
    MaxAck,
    Check,
>;

pub struct ClientHelloChoices;
crate::native_composition::native_composition! {
    mod views for ClientHelloChoices, ClientChoices, ProtocolParts;
    side client;
    watch [watch::Part];
    watch_handshake [ClientHandshake];
    watch_calls [handover::SendTestBatch];

    operations {
        write_close [WriteTestClose] on [kind::Connection<Choices, Protocol>] needs [SequentialNeeds<List![
            Mut<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
            Fire<CloseReasonWritten>,
        ]>];
        apply_application_close [ApplyApplicationClose] on [kind::Connection<Choices, Protocol>] needs [SequentialNeeds<List![
            Ref<CloseRequestCell<ApplicationErrorOf<Choices>>>,
            Cap<CloseConnection<Choices, Protocol>>,
        ]>];
        discard_initial_keys [DiscardInitialKeys] on [kind::Connection<Choices, Protocol>] needs [
            SequentialNeeds<List![
                Mut<InitialKeys<<Choices as StateMakerChoices>::Crypto>>,
                Fire<KeysDiscarded<Initial>>,
            ]>
        ];
        seal_close [SealTestClose] on [kind::LinkPath<Choices, Protocol>] needs [Cap<SendPathCapability>];
        begin_closing [BeginClosing] on [kind::Connection<Choices, Protocol>] needs [Cap<CloseConnection<Choices, Protocol>>];
    }
}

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
        nitori_hetero::list![start, ()],
        nitori_hetero::list![args, (), ()],
        ConnectionPriority::Normal,
    )
}

fn receive_retry(
    driver: &mut Driver<ClientHelloChoices>,
    over: &common::TestLinkId,
    source: sakuya_wire_v1::connection_id::ConnectionId,
    valid: bool,
) {
    use bytes::BytesMut;
    use sakuya_connection::v1::input::driver::receive_unprotected;
    use sakuya_packet_protection_v1::retry::compute_retry_integrity_tag;
    use sakuya_wire_v1::{
        connection_id::ConnectionIdLength, header::codec::write_retry_packet_without_tag,
        protected_packet::into_packets,
    };

    type Path = LogicalPath<ClientChoices, ProtocolParts>;
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let mut wire = Vec::new();
    write_retry_packet_without_tag(&mut wire, 0, cid(&CLIENT_CID), source, b"retry-token");
    let mut tag = compute_retry_integrity_tag(&AwsLcBackend, &cid(&CLIENT_DCID), &wire).unwrap();
    if !valid {
        tag[0] ^= 1;
    }
    wire.extend_from_slice(&tag);
    let packet = into_packets(BytesMut::from(wire.as_slice()), ConnectionIdLength::ZERO)
        .next()
        .unwrap()
        .unwrap();
    assert!(
        driver
            .run_scoped::<Path, views::ReceiveBatch, _>(&path, |mut phases| {
                receive_unprotected::<ClientChoices, ProtocolParts, _>(
                    &mut phases,
                    packet,
                    over,
                    ms(10),
                )
            })
            .unwrap()
            .unwrap()
            .is_continue()
    );
}

#[test]
fn the_native_client_takes_only_its_first_valid_retry() {
    let mut driver = client_driver();
    let over = link();
    let root = KeyAddress::<Root, Root>::here();
    type Path = LogicalPath<ClientChoices, ProtocolParts>;
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    driver
        .run_scoped::<Root, views::EnqueueInitialPath, _>(&root, |needs| {
            start_initial_path::<ClientChoices, ProtocolParts, EmptyPos>(
                needs,
                SoleLogicalPath,
                TestLink(over.clone()),
            );
        })
        .unwrap()
        .unwrap();
    use sakuya_recovery_v1::{
        packet_number_space::PacketNumberSpaceKind::Initial, send_journals::SendJournals,
    };
    use sakuya_wire_v1::packet_number::PacketNumber;
    assert_eq!(
        driver.operate(&path, |view: views::LogicalPathView<'_>| {
            let journals =
                ViewField::<decl::PathSendJournalsOf<ClientChoices, ProtocolParts>>::into_field(
                    view,
                );

            journals
                .journals_mut()
                .get(Initial)
                .unwrap()
                .next_packet_number()
        }),
        Ok(Some(PacketNumber::ZERO))
    );
    let source = cid(&SERVER_CID);
    let retry_source = |driver: &mut Driver<ClientHelloChoices>| {
        driver
            .operate(&root, |view: views::RootView<'_>| {
                let initial_destination_connection_ids =
                    ViewField::<decl::InitialDestinationConnectionIds>::into_field(view);
                initial_destination_connection_ids.retry_source()
            })
            .unwrap()
            .unwrap()
    };
    receive_retry(&mut driver, &over, source, false);
    assert_eq!(retry_source(&mut driver), None);
    receive_retry(&mut driver, &over, source, true);
    assert_eq!(retry_source(&mut driver), Some(source));
    receive_retry(&mut driver, &over, cid(&[0x42; 8]), true);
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
        .run_scoped::<Root, views::EnqueueInitialPath, _>(&root, |needs| {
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
    assert_eq!(driver.operate(&recovery, |_| ()), Ok(Some(())));

    let observe = |driver: &mut Driver<ClientHelloChoices>| {
        driver
            .operate(&KeyAddress::here(), |view: views::RootView<'_>| {
                let nitori_hetero::list_pat![sender, parameters, handshake, closed] = view
                    .into_fields::<nitori_hetero::List![
                        decl::CryptoSender<decl::CryptoSendBufferOf<ClientChoices>>,
                        decl::LocalTransportParameters<v1::Part>,
                        decl::HandshakeKeys<AwsLcBackend>,
                        decl::CloseReasonRecord<decl::CloseCauseOf<ClientChoices, ProtocolParts>>,
                    ]>();

                assert!(matches!(handshake, HandshakeKeys::NotYet));
                let source_id = parameters
                    .sent()
                    .and_then(|slots| {
                        *sakuya_wire::parts::Lookup::<Option<InitialSourceConnectionId>, _>::get(
                            slots,
                        )
                    })
                    .map(InitialSourceConnectionId::get);
                (
                    sender.has_unsent(CryptoLevel::Initial),
                    source_id,
                    closed.is_written(),
                )
            })
            .unwrap()
            .expect("the root exists")
    };

    assert_eq!(observe(&mut driver), (false, None, false));
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(observe(&mut driver), (true, Some(first_id), false));
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    assert_eq!(driver.operate(&layer, |_| ()), Ok(None));

    use v1::sending::planned_batch::FillBatchNeeds as _;

    let limits = driver
        .run_scoped::<LinkNode, views::RunLinkPathSend, _>(&link_path, |mut work| {
            work.conditions(ms(0))
        })
        .unwrap()
        .unwrap()
        .expect("the initial link still has an entry")
        .limits;
    driver
        .run_scoped::<LinkNode, views::RunLinkPathSend, _>(&link_path, |mut work| {
            let max_len = limits.capacity_for(sakuya_wire_v1::frame::write::FlightClass::AckOnly);
            let (_, overheads) = work.overheads(max_len);
            assert!(overheads.initial.is_some());
            assert!(overheads.expands_every_initial);
            assert!(overheads.handshake.is_none());
            work.plan_and_fill_fields(|fields| {
                let writer = fields.writer;
                let nitori_hetero::list_pat![journals, acks, _, _, _] = &writer.ack;
                let contents = nitori_hetero::list![
                    &**acks,
                    &**journals,
                    &*writer.crypto,
                    &*writer.own,
                    &*writer.tokens,
                    &*writer.ids,
                    &*writer.probe_pings,
                    &*writer.response,
                    &*writer.pmtu_probe,
                    &*writer.validation,
                    fields.close
                ];
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                let Poll::Ready(PlannedDatagram::Fill(plan)) =
                    poll_datagram_plan::<ClientChoices, ProtocolParts, ClientHelloChoices>(
                        fields.planner,
                        fields.core,
                        writer.publisher,
                        contents,
                        limits,
                        overheads,
                        &mut cx,
                    )
                else {
                    panic!("ClientHello should make an Initial datagram ready");
                };
                let first = plan.leading_content().expect("the plan has a first frame");
                assert_eq!(first.packet, PlannedPacketKind::Initial);
                type Types = SendTypes<ClientChoices, ProtocolParts>;
                let crypto = Sum2::V0(
                    <v1::send::SendIntents as Alternative<CryptoIntent, _>>::inject(
                        CryptoIntent::new(CryptoLevel::Initial, VarInt::ZERO),
                    ),
                );
                assert!(first.source == Types::frame_source(&crypto));
            });
        })
        .unwrap()
        .expect("the active link path exists");
}

#[test]
fn closing_wakes_the_waiting_handshake_and_stops_it_reading_crypto() {
    let mut driver = client_driver();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());

    let wakes = outer.wakes();
    driver
        .operate_named()
        .write_close(&KeyAddress::here(), |phases| {
            let (_, notify) = phases.next(|record| {
                assert!(record.record(CloseReason::IdleTimeout).is_some());
            });
            notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .expect("the root exists");
    assert!(outer.wakes() > wakes);
    assert!(outer.poll(&mut driver).is_pending());

    driver
        .operate(&KeyAddress::here(), |view: views::RootView<'_>| {
            let receiver = ViewField::<
                decl::CryptoReceiver<decl::CryptoReceiveBufferOf<ClientChoices>>,
            >::into_field(view);

            receiver
                .receive_frame(CryptoLevel::Initial, VarInt::ZERO, &[2, 0, 0, 1])
                .unwrap();
        })
        .unwrap()
        .expect("the root exists");
    assert!(outer.poll(&mut driver).is_pending());
    driver
        .operate(&KeyAddress::here(), |view: views::RootView<'_>| {
            let receiver = ViewField::<
                decl::CryptoReceiver<decl::CryptoReceiveBufferOf<ClientChoices>>,
            >::into_field(view);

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

    let mut driver = client_driver();
    let root = KeyAddress::<Root, Root>::here();
    driver
        .operate(&root, |view: views::RootView<'_>| {
            let nitori_hetero::list_pat![sender, close] = view.into_fields::<nitori_hetero::List![
                decl::CryptoSender<decl::CryptoSendBufferOf<ClientChoices>>,
                decl::CloseRequestCell<decl::ApplicationErrorOf<ClientChoices>>,
            ]>();

            assert!(!sender.has_unsent(CryptoLevel::Initial));
            close.request(common::AppClose(42));
        })
        .unwrap()
        .expect("the client root exists before polling");

    let mut cx = Context::from_waker(Waker::noop());
    driver
        .operate_named()
        .apply_application_close(&root, |phases| {
            v1::close_request::poll_application_close(
                || phases.next(|cell| cell.poll_take(&mut cx)),
                |closing, error| {
                    closing.next(|loan| {
                        v1::close_request::close_in_driver::<ClientChoices, ProtocolParts>(
                            loan, error,
                        );
                    });
                },
            )
            .expect("the application requested close");
        })
        .unwrap()
        .expect("the application close was consumed at the root");
    assert_eq!(driver.operate(&root, |_| ()), Err(OperateError::Ended));
    assert_eq!(Outer::new().poll(&mut driver), Poll::Ready(()));
    assert!(common::take_sent().is_empty());
}

#[test]
fn a_closing_client_link_seals_one_initial_datagram() {
    use std::sync::Arc;

    use sakuya_connection::{
        feedback::{FeedbackSummaryOf, InjectSummary},
        v1::{
            close::LocalCloseCause, close_packet::seal_driver::seal_close,
            feedback::ProbePingSummary, input::driver::ReceivePathPhases, sending::DatagramBatchOf,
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
    driver
        .operate(&root, |view: views::RootView<'_>| {
            let requests = view.requests;
            let close = ViewField::<
                decl::CloseReasonRecord<decl::CloseCauseOf<ClientChoices, ProtocolParts>>,
            >::into_field(view);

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
                        link: TestLink(link.clone()),
                        role: LinkPathRole::Closing(ms(100)),
                        peer_switched_local_id: false,
                    },
                },
            ));
        })
        .unwrap()
        .unwrap();

    type Summary = FeedbackSummaryOf<ClientChoices, ProtocolParts>;
    let next = driver
        .operate(&path, |view: views::LogicalPathView<'_>| {
            let journals =
                ViewField::<decl::PathSendJournalsOf<ClientChoices, ProtocolParts>>::into_field(
                    view,
                );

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
            .operate_named()
            .seal_close(&link_path, |mut phases| {
                seal_close::<ClientChoices, ProtocolParts>(&mut phases, ms(1))
            })
            .unwrap()
            .expect("the closing link path exists")
    };
    let stored = |driver: &mut Driver<ClientHelloChoices>| {
        driver
            .operate(&link_path, |view: views::LinkPathView<'_>| {
                let close = ViewField::<decl::ClosePacket>::into_field(view);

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

    type Sent = v1::recovery::SentStateOf<ClientChoices, ProtocolParts>;
    type Batch = DatagramBatchOf<ClientChoices, ProtocolParts, Sent>;
    let mut batch = Batch::new(core::num::NonZeroUsize::MIN);
    let poll_close = |driver: &mut Driver<ClientHelloChoices>, batch: &mut Batch| {
        driver
            .run_scoped::<LinkNode, views::RunLinkPathSend, _>(&link_path, |mut work| {
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                use v1::sending::send_path::SendPathPhases as _;
                work.fill_close_copies(batch, &mut cx)
            })
            .unwrap()
            .unwrap()
    };
    assert!(poll_close(&mut driver, &mut batch).is_ready());
    assert_eq!(batch.datagrams().next(), Some(datagram.as_ref()));
    assert!(batch.take_first().is_some());
    assert!(poll_close(&mut driver, &mut batch).is_pending());

    driver
        .run_scoped::<Path, views::ReceiveBatch, _>(&path, |mut phases| {
            phases.note_closing_datagram(&link)
        })
        .unwrap()
        .unwrap();
    assert!(poll_close(&mut driver, &mut batch).is_ready());
    assert_eq!(batch.datagrams().next(), Some(datagram.as_ref()));
}
