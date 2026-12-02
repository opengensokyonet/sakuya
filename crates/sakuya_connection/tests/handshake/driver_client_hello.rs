//! Write the first ClientHello through the native driver.

use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{
    driver::Driver,
    need::EmptyPos,
    request::NodeRequest,
    structure::{KeyAddress, Share},
};
use nitori_hetero::{List, list::List0};
use sakuya_connection::{
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, Established, LinkPath, LinkPathStart,
        LogicalPath, start_initial_path,
    },
    part::{ConnectionPart, DriverPartsOf},
    send_strategy::{DatagramFillPlan, PlannedDatagram, PlannedPacketKind, SendStrategyTypes},
    share::SoleLogicalPath,
    start::PartStart,
    v1::{
        advancing::client_driver::RunClientHandshake,
        crypto::CryptoLevelMoveError,
        keys::HandshakeKeys,
        parameters::NoParameters,
        send::{CryptoIntent, SendTypes},
        send_planning::{path_packet_overheads, poll_datagram_plan},
    },
};
use sakuya_wire::parts::{Alternative, In, Next, Sum2};
use sakuya_wire_v1::transport_parameters::connection_id::InitialSourceConnectionId;

use super::*;

type ProtocolParts = sakuya_wire::parts::List![v1::Part, watch::Part];
type Root = Connection<ClientChoices, ProtocolParts>;
type Layer = Established<ClientChoices, ProtocolParts>;
type DriverParts = DriverPartsOf<ClientChoices, ProtocolParts, ClientHelloChoices>;

impl PartStart<ClientChoices, ProtocolParts> for watch::Part {}

// The 17 v1 slots start with a three-item segment followed by two
// seven-item segments. The watch part contributes no parameters.
type MaxUdp = Next<In<0>>;
type MaxAck = Next<Next<In<1>>>;
type Slot14 = Next<Next<In<4>>>;
type InitialSource = Next<Next<In<5>>>;
type RetrySource = Next<Next<In<6>>>;
type Check = sakuya_wire::parts::List![
    ((
        Slot14,
        Next<In<1>>,
        Next<In<2>>,
        Next<In<3>>,
        Next<In<4>>,
        Next<In<5>>,
        Next<In<6>>,
    ),),
    NoParameters
];
type ClientHandshake = RunClientHandshake<
    ClientChoices,
    ProtocolParts,
    In<0>,
    InitialSource,
    In<0>,
    RetrySource,
    MaxUdp,
    MaxAck,
    Check,
>;

impl<L> ConnectionPart<ClientChoices, ProtocolParts, L> for watch::Part {
    type Args = ();
    type Shares = List![Share<Root, List0, List![ClientHandshake], List0>];
}

struct ClientHelloChoices;
macro_rules! client_operations {
    (operations [$($callback:tt)+] ($($state:tt)*) ()) => {
        $($callback)+! {
            $($state)* => [
                scoped inspect_send [InspectSend] [InspectSendLoan<'a>] on [LinkNode] {
                    phases { work => [LinkPathSendWork], }
                }
                scoped write_close [WriteTestClose] [WriteTestCloseLoan<'a>] on [Root] {
                    phases {
                        record => [HandshakeCloseRecord],
                        notify => [FireClosing],
                    }
                }
            ]
        }
    };
}

crate::native_composition::native_composition! {
    mod views for ClientHelloChoices, ClientChoices, ProtocolParts, DriverParts;
    side client;
    protocol_empty [watch::Part];
    shares [[crate::native_composition::empty_share]]
    content_empty [sakuya_connection::part::DriverPart<watch::Part, ClientChoices, ProtocolParts>];
    operations {
        [client_operations](),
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

#[test]
fn the_native_client_takes_only_its_first_valid_retry() {
    use bytes::BytesMut;
    use sakuya_connection::v1::input::driver::receive_unprotected;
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
        .operate_named()
        .start_initial_path(&root, |needs| {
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
        driver.operate(
            &path,
            |views::LogicalPathView {
                 send_journals: journals,
                 ..
             }| {
                journals
                    .journals_mut()
                    .get(Initial)
                    .unwrap()
                    .next_packet_number()
            }
        ),
        Ok(Some(PacketNumber::ZERO))
    );
    let original = cid(&CLIENT_DCID);
    let source = cid(&SERVER_CID);
    let retry_source = |driver: &mut Driver<ClientHelloChoices>| {
        driver
            .operate(
                &root,
                |views::RootView {
                     initial_destination_connection_ids,
                     ..
                 }| { initial_destination_connection_ids.retry_source() },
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
        assert!(
            driver
                .operate_named()
                .receive_packet(&path, |mut phases| {
                    receive_unprotected::<ClientChoices, ProtocolParts, _>(
                        &mut phases,
                        packet,
                        &over,
                        ms(10),
                    )
                })
                .unwrap()
                .unwrap()
                .is_continue()
        );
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
        .operate_named()
        .start_initial_path(&root, |needs| {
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
            .operate(
                &KeyAddress::here(),
                |views::RootView { crypto_sender: sender, local_transport_parameters: parameters, handshake_keys: handshake, close_reason: closed, .. }| {
                    assert!(matches!(handshake, HandshakeKeys::NotYet));
                    let source_id = parameters
                        .sent()
                        .and_then(|slots| {
                            *sakuya_wire::parts::Lookup::<Option<InitialSourceConnectionId>, _>::get(slots)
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
    assert_eq!(driver.operate(&layer, |_| ()), Ok(None));

    let limits = driver
        .operate_named()
        .inspect_send(&link_path, |mut phases| {
            phases
                .work(|mut work| sakuya_connection::__v1_evaluate_datagram!(&mut work, ms(0)))
                .unwrap()
        })
        .unwrap()
        .unwrap()
        .expect("the initial link still has an entry")
        .limits;
    driver
        .operate_named()
        .inspect_send(&link_path, |mut phases| {
            phases
                .work(|mut work| {
                    let max_len =
                        limits.capacity_for(sakuya_wire_v1::frame::write::FlightClass::AckOnly);
                    let (_, overheads) = work
                        .header_sizes(|header| {
                            path_packet_overheads::<ClientChoices, ProtocolParts, EmptyPos>(
                                header, max_len,
                            )
                        })
                        .unwrap();
                    assert!(overheads.initial.is_some());
                    assert!(overheads.expands_every_initial);
                    assert!(overheads.handshake.is_none());
                    work.plan_fields(|fields| {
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
                        let crypto = Sum2::V0(<v1::send::SendIntents as Alternative<
                            CryptoIntent,
                            _,
                        >>::inject(
                            CryptoIntent::new(CryptoLevel::Initial, VarInt::ZERO),
                        ));
                        assert!(first.source == Types::frame_source(&crypto));
                    })
                    .unwrap();
                })
                .unwrap();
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
        .write_close(&KeyAddress::here(), |mut phases| {
            phases
                .record(|record| {
                    assert!(record.record(CloseReason::IdleTimeout).is_some());
                })
                .unwrap();
            phases.notify(|mut firing| firing.fire(())).unwrap();
        })
        .unwrap()
        .expect("the root exists");
    assert!(outer.wakes() > wakes);
    assert!(outer.poll(&mut driver).is_pending());

    driver
        .operate(
            &KeyAddress::here(),
            |views::RootView {
                 crypto_receiver: receiver,
                 ..
             }| {
                receiver
                    .receive_frame(
                        CryptoLevel::Initial,
                        VarInt::ZERO,
                        Bytes::from_static(&[2, 0, 0, 1]),
                    )
                    .unwrap();
            },
        )
        .unwrap()
        .expect("the root exists");
    assert!(outer.poll(&mut driver).is_pending());
    driver
        .operate(
            &KeyAddress::here(),
            |views::RootView {
                 crypto_receiver: receiver,
                 ..
             }| {
                assert!(matches!(
                    receiver.move_input_to(CryptoLevel::Handshake),
                    Err(CryptoLevelMoveError::UnreadBytes { .. })
                ));
            },
        )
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
        .operate(
            &root,
            |views::RootView {
                 crypto_sender: sender,
                 close_request: close,
                 ..
             }| {
                assert!(!sender.has_unsent(CryptoLevel::Initial));
                close.request(common::AppClose(42));
            },
        )
        .unwrap()
        .expect("the client root exists before polling");

    let mut cx = Context::from_waker(Waker::noop());
    driver
        .operate_named()
        .apply_application_close(&root, |mut phases| phases.poll_application_close(&mut cx))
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
            close::LocalCloseCause,
            close_packet::seal_driver::seal_close,
            feedback::ProbePingSummary,
            input::driver::ReceivePathPhases,
            sending::{DatagramBatchOf, close_copies_driver::poll_close_copies},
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
        .operate(
            &root,
            |views::RootView {
                 close_reason: close,
                 requests,
                 ..
             }| {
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

    type Summary = FeedbackSummaryOf<ClientChoices, ProtocolParts>;
    let next = driver
        .operate(
            &path,
            |views::LogicalPathView {
                 send_journals: journals,
                 ..
             }| {
                let initial = journals.journals_mut().get_mut(Initial).unwrap();
                let mut attempt = initial.start_attempt(link.clone());
                assert_eq!(attempt.packet_number(), PacketNumber::ZERO);
                attempt.record_frame(Summary::inject_summary(ProbePingSummary), true, true);
                let sealed = attempt
                    .seal(MIN_DATAGRAM_SIZE, false, EcnMarking::NotEct)
                    .unwrap();
                initial.sent(sealed, ms(0));
                initial.next_packet_number()
            },
        )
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
            .operate(
                &link_path,
                |views::LinkPathView {
                     close_packet: close,
                     ..
                 }| {
                    close
                        .sealed()
                        .map(|sealed| (sealed.packet_number(Initial), sealed.datagram().clone()))
                },
            )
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
            .operate_named()
            .inspect_send(&link_path, |mut phases| {
                phases
                    .work(|mut work| {
                        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                        let filled = work
                            .amplify(|fields| {
                                poll_close_copies::<ClientChoices, ProtocolParts, ()>(
                                    fields, batch, &mut cx,
                                )
                            })
                            .unwrap();
                        if filled.credit_changed {
                            work.amplification_credit_changed(|mut firing| firing.fire(()));
                        }
                        filled.ready
                    })
                    .unwrap()
            })
            .unwrap()
            .unwrap()
    };
    assert!(poll_close(&mut driver, &mut batch).is_ready());
    assert_eq!(batch.datagrams().next(), Some(datagram.as_ref()));
    assert!(batch.take_first().is_some());
    assert!(poll_close(&mut driver, &mut batch).is_pending());

    driver
        .operate_named()
        .receive_packet(&path, |mut phases| phases.note_closing_datagram(&link))
        .unwrap()
        .unwrap();
    assert!(poll_close(&mut driver, &mut batch).is_ready());
    assert_eq!(batch.datagrams().next(), Some(datagram.as_ref()));
}
