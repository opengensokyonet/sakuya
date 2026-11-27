//! Settle sent packets through the native ACK path.

use nitori_driver::{
    capability::{Contribute, DispatchRun, PartContribution},
    need::{Pos, Ref, View},
};
use sakuya_connection::{
    dispatch::{DispatchFacts, ReceivedProtection},
    feedback::{FrameFeedback, InjectSummary, SummaryFeedback},
    frame_source::FrameSourceKinds,
    kind::LogicalPathRequest,
    part::DriverPart,
    send_strategy::SendIntentPart,
    v1::{
        ack::{
            AckError,
            driver::{ReceiveAck, receive_ack},
        },
        feedback::ProbePingSummary,
        loss_detection::RecoveryLossDetection,
        recovery::LinkPathCongestionState,
        spaces::{PacketNumbers, PathSendJournals, SendJournalsOf},
    },
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    loss_detection::InFlightCharge,
    packet_number_space::PacketNumberSpaceKind::{self, Initial},
    send_journals::{PacketSendAttempt, SendJournals},
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{frame::ack::AckFrame, packet_number::PacketNumber};

use super::*;

type V1Summary =
    <<v1::Part as SendIntentPart>::FrameSources as FrameSourceKinds>::Summaries<Duration>;
type AckParts = DriverPartsOf<RecordingChoices, ProtocolParts, AckChoices>;
type Contributions = HList![
    PartContribution<
        DriverPart<v1::Part, RecordingChoices, ProtocolParts>,
        FrameFeedback,
        ObserveDelivery,
    >
];

struct AckChoices;
nitori_driver::composition!(
    impl for AckChoices: Root, AckParts, TestClock, ConnectionPriority, Contributions
);

thread_local! {
    static DELIVERED: RefCell<Vec<(Duration, PacketNumberSpaceKind)>> =
        const { RefCell::new(Vec::new()) };
}

struct ObserveDelivery;
impl Contribute<FrameFeedback> for ObserveDelivery {
    type Needs = HNil;
    type Piece<'t> = Self;

    fn assemble<'t, P: Pos>(_: View<'t, HNil, P>) -> Self::Piece<'t> {
        Self
    }
}

impl
    DispatchRun<
        FrameFeedback,
        SummaryFeedback<'_, V1Summary>,
        (Duration, PacketNumberSpaceKind),
        (),
    > for ObserveDelivery
{
    fn dispatch_run(
        &mut self,
        feedback: SummaryFeedback<'_, V1Summary>,
        arg: (Duration, PacketNumberSpaceKind),
    ) {
        assert!(matches!(feedback, SummaryFeedback::Delivered(_)));
        DELIVERED.with_borrow_mut(|delivered| delivered.push(arg));
    }
}

#[test]
fn an_ack_from_another_link_settles_only_the_acknowledged_send_record() {
    common::reset_links();
    advance_to(ms(0));
    DELIVERED.with_borrow_mut(Vec::clear);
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
    let mut driver = Driver::<AckChoices>::new(
        TestClock,
        hlist![start],
        hlist![args, ()],
        ConnectionPriority::Normal,
    );

    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let links = [link(), link()];
    type Add = HList![
        Requests<NodeRequest<Root, Root>>,
        Requests<NodeRequest<Root, LinkNode>>
    ];
    driver
        .operate::<Root, Add, _, _, _>(&root, |hlist_pat![root_requests, link_requests]| {
            root_requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLogicalPath(SoleLogicalPath),
            ));
            for link in &links {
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
                let at = KeyAddress::<Root, Root>::below::<Path, _, _>(
                    SoleLogicalPath,
                    KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
                );
                link_requests.push(NodeRequest::new(
                    at,
                    LinkPathRequest::AddRecovery(RecoveryStart {
                        initial_rtt: Some(ms(10)),
                    }),
                ));
            }
        })
        .unwrap()
        .unwrap();

    type Journals = PathSendJournals<SendJournalsOf<RecordingChoices, ProtocolParts>>;
    type Losses = RecoveryLossDetection<RecordingChoices, ProtocolParts>;
    type Congestion = LinkPathCongestionState<Duration>;
    const BYTES: usize = 1200;
    let sent_at = ms(1);
    let record_packet = |driver: &mut Driver<AckChoices>, link: &common::TestLinkId, at| {
        driver
            .operate::<Path, Mut<Journals>, _, _, _>(&path, |journals| {
                let journals = journals.journals_mut().get_mut(Initial).unwrap();
                let mut attempt = journals.start_attempt(link.clone());
                let number = attempt.packet_number();
                attempt.record_frame(InjectSummary::inject_summary(ProbePingSummary), true, true);
                let sealed = attempt.seal(BYTES, false, EcnMarking::NotEct).unwrap();
                if let Some(at) = at {
                    journals.sent(sealed, at);
                }
                number
            })
            .unwrap()
            .unwrap()
    };
    let recoveries = links.each_ref().map(|link| {
        let number = record_packet(&mut driver, link, Some(sent_at));
        let recovery = KeyAddress::<Root, Root>::below::<Path, _, _>(
            SoleLogicalPath,
            KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
                link.clone(),
                KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
            ),
        );
        driver
            .operate::<RecoveryNode, HList![Mut<Losses>, Mut<Congestion>], _, _, _>(
                &recovery,
                |hlist_pat![losses, congestion]| {
                    losses.0.get_mut(Initial).unwrap().accept(
                        number,
                        sent_at,
                        true,
                        false,
                        Some(InFlightCharge {
                            bytes: BYTES,
                            app_limited: false,
                            sent_state: (),
                        }),
                    );
                    congestion.add_in_flight(BYTES);
                },
            )
            .unwrap()
            .unwrap();
        (recovery, number)
    });

    let received_at = ms(15);
    advance_to(received_at);
    let packet = DispatchFacts::new(
        ReceivedProtection::Initial,
        cid(&SERVER_CID),
        received_at,
        links[1].clone(),
    );
    let ack = |driver: &mut Driver<AckChoices>, largest: PacketNumber| {
        let frame = AckFrame::from_packet_ranges(
            [largest..=largest],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap();
        driver
            .operate::<Path, ReceiveAck<RecordingChoices, ProtocolParts, AckChoices>, _, _, _>(
                &path,
                |needs| {
                    receive_ack::<RecordingChoices, ProtocolParts, AckChoices, _, _, _, _>(
                        needs, &frame, &packet,
                    )
                },
            )
            .unwrap()
            .unwrap()
    };
    let observe = |driver: &mut Driver<AckChoices>| {
        let largest = driver
            .operate::<Path, Ref<PacketNumbers>, _, _, _>(&path, |numbers| {
                numbers.0.get(Initial).unwrap().largest_acked()
            })
            .unwrap()
            .unwrap();
        let flight = recoveries.each_ref().map(|(recovery, _)| {
            driver
                .operate::<RecoveryNode, Ref<Congestion>, _, _, _>(recovery, |congestion| {
                    congestion.bytes_in_flight()
                })
                .unwrap()
                .unwrap()
        });
        (largest, flight)
    };

    let first = recoveries[0].1;
    let unsent = recoveries[1].1.checked_add(1).unwrap();
    assert_eq!(observe(&mut driver), (None, [BYTES, BYTES]));
    assert!(matches!(
        ack(&mut driver, unsent),
        Err(AckError::UnsentPacketAcknowledged { space: Initial, largest, next, .. })
            if largest == unsent && next == unsent
    ));
    assert_eq!(observe(&mut driver), (None, [BYTES, BYTES]));
    DELIVERED.with_borrow(|delivered| assert!(delivered.is_empty()));

    ack(&mut driver, first).unwrap();
    assert_eq!(observe(&mut driver), (Some(first), [0, BYTES]));
    ack(&mut driver, first).unwrap();
    assert_eq!(observe(&mut driver), (Some(first), [0, BYTES]));
    DELIVERED.with_borrow(|delivered| assert_eq!(delivered, &[(received_at, Initial)]));

    // Leave sent and sealed packets on the first path and the original
    // sent packet on the second. End only the first path through the driver.
    let _ = record_packet(&mut driver, &links[0], Some(received_at));
    let _ = record_packet(&mut driver, &links[0], None);
    advance_to(ms(16));
    driver
        .operate::<Path, Requests<NodeRequest<Root, Path>>, _, _, _>(&path, |requests| {
            requests.push(NodeRequest::new(
                path.clone(),
                LogicalPathRequest::EndLinkPath(links[0].clone()),
            ));
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        driver.operate::<RecoveryNode, Ref<Congestion>, _, _, _>(&recoveries[0].0, |congestion| {
            congestion.bytes_in_flight()
        },),
        Ok(None)
    );

    driver
        .operate::<Path, Mut<Journals>, _, _, _>(&path, |journals| {
            let journals = journals.journals_mut().get_mut(Initial).unwrap();
            assert!(journals.take_link_path(&links[0]).next().is_none());
        })
        .unwrap()
        .unwrap();
    ack(&mut driver, recoveries[1].1).unwrap();
    DELIVERED.with_borrow(|delivered| {
        assert_eq!(delivered, &[(received_at, Initial), (received_at, Initial)]);
    });
}
