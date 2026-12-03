//! Settle sent packets through the native ACK path.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use core::num::NonZeroUsize;

use bytes::Bytes;
use kasen_handshake::engine::CryptoLevel;
use sakuya_connection::{
    dispatch::{DispatchFacts, ReceivedProtection},
    feedback::InjectSummary,
    frame_source::FrameSource,
    kind::LogicalPathRequest,
    v1::{
        ack::{
            AckError,
            driver::{AckDelayExponentIndex, receive_ack},
        },
        amplification::{AntiAmplification, AntiAmplificationFactor},
        datagram_batch::UnchargedCongestion,
        feedback::{CryptoSummary, ProbePingSummary},
        recovery::LinkPathCongestionState,
        sending::DatagramBatchOf,
    },
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    loss_detection::InFlightCharge,
    packet_number_space::PacketNumberSpaceKind::Initial,
    send_journals::{PacketSendAttempt, SendJournals},
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    frame::{ack::AckFrame, write::InFlightClass},
    packet_number::PacketNumber,
    role::Role,
};

use super::*;

#[test]
fn an_ack_from_another_link_settles_only_the_acknowledged_send_record() {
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
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        list![start],
        list![args, ()],
        ConnectionPriority::Normal,
    );

    let root = KeyAddress::<Root, Root>::here();
    driver
        .operate(&root, |view: RootView<'_>| {
            let sender = ViewField::<
                    decl::CryptoSender<decl::CryptoSendBufferOf<RecordingChoices>>,
                >::into_field(view);

            let _ = sender.write(Bytes::from_static(b"ab")).unwrap();
        })
        .unwrap()
        .unwrap();
    let unsent_crypto = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(&root, |view: RootView<'_>| {
                let sender = ViewField::<
                    decl::CryptoSender<decl::CryptoSendBufferOf<RecordingChoices>>,
                >::into_field(view);
                sender.first_unsent(CryptoLevel::Initial)
            })
            .unwrap()
            .unwrap()
    };

    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let links = [link(), link(), link()];
    driver
        .operate_named()
        .path_requests(
            &root,
            |nitori_hetero::list_pat![root_requests, link_requests, _]| {
                root_requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ));
                // Put the acknowledged recovery in the middle and give its
                // peers a different tree order from their allocation order.
                for link in [&links[2], &links[0], &links[1]] {
                    root_requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLinkPath {
                            path: SoleLogicalPath,
                            link: link.clone(),
                            start: LinkPathStart {
                                link: TestLink(link.clone()),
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
            },
        )
        .unwrap()
        .unwrap();

    const BYTES: usize = 1200;
    let sent_at = ms(1);
    let record_packet = |driver: &mut Driver<DriverChoices>, link: &common::TestLinkId, at| {
        driver
            .operate(&path, |view: LogicalPathView<'_>| {
                let journals = ViewField::<
                        decl::PathSendJournalsOf<RecordingChoices, ProtocolParts>,
                    >::into_field(view);

                let journals = journals.journals_mut().get_mut(Initial).unwrap();
                let mut attempt = journals.start_attempt(link.clone());
                let number = attempt.packet_number();
                attempt.record_frame(
                    InjectSummary::inject_summary(CryptoSummary {
                        level: CryptoLevel::Initial,
                        offset: VarInt::try_from(number.get()).unwrap(),
                        len: 1,
                    }),
                    true,
                    true,
                );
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
            .operate(&recovery, |view: RecoveryView<'_>| {
                let nitori_hetero::list_pat![losses, congestion] = view
                    .into_fields::<nitori_hetero::List![
                        decl::RecoveryLossDetection<RecordingChoices, ProtocolParts>,
                        decl::LinkPathCongestionState<Duration>,
                    ]>();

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
            })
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
    let ack = |driver: &mut Driver<DriverChoices>, largest: PacketNumber| {
        let frame = AckFrame::from_packet_ranges(
            [largest..=largest],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap();
        driver
            .operate_named()
            .receive_ack(&path, |mut loan| {
                receive_ack::<
                    RecordingChoices,
                    ProtocolParts,
                    DriverChoices,
                    (),
                    (),
                    AckDelayExponentIndex<ProtocolParts>,
                >(&mut loan, &frame, &packet)
            })
            .unwrap()
            .unwrap()
    };
    let observe = |driver: &mut Driver<DriverChoices>| {
        let largest = driver
            .operate(&path, |view: LogicalPathView<'_>| {
                let numbers = ViewField::<decl::PacketNumbers>::into_field(view);
                numbers.0.get(Initial).unwrap().largest_acked()
            })
            .unwrap()
            .unwrap();
        let flight = recoveries.each_ref().map(|(recovery, _)| {
            driver
                .operate(recovery, |view: RecoveryView<'_>| {
                    let congestion =
                        ViewField::<decl::LinkPathCongestionState<Duration>>::into_field(view);
                    congestion.bytes_in_flight()
                })
                .unwrap()
                .unwrap()
        });
        (largest, flight)
    };

    let first = recoveries[0].1;
    let unsent = recoveries[2].1.checked_add(1).unwrap();
    assert_eq!(observe(&mut driver), (None, [BYTES, BYTES, BYTES]));
    assert!(matches!(
        ack(&mut driver, unsent),
        Err(AckError::UnsentPacketAcknowledged { space: Initial, largest, next, .. })
            if largest == unsent && next == unsent
    ));
    assert_eq!(observe(&mut driver), (None, [BYTES, BYTES, BYTES]));
    assert_eq!(unsent_crypto(&mut driver), Some(VarInt::ZERO));

    events.borrow_mut().clear();
    ack(&mut driver, first).unwrap();
    assert_eq!(
        events.borrow().as_slice(),
        &[
            FactoryEvent::CongestionLent {
                at: received_at,
                peers: vec![links[0].clone(), links[1].clone()],
            },
            FactoryEvent::CongestionLent {
                at: received_at,
                peers: vec![links[2].clone(), links[1].clone()],
            },
            FactoryEvent::CongestionLent {
                at: received_at,
                peers: vec![links[2].clone(), links[0].clone()],
            },
        ],
    );
    assert_eq!(observe(&mut driver), (Some(first), [0, BYTES, BYTES]));
    assert_eq!(unsent_crypto(&mut driver), Some(VarInt::from_u32(1)));
    ack(&mut driver, first).unwrap();
    assert_eq!(observe(&mut driver), (Some(first), [0, BYTES, BYTES]));
    assert_eq!(unsent_crypto(&mut driver), Some(VarInt::from_u32(1)));

    // Send the remaining CRYPTO byte on the first path. Its real frame
    // summary should return this byte to the sender when the path ends.
    driver
        .operate(&path, |view: LogicalPathView<'_>| {
            let nitori_hetero::list_pat![send_journals, initial_keys, crypto_sender] = view
                .into_fields::<nitori_hetero::List![
                    decl::PathSendJournalsOf<RecordingChoices, ProtocolParts>,
                    decl::InitialKeys<RingBackend>,
                    decl::CryptoSender<decl::CryptoSendBufferOf<RecordingChoices>>,
                ]>();

            let mut batch =
                DatagramBatchOf::<RecordingChoices, ProtocolParts, ()>::new(NonZeroUsize::MIN);
            let mut congestion = LinkPathCongestionState::new();
            let mut controller = UnchargedCongestion::new();
            let mut amplification = AntiAmplification::new(AntiAmplificationFactor::MAX);
            amplification.received(BYTES);
            let scid = cid(&SERVER_CID);
            let mut datagram = batch.start_uncharged_datagram(
                received_at,
                cid(&CLIENT_DCID),
                Role::Server,
                scid.length(),
                BYTES,
                &mut congestion,
                &mut controller,
                &mut amplification,
                (),
            );
            let journal = send_journals.journals_mut().get_mut(Initial).unwrap();
            let packet = datagram
                .start_initial_packet(
                    journal.start_attempt(links[0].clone()),
                    initial_keys.send().unwrap(),
                    None,
                    scid,
                    Bytes::new(),
                )
                .unwrap()
                .open::<InFlightClass>();
            drop(crypto_sender.supply::<_, _, _>(CryptoLevel::Initial, packet));
            assert!(datagram.finish().is_some());
            let sealed = batch.take_first().unwrap().initial.unwrap().sealed;
            journal.sent(sealed, received_at);
        })
        .unwrap()
        .unwrap();
    assert_eq!(unsent_crypto(&mut driver), None);

    // Model recovery ownership after migration: a marked PING stays in the
    // first link's journal, but the surviving recovery owns its ECN credit.
    let marked = driver
        .operate(&path, |view: LogicalPathView<'_>| {
            let send_journals = ViewField::<
                decl::PathSendJournalsOf<RecordingChoices, ProtocolParts>,
            >::into_field(view);

            let journal = send_journals.journals_mut().get_mut(Initial).unwrap();
            let mut packet = journal.start_attempt(links[0].clone());
            let number = packet.packet_number();
            packet.record_frame(InjectSummary::inject_summary(ProbePingSummary), true, true);
            let sealed = packet.seal(BYTES, false, EcnMarking::Ect0).unwrap();
            journal.sent(sealed, received_at);
            number
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&recoveries[1].0, |view: RecoveryView<'_>| {
            let nitori_hetero::list_pat![ecn, loss_detection] = view
                .into_fields::<nitori_hetero::List![
                    decl::LinkPathEcnState<Duration>,
                    decl::RecoveryLossDetection<RecordingChoices, ProtocolParts>,
                ]>();

            loss_detection.0.get_mut(Initial).unwrap().accept(
                marked,
                received_at,
                true,
                false,
                None,
            );
            ecn.on_accepted(Initial, EcnMarking::Ect0);
            assert_eq!(ecn.marked_outstanding(), 1);
        })
        .unwrap()
        .unwrap();
    // Also leave a sealed record on that link and retain the other link's
    // original sent record while ending only the first link path.
    let _ = record_packet(&mut driver, &links[0], None);
    advance_to(ms(16));
    driver
        .operate(&path, |LogicalPathView { requests, .. }| {
            requests.push(NodeRequest::new(
                path.clone(),
                LogicalPathRequest::EndLinkPath(links[0].clone()),
            ));
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        driver.operate(&recoveries[0].0, |view: RecoveryView<'_>| {
            let congestion = ViewField::<decl::LinkPathCongestionState<Duration>>::into_field(view);
            congestion.bytes_in_flight()
        },),
        Ok(None)
    );

    driver
        .operate(&path, |view: LogicalPathView<'_>| {
            let journals =
                ViewField::<decl::PathSendJournalsOf<RecordingChoices, ProtocolParts>>::into_field(
                    view,
                );

            let journals = journals.journals_mut().get_mut(Initial).unwrap();
            assert!(journals.take_link_path(&links[0]).next().is_none());
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        driver.operate(&recoveries[1].0, |view: RecoveryView<'_>| {
            let ecn = ViewField::<decl::LinkPathEcnState<Duration>>::into_field(view);

            ecn.marked_outstanding()
        }),
        Ok(Some(0)),
    );
    assert_eq!(unsent_crypto(&mut driver), Some(VarInt::from_u32(1)));
    ack(&mut driver, recoveries[1].1).unwrap();
    assert_eq!(unsent_crypto(&mut driver), None);
}
