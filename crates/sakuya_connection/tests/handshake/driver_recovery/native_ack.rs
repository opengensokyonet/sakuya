//! Settle sent packets through the native ACK path.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use core::{num::NonZeroUsize, ops::RangeInclusive};

use bytes::Bytes;
use kasen_handshake::crypto_stream::CryptoLevel;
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
    write::PaddingSummary,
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
    settle_and_end_link(false);
}

#[test]
fn ending_a_link_after_open_ends_still_releases_its_ecn_credit() {
    settle_and_end_link(true);
}

fn settle_and_end_link(end_open: bool) {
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
    } = sakuya_connection::kind::driver_before_initial_path::<DriverChoices, _, _>(
        TestClock,
        list![start],
        list![args, ()],
        ConnectionPriority::Normal,
    );

    let root = KeyAddress::<Root, Root>::here();
    driver
        .operate(
            &sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at(),
            |view: views::OpenView<'_>| {
                let sender = ViewField::<
                    decl::CryptoSender<decl::CryptoSendBufferOf<RecordingChoices>>,
                >::into_field(view);

                let _ = sender.write(Bytes::from_static(b"ab")).unwrap();
            },
        )
        .unwrap()
        .unwrap();
    let unsent_crypto = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(
                &sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at(),
                |view: views::OpenView<'_>| {
                    let sender = ViewField::<
                        decl::CryptoSender<decl::CryptoSendBufferOf<RecordingChoices>>,
                    >::into_field(view);
                    sender.first_unsent(CryptoLevel::Initial)
                },
            )
            .unwrap()
            .unwrap()
    };

    let path = Path::at(SoleLogicalPath);
    let links = [link(), link(), link()];
    driver
        .operate_named()
        .path_requests(
            &root,
            |nitori_hetero::list_pat![root_requests, link_requests]| {
                root_requests.push(NodeRequest::new(
                    root.clone(),
                    initial.path.request(SoleLogicalPath),
                ));
                // Put the acknowledged recovery in the middle and give its
                // peers a different tree order from their allocation order.
                let mut first_link = Some(initial.link);
                for link in [&links[2], &links[0], &links[1]] {
                    let is_first = first_link.is_some();
                    let start = LinkPathStart {
                        link: TestLink(link.clone()),
                        role: if is_first {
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
                        Some(first) => first.request(SoleLogicalPath, link.clone(), start),
                        None => ConnectionRequest::AddLinkPath {
                            path: SoleLogicalPath,
                            link: link.clone(),
                            start,
                        },
                    };
                    root_requests.push(NodeRequest::new(root.clone(), request));
                    let at = Path::below(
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
        let recovery = Path::below(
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
                        path_challenge_past_window: false,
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
    let link_address = |link: &common::TestLinkId| {
        Path::below(
            SoleLogicalPath,
            KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
        )
    };
    let last_new_ack = |driver: &mut Driver<DriverChoices>, link: &common::TestLinkId| {
        driver
            .operate(&link_address(link), |view: LinkPathView<'_>| {
                ViewField::<decl::LinkPathMigrationOf<RecordingChoices>>::into_field(view)
                    .last_new_ack_at()
            })
            .unwrap()
            .unwrap()
    };
    let ack = |driver: &mut Driver<DriverChoices>, range: RangeInclusive<PacketNumber>, at| {
        let packet = DispatchFacts::new(
            ReceivedProtection::Initial,
            cid(&SERVER_CID),
            at,
            links[1].clone(),
        );
        let frame =
            AckFrame::from_packet_ranges([range], VarIntField::shortest(VarInt::ZERO), None)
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
        ack(&mut driver, unsent..=unsent, received_at),
        Err(AckError::UnsentPacketAcknowledged { space: Initial, largest, next, .. })
            if largest == unsent && next == unsent
    ));
    assert_eq!(observe(&mut driver), (None, [BYTES, BYTES, BYTES]));
    assert_eq!(unsent_crypto(&mut driver), Some(VarInt::ZERO));

    assert_eq!(
        links.each_ref().map(|link| last_new_ack(&mut driver, link)),
        [None; 3]
    );
    let set_active = |driver: &mut Driver<DriverChoices>, target: Option<common::TestLinkId>| {
        let side = sakuya_connection::kind::SendSide::<RecordingChoices, ProtocolParts>::at(
            SoleLogicalPath,
        );
        driver
            .operate(&side, |view| {
                ViewField::<ActiveLinkPath<common::TestLinkId>>::into_field(view).set(target);
            })
            .unwrap()
            .unwrap();
    };
    set_active(&mut driver, Some(links[0].clone()));
    events.borrow_mut().clear();
    ack(&mut driver, first..=first, received_at).unwrap();
    assert_eq!(
        links.each_ref().map(|link| last_new_ack(&mut driver, link)),
        [Some(received_at), None, None]
    );
    // Each recovery lends its congestion state once to settle the ACK, then
    // once more, after all of them settled, when the ACK reads the windows
    // of all of them for the stream set. Both rounds see each recovery with
    // the other two as peers, in tree order.
    let round = || {
        [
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
        ]
    };
    let expected: Vec<_> = round().into_iter().chain(round()).collect();
    assert_eq!(events.borrow().as_slice(), expected);
    assert_eq!(observe(&mut driver), (Some(first), [0, BYTES, BYTES]));
    assert_eq!(unsent_crypto(&mut driver), Some(VarInt::from_u32(1)));
    ack(&mut driver, first..=first, ms(16)).unwrap();
    assert_eq!(last_new_ack(&mut driver, &links[0]), Some(received_at));
    assert_eq!(observe(&mut driver), (Some(first), [0, BYTES, BYTES]));
    assert_eq!(unsent_crypto(&mut driver), Some(VarInt::from_u32(1)));

    // Send the remaining CRYPTO byte on the first path. Its real frame
    // summary should return this byte to the sender when the path ends.
    driver
        .run_scoped::<Path, views::SealTestInitial, _>(
            &path,
            |nitori_hetero::list_pat![send_journals, initial_keys, senders]| {
                let crypto_sender =
                    senders.expect("the connection is open while sealing Initial packets");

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
                        initial_keys.keys().send().unwrap(),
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
            },
        )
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
    if end_open {
        driver
            .operate(&root, |view: RootView<'_>| {
                view.requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::test_end_open(),
                ));
            })
            .unwrap()
            .unwrap();
        let open = sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at();
        assert_eq!(driver.operate(&open, |_| ()), Ok(None));
    }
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
        }),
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
    if end_open {
        return;
    }
    assert_eq!(unsent_crypto(&mut driver), Some(VarInt::from_u32(1)));
    let set_active = |driver: &mut Driver<DriverChoices>, target: Option<common::TestLinkId>| {
        let side = sakuya_connection::kind::SendSide::<RecordingChoices, ProtocolParts>::at(
            SoleLogicalPath,
        );
        driver
            .operate(&side, |view| {
                ViewField::<ActiveLinkPath<common::TestLinkId>>::into_field(view).set(target);
            })
            .unwrap()
            .unwrap();
    };
    set_active(&mut driver, Some(links[1].clone()));
    ack(&mut driver, recoveries[1].1..=recoveries[1].1, ms(16)).unwrap();
    assert_eq!(unsent_crypto(&mut driver), None);
    assert_eq!(last_new_ack(&mut driver, &links[1]), Some(ms(16)));

    // PADDING alone yields no RTT sample. Include a late acknowledgment
    // in the same range so the largest packet is not newly acknowledged.
    let padding = |driver: &mut Driver<DriverChoices>, link: &common::TestLinkId, lost: bool| {
        driver
            .operate(&path, |view: LogicalPathView<'_>| {
                let journals = ViewField::<
                    decl::PathSendJournalsOf<RecordingChoices, ProtocolParts>,
                >::into_field(view);
                let journal = journals.journals_mut().get_mut(Initial).unwrap();
                let mut packet = journal.start_attempt(link.clone());
                let number = packet.packet_number();
                packet.record_frame(InjectSummary::inject_summary(PaddingSummary), false, true);
                let sealed = packet.seal(BYTES, false, EcnMarking::NotEct).unwrap();
                journal.sent(sealed, ms(16));
                if lost {
                    journal.declare_lost(number, ms(100)).unwrap();
                }
                number
            })
            .unwrap()
            .unwrap()
    };
    let fresh = padding(&mut driver, &links[2], false);
    let lost = padding(&mut driver, &links[1], true);
    set_active(&mut driver, Some(links[2].clone()));
    ack(&mut driver, fresh..=lost, ms(20)).unwrap();
    assert_eq!(last_new_ack(&mut driver, &links[2]), Some(ms(20)));
    assert_eq!(last_new_ack(&mut driver, &links[1]), Some(ms(16)));

    let earlier = padding(&mut driver, &links[2], false);
    ack(&mut driver, earlier..=earlier, ms(19)).unwrap();
    assert_eq!(last_new_ack(&mut driver, &links[2]), Some(ms(20)));

    let late = padding(&mut driver, &links[2], true);
    ack(&mut driver, late..=late, ms(21)).unwrap();
    assert_eq!(last_new_ack(&mut driver, &links[2]), Some(ms(20)));

    let inactive = padding(&mut driver, &links[2], false);
    set_active(&mut driver, None);
    ack(&mut driver, inactive..=inactive, ms(22)).unwrap();
    assert_eq!(last_new_ack(&mut driver, &links[2]), Some(ms(20)));
}
