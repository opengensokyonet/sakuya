//! Settle a time-threshold loss through the recovery's registered timer.

use bytes::Bytes;
use kasen_handshake::engine::CryptoLevel;
use sakuya_connection::{
    dispatch::{DispatchFacts, ReceivedProtection},
    feedback::InjectSummary,
    frame_source::FrameSource,
    v1::{
        ack::driver::{AckDelayExponentIndex, receive_ack},
        amplification::{AntiAmplification, AntiAmplificationFactor},
        datagram_batch::UnchargedCongestion,
        feedback::ProbePingSummary,
        recovery::LinkPathCongestionState,
        sending::DatagramBatchOf,
    },
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    loss_detection::InFlightCharge,
    packet_number_space::PacketNumberSpaceKind::Initial,
    send_journals::{PacketSendAttempt, SendJournals, SentPacketState},
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    frame::{ack::AckFrame, write::InFlightClass},
    packet_number::PacketNumber,
    role::Role,
};

use super::*;

#[test]
fn the_loss_timer_returns_sent_crypto_after_the_time_threshold() {
    let RecoveryFactoryFixture {
        mut driver, second, ..
    } = recovery_factory_fixture();
    add_recovery_layers(&mut driver, [(&second, Some(ms(10)))]);
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let recovery = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
            second.clone(),
            KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
        ),
    );

    const BYTES: usize = 1200;
    let sent_at = ms(1);
    advance_to(sent_at);
    let ping = driver
        .operate(&path, |view: LogicalPathView<'_>| {
            let nitori_hetero::list_pat![journals, keys, sender] = view
                .into_fields::<nitori_hetero::List![
                    decl::PathSendJournalsOf<RecordingChoices, ProtocolParts>,
                    decl::InitialKeys<AwsLcBackend>,
                    decl::CryptoSender<decl::CryptoSendBufferOf<RecordingChoices>>,
                ]>();
            let journal = journals.journals_mut().get_mut(Initial).unwrap();
            let mut batch = DatagramBatchOf::<RecordingChoices, ProtocolParts, ()>::new(
                core::num::NonZeroUsize::MIN,
            );
            let mut controller = UnchargedCongestion::new();
            let mut congestion = LinkPathCongestionState::new();
            let mut amplification = AntiAmplification::new(AntiAmplificationFactor::MAX);
            amplification.received(BYTES);
            let scid = cid(&SERVER_CID);
            let mut datagram = batch.start_uncharged_datagram(
                sent_at,
                cid(&CLIENT_DCID),
                Role::Server,
                scid.length(),
                BYTES,
                &mut congestion,
                &mut controller,
                &mut amplification,
                (),
            );
            {
                let packet = datagram
                    .start_initial_packet(
                        journal.start_attempt(second.clone()),
                        keys.send().unwrap(),
                        None,
                        scid,
                        Bytes::new(),
                    )
                    .unwrap()
                    .open::<InFlightClass>();
                let _ = sender.write(Bytes::from_static(b"lost crypto")).unwrap();
                drop(sender.supply::<_, _, _>(CryptoLevel::Initial, packet));
            }
            assert!(datagram.finish().is_some());
            let sealed = batch.take_first().unwrap().initial.unwrap().sealed;
            assert_eq!(journal.sent(sealed, sent_at).number, PacketNumber::ZERO);
            let mut ping = journal.start_attempt(second.clone());
            ping.record_frame(InjectSummary::inject_summary(ProbePingSummary), true, true);
            let sealed = ping.seal(BYTES, false, EcnMarking::NotEct).unwrap();
            journal.sent(sealed, sent_at).number
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&recovery, |view: RecoveryView<'_>| {
            let nitori_hetero::list_pat![losses, congestion] = view
                .into_fields::<nitori_hetero::List![
                    decl::RecoveryLossDetection<RecordingChoices, ProtocolParts>,
                    LinkPathCongestionState<Duration>,
                ]>();
            for number in [PacketNumber::ZERO, ping] {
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
            }
        })
        .unwrap()
        .unwrap();

    let received_at = ms(11);
    advance_to(received_at);
    let packet = DispatchFacts::new(
        ReceivedProtection::Initial,
        cid(&SERVER_CID),
        received_at,
        second,
    );
    let frame =
        AckFrame::from_packet_ranges([ping..=ping], VarIntField::shortest(VarInt::ZERO), None)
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
        .unwrap();

    let observe = |driver: &mut Driver<DriverChoices>| {
        let recovery = driver
            .operate(&recovery, |view: RecoveryView<'_>| {
                let waker = ViewField::<decl::LossTimer<Duration>>::waker(&view);
                let nitori_hetero::list_pat![table, congestion] = view
                    .into_fields::<nitori_hetero::List![
                        decl::TimerTable<TestClock, ConnectionPriority>,
                        LinkPathCongestionState<Duration>,
                    ]>();
                (table.get(&waker), congestion.bytes_in_flight())
            })
            .unwrap()
            .unwrap();
        let unsent = driver
            .operate(&KeyAddress::here(), |view: RootView<'_>| {
                let sender = ViewField::<
                    decl::CryptoSender<decl::CryptoSendBufferOf<RecordingChoices>>,
                >::into_field(view);
                sender.first_unsent(CryptoLevel::Initial)
            })
            .unwrap()
            .unwrap();
        (recovery, unsent)
    };
    let deadline = ms(12) + Duration::from_micros(250);
    assert_eq!(observe(&mut driver), ((Some(deadline), BYTES), None));
    let outer = Outer::new();
    advance_to(deadline - Duration::from_micros(1));
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(observe(&mut driver), ((Some(deadline), BYTES), None));

    advance_to(deadline);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(observe(&mut driver), ((None, 0), Some(VarInt::ZERO)));
    driver
        .operate(&path, |view: LogicalPathView<'_>| {
            let journals =
                ViewField::<decl::PathSendJournalsOf<RecordingChoices, ProtocolParts>>::into_field(
                    view,
                );
            let journal = journals.journals_mut().get_mut(Initial).unwrap();
            let number = PacketNumber::ZERO;
            let record = journal
                .take_acknowledged(&(number..=number))
                .next()
                .unwrap();
            assert!(matches!(
                record.state,
                SentPacketState::Lost { sent_at: Some(at), .. } if at == sent_at
            ));
        })
        .unwrap()
        .unwrap();
}
