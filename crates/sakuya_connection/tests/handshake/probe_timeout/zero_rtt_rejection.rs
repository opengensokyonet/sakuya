//! Reject application data through the real client connection's reaction.

use nitori_driver::need::Cap;
use sakuya_connection::{
    feedback::InjectSummary,
    v1::{
        component_events::ZeroRttRejected,
        feedback::ProbePingSummary,
        loss_detection::RecoveryLossDetection,
        spaces::{PathSendJournals, SendJournalsOf},
        zero_rtt_rejection::ZeroRttRejection,
    },
};
use sakuya_link::{EcnMarking, MIN_DATAGRAM_SIZE};
use sakuya_recovery_v1::{
    congestion::{
        CongestionController, SealedPacket,
        cubic::{Cubic, CubicConfig},
    },
    loss_detection::InFlightCharge,
    packet_number_space::PacketNumberSpaceKind::{ApplicationData, Initial},
    send_journals::{PacketSendAttempt, SendJournals, SentPacketState},
};

use super::*;

#[test]
fn rejecting_early_data_clears_only_its_records_and_keeps_pto_backoff() {
    type Journals = PathSendJournals<SendJournalsOf<ClientChoices, ProtocolParts>>;
    type Losses = RecoveryLossDetection<ClientChoices, ProtocolParts>;
    type Flight = HList![Mut<Losses>, Mut<InFlight>];
    type State = HList![Ref<Losses>, Ref<InFlight>, Ref<Pto>];

    let (mut driver, link, recovery) = client_with_recovery();
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let record = |driver: &mut Driver<DriverChoices>, space, size, sent_at| {
        driver
            .operate::<Path, Mut<Journals>, _, _, _>(&path, |all| {
                let journal = all.journals_mut().get_mut(space).unwrap();
                let mut attempt = journal.start_attempt(link.clone());
                let number = attempt.packet_number();
                attempt.record_frame(InjectSummary::inject_summary(ProbePingSummary), true, true);
                let sealed = attempt.seal(size, false, EcnMarking::NotEct).unwrap();
                if let Some(at) = sent_at {
                    journal.sent(sealed, at);
                }
                number
            })
            .unwrap()
            .unwrap()
    };
    // Generate the concrete charge values the client's Cubic factory stores.
    // Only packets accepted by the link enter recovery.
    let mut cubic = Cubic::new(CubicConfig::RECOMMENDED, MIN_DATAGRAM_SIZE);
    let mut accept = |driver: &mut Driver<DriverChoices>, space, number, bytes, now| {
        driver
            .operate::<RecoveryNode, Flight, _, _, _>(
                &recovery,
                |hlist_pat![losses, congestion]| {
                    congestion.add_in_flight(bytes);
                    let sent_state = cubic.on_packet_sealed(&SealedPacket {
                        bytes,
                        app_limited: false,
                        bytes_in_flight: congestion.bytes_in_flight(),
                        now,
                    });
                    losses.0.get_mut(space).unwrap().accept(
                        number,
                        now,
                        true,
                        false,
                        Some(InFlightCharge {
                            bytes,
                            app_limited: false,
                            sent_state,
                        }),
                    );
                },
            )
            .unwrap()
            .unwrap();
    };
    let state = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate::<RecoveryNode, State, _, _, _>(
                &recovery,
                |hlist_pat![losses, congestion, pto]| {
                    (
                        losses.0.get(Initial).unwrap().outstanding().len(),
                        losses.0.get(ApplicationData).unwrap().outstanding().len(),
                        congestion.bytes_in_flight(),
                        pto.backoff(),
                    )
                },
            )
            .unwrap()
            .unwrap()
    };
    let reject = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate::<Root, Cap<ZeroRttRejected>, _, _, _>(&root, |mut rejected| rejected.fire(()))
            .unwrap()
            .unwrap();
    };

    let initial = record(&mut driver, Initial, 1200, Some(ms(0)));
    let early = record(&mut driver, ApplicationData, 300, Some(ms(0)));
    let sealed = record(&mut driver, ApplicationData, 200, None);
    accept(&mut driver, Initial, initial, 1200, ms(0));
    accept(&mut driver, ApplicationData, early, 300, ms(0));
    driver
        .operate::<RecoveryNode, Mut<Pto>, _, _, _>(&recovery, |pto| pto.expired(ms(0)))
        .unwrap()
        .unwrap();

    assert_eq!(state(&mut driver), (1, 1, 1500, 1));
    advance_to(ms(1));
    reject(&mut driver);
    assert_eq!(state(&mut driver), (1, 0, 1200, 1));
    driver
        .operate::<Path, Mut<Journals>, _, _, _>(&path, |all| {
            assert!(
                all.journals_mut()
                    .get_mut(ApplicationData)
                    .unwrap()
                    .take_link_path(&link)
                    .next()
                    .is_none()
            );
        })
        .unwrap()
        .unwrap();

    let later = record(&mut driver, ApplicationData, 400, Some(ms(1)));
    assert_eq!(later, sealed.checked_add(1).unwrap());
    accept(&mut driver, ApplicationData, later, 400, ms(1));
    reject(&mut driver);
    assert_eq!(state(&mut driver), (1, 1, 1600, 1));
    driver
        .operate::<Path, HList![Ref<ZeroRttRejection>, Mut<Journals>], _, _, _>(
            &path,
            |hlist_pat![rejection, all]| {
                assert_eq!(rejection.rejected_in(&(early..=sealed)), Some(early));
                assert_eq!(rejection.rejected_in(&(sealed..=later)), Some(sealed));
                assert_eq!(rejection.rejected_in(&(later..=later)), None);
                let journal = all.journals_mut().get_mut(ApplicationData).unwrap();
                let record = journal.take_acknowledged(&(later..=later)).next().unwrap();
                assert_eq!(record.number, later);
                assert!(matches!(record.state, SentPacketState::Sent(at) if at == ms(1)));
            },
        )
        .unwrap()
        .unwrap();
}
