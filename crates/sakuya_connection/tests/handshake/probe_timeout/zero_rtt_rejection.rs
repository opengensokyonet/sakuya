//! Reject application data through the real client connection's reaction.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use sakuya_connection::{feedback::InjectSummary, v1::feedback::ProbePingSummary};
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
    let (mut driver, link, recovery) = client_with_recovery();
    let root = KeyAddress::<Root, Root>::here();
    let path = Path::at(SoleLogicalPath);
    let record = |driver: &mut Driver<DriverChoices>, space, size, sent_at| {
        driver
            .operate(&path, |view: LogicalPathView<'_>| {
                let all =
                    ViewField::<decl::PathSendJournalsOf<ClientChoices, ProtocolParts>>::into_field(
                        view,
                    );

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
            .operate(&recovery, |view: RecoveryView<'_>| {
                let nitori_hetero::list_pat![losses, congestion] = view
                    .into_fields::<nitori_hetero::List![
                        decl::RecoveryLossDetection<ClientChoices, ProtocolParts>,
                        decl::LinkPathCongestionState<Duration>,
                    ]>();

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
                        path_challenge_past_window: false,
                        sent_state,
                    }),
                );
            })
            .unwrap()
            .unwrap();
    };
    let state = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(&recovery, |view: RecoveryView<'_>| {
                let nitori_hetero::list_pat![losses, congestion, pto] = view
                    .into_fields::<nitori_hetero::List![
                        decl::RecoveryLossDetection<ClientChoices, ProtocolParts>,
                        decl::LinkPathCongestionState<Duration>,
                        decl::ProbeTimeout<Duration>,
                    ]>();

                (
                    losses.0.get(Initial).unwrap().outstanding().len(),
                    losses.0.get(ApplicationData).unwrap().outstanding().len(),
                    congestion.bytes_in_flight(),
                    pto.backoff(),
                )
            })
            .unwrap()
            .unwrap()
    };
    let reject = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate_named()
            .reject_early_data(&root, |mut firing| firing.fire(()))
            .unwrap()
            .unwrap();
    };

    let initial = record(&mut driver, Initial, 1200, Some(ms(0)));
    let early = record(&mut driver, ApplicationData, 300, Some(ms(0)));
    let sealed = record(&mut driver, ApplicationData, 200, None);
    accept(&mut driver, Initial, initial, 1200, ms(0));
    accept(&mut driver, ApplicationData, early, 300, ms(0));
    driver
        .operate(&recovery, |view: RecoveryView<'_>| {
            let pto = ViewField::<decl::ProbeTimeout<Duration>>::into_field(view);
            pto.expired(ms(0))
        })
        .unwrap()
        .unwrap();

    assert_eq!(state(&mut driver), (1, 1, 1500, 1));
    advance_to(ms(1));
    reject(&mut driver);
    assert_eq!(state(&mut driver), (1, 0, 1200, 1));
    driver
        .operate(&path, |view: LogicalPathView<'_>| {
            let all =
                ViewField::<decl::PathSendJournalsOf<ClientChoices, ProtocolParts>>::into_field(
                    view,
                );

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
        .operate(&path, |view: LogicalPathView<'_>| {
            let nitori_hetero::list_pat![rejection, all] = view.into_fields::<nitori_hetero::List![
                decl::ZeroRttRejection,
                decl::PathSendJournalsOf<ClientChoices, ProtocolParts>,
            ]>();

            assert_eq!(rejection.rejected_in(&(early..=sealed)), Some(early));
            assert_eq!(rejection.rejected_in(&(sealed..=later)), Some(sealed));
            assert_eq!(rejection.rejected_in(&(later..=later)), None);
            let journal = all.journals_mut().get_mut(ApplicationData).unwrap();
            let record = journal.take_acknowledged(&(later..=later)).next().unwrap();
            assert_eq!(record.number, later);
            assert!(matches!(record.state, SentPacketState::Sent(at) if at == ms(1)));
        })
        .unwrap()
        .unwrap();
}
