use nitori_driver_timer::TimerTable;
use sakuya_connection::{
    dispatch::{DispatchFacts, ReceivedProtection},
    feedback::InjectSummary,
    v1::{
        driver_declarations::{LossTimer, PathSendJournalsOf},
        feedback::{AckSummary, ProbePingSummary},
        loss_detection::RecoveryLossDetection,
        pto::ProbeTimeout,
        receive::process_driver::ReceivePacketPhases,
        recovery::LinkPathCongestionState,
    },
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    ack_obligation::AckDue,
    loss_detection::InFlightCharge,
    packet_number_space::PacketNumberSpaceKind::Initial,
    send_journals::{PacketSendAttempt, SendJournals, SentPacketState},
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire::parts::inject;
use sakuya_wire_v1::{frame::ack::AckFrame, packet_number::PacketNumber};

use super::*;

type RecoveryNode = Recovery<ServerChoices, Parts>;
const DATAGRAM_BYTES: usize = MIN_DATAGRAM_SIZE;

fn recovery_key(link: &TestLinkId) -> KeyAddress<Root, RecoveryNode> {
    Path::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkNode, _, _>(link.clone(), KeyAddress::child::<RecoveryNode, _>(())),
    )
}

fn record_initial(
    driver: &mut Tree,
    over: &TestLinkId,
    sent_at: Duration,
    ack_eliciting: bool,
) -> PacketNumber {
    advance_to(sent_at);
    let path = Path::at(SoleLogicalPath);
    let number = driver
        .operate(&path, |mut view| {
            let journal =
                ViewField::<PathSendJournalsOf<ServerChoices, Parts>>::field_mut(&mut view)
                    .journals_mut()
                    .get_mut(Initial)
                    .unwrap();
            let mut attempt = journal.start_attempt(over.clone());
            let number = attempt.packet_number();
            if ack_eliciting {
                attempt.record_frame(InjectSummary::inject_summary(ProbePingSummary), true, true);
            } else {
                let ack: AckSummary<Duration> = AckSummary {
                    largest: PacketNumber::ZERO,
                    before: AckDue::NotDue,
                };
                attempt.record_frame(InjectSummary::inject_summary(ack), false, false);
            }

            let sealed = attempt
                .seal(DATAGRAM_BYTES, false, EcnMarking::NotEct)
                .unwrap();
            journal.sent(sealed, sent_at);
            number
        })
        .unwrap()
        .unwrap();
    driver.operate(&recovery_key(over), |view| {
        let nitori_hetero::list_pat![congestion, loss] = view.into_fields::<nitori_hetero::List![LinkPathCongestionState<Duration>, RecoveryLossDetection<ServerChoices, Parts>]>();
        let charge = ack_eliciting.then(|| InFlightCharge { bytes: DATAGRAM_BYTES, app_limited: false, path_challenge_past_window: false, sent_state: Default::default() });
        loss.0.get_mut(Initial).unwrap().accept(number, sent_at, ack_eliciting, false, charge);
        if ack_eliciting {
            congestion.add_in_flight(DATAGRAM_BYTES);
        }
    }).unwrap().unwrap();
    number
}

fn acknowledge(driver: &mut Tree, over: &TestLinkId, number: PacketNumber, at: Duration) {
    advance_to(at);
    let path = Path::at(SoleLogicalPath);
    let facts = DispatchFacts::new(
        ReceivedProtection::Initial,
        cid(&SERVER_CID),
        at,
        over.clone(),
    );
    let frame =
        AckFrame::from_packet_ranges([number..=number], VarIntField::shortest(VarInt::ZERO), None)
            .unwrap();
    driver
        .run_scoped::<Path, ServerReceiveBatch, _>(&path, |mut phases| {
            phases.dispatch_frame(over, inject(FrameRun::Ack(frame)), &facts, false)
        })
        .unwrap()
        .unwrap()
        .unwrap();
}

#[test]
fn the_idle_timeout_is_at_least_three_probe_timeouts_of_the_current_rtt() {
    let (mut server, routing, initial) = new_server(AddressValidation::Validated);
    let over = link();
    add_link(
        &mut server,
        &over,
        sakuya_connection::role::LinkPathInitialRole::Active,
        Some(initial),
    );
    add_recovery(&mut server, &over);
    server
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |mut view| {
                ViewField::<IdleTimeout<Duration>>::field_mut(&mut view).set_peer(Some(ms(10_000)));
            },
        )
        .unwrap()
        .unwrap();
    let outer = Outer::new();
    let keys = PacketKeys::new();
    advance_to(ms(5));
    routing.deliver(padded_initial(0, PING, &keys.client_initial), &over);
    assert!(outer.poll(&mut server).is_pending());
    let deadline = |server: &mut Tree| {
        server
            .operate(
                &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
                |view| {
                    ViewField::<IdleTimeout<Duration>>::field(&view).deadline(Duration::checked_add)
                },
            )
            .unwrap()
            .unwrap()
    };
    assert_eq!(deadline(&mut server), Some(ms(10_005)));

    let probe = record_initial(&mut server, &over, ms(10), true);
    // Apply the recovery sample to the same logical path without advancing its
    // last packet-processed instant. The floor is recalculated from that instant.
    acknowledge(&mut server, &over, probe, ms(4_010));
    assert_eq!(deadline(&mut server), Some(ms(36_080)));
    for at in [ms(10_005), ms(36_079)] {
        advance_to(at);
        assert!(outer.poll(&mut server).is_pending());
    }
    advance_to(ms(36_080));
    assert!(outer.poll(&mut server).is_ready());
    assert!(events::recorded(Role::Server).iter().any(|event| matches!(
        event,
        events::Recorded::Closed {
            trigger: v1::events::CloseTrigger::IdleTimeout,
            ..
        }
    )));
}

#[derive(Debug, PartialEq, Eq)]
struct RecoveryStatus {
    in_flight: usize,
    outstanding: usize,
    permits: u8,
    backoff: u32,
    loss_at: Option<Duration>,
    probe_at: Option<Duration>,
}

fn status(driver: &mut Tree, over: &TestLinkId) -> RecoveryStatus {
    driver
        .operate(&recovery_key(over), |view| {
            let timer = ViewField::<LossTimer<Duration>>::waker(&view);
            let probe_timer = ViewField::<ProbeTimeout<Duration>>::waker(&view);
            let nitori_hetero::list_pat![congestion, loss, probe, timers] = view
                .into_fields::<nitori_hetero::List![
                    LinkPathCongestionState<Duration>, RecoveryLossDetection<ServerChoices, Parts>,
                    ProbeTimeout<Duration>, TimerTable<TestClock, ConnectionPriority>,
                ]>();
            RecoveryStatus {
                in_flight: congestion.bytes_in_flight(),
                outstanding: loss.0.get(Initial).unwrap().outstanding().len(),
                permits: congestion.probe_permits(),
                backoff: probe.backoff(),
                loss_at: timers.get(&timer),
                probe_at: timers.get(&probe_timer),
            }
        })
        .unwrap()
        .unwrap()
}

#[test]
fn the_time_threshold_declares_lost_what_it_waits_on() {
    let (mut server, _routing, initial) = new_server(AddressValidation::Validated);
    let over = link();
    add_link(
        &mut server,
        &over,
        sakuya_connection::role::LinkPathInitialRole::Active,
        Some(initial),
    );
    add_recovery(&mut server, &over);
    let sent_at = ms(10);
    let first = record_initial(&mut server, &over, sent_at, true);
    let second = record_initial(&mut server, &over, sent_at, true);
    let acked = record_initial(&mut server, &over, sent_at, false);
    acknowledge(&mut server, &over, acked, sent_at);
    let pending = status(&mut server, &over);
    assert_eq!(pending.in_flight, 2 * DATAGRAM_BYTES);
    assert_eq!(pending.outstanding, 2);
    assert_eq!(pending.permits, 0);
    assert_eq!(pending.backoff, 0);
    assert!(
        pending
            .loss_at
            .is_some_and(|at| ms(384) < at && at <= ms(385)),
        "{pending:?}"
    );
    assert_eq!(pending.probe_at, None);
    let outer = Outer::new();
    advance_to(ms(384));
    assert!(outer.poll(&mut server).is_pending());
    assert_eq!(status(&mut server, &over), pending);
    advance_to(ms(385));
    assert!(outer.poll(&mut server).is_pending());
    let settled = status(&mut server, &over);
    assert_eq!(settled.in_flight, 0);
    assert_eq!(settled.outstanding, 0);
    assert_eq!(settled.permits, 1);
    assert_eq!(settled.backoff, 0);
    assert_eq!((settled.loss_at, settled.probe_at), (None, None));

    let path = Path::at(SoleLogicalPath);
    let lost = server
        .operate(&path, |mut view| {
            let journal =
                ViewField::<PathSendJournalsOf<ServerChoices, Parts>>::field_mut(&mut view)
                    .journals_mut()
                    .get_mut(Initial)
                    .unwrap();
            journal
                .take_acknowledged(&(first..=second))
                .map(|packet| (packet.number, packet.state))
                .collect::<Vec<_>>()
        })
        .unwrap()
        .unwrap();
    let expected = SentPacketState::Lost {
        sent_at: Some(sent_at),
        retain_until: ms(3382),
    };
    assert_eq!(lost, [(first, expected), (second, expected)]);
}
