use nitori_driver_timer::TimerTable;
use nitori_hetero::List;
use sakuya_connection::{
    feedback::InjectSummary,
    kind::ConnectionPriority,
    v1::{
        driver_declarations::PathSendJournalsOf, feedback::ProbePingSummary,
        loss_detection::RecoveryLossDetection, pto::ProbeTimeout,
        recovery::LinkPathCongestionState,
    },
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    loss_detection::InFlightCharge,
    packet_number_space::PacketNumberSpaceKind::{self, ApplicationData, Initial},
    pto::ProbeCount,
    send_journals::{PacketSendAttempt, SendJournals},
};
use sakuya_var_int::codec::read_var_int;
use sakuya_wire_v1::{
    frame::{Frame, FrameTypeValue, codec::read_fields},
    role::Role,
};

use super::*;
use crate::congestion::{self, Observed};

fn recovery(link: &TestLinkId) -> KeyAddress<Root, RecoveryNode> {
    Path::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkNode, _, _>(link.clone(), KeyAddress::child::<RecoveryNode, _>(())),
    )
}

fn record_ping(server: &mut Server, space: PacketNumberSpaceKind, at: Duration) -> PacketNumber {
    advance_to(at);
    let path = Path::at(SoleLogicalPath);
    let number = server
        .driver
        .operate(&path, |mut view| {
            let journal =
                ViewField::<PathSendJournalsOf<ServerChoices, Parts>>::field_mut(&mut view)
                    .journals_mut()
                    .get_mut(space)
                    .unwrap();
            let mut packet = journal.start_attempt(server.link.clone());
            let number = packet.packet_number();
            packet.record_frame(InjectSummary::inject_summary(ProbePingSummary), true, true);
            let sealed = packet
                .seal(MIN_DATAGRAM_SIZE, false, EcnMarking::NotEct)
                .unwrap();
            journal.sent(sealed, at);
            number
        })
        .unwrap()
        .unwrap();
    let address = recovery(&server.link);
    server
        .driver
        .operate(&address, |view| {
            let list_pat![congestion, loss] = view.into_fields::<List![
                LinkPathCongestionState<Duration>,
                RecoveryLossDetection<ServerChoices, Parts>,
            ]>();
            loss.0.get_mut(space).unwrap().accept(
                number,
                at,
                true,
                false,
                Some(InFlightCharge {
                    bytes: MIN_DATAGRAM_SIZE,
                    app_limited: false,
                    path_challenge_past_window: false,
                    sent_state: Default::default(),
                }),
            );
            congestion.add_in_flight(MIN_DATAGRAM_SIZE);
        })
        .unwrap()
        .unwrap();
    server
        .driver
        .operate_named(|mut ops| ops.refresh_probe(&address, |notify| notify.defer()))
        .unwrap()
        .unwrap()
        .unwrap();
    number
}

fn deadline(server: &mut Server) -> Duration {
    server
        .driver
        .operate(&recovery(&server.link), |view| {
            let waker = ViewField::<ProbeTimeout<Duration>>::waker(&view);
            ViewField::<TimerTable<TestClock, ConnectionPriority>>::field(&view)
                .get(&waker)
                .expect("ack-eliciting data in flight armed a PTO")
        })
        .unwrap()
        .unwrap()
}

fn flight(server: &mut Server) -> usize {
    server
        .driver
        .operate(&recovery(&server.link), |view| {
            ViewField::<LinkPathCongestionState<Duration>>::field(&view).bytes_in_flight()
        })
        .unwrap()
        .unwrap()
}

fn probe_ping_events() -> Vec<String> {
    take_strategy_events()
        .into_iter()
        .filter(|event| event.contains("ProbePingIntent"))
        .collect()
}

fn frames(mut payload: Bytes) -> Vec<Frame<Bytes>> {
    let mut frames = Vec::new();
    while !payload.is_empty() {
        let kind = FrameTypeValue::of(read_var_int(&mut payload).unwrap()).unwrap();
        frames.push(read_fields(&mut payload, kind).unwrap());
    }
    frames
}

#[test]
fn each_of_two_probe_timeouts_gathers_a_ping_and_sends_it_in_exactly_two_datagrams() {
    let mut server = Server::new(
        AddressValidation::Validated,
        MIN_DATAGRAM_SIZE,
        Some(initial(0, PING)),
    );
    assert!(server.poll(ms(5)).is_pending());
    assert_eq!(common::take_sent().len(), 1, "the Initial ACK");
    let seeded = record_ping(&mut server, Initial, ms(6));
    assert_eq!(seeded, PacketNumber::new(1).unwrap());
    assert_eq!(deadline(&mut server), ms(1005));
    take_strategy_events();

    for (at, numbers) in [(ms(1005), [2, 3]), (ms(3003), [4, 5])] {
        assert!(server.poll(at - ms(1)).is_pending());
        assert!(probe_ping_events().is_empty());
        assert!(common::take_sent().is_empty());
        assert!(server.poll(at).is_pending());
        assert_eq!(
            probe_ping_events(),
            [
                "path 0: content ProbePingIntent { space: Initial, one_rtt_only: false }",
                "path 0: gone ProbePingIntent { space: Initial, one_rtt_only: false }",
            ]
        );
        let sent = common::take_sent();
        assert_eq!(sent.len(), 2);
        for ((_, datagram), number) in sent.iter().zip(numbers) {
            let payload = open_initial(datagram, PacketNumber::new(number).unwrap());
            assert_eq!(payload[0], 0x01, "the probe started with a PING");
            assert!(payload[1..].iter().all(|&byte| byte == 0));
        }
        assert!(server.poll(at + ms(1)).is_pending());
        assert!(common::take_sent().is_empty());
    }
}

#[test]
fn probes_inside_the_window_leave_no_permits_for_later_crypto() {
    let mut server = Server::new(
        AddressValidation::Validated,
        MIN_DATAGRAM_SIZE,
        Some(initial(0, PING)),
    );
    assert!(server.poll(ms(5)).is_pending());
    assert_eq!(common::take_sent().len(), 1, "the Initial ACK");
    record_ping(&mut server, Initial, ms(6));
    assert_eq!(flight(&mut server), 1200);
    assert_eq!(deadline(&mut server), ms(1005));

    assert!(server.poll(ms(1005)).is_pending());
    assert_eq!(common::take_sent().len(), 2);
    assert_eq!(flight(&mut server), 3600);
    let limits = strategy::observed_limits(0).unwrap();
    assert_eq!(limits.congestion_window_left, 8400);
    assert!(limits.pacing_allowance >= 8400);
    assert_eq!(limits.probe_permits, 0);

    server.write_crypto(Bytes::from_static(&[0x42; 11_400]));
    assert!(server.poll(ms(1006)).is_pending());
    assert_eq!(flight(&mut server), 12_000);
    assert_eq!(common::take_sent().len(), 7);

    // The next timeout counts from the last CRYPTO packet. Both probes
    // can pass the full window, even with more CRYPTO waiting.
    assert_eq!(deadline(&mut server), ms(3004));
    assert!(server.poll(ms(3004)).is_pending());
    assert_eq!(common::take_sent().len(), 2);
    assert_eq!(flight(&mut server), 14_400);
    assert_eq!(strategy::observed_limits(0).unwrap().probe_permits, 0);
}

#[test]
fn entering_recovery_sends_one_datagram_past_the_reduced_window() {
    let mut server = Server::new(
        AddressValidation::Validated,
        MIN_DATAGRAM_SIZE,
        Some(initial(0, &[0])),
    );
    server.write_crypto(Bytes::from_static(&[0x42; 60_000]));
    assert!(server.poll(ms(5)).is_pending());
    assert_eq!(common::take_sent().len(), 10);
    assert_eq!(flight(&mut server), 12_000);

    // Acknowledging packet 3 declares packet 0 lost. The eight remaining
    // packets already exceed NewReno's reduced window of 6000 bytes.
    server.receive(ms(45), initial(1, &[0x02, 3, 0, 0, 0]));
    assert!(congestion::take().contains(&Observed::Lost));
    assert_eq!(common::take_sent().len(), 1);
    assert_eq!(flight(&mut server), 10_800);
    assert_eq!(strategy::observed_limits(0).unwrap().probe_permits, 0);
}

#[test]
fn a_probe_datagram_whose_crypto_frame_leaves_no_room_for_a_ping_is_one_of_the_two() {
    let mut server = Server::new(
        AddressValidation::Validated,
        MIN_DATAGRAM_SIZE,
        Some(initial(0, PING)),
    );
    server.write_crypto(Bytes::from_static(&[0x42; 1500]));
    assert!(server.poll(ms(5)).is_pending());
    assert_eq!(common::take_sent().len(), 2, "the original CRYPTO flight");
    let at = deadline(&mut server);
    assert!(server.poll(at - ms(1)).is_pending());
    assert!(common::take_sent().is_empty());
    assert!(server.poll(at).is_pending());
    let sent = common::take_sent();
    let [(_, first), (_, second)] = sent.as_slice() else {
        panic!("the PTO must send exactly two datagrams");
    };
    let first = frames(open_initial(first, PacketNumber::new(2).unwrap()));
    let second = frames(open_initial(second, PacketNumber::new(3).unwrap()));
    let [Frame::Ack(_), Frame::Crypto(start)] = first.as_slice() else {
        panic!("the first probe is full with the ACK and CRYPTO: {first:?}");
    };
    assert_eq!(start.offset().get().get(), 0);
    let [Frame::Crypto(rest), Frame::Ping(_), padding @ ..] = second.as_slice() else {
        panic!("the second probe carries the remaining CRYPTO and a PING: {second:?}");
    };
    assert_eq!(rest.offset().get().get(), start.data().len() as u64);
    assert_eq!(rest.data().len() + start.data().len(), 1500);
    assert_eq!(strategy::observed_limits(0).unwrap().probe_permits, 0);
    assert!(
        padding
            .iter()
            .all(|frame| matches!(frame, Frame::Padding(_)))
    );
    let next = deadline(&mut server);
    assert!(server.poll(next - ms(1)).is_pending());
    assert!(common::take_sent().is_empty());
}

/// What the planner of the link path was last told of the backoff of its
/// probe timeout, and whether that is stalled.
fn told_backoff() -> (u32, bool) {
    let limits = strategy::observed_limits(0).expect("the sender planned");
    (limits.probe_timeout_backoff, limits.is_stalled())
}

#[test]
fn the_planner_is_told_the_backoff_of_the_probe_timeout_until_an_acknowledgment_resets_it() {
    let mut server = Server::new(
        AddressValidation::Validated,
        MIN_DATAGRAM_SIZE,
        Some(initial(0, PING)),
    );
    assert!(server.poll(ms(5)).is_pending());
    record_ping(&mut server, Initial, ms(6));
    assert!(server.poll(ms(7)).is_pending());
    assert_eq!(told_backoff(), (0, false));
    assert_eq!(deadline(&mut server), ms(1005));

    assert!(server.poll(ms(1005)).is_pending());
    assert_eq!(told_backoff(), (1, false), "one expiry is a lost tail");
    assert_eq!(deadline(&mut server), ms(3003));
    assert!(server.poll(ms(3003)).is_pending());
    assert_eq!(told_backoff(), (2, true), "about three timeouts of silence");
    common::take_sent();

    // the second expiry sent packets 4 and 5: acknowledging one is news
    server.receive(ms(3010), initial(1, &[0x02, 5, 0, 0, 0]));
    assert_eq!(told_backoff(), (0, false), "the acknowledgment resets it");
}

fn before_confirmation() -> Server {
    let mut server = Server::new(AddressValidation::Validated, 1452, Some(initial(0, &[0])));
    server.install_application_keys();
    assert!(server.poll(ms(13)).is_pending());
    assert!(common::take_sent().is_empty());
    server
}

#[test]
fn a_confirmed_link_path_sends_one_padded_ping_of_the_probe_size_and_waits_for_its_result() {
    let mut server = before_confirmation();
    server.confirm(ms(14));
    assert!(server.poll(ms(14)).is_pending());
    let sent = common::take_sent();
    let [(_, disclosure), (_, probe)] = sent.as_slice() else {
        panic!(
            "expected a connection ID and a datagram size probe, got {} datagrams",
            sent.len()
        );
    };
    assert_eq!(
        &open_one_rtt(disclosure, PacketNumber::ZERO)[..2],
        &[0x18, 0x01]
    );
    assert_eq!(probe.len(), 1326);
    let payload = open_one_rtt(probe, PacketNumber::new(1).unwrap());
    assert_eq!(payload[0], 0x01);
    assert!(payload[1..].iter().all(|&byte| byte == 0));
    assert!(server.poll(ms(100)).is_pending());
    assert!(
        common::take_sent().is_empty(),
        "the result of the probe is still pending"
    );
    let at = recovery(&server.link);
    server
        .driver
        .operate(&at, |view| {
            let losses = ViewField::<RecoveryLossDetection<ServerChoices, Parts>>::field(&view);
            let probe = losses
                .0
                .application_data
                .outstanding()
                .find(|packet| packet.pmtu_probe)
                .expect("the PMTU probe remains in flight");
            assert_eq!(probe.number, PacketNumber::new(1).unwrap());
        })
        .unwrap()
        .unwrap();
}

#[test]
fn giving_up_a_size_probe_three_times_retries_its_size() {
    use common::SendOutcome::{Accept, GiveUp};
    let mut server = before_confirmation();
    common::plan_sends([Accept(1), GiveUp, GiveUp, GiveUp]);
    server.confirm(ms(14));
    // The probe is the only datagram left, so each refusal pauses the sending
    // for 25 milliseconds.
    for at in [14, 39, 64] {
        assert!(server.poll(ms(at)).is_pending());
        let given_up: Vec<_> = common::take_given_up().iter().map(Bytes::len).collect();
        assert_eq!(given_up, [1326], "the refusal at {at} ms");
    }
    assert!(server.poll(ms(89)).is_pending());
    assert!(common::take_given_up().is_empty());
    let sent = common::take_sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].1.len(), 1326);
    assert!(
        congestion::take()
            .iter()
            .all(|event| { !matches!(event, Observed::Lost | Observed::PersistentCongestion) })
    );
    assert!(
        events::recorded(Role::Server)
            .iter()
            .all(|event| !matches!(event, events::Recorded::Lost { .. }))
    );
}

/// What falls due while the sending pauses after a refused size probe, here
/// an acknowledgment and a PING asked for, waits for the pause to end and goes
/// out then, the acknowledgment first.
#[test]
fn what_falls_due_in_the_pause_after_a_refused_size_probe_goes_out_when_it_ends() {
    use common::SendOutcome::{Accept, GiveUp};
    let mut server = before_confirmation();
    common::plan_sends([Accept(1), GiveUp]);
    server.confirm(ms(14));
    assert!(server.poll(ms(14)).is_pending());
    assert_eq!(common::take_given_up().len(), 1);
    assert_eq!(common::take_sent().len(), 1);

    // the second ack-eliciting packet makes the acknowledgment due at once
    server.receive(ms(20), one_rtt_from_client(0, PING));
    server.receive(ms(20), one_rtt_from_client(1, PING));
    request_ping(&mut server);
    for at in [20, 38] {
        assert!(server.poll(ms(at)).is_pending());
        assert!(common::take_sent().is_empty(), "sent at {at} ms");
    }
    assert!(server.poll(ms(39)).is_pending());
    let sent = common::take_sent();
    let first = frames(open_one_rtt(&sent[0].1, PacketNumber::new(2).unwrap()));
    assert!(
        first.iter().any(
            |frame| matches!(frame, Frame::Ack(ack) if ack.largest_acknowledged().get().get() == 1)
        ),
        "{first:?}"
    );
    assert!(!ping_pending(&mut server), "the PING went out too");
}

#[test]
fn a_link_below_the_minimum_declares_the_probe_lost_without_requesting_pto_datagrams() {
    let mut server = before_confirmation();
    server.confirm(ms(14));
    assert!(server.poll(ms(14)).is_pending());
    assert_eq!(common::take_sent().len(), 2);

    let other = link();
    server.add_candidate(other.clone());
    server.receive(ms(20), one_rtt_from_client(0, ACK_ZERO));
    assert_eq!(flight(&mut server), 1326);
    assert!(common::take_sent().is_empty());
    let original_deadline = deadline(&mut server);
    take_strategy_events();
    congestion::take();
    common::set_link_ceiling(&server.link, 1172);
    common::report_link_ceiling_changed(&server.link);
    assert!(server.poll(ms(21)).is_pending());
    assert_eq!(server.role(&other), Some(ObservedLinkPathRole::Candidate));
    assert!(server.poll(original_deadline).is_pending());
    assert_eq!(flight(&mut server), 0);
    let observed: Vec<_> = congestion::take()
        .into_iter()
        .filter(|event| !matches!(event, Observed::DatagramSize { .. }))
        .collect();
    assert_eq!(
        observed,
        [Observed::Removed {
            bytes: 1326,
            remaining: 0,
        }]
    );
    assert!(probe_ping_events().is_empty());
    assert!(common::take_sent().is_empty());
}

/// Packet 1 was declared lost and packet 5 probes the same size again.
fn retrying_a_lost_size_probe() -> Server {
    let mut server = before_confirmation();
    server.confirm(ms(14));
    assert!(server.poll(ms(14)).is_pending());
    let sent = common::take_sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].1.len(), 1326);
    let disclosure_size = sent[0].1.len();
    for _ in 0..3 {
        record_ping(&mut server, ApplicationData, ms(20));
    }
    let before = flight(&mut server);
    congestion::take();
    // ACK packet 4 and packet 0. Only the size probe (packet 1) is past the packet threshold.
    server.receive(ms(30), one_rtt_from_client(0, &[0x02, 4, 0, 1, 0, 2, 0]));
    assert_eq!(
        common::take_sent()
            .iter()
            .map(|(_, datagram)| datagram.len())
            .collect::<Vec<_>>(),
        [1326]
    );
    assert_eq!(
        flight(&mut server),
        before - disclosure_size - MIN_DATAGRAM_SIZE
    );
    let observations = congestion::take();
    assert!(
        observations
            .iter()
            .any(|event| matches!(event, Observed::Removed { bytes: 1326, .. }))
    );
    assert!(
        observations
            .iter()
            .all(|event| { !matches!(event, Observed::Lost | Observed::PersistentCongestion) })
    );
    server
}

#[test]
fn losing_a_size_probe_removes_its_bytes_and_a_late_ack_raises_the_size_in_use() {
    let mut server = retrying_a_lost_size_probe();
    let expected = PacketNumber::new(1).unwrap();
    server.receive(ms(31), one_rtt_from_client(1, &[0x02, 1, 0, 0, 0]));
    let observed = strategy::observed_limits(0).expect("the sender measured the new size");
    assert_eq!(observed.pmtu_conclusion, 1326);
    assert_eq!(
        congestion::take(),
        [Observed::DatagramSize {
            size: 1326,
            confirmed: true,
        }]
    );
    assert_eq!(
        common::take_sent()
            .iter()
            .map(|(_, datagram)| datagram.len())
            .collect::<Vec<_>>(),
        [1389]
    );
    assert!(events::recorded(Role::Server).iter().all(|event| {
        !matches!(event, events::Recorded::Lost { number, .. } if *number != expected.get())
    }));
}

#[test]
fn acknowledging_the_retry_keeps_the_larger_probe_in_flight_without_repeating_it() {
    let mut server = retrying_a_lost_size_probe();
    // The late ACK for packet 1 raises the conclusion while packet 5 is
    // still outstanding. Packet 6 probes halfway from 1326 to 1452.
    server.receive(ms(31), one_rtt_from_client(1, &[0x02, 1, 0, 0, 0]));
    let sent = common::take_sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1.len(), 1389);

    // Acknowledging packet 5 can also declare packet 2 lost.
    server.receive(ms(32), one_rtt_from_client(2, &[0x02, 5, 0, 0, 0]));
    request_ping(&mut server);
    assert!(server.poll(ms(33)).is_pending());
    let sent = common::take_sent();
    assert!(!sent.is_empty(), "the sender had a PING to send");
    assert!(sent.iter().all(|(_, datagram)| datagram.len() != 1389));
}

fn request_ping(server: &mut Server) {
    use nitori_driver::request::NodeRequest;
    use sakuya_connection::kind::ConnectionRequest;
    let here = KeyAddress::<Root, Root>::here();
    server
        .driver
        .operate(&here, |view| {
            view.requests.push(NodeRequest::new(
                here.clone(),
                ConnectionRequest::PingPath {
                    path: SoleLogicalPath,
                },
            ));
        })
        .unwrap()
        .unwrap();
}

fn ping_pending(server: &mut Server) -> bool {
    use sakuya_connection::v1::send::PendingProbePings;
    server
        .driver
        .operate(&link_address(&server.link), |view| {
            ViewField::<PendingProbePings>::field(&view).is_pending(ApplicationData)
        })
        .unwrap()
        .unwrap()
}

#[test]
fn a_component_wakes_an_idle_sender_and_repeated_requests_seal_one_ping() {
    let mut server = before_confirmation();
    request_ping(&mut server);
    request_ping(&mut server);
    assert!(ping_pending(&mut server));
    assert!(server.poll(ms(14)).is_pending());
    let sent = common::take_sent();
    let [(_, datagram)] = sent.as_slice() else {
        panic!("expected just one datagram, got {}", sent.len());
    };
    let payload = open_one_rtt(datagram, PacketNumber::ZERO);
    assert_eq!(payload[0], 0x01);
    assert!(payload[1..].iter().all(|&byte| byte == 0));
    assert!(!ping_pending(&mut server));
    assert!(server.poll(ms(15)).is_pending());
    assert!(common::take_sent().is_empty());
}

#[test]
fn a_requested_ping_inside_the_window_leaves_the_recovery_permit_available() {
    let mut server = before_confirmation();
    server
        .driver
        .operate(&recovery(&server.link), |mut view| {
            ViewField::<LinkPathCongestionState<Duration>>::field_mut(&mut view)
                .grant_probe_permits(ProbeCount::One);
        })
        .unwrap()
        .unwrap();
    request_ping(&mut server);
    assert!(server.poll(ms(14)).is_pending());
    assert_eq!(common::take_sent().len(), 1);
    assert!(!ping_pending(&mut server));
    assert_eq!(strategy::observed_limits(0).unwrap().probe_permits, 1);
}

#[test]
fn a_request_without_credit_gets_no_permit_and_waits_for_the_write() {
    let mut server = Server::new(AddressValidation::NotValidated, MIN_DATAGRAM_SIZE, None);
    server.install_application_keys();
    assert!(server.poll(ms(1)).is_pending());
    request_ping(&mut server);
    assert!(server.poll(ms(2)).is_pending());
    let limits = strategy::observed_limits(0).unwrap();
    assert_eq!(limits.anti_amplification_credit, Some(0));
    assert_eq!(limits.probe_permits, 0);
    assert!(common::take_sent().is_empty());
    assert!(ping_pending(&mut server));
    server.receive(ms(3), initial(0, &[0]));
    assert!(!common::take_sent().is_empty());
    assert!(!ping_pending(&mut server));
}

/// Whether the content of the packets `first` to `last` of `space` was handed
/// back to its frame sources, packet by packet. It takes the records out of
/// the journal: ask once, at the end of a test.
fn content_handed_back(
    server: &mut Server,
    space: PacketNumberSpaceKind,
    first: PacketNumber,
    last: PacketNumber,
) -> Vec<bool> {
    server
        .driver
        .operate(&Path::at(SoleLogicalPath), |mut view| {
            ViewField::<PathSendJournalsOf<ServerChoices, Parts>>::field_mut(&mut view)
                .journals_mut()
                .get_mut(space)
                .unwrap()
                .take_acknowledged(&(first..=last))
                .map(|record| record.content_handed_back)
                .collect()
        })
        .unwrap()
        .unwrap()
}

fn end_send_side(server: &mut Server) {
    use nitori_driver::request::NodeRequest;
    use sakuya_connection::kind::ConnectionRequest;
    let here = KeyAddress::<Root, Root>::here();
    server
        .driver
        .operate(&here, |view| {
            view.requests.push(NodeRequest::new(
                here.clone(),
                ConnectionRequest::EndSendSide(SoleLogicalPath),
            ));
        })
        .unwrap()
        .unwrap();
}

/// A server with two unacknowledged ack-eliciting packets in the Initial space
/// and two in the Application Data space.
fn server_with_packets_in_flight() -> (Server, [(PacketNumberSpaceKind, PacketNumber); 4]) {
    let mut server = Server::new(
        AddressValidation::Validated,
        MIN_DATAGRAM_SIZE,
        Some(initial(0, PING)),
    );
    assert!(server.poll(ms(5)).is_pending());
    common::take_sent();
    let packets = [Initial, Initial, ApplicationData, ApplicationData]
        .map(|space| (space, record_ping(&mut server, space, ms(6))));
    (server, packets)
}

fn all_content_handed_back(
    server: &mut Server,
    packets: [(PacketNumberSpaceKind, PacketNumber); 4],
) -> Vec<bool> {
    let [
        (_, first_initial),
        (_, last_initial),
        (_, first_data),
        (_, last_data),
    ] = packets;
    let mut handed = content_handed_back(server, Initial, first_initial, last_initial);
    handed.extend(content_handed_back(
        server,
        ApplicationData,
        first_data,
        last_data,
    ));
    handed
}

#[test]
fn the_content_of_every_packet_in_flight_stays_with_its_packet_while_the_send_side_lives() {
    let (mut server, packets) = server_with_packets_in_flight();
    assert!(server.poll(ms(7)).is_pending());
    assert_eq!(all_content_handed_back(&mut server, packets), [false; 4]);
}

#[test]
fn ending_the_send_side_of_an_open_connection_hands_back_the_content_of_every_packet_in_flight() {
    let (mut server, packets) = server_with_packets_in_flight();
    end_send_side(&mut server);
    assert!(server.poll(ms(7)).is_pending());
    assert_eq!(all_content_handed_back(&mut server, packets), [true; 4]);
}

#[test]
fn ending_the_send_side_after_the_connection_stopped_being_open_hands_back_nothing() {
    use nitori_driver::request::NodeRequest;
    use sakuya_connection::kind::ConnectionRequest;
    let (mut server, packets) = server_with_packets_in_flight();
    let here = KeyAddress::<Root, Root>::here();
    server
        .driver
        .operate(&here, |view| {
            view.requests.push(NodeRequest::new(
                here.clone(),
                ConnectionRequest::test_end_open(),
            ));
        })
        .unwrap()
        .unwrap();
    let _ = server.poll(ms(7));
    end_send_side(&mut server);
    let _ = server.poll(ms(8));
    assert_eq!(all_content_handed_back(&mut server, packets), [false; 4]);
}
