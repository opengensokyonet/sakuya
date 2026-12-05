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
    KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::below::<LinkNode, _, _>(link.clone(), KeyAddress::child::<RecoveryNode, _>(())),
    )
}

fn record_ping(server: &mut Server, space: PacketNumberSpaceKind, at: Duration) -> PacketNumber {
    advance_to(at);
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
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
                    sent_state: Default::default(),
                }),
            );
            congestion.add_in_flight(MIN_DATAGRAM_SIZE);
        })
        .unwrap()
        .unwrap();
    server
        .driver
        .operate_named(|mut ops| {
            ops.refresh_probe(&address, |steps| {
                let (peer, steps) = steps.next(|peer| *peer);
                steps.next(|mut notify| notify.fire(peer));
            })
        })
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
                "path 0: content ProbePingIntent { space: Initial }",
                "path 0: gone ProbePingIntent { space: Initial }",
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
    assert!(
        padding
            .iter()
            .all(|frame| matches!(frame, Frame::Padding(_)))
    );
    let next = deadline(&mut server);
    assert!(server.poll(next - ms(1)).is_pending());
    assert!(common::take_sent().is_empty());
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
    assert!(server.poll(ms(14)).is_pending());
    assert!(server.poll(ms(100)).is_pending());
    let given_up: Vec<_> = common::take_given_up().iter().map(Bytes::len).collect();
    assert_eq!(given_up, [1326; 3]);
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
    assert_eq!(server.role(&other), Some(LinkPathRole::Candidate));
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

#[test]
fn losing_a_size_probe_removes_its_bytes_and_a_late_ack_raises_the_size_in_use() {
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
