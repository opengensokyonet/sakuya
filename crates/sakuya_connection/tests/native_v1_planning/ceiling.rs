use sakuya_connection::send_strategy::DatagramLimits;
use sakuya_wire_v1::frame::write::FlightClass;

use super::*;

fn limits(path: usize) -> DatagramLimits {
    strategy::observed_limits(path).expect("the planner was told the datagram limits")
}

#[test]
fn the_planner_is_told_what_its_link_path_can_send_when_the_credit_grows() {
    let mut server = Server::new(AddressValidation::NotValidated, MIN_DATAGRAM_SIZE, None);
    strategy::plan_nothing();
    assert!(server.poll(ms(0)).is_pending());
    assert_eq!(limits(0).anti_amplification_credit, Some(0));
    let datagram = initial(0, PING);
    let received = datagram.len() as u64;
    server.receive(ms(5), datagram);

    let available = limits(0);
    assert_eq!(available.anti_amplification_credit, Some(2 * received));
    assert_eq!(available.link_ceiling, Some(1200));
    assert_eq!(available.peer_max_udp_payload, 65527);
    assert_eq!(available.pmtu_conclusion, 1200);
    assert_eq!(available.probe_permits, 0);
    assert_eq!(available.congestion_window_left, 12000);
    assert_eq!(available.pacing_allowance, 12000);
}

#[test]
fn the_planner_is_told_the_link_ceiling_when_the_link_reports_a_change() {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    assert!(server.poll(ms(1)).is_pending());
    assert_eq!(limits(0).link_ceiling, Some(1200));

    common::set_link_ceiling(&server.link, 1500);
    assert!(server.poll(ms(2)).is_pending());
    assert_eq!(limits(0).link_ceiling, Some(1200));

    common::report_link_ceiling_changed(&server.link);
    assert!(server.poll(ms(3)).is_pending());
    assert_eq!(limits(0).link_ceiling, Some(1500));
    assert!(limits(0).supports_minimum());

    common::set_link_ceiling(&server.link, 1400);
    common::report_link_ceiling_changed(&server.link);
    assert!(server.poll(ms(4)).is_pending());
    assert_eq!(limits(0).link_ceiling, Some(1400));
}

#[test]
fn a_link_ceiling_below_1200_reaches_the_strategy_as_a_path_that_does_not_carry_it() {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    server.add_candidate(link());
    assert!(server.poll(ms(1)).is_pending());
    common::set_link_ceiling(&server.link, 1172);
    common::report_link_ceiling_changed(&server.link);
    assert!(server.poll(ms(2)).is_pending());
    let limited = limits(0);
    assert_eq!(limited.link_ceiling, Some(1172));
    assert!(!limited.supports_minimum());
    assert_eq!(limited.capacity_for(FlightClass::AckOnly), 0);

    common::set_link_ceiling(&server.link, MIN_DATAGRAM_SIZE);
    common::report_link_ceiling_changed(&server.link);
    assert!(server.poll(ms(3)).is_pending());
    assert_eq!(limits(0).link_ceiling, Some(1200));
    assert!(limits(0).supports_minimum());
}

#[test]
fn the_only_link_path_that_stops_sending_closes_the_connection_with_no_viable_path() {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    assert!(server.poll(ms(1)).is_pending());
    assert!(strategy_events("core: closed").is_empty());
    common::set_link_ceiling(&server.link, 1172);
    common::report_link_ceiling_changed(&server.link);
    assert!(server.poll(ms(2)).is_pending());
    let events = strategy_events("core: closed");
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].contains("NoViablePath"), "{events:?}");
}

#[test]
fn a_link_ceiling_change_is_told_to_the_link_paths_over_that_link_only() {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    let second = link();
    server.add_candidate(second.clone());
    assert!(server.poll(ms(10)).is_pending());
    assert_eq!(limits(0).link_ceiling, Some(1200));
    assert_eq!(limits(1).link_ceiling, Some(1200));

    common::set_link_ceiling(&server.link, 1500);
    common::set_link_ceiling(&second, 1500);
    common::report_link_ceiling_changed(&second);
    assert!(server.poll(ms(11)).is_pending());
    assert_eq!(limits(0).link_ceiling, Some(1200));
    assert_eq!(limits(1).link_ceiling, Some(1500));
}

#[test]
fn the_first_link_path_planner_starts_active_and_a_later_one_as_a_candidate() {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    assert!(server.poll(ms(0)).is_pending());
    assert_eq!(strategy_events("path 0: added"), ["path 0: added Active"]);
    advance_to(ms(10));
    let candidate = link();
    server.add_candidate(candidate.clone());
    assert!(server.poll(ms(10)).is_pending());
    assert_eq!(
        strategy_events("path 1: added"),
        ["path 1: added Candidate"]
    );
    assert_eq!(server.role(&candidate), Some(LinkPathRole::Candidate));
}

#[test]
fn a_local_close_notifies_the_core_once_and_the_planner_closes_then_ends() {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    let first = server.link.clone();
    assert!(server.poll(ms(19)).is_pending());
    assert!(strategy_events("core: closed").is_empty());
    assert_eq!(server.role(&first), Some(LinkPathRole::Active));

    advance_to(ms(20));
    server.application_close();
    assert!(server.poll(ms(20)).is_pending());
    let notifications = take_strategy_events();
    let closed: Vec<_> = notifications
        .iter()
        .filter(|event| event.starts_with("core: closed"))
        .collect();
    assert_eq!(closed, ["core: closed Local(Application(AppClose(7)))"]);
    assert!(
        notifications
            .iter()
            .any(|event| event == "path 0: role Closing")
    );
    let Some(LinkPathRole::Closing(deadline)) = server.role(&first) else {
        panic!("the original path should be closing");
    };
    assert_eq!(deadline, ms(20) + 3 * ms(333 + 4 * 333 / 2 + 25));
    assert!(server.poll(deadline - ms(1)).is_pending());
    assert!(strategy_events("path").is_empty());
    assert!(server.poll(deadline).is_ready());
    let ended = take_strategy_events();
    assert_eq!(ended, ["path 0: ended"]);
}

#[test]
fn the_planner_is_told_when_its_link_path_drains() {
    let mut server = Server::new(
        AddressValidation::Validated,
        MIN_DATAGRAM_SIZE,
        Some(initial(0, PING)),
    );
    assert!(server.poll(ms(5)).is_pending());
    take_strategy_events();
    server.receive(ms(20), initial(1, &[0x1c, 0, 0, 0]));
    assert_eq!(strategy_events("path"), ["path 0: role Draining"]);
}
