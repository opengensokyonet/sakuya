use super::*;

const INITIAL_ACK_5: &str =
    "path 0: content AckIntent { space: Initial, shortest: 5, piggyback: false }";
const INITIAL_ACK_5_GONE: &str =
    "path 0: gone AckIntent { space: Initial, shortest: 5, piggyback: false }";
const INITIAL_ACK_6: &str =
    "path 0: content AckIntent { space: Initial, shortest: 6, piggyback: false }";

#[test]
fn an_acknowledgment_due_now_is_gathered_asking_room_for_the_shortest_frame() {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    strategy::plan_nothing();
    assert!(server.poll(ms(0)).is_pending());
    take_strategy_events();
    assert!(server.poll(ms(4)).is_pending());
    assert!(take_strategy_events().is_empty());

    server.receive(ms(5), initial(0, PING));
    assert_eq!(take_strategy_events(), [INITIAL_ACK_5]);
    assert!(server.poll(ms(8)).is_pending());
    assert!(take_strategy_events().is_empty());
    assert!(common::take_sent().is_empty());
}

#[test]
fn an_acknowledgment_that_is_not_due_now_does_not_make_the_planner_run() {
    let mut server = Server::new(
        AddressValidation::Validated,
        MIN_DATAGRAM_SIZE,
        Some(initial(0, PING)),
    );
    strategy::plan_nothing();
    server.install_application_keys();
    assert!(server.poll(ms(5)).is_pending());
    assert_eq!(strategy_events("path 0: content"), [INITIAL_ACK_5]);
    strategy::take_plans_asked(0);

    server.receive(ms(10), one_rtt_from_client(0, PING));
    assert_eq!(strategy::take_plans_asked(0), 0);
    assert!(strategy_events("path 0: content").is_empty());
    server.receive(ms(11), one_rtt_from_client(1, PING));
    assert_eq!(
        strategy_events("path 0: content"),
        ["path 0: content AckIntent { space: ApplicationData, shortest: 5, piggyback: false }"]
    );
    assert!(common::take_sent().is_empty());
}

#[test]
fn the_acknowledgment_is_not_gathered_once_it_is_written() {
    let mut server = Server::new(
        AddressValidation::Validated,
        MIN_DATAGRAM_SIZE,
        Some(initial(0, PING)),
    );
    assert!(server.poll(ms(5)).is_pending());
    let changes = || {
        take_strategy_events()
            .into_iter()
            .filter(|event| event.contains("AckIntent"))
            .collect::<Vec<_>>()
    };
    assert_eq!(changes(), [INITIAL_ACK_5, INITIAL_ACK_5_GONE]);
    assert_eq!(common::take_sent().len(), 1);
    assert!(server.poll(ms(9)).is_pending());
    assert!(changes().is_empty());
    assert!(common::take_sent().is_empty());

    server.receive(ms(10), initial(1, PING));
    assert_eq!(changes(), [INITIAL_ACK_5, INITIAL_ACK_5_GONE]);
    assert_eq!(common::take_sent().len(), 1);
}

#[test]
fn unchanged_ack_intents_do_not_wake_the_sender_and_larger_ones_do() {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    strategy::plan_nothing();
    assert!(server.poll(ms(1)).is_pending());
    take_strategy_events();
    strategy::take_plans_asked(0);

    server.receive(ms(5), initial(0, PING));
    assert_eq!(strategy::take_plans_asked(0), 1);
    assert_eq!(take_strategy_events(), [INITIAL_ACK_5]);

    server.receive(ms(7), initial(1, PING));
    assert_eq!(strategy::take_plans_asked(0), 0);
    assert!(take_strategy_events().is_empty());

    server.receive(ms(9), initial(100, PING));
    assert_eq!(strategy::take_plans_asked(0), 1);
    assert_eq!(take_strategy_events(), [INITIAL_ACK_6, INITIAL_ACK_5_GONE]);
}

#[test]
fn the_acknowledgment_is_gathered_anew_when_the_shortest_frame_grows() {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    strategy::plan_nothing();
    assert!(server.poll(ms(4)).is_pending());
    take_strategy_events();
    strategy::take_plans_asked(0);

    server.receive(ms(5), initial(0, PING));
    assert_eq!(take_strategy_events(), [INITIAL_ACK_5]);
    server.receive(ms(6), initial(100, PING));
    assert_eq!(take_strategy_events(), [INITIAL_ACK_6, INITIAL_ACK_5_GONE]);
    strategy::take_plans_asked(0);

    server.receive(ms(7), initial(101, PING));
    assert_eq!(strategy::take_plans_asked(0), 0);
    assert!(take_strategy_events().is_empty());
}

#[test]
fn driver_content_that_does_not_fit_an_empty_datagram_wakes_the_sending_call_once_it_does() {
    let mut server = Server::new(AddressValidation::NotValidated, MIN_DATAGRAM_SIZE, None);
    assert!(server.poll(ms(1)).is_pending());
    take_strategy_events();
    strategy::take_plans_asked(0);

    advance_to(ms(4));
    server.write_crypto(Bytes::from_static(b"x"));
    assert!(server.poll(ms(4)).is_pending());
    assert_eq!(strategy::take_plans_asked(0), 0);

    server.receive(ms(5), initial(0, PING));
    assert!(strategy::take_plans_asked(0) > 0);
    assert_eq!(
        strategy_events("path 0: content"),
        [
            INITIAL_ACK_5,
            "path 0: content CryptoIntent { level: Initial, shortest: 4 }"
        ]
    );
}

#[test]
fn an_acknowledgment_written_on_a_link_path_does_not_wake_the_planner_that_wrote_it_again() {
    let mut server = Server::new(
        AddressValidation::Validated,
        MIN_DATAGRAM_SIZE,
        Some(initial(0, PING)),
    );
    server.add_candidate(link());
    assert!(server.poll(ms(1)).is_pending());
    assert_eq!(common::take_sent().len(), 1);
    strategy::take_plans_asked(0);
    strategy::take_plans_asked(1);

    // The received packet makes an ACK due, which wakes both planners. The
    // first link path writes it, and the notice of that write wakes only the
    // other planner: the writer plans again before it waits. Both planners
    // are awake already when the notice runs here, so the other planner's
    // count cannot tell it from the due ACK's wake, but a notice that woke
    // the writer once more would make it ask a fourth time.
    server.receive(ms(10), initial(1, PING));
    assert_eq!(common::take_sent().len(), 1);
    assert_eq!(strategy::take_plans_asked(0), 3);
    assert_eq!(strategy::take_plans_asked(1), 1);
}

#[test]
fn an_acknowledgment_written_on_a_link_path_wakes_the_planner_of_the_other_link_path_that_waits() {
    let mut server = Server::new(
        AddressValidation::Validated,
        MIN_DATAGRAM_SIZE,
        Some(initial(0, PING)),
    );
    server.add_candidate(link());
    strategy::plan_nothing();
    assert!(server.poll(ms(1)).is_pending());
    assert!(common::take_sent().is_empty());

    // Both planners wait, holding their wakers: the first has the due ACK
    // to plan but plans nothing yet, and the second plans nothing at all.
    strategy::plan_normally();
    strategy::plan_nothing_for(1);
    strategy::take_plans_asked(0);
    strategy::take_plans_asked(1);

    // Only the first link path's own link reports a change, which wakes the
    // first planner alone. It writes the ACK, and the notice of that write
    // wakes the second planner, which nothing else wakes.
    common::report_link_ceiling_changed(&server.link);
    assert!(server.poll(ms(2)).is_pending());
    assert_eq!(common::take_sent().len(), 1);
    assert_eq!(strategy::take_plans_asked(1), 1);
    assert_eq!(strategy::take_plans_asked(0), 3);
}
