use super::*;

#[test]
fn the_strategy_core_is_told_of_each_send_key_and_the_confirmation_once() {
    let mut server = Server::new(AddressValidation::NotValidated, MIN_DATAGRAM_SIZE, None);
    assert!(server.poll(ms(0)).is_pending());
    assert_eq!(strategy_events("core: "), ["core: keys Initial"]);
    assert!(server.poll(ms(11)).is_pending());
    assert!(strategy_events("core: ").is_empty());

    advance_to(ms(12));
    server.install_handshake_keys();
    assert!(server.poll(ms(12)).is_pending());
    assert_eq!(strategy_events("core: "), ["core: keys Handshake"]);

    advance_to(ms(13));
    server.install_application_keys();
    assert!(server.poll(ms(13)).is_pending());
    assert_eq!(strategy_events("core: "), ["core: keys OneRtt"]);

    server.confirm(ms(14));
    assert!(server.poll(ms(14)).is_pending());
    assert_eq!(strategy_events("core: "), ["core: confirmed"]);
    for at in [15, 500, 1500] {
        assert!(server.poll(ms(at)).is_pending());
        assert!(strategy_events("core: ").is_empty(), "at {at} ms");
    }
}

#[test]
fn the_new_connection_id_is_gathered_and_sent_once_the_handshake_is_confirmed() {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    server.receive(ms(5), initial(0, PING));
    assert_eq!(common::take_sent().len(), 1, "the Initial ACK");
    take_strategy_events();
    advance_to(ms(12));
    server.install_handshake_keys();
    assert!(server.poll(ms(12)).is_pending());
    advance_to(ms(13));
    server.install_application_keys();
    assert!(server.poll(ms(13)).is_pending());
    assert!(strategy_events("path 0: content").is_empty());
    assert!(common::take_sent().is_empty());

    server.confirm(ms(14));
    assert!(server.poll(ms(14)).is_pending());
    assert_eq!(
        strategy_events("path 0: "),
        [
            "path 0: content NewConnectionIdIntent { sequence: 1 }",
            "path 0: gone NewConnectionIdIntent { sequence: 1 }",
        ]
    );
    let sent = common::take_sent();
    let [(_, packet)] = sent.as_slice() else {
        panic!("expected one datagram with NEW_CONNECTION_ID, {sent:?}");
    };
    assert_eq!(packet[0] & 0x80, 0);
    let payload = open_one_rtt(packet, PacketNumber::ZERO);
    assert_eq!(payload[..2], [0x18, 0x01]);

    assert!(server.poll(ms(1000)).is_pending());
    assert!(strategy_events("path 0: content").is_empty());
}

#[test]
fn the_planner_is_told_what_a_packet_takes_when_the_keys_of_its_level_come() {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    server.receive(ms(5), initial(0, PING));
    assert!(server.poll(ms(998)).is_pending());
    assert_eq!(strategy::observed_overheads(0).unwrap().handshake, None);

    advance_to(ms(999));
    server.install_handshake_keys();
    assert!(server.poll(ms(999)).is_pending());
    let overhead = strategy::observed_overheads(0).unwrap();
    assert_eq!(
        overhead.handshake,
        Some(1 + 4 + 1 + 8 + 1 + 8 + 2 + 1 + 3 + 16)
    );
    assert_eq!(
        overhead.initial,
        overhead.handshake.map(|handshake| handshake + 1),
        "an Initial packet's empty token takes a byte more"
    );
}

fn finish_filling(server: &mut Server, sender: &Outer, blocked: bool) -> bool {
    use std::{future::poll_fn, task::Poll};

    use sakuya_connection::v1::{
        driver_declarations::DriverLinkPathPlannerOf, sending::planned_batch::filling_ended,
    };

    let link = link_address(&server.link);
    let mut filling = poll_fn(|cx| {
        let wake = server
            .driver
            .operate(&link, |mut view| {
                let planner = ViewField::<DriverLinkPathPlannerOf<ServerChoices, Parts>>::field_mut(
                    &mut view,
                );
                filling_ended::<ServerChoices, Parts>(planner, blocked, true, cx)
            })
            .unwrap()
            .unwrap();
        if wake {
            cx.waker().wake_by_ref();
        }
        Poll::Ready(wake)
    });
    let Poll::Ready(wake) = sender.poll(&mut filling) else {
        unreachable!("finishing a fill is synchronous");
    };
    wake
}

#[test]
fn a_plan_blocked_once_wakes_the_call_once() {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    server.receive(ms(5), initial(0, PING));
    assert_eq!(common::take_sent().len(), 1);
    server.discard_initial_keys(ms(1005));

    // Run the native sender's completion phase with the blocked result of a
    // plan that still expected Initial keys, then a fresh empty plan.
    let sender = Outer::new();
    assert!(finish_filling(&mut server, &sender, true));
    assert!(!finish_filling(&mut server, &sender, false));
    assert!(!finish_filling(&mut server, &sender, false));
    assert_eq!(sender.wakes(), 1);
    assert!(common::take_sent().is_empty());
}

#[test]
fn a_plan_blocked_again_waits_until_the_planner_is_told_something_new() {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    server.receive(ms(5), initial(0, PING));
    assert_eq!(common::take_sent().len(), 1);
    server.discard_initial_keys(ms(1005));

    let sender = Outer::new();
    assert!(finish_filling(&mut server, &sender, true));
    for _ in 0..7 {
        assert!(!finish_filling(&mut server, &sender, true));
    }
    assert_eq!(sender.wakes(), 1);

    advance_to(ms(1006));
    server.install_application_keys();
    assert!(server.poll(ms(1006)).is_pending());
    assert_eq!(
        sender.wakes(),
        2,
        "changed overhead wakes the waiting sender"
    );
    assert!(finish_filling(&mut server, &sender, true));
    for _ in 0..7 {
        assert!(!finish_filling(&mut server, &sender, true));
    }
    assert_eq!(sender.wakes(), 3);
    assert!(common::take_sent().is_empty());
}
