//! A link that refuses every datagram of a filling holds the link path's
//! sending for 25 ms, ACK frames and data alike.

use super::*;

const PAUSE: Duration = Duration::from_millis(25);

/// A server that owes no acknowledgment and has 1-RTT keys.
fn quiet_server() -> Server {
    let mut server = Server::new(&[], initial(0, &[0]), ms(5));
    server.poll();
    assert!(common::take_sent().is_empty());
    install_one_rtt(&mut server);
    server
}

/// The sends the link refuses while the driver is polled once.
fn refused_in_one_poll(server: &mut Server) -> usize {
    server.poll();
    common::take_refused()
}

/// One try at once, none before the pause ends, one more then.
fn assert_tried_once_per_pause(server: &mut Server, at: Duration) {
    assert_eq!(refused_in_one_poll(server), 1);
    advance_to(at + PAUSE - ms(1));
    assert_eq!(refused_in_one_poll(server), 0);
    advance_to(at + PAUSE);
    assert_eq!(refused_in_one_poll(server), 1);
}

#[test]
fn a_refused_initial_ack_is_tried_once_per_pause() {
    let mut server = Server::new(&[], initial(0, PING), ms(5));
    common::refuse_every_send();
    assert_tried_once_per_pause(&mut server, ms(5));
}

#[test]
fn repeated_refusals_keep_only_initial_acks_still_open_to_late_acknowledgment() {
    let mut server = Server::new(&[], initial(0, PING), ms(5));
    common::refuse_every_send();
    assert_eq!(refused_in_one_poll(&mut server), 1);
    for retry in 1..=320 {
        advance_to(ms(5) + PAUSE * retry);
        assert_eq!(refused_in_one_poll(&mut server), 1, "retry {retry}");
    }

    // Read the journal directly: processing an ACK would itself prune it.
    let kept = server
        .driver
        .operate(&Path::at(SoleLogicalPath), |mut view| {
            let journals =
                ViewField::<PathSendJournalsOf<ServerChoices, Parts>>::field_mut(&mut view)
                    .journals_mut();
            journals
                .get_mut(Initial)
                .unwrap()
                .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::new(320).unwrap()))
                .map(|record| record.number.get())
                .collect::<Vec<_>>()
        })
        .unwrap()
        .unwrap();
    // Three Initial PTOs are 2997 ms. At 25 ms per attempt, number 200
    // is 3000 ms old and number 201 is only 2975 ms old.
    assert!(kept.len() <= 120, "{} records retained", kept.len());
    assert_eq!(kept.first(), Some(&201));
    assert_eq!(kept.last(), Some(&320));
}

#[test]
fn a_refused_ack_due_by_the_second_packet_is_tried_once_per_pause() {
    let mut server = quiet_server();
    common::refuse_every_send();
    server.routing.deliver(short(0, PING), &server.link);
    assert_eq!(refused_in_one_poll(&mut server), 0);
    server.routing.deliver(short(1, PING), &server.link);
    assert_tried_once_per_pause(&mut server, ms(5));
}

#[test]
fn a_refused_ack_due_by_its_timer_is_tried_once_per_pause() {
    let mut server = quiet_server();
    common::refuse_every_send();
    server.routing.deliver(short(0, PING), &server.link);
    assert_eq!(refused_in_one_poll(&mut server), 0);
    advance_to(ms(200));
    assert_tried_once_per_pause(&mut server, ms(200));
}

#[test]
fn refused_data_is_tried_once_per_pause_as_time_passes() {
    let mut server = Server::new(CRYPTO, initial(0, &[0]), ms(5));
    common::refuse_every_send();
    // Each poll finds the pacer refilled and the window free: nothing but
    // the pause holds the data back.
    let refused: Vec<_> = (5..=80)
        .filter(|&at| {
            advance_to(ms(at));
            refused_in_one_poll(&mut server) > 0
        })
        .collect();
    assert_eq!(refused, [5, 30, 55, 80]);
}

#[test]
fn a_filling_is_tried_to_its_last_datagram_before_the_pause() {
    let mut server = probe_server(16, true);
    receive_ack_eliciting_pair(&mut server);
    common::refuse_every_send();
    // The ACK and two probes. The refused ACK is owed again at once and
    // joins the batch behind the probes, so the batch never empties.
    assert_eq!(refused_in_one_poll(&mut server), 3);
    assert_eq!(refused_in_one_poll(&mut server), 0);

    common::stop_refusing();
    server.poll();
    assert!(common::take_sent().is_empty());
    advance_to(ms(1005) + PAUSE);
    server.poll();
    let sent = common::take_sent();
    let [(at, ack), ..] = sent.as_slice() else {
        panic!("the ACK waited out the pause");
    };
    assert_eq!(*at, ms(1005) + PAUSE);
    assert_eq!(ack[0] & 0x80, 0, "a short header");
}

#[test]
fn a_datagram_accepted_between_refusals_leaves_no_pause() {
    let mut server = probe_server(16, true);
    receive_ack_eliciting_pair(&mut server);
    common::plan_sends([
        common::SendOutcome::GiveUp,
        common::SendOutcome::GiveUp,
        common::SendOutcome::Accept(1),
        common::SendOutcome::GiveUp,
    ]);
    server.poll();
    assert_eq!(common::take_given_up().len(), 3);
    assert_eq!(common::take_sent().len(), 1);

    // Only the filling that followed the accepted datagram was refused whole.
    advance_to(ms(1005) + PAUSE);
    server.poll();
    let sent = common::take_sent();
    let [(at, ack), ..] = sent.as_slice() else {
        panic!("the ACK given up twice");
    };
    assert_eq!(*at, ms(1005) + PAUSE);
    let _ = read_ack(&open_short(ack, 2));
}

#[test]
fn a_link_that_ends_in_a_refused_send_ends_the_connection_in_the_same_poll() {
    let mut server = quiet_server();
    common::refuse_every_send();
    common::end_link_on_next_refusal();
    server.routing.deliver(short(0, PING), &server.link);
    server.routing.deliver(short(1, PING), &server.link);
    assert!(server.outer.poll(&mut server.driver).is_ready());
    assert_eq!(common::take_refused(), 1);
}

#[test]
fn a_link_that_ends_while_it_holds_a_send_ends_the_connection_in_the_same_poll() {
    let mut server = quiet_server();
    common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
    server.routing.deliver(short(0, PING), &server.link);
    server.routing.deliver(short(1, PING), &server.link);
    server.poll();
    assert!(common::take_sent().is_empty());

    common::refuse_every_send();
    // The send is woken before the call that watches for the link's end.
    common::release_held_send();
    common::end_link(&server.link);
    assert!(server.outer.poll(&mut server.driver).is_ready());
    assert_eq!(common::take_refused(), 1);
}
