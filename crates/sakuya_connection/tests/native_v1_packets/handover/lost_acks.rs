//! A lost packet with only ACK frames is not answered for by another one:
//! at most one may answer an ack-eliciting packet (RFC 9000 §13.2.1).

use super::*;

/// A PATH_CHALLENGE, whose answer is ack-eliciting.
const CHALLENGE: &[u8] = &[0x1a, 1, 2, 3, 4, 5, 6, 7, 8];

/// A server that answered two PINGs with a packet that has only an ACK frame,
/// its 1-RTT packet 0, at 5 ms.
fn server_after_an_ack_only_packet() -> Server {
    let mut server = Server::new(&[], initial(0, &[0]), ms(5));
    server.poll();
    assert!(common::take_sent().is_empty());
    install_one_rtt(&mut server);
    server.receive(short(0, PING), ms(5));
    server.receive(short(1, PING), ms(5));
    let sent = common::take_sent();
    let [(_, ack)] = sent.as_slice() else {
        panic!("the second PING is answered at once");
    };
    let _ = read_ack(&open_short(ack, 0));
    server
}

fn assert_only_packet_0_lost() {
    let lost: Vec<_> = events::recorded(Role::Server)
        .into_iter()
        .filter_map(|event| match event {
            events::Recorded::Lost { space, number, .. } => Some((space, number)),
            _ => None,
        })
        .collect();
    assert_eq!(lost, [(ApplicationData, 0)]);
}

#[test]
fn an_ack_only_packet_an_ack_declares_lost_is_not_repeated() {
    let mut server = server_after_an_ack_only_packet();
    for number in 2..5 {
        server.receive(short(number, CHALLENGE), ms(6));
    }
    assert_eq!(common::take_sent().len(), 3);

    // Packets 1-3 arrived and packet 0 did not.
    server.receive(short(5, &[0x02, 3, 0, 0, 2]), ms(16));
    assert_only_packet_0_lost();
    assert!(common::take_sent().is_empty());
    advance_to(ms(50));
    server.poll();
    assert!(common::take_sent().is_empty());
}

#[test]
fn an_ack_only_packet_declared_lost_by_time_is_not_repeated() {
    let mut server = server_after_an_ack_only_packet();
    server.receive(short(2, CHALLENGE), ms(5));
    assert_eq!(common::take_sent().len(), 1);

    // The RTT is 40 ms: packet 0 is lost 45 ms after it was sent.
    server.receive(short(3, &[0x02, 1, 0, 0, 0]), ms(45));
    assert!(common::take_sent().is_empty());
    advance_to(ms(51));
    server.poll();
    assert_only_packet_0_lost();
    assert!(common::take_sent().is_empty());
}
