//! Path zero's own PATH_ACK frames report no frame write event to version
//! 1's filling, so their writes wake no other planner (`sending/targets.rs`
//! in the crate). Nothing waits on that wake: the write rearms the ACK
//! timer itself.

use super::*;

// Once confirmed, the server sends one PING packet every 100 ms for four
// seconds, and the client sends nothing else. Path zero acknowledges each
// on its ACK timer, in a PATH_ACK, without stalling.
#[test]
fn path_zero_keeps_acknowledging_when_only_acks_flow() {
    let mut pair = pair();
    let client = &mut pair.client;
    assert!(confirmed!(client, ClientChoices, Role::Client));
    for round in 0..40 {
        let number = 1000 + round;
        let from = sent_count();
        let at = common::now();
        deliver(&mut pair, number, &PING);
        let acknowledged = |from| {
            forms_from(from).iter().any(|packet| {
                packet
                    .path_acks
                    .contains(&(PathId::ZERO, u64::from(number)))
            })
        };
        let mut tick = 0;
        while !acknowledged(from) {
            tick += 1;
            assert!(
                tick <= 100,
                "packet {number} was not acknowledged in 100 ms"
            );
            advance_to(at + ms(tick));
            assert!(pair.client_outer.poll(&mut pair.client).is_pending());
        }
        let sent = forms_from(from);
        assert!(
            sent.iter().all(|packet| !packet.has_v1_frames()),
            "{sent:?}"
        );
        advance_to(at + ms(100));
        assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    }
    assert_open(&mut pair.client.connection().borrow_mut());
}

#[test]
fn plain_ack_acknowledges_path_zero_one_rtt_packets_after_multipath_negotiation() {
    use sakuya_connection::v1::spaces::PacketNumbers;
    use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::ApplicationData;
    use sakuya_wire_v1::frame::ack::{AckFrame, codec::write_ack_frame};

    let mut pair = pair();
    let client = &mut pair.client;
    assert!(confirmed!(client, ClientChoices, Role::Client));

    // Trigger a fresh 1-RTT packet on path zero and capture its packet number.
    let from = sent_count();
    let at = common::now();
    deliver(&mut pair, 1000, &PING);
    let mut sent = None;
    for tick in 1..=100 {
        advance_to(at + ms(tick));
        assert!(pair.client_outer.poll(&mut pair.client).is_pending());
        sent = common::events::sent_details(Role::Client)
            .into_iter()
            .skip(from)
            .rev()
            .find(|(level, _, _, _)| *level == EncryptionLevel::OneRtt)
            .map(|(_, number, _, _)| PacketNumber::new(number).unwrap());
        if sent.is_some() {
            break;
        }
    }
    let sent = sent.expect("client sent a 1-RTT packet on path zero");

    let largest_acked = |pair: &mut Connected| {
        pair.client
            .operate(&Path::at(PathId::ZERO), |view| {
                ViewField::<PacketNumbers>::field(&view)
                    .0
                    .get(ApplicationData)
                    .unwrap()
                    .largest_acked()
            })
            .unwrap()
            .unwrap()
    };
    assert!(largest_acked(&mut pair).is_none_or(|n| n < sent));

    // RFC 10069 §2.3: a plain v1 ACK frame still acknowledges path zero's 1-RTT packets.
    let mut payload = Vec::new();
    write_ack_frame(
        &mut payload,
        AckFrame::from_packet_ranges([sent..=sent], VarIntField::shortest(VarInt::ZERO), None)
            .unwrap(),
    );
    deliver(&mut pair, 1001, &payload);
    assert_open(&mut pair.client.connection().borrow_mut());
    assert_eq!(largest_acked(&mut pair), Some(sent));
}
