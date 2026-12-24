use super::*;
use core::time::Duration;

type Journals = DequeSendJournals<Duration, &'static str, u8>;

fn pn(value: u64) -> PacketNumber {
    PacketNumber::new(value).unwrap()
}

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

/// Seal one packet with a single frame on `link_path`.
fn seal(journals: &mut Journals, link_path: u8, summary: &'static str) -> DequeSealedPacket {
    let mut attempt = journals.start_attempt(link_path);
    attempt.record_frame(summary, true, true);
    attempt.seal(1200, false, EcnMarking::NotEct).unwrap()
}

fn numbers<'a>(packets: impl Iterator<Item = SentPacketRecord<Duration, &'a str, u8>>) -> Vec<u64> {
    packets.map(|p| p.number.get()).collect()
}

#[test]
fn the_first_packet_number_is_zero() {
    let mut journals = Journals::new();
    assert_eq!(journals.next_packet_number(), pn(0));
    let attempt = journals.start_attempt(1);
    assert_eq!(attempt.packet_number(), pn(0));
}

#[test]
fn an_attempt_without_a_frame_seals_to_nothing_and_takes_no_number() {
    let mut journals = Journals::new();
    let attempt = journals.start_attempt(1);
    assert_eq!(attempt.seal(1200, false, EcnMarking::NotEct), None);
    assert_eq!(journals.next_packet_number(), pn(0));
    // the next packet still gets 0
    let sealed = seal(&mut journals, 1, "a");
    assert_eq!(sealed, DequeSealedPacket { number: pn(0) });
}

#[test]
fn sealing_a_packet_with_frames_records_it_and_advances_the_number() {
    let mut journals = Journals::new();
    let mut attempt = journals.start_attempt(3);
    attempt.record_frame("crypto", true, true);
    attempt.record_frame("ack", false, false);
    let sealed = attempt.seal(1100, true, EcnMarking::Ect0).unwrap();
    assert_eq!(journals.next_packet_number(), pn(1));
    let record = journals.sent(sealed, ms(5)).clone();
    assert_eq!(
        record,
        SentPacketRecord {
            number: pn(0),
            link_path: 3,
            state: SentPacketState::Sent(ms(5)),
            bytes: 1100,
            ack_eliciting: true,
            in_flight: true,
            pmtu_probe: true,
            ecn: EcnMarking::Ect0,
            summaries: SentPacketSummaries::from_slice(&["crypto", "ack"]),
            content_handed_back: false,
        }
    );
}

#[test]
fn a_packet_with_only_ack_frames_is_neither_ack_eliciting_nor_in_flight() {
    let mut journals = Journals::new();
    let mut attempt = journals.start_attempt(1);
    attempt.record_frame("ack", false, false);
    let sealed = attempt.seal(50, false, EcnMarking::NotEct).unwrap();
    let record = journals.sent(sealed, ms(1));
    assert!(!record.ack_eliciting);
    assert!(!record.in_flight);
}

#[test]
fn a_sealed_packet_waits_in_the_sealed_state() {
    let mut journals = Journals::new();
    let sealed = seal(&mut journals, 1, "a");
    assert_eq!(journals.take_acknowledged(&(pn(0)..=pn(0))).count(), 0);
    assert_eq!(
        journals.sent(sealed, ms(1)).state,
        SentPacketState::Sent(ms(1))
    );
}

#[test]
fn packet_numbers_increase_with_each_sealed_packet() {
    let mut journals = Journals::new();
    let a = seal(&mut journals, 1, "a");
    let b = seal(&mut journals, 1, "b");
    assert_eq!(a.number, pn(0));
    assert_eq!(b.number, pn(1));
    assert_eq!(journals.next_packet_number(), pn(2));
}

#[test]
fn an_unknown_send_result_marks_the_record_lost_without_a_send_time() {
    let mut journals = Journals::new();
    let sealed = seal(&mut journals, 1, "a");
    let record = journals.send_result_unknown(sealed, ms(90));
    assert_eq!(
        record.state,
        SentPacketState::Lost {
            sent_at: None,
            retain_until: ms(90)
        }
    );
}

#[test]
fn acknowledging_a_range_takes_sent_and_lost_records() {
    let mut journals = Journals::new();
    let a = seal(&mut journals, 1, "a");
    let b = seal(&mut journals, 1, "b");
    let c = seal(&mut journals, 1, "c");
    let d = seal(&mut journals, 1, "d");
    journals.sent(a, ms(1));
    journals.sent(b, ms(2));
    journals.send_result_unknown(c, ms(50));
    journals.sent(d, ms(4));
    journals.declare_lost(pn(1), ms(60)).unwrap();

    let taken: Vec<_> = journals.take_acknowledged(&(pn(1)..=pn(2))).collect();
    assert_eq!(taken.len(), 2);
    assert_eq!(taken[0].number, pn(1));
    assert!(matches!(
        taken[0].state,
        SentPacketState::Lost {
            sent_at: Some(_),
            ..
        }
    ));
    assert_eq!(taken[1].number, pn(2));
    assert!(matches!(
        taken[1].state,
        SentPacketState::Lost { sent_at: None, .. }
    ));
    // the others stay
    assert_eq!(
        numbers(journals.take_acknowledged(&(pn(0)..=pn(9)))),
        [0, 3]
    );
}

#[test]
fn a_sealed_packet_acknowledged_stays_until_it_is_handed_back() {
    let mut journals = Journals::new();
    let a = seal(&mut journals, 1, "a");
    let b = seal(&mut journals, 1, "b");
    let c = seal(&mut journals, 1, "c");
    journals.sent(a, ms(1));
    journals.sent(c, ms(1));
    assert_eq!(
        numbers(journals.take_acknowledged(&(pn(0)..=pn(2)))),
        [0, 2]
    );
    // the link accepts it after all, and a later acknowledgment takes it
    assert_eq!(journals.sent(b, ms(2)).number, pn(1));
    assert_eq!(numbers(journals.take_acknowledged(&(pn(0)..=pn(2)))), [1]);
}

#[test]
fn several_sealed_packets_acknowledged_stay_in_order() {
    let mut journals = Journals::new();
    let [_, b, _, d, _, f] = ["a", "b", "c", "d", "e", "f"].map(|summary| {
        let sealed = seal(&mut journals, 1, summary);
        let number = sealed.number.get();
        if number % 2 == 0 {
            journals.sent(sealed, ms(number));
            return None;
        }
        Some(sealed)
    });
    assert_eq!(
        numbers(journals.take_acknowledged(&(pn(0)..=pn(5)))),
        [0, 2, 4]
    );
    for (sealed, summary) in [(d, "d"), (f, "f"), (b, "b")] {
        let record = journals.sent(sealed.unwrap(), ms(9));
        assert_eq!(record.summaries.as_slice(), [summary]);
    }
    assert_eq!(
        numbers(journals.take_acknowledged(&(pn(0)..=pn(5)))),
        [1, 3, 5]
    );
}

#[test]
fn acknowledging_a_range_without_records_takes_nothing() {
    let mut journals = Journals::new();
    let a = seal(&mut journals, 1, "a");
    journals.sent(a, ms(1));
    assert_eq!(journals.take_acknowledged(&(pn(4)..=pn(6))).count(), 0);
    assert_eq!(journals.take_acknowledged(&(pn(3)..=pn(2))).count(), 0);
}

#[test]
fn declaring_a_sent_packet_lost_keeps_its_send_time() {
    let mut journals = Journals::new();
    let a = seal(&mut journals, 1, "a");
    journals.sent(a, ms(7));
    let record = journals.declare_lost(pn(0), ms(70)).unwrap();
    assert_eq!(
        record.state,
        SentPacketState::Lost {
            sent_at: Some(ms(7)),
            retain_until: ms(70)
        }
    );
}

#[test]
fn only_a_sent_packet_can_be_declared_lost() {
    let mut journals = Journals::new();
    let a = seal(&mut journals, 1, "a");
    let b = seal(&mut journals, 1, "b");
    let c = seal(&mut journals, 1, "c");
    journals.sent(b, ms(1));
    journals.send_result_unknown(c, ms(50));
    // a is sealed, c is already lost, 9 does not exist
    assert_eq!(journals.declare_lost(pn(0), ms(9)), None);
    assert_eq!(journals.declare_lost(pn(2), ms(9)), None);
    assert_eq!(journals.declare_lost(pn(9), ms(9)), None);
    assert!(journals.declare_lost(pn(1), ms(9)).is_some());
    // declaring twice does nothing the second time
    assert_eq!(journals.declare_lost(pn(1), ms(99)), None);
    let _ = a;
}

#[test]
fn ending_a_link_path_takes_its_sealed_and_sent_records_only() {
    let mut journals = Journals::new();
    let p0 = seal(&mut journals, 1, "sent on 1");
    let p1 = seal(&mut journals, 2, "sent on 2");
    let p2 = seal(&mut journals, 1, "sealed on 1");
    let p3 = seal(&mut journals, 1, "lost on 1");
    let p4 = seal(&mut journals, 1, "unknown on 1");
    let p5 = seal(&mut journals, 2, "lost on 2");
    journals.sent(p0, ms(1));
    journals.sent(p1, ms(2));
    journals.sent(p3, ms(4));
    journals.send_result_unknown(p4, ms(80));
    journals.sent(p5, ms(6));
    journals.declare_lost(pn(3), ms(80)).unwrap();
    journals.declare_lost(pn(5), ms(80)).unwrap();
    let _ = p2;

    let taken: Vec<_> = journals.take_link_path(&1).collect();
    assert_eq!(
        taken.iter().map(|p| p.number.get()).collect::<Vec<_>>(),
        [0, 2]
    );
    assert_eq!(taken[0].state, SentPacketState::Sent(ms(1)));
    assert_eq!(taken[1].state, SentPacketState::Sealed);

    // the lost records of link path 1 are gone; link path 2 is untouched
    let rest: Vec<_> = journals.take_acknowledged(&(pn(0)..=pn(9))).collect();
    assert_eq!(
        rest.iter()
            .map(|p| (p.number.get(), p.link_path))
            .collect::<Vec<_>>(),
        [(1, 2), (5, 2)]
    );
    assert!(matches!(rest[1].state, SentPacketState::Lost { .. }));
}

#[test]
fn ending_a_link_path_without_records_takes_nothing() {
    let mut journals = Journals::new();
    let a = seal(&mut journals, 1, "a");
    journals.sent(a, ms(1));
    assert_eq!(journals.take_link_path(&9).count(), 0);
    assert_eq!(journals.take_acknowledged(&(pn(0)..=pn(0))).count(), 1);
}

#[test]
fn expired_lost_records_are_discarded_and_the_rest_stay() {
    let mut journals = Journals::new();
    let a = seal(&mut journals, 1, "lost, retained to 50");
    let b = seal(&mut journals, 1, "lost, retained to 100");
    let c = seal(&mut journals, 1, "sent");
    let d = seal(&mut journals, 1, "sealed");
    journals.send_result_unknown(a, ms(50));
    journals.send_result_unknown(b, ms(100));
    journals.sent(c, ms(3));
    let _ = d;

    journals.discard_expired(ms(49));
    assert_eq!(journals.take_acknowledged(&(pn(0)..=pn(0))).count(), 1);

    let mut journals2 = Journals::new();
    let a = seal(&mut journals2, 1, "a");
    let b = seal(&mut journals2, 1, "b");
    let c = seal(&mut journals2, 1, "c");
    let d = seal(&mut journals2, 1, "d");
    journals2.send_result_unknown(a, ms(50));
    journals2.send_result_unknown(b, ms(100));
    journals2.sent(c, ms(3));
    let _ = d;
    journals2.discard_expired(ms(50));
    assert_eq!(
        numbers(journals2.take_acknowledged(&(pn(0)..=pn(9)))),
        [1, 2]
    );
}

#[test]
fn the_oldest_ack_eliciting_content_in_flight_is_handed_back_once() {
    let mut journals = Journals::new();
    // 0: sealed, not accepted by the link yet
    let sealed = seal(&mut journals, 1, "sealed");
    // 1: only an ACK frame, not ack-eliciting
    let mut attempt = journals.start_attempt(1);
    attempt.record_frame("ack", false, false);
    let ack_only = attempt.seal(1200, false, EcnMarking::NotEct).unwrap();
    // 2, 3: sent, ack-eliciting
    let second = seal(&mut journals, 1, "crypto");
    let third = seal(&mut journals, 1, "stream");
    // 4: sent and declared lost
    let lost = seal(&mut journals, 1, "lost");
    journals.sent(ack_only, ms(1));
    journals.sent(second, ms(2));
    journals.sent(third, ms(3));
    journals.sent(lost, ms(4));
    journals.declare_lost(pn(4), ms(100));

    let record = journals.hand_back_oldest_ack_eliciting_content().unwrap();
    assert_eq!(record.number, pn(2));
    assert!(record.content_handed_back);
    // still in flight
    assert_eq!(record.state, SentPacketState::Sent(ms(2)));
    let record = journals.hand_back_oldest_ack_eliciting_content().unwrap();
    assert_eq!(record.number, pn(3));
    // the sealed one, the ACK-only one and the lost one are never handed
    // back this way, and none is handed back twice
    assert_eq!(journals.hand_back_oldest_ack_eliciting_content(), None);
    journals.sent(sealed, ms(5));
    let record = journals.hand_back_oldest_ack_eliciting_content().unwrap();
    assert_eq!(record.number, pn(0));
    // declared lost after, the record keeps the mark
    let record = journals.declare_lost(pn(2), ms(100)).unwrap();
    assert!(record.content_handed_back);
}

/// A number whose record is gone names no record, nor the next one kept.
#[test]
fn a_packet_without_a_record_is_not_declared_lost_in_place_of_a_later_one() {
    let mut journals = Journals::new();
    for (summary, at) in [("a", 1), ("b", 2), ("c", 3)] {
        let sealed = seal(&mut journals, 1, summary);
        journals.sent(sealed, ms(at));
    }
    // between two records, then before the first
    for gone in [1, 0] {
        let taken = journals.take_acknowledged(&(pn(gone)..=pn(gone)));
        assert_eq!(numbers(taken), [gone]);
        assert_eq!(journals.declare_lost(pn(gone), ms(9)), None);
    }
    assert!(
        journals.declare_lost(pn(2), ms(9)).is_some(),
        "it was still sent"
    );
}

mod expiry;
