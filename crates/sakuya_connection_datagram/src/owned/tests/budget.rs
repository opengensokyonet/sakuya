//! Admission at the byte budget and at key exhaustion.

use super::*;

#[test]
fn a_refused_short_send_preserves_the_budget_and_next_key() {
    let bytes = 2 * crate::SEND_DATAGRAM_OVERHEAD + 1;
    let mut queues = sending(100, bounds(bytes, DatagramOverflow::RejectNew));
    let mut publisher = Publisher::default();
    let first = send(&mut queues, &mut publisher, b"").unwrap();
    assert_eq!(
        send(&mut queues, &mut publisher, b"ab"),
        Err(SendDatagramError::QueueFull)
    );
    assert_eq!(queues.waiting_bytes, crate::SEND_DATAGRAM_OVERHEAD);
    assert_eq!(
        send(&mut queues, &mut publisher, b"a").unwrap(),
        first.next().unwrap()
    );
    assert_eq!(
        send(&mut queues, &mut publisher, b""),
        Err(SendDatagramError::QueueFull)
    );
    assert_eq!(queues.waiting_bytes, bytes);
}

#[test]
fn exhausted_keys_do_not_displace_the_oldest_datagram() {
    let mut queues = sending(
        100,
        bounds(crate::SEND_DATAGRAM_OVERHEAD, DatagramOverflow::DropOldest),
    );
    let mut publisher = Publisher::default();
    let key = send(&mut queues, &mut publisher, b"").unwrap();
    queues.next_key = None;
    assert_eq!(
        send(&mut queues, &mut publisher, b""),
        Err(SendDatagramError::QueueFull)
    );
    assert_eq!(state(&mut queues, &publisher, key), DatagramState::Waiting);
    assert_eq!(seen(&mut publisher), [Seen::Published(0, key)]);
}

#[test]
fn the_last_key_is_usable_once_and_withdrawal_still_refunds_it() {
    let h = crate::SEND_DATAGRAM_OVERHEAD;
    let mut queues = sending(100, bounds(h, DatagramOverflow::DropOldest));
    let mut publisher = Publisher::default();
    queues.next_key = Some(DatagramKey::LAST);
    let last = send(&mut queues, &mut publisher, b"").unwrap();
    assert_eq!(last, DatagramKey::LAST);
    assert_eq!(queues.next_key, None);
    assert_eq!((queues.waiting, queues.waiting_bytes), (1, h));
    assert_eq!(
        send(&mut queues, &mut publisher, b""),
        Err(SendDatagramError::QueueFull)
    );
    assert_eq!((queues.waiting, queues.waiting_bytes), (1, h));
    assert_eq!(queues.next_key, None);
    assert_eq!(state(&mut queues, &publisher, last), DatagramState::Waiting);
    assert_eq!(seen(&mut publisher), [Seen::Published(0, last)]);
    assert_eq!(
        lent(&mut queues).withdraw_held::<_, _, _>(&mut publisher, last),
        WithdrawReport::Withdrawn
    );
    assert_eq!((queues.waiting, queues.waiting_bytes), (0, 0));
}

#[test]
fn changing_keys_keeps_only_the_live_flight_and_its_ticket() {
    let mut queues = sending(100, DatagramQueueBounds::default());
    let mut publisher = Publisher::default();
    let mut live = send(&mut queues, &mut publisher, b"a").unwrap();
    supply::<NotLast>(&mut queues, &mut publisher, live, 100);
    for _ in 0..256 {
        let removed = send(&mut queues, &mut publisher, b"").unwrap();
        assert_eq!(
            lent(&mut queues).withdraw_held::<_, _, _>(&mut publisher, removed),
            WithdrawReport::Withdrawn
        );
        assert_eq!((queues.waiting, queues.waiting_bytes), (0, 0));
        let next = send(&mut queues, &mut publisher, b"b").unwrap();
        supply::<NotLast>(&mut queues, &mut publisher, next, 100);
        lent(&mut queues).on_frame_delivered(DatagramSummary { key: live });
        lent(&mut queues).release_held(live);
        assert!(next > live);
        live = next;
        assert_eq!((queues.waiting, queues.waiting_bytes), (0, 0));
        assert_eq!(queues.datagrams.len(), 1);
        assert_eq!(state(&mut queues, &publisher, live), DatagramState::Sent);
        assert_eq!(queues.left.ticket_count(), 1);
        assert!(queues.left.ticket(live).is_some());
        seen(&mut publisher);
    }
    lent(&mut queues).on_frame_delivered(DatagramSummary { key: live });
    lent(&mut queues).release_held(live);
    assert!(queues.datagrams.is_empty());
    assert_eq!(queues.left.ticket_count(), 0);
}
