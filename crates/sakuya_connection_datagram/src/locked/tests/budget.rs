//! Admission at the byte budget and at key exhaustion.

use super::*;

#[test]
fn a_refused_short_send_preserves_the_budget_and_next_key() {
    let bytes = 2 * crate::SEND_DATAGRAM_OVERHEAD + 1;
    let (queues, _core, _handle, mut writer) =
        sending(100, bounds(bytes, DatagramOverflow::RejectNew));
    let _first = writer.sync_send_unpin(Bytes::new(), ()).unwrap();
    let next = lock(&queues.shared.state).next_key;
    assert!(matches!(
        writer.sync_send_unpin(Bytes::from_static(b"ab"), ()),
        Err(SendError::Receiver {
            source: SendDatagramError::QueueFull
        })
    ));
    {
        let state = lock(&queues.shared.state);
        assert_eq!(state.waiting_bytes, crate::SEND_DATAGRAM_OVERHEAD);
        assert_eq!(state.next_key, next);
    }
    let _second = writer
        .sync_send_unpin(Bytes::from_static(b"a"), ())
        .unwrap();
    assert!(matches!(
        writer.sync_send_unpin(Bytes::new(), ()),
        Err(SendError::Receiver {
            source: SendDatagramError::QueueFull
        })
    ));
    assert_eq!(lock(&queues.shared.state).waiting_bytes, bytes);
}

#[test]
fn exhausted_keys_do_not_displace_the_oldest_datagram() {
    let (queues, _core, _handle, mut writer) = sending(
        100,
        bounds(crate::SEND_DATAGRAM_OVERHEAD, DatagramOverflow::DropOldest),
    );
    let first = writer.sync_send_unpin(Bytes::new(), ()).unwrap();
    lock(&queues.shared.state).next_key = None;
    assert!(matches!(
        writer.sync_send_unpin(Bytes::new(), ()),
        Err(SendError::Receiver {
            source: SendDatagramError::QueueFull
        })
    ));
    assert_eq!(first.state(), DatagramState::Waiting);
}

/// The first refusal must not be the operation that reclaims the first cell.
#[test]
fn withdrawal_refunds_the_record_before_a_one_byte_overrun() {
    let h = crate::SEND_DATAGRAM_OVERHEAD;
    let (queues, _core, _handle, mut writer) =
        sending(100, bounds(2 * h, DatagramOverflow::RejectNew));
    let first = writer.sync_send_unpin(Bytes::new(), ()).unwrap();
    let second = writer.sync_send_unpin(Bytes::new(), ()).unwrap();
    let (old, next) = {
        let state = lock(&queues.shared.state);
        assert_eq!((state.waiting.len(), state.waiting_bytes), (2, 2 * h));
        (
            Arc::downgrade(&state.waiting[&DatagramKey::FIRST]),
            state.next_key,
        )
    };
    assert_eq!(first.withdraw(), WithdrawReport::Withdrawn);
    assert!(old.upgrade().is_none());
    let check = || {
        let state = lock(&queues.shared.state);
        assert_eq!((state.waiting.len(), state.waiting_bytes), (1, h));
        assert_eq!(
            state.waiting.first_key_value().unwrap().0,
            &DatagramKey::FIRST.next().unwrap()
        );
        assert_eq!(state.next_key, next);
    };
    check();
    assert!(matches!(
        writer.sync_send_unpin(Bytes::from_static(b"x"), ()),
        Err(SendError::Receiver {
            source: SendDatagramError::QueueFull
        })
    ));
    check();
    assert_eq!(second.withdraw(), WithdrawReport::Withdrawn);
    assert_eq!(lock(&queues.shared.state).waiting_bytes, 0);
    writer
        .sync_send_unpin(Bytes::from_static(b"x"), ())
        .unwrap();
}

#[test]
fn the_last_key_is_usable_once_and_withdrawal_still_refunds_it() {
    let h = crate::SEND_DATAGRAM_OVERHEAD;
    let (queues, _core, _handle, mut writer) =
        sending(100, bounds(h, DatagramOverflow::DropOldest));
    lock(&queues.shared.state).next_key = Some(DatagramKey::LAST);
    let last = writer.sync_send_unpin(Bytes::new(), ()).unwrap();
    let check = || {
        let state = lock(&queues.shared.state);
        assert_eq!(state.next_key, None);
        assert_eq!((state.waiting.len(), state.waiting_bytes), (1, h));
        assert!(state.waiting.contains_key(&DatagramKey::LAST));
    };
    check();
    assert!(matches!(
        writer.sync_send_unpin(Bytes::new(), ()),
        Err(SendError::Receiver {
            source: SendDatagramError::QueueFull
        })
    ));
    check();
    assert_eq!(last.state(), DatagramState::Waiting);
    assert_eq!(last.withdraw(), WithdrawReport::Withdrawn);
    let state = lock(&queues.shared.state);
    assert!(state.waiting.is_empty());
    assert_eq!(state.waiting_bytes, 0);
}

#[test]
fn changing_keys_keeps_only_the_live_flight_and_its_ticket() {
    let (mut queues, mut core, _handle) = queues(100, LockedDatagramQueuesConfig::default());
    let mut planner = planner(&mut core);
    let mut publisher = Publisher::default();
    let send = |queues: &mut Queues| {
        queues
            .shared
            .send_held(Bytes::new(), Urgency::default(), AnyActiveLinkPath)
            .unwrap()
    };
    let mut live = send(&mut queues);
    supply_next(&mut queues, &mut planner, &mut core, || {}).unwrap();
    for _ in 0..256 {
        let removed = send(&mut queues);
        assert_eq!(
            lent(&mut queues).withdraw_held::<_, _, _>(&mut publisher, removed),
            WithdrawReport::Withdrawn
        );
        {
            let state = lock(&queues.shared.state);
            assert!(state.waiting.is_empty());
            assert_eq!(state.waiting_bytes, 0);
        }
        let next = send(&mut queues);
        supply_next(&mut queues, &mut planner, &mut core, || {}).unwrap();
        lent(&mut queues).on_frame_delivered(DatagramSummary { key: live });
        lent(&mut queues).release_held(live);
        assert!(next > live);
        live = next;
        let state = lock(&queues.shared.state);
        assert!(state.waiting.is_empty());
        assert_eq!(
            (
                state.waiting_bytes,
                state.in_flight.len(),
                state.tickets.len()
            ),
            (0, 1, 1)
        );
        assert!(state.in_flight.contains_key(&live) && state.tickets.contains_key(&live));
        assert_eq!(queues.shared.left.ticket_count(), 1);
        assert!(queues.shared.left.ticket(live).is_some());
    }
    lent(&mut queues).on_frame_delivered(DatagramSummary { key: live });
    lent(&mut queues).release_held(live);
    let state = lock(&queues.shared.state);
    assert!(state.in_flight.is_empty() && state.tickets.is_empty());
    assert_eq!(queues.shared.left.ticket_count(), 0);
}
