//! The same key on another layer cannot authorize a ticket operation.

use super::*;
use crate::{
    locked::tests::CountingWake,
    owner::{DatagramAccess, SelectedDatagramTicket},
    send::{DatagramSettlement, WithdrawReport, tests::inner},
};

type Access<'a> = DatagramAccess<'a, Queues, (), TestTypes, Index>;

fn issue(access: &mut Access<'_>) -> SelectedDatagramTicket {
    access
        .send_with(
            Bytes::from_static(b"queued"),
            &Urgency::default(),
            &AnyActiveLinkPath,
        )
        .unwrap()
}

/// Whether a ticket still holds the datagram of `key` in the owner's queues.
fn held(owner: &mut Owner, publisher: &Publisher, key: DatagramKey) -> bool {
    let state =
        <Queues as DatagramQueues<(), TestTypes>>::ticket_state(queues(owner), publisher, key);
    !matches!(state, DatagramState::Withdrawn(_))
}

fn published(publisher: &mut Publisher) -> DatagramKey {
    let changes = publisher.take_changes();
    let [PublisherChange::Published { intent, .. }] = changes.as_slice() else {
        panic!("one send publishes one intent");
    };
    inner(intent).key()
}

#[test]
fn a_foreign_ticket_cannot_read_or_cancel_a_reused_key() {
    let mut first = active(&Recorder::new(Inbox::default()));
    let mut first_publisher = Publisher::default();
    let mut first_tickets = Tickets::default();
    let original = issue(&mut Access::new(
        queues(&mut first),
        &mut first_publisher,
        &mut first_tickets,
    ));
    let key = published(&mut first_publisher);

    let mut next = active(&Recorder::new(Inbox::default()));
    let mut publisher = Publisher::default();
    let mut tickets = Tickets::default();
    let own = issue(&mut Access::new(
        queues(&mut next),
        &mut publisher,
        &mut tickets,
    ));
    assert_eq!(published(&mut publisher), key);
    let mut access = Access::new(queues(&mut next), &mut publisher, &mut tickets);
    assert_eq!(access.state(&original), None);
    assert!(
        access
            .poll_settled(&original, &mut Context::from_waker(Waker::noop()))
            .is_none()
    );
    let returned = access.withdraw(original).unwrap_err();
    assert_eq!(access.state(&own), Some(DatagramState::Waiting));
    let mut first = Access::new(queues(&mut first), &mut first_publisher, &mut first_tickets);
    assert_eq!(first.withdraw(returned).unwrap(), WithdrawReport::Withdrawn);
    assert_eq!(access.withdraw(own).unwrap(), WithdrawReport::Withdrawn);
}

#[test]
fn a_dropped_ticket_wakes_the_latest_task_and_withdraws_nothing() {
    let mut recorder = Recorder::new(Inbox::default());
    let mut owner = active(&recorder);
    let mut publisher = Publisher::default();
    let mut tickets = Tickets::default();
    let previous = Arc::new(CountingWake::default());
    let current = Arc::new(CountingWake::default());
    tickets.register(&Waker::from(Arc::clone(&previous)));
    let dropped = issue(&mut Access::new(
        queues(&mut owner),
        &mut publisher,
        &mut tickets,
    ));
    let key = published(&mut publisher);
    tickets.register(&Waker::from(Arc::clone(&current)));
    drop(dropped);
    assert_eq!(previous.count(), 0);
    assert_eq!(current.count(), 1);
    assert!(publisher.take_changes().is_empty());
    owner.synchronize::<TestTypes, Index>(Some(&mut publisher), &mut tickets);
    assert!(
        publisher.take_changes().is_empty(),
        "the drop keeps the intent"
    );
    assert!(
        !held(&mut owner, &publisher, key),
        "the queues heard of the drop"
    );

    tickets.register(&Waker::from(Arc::clone(&current)));
    let next = issue(&mut Access::new(
        queues(&mut owner),
        &mut publisher,
        &mut tickets,
    ));
    let next_key = published(&mut publisher);
    drop(next);
    assert_eq!(current.count(), 2);
    owner.synchronize::<TestTypes, Index>(Some(&mut publisher), &mut tickets);
    assert!(
        publisher.take_changes().is_empty(),
        "the drop keeps the intent"
    );
    assert!(!held(&mut owner, &publisher, next_key));
    <Recorder as Control<(), TestTypes, ByOwner>>::layer_ended::<Index, _>(
        &mut recorder,
        &mut publisher,
        idle(),
    );
    owner.synchronize::<TestTypes, Index>(Some(&mut publisher), &mut tickets);
    let remains = owner.take_remains().unwrap();
    assert!(remains.ticket_state(key).is_none());
    assert!(remains.ticket_state(next_key).is_none());
}

#[test]
fn rejected_layer_transfers_its_ticket_and_keeps_unrelated_records() {
    let mut recorder = Recorder::new(Inbox::default());
    let mut owner = active(&recorder);
    let mut publisher = Publisher::default();
    let mut tickets = Tickets::default();
    let mut access = Access::new(queues(&mut owner), &mut publisher, &mut tickets);
    let ticket = issue(&mut access).withdraw_finished().unwrap_err();
    let wakes = Arc::new(CountingWake::default());
    let waker = Waker::from(Arc::clone(&wakes));
    assert_eq!(
        access.poll_settled(&ticket, &mut Context::from_waker(&waker)),
        Some(Poll::Pending)
    );
    let key = published(&mut publisher);
    let other = send(&mut owner, &mut publisher);
    <Recorder as Control<(), TestTypes, ByOwner>>::layer_ended::<Index, _>(
        &mut recorder,
        &mut publisher,
        LayerEnd::ZeroRttRejected,
    );
    owner.synchronize::<TestTypes, Index>(Some(&mut publisher), &mut tickets);
    assert_eq!(wakes.count(), 1);
    let remains = owner.take_remains().unwrap();
    assert_eq!(remains.ticket_state(key), None);
    let state = DatagramState::Withdrawn(DatagramWithdrawCause::LayerEnded);
    assert_eq!(remains.ticket_state(other), Some(state));
    drop(owner);
    drop(tickets);
    assert_eq!(ticket.finished_state(), Some(state));
    assert_eq!(
        ticket.finished_settlement(),
        Some(DatagramSettlement::Withdrawn(
            DatagramWithdrawCause::LayerEnded,
        ))
    );
    assert_eq!(
        ticket.withdraw_finished().unwrap(),
        WithdrawReport::Withdrawn
    );
}
