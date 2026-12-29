//! Drive the selected owner's state with the extension's ranked test strategy.

use std::{
    cell::RefCell,
    rc::Rc,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Wake, Waker},
};

use bytes::Bytes;
use sakuya_connection::{
    send_strategy::ranked::{KeyIntentTicket, PublisherChange, RankedSendPublisher},
    v1::events::NoEvents,
    write::{NotLast, OpenPacket},
};
use sakuya_stream_v1::{connection::LayerEnd, send_options::destination::AnyActiveLinkPath};
use sakuya_var_int::VarInt;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::frame::write::InFlightClass;

use super::{
    Arc, ByOwner, DatagramAccess, DatagramQueues, EncryptionLevel, In, Inbox, Notifications, State,
    Tickets, Urgency, lock,
};
use crate::{
    DatagramEventSink, DatagramLayerRemains, DatagramQueuesFacts,
    application::SendDatagramError,
    control::Control,
    locked::tests::{frame, idle},
    owned::{OwnedDatagramQueues, OwnedDatagramQueuesConfig},
    send::{
        DatagramKey, DatagramState, DatagramWithdrawCause,
        tests::{SummaryWriter, TestSide, TestTypes, Written, datagram_summary},
    },
};

type Index = (In<0>, In<0>);
type Publisher = RankedSendPublisher<TestTypes>;
type Queues = OwnedDatagramQueues<(), KeyIntentTicket, TestSide>;
type Owner = State<(), Queues, (), crate::owned::OwnedDatagramQueuesRemains<()>, ()>;
type Recorder = Notifications<(), NoEvents>;

fn size(bytes: u32) -> MaxDatagramFrameSize {
    MaxDatagramFrameSize::new(VarInt::from_u32(bytes))
}

fn active(recorder: &Recorder) -> Owner {
    State::Active {
        layer: (),
        inbox: Arc::clone(&recorder.inbox),
        queues: <Queues as DatagramQueues<(), TestTypes>>::new(
            DatagramQueuesFacts { peer: size(100) },
            OwnedDatagramQueuesConfig::default(),
            DatagramEventSink::new::<In<0>>(NoEvents),
            (),
        ),
    }
}

fn queues(owner: &mut Owner) -> &mut Queues {
    let State::Active { queues, .. } = owner else {
        panic!("expected active queues");
    };
    queues
}

fn send(owner: &mut Owner, publisher: &mut Publisher) -> DatagramKey {
    <Queues as DatagramQueues<(), TestTypes>>::send_held::<Index, _, _>(
        queues(owner),
        publisher,
        Bytes::from_static(b"data"),
        &Urgency::default(),
        &AnyActiveLinkPath,
    )
    .unwrap()
}

#[test]
fn peer_updates_are_ordered_and_wait_for_the_publisher() {
    let mut recorder = Recorder::new(Inbox::default());
    let mut owner = active(&recorder);
    let mut tickets = Tickets::default();
    let mut publisher = Publisher::default();
    let limit = |owner: &mut Owner| {
        <Queues as DatagramQueues<(), TestTypes>>::limits(queues(owner))
            .unwrap()
            .map(|limits| limits.peer)
    };
    let original = limit(&mut owner);
    for value in [500, 1200] {
        <Recorder as Control<(), TestTypes, ByOwner>>::peer_transport_parameters_known(
            &mut recorder,
            size(value),
        );
    }
    owner.synchronize::<TestTypes, Index>(None, &mut tickets);
    assert_eq!(limit(&mut owner), original);
    owner.synchronize::<TestTypes, Index>(Some(&mut publisher), &mut tickets);
    assert_eq!(limit(&mut owner), Some(1197));
    assert!(lock(&recorder.inbox).changes.is_empty());
    assert!(owner.take_remains().is_none());
}

#[test]
fn feedback_precedes_end_and_only_waiting_intents_are_withdrawn() {
    let mut recorder = Recorder::new(Inbox::default());
    let mut owner = active(&recorder);
    let mut tickets = Tickets::default();
    let mut publisher = Publisher::default();
    let sent = send(&mut owner, &mut publisher);
    let out = Rc::new(RefCell::new(Written::default()));
    let packet = OpenPacket::<_, InFlightClass, NotLast>::new(SummaryWriter::new(100, &out), &());
    let _ = <Queues as DatagramQueues<(), TestTypes>>::supply_datagram::<Index, _, _, _, Index>(
        queues(&mut owner),
        &mut publisher,
        sent,
        packet,
    );
    let summary = datagram_summary(out.borrow_mut().summaries.pop().unwrap());
    assert_eq!(summary.key, sent);
    let waiting = send(&mut owner, &mut publisher);
    let _ = publisher.take_changes();
    <Queues as DatagramQueues<(), TestTypes>>::on_datagram_frame(
        queues(&mut owner),
        EncryptionLevel::OneRtt,
        frame(b"kept"),
    );
    <Recorder as Control<(), TestTypes, ByOwner>>::on_frame_lost(&mut recorder, summary);
    <Recorder as Control<(), TestTypes, ByOwner>>::on_frame_delivered(&mut recorder, summary);
    <Recorder as Control<(), TestTypes, ByOwner>>::layer_ended::<Index, _>(
        &mut recorder,
        &mut publisher,
        idle(),
    );
    assert!(publisher.take_changes().is_empty());
    owner.synchronize::<TestTypes, Index>(Some(&mut publisher), &mut tickets);
    assert!(matches!(
        publisher.take_changes().as_slice(),
        [PublisherChange::Withdrawn { .. }]
    ));
    owner.synchronize::<TestTypes, Index>(Some(&mut publisher), &mut tickets);
    assert!(publisher.take_changes().is_empty());
    let mut remains = owner.take_remains().unwrap();
    assert_eq!(
        remains.pop_received().map(|datagram| datagram.value),
        Some(Bytes::from_static(b"kept"))
    );
    assert_eq!(
        remains.ticket_state(sent),
        Some(DatagramState::Acknowledged)
    );
    assert_eq!(
        remains.ticket_state(waiting),
        Some(DatagramState::Withdrawn(DatagramWithdrawCause::LayerEnded))
    );
    assert!(owner.take_remains().is_none());
}

struct CheckWake {
    inbox: Inbox<()>,
    calls: AtomicUsize,
}

impl Wake for CheckWake {
    fn wake(self: Arc<Self>) {
        assert!(self.inbox.try_lock().is_ok(), "woke under the inbox lock");
        self.calls.fetch_add(1, Ordering::Relaxed);
    }
}

fn end_without_withdrawal(panic: bool) {
    let mut recorder = Recorder::new(Inbox::default());
    let mut owner = active(&recorder);
    let mut publisher = Publisher::default();
    let _ = send(&mut owner, &mut publisher);
    let _ = publisher.take_changes();
    let wake = Arc::new(CheckWake {
        inbox: Arc::clone(&recorder.inbox),
        calls: AtomicUsize::new(0),
    });
    let waker = Waker::from(Arc::clone(&wake));
    let mut registration = None;
    assert!(
        <Queues as DatagramQueues<(), TestTypes>>::poll_receive(
            queues(&mut owner),
            &mut registration,
            &waker
        )
        .is_pending()
    );
    <Recorder as Control<(), TestTypes, ByOwner>>::layer_ended::<Index, _>(
        &mut recorder,
        &mut publisher,
        idle(),
    );
    if panic {
        <Recorder as Control<(), TestTypes, ByOwner>>::driver_panicked(
            &mut recorder,
            LayerEnd::ZeroRttRejected,
        );
    }
    assert_eq!(wake.calls.load(Ordering::Relaxed), 0);
    let State::Active { queues, inbox, .. } = &mut owner else {
        panic!("expected active queues");
    };
    let mut tickets = Tickets::default();
    assert!(Owner::apply::<TestTypes, Index>(
        queues,
        inbox,
        panic.then_some(&mut publisher),
        &mut tickets,
    ));
    assert!(!Owner::apply::<TestTypes, Index>(
        queues,
        inbox,
        None,
        &mut tickets
    ));
    assert_eq!(wake.calls.load(Ordering::Relaxed), 1);
    assert!(publisher.take_changes().is_empty());
    assert!(matches!(
        <Queues as DatagramQueues<(), TestTypes>>::poll_receive(queues, &mut None, &waker),
        Poll::Ready(Err(error)) if *error.end() == idle()
    ));
}

#[test]
fn losing_the_publisher_wakes_without_withdrawing() {
    end_without_withdrawal(false);
}

#[test]
fn a_driver_panic_preserves_the_first_end_and_leaves_the_publisher_alone() {
    end_without_withdrawal(true);
}

mod tickets;

/// A datagram whose ticket is dropped at once is published as any other and is
/// not withdrawn, and the queues leave nothing of it to a holder.
#[test]
fn a_datagram_whose_ticket_is_dropped_is_published_and_keeps_no_holder() {
    let mut recorder = Recorder::new(Inbox::default());
    let mut owner = active(&recorder);
    let mut publisher = Publisher::default();
    let mut tickets = Tickets::default();
    let payload = Bytes::from_static(b"data");
    let (urgency, destination) = (Urgency::default(), AnyActiveLinkPath);
    let mut access = DatagramAccess::<'_, _, (), TestTypes, Index>::new(
        queues(&mut owner),
        &mut publisher,
        &mut tickets,
    );
    drop(
        access
            .send_with(payload.clone(), &urgency, &destination)
            .expect("taken"),
    );
    assert!(matches!(
        access.send_with(Bytes::from_static(&[0; 100]), &urgency, &destination),
        Err(SendDatagramError::TooLarge { .. })
    ));
    let ticket = access
        .send_with(payload, &urgency, &destination)
        .expect("taken");
    assert_eq!(access.state(&ticket), Some(DatagramState::Waiting));
    let changes = publisher.take_changes();
    let [
        PublisherChange::Published {
            intent: dropped, ..
        },
        PublisherChange::Published { .. },
    ] = changes.as_slice()
    else {
        panic!("both are published");
    };
    let dropped = crate::send::tests::inner(dropped).key();
    owner.synchronize::<TestTypes, Index>(Some(&mut publisher), &mut tickets);
    assert!(publisher.take_changes().is_empty(), "nothing is withdrawn");
    assert!(
        matches!(
            <Queues as DatagramQueues<(), TestTypes>>::ticket_state(
                queues(&mut owner),
                &publisher,
                dropped
            ),
            DatagramState::Withdrawn(_)
        ),
        "the queues heard of the drop: no ticket reads the record"
    );
    <Recorder as Control<(), TestTypes, ByOwner>>::layer_ended::<Index, _>(
        &mut recorder,
        &mut publisher,
        idle(),
    );
    owner.synchronize::<TestTypes, Index>(Some(&mut publisher), &mut tickets);
    assert_eq!(publisher.take_changes().len(), 2, "both are withdrawn");
    assert_eq!(
        ticket.finished_state(),
        Some(DatagramState::Withdrawn(DatagramWithdrawCause::LayerEnded))
    );
    let remains = owner.take_remains().unwrap();
    assert!(remains.ticket_state(dropped).is_none());
}
