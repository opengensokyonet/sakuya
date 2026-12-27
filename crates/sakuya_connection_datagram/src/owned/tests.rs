//! The queues held directly: the bounds of each queue, writing by the key,
//! what comes of a datagram written, the intents not fulfilled, the
//! datagrams named by their keys, the layer's end and the
//! driver's panic.
use alloc::sync::Arc;
use core::{
    cell::RefCell,
    task::{Context, Poll, Waker},
};
use std::rc::Rc;

use sakuya_var_int::VarInt;
use sakuya_wire::parts::In;
use sakuya_wire_datagram::MaxDatagramFrameSize;

use super::*;
use crate::{
    locked::tests::{
        Core, CountingWake, Planner, RecordedDatagram, Recording, active, bounds, frame, idle,
        limits,
    },
    send::tests::{Nowhere, SummaryWriter, TestSide, TestTypes, Written, datagram_summary, inner},
};
use sakuya_connection::v1::events::PartEventSum;
use sakuya_connection::{
    send_strategy::{
        DatagramLimits, LinkPathSendPlanner, Observe, SendStrategy,
        ranked::{KeyIntentTicket, PublisherChange, RankedSendPublisher},
    },
    write::{Last, NotLast},
};

type Ticket = KeyIntentTicket;
type QueuesOf<E> = OwnedDatagramQueues<(), Ticket, TestSide, E>;
type Queues = QueuesOf<NoEvents>;
/// The publisher the queues are lent, kept across calls as the connection
/// keeps it.
type Publisher = RankedSendPublisher<TestTypes>;

/// The queues `queues` as the driver and the capability lend them: queues
/// over the test strategy types, so that their methods know them.
fn lent<E: SharedEvents>(
    queues: &mut QueuesOf<E>,
) -> &mut impl DatagramQueues<(), TestTypes, Remains = OwnedDatagramQueuesRemains<()>, Metadata = ()>
{
    queues
}

fn queues_with<E: SharedEvents>(
    peer: u32,
    config: OwnedDatagramQueuesConfig,
    events: E,
) -> QueuesOf<E>
where
    E::PartEvents: PartEventSum<DatagramEvent, In<0>>,
{
    <QueuesOf<E> as DatagramQueues<(), TestTypes>>::new(
        DatagramQueuesFacts {
            peer: MaxDatagramFrameSize::new(VarInt::from_u32(peer)),
        },
        config,
        DatagramEventSink::new::<In<0>>(events),
        (),
    )
}

fn receiving(receive: DatagramQueueBounds) -> Queues {
    queues_with(
        1200,
        OwnedDatagramQueuesConfig {
            receive,
            ..OwnedDatagramQueuesConfig::default()
        },
        NoEvents,
    )
}

fn sending(peer: u32, send: DatagramQueueBounds) -> Queues {
    queues_with(
        peer,
        OwnedDatagramQueuesConfig {
            send,
            ..OwnedDatagramQueuesConfig::default()
        },
        NoEvents,
    )
}

/// Send `payload` through `queues`, lent `publisher`.
fn send<E: SharedEvents>(
    queues: &mut QueuesOf<E>,
    publisher: &mut Publisher,
    payload: &'static [u8],
) -> Result<DatagramKey, SendDatagramError<()>> {
    lent(queues).send_held::<_, _, _>(
        publisher,
        Bytes::from_static(payload),
        &Urgency::default(),
        &AnyActiveLinkPath,
    )
}

fn recv<E: SharedEvents>(queues: &mut QueuesOf<E>) -> Poll<Result<Bytes, LayerEndedError<()>>> {
    lent(queues)
        .poll_receive(&mut None, Waker::noop())
        .map_ok(|datagram| datagram.value)
}

fn received<E: SharedEvents>(queues: &mut QueuesOf<E>) -> Vec<Bytes> {
    let mut all = Vec::new();
    while let Poll::Ready(Ok(datagram)) = recv(queues) {
        all.push(datagram);
    }
    all
}

/// Supply the datagram of `key` into an open packet of `room` bytes in
/// position `P`; what the packet holds afterwards and whether it closed.
fn supply<P: PacketPosition>(
    queues: &mut Queues,
    publisher: &mut Publisher,
    key: DatagramKey,
    room: usize,
) -> (Written, bool) {
    let out = Rc::new(RefCell::new(Written::default()));
    let packet = OpenPacket::<_, InFlightClass, P>::new(SummaryWriter::new(room, &out), &());
    let closed = matches!(
        lent(queues).supply_datagram::<_, _, _, _, (In<0>, In<0>)>(publisher, key, packet),
        Supplied::Closed(_)
    );
    (
        Rc::into_inner(out)
            .expect("the packet is dropped")
            .into_inner(),
        closed,
    )
}

/// What the publisher took since the last call, by the keys of its
/// tickets: the datagram's key of each intent published, and each key
/// withdrawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    Published(u64, DatagramKey),
    Withdrawn(u64),
}

fn seen(publisher: &mut Publisher) -> Vec<Seen> {
    publisher
        .take_changes()
        .into_iter()
        .map(|change| match change {
            PublisherChange::Published { key, intent } => {
                Seen::Published(key, inner(&intent).key())
            }
            PublisherChange::Withdrawn { key } => Seen::Withdrawn(key),
            PublisherChange::Resized { .. } => panic!("a datagram intent is not resized"),
            PublisherChange::ReadyLenSet { .. } => {
                panic!("a datagram intent does not tell how much it could write")
            }
        })
        .collect()
}

fn state(queues: &mut Queues, publisher: &Publisher, held: DatagramKey) -> DatagramState {
    lent(queues).ticket_state::<_, _>(publisher, held)
}

fn settled(queues: &mut Queues, held: DatagramKey) -> Poll<DatagramSettlement> {
    lent(queues).poll_ticket_settled(held, &mut Context::from_waker(Waker::noop()))
}

// ---- receiving ----

/// A full receive queue that refuses new datagrams drops each new one and
/// counts it; one that drops the oldest keeps the newest ones; the bytes
/// are bounded too, and one larger than the whole queue is dropped alone.
#[test]
fn a_full_receive_queue_drops_as_it_is_configured() {
    let mut queues = receiving(bounds(
        2 * crate::RECEIVE_DATAGRAM_OVERHEAD + 12,
        DatagramOverflow::RejectNew,
    ));
    for data in [&b"one"[..], b"two", b"three"] {
        lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(data));
    }
    assert_eq!(lent(&mut queues).dropped_datagrams(), 1);
    assert_eq!(received(&mut queues), [&b"one"[..], b"two"]);

    let mut queues = receiving(bounds(
        2 * crate::RECEIVE_DATAGRAM_OVERHEAD + 12,
        DatagramOverflow::DropOldest,
    ));
    for data in [&b"one"[..], b"two", b"three"] {
        lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(data));
    }
    assert_eq!(lent(&mut queues).dropped_datagrams(), 1);
    assert_eq!(received(&mut queues), [&b"two"[..], b"three"]);

    let mut queues = receiving(bounds(
        crate::RECEIVE_DATAGRAM_OVERHEAD + 10,
        DatagramOverflow::DropOldest,
    ));
    lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(b"sixsix"));
    lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(b"fivef"));
    assert_eq!(
        lent(&mut queues).dropped_datagrams(),
        1,
        "the first made room"
    );
    lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(b"eleven-byte"));
    assert_eq!(lent(&mut queues).dropped_datagrams(), 2);
    assert_eq!(received(&mut queues), [&b"fivef"[..]]);
}

/// The receive queue gives what it drops and what is read.
#[test]
fn the_receive_queue_gives_what_it_drops_and_what_is_read() {
    let events = Recording::default();
    let mut queues = queues_with(
        1200,
        OwnedDatagramQueuesConfig {
            receive: bounds(
                crate::RECEIVE_DATAGRAM_OVERHEAD + 10,
                DatagramOverflow::DropOldest,
            ),
            ..OwnedDatagramQueuesConfig::default()
        },
        events.clone(),
    );
    lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(b"one"));
    lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(b"two!"));
    assert_eq!(
        events.taken(),
        [RecordedDatagram::Dropped(
            3,
            DatagramDropped::ReceiveQueueFull
        )]
    );
    assert_eq!(received(&mut queues), [&b"two!"[..]]);
    assert_eq!(
        events.taken(),
        [RecordedDatagram::Moved(
            4,
            DataLocation::Transport,
            DataLocation::Application
        )]
    );
}

/// Once the layer ended, what was received is still read; then the end,
/// and nothing more is taken.
#[test]
fn what_was_received_is_read_before_the_layers_end() {
    let mut queues = receiving(DatagramQueueBounds::default());
    let wakes = Arc::new(CountingWake::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut registration = None;
    assert!(
        lent(&mut queues)
            .poll_receive(&mut registration, &waker)
            .is_pending()
    );
    lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(b"kept"));
    assert_eq!(wakes.count(), 1);
    lent(&mut queues).layer_ended(&mut Publisher::default(), idle());
    assert_eq!(
        recv(&mut queues),
        Poll::Ready(Ok(Bytes::from_static(b"kept")))
    );
    assert!(matches!(recv(&mut queues), Poll::Ready(Err(error)) if *error.end() == idle()));
    lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(b"late"));
    assert!(matches!(recv(&mut queues), Poll::Ready(Err(_))));
}

// ---- sending ----

/// The peer's `max_datagram_frame_size` of this handshake replaces the one
/// the queues were made on, as a client's early layer is made on the
/// remembered one: what is sent from then on is held to it.
#[test]
fn the_peers_size_of_this_handshake_holds_what_is_sent_after() {
    let mut publisher = Publisher::default();
    let mut queues = sending(100, DatagramQueueBounds::default());
    lent(&mut queues)
        .peer_transport_parameters_known(MaxDatagramFrameSize::new(VarInt::from_u32(1200)));
    assert_eq!(
        lent(&mut queues).limits(),
        Ok(Some(DatagramFrameLimits {
            guaranteed: 1128,
            peer: 1197
        }))
    );
    send(&mut queues, &mut publisher, &[0; 500]).expect("within the new limit");
}

/// A peer that takes nothing, a datagram over the peer's limit, a full
/// send queue that refuses, and one larger than the whole queue: nothing is
/// taken, and nothing published.
#[test]
fn a_send_is_refused_as_the_peer_and_the_queue_say() {
    let mut publisher = Publisher::default();
    let mut queues = sending(0, DatagramQueueBounds::default());
    assert_eq!(
        send(&mut queues, &mut publisher, b"no"),
        Err(SendDatagramError::NotSupportedByPeer)
    );
    assert_eq!(lent(&mut queues).limits(), Ok(None));
    let mut queues = sending(100, DatagramQueueBounds::default());
    assert_eq!(
        lent(&mut queues).limits(),
        Ok(Some(DatagramFrameLimits {
            guaranteed: 97,
            peer: 97
        }))
    );
    assert_eq!(
        lent(&mut queues).send_held::<_, _, _>(
            &mut publisher,
            Bytes::from(vec![0; 98]),
            &Urgency::default(),
            &AnyActiveLinkPath,
        ),
        Err(SendDatagramError::TooLarge { limit: 97 })
    );
    let mut queues = sending(
        1200,
        bounds(
            crate::SEND_DATAGRAM_OVERHEAD + 8,
            DatagramOverflow::RejectNew,
        ),
    );
    assert_eq!(
        send(&mut queues, &mut publisher, b"ninebytes"),
        Err(SendDatagramError::QueueFull)
    );
    let first = send(&mut queues, &mut publisher, b"one").expect("taken");
    assert_eq!(
        send(&mut queues, &mut publisher, b"two"),
        Err(SendDatagramError::QueueFull)
    );
    assert_eq!(seen(&mut publisher), [Seen::Published(0, first)]);
}

/// A full send queue that drops the oldest withdraws it, with its intent;
/// its ticket says so, and the drop is given as the send queue's.
#[test]
fn a_full_send_queue_that_drops_the_oldest_withdraws_it() {
    let events = Recording::default();
    let mut queues = queues_with(
        1200,
        OwnedDatagramQueuesConfig {
            send: bounds(
                2 * crate::SEND_DATAGRAM_OVERHEAD + 16,
                DatagramOverflow::DropOldest,
            ),
            ..OwnedDatagramQueuesConfig::default()
        },
        events.clone(),
    );
    let mut publisher = Publisher::default();
    let first = send(&mut queues, &mut publisher, b"one").expect("taken");
    let second = send(&mut queues, &mut publisher, b"two").expect("taken");
    assert_eq!(
        seen(&mut publisher),
        [Seen::Published(0, first), Seen::Published(1, second)]
    );
    let third = send(&mut queues, &mut publisher, b"three").expect("taken");
    assert_eq!(
        seen(&mut publisher),
        [Seen::Withdrawn(0), Seen::Published(2, third)]
    );
    assert_eq!(
        events.taken(),
        [
            RecordedDatagram::Moved(3, DataLocation::Application, DataLocation::Transport),
            RecordedDatagram::Moved(3, DataLocation::Application, DataLocation::Transport),
            RecordedDatagram::Dropped(3, DatagramDropped::SendQueueFull),
            RecordedDatagram::Moved(5, DataLocation::Application, DataLocation::Transport),
        ]
    );
    assert_eq!(
        lent(&mut queues).ticket_state::<_, _>(&publisher, first),
        DatagramState::Withdrawn(DatagramWithdrawCause::DroppedOldest)
    );
    assert_eq!(
        lent(&mut queues).poll_ticket_settled(first, &mut Context::from_waker(Waker::noop())),
        Poll::Ready(DatagramSettlement::Withdrawn(
            DatagramWithdrawCause::DroppedOldest
        ))
    );
    assert_eq!(
        lent(&mut queues).withdraw_held::<_, _, _>(&mut publisher, first),
        WithdrawReport::Withdrawn
    );
    assert_eq!(seen(&mut publisher), [], "withdrawn once");
}

// ---- writing by the key ----

/// The datagram of a key is written as the last frame without a Length
/// field, otherwise with one; its summary is the key, its ticket goes as
/// written, and it is written once only.
#[test]
fn a_datagram_is_written_by_its_key_once() {
    let mut publisher = Publisher::default();
    let mut queues = sending(
        1200,
        bounds(
            crate::SEND_DATAGRAM_OVERHEAD + 32,
            DatagramOverflow::RejectNew,
        ),
    );
    let last = send(&mut queues, &mut publisher, b"last").expect("taken");
    let (written, closed) = supply::<Last>(&mut queues, &mut publisher, last, 100);
    assert!(closed);
    assert_eq!(written.bytes, [0x30, b'l', b'a', b's', b't']);
    assert_eq!(
        written
            .summaries
            .into_iter()
            .map(datagram_summary)
            .collect::<Vec<_>>(),
        [DatagramSummary { key: last }]
    );
    assert_eq!(state(&mut queues, &publisher, last), DatagramState::Sent);
    let (written, _) = supply::<NotLast>(&mut queues, &mut publisher, last, 100);
    assert!(written.bytes.is_empty(), "written once only");
    // it left the send queue at once, and its ticket went as written
    let more = send(&mut queues, &mut publisher, b"more").expect("room");
    assert_eq!(
        seen(&mut publisher),
        [Seen::Published(0, last), Seen::Published(1, more)]
    );
    let (written, _) = supply::<NotLast>(&mut queues, &mut publisher, more, 5);
    assert!(written.bytes.is_empty(), "it does not fit");
    assert_eq!(state(&mut queues, &publisher, more), DatagramState::Waiting);
    let (written, closed) = supply::<NotLast>(&mut queues, &mut publisher, more, 100);
    assert!(!closed);
    assert_eq!(written.bytes, [0x31, 0x04, b'm', b'o', b'r', b'e']);
    assert_eq!(seen(&mut publisher), [], "nothing withdrawn");
}

/// A datagram withdrawn by its holder, or a key not there, writes nothing.
#[test]
fn a_datagram_withdrawn_or_not_there_is_not_written() {
    let mut publisher = Publisher::default();
    let mut queues = sending(1200, DatagramQueueBounds::default());
    let gone = send(&mut queues, &mut publisher, b"gone").expect("taken");
    let _ = seen(&mut publisher);
    assert_eq!(
        lent(&mut queues).withdraw_held::<_, _, _>(&mut publisher, gone),
        WithdrawReport::Withdrawn
    );
    assert_eq!(seen(&mut publisher), [Seen::Withdrawn(0)]);
    let (written, _) = supply::<NotLast>(&mut queues, &mut publisher, gone, 100);
    assert!(written.bytes.is_empty());
    let (written, _) = supply::<NotLast>(
        &mut queues,
        &mut publisher,
        DatagramKey::FIRST.next().unwrap(),
        100,
    );
    assert!(written.bytes.is_empty());
}

/// The acknowledgment and the loss settle the datagram's ticket; a late
/// acknowledgment of a lost datagram counts; a summary of a datagram the
/// queues forgot is ignored.
#[test]
fn what_comes_of_a_datagram_written_settles_its_ticket() {
    let mut publisher = Publisher::default();
    let mut queues = sending(1200, DatagramQueueBounds::default());
    let acknowledged = send(&mut queues, &mut publisher, b"ack").expect("taken");
    let lost = send(&mut queues, &mut publisher, b"lost").expect("taken");
    for key in [acknowledged, lost] {
        supply::<NotLast>(&mut queues, &mut publisher, key, 100);
        assert!(settled(&mut queues, key).is_pending());
    }
    lent(&mut queues).on_frame_delivered(DatagramSummary { key: acknowledged });
    assert_eq!(
        settled(&mut queues, acknowledged),
        Poll::Ready(DatagramSettlement::Acknowledged)
    );
    lent(&mut queues).on_frame_lost(DatagramSummary { key: lost });
    assert_eq!(
        settled(&mut queues, lost),
        Poll::Ready(DatagramSettlement::Lost)
    );
    lent(&mut queues).on_frame_delivered(DatagramSummary { key: lost });
    assert_eq!(
        state(&mut queues, &publisher, lost),
        DatagramState::Acknowledged
    );
    lent(&mut queues).release_held(acknowledged);
    lent(&mut queues).on_frame_lost(DatagramSummary { key: acknowledged });
    assert!(!queues.datagrams.contains_key(&acknowledged), "forgotten");
}

/// A datagram whose ticket was released is still sent, and the queues keep
/// it, with its payload, only until then; one released once it was sent goes
/// at once.
#[test]
fn a_released_datagram_is_sent_and_then_forgotten() {
    let mut publisher = Publisher::default();
    let mut queues = sending(1200, DatagramQueueBounds::default());
    let key = send(&mut queues, &mut publisher, b"let go").expect("taken");
    lent(&mut queues).release_held(key);
    assert!(queues.datagrams.contains_key(&key), "until it is sent");
    let (written, _) = supply::<NotLast>(&mut queues, &mut publisher, key, 100);
    assert_eq!(written.bytes.len(), 8, "still sent");
    assert!(queues.datagrams.is_empty());

    let held = send(&mut queues, &mut publisher, b"held").expect("taken");
    supply::<NotLast>(&mut queues, &mut publisher, held, 100);
    assert!(queues.datagrams.contains_key(&held), "its ticket asks");
    lent(&mut queues).release_held(held);
    assert!(queues.datagrams.is_empty());

    // what becomes of the packets changes nothing any more
    lent(&mut queues).on_frame_delivered(DatagramSummary { key });
    lent(&mut queues).on_frame_lost(DatagramSummary { key: held });
    assert!(queues.datagrams.is_empty());
    assert_eq!((queues.waiting, queues.waiting_bytes), (0, 0));
}

/// Once it was given back, the queues know nothing of the datagram: every
/// operation that names it reads it as withdrawn as the layer ended.
#[test]
fn a_datagram_given_back_is_not_known_by_its_key_any_more() {
    let mut publisher = Publisher::default();
    let mut queues = sending(1200, DatagramQueueBounds::default());
    let key = send(&mut queues, &mut publisher, b"held").expect("taken");
    lent(&mut queues).release_held(key);
    let _ = seen(&mut publisher);
    assert_eq!(
        state(&mut queues, &publisher, key),
        DatagramState::Withdrawn(DatagramWithdrawCause::LayerEnded)
    );
    assert_eq!(
        settled(&mut queues, key),
        Poll::Ready(DatagramSettlement::Withdrawn(
            DatagramWithdrawCause::LayerEnded
        ))
    );
    assert_eq!(
        lent(&mut queues).withdraw_held::<_, _, _>(&mut publisher, key),
        WithdrawReport::Withdrawn
    );
    lent(&mut queues).release_held(key);
    assert_eq!(seen(&mut publisher), [], "it is still sent");
}

/// The waker of a ticket that polled goes with the ticket when it is given
/// back, not once the datagram is written.
#[test]
fn a_ticket_given_back_leaves_no_waker() {
    let mut queues = sending(1200, DatagramQueueBounds::default());
    let mut publisher = Publisher::default();
    let key = lent(&mut queues)
        .send_held::<_, _, _>(
            &mut publisher,
            Bytes::from_static(b"held"),
            &Urgency::default(),
            &AnyActiveLinkPath,
        )
        .expect("taken");
    let task = Arc::new(CountingWake::default());
    let waker = Waker::from(Arc::clone(&task));
    assert!(
        lent(&mut queues)
            .poll_ticket_settled(key, &mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    assert_eq!(Arc::strong_count(&task), 2, "the wait keeps it");
    lent(&mut queues).release_held(key);
    assert_eq!(Arc::strong_count(&task), 1);
    assert_eq!(task.count(), 0);
}

/// A datagram written before its holder withdraws it reports consumed.
#[test]
fn withdrawing_reports_whether_the_datagram_was_written() {
    let mut publisher = Publisher::default();
    let mut queues = sending(1200, DatagramQueueBounds::default());
    let key = send(&mut queues, &mut publisher, b"late").expect("taken");
    supply::<NotLast>(&mut queues, &mut publisher, key, 100);
    let _ = seen(&mut publisher);
    assert_eq!(
        lent(&mut queues).withdraw_held::<_, _, _>(&mut publisher, key),
        WithdrawReport::Consumed
    );
    assert_eq!(seen(&mut publisher), [], "nothing to withdraw");
}

// ---- intents not fulfilled ----

/// An intent not fulfilled is published again at once while its
/// destination degrades: the ended ticket goes, a new one takes its place,
/// and the datagram's ticket stays.
#[test]
fn an_unfulfilled_datagram_is_published_again_at_once() {
    let mut publisher = Publisher::default();
    let mut queues = sending(1200, DatagramQueueBounds::default());
    let key = send(&mut queues, &mut publisher, b"again").expect("taken");
    assert_eq!(seen(&mut publisher), [Seen::Published(0, key)]);
    lent(&mut queues).on_intent_unfulfilled::<_, _>(&mut publisher, key, Unfulfilled::Ended);
    assert_eq!(
        seen(&mut publisher),
        [Seen::Withdrawn(0), Seen::Published(1, key)]
    );
    assert_eq!(state(&mut queues, &publisher, key), DatagramState::Waiting);
    let (written, _) = supply::<NotLast>(&mut queues, &mut publisher, key, 100);
    assert_eq!(written.bytes.len(), 7);
    lent(&mut queues).on_intent_unfulfilled::<_, _>(&mut publisher, key, Unfulfilled::Ended);
    assert_eq!(seen(&mut publisher), [], "nothing for a datagram written");
}

/// A destination with nothing left to fall back to withdraws the datagram.
#[test]
fn an_unfulfilled_datagram_whose_destination_has_nothing_left_is_withdrawn() {
    let mut publisher = Publisher::default();
    let mut placed = placed::<_, (In<0>, In<0>)>(&mut publisher);
    let key = DatagramKey::FIRST;
    let ticket = placed.publish_to(
        DatagramIntent::new(key, 9, Urgency::default()),
        AnyActiveLinkPath,
    );
    let mut datagram = OwnedDatagram {
        payload: Bytes::from_static(b"exhausted"),
        parameters: Urgency::default(),
        destination: Nowhere,
        ticket: Some(ticket),
        progress: ProgressState::new(),
        held: true,
    };
    assert!(!datagram.unfulfilled(key, Unfulfilled::Rejected, &mut placed));
    assert!(datagram.ticket.is_none());
    assert_eq!(
        datagram.progress.state(false),
        Some(DatagramState::Withdrawn(
            DatagramWithdrawCause::DestinationExhausted
        ))
    );
    assert_eq!(seen(&mut publisher), [], "the pending intent is forgotten");
}

// ---- too large for now ----

/// Plan once with `planner`, lent `publisher`, writing nothing.
fn plan_once(planner: &mut Planner, core: &mut Core, publisher: &mut Publisher) {
    let driver = sakuya_connection::send_strategy::DriverContent::default();
    let _ = planner.poll_plan(
        core,
        publisher,
        &driver,
        &mut Context::from_waker(Waker::noop()),
    );
}

/// A datagram larger than what every active link path carries waits as too
/// large, as the publisher says of its key ticket; its wait goes on, and
/// once a link path can carry it, it waits as before.
#[test]
fn a_datagram_too_large_for_every_active_link_path_waits_as_too_large() {
    let mut core = Core::new();
    let _ = core.send_keys_available(EncryptionLevel::OneRtt);
    let mut first = active(&mut core, 1);
    let mut second = active(&mut core, 2);
    let mut publisher = Publisher::default();
    let mut queues = sending(65535, DatagramQueueBounds::default());
    let key = lent(&mut queues)
        .send_held::<_, _, _>(
            &mut publisher,
            Bytes::from(vec![0; 1200]),
            &Urgency::default(),
            &AnyActiveLinkPath,
        )
        .expect("within the peer's limit");
    let held = key;
    plan_once(&mut first, &mut core, &mut publisher);
    assert_eq!(
        state(&mut queues, &publisher, held),
        DatagramState::Waiting,
        "the second link path has not planned"
    );
    plan_once(&mut second, &mut core, &mut publisher);
    assert_eq!(
        state(&mut queues, &publisher, held),
        DatagramState::WaitingTooLarge
    );
    assert!(settled(&mut queues, held).is_pending(), "it still waits");
    let _ = second.observe(DatagramLimits {
        pmtu_conclusion: 1400,
        ..limits()
    });
    plan_once(&mut second, &mut core, &mut publisher);
    assert_eq!(state(&mut queues, &publisher, held), DatagramState::Waiting);
    assert_eq!(
        lent(&mut queues).withdraw_held::<_, _, _>(&mut publisher, held),
        WithdrawReport::Withdrawn
    );
}

// ---- the end ----

/// The layer's end withdraws what waits as the layer ended, its intent
/// withdrawn through the publisher, loses what is in flight, and fails the
/// sends; what the held tickets read stays in what the queues leave.
#[test]
fn the_layers_end_withdraws_what_waits_and_leaves_what_the_tickets_read() {
    let mut publisher = Publisher::default();
    let mut queues = sending(1200, DatagramQueueBounds::default());
    let waiting = send(&mut queues, &mut publisher, b"waiting").expect("taken");
    let sent = send(&mut queues, &mut publisher, b"sent").expect("taken");
    let acknowledged = send(&mut queues, &mut publisher, b"acked").expect("taken");
    let released = send(&mut queues, &mut publisher, b"released").expect("taken");
    for key in [sent, acknowledged, released] {
        supply::<NotLast>(&mut queues, &mut publisher, key, 100);
    }
    lent(&mut queues).on_frame_delivered(DatagramSummary { key: acknowledged });
    lent(&mut queues).release_held(released);
    let wakes = Arc::new(CountingWake::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    assert!(
        lent(&mut queues)
            .poll_ticket_settled(waiting, &mut cx)
            .is_pending()
    );
    let _ = seen(&mut publisher);
    lent(&mut queues).layer_ended(&mut publisher, idle());
    assert_eq!(wakes.count(), 1, "the ticket's wait is woken");
    assert_eq!(
        seen(&mut publisher),
        [Seen::Withdrawn(0)],
        "only what waits is withdrawn"
    );
    assert!(matches!(
        send(&mut queues, &mut publisher, b"late"),
        Err(SendDatagramError::LayerEnded { source }) if *source.end() == idle()
    ));
    // more than the peer takes: the end comes first
    assert!(matches!(
        send(&mut queues, &mut publisher, &[0; 1300]),
        Err(SendDatagramError::LayerEnded { .. })
    ));
    assert_eq!(
        lent(&mut queues).limits(),
        Err(LayerEndedError::new(idle()))
    );
    let mut remains = lent(&mut queues).remains();
    assert_eq!(
        remains.ticket_state(waiting),
        Some(DatagramState::Withdrawn(DatagramWithdrawCause::LayerEnded))
    );
    assert_eq!(
        remains.ticket_settlement(sent),
        Some(DatagramSettlement::Lost)
    );
    assert_eq!(
        remains.ticket_settlement(acknowledged),
        Some(DatagramSettlement::Acknowledged)
    );
    assert_eq!(remains.ticket_state(released), None, "not held");
    assert_eq!(remains.take_ticket(sent), Some(WithdrawReport::Consumed));
    assert_eq!(remains.take_ticket(sent), None, "forgotten");
    assert_eq!(
        remains.take_ticket(waiting),
        Some(WithdrawReport::Withdrawn)
    );
}

/// The driver's panic only marks the end: who waits is woken, every send
/// reports the end, every receive does once what was received is read, and
/// the tickets read what waits as withdrawn as the layer ended, what is in
/// flight as lost; nothing is withdrawn, and a holder's withdrawal changes
/// nothing.
#[test]
fn the_drivers_panic_ends_the_waits_and_withdraws_nothing() {
    let mut publisher = Publisher::default();
    let mut queues = sending(1200, DatagramQueueBounds::default());
    let waiting = send(&mut queues, &mut publisher, b"waiting").expect("taken");
    let sent = send(&mut queues, &mut publisher, b"sent").expect("taken");
    supply::<NotLast>(&mut queues, &mut publisher, sent, 100);
    lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(b"unread"));
    let wakes = Arc::new(CountingWake::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    for key in [waiting, sent] {
        assert!(
            lent(&mut queues)
                .poll_ticket_settled(key, &mut cx)
                .is_pending()
        );
    }
    let _ = seen(&mut publisher);
    lent(&mut queues).driver_panicked(idle());
    assert_eq!(wakes.count(), 2, "both waits are woken");
    assert!(matches!(recv(&mut queues), Poll::Ready(Ok(datagram)) if datagram == "unread"));
    assert!(matches!(recv(&mut queues), Poll::Ready(Err(error)) if *error.end() == idle()));
    assert!(matches!(
        send(&mut queues, &mut publisher, b"late"),
        Err(SendDatagramError::LayerEnded { .. })
    ));
    // more than the peer takes: the end comes first
    assert!(matches!(
        send(&mut queues, &mut publisher, &[0; 1300]),
        Err(SendDatagramError::LayerEnded { .. })
    ));
    assert_eq!(
        lent(&mut queues).limits(),
        Err(LayerEndedError::new(idle()))
    );
    assert_eq!(
        settled(&mut queues, waiting),
        Poll::Ready(DatagramSettlement::Withdrawn(
            DatagramWithdrawCause::LayerEnded
        ))
    );
    assert_eq!(state(&mut queues, &publisher, sent), DatagramState::Lost);
    assert_eq!(
        lent(&mut queues).withdraw_held::<_, _, _>(&mut publisher, waiting),
        WithdrawReport::Withdrawn
    );
    assert_eq!(
        seen(&mut publisher),
        [],
        "the strategy's tickets are left alone"
    );
    let mut remains = lent(&mut queues).remains();
    assert_eq!(remains.pop_received(), None, "it was read");
    assert_eq!(remains.ticket_state(sent), Some(DatagramState::Lost));
    assert_eq!(remains.ticket_state(waiting), None, "handed back");
}

#[test]
fn a_panic_during_layer_end_wakes_the_remaining_tickets() {
    use sakuya_connection::send_strategy::MinimumLengths;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    struct PanicOnWithdraw;

    impl IntentPublisher<DatagramIntent<Urgency>, AnyActiveLinkPath> for PanicOnWithdraw {
        type Ticket = Ticket;

        fn publish_to(&mut self, _: DatagramIntent<Urgency>, _: AnyActiveLinkPath) -> Ticket {
            unreachable!("ending the layer does not publish")
        }

        fn resize(&mut self, _: &mut Ticket, _: MinimumLengths) {
            unreachable!("ending the layer does not resize")
        }

        fn withdraw(&mut self, _: Ticket) {
            panic!("the strategy panics while withdrawing");
        }

        fn release_written(&mut self, _: Ticket) {
            unreachable!("ending the layer does not write")
        }

        fn waits_too_large(&self, _: &Ticket) -> bool {
            unreachable!("ending the layer does not inspect ticket size")
        }
    }

    let mut publisher = Publisher::default();
    let mut queues = sending(1200, DatagramQueueBounds::default());
    let first = send(&mut queues, &mut publisher, b"first").expect("taken");
    let waiting = send(&mut queues, &mut publisher, b"waiting").expect("taken");
    let acknowledged = send(&mut queues, &mut publisher, b"acked").expect("taken");
    supply::<NotLast>(&mut queues, &mut publisher, acknowledged, 100);
    lent(&mut queues).on_frame_delivered(DatagramSummary { key: acknowledged });

    let wakes = Arc::new(CountingWake::default());
    let waker = Waker::from(Arc::clone(&wakes));
    assert!(
        lent(&mut queues)
            .poll_ticket_settled(waiting, &mut Context::from_waker(&waker))
            .is_pending()
    );

    let unwound = catch_unwind(AssertUnwindSafe(|| {
        queues.layer_ended_now(&mut PanicOnWithdraw, LayerEnd::ZeroRttRejected);
    }));
    let panic = unwound.expect_err("the strategy's panic unwinds through layer end");
    assert_eq!(
        panic.downcast_ref::<&str>().copied(),
        Some("the strategy panics while withdrawing")
    );
    let withdrawn = DatagramSettlement::Withdrawn(DatagramWithdrawCause::LayerEnded);
    assert_eq!(settled(&mut queues, first), Poll::Ready(withdrawn));
    assert_eq!(wakes.count(), 0, "the second ticket was not reached");

    lent(&mut queues).driver_panicked(idle());

    assert_eq!(wakes.count(), 1, "panic cleanup wakes the remaining ticket");
    assert!(matches!(
        recv(&mut queues),
        Poll::Ready(Err(error)) if *error.end() == LayerEnd::ZeroRttRejected
    ));
    assert_eq!(settled(&mut queues, waiting), Poll::Ready(withdrawn));
    let remains = lent(&mut queues).remains();
    assert_eq!(remains.ticket_settlement(waiting), Some(withdrawn));
    assert_eq!(
        remains.ticket_settlement(acknowledged),
        Some(DatagramSettlement::Acknowledged)
    );
}

/// A task that panics when it is woken.
struct PanickingWake;

impl std::task::Wake for PanickingWake {
    fn wake(self: Arc<Self>) {
        panic!("the waker panics");
    }
}

/// What the ticket reads outside the queues is told before who waits for it
/// is woken, so that a waker that panics leaves the two in agreement.
#[test]
fn a_waker_that_panics_finds_the_settlement_told_outside_the_queues() {
    let mut publisher = Publisher::default();
    let mut queues = sending(1200, DatagramQueueBounds::default());
    let sent = send(&mut queues, &mut publisher, b"sent").expect("taken");
    supply::<NotLast>(&mut queues, &mut publisher, sent, 100);
    let waker = Waker::from(Arc::new(PanickingWake));
    assert!(
        lent(&mut queues)
            .poll_ticket_settled(sent, &mut Context::from_waker(&waker))
            .is_pending()
    );

    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        lent(&mut queues).on_frame_delivered(DatagramSummary { key: sent });
    }));

    assert!(unwound.is_err());
    lent(&mut queues).driver_panicked(idle());
    assert_eq!(
        lent(&mut queues).remains().ticket_settlement(sent),
        Some(DatagramSettlement::Acknowledged)
    );
}

/// The queues are `Send` where what they hold is.
#[test]
fn the_queues_are_send() {
    fn send<X: Send>() {}
    send::<Queues>();
}

mod budget;
mod destination;
mod ends;
#[path = "../../tests/handshake/hooked.rs"]
mod hooked;
mod released;
mod unwind;
