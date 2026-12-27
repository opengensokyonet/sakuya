//! A datagram whose ticket is dropped at once is the same to the queues whether
//! the ticket held it itself or named it by its key.

use nitori_io::calls::SendError;

use super::*;
use crate::send::tests::Preferred;

/// How a datagram is sent whose ticket is dropped at once.
#[derive(Clone, Copy, Debug)]
enum Way {
    /// With a ticket that holds it, which is dropped.
    TicketDropped,
    /// Named by its key, then given back.
    HeldThenReleased,
}

/// What the strategy was told.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Told {
    Published(DatagramKey, Preferred),
    Withdrawn(DatagramKey),
    Released(DatagramKey),
}

#[derive(Clone, Default)]
struct Strategy(Arc<Mutex<Vec<Told>>>);

impl HoldWakes for Strategy {
    type Hold = ();

    fn hold_wakes(&self) {}
}

impl SendIntentHandle<DatagramIntent<Urgency>, Preferred> for Strategy {
    type Outcome = StrategyTicket;

    fn publish_to(
        &self,
        intent: DatagramIntent<Urgency>,
        destination: Preferred,
    ) -> StrategyTicket {
        lock(&self.0).push(Told::Published(intent.key(), destination));
        StrategyTicket(intent.key(), self.clone())
    }
}

struct StrategyTicket(DatagramKey, Strategy);

impl IntentTicketWithdraw for StrategyTicket {
    type Report = ();

    fn withdraw(self) {
        lock(&self.1.0).push(Told::Withdrawn(self.0));
    }
}

impl IntentTicketRelease for StrategyTicket {
    fn release(self) {
        lock(&self.1.0).push(Told::Released(self.0));
    }
}

type Shared = QueuesShare<(), StrategyTicket, TestSide, Strategy, NoEvents, Preferred>;

fn shared(peer: u32, send: DatagramQueueBounds) -> Shared {
    let config = LockedDatagramQueuesConfig {
        send,
        ..LockedDatagramQueuesConfig::default()
    };
    QueuesShare::new(
        DatagramQueuesFacts {
            peer: MaxDatagramFrameSize::new(VarInt::from_u32(peer)),
        },
        config,
        DatagramEventSink::new::<In<0>>(NoEvents),
        Strategy::default(),
    )
}

/// What the queues keep: each datagram that waits with its length, how many
/// others hold it and whether its ticket is among what the layer leaves,
/// their bytes, and the counts of the held tickets and of those in flight.
#[derive(Debug, PartialEq)]
struct Kept {
    waiting: Vec<(DatagramKey, usize, usize, bool)>,
    waiting_bytes: usize,
    tickets: usize,
    in_flight: usize,
}

fn kept(queues: &Shared) -> Kept {
    let state = lock(&queues.state);
    Kept {
        waiting: state
            .waiting
            .iter()
            .map(|(&key, cell)| {
                let others = Arc::strong_count(cell) - 1;
                (key, cell.len(), others, queues.left.ticket(key).is_some())
            })
            .collect(),
        waiting_bytes: state.waiting_bytes,
        tickets: state.tickets.len(),
        in_flight: state.in_flight.len(),
    }
}

fn send(way: Way, queues: &Shared, length: usize) -> Result<(), SendDatagramError<()>> {
    let payload = Bytes::from(vec![0; length]);
    let (urgency, destination) = (Urgency::default(), Preferred::PreferPrimary);
    match way {
        Way::TicketDropped => queues.send(payload, urgency, destination).map(drop),
        Way::HeldThenReleased => queues.send_held(payload, urgency, destination).map(|key| {
            queues.held_ticket(key, true).expect("held");
        }),
    }
}

type Step = (Result<(), SendDatagramError<()>>, Kept, Vec<Told>);

/// Send datagrams of `lengths` through `queues` in the way `way`: what came
/// of each, what the queues kept then, and what the strategy was told.
fn send_all(way: Way, queues: &Shared, lengths: &[usize]) -> Vec<Step> {
    lengths
        .iter()
        .map(|&length| {
            let sent = send(way, queues, length);
            let told = core::mem::take(&mut *lock(&queues.intake.0));
            (sent, kept(queues), told)
        })
        .collect()
}

/// Both ways take the same room in bytes, drop the same
/// oldest ones for it, and are refused alike.
#[test]
fn it_takes_the_same_room_and_fails_alike() {
    type Made = fn() -> Shared;
    let cases: [(Made, &[usize]); 8] = [
        (|| shared(0, DatagramQueueBounds::default()), &[1]),
        (|| shared(100, DatagramQueueBounds::default()), &[98, 97]),
        (
            || {
                shared(
                    1200,
                    bounds(
                        2 * crate::SEND_DATAGRAM_OVERHEAD + 16,
                        DatagramOverflow::RejectNew,
                    ),
                )
            },
            &[3, 0, 1],
        ),
        (
            || {
                shared(
                    1200,
                    bounds(
                        2 * crate::SEND_DATAGRAM_OVERHEAD + 10,
                        DatagramOverflow::RejectNew,
                    ),
                )
            },
            &[6, 5, 4, 11],
        ),
        (
            || {
                shared(
                    1200,
                    bounds(
                        2 * crate::SEND_DATAGRAM_OVERHEAD + 16,
                        DatagramOverflow::DropOldest,
                    ),
                )
            },
            &[3, 4, 5, 6],
        ),
        (
            || {
                shared(
                    1200,
                    bounds(
                        2 * crate::SEND_DATAGRAM_OVERHEAD + 10,
                        DatagramOverflow::DropOldest,
                    ),
                )
            },
            &[6, 4, 5, 11],
        ),
        (
            || {
                let queues = shared(1200, DatagramQueueBounds::default());
                queues.end(idle());
                queues
            },
            &[1],
        ),
        (
            || {
                let queues = shared(1200, DatagramQueueBounds::default());
                queues.driver_panicked(idle());
                queues
            },
            &[1],
        ),
    ];
    for (index, (made, lengths)) in cases.into_iter().enumerate() {
        assert_eq!(
            send_all(Way::TicketDropped, &made(), lengths),
            send_all(Way::HeldThenReleased, &made(), lengths),
            "case {index}"
        );
    }

    let queues = shared(
        1200,
        bounds(
            2 * crate::SEND_DATAGRAM_OVERHEAD + 10,
            DatagramOverflow::RejectNew,
        ),
    );
    let sent = send_all(Way::TicketDropped, &queues, &[6, 5, 4, 0]);
    let results: Vec<_> = sent.into_iter().map(|(result, ..)| result).collect();
    assert_eq!(
        results,
        [
            Ok(()),
            Err(SendDatagramError::QueueFull),
            Ok(()),
            Err(SendDatagramError::QueueFull),
        ]
    );
    let kept = kept(&queues);
    assert_eq!(
        (kept.waiting.len(), kept.waiting_bytes),
        (2, 2 * crate::SEND_DATAGRAM_OVERHEAD + 10)
    );
    assert_eq!(kept.tickets, 0);
}

/// Once it is written, the strategy's ticket is released, not withdrawn, in
/// both ways it is sent, and so is the one of a datagram whose ticket is held.
#[test]
fn writing_it_releases_the_strategys_ticket() {
    let write = |queues: &Shared| {
        let out = Rc::new(RefCell::new(Written::default()));
        let packet =
            OpenPacket::<_, ClassOfSource, NotLast>::new(SummaryWriter::new(1500, &out), &())
                .into_source_class::<InFlightClass>(&());
        let _ = queues.supply::<_, _, (In<0>, In<0>)>(DatagramKey::FIRST, packet);
    };
    let told = [
        Told::Published(DatagramKey::FIRST, Preferred::Primary),
        Told::Released(DatagramKey::FIRST),
    ];
    for way in [Way::TicketDropped, Way::HeldThenReleased] {
        let queues = shared(1200, DatagramQueueBounds::default());
        send(way, &queues, 4).expect("taken");
        write(&queues);
        assert_eq!(*lock(&queues.intake.0), told, "{way:?}");
    }

    let queues = shared(1200, DatagramQueueBounds::default());
    let payload = Bytes::from_static(b"held");
    let _key = queues
        .send_held(payload, Urgency::default(), Preferred::PreferPrimary)
        .expect("taken");
    write(&queues);
    assert_eq!(*lock(&queues.intake.0), told);
}

/// Its destination falls back when its intent is not fulfilled; with nothing
/// left, the queues forget it.
#[test]
fn its_destination_falls_back_alike() {
    for way in [Way::TicketDropped, Way::HeldThenReleased] {
        let queues = shared(1200, DatagramQueueBounds::default());
        send(way, &queues, 4).expect("taken");
        let key = DatagramKey::FIRST;
        queues.unfulfilled(key, Unfulfilled::Rejected);
        assert_eq!(kept(&queues).waiting, [(key, 4, 0, false)], "{way:?}");
        queues.unfulfilled(key, Unfulfilled::Ended);
        let told = core::mem::take(&mut *lock(&queues.intake.0));
        let published: Vec<_> = told
            .into_iter()
            .filter(|told| matches!(told, Told::Published(..)))
            .collect();
        assert_eq!(
            published,
            [
                Told::Published(key, Preferred::Primary),
                Told::Published(key, Preferred::Backup)
            ],
            "{way:?}"
        );
        assert_eq!(
            kept(&queues),
            Kept {
                waiting: Vec::new(),
                waiting_bytes: 0,
                tickets: 0,
                in_flight: 0
            },
            "{way:?}"
        );
    }
}

/// A writer sends one so too: it is written as any other, and
/// forgotten once its packet is acknowledged. A writer whose layer had
/// ended when it was taken fails with the end.
#[test]
fn a_writer_sends_it_and_it_is_then_forgotten() {
    let (mut queues, mut core, _handle, mut writer) = sending(1200, DatagramQueueBounds::default());
    writer
        .sync_send_unpin(Bytes::from_static(b"data"), ())
        .expect("taken");
    let mut planner = planner(&mut core);
    let mut written = supply_next(&mut queues, &mut planner, &mut core, || {}).expect("planned");
    assert_eq!(written.bytes, [0x31, 0x04, b'd', b'a', b't', b'a']);
    lent(&mut queues).on_frame_delivered(datagram_summary(written.summaries.remove(0)));
    let state = lock(&queues.shared.state);
    assert!(state.waiting.is_empty() && state.in_flight.is_empty() && state.tickets.is_empty());
    drop(state);

    let mut late: WriterOf<NoEvents> = DatagramWriter::new(LockedDatagramSendShare::ended(idle()));
    assert!(matches!(
        late.sync_send_unpin(Bytes::from_static(b"late"), ()),
        Err(SendError::Receiver {
            source: SendDatagramError::LayerEnded { source }
        }) if *source.end() == idle()
    ));
}
