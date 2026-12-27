//! A datagram whose ticket is let go at once is the same to the queues as one
//! whose ticket is held, but for what they keep for the holder.

use super::{destination::Publications, *};
use crate::send::tests::Preferred;

/// What becomes of the ticket of a datagram sent.
#[derive(Clone, Copy, Debug)]
enum Holder {
    /// It goes on holding the datagram by its key.
    Keeps,
    /// It gives the datagram back at once.
    GivesBack,
}

/// What the queues keep: each datagram with its length, whether a ticket
/// holds it and whether its ticket is among what the layer leaves, and the
/// counts of those that wait.
#[derive(Debug, PartialEq)]
struct Kept {
    datagrams: Vec<(DatagramKey, usize, bool, bool)>,
    waiting: usize,
    waiting_bytes: usize,
}

fn kept<K, D>(queues: &OwnedDatagramQueues<(), K, TestSide, NoEvents, D>) -> Kept {
    Kept {
        datagrams: queues
            .datagrams
            .iter()
            .map(|(&key, datagram)| {
                let left = queues.left.ticket(key).is_some();
                (key, datagram.payload.len(), datagram.held, left)
            })
            .collect(),
        waiting: queues.waiting,
        waiting_bytes: queues.waiting_bytes,
    }
}

/// What came of a send, the datagrams that wait then, their counts, and what
/// the publisher took.
type Step = (
    Result<(), SendDatagramError<()>>,
    Vec<(DatagramKey, usize)>,
    (usize, usize),
    Vec<Seen>,
);

/// Send datagrams of `lengths` through `queues`, each ticket as `holder`
/// says: what came of each.
fn send_all(holder: Holder, queues: &mut Queues, lengths: &[usize]) -> Vec<Step> {
    let mut publisher = Publisher::default();
    lengths
        .iter()
        .map(|&length| {
            let payload = Bytes::from(vec![0; length]);
            let (urgency, destination) = (Urgency::default(), AnyActiveLinkPath);
            let sent = lent(queues)
                .send_held::<_, _, _>(&mut publisher, payload, &urgency, &destination)
                .map(|key| {
                    if matches!(holder, Holder::GivesBack) {
                        lent(queues).release_held(key);
                    }
                });
            if matches!(holder, Holder::GivesBack) {
                let kept = kept(queues).datagrams;
                assert!(kept.iter().all(|&(_, _, held, left)| !held && !left));
            }
            let waiting = queues
                .datagrams
                .iter()
                .filter(|(_, datagram)| datagram.progress.is_waiting())
                .map(|(&key, datagram)| (key, datagram.payload.len()))
                .collect();
            let counts = (queues.waiting, queues.waiting_bytes);
            (sent, waiting, counts, seen(&mut publisher))
        })
        .collect()
}

/// Holding the ticket or not, the datagrams take the same room in bytes, the same oldest ones are dropped for it, and they are refused
/// alike.
#[test]
fn a_released_datagram_takes_the_same_room_and_fails_alike() {
    type Made = fn() -> Queues;
    let cases: [(Made, &[usize]); 8] = [
        (|| sending(0, DatagramQueueBounds::default()), &[1]),
        (|| sending(100, DatagramQueueBounds::default()), &[98, 97]),
        (
            || {
                sending(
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
                sending(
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
                sending(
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
                sending(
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
                let mut queues = sending(1200, DatagramQueueBounds::default());
                lent(&mut queues).layer_ended(&mut Publisher::default(), idle());
                queues
            },
            &[1],
        ),
        (
            || {
                let mut queues = sending(1200, DatagramQueueBounds::default());
                lent(&mut queues).driver_panicked(idle());
                queues
            },
            &[1],
        ),
    ];
    for (index, (made, lengths)) in cases.into_iter().enumerate() {
        assert_eq!(
            send_all(Holder::GivesBack, &mut made(), lengths),
            send_all(Holder::Keeps, &mut made(), lengths),
            "case {index}"
        );
    }

    let mut queues = sending(
        1200,
        bounds(
            2 * crate::SEND_DATAGRAM_OVERHEAD + 10,
            DatagramOverflow::RejectNew,
        ),
    );
    let sent = send_all(Holder::GivesBack, &mut queues, &[6, 5, 4, 0]);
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
    assert_eq!(
        (queues.waiting, queues.waiting_bytes),
        (2, 2 * crate::SEND_DATAGRAM_OVERHEAD + 10)
    );
}

/// Its destination falls back when its intent is not fulfilled; with nothing
/// left, the queues forget it.
#[test]
fn a_released_datagrams_destination_falls_back() {
    let mut queues = OwnedDatagramQueues::<(), (), TestSide, NoEvents, Preferred>::made(
        DatagramQueuesFacts {
            peer: MaxDatagramFrameSize::new(VarInt::from_u32(1200)),
        },
        OwnedDatagramQueuesConfig::default(),
        DatagramEventSink::new::<In<0>>(NoEvents),
    );
    let mut publications = Publications::default();
    let key = queues
        .send_through(
            &mut publications,
            Bytes::from_static(b"data"),
            Urgency::default(),
            Preferred::PreferPrimary,
            &mut SettledWakes::default(),
        )
        .expect("taken");
    queues.release_held_now(key);
    assert_eq!(kept(&queues).datagrams, [(key, 4, false, false)]);
    queues.on_intent_unfulfilled_through(&mut publications, key, Unfulfilled::Rejected);
    assert_eq!(
        publications.0,
        [(key, Preferred::Primary), (key, Preferred::Backup)]
    );
    assert_eq!(
        (queues.waiting, queues.waiting_bytes),
        (1, crate::SEND_DATAGRAM_OVERHEAD + 4)
    );
    queues.on_intent_unfulfilled_through(&mut publications, key, Unfulfilled::Ended);
    assert_eq!(publications.0.len(), 2);
    assert_eq!(
        kept(&queues),
        Kept {
            datagrams: Vec::new(),
            waiting: 0,
            waiting_bytes: 0
        }
    );
}

/// It is written as any other, and forgotten then.
#[test]
fn a_released_datagram_is_written_and_then_forgotten() {
    let mut queues = sending(1200, DatagramQueueBounds::default());
    let mut publisher = Publisher::default();
    let key = lent(&mut queues)
        .send_held::<_, _, _>(
            &mut publisher,
            Bytes::from_static(b"data"),
            &Urgency::default(),
            &AnyActiveLinkPath,
        )
        .expect("taken");
    lent(&mut queues).release_held(key);
    let (written, _) = supply::<NotLast>(&mut queues, &mut publisher, key, 1200);
    assert_eq!(written.bytes, [0x31, 0x04, b'd', b'a', b't', b'a']);
    assert_eq!((queues.waiting, queues.waiting_bytes), (0, 0));
    assert!(queues.datagrams.is_empty());
}
