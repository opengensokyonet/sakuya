//! A datagram sent for no ticket is the same to the queues as one whose
//! ticket was released at once.

use super::{destination::Publications, *};
use crate::send::tests::Preferred;

/// How a datagram is sent whose outcome no one asks for.
#[derive(Clone, Copy, Debug)]
enum Way {
    /// Held by its key, then given back.
    HeldThenReleased,
    /// In one operation.
    AtOnce,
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

type Step = (Result<(), SendDatagramError<()>>, Kept, Vec<Seen>);

/// Send datagrams of `lengths` through `queues` in the way `way`: what came
/// of each, what the queues kept then, and what the publisher took.
fn send_all(way: Way, queues: &mut Queues, lengths: &[usize]) -> Vec<Step> {
    let mut publisher = Publisher::default();
    lengths
        .iter()
        .map(|&length| {
            let payload = Bytes::from(vec![0; length]);
            let (urgency, destination) = (Urgency::default(), AnyActiveLinkPath);
            let sent = match way {
                Way::HeldThenReleased => lent(queues)
                    .send_held::<_, _, _>(&mut publisher, payload, &urgency, &destination)
                    .map(|key| lent(queues).release_held(key)),
                Way::AtOnce => lent(queues).send_and_release::<_, _, _>(
                    &mut publisher,
                    payload,
                    &urgency,
                    &destination,
                ),
            };
            (sent, kept(queues), seen(&mut publisher))
        })
        .collect()
}

/// Both ways take the same room, in datagrams and in bytes, drop the same
/// oldest ones for it, and are refused alike.
#[test]
fn it_takes_the_same_room_and_fails_alike() {
    type Made = fn() -> Queues;
    let cases: [(Made, &[usize]); 8] = [
        (|| sending(0, DatagramQueueBounds::default()), &[1]),
        (|| sending(100, DatagramQueueBounds::default()), &[98, 97]),
        (
            || sending(1200, bounds(2, 100, DatagramOverflow::RejectNew)),
            &[3, 0, 1],
        ),
        (
            || sending(1200, bounds(8, 10, DatagramOverflow::RejectNew)),
            &[6, 5, 4, 11],
        ),
        (
            || sending(1200, bounds(2, 100, DatagramOverflow::DropOldest)),
            &[3, 4, 5, 6],
        ),
        (
            || sending(1200, bounds(8, 10, DatagramOverflow::DropOldest)),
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
            send_all(Way::AtOnce, &mut made(), lengths),
            send_all(Way::HeldThenReleased, &mut made(), lengths),
            "case {index}"
        );
    }

    let mut queues = sending(1200, bounds(2, 10, DatagramOverflow::RejectNew));
    let sent = send_all(Way::AtOnce, &mut queues, &[6, 5, 4, 0]);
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
    assert_eq!((queues.waiting, queues.waiting_bytes), (2, 10));
}

/// Its destination falls back when its intent is not fulfilled, as one
/// whose ticket was released does; with nothing left, the queues forget it.
#[test]
fn its_destination_falls_back_alike() {
    for way in [Way::HeldThenReleased, Way::AtOnce] {
        let mut queues = OwnedDatagramQueues::<(), (), TestSide, NoEvents, Preferred>::made(
            DatagramQueuesFacts {
                peer: MaxDatagramFrameSize::new(VarInt::from_u32(1200)),
            },
            OwnedDatagramQueuesConfig::default(),
            DatagramEventSink::new::<In<0>>(NoEvents),
        );
        let mut publications = Publications::default();
        let ticket = matches!(way, Way::HeldThenReleased);
        let key = queues
            .send_through(
                &mut publications,
                Bytes::from_static(b"data"),
                Urgency::default(),
                Preferred::PreferPrimary,
                ticket,
                &mut SettledWakes::default(),
            )
            .expect("taken");
        if ticket {
            queues.release_held_now(key);
        }
        assert_eq!(kept(&queues).datagrams, [(key, 4, false, false)], "{way:?}");
        queues.on_intent_unfulfilled_through(&mut publications, key, Unfulfilled::Rejected);
        assert_eq!(
            publications.0,
            [(key, Preferred::Primary), (key, Preferred::Backup)],
            "{way:?}"
        );
        assert_eq!((queues.waiting, queues.waiting_bytes), (1, 4), "{way:?}");
        queues.on_intent_unfulfilled_through(&mut publications, key, Unfulfilled::Ended);
        assert_eq!(publications.0.len(), 2, "{way:?}");
        assert_eq!(
            kept(&queues),
            Kept {
                datagrams: Vec::new(),
                waiting: 0,
                waiting_bytes: 0
            },
            "{way:?}"
        );
    }
}

/// It is written as any other, and forgotten once its packet is
/// acknowledged.
#[test]
fn it_is_sent_and_then_forgotten() {
    let mut queues = sending(1200, DatagramQueueBounds::default());
    let mut publisher = Publisher::default();
    lent(&mut queues)
        .send_and_release::<_, _, _>(
            &mut publisher,
            Bytes::from_static(b"data"),
            &Urgency::default(),
            &AnyActiveLinkPath,
        )
        .expect("taken");
    let key = *queues.datagrams.first_key_value().expect("waits").0;
    let (mut written, _) = supply::<NotLast>(&mut queues, &mut publisher, key, 1200);
    assert_eq!(written.bytes, [0x31, 0x04, b'd', b'a', b't', b'a']);
    assert_eq!((queues.waiting, queues.waiting_bytes), (0, 0));
    lent(&mut queues).on_frame_delivered(datagram_summary(written.summaries.remove(0)));
    assert!(queues.datagrams.is_empty());
}
