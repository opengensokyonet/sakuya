//! Accepting the streams the peer opens: in the order they open, before
//! their own frames if a higher one opened them, by the tasks in the order
//! they wait, and leaving nothing behind when a wait is dropped.

use sakuya_wire_v1::frame::{reset_stream::ResetStreamFrame, stop_sending::StopSendingFrame};

use super::*;

/// The peer's data of `stream`, `len` bytes from `offset`.
fn data(set: &mut Set, publish: &mut Publish, stream: u32, offset: u32, len: usize) {
    lent(set)
        .on_stream_frame(
            publish,
            EncryptionLevel::OneRtt,
            stream_frame(stream, offset, len),
        )
        .expect("within the limits");
}

/// The peer resets `stream` with `final_size` bytes sent.
fn reset(set: &mut Set, publish: &mut Publish, stream: u32, final_size: u32) {
    let frame = ResetStreamFrame::new(
        VarIntField::shortest(id(stream)),
        VarIntField::shortest(ApplicationErrorCode::new(v(2))),
        VarIntField::shortest(v(final_size)),
    );
    lent(set).on_reset_stream(publish, frame).expect("taken");
}

/// Accept bidirectional streams until none is there.
fn accept_all(layer: &Layer) -> Vec<StreamId> {
    let mut accepted = Vec::new();
    while let Poll::Ready(stream) = poll_once(pin!(layer.accept_bi()), Waker::noop()) {
        let (writer, reader) = stream.expect("the layer lives");
        assert_eq!(writer.share.part.lock().sender.stream_id(), {
            reader.stream_id
        });
        accepted.push(reader.stream_id);
    }
    accepted
}

#[test]
fn streams_a_higher_one_opened_are_accepted_first() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    data(&mut set, &mut publish, 9, 0, 5);
    assert_eq!(accept_all(&layer), [id(1), id(5), id(9)]);
}

#[test]
fn a_reset_or_a_stop_opens_the_streams_to_accept_too() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    reset(&mut set, &mut publish, 5, 0);
    assert_eq!(accept_all(&layer), [id(1), id(5)]);
    let stop = StopSendingFrame::new(
        VarIntField::shortest(id(9)),
        VarIntField::shortest(ApplicationErrorCode::new(v(2))),
    );
    lent(&mut set)
        .on_stop_sending(&mut publish, stop)
        .expect("taken");
    assert_eq!(accept_all(&layer), [id(9)]);
}

/// The first frame of a stream accepted before it arrives reaches the
/// reader that has it, and the stream is not accepted once more.
#[test]
fn a_stream_accepted_before_its_first_frame_is_accepted_once() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    data(&mut set, &mut publish, 5, 0, 5);
    let (_writer, mut first) = now(layer.accept_bi()).expect("stream 1");
    assert_eq!(first.stream_id, id(1));
    let (_writer, second) = now(layer.accept_bi()).expect("stream 5");
    assert_eq!(second.stream_id, id(5));
    let (wakes, waker) = counting();
    let mut accept = pin!(layer.accept_bi());
    assert!(poll_once(accept.as_mut(), &waker).is_pending());

    data(&mut set, &mut publish, 1, 0, 3);
    assert_eq!(wakes.count(), 0, "no stream opened");
    assert!(poll_once(accept.as_mut(), &waker).is_pending());
    let maximum = NonZeroUsize::new(16).expect("not zero");
    let chunk = now(first.read_chunk_unpin(maximum))
        .expect("read")
        .expect("data")
        .chunk;
    assert_eq!(*chunk, [7; 3]);
}

#[test]
fn a_frame_wakes_as_many_as_it_opens_streams_for_in_the_order_they_wait() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let mut waits: Vec<_> = (0..4)
        .map(|_| {
            let (wakes, waker) = counting();
            let mut accept = Box::pin(layer.accept_bi());
            assert!(poll_once(accept.as_mut(), &waker).is_pending());
            (wakes, waker, accept)
        })
        .collect();
    let mut seen = |frame: u32, offset: u32| {
        data(&mut set, &mut publish, frame, offset, 1);
        waits
            .iter()
            .map(|(wakes, ..)| wakes.count())
            .collect::<Vec<_>>()
    };
    assert_eq!(seen(5, 0), [1, 1, 0, 0], "streams 1 and 5 opened");
    assert_eq!(seen(1, 0), [1, 1, 0, 0], "stream 1 was open");
    assert_eq!(seen(5, 1), [1, 1, 0, 0], "stream 5 was open");
    assert_eq!(seen(9, 0), [1, 1, 1, 0], "stream 9 opened");
    for (wait, stream) in waits.iter_mut().zip([1, 5, 9]) {
        let Poll::Ready(Ok((_, reader))) = poll_once(wait.2.as_mut(), &wait.1) else {
            panic!("stream {stream} is there");
        };
        assert_eq!(reader.stream_id, id(stream));
    }
    let last = &mut waits[3];
    assert!(poll_once(last.2.as_mut(), &last.1).is_pending());
}

#[test]
fn a_woken_wait_that_is_dropped_wakes_the_next() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (first_wakes, first_waker) = counting();
    let (second_wakes, second_waker) = counting();
    let (third_wakes, third_waker) = counting();
    let mut first = Box::pin(layer.accept_bi());
    let mut second = Box::pin(layer.accept_bi());
    let mut third = pin!(layer.accept_bi());
    assert!(poll_once(first.as_mut(), &first_waker).is_pending());
    assert!(poll_once(second.as_mut(), &second_waker).is_pending());
    assert!(poll_once(third.as_mut(), &third_waker).is_pending());
    data(&mut set, &mut publish, 1, 0, 1);
    let counts = || {
        [
            first_wakes.count(),
            second_wakes.count(),
            third_wakes.count(),
        ]
    };
    assert_eq!(counts(), [1, 0, 0]);
    drop(first);
    assert_eq!(counts(), [1, 1, 0]);
    let Poll::Ready(Ok((_, reader))) = poll_once(second.as_mut(), &second_waker) else {
        panic!("stream 1 is there");
    };
    assert_eq!(reader.stream_id, id(1));
    // it got its stream: there is nothing to wake the third for
    drop(second);
    assert_eq!(counts(), [1, 1, 0]);
}

/// A wait dropped after another task took the stream it was woken for wakes
/// nobody, and one dropped before it was woken leaves no waker.
#[test]
fn a_dropped_wait_leaves_no_waker_and_no_needless_wake() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (first_wakes, first_waker) = counting();
    let (second_wakes, second_waker) = counting();
    let mut first = Box::pin(layer.accept_uni());
    let mut second = Box::pin(layer.accept_uni());
    assert!(poll_once(first.as_mut(), &first_waker).is_pending());
    assert!(poll_once(second.as_mut(), &second_waker).is_pending());
    data(&mut set, &mut publish, 3, 0, 1);
    assert_eq!(first_wakes.count(), 1);
    assert_eq!(now(layer.accept_uni()).expect("stream 3").stream_id, id(3));
    drop(first);
    assert_eq!(second_wakes.count(), 0);
    assert_eq!(Arc::strong_count(&second_wakes), 3, "the queue holds one");
    drop(second);
    assert_eq!(Arc::strong_count(&second_wakes), 2);
    assert_eq!(Arc::strong_count(&first_wakes), 2);
}

/// Accepting a stream no frame named does not free it: the peer may open
/// another only once this one is done, which takes both the application,
/// done with it, and the peer, which ends it.
#[test]
fn a_stream_accepted_without_a_frame_is_reclaimed_once_both_are_done_with_it() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let uni = Directionality::Unidirectional;
    data(&mut set, &mut publish, 7, 0, 1);
    let ledger = || lock(&layer.shared.set).ledger.clone();

    let reader = now(layer.accept_uni()).expect("stream 3");
    assert_eq!(reader.stream_id, id(3));
    assert_eq!(ledger().peer_limit(uni), count(3));
    assert_eq!(ledger().max_streams(uni), None);

    drop(reader);
    assert!(!ledger().is_reclaimed(id(3)), "the peer has not ended it");
    assert_eq!(ledger().max_streams(uni), None);

    reset(&mut set, &mut publish, 3, 0);
    assert!(ledger().is_reclaimed(id(3)));
    assert_eq!(ledger().max_streams(uni), Some(count(4)));
}

/// A stream the peer ended before anybody accepted it stays to be accepted,
/// and is not reclaimed before its reader is done with it.
#[test]
fn a_stream_ended_before_it_is_accepted_is_kept() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let uni = Directionality::Unidirectional;
    reset(&mut set, &mut publish, 3, 0);
    let ledger = || lock(&layer.shared.set).ledger.clone();
    assert!(!ledger().is_reclaimed(id(3)));
    assert_eq!(ledger().max_streams(uni), None);

    drop(now(layer.accept_uni()).expect("stream 3"));
    assert!(ledger().is_reclaimed(id(3)));
    assert_eq!(ledger().max_streams(uni), Some(count(4)));
}
