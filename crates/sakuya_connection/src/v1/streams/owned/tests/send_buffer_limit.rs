//! The send buffer limit of the owned set as the congestion window changes.

use super::*;

/// Twice the window, from 100 to 1 000 bytes.
fn scaled() -> SendBufferLimit {
    SendBufferLimit::CongestionScaled(
        CongestionScaledSendBufferLimit::new(
            NonZeroUsize::new(2).unwrap(),
            NonZeroUsize::new(100).unwrap(),
            NonZeroUsize::new(1_000).unwrap(),
        )
        .unwrap(),
    )
}

/// A set with `limit` whose first stream filled 100 bytes of the budget,
/// and whose second stream's writer waits on it.
fn filled(limit: SendBufferLimit) -> (TestSet, Watched, StreamId, Arc<Wakes>) {
    let mut set = client_set_with_budget(10_000, 10_000, limit);
    let mut watched = Watched::new();
    let stream_a = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream A");
    let stream_b = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream B");
    assert_eq!(
        write(&mut set, &mut watched, stream_a, 100, Waker::noop()),
        Poll::Ready(100)
    );
    let (wakes_b, waker_b) = counting();
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 50, &waker_b),
        Poll::Pending
    );
    (set, watched, stream_b, wakes_b)
}

#[test]
fn a_larger_congestion_window_raises_the_limit_and_wakes_the_writer_held_back() {
    let (mut set, mut watched, stream_b, wakes_b) = filled(scaled());
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), 0);
    assert_eq!(set.send_buffer_budget.limit(), NonZeroUsize::new(100));

    lent(&mut set).update_congestion_window(300);
    assert_eq!(set.send_buffer_budget.limit(), NonZeroUsize::new(600));
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 50, Waker::noop()),
        Poll::Ready(50)
    );
}

/// A peer that grants credit byte by byte has the writer add a piece of one
/// byte each time: the limit counts what the pieces take, not their bytes.
#[test]
fn writes_of_one_byte_fill_the_limit_by_what_they_take() {
    let mut set = client_set_with_budget(10_000, 10_000, fixed(1_000));
    let mut watched = Watched::new();
    let stream = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("a stream");
    let mut writes = 0;
    while write(&mut set, &mut watched, stream, 1, Waker::noop()).is_ready() {
        writes += 1;
    }
    let taken = 1 + SharedSendBufferBudget::PIECE_OVERHEAD;
    assert_eq!(writes, 1_000 / taken);
    assert_eq!(set.send_buffer_budget.used(), writes * taken);
}

#[test]
fn fixed_and_unbounded_limits_ignore_the_congestion_window() {
    let (mut set, mut watched, stream_b, wakes_b) = filled(fixed(100));
    lent(&mut set).update_congestion_window(10_000);
    assert_eq!(set.send_buffer_budget.limit(), NonZeroUsize::new(100));
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), 0);
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 50, Waker::noop()),
        Poll::Pending
    );

    let mut set = client_set_with_budget(10_000, 10_000, SendBufferLimit::Unbounded);
    lent(&mut set).update_congestion_window(10_000);
    assert_eq!(set.send_buffer_budget.limit(), None);
}

/// No DATA_BLOCKED or STREAM_DATA_BLOCKED in `seen`: waiting on the local
/// send buffer says nothing of the peer's flow control.
fn assert_no_blocked(seen: &[Seen]) {
    assert!(
        !seen.iter().any(|s| matches!(
            s,
            Seen::Published(
                StreamIntent::DataBlocked { .. } | StreamIntent::StreamDataBlocked { .. }
            )
        )),
        "waiting on the local send buffer must not emit DATA_BLOCKED or STREAM_DATA_BLOCKED: {seen:?}"
    );
}

#[test]
fn a_smaller_congestion_window_holds_writers_until_acks_bring_use_below_the_limit() {
    let mut set = client_set_with_budget(10_000, 10_000, scaled());
    let mut watched = Watched::new();
    let stream_a = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream A");
    let stream_b = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream B");

    // A window of 300 allows 600 bytes; stream A buffers 500 of them.
    lent(&mut set).update_congestion_window(300);
    assert_eq!(set.send_buffer_budget.limit(), NonZeroUsize::new(600));
    assert_eq!(
        write(&mut set, &mut watched, stream_a, 500, Waker::noop()),
        Poll::Ready(500)
    );
    assert_eq!(
        set.send_buffer_budget.used(),
        500 + SharedSendBufferBudget::PIECE_OVERHEAD
    );

    // A window of 250 allows 500 bytes, below what is kept with its overhead:
    // stream B's writer waits, and nothing already buffered is taken back.
    lent(&mut set).update_congestion_window(250);
    assert_eq!(set.send_buffer_budget.limit(), NonZeroUsize::new(500));
    assert_eq!(
        set.send_buffer_budget.used(),
        500 + SharedSendBufferBudget::PIECE_OVERHEAD
    );
    let (wakes_b, waker_b) = counting();
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 50, &waker_b),
        Poll::Pending
    );
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), 0);
    assert_no_blocked(&watched.seen());

    // The buffered data still goes out, and the wait sends no blocked frame.
    let first = sent_stream(&mut set, &mut watched.publisher, stream_a, 154, false);
    assert_eq!(first.offset, v(0));
    assert!(first.len > 0 && first.len < 300);
    assert_no_blocked(&watched.seen());
    assert_eq!(
        set.send_buffer_budget.used(),
        500 + 2 * SharedSendBufferBudget::PIECE_OVERHEAD
    );

    // Sending split it, and delivering the first part gives back that
    // piece; the rest leaves no room for another write: the writer is
    // still held (a wake for it to look again is allowed).
    lent(&mut set).on_frame_delivered(&mut watched.publisher, StreamSetFrameSummary::Stream(first));
    let used = 500 + SharedSendBufferBudget::PIECE_OVERHEAD - first.len;
    assert!(used + SharedSendBufferBudget::PIECE_OVERHEAD >= 500);
    assert_eq!(set.send_buffer_budget.used(), used);
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 50, &waker_b),
        Poll::Pending
    );
    let woken = wakes_b.0.load(Ordering::Relaxed);

    // Delivering the second part makes room for a write: the writer is woken
    // and takes what is left of the 500 bytes beside its overhead.
    let second = sent_stream(&mut set, &mut watched.publisher, stream_a, 210, false);
    assert_eq!(second.offset.get(), first.len as u64);
    lent(&mut set).on_frame_delivered(
        &mut watched.publisher,
        StreamSetFrameSummary::Stream(second),
    );
    let used = 500 + SharedSendBufferBudget::PIECE_OVERHEAD - (first.len + second.len);
    assert!(used + SharedSendBufferBudget::PIECE_OVERHEAD < 500);
    assert_eq!(set.send_buffer_budget.used(), used);
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), woken + 1);
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 100, &waker_b),
        Poll::Ready(500 - SharedSendBufferBudget::PIECE_OVERHEAD - used)
    );
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 10, &waker_b),
        Poll::Pending
    );
    assert_no_blocked(&watched.seen());
}
