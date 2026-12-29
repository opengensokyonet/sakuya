use super::*;

#[test]
fn default_config_sets_congestion_scaled_send_buffer_limit() {
    assert_eq!(
        OwnedStreamSetConfig::default().send_buffer_limit,
        SendBufferLimit::CongestionScaled(CongestionScaledSendBufferLimit::default())
    );
}

#[test]
fn send_buffer_budget_caps_across_streams_and_wakes_on_ack_without_blocked_frames() {
    let mut set = client_set_with_budget(
        10_000,
        10_000,
        fixed(100 + 2 * SharedSendBufferBudget::PIECE_OVERHEAD),
    );
    let mut watched = Watched::new();
    let stream_a = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream A");
    let stream_b = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream B");

    assert_eq!(
        write(&mut set, &mut watched, stream_a, 80, Waker::noop()),
        Poll::Ready(80)
    );
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 50, Waker::noop()),
        Poll::Ready(20)
    );

    let (wakes_b, waker_b) = counting();
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 40, &waker_b),
        Poll::Pending
    );

    let seen = watched.seen();
    assert!(
        !seen.iter().any(|s| matches!(
            s,
            Seen::Published(
                StreamIntent::DataBlocked { .. } | StreamIntent::StreamDataBlocked { .. }
            )
        )),
        "local budget exhaustion must not emit DATA_BLOCKED or STREAM_DATA_BLOCKED: {seen:?}"
    );

    let prefix = sent_stream(&mut set, &mut watched.publisher, stream_a, 40, false);
    assert_eq!(
        prefix,
        StreamSummary {
            stream_id: stream_a,
            offset: v(0),
            len: 37,
            fin: false
        }
    );
    let key = StreamIntentKey::Stream(stream_a);
    assert!(watched.seen().contains(&Seen::ReadyLenSet(key, 43)));
    let intent = set.set.senders[&stream_a].end.data.as_ref().unwrap().intent;
    assert!(matches!(intent, StreamIntent::Stream { ready_len: 43, .. }));

    DATA_DUE_CALLS.set(0);
    for _ in 0..2 {
        lent(&mut set).on_frame_delivered(
            &mut watched.publisher,
            StreamSetFrameSummary::Stream(prefix),
        );
        assert_eq!(DATA_DUE_CALLS.get(), 0);
        assert_eq!(wakes_b.0.load(Ordering::Relaxed), 0);
        assert!(watched.seen().is_empty());
        assert_eq!(
            set.set.senders[&stream_a].end.data.as_ref().unwrap().intent,
            intent
        );
    }

    // sending split what stream A keeps, and what is left of it is a piece
    // with its own overhead: one more write has no room yet
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 100, &waker_b),
        Poll::Pending
    );
    let rest = sent_stream(&mut set, &mut watched.publisher, stream_a, 100, true);
    assert_eq!(
        rest,
        StreamSummary {
            stream_id: stream_a,
            offset: v(37),
            len: 43,
            fin: false
        },
    );
    lent(&mut set).on_frame_delivered(&mut watched.publisher, StreamSetFrameSummary::Stream(rest));
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 100, &waker_b),
        Poll::Ready(80)
    );
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 10, &waker_b),
        Poll::Pending
    );
}

#[test]
fn send_buffer_budget_wakes_blocked_writer_on_reset_and_stop_sending() {
    let mut set = client_set_with_budget(10_000, 10_000, fixed(100));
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
        write(&mut set, &mut watched, stream_b, 100, &waker_b),
        Poll::Pending
    );

    lent(&mut set)
        .reset(&mut watched.publisher, stream_a, code(1))
        .expect("reset stream A");
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 100, &waker_b),
        Poll::Ready(100)
    );

    let stream_c = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream C");
    let (wakes_c, waker_c) = counting();
    assert_eq!(
        write(&mut set, &mut watched, stream_c, 50, &waker_c),
        Poll::Pending
    );

    lent(&mut set)
        .on_stop_sending(
            &mut watched.publisher,
            sakuya_wire_v1::frame::stop_sending::StopSendingFrame::new(
                VarIntField::shortest(stream_b),
                VarIntField::shortest(code(2)),
            ),
        )
        .expect("STOP_SENDING accepted");
    assert_eq!(wakes_c.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        write(&mut set, &mut watched, stream_c, 50, &waker_c),
        Poll::Ready(50)
    );
}

#[test]
fn none_send_buffer_budget_imposes_no_local_cap() {
    let nine_mib = 9 * 1024 * 1024;
    let mut set = client_set_with_budget(10_000_000, 10_000_000, SendBufferLimit::Unbounded);
    let mut watched = Watched::new();
    let stream_a = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream A");
    assert_eq!(
        write(&mut set, &mut watched, stream_a, nine_mib, Waker::noop()),
        Poll::Ready(nine_mib)
    );
}

/// The peer stops a stream whose write waits for what the streams share: the
/// write is woken, and its waker is let go although nothing was granted.
#[test]
fn a_stopped_stream_keeps_no_waker_of_its_waiting_write() {
    for (mut set, mut watched) in exhausted_sets() {
        let held = open(&mut set, &mut watched);
        let (wakes, waker) = counting();
        assert!(write(&mut set, &mut watched, held, 10, &waker).is_pending());
        drop(waker);
        lent(&mut set)
            .on_stop_sending(&mut watched.publisher, stop_sending(held))
            .expect("taken");
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert_eq!(Arc::strong_count(&wakes), 1, "no waker is kept");
    }
}

/// The application closes, resets or gives up a stream while a write of it
/// waits: closing and resetting wake the write, and the waker is let go with
/// the writer at the latest.
#[test]
fn an_ended_stream_keeps_no_waker_of_its_waiting_write() {
    #[derive(Clone, Copy, PartialEq)]
    enum End {
        Close,
        Reset,
        GiveUp,
    }
    for end in [End::Close, End::Reset, End::GiveUp] {
        for (mut set, mut watched) in exhausted_sets() {
            let held = open(&mut set, &mut watched);
            let (wakes, waker) = counting();
            assert!(write(&mut set, &mut watched, held, 10, &waker).is_pending());
            drop(waker);
            match end {
                End::Close => lent(&mut set)
                    .close(&mut watched.publisher, held)
                    .expect("open"),
                End::Reset => lent(&mut set)
                    .reset(&mut watched.publisher, held, code(3))
                    .expect("open"),
                End::GiveUp => {}
            }
            assert_eq!(
                wakes.0.load(Ordering::Relaxed),
                usize::from(end != End::GiveUp)
            );
            lent(&mut set).reclaim_writer(&mut watched.publisher, held);
            assert_eq!(Arc::strong_count(&wakes), 1, "no waker is kept");
        }
    }
}

/// A write waits for the stream's own limit: closing or resetting the stream
/// wakes it, as nothing else would before the peer answers.
#[test]
fn the_end_of_a_stream_wakes_a_write_waiting_for_its_own_limit() {
    for reset in [false, true] {
        let mut set = client_set_with_budget(10_000, 50, SendBufferLimit::Unbounded);
        let mut watched = Watched::new();
        let held = open(&mut set, &mut watched);
        assert_eq!(
            write(&mut set, &mut watched, held, 100, Waker::noop()),
            Poll::Ready(50)
        );
        let (wakes, waker) = counting();
        assert!(write(&mut set, &mut watched, held, 10, &waker).is_pending());
        if reset {
            lent(&mut set)
                .reset(&mut watched.publisher, held, code(3))
                .expect("open");
        } else {
            lent(&mut set)
                .close(&mut watched.publisher, held)
                .expect("open");
        }
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    }
}

/// The stream ends between a write's try and its registration: nothing is
/// registered, and the write is to be tried again.
#[test]
fn a_write_registers_nothing_once_its_stream_ended() {
    for (mut set, mut watched) in exhausted_sets() {
        let held = open(&mut set, &mut watched);
        lent(&mut set)
            .reset(&mut watched.publisher, held, code(3))
            .expect("open");
        let (wakes, waker) = counting();
        for wait in [WriteWait::ConnectionCredit, WriteWait::Admission] {
            assert!(matches!(
                set.wait_for_shared(held, wait, &mut None, &waker),
                Ok(SharedWaiting::Ended)
            ));
        }
        drop(waker);
        assert_eq!(Arc::strong_count(&wakes), 1, "no waker is kept");
    }
}

/// Trying a waiting write again does not register its waker once more, and
/// its result lets the registration go.
#[test]
fn a_write_tried_again_waits_once() {
    for (mut set, mut watched) in exhausted_sets() {
        let held = open(&mut set, &mut watched);
        let (wakes, waker) = counting();
        assert!(write(&mut set, &mut watched, held, 10, &waker).is_pending());
        let kept = Arc::strong_count(&wakes);
        for _ in 0..10 {
            assert!(write(&mut set, &mut watched, held, 10, &waker).is_pending());
        }
        assert_eq!(Arc::strong_count(&wakes), kept);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        grant(&mut set, &mut watched);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert_eq!(
            write(&mut set, &mut watched, held, 10, &waker),
            Poll::Ready(10)
        );
        assert_eq!(
            wakes.0.load(Ordering::Relaxed),
            1,
            "the result wakes nobody again"
        );
    }
}

/// A stream given up, closed or reset after its write was woken for the send
/// buffer budget has the next one woken at once.
#[test]
fn a_stream_that_ends_passes_its_turn_on() {
    for end in 0..3 {
        let mut set = client_set_with_budget(10_000, 10_000, fixed(1000));
        let mut watched = Watched::new();
        assert_eq!(set.send_buffer_budget.reserve_up_to(v(1000)), v(1000));
        let [first, second] = [(); 2].map(|()| open(&mut set, &mut watched));
        let (wakes_first, waker_first) = counting();
        let (wakes_second, waker_second) = counting();
        assert!(write(&mut set, &mut watched, first, 10, &waker_first).is_pending());
        assert!(write(&mut set, &mut watched, second, 10, &waker_second).is_pending());
        set.send_buffer_budget.release(500);
        assert_eq!(wakes_first.0.load(Ordering::Relaxed), 1);
        assert_eq!(wakes_second.0.load(Ordering::Relaxed), 0);
        let layer = lent(&mut set);
        match end {
            0 => layer.reclaim_writer(&mut watched.publisher, first),
            1 => layer.close(&mut watched.publisher, first).expect("open"),
            _ => layer
                .reset(&mut watched.publisher, first, code(3))
                .expect("open"),
        }
        assert_eq!(wakes_second.0.load(Ordering::Relaxed), 1);
    }
}

/// A write of nothing says nothing of the one that waits, which stays; the
/// result of a write ends the wait without waking anyone.
#[test]
fn a_write_of_nothing_leaves_the_wait() {
    let mut set = client_set_with_budget(10_000, 10_000, fixed(100));
    let mut watched = Watched::new();
    let held = open(&mut set, &mut watched);
    assert_eq!(set.send_buffer_budget.reserve_up_to(v(100)), v(100));
    let (wakes, waker) = counting();
    assert!(write(&mut set, &mut watched, held, 10, &waker).is_pending());
    drop(waker);
    let kept = Arc::strong_count(&wakes);
    assert_eq!(
        write(&mut set, &mut watched, held, 0, Waker::noop()),
        Poll::Ready(0)
    );
    assert_eq!(Arc::strong_count(&wakes), kept);
    let used = set.send_buffer_budget.used();
    assert!(set.send_buffer_budget.release_without_wake(used));
    assert_eq!(
        write(&mut set, &mut watched, held, 10, Waker::noop()),
        Poll::Ready(10)
    );
    assert_eq!(Arc::strong_count(&wakes), 1, "no waker is kept");
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
}
