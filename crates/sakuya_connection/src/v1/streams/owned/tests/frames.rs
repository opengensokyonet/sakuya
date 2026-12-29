use super::*;

#[test]
fn streams_a_higher_one_opened_are_accepted_first_with_their_parts() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    data(&mut set, &mut watched, 9);
    assert!(!set.set.receivers.contains_key(&id(1)));
    for stream in [1, 5, 9] {
        assert_eq!(
            accept(&mut set, &mut None, Waker::noop()),
            Poll::Ready(Ok(id(stream)))
        );
        assert!(set.set.receivers.contains_key(&id(stream)));
        assert!(set.set.senders.contains_key(&id(stream)));
    }
    data(&mut set, &mut watched, 5);
    assert!(accept(&mut set, &mut None, Waker::noop()).is_pending());
}

#[test]
fn accept_waiters_are_woken_fifo_one_a_stream_and_a_cancelled_one_passes_on() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let waits: [_; 4] = core::array::from_fn(|_| counting());
    let mut tokens = [None; 4];
    for (token, (_, waker)) in tokens.iter_mut().zip(&waits) {
        assert!(accept(&mut set, token, waker).is_pending());
    }
    let woken = || {
        waits
            .each_ref()
            .map(|(wakes, _)| wakes.0.load(Ordering::Relaxed))
    };

    data(&mut set, &mut watched, 5);
    assert_eq!(woken(), [1, 1, 0, 0], "streams 1 and 5 opened");
    data(&mut set, &mut watched, 1);
    assert_eq!(woken(), [1, 1, 0, 0], "stream 1 was open");

    // The second is given up while a stream is there for it.
    lent(&mut set)
        .cancel_wait(tokens[1].expect("it waited"))
        .expect("the third is next")
        .wake();
    assert_eq!(woken(), [1, 1, 1, 0]);
    for (index, stream) in [(0, 1), (2, 5)] {
        assert_eq!(
            accept(&mut set, &mut tokens[index], &waits[index].1),
            Poll::Ready(Ok(id(stream)))
        );
        assert!(tokens[index].is_none(), "nothing left to give up");
    }
    // The fourth is given up before it is woken.
    assert!(
        lent(&mut set)
            .cancel_wait(tokens[3].expect("it waits"))
            .is_none()
    );
    assert_eq!(set.set.accept_waiters.bidirectional.len(), 0);
}

#[test]
fn a_stream_frame_of_the_peer_is_accepted_and_read_through_the_set() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    assert!(accept(&mut set, &mut None, Waker::noop()).is_pending());
    lent(&mut set)
        .on_stream_frame(
            &mut watched.publisher,
            EncryptionLevel::OneRtt,
            stream_frame(1, 10, true),
        )
        .expect("within the limits");
    assert!(matches!(
        accept(&mut set, &mut None, Waker::noop()),
        Poll::Ready(Ok(accepted)) if accepted == id(1)
    ));
    let held = id(1);
    let mut into = Vec::new();
    assert_eq!(
        read(&mut set, &mut watched, held, &mut into),
        Poll::Ready(10)
    );
    assert_eq!(into, vec![7; 10]);
    assert_eq!(
        read(&mut set, &mut watched, held, &mut into),
        Poll::Ready(0)
    );
    assert!(!lent(&mut set).received_zero_rtt(held));

    lent(&mut set)
        .on_stream_frame(
            &mut watched.publisher,
            EncryptionLevel::ZeroRtt,
            stream_frame(5, 10, false),
        )
        .expect("within the limits");
    assert!(matches!(
        accept(&mut set, &mut None, Waker::noop()),
        Poll::Ready(Ok(accepted)) if accepted == id(5)
    ));
    assert!(lent(&mut set).received_zero_rtt(id(5)));
    assert!(!lent(&mut set).received_zero_rtt(held));
}

#[test]
fn data_beyond_the_connection_limit_is_a_flow_control_error() {
    let mut set = client_set(500, 10);
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 6, false),
        )
        .expect("within the connection's limit");
    let error = lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(5, 6, false),
        )
        .expect_err("12 bytes of the connection, beyond 10");
    assert!(matches!(error, StreamSetFrameError::Stream { .. }));
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::FLOW_CONTROL_ERROR
    );
}

#[test]
fn a_write_publishes_its_intent_and_a_partial_frame_resizes_it() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    assert_eq!(opened, id(0));
    assert!(watched.seen().is_empty());
    assert_eq!(
        write(&mut set, &mut watched, opened, 30, Waker::noop()),
        Poll::Ready(30)
    );
    assert_eq!(
        watched.seen(),
        [Seen::Published(StreamIntent::Stream {
            stream_id: opened,
            parameters: Urgency::default(),
            ready_len: 30,
            min: shortest_stream_frame(opened, VarInt::ZERO, true),
        })]
    );
    let read = written_through(
        &mut set,
        &mut watched.publisher,
        StreamIntentKey::Stream(opened),
        20,
        false,
    );
    let [Read::Stream { offset, len, .. }] = read[..] else {
        panic!("one STREAM frame is written: {read:?}");
    };
    assert_eq!(offset, VarInt::ZERO);
    assert!(len > 0 && len < 30, "a part of the data fits: {len}");
    assert_eq!(
        watched.seen(),
        [
            Seen::Resized(StreamIntentKey::Stream(opened)),
            Seen::ReadyLenSet(StreamIntentKey::Stream(opened), 30 - len),
        ],
        "the rest needs room for its offset, and is what is left"
    );
}

/// Each write adds to how much one supply could write, through the same
/// ticket: the intent is neither withdrawn nor published again.
#[test]
fn writes_add_to_the_ready_length_through_the_same_ticket() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    let key = StreamIntentKey::Stream(opened);
    assert_eq!(
        write(&mut set, &mut watched, opened, 10, Waker::noop()),
        Poll::Ready(10)
    );
    assert!(matches!(
        watched.seen().as_slice(),
        [Seen::Published(StreamIntent::Stream { ready_len: 10, .. })]
    ));
    assert_eq!(
        write(&mut set, &mut watched, opened, 5, Waker::noop()),
        Poll::Ready(5)
    );
    assert_eq!(watched.seen(), [Seen::ReadyLenSet(key, 15)]);
    assert_eq!(
        write(&mut set, &mut watched, opened, 5, Waker::noop()),
        Poll::Ready(5)
    );
    assert_eq!(watched.seen(), [Seen::ReadyLenSet(key, 20)]);
}

#[test]
fn an_unchanged_queue_only_keeps_a_matching_data_intent() {
    #[derive(Clone, Default, PartialEq)]
    struct Parameters(f32);

    impl SendUrgency for Parameters {
        fn urgency(&self) -> Urgency {
            Urgency::default()
        }
    }

    let intent = |value, ready_len| StreamIntent::Stream {
        stream_id: id(0),
        parameters: Parameters(value),
        ready_len,
        min: shortest_stream_frame(id(0), v(9), ready_len > 0),
    };
    let unchanged = DataIntentSync::WaitingDataUnchanged;
    assert!(unchanged.keeps(&intent(1.0, 21)));
    assert!(!unchanged.keeps(&intent(f32::NAN, 21)));
    assert!(!unchanged.keeps(&intent(1.0, 0)));
    assert!(!DataIntentSync::Refresh.keeps(&intent(1.0, 21)));
}

#[test]
fn a_late_ack_removes_only_one_owned_retransmission() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let stream = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .unwrap();
    let key = StreamIntentKey::Stream(stream);
    assert_eq!(
        write(&mut set, &mut watched, stream, 30, Waker::noop()),
        Poll::Ready(30),
    );
    watched.seen();

    let first = sent_stream(&mut set, &mut watched.publisher, stream, 12, false);
    let second = sent_stream(&mut set, &mut watched.publisher, stream, 13, false);
    assert_eq!(
        (first.offset, first.len, second.offset, second.len),
        (v(0), 9, v(9), 9)
    );
    watched.seen();

    for lost in [first, second] {
        lent(&mut set).on_frame_lost(&mut watched.publisher, StreamSetFrameSummary::Stream(lost));
    }
    assert!(watched.seen().contains(&Seen::ReadyLenSet(key, 30)));
    DATA_DUE_CALLS.set(0);
    lent(&mut set).on_frame_delivered(&mut watched.publisher, StreamSetFrameSummary::Stream(first));
    assert_eq!(DATA_DUE_CALLS.get(), 1);
    assert_eq!(
        watched.seen(),
        [Seen::Resized(key), Seen::ReadyLenSet(key, 21)]
    );

    assert_eq!(
        sent_stream(&mut set, &mut watched.publisher, stream, 13, false),
        second
    );
    assert_eq!(
        sent_stream(&mut set, &mut watched.publisher, stream, 100, true),
        StreamSummary {
            stream_id: stream,
            offset: v(18),
            len: 12,
            fin: false
        },
    );
}

#[test]
fn a_reset_withdraws_the_data_intent_and_publishes_its_frame() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Unidirectional, None)
        .expect("the peer allows two");
    assert_eq!(
        write(&mut set, &mut watched, opened, 10, Waker::noop()),
        Poll::Ready(10)
    );
    let sent = sent_stream(&mut set, &mut watched.publisher, opened, 12, false);
    assert_eq!((sent.offset, sent.len), (v(0), 9));
    watched.seen();
    lent(&mut set)
        .reset(&mut watched.publisher, opened, code(3))
        .expect("open");
    let seen = watched.seen();
    assert!(seen.contains(&Seen::Withdrawn(StreamIntentKey::Stream(opened))));
    assert!(seen.iter().any(|seen| matches!(
        seen,
        Seen::Published(intent) if intent.key() == StreamIntentKey::ResetStream(opened)
    )));
    lent(&mut set).on_frame_delivered(&mut watched.publisher, StreamSetFrameSummary::Stream(sent));
    assert!(watched.seen().is_empty());
    assert_eq!(
        written_through(
            &mut set,
            &mut watched.publisher,
            StreamIntentKey::ResetStream(opened),
            100,
            false,
        ),
        [Read::ResetStream {
            stream: opened,
            final_size: v(9)
        }],
    );
}

#[test]
fn a_stop_sending_written_is_let_go_and_not_withdrawn() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    lent(&mut set)
        .on_stream_frame(
            &mut watched.publisher,
            EncryptionLevel::OneRtt,
            stream_frame(1, 5, false),
        )
        .expect("within the limits");
    watched.seen();
    lent(&mut set)
        .stop(&mut watched.publisher, id(1), code(4))
        .expect("open");
    assert!(matches!(
        &watched.seen()[..],
        [Seen::Published(intent)] if intent.key() == StreamIntentKey::StopSending(id(1))
    ));
    let read = written_through(
        &mut set,
        &mut watched.publisher,
        StreamIntentKey::StopSending(id(1)),
        100,
        false,
    );
    assert_eq!(read, [Read::Other]);
    assert!(
        watched.seen().is_empty(),
        "the written intent goes with its packet, and nothing is due again"
    );
}

/// The peer's stream 3 lacks its start and its reader is gone: the STOP_SENDING
/// frame written is the last thing the stream owes, and gives its place back.
#[test]
fn writing_the_stop_sending_of_an_ended_stream_with_a_gap_reclaims_it() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let end = StreamFrame::new(
        VarIntField::shortest(id(3)),
        Some(VarIntField::shortest(v(5))),
        &SEVENS[..5],
        true,
    )
    .expect("a short frame");
    lent(&mut set)
        .on_stream_frame(
            &mut watched.publisher,
            EncryptionLevel::OneRtt,
            end.into_without_length().into(),
        )
        .expect("within the limits");
    lent(&mut set).reclaim_reader(&mut watched.publisher, id(3));
    assert!(!set.set.ledger.is_reclaimed(id(3)));
    watched.seen();
    let read = written_through(
        &mut set,
        &mut watched.publisher,
        StreamIntentKey::StopSending(id(3)),
        100,
        false,
    );
    assert_eq!(read, [Read::Other]);
    assert!(set.set.ledger.is_reclaimed(id(3)));
    assert!(matches!(
        &watched.seen()[..],
        [Seen::Published(intent)]
            if intent.key() == StreamIntentKey::MaxStreams(Directionality::Unidirectional)
    ));
}

#[test]
fn a_write_at_the_stream_limit_waits_for_max_stream_data() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    let (wakes, waker) = counting();
    assert_eq!(
        write(&mut set, &mut watched, opened, 100, &waker),
        Poll::Ready(40)
    );
    assert!(write(&mut set, &mut watched, opened, 60, &waker).is_pending());
    assert!(watched.seen().iter().any(|seen| matches!(
        seen,
        Seen::Published(intent)
            if intent.key() == StreamIntentKey::StreamDataBlocked(opened)
    )));
    lent(&mut set)
        .on_max_stream_data(
            &mut watched.publisher,
            MaxStreamDataFrame::new(VarIntField::shortest(opened), VarIntField::shortest(v(100))),
        )
        .expect("taken");
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        write(&mut set, &mut watched, opened, 60, &waker),
        Poll::Ready(60)
    );
}

#[test]
fn a_write_without_connection_credit_waits_for_max_data() {
    let mut set = client_set(30, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    let (wakes, waker) = counting();
    assert_eq!(
        write(&mut set, &mut watched, opened, 50, &waker),
        Poll::Ready(30)
    );
    watched.seen();
    assert!(write(&mut set, &mut watched, opened, 20, &waker).is_pending());
    assert!(watched.seen().iter().any(|seen| matches!(
        seen,
        Seen::Published(intent) if intent.key() == StreamIntentKey::DataBlocked
    )));
    lent(&mut set)
        .on_max_data(
            &mut watched.publisher,
            MaxDataFrame::new(VarIntField::shortest(v(60))),
        )
        .expect("taken");
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        write(&mut set, &mut watched, opened, 20, &waker),
        Poll::Ready(10),
        "the stream's own limit of 40 holds the rest back"
    );
}
