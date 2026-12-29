use super::*;

#[test]
fn a_reclaimed_stream_keeps_its_last_results_for_its_holders() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    reclaimed_peer_stream(&mut set, &mut watched);
    let mut into = Vec::new();
    assert_eq!(
        read(&mut set, &mut watched, id(1), &mut into),
        Poll::Ready(0),
        "the reader reads the end again"
    );
    assert!(matches!(
        lent(&mut set).poll_write(
            &mut watched.publisher,
            id(1),
            &mut Context::from_waker(Waker::noop()),
            &mut None,
            &mut Bytes::from_static(b"late"),
            &SendOptions::default(),
        ),
        Poll::Ready(Err(WriteError::Closed))
    ));
    assert!(matches!(
        lent(&mut set).poll_send(
            id(1),
            &mut Context::from_waker(Waker::noop()),
            crate::v1::application_handles::stream::SendTarget::Confirmation
        ),
        Poll::Ready(Ok(sakuya_stream_v1::send::SendProgress::Confirmed { .. }))
    ));
}

#[test]
#[cfg_attr(debug_assertions, should_panic(expected = "is gone"))]
fn once_it_is_given_back_a_part_is_forgotten() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    reclaimed_peer_stream(&mut set, &mut watched);
    lent(&mut set).reclaim_writer(&mut watched.publisher, id(1));
    lent(&mut set).reclaim_reader(&mut watched.publisher, id(1));
    assert!(set.set.held_senders.is_empty() && set.set.held_receivers.is_empty());
    // no holder names it any more; the ID given here stands for one that
    // would
    let read = lent(&mut set).poll_read_into(
        &mut watched.publisher,
        id(1),
        &mut Context::from_waker(Waker::noop()),
        &mut Vec::new(),
    );
    assert!(matches!(
        read,
        Poll::Ready(Err(ReadError::LayerEnded { .. }))
    ));
}

#[test]
fn a_stream_given_back_before_it_was_done_is_not_kept() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Unidirectional, None)
        .expect("the peer allows two");
    lent(&mut set)
        .close(&mut watched.publisher, opened)
        .expect("open");
    lent(&mut set).reclaim_writer(&mut watched.publisher, opened);
    let read = written_through(
        &mut set,
        &mut watched.publisher,
        StreamIntentKey::Stream(opened),
        100,
        false,
    );
    assert_eq!(read.len(), 1, "the FIN is still sent: {read:?}");
    lent(&mut set).on_frame_delivered(
        &mut watched.publisher,
        StreamSetFrameSummary::Stream(StreamSummary {
            stream_id: opened,
            offset: VarInt::ZERO,
            len: 0,
            fin: true,
        }),
    );
    assert!(set.set.ledger.is_reclaimed(opened));
    assert!(set.set.senders.is_empty() && set.set.held_senders.is_empty());
}

#[test]
fn the_end_of_the_layer_ends_every_wait_and_withdraws_nothing_more() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    let (wakes, waker) = counting();
    let mut into = Vec::new();
    assert!(
        lent(&mut set)
            .poll_read_into(
                &mut watched.publisher,
                opened,
                &mut Context::from_waker(&waker),
                &mut into,
            )
            .is_pending()
    );
    let end = LayerEnd::ConnectionClosed(sakuya_stream_v1::connection::CloseReason::Aborted(
        sakuya_stream_v1::connection::AbortCause::DriverDropped,
    ));
    lent(&mut set).layer_ended(&mut watched.publisher, end);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(matches!(
        lent(&mut set).poll_read_into(
            &mut watched.publisher,
            opened,
            &mut Context::from_waker(&waker),
            &mut into,
        ),
        Poll::Ready(Err(ReadError::LayerEnded { .. }))
    ));
    assert!(matches!(
        lent(&mut set).open_held(&mut watched.publisher, Directionality::Bidirectional, None),
        Err(TryOpenStreamError::LayerEnded { .. })
    ));
}

/// The end of the layer withdraws every intent of the set, as when the
/// server rejected 0-RTT and the connection goes on: the data of a stream
/// and the STREAMS_BLOCKED of the limit reached.
#[test]
fn the_end_of_the_layer_withdraws_the_intents_of_the_set() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let first = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    assert!(matches!(
        lent(&mut set).open_held(&mut watched.publisher, Directionality::Bidirectional, None),
        Err(TryOpenStreamError::AtLimit)
    ));
    assert_eq!(
        write(&mut set, &mut watched, first, 10, Waker::noop()),
        Poll::Ready(10)
    );
    watched.seen();
    lent(&mut set).layer_ended(&mut watched.publisher, LayerEnd::ZeroRttRejected);
    let seen = watched.seen();
    assert!(
        seen.contains(&Seen::Withdrawn(StreamIntentKey::Stream(first))),
        "{seen:?}"
    );
    assert!(
        seen.contains(&Seen::Withdrawn(StreamIntentKey::StreamsBlocked(
            Directionality::Bidirectional
        ))),
        "{seen:?}"
    );
    assert!(
        seen.iter().all(|seen| matches!(seen, Seen::Withdrawn(_))),
        "{seen:?}"
    );
}

/// The peer's transport parameters of this handshake, in place of the
/// remembered ones the set was made on, raise the connection's send
/// credit, the limit of a stream opened and the limit on the streams this
/// side opens; a stream opened after gets its limit from them.
#[test]
fn the_peers_parameters_of_this_handshake_raise_the_limits() {
    let mut set = client_set(30, 1000);
    let mut watched = Watched::new();
    let first = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    assert!(matches!(
        lent(&mut set).open_held(&mut watched.publisher, Directionality::Bidirectional, None),
        Err(TryOpenStreamError::AtLimit)
    ));
    let (wakes, waker) = counting();
    assert_eq!(
        write(&mut set, &mut watched, first, 50, &waker),
        Poll::Ready(30)
    );
    assert!(write(&mut set, &mut watched, first, 20, &waker).is_pending());
    watched.seen();
    lent(&mut set).peer_transport_parameters_known(
        &mut watched.publisher,
        FlowControlParameters {
            initial_max_data: InitialMaxData::new(v(500)),
            initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(50)),
            initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(100)),
            initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(30)),
            initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(3)),
            initial_max_streams_uni: InitialMaxStreamsUni::new(count(2)),
        },
        (),
    );
    assert!(wakes.0.load(Ordering::Relaxed) >= 1, "the writer is woken");
    let seen = watched.seen();
    assert!(
        seen.contains(&Seen::Withdrawn(StreamIntentKey::StreamsBlocked(
            Directionality::Bidirectional
        ))),
        "{seen:?}"
    );
    assert_eq!(
        write(&mut set, &mut watched, first, 80, &waker),
        Poll::Ready(70),
        "the stream's new limit of 100 holds the rest back"
    );
    let third = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows three now");
    assert_eq!(
        write(&mut set, &mut watched, third, 150, &waker),
        Poll::Ready(100),
        "a stream opened after gets the new limit"
    );
}

#[test]
fn an_intent_the_strategy_ends_is_withdrawn_and_published_again() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    assert_eq!(
        write(&mut set, &mut watched, opened, 10, Waker::noop()),
        Poll::Ready(10)
    );
    watched.seen();
    lent(&mut set).on_intent_unfulfilled(
        &mut watched.publisher,
        StreamIntentKey::Stream(opened),
        Unfulfilled::Ended,
    );
    let seen = watched.seen();
    assert_eq!(
        seen.first(),
        Some(&Seen::Withdrawn(StreamIntentKey::Stream(opened))),
        "what the strategy ended is withdrawn, which changes nothing there: {seen:?}"
    );
    assert!(
        seen.iter().any(|seen| matches!(
            seen,
            Seen::Published(intent) if intent.key() == StreamIntentKey::Stream(opened)
        )),
        "the data's intent is published again: {seen:?}"
    );
}

#[test]
fn open_waiters_are_woken_fifo_up_to_credit_and_cancelled_waiters_are_removed() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    for _ in 0..2 {
        lent(&mut set)
            .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
            .expect("the peer allows two");
    }

    let (wakes_1, waker_1) = counting();
    let (wakes_2, waker_2) = counting();
    let (wakes_3, waker_3) = counting();
    let mut token_1 = None;
    let mut token_2 = None;
    let mut token_3 = None;

    for (token, waker) in [
        (&mut token_1, &waker_1),
        (&mut token_2, &waker_2),
        (&mut token_3, &waker_3),
    ] {
        assert!(matches!(
            lent(&mut set).open_held(
                &mut watched.publisher,
                Directionality::Bidirectional,
                Some(StreamWaiter::new(token, waker)),
            ),
            Err(TryOpenStreamError::AtLimit)
        ));
    }
    assert_eq!(set.set.open_waiters.bidirectional.len(), 3);

    // Cancel waiter 2 before any MAX_STREAMS arrives.
    assert!(lent(&mut set).cancel_wait(token_2.unwrap()).is_none());
    assert_eq!(set.set.open_waiters.bidirectional.len(), 2);

    // Grow limit by 1: only waiter 1 wakes.
    lent(&mut set)
        .on_max_streams(
            &mut watched.publisher,
            MaxStreamsFrame::new(
                Directionality::Bidirectional,
                VarIntField::shortest(count(3)),
            ),
        )
        .expect("valid MAX_STREAMS");
    assert_eq!(wakes_1.0.load(Ordering::Relaxed), 1);
    assert_eq!(wakes_2.0.load(Ordering::Relaxed), 0);
    assert_eq!(wakes_3.0.load(Ordering::Relaxed), 0);
    assert_eq!(set.set.open_waiters.bidirectional.len(), 1);

    // Waiter 1 cancels before opening: baton passes to waiter 3.
    let next = lent(&mut set)
        .cancel_wait(token_1.unwrap())
        .expect("credit is still available for waiter 3");
    next.wake();
    assert_eq!(wakes_3.0.load(Ordering::Relaxed), 1);
    assert_eq!(set.set.open_waiters.bidirectional.len(), 0);
}
