use super::*;

#[test]
fn default_config_sets_congestion_scaled_send_buffer_limit() {
    assert_eq!(
        LockedStreamSetConfig::default().send_buffer_limit,
        SendBufferLimit::CongestionScaled(CongestionScaledSendBufferLimit::default())
    );
}

#[test]
fn send_buffer_budget_caps_across_streams_and_wakes_on_ack_without_blocked_frames() {
    let (mut set, layer, intake, mut publish) = client_with_budget(
        10_000,
        10_000,
        fixed(100 + 2 * SharedSendBufferBudget::PIECE_OVERHEAD),
    );
    let (writer_a, _) = layer.try_open_bi().expect("stream A");
    let (writer_b, _) = layer.try_open_bi().expect("stream B");
    let mut writer_a = writer_a.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let mut writer_b = writer_b.with_send_options(Urgency::default(), AnyActiveLinkPath);

    let mut input_a = Bytes::from(vec![1; 80]);
    assert_eq!(
        poll_write(&mut writer_a, &mut input_a, Waker::noop()),
        Poll::Ready(80)
    );
    let mut input_b = Bytes::from(vec![2; 50]);
    assert_eq!(
        poll_write(&mut writer_b, &mut input_b, Waker::noop()),
        Poll::Ready(20)
    );

    let (wakes_b, waker_b) = counting();
    assert_eq!(
        poll_write(&mut writer_b, &mut input_b, &waker_b),
        Poll::Pending
    );

    let published = intake.published();
    assert!(
        !published.iter().any(|key| matches!(
            key,
            StreamIntentKey::DataBlocked | StreamIntentKey::StreamDataBlocked(_)
        )),
        "local budget exhaustion must not emit DATA_BLOCKED or STREAM_DATA_BLOCKED: {published:?}"
    );

    let mut send_and_deliver = |room| {
        let read = crate::v1::streams::locked::tests::written(
            &mut set,
            StreamIntentKey::Stream(id(0)),
            room,
            false,
        );
        let [
            crate::v1::streams::locked::tests::Read::Stream {
                stream,
                offset,
                len,
                fin,
            },
        ] = read[..]
        else {
            panic!("one STREAM frame written: {read:?}");
        };
        lent(&mut set).on_frame_delivered(
            &mut publish,
            StreamSetFrameSummary::Stream(StreamSummary {
                stream_id: stream,
                offset,
                len,
                fin,
            }),
        );
        len
    };
    // sending split what stream A keeps, and what is left of it is a piece
    // with its own overhead: one more write has no room yet
    let first = send_and_deliver(40);
    assert!(0 < first && first < 80);
    assert_eq!(wakes_b.count(), 0);
    let mut more_b = Bytes::from(vec![2; 100]);
    assert_eq!(
        poll_write(&mut writer_b, &mut more_b, &waker_b),
        Poll::Pending
    );
    assert_eq!(first + send_and_deliver(100), 80);
    assert_eq!(wakes_b.count(), 1);
    assert_eq!(
        poll_write(&mut writer_b, &mut more_b, &waker_b),
        Poll::Ready(80)
    );
    assert_eq!(
        poll_write(&mut writer_b, &mut more_b, &waker_b),
        Poll::Pending
    );
}

#[test]
fn send_buffer_budget_wakes_blocked_writer_on_reset_and_stop_sending() {
    let (mut set, layer, _intake, mut publish) = client_with_budget(10_000, 10_000, fixed(100));
    let (writer_a, _) = layer.try_open_bi().expect("stream A");
    let (writer_b, _) = layer.try_open_bi().expect("stream B");
    let (writer_c, _) = layer.try_open_bi().expect("stream C");
    let mut writer_a = writer_a.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let mut writer_b = writer_b.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let mut writer_c = writer_c.with_send_options(Urgency::default(), AnyActiveLinkPath);

    let mut input_a = Bytes::from(vec![1; 100]);
    assert_eq!(
        poll_write(&mut writer_a, &mut input_a, Waker::noop()),
        Poll::Ready(100)
    );

    let (wakes_b, waker_b) = counting();
    let mut input_b = Bytes::from(vec![2; 100]);
    assert_eq!(
        poll_write(&mut writer_b, &mut input_b, &waker_b),
        Poll::Pending
    );

    writer_a
        .reset(ApplicationErrorCode::new(v(1)))
        .expect("reset stream A");
    assert_eq!(wakes_b.count(), 1);
    assert_eq!(
        poll_write(&mut writer_b, &mut input_b, &waker_b),
        Poll::Ready(100)
    );

    let (wakes_c, waker_c) = counting();
    let mut input_c = Bytes::from(vec![3; 50]);
    assert_eq!(
        poll_write(&mut writer_c, &mut input_c, &waker_c),
        Poll::Pending
    );

    lent(&mut set)
        .on_stop_sending(
            &mut publish,
            sakuya_wire_v1::frame::stop_sending::StopSendingFrame::new(
                VarIntField::shortest(id(4)),
                VarIntField::shortest(ApplicationErrorCode::new(v(2))),
            ),
        )
        .expect("STOP_SENDING accepted");
    assert_eq!(wakes_c.count(), 1);
    assert_eq!(
        poll_write(&mut writer_c, &mut input_c, &waker_c),
        Poll::Ready(50)
    );
}

#[test]
fn none_send_buffer_budget_imposes_no_local_cap() {
    let nine_mib = 9 * 1024 * 1024;
    let (_set, layer, _intake, _publish) =
        client_with_budget(10_000_000, 10_000_000, SendBufferLimit::Unbounded);
    let (writer_a, _) = layer.try_open_bi().expect("stream A");
    let mut writer_a = writer_a.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let mut input_a = Bytes::from(vec![1; nine_mib]);
    assert_eq!(
        poll_write(&mut writer_a, &mut input_a, Waker::noop()),
        Poll::Ready(nine_mib)
    );
}

/// The peer stops a stream whose write waits for what the streams share: the
/// write is woken, and its waker is let go although nothing was granted.
#[test]
fn a_stopped_stream_keeps_no_waker_of_its_waiting_write() {
    for (mut set, layer, mut publish, _full) in exhausted_sets() {
        let mut writer = open_writer(&layer);
        let (wakes, waker) = counting();
        let mut input = Bytes::from(vec![2; 10]);
        assert!(poll_write(&mut writer, &mut input, &waker).is_pending());
        drop(waker);
        lent(&mut set)
            .on_stop_sending(
                &mut publish,
                sakuya_wire_v1::frame::stop_sending::StopSendingFrame::new(
                    VarIntField::shortest(id(4)),
                    VarIntField::shortest(ApplicationErrorCode::new(v(2))),
                ),
            )
            .expect("taken");
        assert_eq!(wakes.count(), 1);
        assert_eq!(Arc::strong_count(&wakes), 1, "no waker is kept");
    }
}

/// The application resets a stream while a write of it waits, and drops the
/// writer: the reset wakes the write, and the waker goes with the writer.
#[test]
fn a_reset_stream_keeps_no_waker_of_its_waiting_write() {
    for (_set, layer, _publish, _full) in exhausted_sets() {
        let mut writer = open_writer(&layer);
        let (wakes, waker) = counting();
        let mut input = Bytes::from(vec![2; 10]);
        assert!(poll_write(&mut writer, &mut input, &waker).is_pending());
        drop(waker);
        writer
            .reset(ApplicationErrorCode::new(v(3)))
            .expect("still open");
        assert_eq!(wakes.count(), 1);
        drop(writer);
        assert_eq!(Arc::strong_count(&wakes), 1, "no waker is kept");
    }
}

/// Several holders of one writer wait at once, each with its own task: what
/// is granted wakes each of them.
#[test]
fn every_writer_of_a_stream_that_waits_for_connection_credit_is_woken() {
    let (mut set, layer, _intake, mut publish) = client(1000, 0);
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let first = IntoShared::<SyncShare>::into_shared(writer);
    let second = first.clone();
    let (first_wakes, first_waker) = counting();
    let (second_wakes, second_waker) = counting();
    for (writer, waker) in [(&first, &first_waker), (&second, &second_waker)] {
        assert!(
            writer
                .share
                .access()
                .poll_write_after(
                    &mut None,
                    &mut Context::from_waker(waker),
                    &mut None,
                    &SendOptions::default(),
                    &mut Bytes::from_static(b"data"),
                )
                .is_pending()
        );
    }
    lent(&mut set)
        .on_max_data(&mut publish, max_data(60))
        .expect("taken");
    assert_eq!((first_wakes.count(), second_wakes.count()), (1, 1));
}

#[test]
fn one_visit_groups_only_equal_options() {
    use nitori_call::Receiver;
    use nitori_io::{Write, WriteLent};
    let events = Recording::default();
    let (_set, layer, _, _) = made_with(
        Role::Client,
        None::<kasen_handshake::extension::alpn::ProtocolName<Bytes>>,
        100,
        1000,
        1000,
        events.clone(),
    );
    let mut writer = layer.try_open_uni().unwrap();
    events.taken();
    let options = SendOptions::new(Urgency::new(1).unwrap(), AnyActiveLinkPath);
    let cx = &mut Context::from_waker(Waker::noop());
    {
        let mut view = pin!(Pin::new(&mut writer).view());
        for _ in 0..2 {
            assert!(matches!(
                <TestWriter<Recording> as Write<()>>::poll_write(
                    view.as_mut(),
                    cx,
                    &mut &b"aa"[..],
                    &()
                ),
                Poll::Ready(Ok(Some(_)))
            ));
        }
        assert_eq!(events.taken(), []);
        assert!(matches!(
            <TestWriter<Recording> as Write<_>>::poll_write(
                view.as_mut(),
                cx,
                &mut &b"b"[..],
                &options
            ),
            Poll::Ready(Ok(Some(_)))
        ));
        assert_eq!(
            events.taken(),
            [moved(2, 0, 4, DataLocation::Application, None)]
        );
        assert!(matches!(
            <TestWriter<Recording> as WriteLent<_>>::poll_write_lent(
                view.as_mut(),
                cx,
                NonZeroUsize::MIN,
                |lent| {
                    lent.buffer().put_u8(9);
                    Ok::<_, ()>(Filled {
                        value: (),
                        options: SendOptions::new(Urgency::new(2).unwrap(), AnyActiveLinkPath),
                    })
                }
            ),
            Poll::Ready(Ok(Some(_)))
        ));
        assert_eq!(
            events.taken(),
            [moved(2, 4, 1, DataLocation::Application, None)]
        );
    }
    assert_eq!(
        events.taken(),
        [moved(2, 5, 1, DataLocation::Application, None)]
    );
    assert_eq!(*writer.send_options_mut(), SendOptions::default());
    let mut end = writer.share.part.lock();
    for (offset, urgency, bytes) in [
        (4, Urgency::new(1).unwrap(), &b"b"[..]),
        (5, Urgency::new(2).unwrap(), &[9][..]),
        (0, Urgency::default(), &b"aaaa"[..]),
    ] {
        let next = end.sender.next_segment(&AnyActiveLinkPath).unwrap();
        assert_eq!(
            (next.offset, next.marker.parameters()),
            (v(offset), &urgency)
        );
        let sent = end.sender.select(&AnyActiveLinkPath, 100).unwrap();
        assert_eq!(sent.bytes.as_ref(), bytes);
    }
    assert!(end.sender.next_segment(&AnyActiveLinkPath).is_none());
}

#[test]
fn publisher_clone_precedes_open_and_accept() {
    for bi in [false, true] {
        let (mut set, layer, _, mut publish) = client(100, 1000);
        let peer = if bi { 1 } else { 3 };
        let clones = if bi { 2 } else { 1 };
        // The test lender also clones the intake once on entry.
        for n in 2..=clones + 2 {
            FAIL_AT.set(n);
            let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if bi {
                    drop(layer.try_open_bi());
                } else {
                    drop(layer.try_open_uni());
                }
            }))
            .unwrap_err();
            assert_eq!(failure.downcast_ref::<&str>(), Some(&"intake clone"));
            let state = layer.shared.set.lock().unwrap();
            assert!(state.senders.is_empty() && state.receivers.is_empty());
        }
        let writer = if bi {
            layer.try_open_bi().unwrap().0
        } else {
            layer.try_open_uni().unwrap()
        };
        assert_eq!(writer.share.stream_id, id(peer - 1));
        lent(&mut set)
            .on_stream_frame(
                &mut publish,
                EncryptionLevel::OneRtt,
                stream_frame(peer, 0, 5),
            )
            .unwrap();
        for n in 2..=clones + 1 {
            FAIL_AT.set(n);
            let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if bi {
                    drop(now(layer.accept_bi()));
                } else {
                    drop(now(layer.accept_uni()));
                }
            }))
            .unwrap_err();
            assert_eq!(failure.downcast_ref::<&str>(), Some(&"intake clone"));
            assert!(!layer.shared.receiver_of(id(peer)).unwrap().is_held());
        }
        let reader = if bi {
            now(layer.accept_bi()).unwrap().1
        } else {
            now(layer.accept_uni()).unwrap()
        };
        assert_eq!(reader.stream_id, id(peer));
    }
}

#[test]
fn first_publication_during_unwind_cannot_interrupt_abandonment() {
    for sending in [false, true] {
        for hold in [false, true] {
            let (_set, layer, intake, _) = client(100, 1000);
            let (writer, reader) = layer.try_open_bi().unwrap();
            let send = writer.share.part.clone();
            let receive = reader.part.clone();
            let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ends = if sending {
                    drop(reader);
                    (Some(writer), None)
                } else {
                    drop(writer);
                    (None, Some(reader))
                };
                FAIL_HOLD.set(hold);
                intake.panics.store(!hold, Ordering::Relaxed);
                panic!("outer");
            }))
            .unwrap_err();
            intake.panics.store(false, Ordering::Relaxed);
            assert!(!FAIL_HOLD.take());
            assert_eq!(failure.downcast_ref::<&str>(), Some(&"outer"));
            assert!(!send.is_held() && !receive.is_held());
            assert!(send.lock().reset_due().is_some());
            assert!(receive.lock().receiver.pending_stop().is_some());
            assert!(layer.shared.set.try_lock().is_ok());
        }
    }
}
