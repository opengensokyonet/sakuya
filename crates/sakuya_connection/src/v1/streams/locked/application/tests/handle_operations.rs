use super::*;

#[test]
fn opening_at_the_limit_waits_and_asks_for_more_until_max_streams() {
    let (mut set, layer, intake, mut publish) = client(100, 1000);
    let _first = layer.try_open_bi().expect("the first of two");
    let _second = layer.try_open_bi().expect("the second of two");
    intake.published();
    assert!(matches!(
        layer.try_open_bi(),
        Err(TryOpenStreamError::AtLimit)
    ));
    let (wakes, waker) = counting();
    let mut open = pin!(layer.open_bi());
    assert!(poll_once(open.as_mut(), &waker).is_pending());
    assert!(
        intake
            .published()
            .contains(&StreamIntentKey::StreamsBlocked(
                Directionality::Bidirectional
            )),
        "STREAMS_BLOCKED is wanted at the limit"
    );
    lent(&mut set)
        .on_max_streams(&mut publish, max_streams(Directionality::Unidirectional, 5))
        .expect("taken");
    assert_eq!(wakes.count(), 0, "another type's limit wakes nothing");
    lent(&mut set)
        .on_max_streams(&mut publish, max_streams(Directionality::Bidirectional, 3))
        .expect("taken");
    assert_eq!(wakes.count(), 1);
    let Poll::Ready(Ok((writer, _reader))) = poll_once(open.as_mut(), &waker) else {
        panic!("the third stream opens");
    };
    assert_eq!(writer.share.part.lock().sender.stream_id(), id(8));
}

#[test]
fn accepting_waits_for_the_peer_to_open_a_stream() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (wakes, waker) = counting();
    let mut accept = pin!(layer.accept_bi());
    assert!(poll_once(accept.as_mut(), &waker).is_pending());
    lent(&mut set)
        .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, stream_frame(1, 0, 5))
        .expect("taken");
    assert_eq!(wakes.count(), 1);
    let Poll::Ready(Ok((_writer, mut reader))) = poll_once(accept.as_mut(), &waker) else {
        panic!("the peer's stream is accepted");
    };
    let chunk = now(reader.read_chunk_unpin(NonZeroUsize::new(16).expect("not zero")))
        .expect("read")
        .expect("data")
        .chunk;
    assert_eq!(*chunk, [7; 5]);
}

#[test]
fn a_write_at_the_stream_limit_waits_for_max_stream_data() {
    let (mut set, layer, intake, mut publish) = client(40, 1000);
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let mut writer = writer.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let (wakes, waker) = counting();
    let mut input = Bytes::from(vec![1; 100]);
    assert_eq!(poll_write(&mut writer, &mut input, &waker), Poll::Ready(40));
    assert!(poll_write(&mut writer, &mut input, &waker).is_pending());
    assert!(
        intake
            .published()
            .contains(&StreamIntentKey::StreamDataBlocked(id(0))),
        "STREAM_DATA_BLOCKED is wanted once the limit held a write back"
    );
    lent(&mut set)
        .on_max_stream_data(&mut publish, max_stream_data(0, 100))
        .expect("taken");
    assert_eq!(wakes.count(), 1);
    assert_eq!(poll_write(&mut writer, &mut input, &waker), Poll::Ready(60));
}

#[test]
fn a_write_without_connection_credit_waits_for_max_data() {
    let (mut set, layer, intake, mut publish) = client(1000, 30);
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let mut writer = writer.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let (wakes, waker) = counting();
    let mut input = Bytes::from(vec![1; 50]);
    assert_eq!(poll_write(&mut writer, &mut input, &waker), Poll::Ready(30));
    intake.published();
    assert!(poll_write(&mut writer, &mut input, &waker).is_pending());
    assert!(
        intake.published().contains(&StreamIntentKey::DataBlocked),
        "DATA_BLOCKED is wanted at the connection's limit"
    );
    lent(&mut set)
        .on_max_data(&mut publish, max_data(60))
        .expect("taken");
    assert_eq!(wakes.count(), 1);
    assert_eq!(poll_write(&mut writer, &mut input, &waker), Poll::Ready(20));
}

/// Two readers of one stream, holders of one shared part, wait for
/// data at once: the data wakes both, not only the one that waited last.
#[test]
fn every_holder_that_waits_is_woken() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (_writer, reader) = layer.try_open_bi().expect("a stream");
    let first = IntoShared::<SyncShare>::into_shared(reader);
    let second = first.clone();
    let maximum = NonZeroUsize::new(64).expect("not zero");
    let (first_wakes, first_waker) = counting();
    let (second_wakes, second_waker) = counting();
    for (reader, waker) in [(&first, &first_waker), (&second, &second_waker)] {
        let mut cx = Context::from_waker(waker);
        assert!(
            reader
                .access()
                .poll_read_chunk(&mut None, &mut cx, maximum)
                .is_pending()
        );
    }
    lent(&mut set)
        .on_stream_frame(
            &mut publish,
            EncryptionLevel::OneRtt,
            stream_frame(0, 0, 10),
        )
        .expect("taken");
    assert_eq!((first_wakes.count(), second_wakes.count()), (1, 1));
}

#[test]
fn a_read_without_data_waits_for_a_stream_frame() {
    let (mut set, layer, intake, mut publish) = client(100, 1000);
    let (_writer, reader) = layer.try_open_bi().expect("a stream");
    let (wakes, waker) = counting();
    let maximum = NonZeroUsize::new(64).expect("not zero");
    let mut cx = Context::from_waker(&waker);
    assert!(
        reader
            .access()
            .poll_read_chunk(&mut None, &mut cx, maximum)
            .is_pending()
    );
    lent(&mut set)
        .on_stream_frame(
            &mut publish,
            EncryptionLevel::OneRtt,
            stream_frame(0, 0, 900),
        )
        .expect("taken");
    assert_eq!(wakes.count(), 1);
    intake.published();
    let mut read = 0;
    while let Poll::Ready(chunk) = reader.access().poll_read_chunk(&mut None, &mut cx, maximum) {
        read += chunk.expect("read").expect("data").len();
    }
    assert_eq!(read, 900);
    let published = intake.published();
    assert!(
        published.contains(&StreamIntentKey::MaxStreamData(id(0)))
            && published.contains(&StreamIntentKey::MaxData),
        "what was read is advertised again: {published:?}"
    );
}

#[test]
fn every_wait_ends_with_the_same_end_of_the_layer() {
    let (mut set, layer, _intake, _publish) = client(10, 1000);
    let (writer, reader) = layer.try_open_bi().expect("a stream");
    let mut writer = writer.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let _second = layer.try_open_bi().expect("the second of two");
    let (wakes, waker) = counting();
    let mut open = pin!(layer.open_bi());
    let mut accept = pin!(layer.accept_uni());
    let mut input = Bytes::from(vec![1; 20]);
    assert_eq!(poll_write(&mut writer, &mut input, &waker), Poll::Ready(10));
    assert!(poll_write(&mut writer, &mut input, &waker).is_pending());
    let maximum = NonZeroUsize::new(64).expect("not zero");
    let mut cx = Context::from_waker(&waker);
    assert!(
        reader
            .access()
            .poll_read_chunk(&mut None, &mut cx, maximum)
            .is_pending()
    );
    assert!(poll_once(open.as_mut(), &waker).is_pending());
    assert!(poll_once(accept.as_mut(), &waker).is_pending());

    lent(&mut set).layer_ended(&mut publisher(), idle_end());
    assert_eq!(wakes.count(), 4, "the writer, the reader, open, accept");
    let expected = LayerEndedError::new(idle_end());
    assert!(matches!(
        poll_once(open.as_mut(), &waker),
        Poll::Ready(Err(error)) if error == expected
    ));
    assert!(matches!(
        poll_once(accept.as_mut(), &waker),
        Poll::Ready(Err(error)) if error == expected
    ));
    assert!(matches!(
        Pin::new(&mut writer).poll_write(&mut cx, &mut input, &()),
        Poll::Ready(Err(WriteError::LayerEnded { source })) if source == expected
    ));
    assert!(matches!(
        reader.access().poll_read_chunk(&mut None, &mut cx, maximum),
        Poll::Ready(Err(ReadError::LayerEnded { source })) if source == expected
    ));
    assert!(matches!(
        now(writer.confirmation()),
        Err(source) if source == expected
    ));
}

#[test]
fn write_all_writes_through_a_borrowed_writer_with_other_options() {
    let (_set, layer, _intake, _publish) = client(1000, 1000);
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let mut writer = writer.with_send_options(Urgency::default(), AnyActiveLinkPath);
    {
        let mut borrowed = writer
            .borrow_with_send_options(Urgency::new(1).expect("an urgency"), AnyActiveLinkPath);
        now(borrowed.write_all_unpin(Bytes::from_static(b"head"), ())).expect("written");
    }
    now(writer.write_all_unpin(Bytes::from_static(b"body"), ())).expect("written");
    now(writer.flush()).expect("flushed");
    let sender = &writer.share.part.lock().sender;
    assert_eq!(sender.written_end(), v(8));
}

#[test]
fn a_writer_without_options_writes_with_the_defaults() {
    let (_set, layer, _intake, _publish) = client(1000, 1000);
    let mut writer = layer.try_open_uni().expect("a stream");
    now(writer.write_all_unpin(Bytes::from_static(b"data"), ())).expect("written");
    assert_eq!(writer.share.part.lock().sender.written_end(), v(4));
}

#[test]
fn dropping_the_handles_gives_the_parts_up() {
    let (_set, layer, intake, _publish) = client(1000, 1000);
    let (writer, reader) = layer.try_open_bi().expect("a stream");
    intake.published();
    drop(reader);
    assert!(
        intake
            .published()
            .contains(&StreamIntentKey::StopSending(id(0))),
        "a dropped reader asks the peer to stop"
    );
    drop(writer);
    assert!(
        intake
            .published()
            .contains(&StreamIntentKey::ResetStream(id(0))),
        "an abandoned writer resets the stream"
    );
}

#[test]
fn stop_and_reset_have_their_frames_sent() {
    let (_set, layer, intake, _publish) = client(1000, 1000);
    let (mut writer, mut reader) = layer.try_open_bi().expect("a stream");
    intake.published();
    let code = ApplicationErrorCode::new(v(9));
    reader.stop(code).expect("stopped");
    assert!(
        intake
            .published()
            .contains(&StreamIntentKey::StopSending(id(0)))
    );
    writer.reset(code).expect("reset");
    assert!(
        intake
            .published()
            .contains(&StreamIntentKey::ResetStream(id(0)))
    );
    assert!(matches!(
        writer.poll_confirmed(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ));
}

/// A writer on one stream and a reader on another, each on its own thread,
/// while the driver's side takes frames of a third stream and of the
/// reader's: none waits on the others for good.
#[test]
fn the_application_and_the_driver_take_the_locks_without_deadlock() {
    const ROUNDS: u32 = 200;
    const LEN: usize = 10;
    let (mut set, layer, _intake, mut publish) = client_receiving(1_000_000, 1_000_000, 1_000_000);
    let (writer, _) = layer.try_open_bi().expect("stream 0");
    let (_, mut reader) = layer.try_open_bi().expect("stream 4");
    let mut writer = writer.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let (done, finished) = mpsc::channel();
    let writing = {
        let done = done.clone();
        thread::spawn(move || {
            for _ in 0..ROUNDS {
                block_on(writer.write_all_unpin(Bytes::from(vec![1; LEN]), ())).expect("written");
            }
            done.send("writer").expect("the test waits");
        })
    };
    let reading = thread::spawn(move || {
        let mut read = 0;
        while read < ROUNDS as usize * LEN {
            let chunk = block_on(reader.read_chunk_unpin(NonZeroUsize::new(64).expect("not zero")))
                .expect("read")
                .expect("data")
                .chunk;
            read += chunk.len();
        }
        done.send("reader").expect("the test waits");
    });
    for round in 0..ROUNDS {
        let offset = round * LEN as u32;
        lent(&mut set)
            .on_stream_frame(
                &mut publish,
                EncryptionLevel::OneRtt,
                stream_frame(4, offset, LEN),
            )
            .expect("stream 4");
        lent(&mut set)
            .on_stream_frame(
                &mut publish,
                EncryptionLevel::OneRtt,
                stream_frame(1, offset, LEN),
            )
            .expect("stream 1");
        lent(&mut set)
            .on_max_stream_data(&mut publish, max_stream_data(0, 1_000_000 + round))
            .expect("stream 0");
    }
    for _ in 0..2 {
        finished
            .recv_timeout(Duration::from_secs(20))
            .expect("both threads finish");
    }
    writing.join().expect("the writer");
    reading.join().expect("the reader");
}

#[test]
fn an_owned_accept_goes_to_another_thread() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let accept = layer.accept_uni();
    drop(layer);
    let accepting = thread::spawn(move || block_on(accept).map(|reader| reader.stream_id));
    lent(&mut set)
        .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, stream_frame(3, 0, 4))
        .expect("taken");
    let accepted = accepting.join().expect("the accepting thread");
    assert_eq!(accepted.expect("accepted"), id(3));
}

/// A server's reader tells whether its stream had data in 0-RTT packets,
/// by the encryption level of the packets its STREAM frames came in
/// (application-handles «0-RTT 里到的数据怎样标出»): stream 0 had its first
/// bytes in 1-RTT and later ones in 0-RTT, which arrived late, and is
/// marked; stream 4 had all of its data in 1-RTT, and is not. The mark
/// stays.
#[test]
fn a_servers_reader_tells_whether_its_stream_had_data_in_zero_rtt_packets() {
    let (mut set, layer, _intake, mut publish) = server(100, 1000);
    lent(&mut set)
        .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, stream_frame(0, 5, 5))
        .expect("taken");
    lent(&mut set)
        .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, stream_frame(4, 0, 5))
        .expect("taken");
    let (_writer, mut zero_rtt) = now(layer.accept_bi()).expect("stream 0");
    let (_writer, one_rtt) = now(layer.accept_bi()).expect("stream 4");
    assert_eq!(zero_rtt.stream_id, id(0));
    assert!(
        !zero_rtt.received_zero_rtt(),
        "nothing came in 0-RTT packets yet"
    );
    lent(&mut set)
        .on_stream_frame(
            &mut publish,
            EncryptionLevel::ZeroRtt,
            stream_frame(0, 0, 5),
        )
        .expect("taken");
    assert!(zero_rtt.received_zero_rtt());
    assert!(!one_rtt.received_zero_rtt());
    let chunk = now(zero_rtt.read_chunk_unpin(NonZeroUsize::new(16).expect("not zero")))
        .expect("read")
        .expect("data")
        .chunk;
    // The page buffer hands out contiguous data, not frames.
    assert_eq!(*chunk, [7; 10], "the data of both frames");
    assert!(zero_rtt.received_zero_rtt(), "the mark stays");
}

#[test]
fn the_drivers_panic_ends_every_wait_and_changes_no_stream() {
    // each stream may take 10 bytes, the connection 15
    let (mut set, layer, intake, _publish) = client(10, 15);
    let (writer, mut reader) = layer.try_open_bi().expect("a stream");
    let mut writer = writer.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let (second, _second_reader) = layer.try_open_bi().expect("the second of two");
    let mut second = second.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let (wakes, waker) = counting();
    let mut open = pin!(layer.open_bi());
    let mut accept = pin!(layer.accept_uni());
    let mut input = Bytes::from(vec![1; 20]);
    assert_eq!(poll_write(&mut writer, &mut input, &waker), Poll::Ready(10));
    assert!(
        poll_write(&mut writer, &mut input, &waker).is_pending(),
        "the stream's limit holds it"
    );
    let mut other = Bytes::from(vec![2; 20]);
    assert_eq!(poll_write(&mut second, &mut other, &waker), Poll::Ready(5));
    assert!(
        poll_write(&mut second, &mut other, &waker).is_pending(),
        "the connection's credit holds it"
    );
    let maximum = NonZeroUsize::new(64).expect("not zero");
    let mut cx = Context::from_waker(&waker);
    assert!(
        reader
            .access()
            .poll_read_chunk(&mut None, &mut cx, maximum)
            .is_pending()
    );
    assert!(poll_once(open.as_mut(), &waker).is_pending());
    assert!(poll_once(accept.as_mut(), &waker).is_pending());
    intake.published();

    lent(&mut set).driver_panicked(idle_end());
    assert_eq!(
        wakes.count(),
        5,
        "both writers, the reader, open and accept"
    );
    let expected = LayerEndedError::new(idle_end());
    assert!(matches!(
        poll_once(open.as_mut(), &waker),
        Poll::Ready(Err(error)) if error == expected
    ));
    assert!(matches!(
        poll_once(accept.as_mut(), &waker),
        Poll::Ready(Err(error)) if error == expected
    ));
    for writer in [&mut writer, &mut second] {
        assert!(matches!(
            Pin::new(&mut *writer).poll_write(&mut cx, &mut input, &()),
            Poll::Ready(Err(WriteError::LayerEnded { source })) if source == expected
        ));
    }
    assert!(matches!(
        reader.access().poll_read_chunk(&mut None, &mut cx, maximum),
        Poll::Ready(Err(ReadError::LayerEnded { source })) if source == expected
    ));
    assert!(matches!(
        now(writer.confirmation()),
        Err(source) if source == expected
    ));
    assert!(matches!(
        now(writer.flush()),
        Err(FlushError::LayerEnded { source }) if source == expected
    ));
    assert!(matches!(
        writer.close(),
        Err(CloseError::LayerEnded { source }) if source == expected
    ));
    assert!(matches!(
        writer.reset(ApplicationErrorCode::new(v(1))),
        Err(ResetError::LayerEnded { source }) if source == expected
    ));
    assert!(matches!(
        reader.stop(ApplicationErrorCode::new(v(1))),
        Err(StopError::LayerEnded { source }) if source == expected
    ));
    assert!(matches!(
        layer.try_open_uni(),
        Err(TryOpenStreamError::LayerEnded { source }) if source == expected
    ));

    // the mark changed no state machine: the parts did not hear of the
    // layer's end, the set did not end, and nothing was published
    {
        let end = writer.share.part.lock();
        assert!(!end.sender.is_connection_closed());
        assert!(matches!(
            end.sender.end_state(),
            sakuya_stream_v1::send::SendEndState::Open
        ));
        assert_eq!(end.sender.written_end(), v(10));
    }
    assert!(lock(&set.shared.set).end.is_none());
    assert!(!lock(&set.shared.connection_receive).ended);
    drop((writer, reader));
    assert_eq!(
        intake.published(),
        [],
        "neither the operations nor dropping the handles published"
    );
    // a second panic's mark keeps the first end
    lent(&mut set).driver_panicked(LayerEnd::ZeroRttRejected);
    assert_eq!(set.shared.panic_end(), Some(&idle_end()));
}
