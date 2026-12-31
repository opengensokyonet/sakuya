use super::*;
// ---- giving a loan back ----

/// A write waits while the storage lent for another takes all that the peer
/// allows of the stream; the storage comes back with less in it.
pub(super) fn giving_a_loan_back_wakes_who_waits_to_write<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let (mut writer, _) = harness.writer();
    let mut other = writer.clone();
    let waiting = Task::new(&harness);
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let write = |writer: &mut Writer<S>| {
        let mut input = Bytes::from_static(b"w");
        write_segment::<Writer<S>>(&mut visit(writer, &options), &mut waiting.cx(), &mut input)
    };

    events_panic(PanicsAt::Appended, || {
        lend_segment::<Writer<S>, _, _>(
            &mut visit(&mut writer, &options),
            &mut Context::from_waker(Waker::noop()),
            NonZeroUsize::new(100).expect("not zero"),
            |lent| {
                assert!(write(&mut other).is_pending());
                lent.buffer().put_bytes(1, 10);
                Ok::<_, ()>(10)
            },
        )
        .is_ready()
    });

    // with no panic of the driver, as for what the application ends
    waiting.assert_woken("to write");
    assert!(matches!(write(&mut other), Poll::Ready(Ok(_))));
}

/// A view holds one byte in storage lent to it, and a close of the stream
/// waits for that. The view writes `more` bytes, if any, before it is
/// dropped, either of which gives the storage back. The receiver panics at
/// each question of it in turn and at every one after: the byte and the FIN
/// are sent all the same.
pub(super) fn the_loan_comes_back_wherever_the_receiver_panics<S: ComparedSet>(more: usize) {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let write = |view: &mut (
        <Writer<S> as nitori_call::ReceiverFamily>::ReceiverView<'_>,
        TestOptions,
    ),
                 len| {
        let mut idle = Context::from_waker(Waker::noop());
        write_segment::<Writer<S>>(view, &mut idle, &mut Bytes::from(vec![7; len]))
    };
    for asked in 0.. {
        let harness = Harness::<S>::new();
        let (mut writer, stream) = harness.writer();
        let mut closing = writer.clone();
        let size = Task::new(&harness);
        let mut view = visit(&mut writer, &options);
        assert!(matches!(write(&mut view, 1), Poll::Ready(Ok(_))));
        closing.close().expect("the stream is open");
        assert!(closing.poll_final_size(&mut size.cx()).is_pending());

        PANICS_AT.set(Some(PanicsAt::Asked(asked)));
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            if more > 0 {
                // the stream was closed: it takes nothing more
                let _ = write(&mut view, more);
            }
            drop(view);
        }));
        PANICS_AT.set(None);

        size.assert_woken("for the final size");
        assert!(matches!(
            closing.poll_final_size(&mut size.cx()),
            Poll::Ready(Ok(end)) if end == v(1)
        ));
        let stream_id = StreamId::from(v(stream));
        let published = harness.published();
        assert!(
            published.contains(&StreamIntentKey::Stream(stream_id)),
            "after {asked} questions only {published:?} is to be sent"
        );
        let whole = Read::Stream {
            stream: stream_id,
            offset: v(0),
            len: 1,
            fin: true,
        };
        assert_eq!(harness.send(stream), [whole]);
        if unwound.is_ok() {
            assert!(asked > 0, "the receiver is asked");
            return;
        }
    }
}

pub(super) fn a_view_dropped_gives_its_loan_back_wherever_the_receiver_panics<S: ComparedSet>() {
    the_loan_comes_back_wherever_the_receiver_panics::<S>(0);
}

/// More bytes than a view takes room for are written behind what it holds.
pub(super) fn a_write_gives_the_loan_before_back_wherever_the_receiver_panics<S: ComparedSet>() {
    the_loan_comes_back_wherever_the_receiver_panics::<S>(2000);
}

/// The view is made, written through and dropped where the receiver panics,
/// so that a panic in the first write would drop it as that unwinds. What the
/// write was granted beyond its byte is there for another stream again.
pub(super) fn a_view_unwound_past_gives_its_loan_back<S: ComparedSet>() {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    for asked in 0.. {
        let harness = Harness::<S>::with_credit(100, 200);
        let (mut writer, stream) = harness.writer();
        let (mut other, _) = harness.writer();
        let write = |writer: &mut Writer<S>, len| {
            let mut idle = Context::from_waker(Waker::noop());
            let mut input = Bytes::from(vec![7; len]);
            write_segment::<Writer<S>>(&mut visit(writer, &options), &mut idle, &mut input)
        };

        PANICS_AT.set(Some(PanicsAt::Asked(asked)));
        let unwound = catch_unwind(AssertUnwindSafe(|| write(&mut writer, 1)));
        PANICS_AT.set(None);

        assert!(matches!(
            harness.send(stream)[..],
            [Read::Stream { len: 1, .. }]
        ));
        assert!(matches!(
            write(&mut other, 99),
            Poll::Ready(Ok(report)) if report.new_bytes == v(99)
        ));
        if unwound.is_ok() {
            assert!(asked > 0, "the receiver is asked");
            return;
        }
    }
}

/// Write `len` bytes through `view`, with `waker` to wait with.
pub(super) fn write_with<S: ComparedSet>(
    view: &mut (
        <Writer<S> as nitori_call::ReceiverFamily>::ReceiverView<'_>,
        TestOptions,
    ),
    waker: &Waker,
    len: usize,
) -> bool {
    let mut input = Bytes::from(vec![7; len]);
    match write_segment::<Writer<S>>(view, &mut Context::from_waker(waker), &mut input) {
        Poll::Ready(written) => written.is_ok_and(|report| report.new_bytes > v(0)),
        Poll::Pending => false,
    }
}

/// What a view wrote is published for the first time as it gives its loan
/// back. The publisher panics there, and the receiver would at the byte: only
/// one of them is called, and what the loan held beyond the byte is free.
pub(super) fn the_publisher_panics_where_the_receiver_would<S: ComparedSet>() {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let harness = Harness::<S>::with_credit(100, 200);
    let (mut writer, stream) = harness.writer();
    let (mut other, _) = harness.writer();
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<S>(&mut view, Waker::noop(), 1));

    PANICS_AT.set(Some(PanicsAt::Appended));
    publisher_panics(|| drop(view));
    PANICS_AT.set(None);

    assert!(matches!(
        harness.send(stream)[..],
        [Read::Stream { len: 1, .. }]
    ));
    let mut view = visit(&mut other, &options);
    assert!(write_with::<S>(&mut view, Waker::noop(), 99));
}

/// Two views of one stream hold a byte each. The receiver panics at every
/// byte it hears of: at that of the view dropped first, whose panic drops the
/// other. Both bytes are published and sent.
pub(super) fn views_unwound_past_as_the_receiver_panics_give_their_loans_back<S: ComparedSet>() {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let harness = Harness::<S>::with_credit(1 << 20, 1 << 20);
    let (mut writer, stream) = harness.writer();
    let mut second = writer.clone();

    events_panic(PanicsAt::Appended, || {
        let mut one = visit(&mut writer, &options);
        let mut two = visit(&mut second, &options);
        assert!(write_with::<S>(&mut one, Waker::noop(), 1));
        assert!(write_with::<S>(&mut two, Waker::noop(), 1));
        drop(two);
        drop(one);
    });

    let key = StreamIntentKey::Stream(StreamId::from(v(stream)));
    assert!(harness.published().contains(&key));
    let sent: usize = harness
        .send(stream)
        .iter()
        .map(|frame| match frame {
            Read::Stream { len, .. } => *len,
            _ => 0,
        })
        .sum();
    assert_eq!(sent, 2);
}

/// A write too long for a loan waits for the credit of the connection, which
/// comes; polled again with another waker, it takes its data, at which the
/// receiver panics. The stream keeps neither waker.
pub(super) fn a_write_that_took_data_waits_no_more_where_the_receiver_panics<S: ComparedSet>() {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let harness = Harness::<S>::with_credit(10, 5000);
    let (mut other, _) = harness.writer();
    let mut writer: Writer<S> = nitori_sync::IntoShared::into_shared(harness.open_uni());
    assert!(write_with::<S>(
        &mut visit(&mut other, &options),
        Waker::noop(),
        10
    ));
    let waiting = Counted::new();
    assert!(!write_with::<S>(
        &mut visit(&mut writer, &options),
        waiting.cx().waker(),
        2000
    ));
    assert!(waiting.kept());
    harness.more_data(5000);

    events_panic(PanicsAt::Appended, || {
        write_with::<S>(&mut visit(&mut writer, &options), Waker::noop(), 2000)
    });

    assert!(!waiting.kept(), "the write that took its data still waits");
}

/// A view holds a byte, and gives its loan back, at which the receiver panics,
/// for a write too long for it, with the waker of `waiting`.
pub(super) fn the_receiver_panics_as_a_write_waits<S: ComparedSet>(
    writer: &mut Writer<S>,
    waiting: &Task,
) {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(writer, &options);
    assert!(write_with::<S>(&mut view, Waker::noop(), 1));
    events_panic(PanicsAt::Appended, || {
        write_with::<S>(&mut view, waiting.cx().waker(), 2000)
    });
}

/// The send buffer has room for a byte of each of two streams, and none for the
/// write that gives the loan back. It waits for some all the same, and is woken
/// for what the other stream gives back.
pub(super) fn a_write_waits_for_room_where_the_receiver_panics<S: ComparedSet>() {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let room = 2 * (SharedSendBufferBudget::PIECE_OVERHEAD + 1);
    let limit = SendBufferLimit::Fixed(NonZeroUsize::new(room).expect("not zero"));
    let harness = Harness::<S>::with_limits(1000, limit);
    let (mut other, stream) = harness.writer();
    let mut writer: Writer<S> = harness.open_uni().into_shared();
    assert!(write_with::<S>(
        &mut visit(&mut other, &options),
        Waker::noop(),
        1
    ));
    let waiting = Task::new(&harness);

    the_receiver_panics_as_a_write_waits::<S>(&mut writer, &waiting);

    harness.send_and_acknowledge(stream);
    waiting.assert_woken("for room in the send buffer");
}

/// The write that gives the loan back finds no credit of the connection left.
/// It waits for some all the same, and the peer is told.
pub(super) fn a_write_waits_for_the_connection_where_the_receiver_panics<S: ComparedSet>() {
    let harness = Harness::<S>::with_credit(1, 5000);
    let (mut writer, _) = harness.writer();
    let waiting = Task::new(&harness);

    the_receiver_panics_as_a_write_waits::<S>(&mut writer, &waiting);

    let published = harness.published();
    assert!(
        published.contains(&StreamIntentKey::DataBlocked),
        "only {published:?} is to be sent"
    );
    harness.more_data(5000);
    waiting.assert_woken("for the credit of the connection");
}

/// The read to the end of a stream of the peer leaves it done. The receiver
/// panics at the state that read leaves the stream in, and nothing else is
/// done with the stream: the peer may open another all the same.
pub(super) fn a_stream_is_reclaimed_before_the_receiver_panics_at_its_last_change<
    S: ComparedSet,
>() {
    let harness = Harness::<S>::new();
    let mut reader: Reader<S> = harness.reader(0);
    harness.data(PEER_UNI, 10, 5, true);
    let data = Task::new(&harness);
    harness.published();

    events_panic(PanicsAt::Changed, || {
        while matches!(read(&mut reader, &data), Some(Ok(1..))) {}
    });

    let published = harness.published();
    assert!(
        published
            .iter()
            .any(|key| matches!(key, StreamIntentKey::MaxStreams(_))),
        "only {published:?} is to be sent"
    );
}

/// A long input that panics when its bytes are asked for.
pub(super) struct PanickingInput;

impl Buf for PanickingInput {
    fn remaining(&self) -> usize {
        20_000
    }

    fn chunk(&self) -> &[u8] {
        panic!("the input panics")
    }

    fn advance(&mut self, _: usize) {
        panic!("the input panics")
    }
}

/// A view gives its loan back for a write too long for it, whose input
/// panics: the byte the loan held is published and sent.
pub(super) fn what_was_written_before_an_input_that_panics_is_sent<S: ComparedSet>() {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let harness = Harness::<S>::with_credit(1 << 20, 1 << 20);
    let (mut writer, stream) = harness.writer();

    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let mut view = visit(&mut writer, &options);
        assert!(write_with::<S>(&mut view, Waker::noop(), 1));
        let cx = &mut Context::from_waker(Waker::noop());
        let _ = write_segment::<Writer<S>>(&mut view, cx, &mut PanickingInput);
    }));
    assert!(unwound.is_err());

    let key = StreamIntentKey::Stream(StreamId::from(v(stream)));
    assert!(harness.published().contains(&key));
    assert!(matches!(
        harness.send(stream)[..],
        [Read::Stream { len: 1, .. }]
    ));
}

/// Dropping the last reader releases what it left unread, and leaves the
/// stream done. The publisher panics at the MAX_DATA that makes due: the
/// stream is reclaimed all the same, and its MAX_STREAMS is published with
/// the next change of what the connection sends about its streams.
#[test]
pub(super) fn a_stream_is_reclaimed_as_the_publisher_panics() {
    let harness = Harness::<Locked>::with_credit(100, 100);
    let reader = harness.reader(0);
    harness.data(PEER_UNI, 10, 50, true);
    harness.published();

    publisher_panics(|| drop(reader));
    assert!(harness.published().is_empty());

    drop(harness.open_uni());
    let published = harness.published();
    assert!(
        published
            .iter()
            .any(|key| matches!(key, StreamIntentKey::MaxStreams(_))),
        "only {published:?} is to be sent"
    );
}

/// The publisher left a state change on the part. A write refused at the
/// entrance must not give it to the receiver.
#[test]
pub(super) fn a_write_after_the_driver_panicked_leaves_old_events_alone() {
    SENT_AFTER_CLOSE.set(Some(ApplicationErrorCode::new(v(7))));
    let harness = Harness::<Locked>::new();
    let (mut writer, stream) = harness.writer();
    SENT_AFTER_CLOSE.set(None);
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    assert!(write_with::<Locked>(
        &mut visit(&mut writer, &options),
        Waker::noop(),
        10
    ));
    writer.close().expect("the stream is open");
    publisher_panics(|| harness.send(stream));
    harness.end(true);

    CHANGES.take();
    PANICS_AT.set(Some(PanicsAt::Asked(0)));
    let result = write_segment::<Writer<Locked>>(
        &mut visit(&mut writer, &options),
        &mut Context::from_waker(Waker::noop()),
        &mut Bytes::from_static(b"x"),
    );
    PANICS_AT.set(None);
    assert!(matches!(
        result,
        Poll::Ready(Err(WriteError::LayerEnded { .. }))
    ));
    assert!(CHANGES.take().is_empty());
}

/// The next loan has room for only one of two bytes. The direct write
/// takes that byte and tells the peer before the old loan is reported.
pub(super) fn a_short_write_finishes_before_the_previous_loan_is_reported<S: ComparedSet>() {
    let harness = Harness::<S>::with_credit(1000, 2);
    let (mut writer, stream) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<S>(&mut view, Waker::noop(), 1));
    let mut input = Bytes::from_static(b"ab");
    events_panic(PanicsAt::Appended, || {
        write_segment::<Writer<S>>(
            &mut view,
            &mut Context::from_waker(Waker::noop()),
            &mut input,
        )
    });
    assert_eq!(&input[..], b"b");
    let id = StreamId::from(v(stream));
    assert!(
        harness
            .published()
            .contains(&StreamIntentKey::StreamDataBlocked(id))
    );
}

/// The intake releases its hold just after the part was unlocked, before
/// the writer registers with the connection. Run another share then.
#[test]
pub(super) fn another_write_cannot_report_a_loan_before_the_credit_wait() {
    let harness = Harness::<Locked>::with_credit(1, 5000);
    let (_writer, waiting) = interleave_empty_write(&harness);
    assert!(harness.published().contains(&StreamIntentKey::DataBlocked));
    harness.more_data(5000);
    assert!(waiting.woken() > 0);
    assert!(APPENDED.take().is_empty());
}

#[test]
pub(super) fn another_write_cannot_report_a_loan_before_the_budget_wait() {
    let room = 2 * (SharedSendBufferBudget::PIECE_OVERHEAD + 1);
    let limit = SendBufferLimit::Fixed(NonZeroUsize::new(room).expect("not zero"));
    let harness = Harness::<Locked>::with_limits(1000, limit);
    let (mut other, stream) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    assert!(write_with::<Locked>(
        &mut visit(&mut other, &options),
        Waker::noop(),
        1
    ));
    let (_writer, waiting) = interleave_empty_write(&harness);
    harness.send_and_acknowledge(stream);
    assert!(waiting.woken() > 0);
    assert!(APPENDED.take().is_empty());
}

pub(super) fn interleave_empty_write(harness: &Harness<Locked>) -> (Writer<Locked>, Counted) {
    let (mut writer, _) = harness.writer();
    let mut other = writer.clone();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<Locked>(&mut view, Waker::noop(), 1));
    let waiting = Counted::new();
    APPENDED.take();
    let ran = Rc::new(Cell::new(false));
    let mark = ran.clone();
    Intake::on_release(move || {
        let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
        let result = write_segment::<Writer<Locked>>(
            &mut visit(&mut other, &options),
            &mut Context::from_waker(Waker::noop()),
            &mut Bytes::new(),
        );
        assert!(matches!(result, Poll::Ready(Ok(report)) if report.new_bytes == v(0)));
        assert!(APPENDED.take().is_empty());
        mark.set(true);
    });
    assert!(
        write_segment::<Writer<Locked>>(
            &mut view,
            &mut waiting.cx(),
            &mut Bytes::from(vec![1; 2000])
        )
        .is_pending()
    );
    assert!(ran.get());
    assert!(waiting.kept());
    assert_eq!(APPENDED.take(), [0]);
    drop(view);
    (writer, waiting)
}

/// A replacement loan that fits keeps its bytes even when the event for
/// the old loan unwinds the write.
pub(super) fn a_write_into_a_new_loan_precedes_the_previous_loans_event<S: ComparedSet>() {
    let harness = Harness::<S>::with_credit(5000, 5000);
    let (mut writer, _) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<S>(&mut view, Waker::noop(), 1000));
    let mut input = Bytes::from(vec![9; 100]);
    events_panic(PanicsAt::Appended, || {
        write_segment::<Writer<S>>(
            &mut view,
            &mut Context::from_waker(Waker::noop()),
            &mut input,
        )
    });
    assert!(input.is_empty());
}

/// The peer grants credit between unlocking and registering. The first
/// event waits for both the frame and the successful retry.
#[test]
pub(super) fn a_credit_retry_releases_both_moves_in_order() {
    let harness = Rc::new(Harness::<Locked>::with_credit(1, 5000));
    let (mut writer, _) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<Locked>(&mut view, Waker::noop(), 1));
    APPENDED.take();
    let peer = harness.clone();
    Intake::on_release(move || {
        peer.more_data(5000);
        assert!(APPENDED.take().is_empty());
    });
    assert!(write_with::<Locked>(&mut view, Waker::noop(), 2000));
    assert_eq!(APPENDED.take(), [0, 1]);
    assert!(!harness.published().contains(&StreamIntentKey::DataBlocked));
}

/// Unlike a write refused from the outset, this one has returned a loan.
#[test]
pub(super) fn a_layer_end_during_registration_releases_the_move() {
    let harness = Harness::<Locked>::with_credit(1, 5000);
    let (mut writer, _) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<Locked>(&mut view, Waker::noop(), 1));
    APPENDED.take();
    Intake::on_release(move || harness.end(true));
    let result = write_segment::<Writer<Locked>>(
        &mut view,
        &mut Context::from_waker(Waker::noop()),
        &mut Bytes::from(vec![1; 2000]),
    );
    assert!(matches!(
        result,
        Poll::Ready(Err(WriteError::LayerEnded { .. }))
    ));
    assert_eq!(APPENDED.take(), [0]);
}

/// Unwinding leaves the events ready for the next change, without
/// calling the receiver in the middle of a publisher's panic.
#[test]
pub(super) fn unwinding_a_credit_wait_leaves_the_move_ready() {
    let harness = Harness::<Locked>::with_credit(2, 5000);
    let (mut writer, _) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    // Publish STREAM first so that only DATA_BLOCKED needs a new ticket.
    assert!(write_with::<Locked>(
        &mut visit(&mut writer, &options),
        Waker::noop(),
        1
    ));
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<Locked>(&mut view, Waker::noop(), 1));
    APPENDED.take();
    let waiting = Counted::new();
    publisher_panics(|| write_with::<Locked>(&mut view, waiting.cx().waker(), 2000));
    assert!(waiting.kept());
    assert!(APPENDED.take().is_empty());
    harness.more_data(5000);
    assert!(waiting.woken() > 0);
    assert!(write_with::<Locked>(&mut view, Waker::noop(), 2000));
    assert_eq!(APPENDED.take(), [1, 2]);
}
