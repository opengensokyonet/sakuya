//! Unwinding while a write holds back events or a stream is reclaimed.

use super::super::final_size::Receiving;
use super::*;
use crate::v1::streams::comparison_tests::{TestOptions, lend_segment, visit, write_segment};
use crate::v1::streams::{
    StreamSet as _,
    frame_release_tests::{
        BEFORE_RECLAIM, MAX_STREAMS_PANICS, PUBLISHER_CALLED_WHILE_UNWINDING, WITHDRAW_PANICS,
    },
    locked::tests::{
        BEFORE_DROP_CHANGE, is_reclaimed, lent, receiver_retained, sender_backlog, written_through,
    },
    send::{ResetStreamSummary, StreamSetFrameSummary, StreamSummary},
};
use sakuya_stream_v1::send::{SendStreamState::*, SendTerminalState};

thread_local! {
    static RECEIVED_WHILE_UNWINDING: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn note_receiver_call() {
    if std::thread::panicking() {
        RECEIVED_WHILE_UNWINDING.set(true);
    }
}

fn start() {
    APPENDED.take();
    CHANGES.take();
    RECEIVED_WHILE_UNWINDING.set(false);
    PUBLISHER_CALLED_WHILE_UNWINDING.set(false);
}

fn check_callbacks() {
    assert_eq!(
        (
            RECEIVED_WHILE_UNWINDING.take(),
            PUBLISHER_CALLED_WHILE_UNWINDING.take()
        ),
        (false, false),
        "(receiver, publisher) called during unwinding"
    );
}

fn fill<S: ComparedSet>(
    view: &mut (
        <Writer<S> as nitori_call::ReceiverFamily>::ReceiverView<'_>,
        TestOptions,
    ),
    before_panic: impl FnOnce(),
) {
    let _ = lend_segment::<Writer<S>, _, _>(
        view,
        &mut Context::from_waker(Waker::noop()),
        NonZeroUsize::MIN,
        |_| -> Result<(), ()> {
            before_panic();
            panic!("the fill panics")
        },
    );
}

fn catch_fill(run: impl FnOnce()) {
    let panic = catch_unwind(AssertUnwindSafe(run)).expect_err("the fill ran");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"the fill panics"));
    check_callbacks();
}

fn supply_reset<S: ComparedSet>(h: &Harness<S>, id: StreamId) -> StreamSetFrameSummary {
    let frames = h.drive(|set, publish| {
        written_through(set, publish, StreamIntentKey::ResetStream(id), 100, true)
    });
    let [Read::ResetStream { stream, final_size }] = frames[..] else {
        panic!("expected one reset, got {frames:?}");
    };
    assert_eq!(stream, id);
    StreamSetFrameSummary::ResetStream(ResetStreamSummary {
        stream_id: stream,
        final_size,
        reliable_size: v(0),
        acknowledged_state: SendTerminalState::ResetRecvd,
    })
}

fn send_reset<S: ComparedSet>(h: &Harness<S>, id: StreamId) {
    let summary = supply_reset(h, id);
    h.drive(|set, publish| set.on_frame_delivered(publish, summary));
}

fn reset_during_fill<S: ComparedSet>(
    h: &Harness<S>,
    stream: u32,
    view: &mut (
        <Writer<S> as nitori_call::ReceiverFamily>::ReceiverView<'_>,
        TestOptions,
    ),
) {
    assert!(write_with::<S>(view, Waker::noop(), 1));
    h.more_data(5000);
    fill::<S>(view, || {
        assert!(matches!(
            h.send(stream)[..],
            [Read::Stream {
                len: 1,
                fin: false,
                ..
            }]
        ));
        h.stop_sending(stream);
        send_reset(h, StreamId::from(v(stream)));
        assert!(APPENDED.take().is_empty());
        assert!(CHANGES.take().is_empty());
    });
}

fn check_reset() {
    assert_eq!(APPENDED.take(), [0]);
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(Send)),
            sending(Send, Some(ResetSent)),
            sending(ResetSent, Some(ResetRecvd)),
            sending(ResetRecvd, None),
        ]
    );
}

fn reclaimed<S: ComparedSet>(keep_view: bool) -> (Harness<S>, Writer<S>) {
    let h = Harness::<S>::with_credit(1, 5000);
    let (mut writer, stream) = h.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    start();
    let mut view = visit(&mut writer, &options);
    if keep_view {
        catch_fill(|| reset_during_fill::<S>(&h, stream, &mut view));
        drop(view);
        APPENDED.with_borrow(|moves| assert_eq!(moves, &[0]));
    } else {
        catch_fill(|| {
            let mut view = view;
            reset_during_fill::<S>(&h, stream, &mut view);
        });
    }
    (h, writer)
}

fn finish_owned(keep_view: bool) {
    let (h, writer) = reclaimed::<Owned>(keep_view);
    drop(writer);
    h.end(false);
    check_reset();
}

fn finish_locked(keep_view: bool) {
    let (h, writer) = reclaimed::<Locked>(keep_view);
    h.end(false);
    drop(writer);
    check_reset();
}

#[test]
fn dropping_the_owned_view_after_the_fill_reports_the_reclaim() {
    finish_owned(true);
}

#[test]
fn dropping_the_locked_view_after_the_fill_reports_the_reclaim() {
    finish_locked(true);
}

#[test]
fn the_last_owned_writer_reports_the_reclaim_if_the_view_unwound() {
    finish_owned(false);
}

#[test]
fn the_last_locked_writer_reports_the_reclaim_after_layer_end_if_the_view_unwound() {
    finish_locked(false);
}

#[test]
fn the_reset_ack_races_with_an_unwinding_locked_view() {
    use std::sync::mpsc::channel;

    let h = Harness::<Locked>::with_credit(5000, 5000);
    let writer = h.open_uni();
    let id = StreamId::from(v(2));
    start();
    let (reached, step) = channel();
    let (resume, wait) = channel();
    let writing = std::thread::spawn(move || {
        let mut writer = nitori_sync::IntoShared::<nitori_sync::LocalShare>::into_shared(writer);
        let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
        start();
        catch_fill(|| {
            let mut view = visit(&mut writer, &options);
            assert!(write_with::<Locked>(&mut view, Waker::noop(), 1024));
            fill::<Locked>(&mut view, || {
                reached.send(()).unwrap();
                wait.recv().unwrap();
                // Wait for the ACK just before taking the lock for the
                // return. Never assert on the unwinding stack.
                BEFORE_DROP_CHANGE.set(Some(Box::new(move || {
                    let _ = reached.send(());
                    let _ = wait.recv();
                })));
            });
        });
        assert!(APPENDED.take().is_empty());
        assert!(CHANGES.take().is_empty());
        drop(writer);
        (APPENDED.take(), CHANGES.take())
    });

    step.recv().expect("filling");
    let sent = h.drive(|set, publish| {
        written_through(set, publish, StreamIntentKey::Stream(id), 1200, true)
    });
    assert!(matches!(
        sent[..],
        [Read::Stream {
            len: 1024,
            fin: false,
            ..
        }]
    ));
    h.stop_sending(2);
    let reset = supply_reset(&h, id);
    assert!(APPENDED.take().is_empty());
    assert!(CHANGES.take().is_empty());
    resume.send(()).unwrap();
    step.recv().expect("returning the loan");
    // The ACK has marked the part done and unlocked it. Do not
    // reclaim on this thread until the other thread has unwound.
    let observed = Rc::new(Cell::new(None));
    let result = observed.clone();
    Intake::on_nested_hold(move || {
        resume.send(()).unwrap();
        result.set(Some(writing.join()));
    });
    h.drive(|set, publish| lent(set).on_frame_delivered(publish, reset));
    let (moves, changes) = observed
        .take()
        .expect("ACK reached reclaim")
        .expect("the writer unwound");
    // Dropping the writer after catch can give only the old prefix.
    assert_eq!(moves, [0]);
    assert_eq!(
        changes,
        [sending(Ready, Some(Send)), sending(Send, Some(ResetSent))]
    );
    h.end(false);
    assert!(APPENDED.take().is_empty());
    assert_eq!(
        CHANGES.take(),
        [
            sending(ResetSent, Some(ResetRecvd)),
            sending(ResetRecvd, None)
        ]
    );
}

#[test]
fn an_empty_locked_view_unwinds_without_holding_wakes() {
    let h = Harness::<Locked>::with_credit(1, 5000);
    let (mut writer, stream) = h.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    start();
    catch_fill(|| {
        let mut view = visit(&mut writer, &options);
        assert!(write_with::<Locked>(&mut view, Waker::noop(), 1));
        h.more_data(5000);
        fill::<Locked>(&mut view, || {
            h.send_and_acknowledge(stream);
            h.published();
        });
    });
    assert!(h.published().is_empty());
    drop(writer);
    assert_eq!(APPENDED.take(), [0]);
}

#[test]
fn layer_end_reports_the_move_when_the_last_locked_writer_unwound() {
    let h = Harness::<Locked>::with_credit(5000, 5000);
    let (writer, _) = h.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    start();
    catch_fill(|| {
        let mut writer = writer;
        let mut view = visit(&mut writer, &options);
        assert!(write_with::<Locked>(&mut view, Waker::noop(), 1024));
        fill::<Locked>(&mut view, || {});
    });
    assert!(APPENDED.take().is_empty());
    h.end(false);
    assert_eq!(APPENDED.take(), [0]);
}

#[test]
fn layer_end_reports_the_reclaim_when_the_last_locked_writer_unwound() {
    let h = Harness::<Locked>::with_credit(1, 5000);
    let (writer, stream) = h.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    start();
    catch_fill(|| {
        let mut writer = writer;
        let mut view = visit(&mut writer, &options);
        reset_during_fill::<Locked>(&h, stream, &mut view);
    });
    assert!(h.drive(|set, _| is_reclaimed(set, stream)));
    h.end(false);
    check_reset();
}

#[test]
fn locked_layer_end_does_not_release_a_live_exchange() {
    let h = Harness::<Locked>::with_credit(1000, 2);
    let (mut writer, stream) = h.writer();
    start();
    let finish = short_write(writer.clone());
    writer.close().expect("open");
    drop(writer);
    h.send_and_acknowledge(stream);
    h.end(false);
    assert!(APPENDED.take().is_empty());
    assert!(CHANGES.take().is_empty());
    finish();
    assert_eq!(APPENDED.take(), [0, 1, 2]);
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(DataSent)),
            sending(DataSent, Some(DataRecvd)),
            sending(DataRecvd, None),
        ]
    );
}

fn answer<S: ComparedSet>(h: &Harness<S>) -> Receiving<S> {
    let call = LayerCall::new(h.lender.clone(), S::accept_bi());
    let Poll::Ready(Ok((mut writer, reader))) =
        pin!(call).poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("the peer opened a stream");
    };
    writer.close().expect("open");
    start();
    h.send_and_acknowledge(PEER_BI);
    drop(writer);
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(DataSent)),
            sending(DataSent, Some(DataRecvd))
        ]
    );
    reader
}

fn unwind_reader(reader: Receiving<Locked>) {
    let panic = catch_unwind(AssertUnwindSafe(move || {
        let _reader = reader;
        panic!("the application panics");
    }))
    .expect_err("the reader unwound");
    assert_eq!(
        panic.downcast_ref::<&str>(),
        Some(&"the application panics")
    );
    assert!(!RECEIVED_WHILE_UNWINDING.take());
    assert!(CHANGES.take().is_empty());
}

fn receiver_reclaimed(old: ReceiveStreamState) -> StreamStateChange {
    StreamStateChange::Receiving {
        old: Some(old),
        new: None,
    }
}

#[test]
fn layer_end_between_reclaim_and_the_last_events_gives_both_parts_once() {
    use std::sync::mpsc::channel;

    for unwind in [true, false] {
        let h = Harness::<Locked>::new();
        h.data(PEER_BI, 0, 10, true);
        let reader = answer(&h);
        assert!(!h.drive(|set, _| is_reclaimed(set, PEER_BI)));
        let (reached, step) = channel();
        let (resume, wait) = channel();
        let reading = std::thread::spawn(move || {
            start();
            // Releasing the nested hold follows unlocking the set and
            // precedes giving either part its last event.
            Intake::on_release(move || {
                let _ = reached.send(());
                let _ = wait.recv();
            });
            if unwind {
                unwind_reader(reader);
            } else {
                drop(reader);
                assert!(CHANGES.take().is_empty());
            }
        });
        step.recv().expect("reclaim released the set");
        assert!(h.drive(|set, _| is_reclaimed(set, PEER_BI)));
        h.end(false);
        resume.send(()).unwrap();
        reading.join().unwrap();
        h.end(false);
        assert_eq!(
            CHANGES.take(),
            [
                sending(DataRecvd, None),
                receiver_reclaimed(ReceiveStreamState::DataRecvd),
            ]
        );
    }
}

#[test]
fn layer_end_finishes_reclaim_after_publishing_max_streams_panics() {
    let h = Harness::<Locked>::new();
    h.data(PEER_BI, 0, 10, true);
    let mut reader = answer(&h);
    let task = Task::new(&h);
    assert_eq!(read(&mut reader, &task), Some(Ok(10)));
    MAX_STREAMS_PANICS.set(true);
    let panic = catch_unwind(AssertUnwindSafe(|| read(&mut reader, &task)))
        .expect_err("MAX_STREAMS was due");
    assert_eq!(
        panic.downcast_ref::<&str>(),
        Some(&"publishing MAX_STREAMS panics")
    );
    assert!(h.drive(|set, _| is_reclaimed(set, PEER_BI)));
    assert!(CHANGES.take().is_empty());
    h.end(false);
    drop(reader);
    h.end(false);
    assert_eq!(
        CHANGES.take(),
        [
            sending(DataRecvd, None),
            StreamStateChange::Receiving {
                old: Some(ReceiveStreamState::DataRecvd),
                new: Some(ReceiveStreamState::DataRead),
            },
            receiver_reclaimed(ReceiveStreamState::DataRead),
        ]
    );
}

#[test]
fn a_panicking_reclaim_callback_leaves_no_empty_sender_behind() {
    let h = Harness::<Locked>::new();
    let (mut writer, stream) = h.writer();
    writer.close().expect("open");
    let backlog = h.drive(|set, _| sender_backlog(set, stream));
    events_panic(PanicsAt::Reclaimed, || h.send_and_acknowledge(stream));
    assert_eq!(backlog(), Some(0));
    drop(writer);
    assert_eq!(backlog(), None);
}

#[test]
fn giving_the_last_event_releases_the_reader_even_if_the_callback_panics() {
    for panics in [false, true] {
        let h = Harness::<Locked>::new();
        h.data(PEER_UNI, 0, 10, true);
        let reader = h.accept_uni();
        let retained = h.drive(|set, _| receiver_retained(set, PEER_UNI));
        if panics {
            events_panic(PanicsAt::Reclaimed, || drop(reader));
        } else {
            drop(reader);
        }
        assert!(h.drive(|set, _| is_reclaimed(set, PEER_UNI)));
        assert!(!retained());
    }
}

#[test]
fn layer_end_reports_the_last_locked_reader_that_unwound() {
    let h = Harness::<Locked>::new();
    h.data(PEER_UNI, 0, 10, true);
    let reader = h.accept_uni();
    start();
    unwind_reader(reader);
    assert!(h.drive(|set, _| is_reclaimed(set, PEER_UNI)));
    h.end(false);
    h.end(false);
    assert_eq!(
        CHANGES.take(),
        [receiver_reclaimed(ReceiveStreamState::DataRecvd)]
    );
}

#[test]
fn a_driver_panic_releases_the_undelivered_answer() {
    let h = Harness::<Locked>::new();
    h.data(PEER_BI, 0, 10, true);
    let backlog = h.drive(|set, _| sender_backlog(set, PEER_BI));
    let retained = h.drive(|set, _| receiver_retained(set, PEER_BI));
    unwind_reader(answer(&h));
    assert_eq!(backlog(), Some(1));
    h.end(true);
    assert_eq!(backlog(), None);
    assert!(!retained());
    assert!(CHANGES.take().is_empty());
}

on_both_sets!(
    a_fill_unwinds_after_the_fin_freed_one_turn,
    a_panicking_clone_while_switching_to_stream_credit_passes_the_turn,
    dropping_a_final_size_wait_cannot_strand_a_write_wait,
    the_last_loan_commits_a_waiting_close_even_if_the_append_policy_panics,
    a_reset_that_panics_passes_on_the_turn,
    cancelling_after_a_fin_rechecks_the_budget,
    a_panic_before_admission_passes_on_the_turn,
    inspecting_the_input_passes_on_the_turn_on_panic,
    abandoning_a_writer_passes_on_the_turn_on_policy_panic,
    a_policy_panic_after_commit_keeps_the_move_and_passes_on_the_turn,
    the_last_writer_unwinds_with_the_view,
    a_close_during_the_fill_waits_for_the_surviving_view,
);

fn the_last_writer_unwinds_with_the_view<S: ComparedSet>() {
    let h = Harness::<S>::with_credit(5000, 5000);
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let (writer, stream) = h.writer();
    let id = StreamId::from(v(stream));
    start();
    catch_fill(|| {
        let mut writer = writer;
        let mut view = visit(&mut writer, &options);
        assert!(write_with::<S>(&mut view, Waker::noop(), 1024));
        fill::<S>(&mut view, || {});
    });
    assert!(APPENDED.take().is_empty());
    // The original ticket brings the driver back. Abandonment now
    // requires a reset, so no data is supplied.
    let key = StreamIntentKey::Stream(id);
    assert!(h.published().contains(&key));
    assert!(
        h.drive(|set, publish| written_through(set, publish, key, 100, true))
            .is_empty()
    );
    assert!(h.published().contains(&StreamIntentKey::ResetStream(id)));
    send_reset(&h, id);
    h.end(false);
    assert_eq!(APPENDED.take(), [0]);
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(ResetSent)),
            sending(ResetSent, Some(ResetRecvd)),
            sending(ResetRecvd, None),
        ]
    );
}

fn a_close_during_the_fill_waits_for_the_surviving_view<S: ComparedSet>() {
    let h = Harness::<S>::with_credit(1, 5000);
    let (mut writer, stream) = h.writer();
    let mut closing = writer.clone();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    start();
    assert!(write_with::<S>(&mut view, Waker::noop(), 1));
    h.more_data(5000);
    let id = StreamId::from(v(stream));
    catch_fill(|| {
        fill::<S>(&mut view, || {
            h.send_and_acknowledge(stream);
            h.published();
            closing.close().expect("open");
        })
    });
    assert!(h.published().is_empty());
    drop(view);
    assert!(h.published().contains(&StreamIntentKey::Stream(id)));
    assert_eq!(
        h.send(stream),
        [Read::Stream {
            stream: id,
            offset: v(1),
            len: 0,
            fin: true
        }]
    );
    h.drive(|set, publish| {
        set.on_frame_delivered(
            publish,
            StreamSetFrameSummary::Stream(StreamSummary {
                stream_id: id,
                offset: v(1),
                len: 0,
                fin: true,
            }),
        )
    });
    drop((writer, closing));
    h.end(false);
    assert_eq!(APPENDED.take(), [0, 1]);
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(Send)),
            sending(Send, Some(DataSent)),
            sending(DataSent, Some(DataRecvd)),
            sending(DataRecvd, None),
        ]
    );
}

#[test]
fn a_late_ack_withdrawing_the_retransmission_cannot_escape_before_reclaim() {
    late_ack(true);
}

#[test]
fn layer_end_reports_the_late_ack_when_the_last_writer_left_before_reclaim() {
    late_ack(false);
}

fn late_ack(keep_writer: bool) {
    let h = Harness::<Locked>::with_credit(1000, 2);
    let mut writer = nitori_sync::IntoShared::<nitori_sync::SendShare>::into_shared(h.open_uni());
    start();
    let finish = short_write(writer.clone());
    writer.close().expect("open");
    let writer = keep_writer.then_some(writer);
    let backlog = h.drive(|set, _| sender_backlog(set, 2));
    let mut fin_frame = None;
    for frame in h.send(2) {
        let Read::Stream {
            stream,
            offset,
            len,
            fin,
        } = frame
        else {
            panic!("expected STREAM");
        };
        let summary = StreamSetFrameSummary::Stream(StreamSummary {
            stream_id: stream,
            offset,
            len,
            fin,
        });
        if fin {
            fin_frame = Some(summary);
        } else {
            h.drive(|set, publish| lent(set).on_frame_delivered(publish, summary));
        }
    }
    let fin = fin_frame.expect("the FIN was sent");
    h.published();
    h.drive(|set, publish| lent(set).on_frame_lost(publish, fin));
    assert!(
        h.published()
            .contains(&StreamIntentKey::Stream(StreamId::from(v(2))))
    );

    // A finishes on another thread after the part was unlocked but
    // before reclaim. Check its observations outside the unwinding stack.
    let observed = Rc::new(Cell::new(None));
    let result = observed.clone();
    BEFORE_RECLAIM.set(Some(Box::new(move || {
        result.set(Some(
            std::thread::spawn(move || {
                finish();
                (APPENDED.take(), CHANGES.take())
            })
            .join(),
        ));
    })));
    WITHDRAW_PANICS.set(true);
    let panic = catch_unwind(AssertUnwindSafe(|| {
        h.drive(|set, publish| lent(set).on_frame_delivered(publish, fin));
    }))
    .expect_err("withdrawal must panic");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"withdrawing panics"));
    let (moves, changes) = observed
        .take()
        .expect("reclaim reached")
        .expect("A finished");
    assert_eq!(moves, [0, 1, 2]);
    assert_eq!(changes, [sending(Ready, Some(DataSent))]);
    check_callbacks();
    assert!(CHANGES.with_borrow(Vec::is_empty));
    assert!(h.drive(|set, _| is_reclaimed(set, 2)));
    assert_eq!(backlog(), Some(2), "both terminal changes are queued");
    if let Some(mut writer) = writer {
        assert!(matches!(
            pin!(writer.all_acknowledged()).poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
        drop(writer);
    } else {
        h.end(false);
    }
    assert_eq!(backlog(), None, "delivery lets the reclaimed sender go");
    assert!(APPENDED.take().is_empty());
    assert_eq!(
        CHANGES.take(),
        [sending(DataSent, Some(DataRecvd)), sending(DataRecvd, None)]
    );
}

/// Two full pieces, then two writers waiting for one piece each. The
/// first piece leaves with its FIN. The second keeps the budget from
/// broadcasting, so a missing handoff cannot be masked by another ACK.
fn full_budget<S: ComparedSet>() -> (Harness<S>, [Writer<S>; 4], Turns<4>) {
    let room = 2 * (SharedSendBufferBudget::PIECE_OVERHEAD + 16);
    let limit = SendBufferLimit::Fixed(NonZeroUsize::new(room).unwrap());
    let h = Harness::<S>::with_limits(1000, limit);
    let mut writers: [Writer<S>; 4] = core::array::from_fn(|_| h.open_uni().into_shared());
    let turns = Turns::new();
    for (task, writer) in writers.iter_mut().enumerate() {
        assert_eq!(
            turns.write::<S>(task, writer, 16, if task < 2 { 16 } else { 0 }),
            task < 2
        );
    }
    writers[0].close().expect("open");
    assert!(turns.woken().is_empty());
    start();
    h.send_and_acknowledge(2);
    assert_eq!(turns.woken(), [2]);
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(DataSent)),
            sending(DataSent, Some(DataRecvd)),
            sending(DataRecvd, None),
        ]
    );
    (h, writers, turns)
}

/// The first writer borrows the only room. An unwind must return that
/// loan and pass on its turn without reporting a move or calling the host.
fn a_fill_unwinds_after_the_fin_freed_one_turn<S: ComparedSet>() {
    let (_h, mut writers, turns) = full_budget::<S>();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    catch_fill(|| {
        let mut view = visit(&mut writers[2], &options);
        fill::<S>(&mut view, || assert!(turns.woken().is_empty()));
    });
    assert!(APPENDED.take().is_empty());
    assert_eq!(turns.woken(), [3]);
    assert!(turns.write::<S>(3, &mut writers[3], 16, 16));
    assert_eq!(APPENDED.take(), [0]);
    assert!(turns.woken().is_empty());
}

/// Resetting the writer woken by the FIN has to wake its successor even
/// when publishing the reset unwinds the change.
fn a_reset_that_panics_passes_on_the_turn<S: ComparedSet>() {
    use crate::v1::application_handles::stream::ResetStream as _;
    let (h, mut writers, turns) = full_budget::<S>();
    publisher_panics(|| writers[2].reset(ApplicationErrorCode::new(v(3))));
    check_callbacks();
    assert_eq!(turns.woken(), [2, 3]);
    assert!(turns.write::<S>(3, &mut writers[3], 16, 16));
    assert!(CHANGES.take().is_empty());
    // The next change publishes the reset and gives its pending event once.
    h.stop_sending(10);
    send_reset(&h, StreamId::from(v(10)));
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(ResetSent)),
            sending(ResetSent, Some(ResetRecvd)),
            sending(ResetRecvd, None),
        ]
    );
    assert!(turns.woken().is_empty());
}

/// A holder may take the space before the first task is cancelled. The
/// second task then waits for a real release instead of a spurious handoff.
fn cancelling_after_a_fin_rechecks_the_budget<S: ComparedSet>() {
    let (h, [_, mut other, first, mut next], turns) = full_budget::<S>();
    assert!(turns.write::<S>(1, &mut other, 16, 16));
    drop(first);
    assert!(turns.woken().is_empty());
    h.stop_sending(6);
    assert_eq!(turns.woken(), [3]);
    assert!(turns.write::<S>(3, &mut next, 16, 16));
}

/// Unlike a panic while consuming input, there is no reservation whose
/// release could wake the next writer. The old registration must go.
fn a_panic_before_admission_passes_on_the_turn<S: ComparedSet>() {
    struct Input;
    impl Buf for Input {
        fn remaining(&self) -> usize {
            2000
        }

        fn has_remaining(&self) -> bool {
            panic!("checking the input")
        }

        fn chunk(&self) -> &[u8] {
            unreachable!()
        }

        fn advance(&mut self, _: usize) {
            unreachable!()
        }
    }

    let (_h, mut writers, turns) = full_budget::<S>();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let panic = catch_unwind(AssertUnwindSafe(|| {
        let _ = write_segment::<Writer<S>>(
            &mut visit(&mut writers[2], &options),
            &mut Context::from_waker(&turns.wakers[2]),
            &mut Input,
        );
    }))
    .expect_err("the write reached the input");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"checking the input"));
    check_callbacks();
    assert_eq!(turns.woken(), [3]);
    assert!(turns.write::<S>(3, &mut writers[3], 16, 16));
    assert_eq!(APPENDED.take(), [0]);
}

fn inspecting_the_input_passes_on_the_turn_on_panic<S: ComparedSet>() {
    struct Input;
    impl Buf for Input {
        fn remaining(&self) -> usize {
            panic!("first remaining")
        }
        fn chunk(&self) -> &[u8] {
            unreachable!()
        }
        fn advance(&mut self, _: usize) {
            unreachable!()
        }
    }
    let (_h, mut writers, turns) = full_budget::<S>();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let panic = catch_unwind(AssertUnwindSafe(|| {
        let _ = write_segment::<Writer<S>>(
            &mut visit(&mut writers[2], &options),
            &mut Context::from_waker(&turns.wakers[2]),
            &mut Input,
        );
    }))
    .unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"first remaining"));
    assert_eq!(turns.woken(), [3]);
    assert!(turns.write::<S>(3, &mut writers[3], 16, 16));
    assert!(!turns.write::<S>(2, &mut writers[2], 16, 0));
}

fn abandoning_a_writer_passes_on_the_turn_on_policy_panic<S: ComparedSet>() {
    use crate::v1::streams::test_resets::PANIC_ABANDON;
    let (h, [_, _kept, first, mut next], mut turns) = full_budget::<S>();
    turns.wakers[2] = Waker::noop().clone();
    // Only the old writer keeps task 2 alive.
    assert_eq!(Arc::strong_count(&turns.queue), 5);
    PANIC_ABANDON.set(true);
    let panic = catch_unwind(AssertUnwindSafe(|| drop(first))).unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"abandon policy"));
    assert_eq!(Arc::strong_count(&turns.queue), 4);
    assert_eq!(turns.woken(), [3]);
    assert!(turns.write::<S>(3, &mut next, 16, 16));
    h.stop_sending(10);
    assert!(turns.woken().is_empty(), "the old wait was withdrawn");
    h.send_and_acknowledge(14);
}

fn a_policy_panic_after_commit_keeps_the_move_and_passes_on_the_turn<S: ComparedSet>() {
    use crate::v1::streams::test_resets::PANIC_APPEND;
    for len in [16, 2000] {
        let (h, mut writers, turns) = full_budget::<S>();
        let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
        let mut input = Bytes::from(vec![7; len]);
        PANIC_APPEND.set(true);
        let panic = catch_unwind(AssertUnwindSafe(|| {
            let _ = write_segment::<Writer<S>>(
                &mut visit(&mut writers[2], &options),
                &mut Context::from_waker(&turns.wakers[2]),
                &mut input,
            );
        }))
        .unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"append policy"));
        assert_eq!(input.remaining(), len - 16);
        assert!(
            h.published()
                .contains(&StreamIntentKey::Stream(StreamId::from(v(10))))
        );
        assert!(APPENDED.take().is_empty());
        assert!(turns.woken().is_empty());
        assert!(!turns.write::<S>(2, &mut writers[2], 16, 0));
        assert_eq!(APPENDED.take(), [0]);
        h.send_and_acknowledge(10);
        assert_eq!(turns.woken(), [3]);
        assert!(turns.write::<S>(3, &mut writers[3], 16, 16));
        assert_eq!(APPENDED.take(), [0]);
    }
}

/// Another writer of the same stream consumes its last credit after the
/// budget woke it. Keep the woken writer alive throughout the handoff.
fn a_panicking_clone_while_switching_to_stream_credit_passes_the_turn<S: ComparedSet>() {
    use core::{
        ptr,
        task::{RawWaker, RawWakerVTable},
    };
    fn clone(_: *const ()) -> RawWaker {
        panic!("cloning a stream wait")
    }
    fn ignore(_: *const ()) {}
    static TABLE: RawWakerVTable = RawWakerVTable::new(clone, ignore, ignore, ignore);
    // SAFETY: no state is shared or dereferenced. The clone never returns.
    let task = unsafe { Waker::from_raw(RawWaker::new(ptr::null(), &TABLE)) };
    const LIMIT: usize = 3000;
    const LAST: usize = 1100;
    let room = 3 * (LIMIT + SharedSendBufferBudget::PIECE_OVERHEAD) - LAST;
    for size in [100, 2000] {
        let h = Harness::<S>::made(
            50_000,
            LIMIT as u32,
            SendBufferLimit::Fixed(NonZeroUsize::new(room).unwrap()),
        );
        let [mut first, mut kept, mut waiting, mut next]: [Writer<S>; 4] =
            core::array::from_fn(|_| h.open_uni().into_shared());
        let turns = Turns::<4>::new();
        let mut another = waiting.clone();
        assert!(turns.write::<S>(0, &mut first, LIMIT, LIMIT));
        assert!(turns.write::<S>(1, &mut kept, LIMIT, LIMIT));
        assert!(turns.write::<S>(2, &mut waiting, LIMIT - LAST, LIMIT - LAST));
        assert!(!turns.write::<S>(2, &mut waiting, size, 0));
        assert!(!turns.write::<S>(3, &mut next, 100, 0));
        h.stop_sending(2);
        assert_eq!(turns.woken(), [2]);
        assert!(turns.write::<S>(2, &mut another, LAST, LAST));
        assert!(turns.woken().is_empty());
        let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
        let panic = catch_unwind(AssertUnwindSafe(|| {
            let _ = write_with::<S>(&mut visit(&mut waiting, &options), &task, size);
        }))
        .unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"cloning a stream wait"));
        assert_eq!(turns.woken(), [3]);
        assert!(turns.write::<S>(3, &mut next, 100, 100));
        assert!(!turns.write::<S>(2, &mut waiting, size, 0));
    }
}

fn dropping_a_final_size_wait_cannot_strand_a_write_wait<S: ComparedSet>() {
    struct Panics;
    #[expect(
        clippy::manual_noop_waker,
        reason = "Drop panics to exercise unwinding while releasing the stored waker"
    )]
    impl Wake for Panics {
        fn wake(self: Arc<Self>) {}
    }
    impl Drop for Panics {
        fn drop(&mut self) {
            panic!("dropping final size")
        }
    }
    for last in [false, true] {
        let (_h, [_, _kept, mut first, mut next], mut turns) = full_budget::<S>();
        let other = (!last).then(|| first.clone());
        let task = Waker::from(Arc::new(Panics));
        assert!(
            first
                .poll_final_size(&mut Context::from_waker(&task))
                .is_pending()
        );
        drop(task);
        turns.wakers[2] = Waker::noop().clone();
        assert_eq!(Arc::strong_count(&turns.queue), 5);
        let panic = catch_unwind(AssertUnwindSafe(|| drop(first))).unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"dropping final size"));
        assert_eq!(Arc::strong_count(&turns.queue), 4);
        assert_eq!(turns.woken(), [3]);
        assert!(turns.write::<S>(3, &mut next, 16, 16));
        drop(other);
        assert!(turns.woken().is_empty());
    }
}

fn the_last_loan_commits_a_waiting_close_even_if_the_append_policy_panics<S: ComparedSet>() {
    use crate::v1::streams::test_resets::{PANIC_APPEND, POLICY_ON_UNWIND};
    let h = Harness::<S>::with_credit(100, 100);
    let (mut writer, stream) = h.writer();
    let mut closing = writer.clone();
    let id = StreamId::from(v(stream));
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let size = Counted::new();
    let mut view = visit(&mut writer, &options);
    start();
    FIN_SET.take();
    assert!(write_with::<S>(&mut view, Waker::noop(), 16));
    closing.close().expect("close waits for the loan");
    assert!(closing.poll_final_size(&mut size.cx()).is_pending());
    h.published();
    POLICY_ON_UNWIND.take();
    PANIC_APPEND.set(true);
    let panic = catch_unwind(AssertUnwindSafe(|| drop(view))).unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"append policy"));
    assert!(!POLICY_ON_UNWIND.take());
    assert!(!RECEIVED_WHILE_UNWINDING.take());
    assert!(APPENDED.take().is_empty());
    assert_eq!(size.woken(), 1);
    assert!(!size.kept());
    assert!(
        matches!(closing.poll_final_size(&mut size.cx()), Poll::Ready(Ok(end)) if end == v(16))
    );
    let key = StreamIntentKey::Stream(id);
    assert!(h.published().contains(&key));
    assert_eq!(
        h.send(stream),
        [Read::Stream {
            stream: id,
            offset: v(0),
            len: 16,
            fin: true
        }]
    );
    assert!(
        h.drive(|set, publish| written_through(set, publish, key, 100, true))
            .is_empty()
    );
    let ack = Counted::new();
    {
        let mut acknowledged = pin!(closing.all_acknowledged());
        assert!(acknowledged.as_mut().poll(&mut ack.cx()).is_pending());
        h.drive(|set, publish| {
            set.on_frame_delivered(
                publish,
                StreamSetFrameSummary::Stream(StreamSummary {
                    stream_id: id,
                    offset: v(0),
                    len: 16,
                    fin: true,
                }),
            )
        });
        assert_eq!(ack.woken(), 1);
        assert!(matches!(
            acknowledged.as_mut().poll(&mut ack.cx()),
            Poll::Ready(Ok(()))
        ));
    }
    drop((writer, closing));
    h.end(false);
    assert_eq!((size.woken(), ack.woken()), (1, 1));
    assert_eq!(APPENDED.take(), [0, 16]);
    assert_eq!(FIN_SET.take(), 1);
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(DataSent)),
            sending(DataSent, Some(DataRecvd)),
            sending(DataRecvd, None),
        ]
    );
}

#[test]
fn owned_end_during_panicking_fill_drains_transferred_loan() {
    let h = Harness::<Owned>::with_credit(5000, 5000);
    let (mut writer, stream) = h.writer();
    let options = TestOptions::default();
    start();
    catch_fill(|| {
        let mut view = visit(&mut writer, &options);
        assert!(write_with::<Owned>(&mut view, Waker::noop(), 1024));
        fill::<Owned>(&mut view, || {
            h.send(stream);
            h.end(false);
            assert!(APPENDED.take().is_empty());
            assert!(CHANGES.take().is_empty());
        });
    });
    assert_eq!(APPENDED.take(), [0]);
    assert_eq!(CHANGES.take(), [sending(Ready, Some(Send))]);
}

#[test]
fn nested_borrow_drains_ended_connection_after_fill_unwinds() {
    let outer = Harness::<Owned>::new();
    let h = Harness::<Owned>::with_credit(5000, 5000);
    let (mut writer, stream) = h.writer();
    let options = TestOptions::default();
    start();
    catch_fill(|| {
        use crate::v1::streams::delivery;
        delivery::within(Some(delivery::scope()), || {
            outer.drive(|_, _| {
                let mut view = visit(&mut writer, &options);
                assert!(write_with::<Owned>(&mut view, Waker::noop(), 1024));
                fill::<Owned>(&mut view, || {
                    h.send(stream);
                    h.end(false);
                    assert!(APPENDED.take().is_empty());
                    assert!(CHANGES.take().is_empty());
                });
            })
        });
    });
    assert_eq!(APPENDED.take(), [0]);
    assert_eq!(CHANGES.take(), [sending(Ready, Some(Send))]);
}

#[test]
fn nested_unwind_drains_ordinary_owned_return_at_layer_end() {
    let outer = Harness::<Owned>::new();
    let h = Harness::<Owned>::with_credit(5000, 5000);
    let (mut writer, _) = h.writer();
    start();
    catch_fill(|| {
        use crate::v1::streams::delivery;
        delivery::within(Some(delivery::scope()), || {
            outer.drive(|_, _| {
                for _ in 0..2 {
                    let mut view = visit(&mut writer, &TestOptions::default());
                    assert!(write_with::<Owned>(&mut view, Waker::noop(), 6));
                }
                h.end(false);
                assert!(APPENDED.take().is_empty());
                assert!(CHANGES.take().is_empty());
                panic!("the fill panics")
            })
        })
    });
    assert_eq!(APPENDED.take(), [0, 6]);
    assert!(CHANGES.take().is_empty());
}

#[test]
fn nested_unwind_drains_locked_directions_at_layer_end() {
    use crate::v1::streams::delivery;
    let outer = Harness::<Owned>::new();
    let h = Harness::<Locked>::with_credit(5000, 5000);
    let (mut writer, _) = h.writer();
    start();
    catch_fill(|| {
        delivery::within(Some(delivery::scope()), || {
            outer.drive(|_, _| {
                for _ in 0..2 {
                    let mut view = visit(&mut writer, &TestOptions::default());
                    assert!(write_with::<Locked>(&mut view, Waker::noop(), 6));
                }
                drop(writer);
                h.data(PEER_BI, 0, 4, false);
                h.end(false);
                assert!(APPENDED.take().is_empty());
                assert!(CHANGES.take().is_empty());
                panic!("the fill panics");
            })
        })
    });
    assert_eq!(APPENDED.take(), [0, 6]);
    assert!(
        CHANGES
            .take()
            .iter()
            .any(|change| matches!(change, StreamStateChange::Receiving { .. }))
    );
}

#[test]
fn nested_unwind_drains_locked_reclaim_without_layer_end() {
    use crate::v1::streams::delivery;
    let h = Harness::<Locked>::with_credit(5000, 5000);
    let (mut writer, stream) = h.writer();
    start();
    FIN_SET.take();
    catch_fill(|| {
        delivery::within(Some(delivery::scope()), || {
            {
                let mut view = visit(&mut writer, &TestOptions::default());
                assert!(write_with::<Locked>(&mut view, Waker::noop(), 6));
            }
            writer.close().unwrap();
            drop(writer);
            h.send_and_acknowledge(stream);
            assert!(APPENDED.take().is_empty());
            assert!(CHANGES.take().is_empty());
            panic!("the fill panics");
        })
    });
    assert_eq!(APPENDED.take(), [0, 6]);
    assert_eq!(FIN_SET.take(), 1);
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(DataSent)),
            sending(DataSent, Some(DataRecvd)),
            sending(DataRecvd, None)
        ]
    );
}

#[test]
fn unwinding_writer_drains_locked_events_after_layer_end_on_another_thread() {
    use crate::v1::streams::delivery;
    use std::sync::mpsc::channel;

    let h = Harness::<Locked>::with_credit(5000, 5000);
    let writer = h.open_uni();
    start();
    let (released, writer_gone) = channel();
    let (ended, layer_gone) = channel();
    let writing = std::thread::spawn(move || {
        let outer = Harness::<Owned>::new();
        let mut writer = nitori_sync::IntoShared::<nitori_sync::LocalShare>::into_shared(writer);
        start();
        catch_fill(|| {
            delivery::within(Some(delivery::scope()), || {
                outer.drive(|_, _| {
                    for _ in 0..2 {
                        let mut view = visit(&mut writer, &TestOptions::default());
                        assert!(write_with::<Locked>(&mut view, Waker::noop(), 6));
                    }
                    drop(writer);
                    // Only this thread's ordinary borrow barriers remain.
                    released.send(()).unwrap();
                    layer_gone.recv().unwrap();
                    assert!(APPENDED.take().is_empty());
                    assert!(CHANGES.take().is_empty());
                    panic!("the fill panics");
                })
            })
        });
        assert_eq!(APPENDED.take(), [0, 6]);
        assert!(CHANGES.take().is_empty());
    });

    writer_gone.recv().unwrap();
    h.end(false);
    assert!(APPENDED.take().is_empty());
    assert!(CHANGES.take().is_empty());
    ended.send(()).unwrap();
    writing.join().unwrap();
}
