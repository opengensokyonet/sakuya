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
            pin!(writer.confirmation()).poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(_))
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

mod budget;
use budget::*;

mod nested;
