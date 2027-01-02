//! A handle keeps at most the waker of its last wait to read, and of its last
//! to write, on both sets: whichever waker it was polled with, polling again
//! replaces it, and a result or dropping the handle withdraws it. The waits of
//! other handles stay, also those of the same task.

use crate::v1::streams::comparison_tests::{visit, write_segment};
use core::{
    fmt::Debug,
    future::Future as _,
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use bytes::{BufMut as _, Bytes};
use nitori_call::Receiver;
use nitori_io::{ExactLen, PollAtEndExt as _, PollReadExt as _, Read, ReadHostExt as _};
use nitori_sync::{IntoShared, LocalShare};
use sakuya_stream_v1::send_options::{
    SendOptions, destination::AnyActiveLinkPath, urgency::Urgency,
};
use sakuya_test_support::measure::TwoTableTask;
use sakuya_wire_v1::stream_id::{Directionality, StreamId};

use super::{
    super::{
        SendBufferLimit, StreamWaiter, held_ends::HeldEnds, locked::tests::TestTypes,
        test_resets::ExtensionTestResets,
    },
    ComparedSet, ComparedWriter, Locked, Owned,
    final_size::{
        Harness, PEER_UNI, Reader, Receiving, Sending, Task, Writer, on_both_sets, read, v,
    },
};

on_both_sets!(
    remainder_queries_wait_without_reading,
    dropping_a_reader_withdraws_only_its_remainder_wait,
    a_read_replaces_a_length_wait_even_with_buffered_bytes,
    a_reset_fails_length_before_the_buffered_prefix_runs_out,
    a_reader_keeps_the_waker_it_was_polled_with_last,
    each_reader_of_a_stream_keeps_a_wait_of_its_own,
    the_waker_of_a_read_that_moved_to_another_executor_is_replaced,
    a_dropped_reader_withdraws_its_wait_alone,
    a_writer_keeps_the_waker_it_was_polled_with_last,
    the_result_of_a_write_withdraws_the_wait_of_its_writer_alone,
    a_dropped_writer_withdraws_its_wait_alone,
    a_writer_that_waits_for_something_else_keeps_one_waker,
    a_shared_writer_takes_along_the_wait_of_the_exclusive_one,
    a_shared_reader_takes_along_the_wait_of_the_exclusive_one,
    a_borrowed_half_keeps_the_waker_it_was_polled_with_last,
);

fn tasks<const N: usize>() -> [Task; N] {
    core::array::from_fn(|_| Task::new())
}

/// Which of `tasks` something still has a waker of.
fn kept(tasks: &[Task]) -> Vec<usize> {
    (0..tasks.len()).filter(|at| tasks[*at].kept()).collect()
}

fn woken(tasks: &[Task]) -> Vec<usize> {
    tasks.iter().map(Task::woken).collect()
}

/// One write of `len` bytes: how many it took, or `None` while it waits.
fn write<W: ComparedWriter>(writer: &mut W, waker: &Waker, len: usize) -> Option<u64> {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut input = Bytes::from(vec![1; len]);
    let written = write_segment::<W>(
        &mut visit(writer, &options),
        &mut Context::from_waker(waker),
        &mut input,
    );
    match written {
        Poll::Ready(report) => Some(report.expect("no failure").new_bytes.get()),
        Poll::Pending => None,
    }
}

/// What a write waits for, and how the peer grants it.
struct Wanted<S> {
    /// What it waits for.
    what: &'static str,
    harness: Harness<S>,
    /// How much a write takes before the next one waits.
    room: u64,
    grant: fn(&Harness<S>, u32),
    /// Whether the grant takes the writers of the stream out: one of what the
    /// streams share only wakes those registered for it.
    takes_writers_out: bool,
}

/// A set for each thing a write waits for, which has room for a few bytes.
fn wanted<S: ComparedSet>() -> [Wanted<S>; 3] {
    // less than the stream's limit, 100
    let room = SendBufferLimit::Fixed(NonZeroUsize::new(60).expect("not zero"));
    [
        Wanted {
            what: "the stream's limit",
            harness: Harness::new(),
            room: 100,
            grant: Harness::more_credit,
            takes_writers_out: true,
        },
        Wanted {
            what: "the connection's credit",
            harness: Harness::with_limits(50, SendBufferLimit::Unbounded),
            room: 50,
            grant: |harness, _| harness.more_data(5000),
            takes_writers_out: false,
        },
        Wanted {
            what: "room in the send buffers",
            harness: Harness::with_limits(1000, room),
            room: 60,
            grant: Harness::send_and_acknowledge,
            takes_writers_out: false,
        },
    ]
}

// ---- reading ----

fn remainder_queries_wait_without_reading<S: ComparedSet>()
where
    Reader<S>: ExactLen<Length = u64>,
{
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(10);
    let task = Task::new();
    assert!(
        Pin::new(&mut reader)
            .poll_remaining_len(&mut task.cx())
            .is_pending()
    );
    harness.data(PEER_UNI, 20, 0, true);
    assert_eq!(task.woken(), 1);
    assert!(matches!(
        Pin::new(&mut reader).poll_remaining_len(&mut task.cx()),
        Poll::Ready(Ok(20))
    ));
    assert!(
        Pin::new(&mut reader)
            .poll_at_end(&mut task.cx())
            .is_pending()
    );
    harness.data(PEER_UNI, 0, 10, false);
    assert_eq!(task.woken(), 2);
    assert!(matches!(
        Pin::new(&mut reader).poll_at_end(&mut task.cx()),
        Poll::Ready(Ok(false))
    ));
    assert_eq!(read(&mut reader, &task), Some(20));
    assert!(matches!(
        Pin::new(&mut reader).poll_remaining_len(&mut task.cx()),
        Poll::Ready(Ok(0))
    ));
    assert!(matches!(
        Pin::new(&mut reader).poll_at_end(&mut task.cx()),
        Poll::Ready(Ok(true))
    ));
    assert_eq!(read(&mut reader, &task), Some(0));
    harness.end(false);
    assert!(matches!(
        Pin::new(&mut reader).poll_at_end(&mut task.cx()),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut reader).poll_remaining_len(&mut task.cx()),
        Poll::Ready(Err(_))
    ));
}

fn dropping_a_reader_withdraws_only_its_remainder_wait<S: ComparedSet>()
where
    Reader<S>: ExactLen<Length = u64>,
{
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(10);
    let mut other = reader.clone();
    let tasks = tasks::<2>();
    assert!(
        Pin::new(&mut reader)
            .poll_at_end(&mut tasks[0].cx())
            .is_pending()
    );
    assert!(
        Pin::new(&mut other)
            .poll_remaining_len(&mut tasks[1].cx())
            .is_pending()
    );
    assert_eq!(kept(&tasks), [0, 1]);
    drop(reader);
    assert_eq!(kept(&tasks), [1]);
    harness.end(true);
    assert_eq!(woken(&tasks), [0, 1]);
    assert!(matches!(
        Pin::new(&mut other).poll_remaining_len(&mut tasks[1].cx()),
        Poll::Ready(Err(_))
    ));
}

fn a_read_replaces_a_length_wait_even_with_buffered_bytes<S: ComparedSet>()
where
    Reader<S>: ExactLen<Length = u64>,
{
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(0);
    let task = Task::new();
    assert!(
        Pin::new(&mut reader)
            .poll_remaining_len(&mut task.cx())
            .is_pending()
    );
    assert!(task.kept());
    let mut byte = [0];
    assert!(matches!(
        Pin::new(&mut reader).poll_read(&mut task.cx(), &mut &mut byte[..]),
        Poll::Ready(Ok(Some(_)))
    ));
    assert_eq!(byte, [7]);
    assert!(!task.kept());
    harness.data(PEER_UNI, 10, 0, true);
    assert_eq!(task.woken(), 0);
    assert!(matches!(
        Pin::new(&mut reader).poll_remaining_len(&mut task.cx()),
        Poll::Ready(Ok(9))
    ));
}

fn a_reset_fails_length_before_the_buffered_prefix_runs_out<S: ComparedSet>()
where
    Reader<S>: ExactLen<Length = u64>,
{
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(0);
    let task = Task::new();
    assert!(
        Pin::new(&mut reader)
            .poll_remaining_len(&mut task.cx())
            .is_pending()
    );
    harness.reset(PEER_UNI, 20);
    assert_eq!(task.woken(), 1);
    assert!(matches!(
        Pin::new(&mut reader).poll_remaining_len(&mut task.cx()),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut reader).poll_at_end(&mut task.cx()),
        Poll::Ready(Ok(false))
    ));
    assert_eq!(read(&mut reader, &task), Some(10));
    assert!(matches!(
        Pin::new(&mut reader).poll_at_end(&mut task.cx()),
        Poll::Ready(Err(_))
    ));
}

fn a_reader_keeps_the_waker_it_was_polled_with_last<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    // the first bytes are missing
    let mut reader = harness.reader(10);
    let polls: [Task; 10] = tasks();
    for (at, task) in polls.iter().enumerate() {
        assert_eq!(read(&mut reader, task), None);
        assert_eq!(kept(&polls), [at]);
    }
    harness.data(PEER_UNI, 0, 10, false);
    assert_eq!(woken(&polls), [0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(kept(&polls), []);
    assert_eq!(read(&mut reader, &Task::new()), Some(20));
}

/// Two handles in one task are woken once each: they are told apart by the
/// handle, not by the task.
fn each_reader_of_a_stream_keeps_a_wait_of_its_own<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut first = harness.reader(10);
    let ours = Task::new();
    assert_eq!(read(&mut first, &ours), None);
    // a clone begins with no wait
    let mut second = first.clone();
    let theirs: [Task; 5] = tasks();
    for task in &theirs {
        assert_eq!(read(&mut second, task), None);
    }
    assert!(ours.kept());
    assert_eq!(kept(&theirs), [4]);
    assert_eq!(read(&mut second, &ours), None);
    assert_eq!(kept(&theirs), []);
    harness.data(PEER_UNI, 0, 10, false);
    assert_eq!(ours.woken(), 2);
    assert!(!ours.kept());
}

/// A read is cancelled and begun again by other tasks and by executors of
/// other kinds: one whose wakers and their copies name two tables, and one
/// that makes a waker for each poll.
fn the_waker_of_a_read_that_moved_to_another_executor_is_replaced<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(10);
    let mut poll = |waker: &Waker| {
        let mut into = Vec::new().limit(64);
        let read = pin!(reader.read_unpin(&mut into));
        assert!(read.poll(&mut Context::from_waker(waker)).is_pending());
    };
    let [first, second] = tasks();
    let blocking = TwoTableTask::default();
    poll(first.cx().waker());
    for _ in 0..3 {
        poll(&blocking.waker());
    }
    assert!(!first.kept());
    poll(second.cx().waker());
    harness.data(PEER_UNI, 0, 10, false);
    assert_eq!((first.woken(), blocking.wakes(), second.woken()), (0, 0, 1));
}

fn a_dropped_reader_withdraws_its_wait_alone<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut stays = harness.reader(10);
    let mut dropped = stays.clone();
    let both = Task::new();
    let polls: [Task; 2] = tasks();
    assert_eq!(read(&mut stays, &both), None);
    assert_eq!(read(&mut dropped, &polls[0]), None);
    drop(dropped);
    assert_eq!((kept(&polls), woken(&polls)), (vec![], vec![0, 0]));
    // the same task waits through both
    let mut dropped = stays.clone();
    assert_eq!(read(&mut dropped, &both), None);
    drop(dropped);
    assert!(both.kept());
    harness.data(PEER_UNI, 0, 10, false);
    assert_eq!(both.woken(), 1);
}

// ---- writing ----

fn a_writer_keeps_the_waker_it_was_polled_with_last<S: ComparedSet>() {
    for wanted in wanted::<S>() {
        let (what, harness) = (wanted.what, &wanted.harness);
        let (mut writer, stream) = filled(&wanted);
        let polls: [Task; 10] = tasks();
        for (at, task) in polls.iter().enumerate() {
            assert_eq!(write(&mut writer, task.cx().waker(), 10), None, "{what}");
            assert_eq!(kept(&polls), [at], "{what}");
        }
        // nothing to write is no result of the write that waits
        assert_eq!(write(&mut writer, Waker::noop(), 0), Some(0), "{what}");
        assert_eq!(kept(&polls), [9], "{what}");
        (wanted.grant)(harness, stream);
        assert_eq!(woken(&polls[..9]), [0; 9], "{what}");
        assert!(polls[9].woken() > 0, "{what}");
        assert_eq!(write(&mut writer, Waker::noop(), 10), Some(10), "{what}");
        assert_eq!(kept(&polls), [], "{what}");
    }
}

/// A writer of a new stream which took what there was room for.
fn filled<S: ComparedSet>(wanted: &Wanted<S>) -> (Writer<S>, u32) {
    let (mut writer, stream) = wanted.harness.writer();
    let mut taken = 0;
    while let Some(more) = write(&mut writer, Waker::noop(), 200) {
        taken += more;
    }
    assert_eq!(taken, wanted.room, "{}", wanted.what);
    (writer, stream)
}

fn the_result_of_a_write_withdraws_the_wait_of_its_writer_alone<S: ComparedSet>() {
    for wanted in wanted::<S>() {
        let what = wanted.what;
        let (mut writer, stream) = filled(&wanted);
        let mut other = writer.clone();
        // one task waits through both, and gives up the one write
        let task = Task::new();
        assert_eq!(write(&mut writer, task.cx().waker(), 10), None, "{what}");
        assert_eq!(write(&mut other, task.cx().waker(), 10), None, "{what}");
        (wanted.grant)(&wanted.harness, stream);
        let before = task.woken();
        assert!(before >= 2, "{what}: each is woken");
        // a short write would wake the others, as it gives lent storage back
        assert!(write(&mut writer, Waker::noop(), 2000).is_some(), "{what}");
        assert_eq!(task.woken(), before, "{what}: nobody else is told");
        assert_eq!(task.kept(), !wanted.takes_writers_out, "{what}");
        drop(other);
        assert!(!task.kept(), "{what}");
    }
}

fn a_dropped_writer_withdraws_its_wait_alone<S: ComparedSet>() {
    for wanted in wanted::<S>() {
        let what = wanted.what;
        let (mut stays, stream) = filled(&wanted);
        let mut dropped = stays.clone();
        let [waits, gone] = tasks();
        assert_eq!(write(&mut stays, waits.cx().waker(), 10), None, "{what}");
        assert_eq!(write(&mut dropped, gone.cx().waker(), 10), None, "{what}");
        assert!(gone.kept(), "{what}");
        drop(dropped);
        assert!(!gone.kept(), "{what}");
        assert!(waits.kept(), "{what}");
        (wanted.grant)(&wanted.harness, stream);
        assert_eq!(gone.woken(), 0, "{what}");
        assert!(waits.woken() > 0, "{what}");
    }
}

/// The write waits for the connection's credit, then for the stream's limit.
fn a_writer_that_waits_for_something_else_keeps_one_waker<S: ComparedSet>() {
    let harness = Harness::<S>::with_limits(50, SendBufferLimit::Unbounded);
    let (mut writer, stream) = harness.writer();
    assert_eq!(write(&mut writer, Waker::noop(), 50), Some(50));
    let polls: [Task; 2] = tasks();
    assert_eq!(write(&mut writer, polls[0].cx().waker(), 10), None);
    harness.more_data(1000);
    assert_eq!(woken(&polls), [1, 0]);
    // the stream's limit is 100
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut input = Bytes::from(vec![1; 60]);
    let mut writes = 0;
    while write_segment::<Writer<S>>(
        &mut visit(&mut writer, &options),
        &mut polls[1].cx(),
        &mut input,
    )
    .is_ready()
    {
        writes += 1;
    }
    assert!(writes > 0);
    assert_eq!(kept(&polls), [1]);
    harness.more_data(2000);
    assert_eq!(woken(&polls), [1, 0], "credit is not what it waits for");
    harness.more_credit(stream);
    assert_eq!(woken(&polls), [1, 1]);
}

// ---- both ----

fn a_shared_reader_takes_along_the_wait_of_the_exclusive_one<S: ComparedSet>()
where
    Receiving<S>: Read<Error: Debug> + Receiver<Family = Receiving<S>> + Unpin,
{
    let harness = Harness::<S>::new();
    harness.data(PEER_UNI, 10, 10, false);
    let mut reader = harness.accept_uni();
    let polls: [Task; 2] = tasks();
    assert_eq!(read(&mut reader, &polls[0]), None);
    let mut reader = IntoShared::<LocalShare>::into_shared(reader);
    assert_eq!(kept(&polls), [0]);
    assert_eq!(read(&mut reader, &polls[1]), None);
    assert_eq!(kept(&polls), [1], "it is the same handle");
}

fn a_shared_writer_takes_along_the_wait_of_the_exclusive_one<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut writer = harness.open_uni();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut input = Bytes::from(vec![1; 110]);
    let polls: [Task; 2] = tasks();
    while write_segment::<Sending<S>>(
        &mut visit(&mut writer, &options),
        &mut polls[0].cx(),
        &mut input,
    )
    .is_ready()
    {}
    assert_eq!(kept(&polls), [0]);
    let mut writer = IntoShared::<LocalShare>::into_shared(writer);
    assert_eq!(kept(&polls), [0]);
    assert_eq!(write(&mut writer, polls[1].cx().waker(), 10), None);
    assert_eq!(kept(&polls), [1], "it is the same handle");
}

/// The borrowed halves of a held stream keep no wait themselves: each part has
/// one of them at most.
fn a_borrowed_half_keeps_the_waker_it_was_polled_with_last<S>()
where
    S: ComparedSet + HeldEnds<(), TestTypes, ExtensionTestResets, SendParameters = Urgency>,
    <S as HeldEnds<(), TestTypes, ExtensionTestResets>>::WriteLimitReason: Debug,
{
    for wanted in wanted::<S>() {
        let (what, harness) = (wanted.what, &wanted.harness);
        let sending = harness.drive(|set, publish| {
            set.open_held::<_, _>(publish, Directionality::Unidirectional, None)
                .expect("a stream")
        });
        assert_eq!(sending, StreamId::from(v(2)));
        let write = |task: &Task, len| {
            harness.drive(|set, publish| {
                set.poll_write(
                    publish,
                    sending,
                    &mut task.cx(),
                    &mut None,
                    &mut Bytes::from(vec![1; len]),
                    &SendOptions::default(),
                )
                .is_ready()
            })
        };
        while write(&Task::new(), 200) {}
        let polls: [Task; 5] = tasks();
        for (at, task) in polls.iter().enumerate() {
            assert!(!write(task, 10), "{what}");
            assert_eq!(kept(&polls), [at], "{what}");
        }
        (wanted.grant)(harness, 2);
        assert!(polls[4].woken() > 0, "{what}");
        assert!(write(&Task::new(), 10), "{what}");
        assert_eq!(kept(&polls), [], "{what}");
    }

    let harness = Harness::<S>::new();
    harness.data(PEER_UNI, 10, 10, false);
    let accepted = harness.drive(|set, _| {
        set.poll_accept_held(
            Directionality::Unidirectional,
            StreamWaiter::new(&mut None, Waker::noop()),
        )
    });
    let Poll::Ready(Ok(receiving)) = accepted else {
        panic!("the peer opened a stream");
    };
    let read = |task: &Task| {
        harness.drive(|set, publish| {
            set.poll_read_into(
                publish,
                receiving,
                &mut task.cx(),
                &mut Vec::new().limit(64),
            )
            .is_ready()
        })
    };
    let polls: [Task; 5] = tasks();
    for (at, task) in polls.iter().enumerate() {
        assert!(!read(task));
        assert_eq!(kept(&polls), [at]);
    }
    harness.data(PEER_UNI, 0, 10, false);
    assert_eq!(woken(&polls), [0, 0, 0, 0, 1]);
    assert!(read(&polls[0]));
}

/// The second writer changes tasks before it gives way. Its previous
/// waker must go now, and the new task can enter the layer on both wake
/// and drop. The lender uses a RefCell, so reentry while borrowed fails.
#[test]
fn giving_way_follows_the_task_outside_the_connection_borrow() {
    use super::Lender;
    use std::{cell::RefCell, sync::Arc, task::Wake};

    thread_local! {
        static LAYER: RefCell<Option<Lender<Owned>>> = const { RefCell::new(None) };
        static CALLS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    }

    struct Reenter;
    impl Reenter {
        fn visit(&self, call: &'static str) {
            LAYER.with_borrow(|entry| {
                let lender = entry.as_ref().expect("the layer is live");
                let _borrow = lender.0.try_borrow_mut().expect("the operation let go");
                CALLS.with_borrow_mut(|calls| calls.push(call));
            });
        }
    }
    impl Wake for Reenter {
        fn wake(self: Arc<Self>) {
            self.visit("wake");
        }
    }
    impl Drop for Reenter {
        fn drop(&mut self) {
            self.visit("drop");
        }
    }

    let h = Harness::<Owned>::with_credit(10, 1000);
    let (mut first, _) = h.writer();
    let (mut second, _) = h.writer();
    let old = Task::new();
    assert_eq!(write(&mut first, Waker::noop(), 2000), Some(10));
    assert_eq!(write(&mut first, Waker::noop(), 2000), None);
    assert_eq!(write(&mut second, old.cx().waker(), 2000), None);
    h.more_data(20);
    assert_eq!(old.woken(), 1);
    LAYER.set(Some(h.lender.clone()));
    assert_eq!(
        write(&mut second, &Waker::from(Arc::new(Reenter)), 2000),
        None
    );
    assert!(!old.kept());
    assert_eq!(CALLS.take(), ["wake"]);
    drop(second);
    assert_eq!(CALLS.take(), ["drop"]);
    LAYER.take();
}

/// Owned has no direction lock. The lender still holds the layer during
/// clone, but neither waking nor dropping the task may need that borrow.
#[test]
fn only_clone_needs_the_borrow_for_owned_stream_credit() {
    use super::Lender;
    use std::{
        cell::RefCell,
        ptr,
        task::{RawWaker, RawWakerVTable},
    };
    thread_local! {
        static LAYER: RefCell<Option<Lender<Owned>>> = const { RefCell::new(None) };
        static CALLS: RefCell<Vec<(&'static str, bool)>> = const { RefCell::new(Vec::new()) };
    }
    fn record(call: &'static str) {
        LAYER.with_borrow(|entry| {
            let free = entry.as_ref().unwrap().0.try_borrow_mut().is_ok();
            CALLS.with_borrow_mut(|calls| calls.push((call, free)));
        });
    }
    fn clone(_: *const ()) -> RawWaker {
        record("clone");
        RawWaker::new(ptr::null(), &TABLE)
    }
    fn wake(_: *const ()) {
        record("wake");
    }
    fn release(_: *const ()) {
        record("drop");
    }
    static TABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake, release);
    let h = Harness::<Owned>::with_credit(1000, 10);
    let (mut writer, _) = h.writer();
    LAYER.set(Some(h.lender.clone()));
    #[allow(unsafe_code)]
    // SAFETY: a stateless, static table. No callback dereferences the pointer.
    let task = unsafe { Waker::from_raw(RawWaker::new(ptr::null(), &TABLE)) };
    assert_eq!(write(&mut writer, &task, 2000), Some(10));
    assert!(CALLS.take().is_empty());
    assert_eq!(write(&mut writer, &task, 2000), None);
    assert_eq!(CALLS.take(), [("clone", false)]);
    drop(writer);
    drop(task);
    assert_eq!(CALLS.take(), [("drop", true), ("drop", true)]);
    LAYER.take();
}
