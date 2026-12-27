//! The streams take turns at what the connection shares among them: who is
//! woken first may take all there is, and then waits behind the others.

use nitori_io::{Filled, LentBuffer, LentOutcome};

use super::*;

/// How many streams write, each all it can.
const STREAMS: usize = 4;

/// Notes the stream whose task is woken, as an executor queues it.
struct Queued {
    queue: Arc<Mutex<Vec<usize>>>,
    stream: usize,
}

impl Wake for Queued {
    fn wake(self: Arc<Self>) {
        self.queue.lock().expect("no panic").push(self.stream);
    }
}

/// Writes all it can once.
type Write = fn(&mut Writer, &Waker) -> Poll<usize>;

fn write_bytes(writer: &mut Writer, waker: &Waker) -> Poll<usize> {
    poll_write(writer, &mut Bytes::from(vec![1; 5000]), waker)
}

fn write_lent(writer: &mut Writer, waker: &Waker) -> Poll<usize> {
    let wanted = NonZeroUsize::new(5000).expect("wanted");
    let fill = |lent: &mut LentBuffer<&mut BytesMut>| {
        let count = lent.buffer().remaining_mut();
        lent.buffer().put_bytes(1, count);
        Ok::<_, ()>(Filled {
            value: (),
            options: (),
        })
    };
    Pin::new(writer)
        .poll_write_lent(&mut Context::from_waker(waker), wanted, fill)
        .map(|outcome| match outcome.expect("the write goes on") {
            Some(LentOutcome::Kept(kept)) => kept.count.get(),
            other => panic!("the storage is filled: {other:?}"),
        })
}

/// Streams that write, each in a task of its own.
struct Tasks {
    writers: Vec<Writer>,
    /// Of the task of each stream, and of one more.
    wakers: Vec<Waker>,
    queue: Arc<Mutex<Vec<usize>>>,
    write: Write,
}

impl Tasks {
    fn new(layer: &Layer, write: Write) -> Self {
        let queue = Arc::<Mutex<Vec<usize>>>::default();
        let waker = |stream| {
            let queue = Arc::clone(&queue);
            Waker::from(Arc::new(Queued { queue, stream }))
        };
        Self {
            writers: (0..STREAMS).map(|_| open_writer(layer)).collect(),
            wakers: (0..=STREAMS).map(waker).collect(),
            queue,
            write,
        }
    }

    /// Of streams of which the first wrote all there is room for, and all
    /// wait for more, in their order.
    fn waiting(layer: &Layer, write: Write) -> Self {
        let mut tasks = Self::new(layer, write);
        assert!(tasks.poll(0) > 0);
        for stream in 1..STREAMS {
            assert_eq!(tasks.poll(stream), 0);
        }
        tasks
    }

    /// The streams whose tasks were woken since this was asked, in that
    /// order.
    fn woken(&self) -> Vec<usize> {
        core::mem::take(&mut *self.queue.lock().expect("no panic"))
    }

    /// Poll the task of `stream`, which writes until it has to wait: how many
    /// bytes it wrote.
    fn poll(&mut self, stream: usize) -> usize {
        let mut written = 0;
        while let Poll::Ready(count) = (self.write)(&mut self.writers[stream], &self.wakers[stream])
        {
            written += count;
        }
        written
    }

    /// Poll each task that is woken but those of `held`, until none is: the
    /// streams that wrote. The task woken last is polled first if
    /// `last_first`, as executors do that keep it at hand, and the others in
    /// the order they were woken.
    fn run_as(&mut self, last_first: bool, held: &[usize]) -> Vec<usize> {
        let mut wrote = Vec::new();
        for _ in 0..2 {
            let mut woken = self.woken();
            if last_first && let Some(last) = woken.pop() {
                woken.insert(0, last);
            }
            woken.retain(|stream| !held.contains(stream));
            wrote.extend(woken.into_iter().filter(|&stream| self.poll(stream) > 0));
        }
        assert_eq!(self.woken(), [0; 0], "a stream gives way once");
        wrote
    }

    /// Poll each task that is woken but those of `held`, in their order.
    fn run(&mut self, held: &[usize]) -> Vec<usize> {
        self.run_as(false, held)
    }
}

/// Room for one of the streams' writes at a time.
fn one_at_a_time() -> (Set, Layer, Intake, Publish) {
    client_with_budget(
        1_000_000,
        1_000_000,
        fixed(1024 + SharedSendBufferBudget::PIECE_OVERHEAD),
    )
}

/// What `stream` keeps is sent and acknowledged.
fn acknowledge(set: &mut Set, publish: &mut Publish, stream: usize) {
    acknowledge_some(set, publish, stream, 10_000);
}

/// Some of what `stream` keeps, as much as fits in `room` bytes, is sent and
/// acknowledged.
fn acknowledge_some(set: &mut Set, publish: &mut Publish, stream: usize, room: usize) {
    let key = StreamIntentKey::Stream(id(4 * stream as u32));
    for frame in super::super::super::tests::written(set, key, room, false) {
        let super::super::super::tests::Read::Stream {
            stream,
            offset,
            len,
            fin,
        } = frame
        else {
            panic!("a STREAM frame is written: {frame:?}");
        };
        lent(set).on_frame_delivered(
            publish,
            StreamSetFrameSummary::Stream(StreamSummary {
                stream_id: stream,
                offset,
                len,
                fin,
            }),
        );
    }
}

#[test]
fn streams_take_turns_at_the_send_buffer_budget() {
    for (write, last_first) in [
        (write_bytes as Write, false),
        (write_bytes, true),
        (write_lent, false),
        (write_lent, true),
    ] {
        let (mut set, layer, _intake, mut publish) = one_at_a_time();
        let mut tasks = Tasks::waiting(&layer, write);
        // the first wrote, and was the first to wait for more
        let mut wrote = 0;
        for turn in 0..3 * STREAMS {
            acknowledge(&mut set, &mut publish, wrote);
            wrote = turn % STREAMS;
            assert_eq!(tasks.run_as(last_first, &[]), [wrote]);
        }
    }
}

/// One packet may acknowledge several frames, each of which gives room back
/// and wakes a stream before any of them runs.
#[test]
fn streams_take_turns_at_room_that_comes_back_in_parts() {
    for last_first in [false, true] {
        let (mut set, layer, _intake, mut publish) = some_at_a_time();
        let mut tasks = Tasks::waiting(&layer, write_bytes);
        for stream in 0..STREAMS {
            for _ in 0..2 {
                acknowledge_some(&mut set, &mut publish, 0, 500);
            }
            assert_eq!(tasks.run_as(last_first, &[]), [stream]);
        }
    }
}

#[test]
fn streams_take_turns_at_the_connections_credit() {
    for (write, last_first) in [
        (write_bytes as Write, false),
        (write_bytes, true),
        (write_lent, false),
        (write_lent, true),
    ] {
        let (mut set, layer, _intake, mut publish) =
            client_with_budget(1_000_000, 100, SendBufferLimit::Unbounded);
        let mut tasks = Tasks::waiting(&layer, write);
        for turn in 0..3 * STREAMS {
            lent(&mut set)
                .on_max_data(&mut publish, max_data(100 * (turn as u32 + 2)))
                .expect("taken");
            assert_eq!(tasks.run_as(last_first, &[]), [turn % STREAMS]);
        }
    }
}

/// A write the application holds and does not poll holds up no other, and
/// goes first once it is polled.
#[test]
fn a_write_that_is_not_polled_holds_up_no_other() {
    let (mut set, layer, _intake, mut publish) = one_at_a_time();
    let mut tasks = Tasks::waiting(&layer, write_bytes);
    for (from, to) in [(0, 0), (0, 2), (2, 3), (3, 0), (0, 2)] {
        acknowledge(&mut set, &mut publish, from);
        assert_eq!(tasks.run(&[1]), [to]);
    }
    assert_eq!(tasks.poll(1), 0);
    acknowledge(&mut set, &mut publish, 2);
    assert_eq!(tasks.run(&[]), [1]);
}

/// A larger limit of its own is nothing a stream waits for that waits for
/// what the streams share: it does not go ahead of the others.
#[test]
fn a_larger_stream_limit_lets_no_stream_go_ahead() {
    let (mut set, layer, _intake, mut publish) = one_at_a_time();
    let mut tasks = Tasks::waiting(&layer, write_bytes);
    acknowledge(&mut set, &mut publish, 0);
    assert_eq!(tasks.run(&[]), [0], "it was the first to wait");
    lent(&mut set)
        .on_max_stream_data(&mut publish, max_stream_data(12, 2_000_000))
        .expect("taken");
    acknowledge(&mut set, &mut publish, 0);
    assert_eq!(tasks.run(&[]), [1]);
}

/// A write of another holder of a stream waits where the first does.
#[test]
fn the_writes_of_a_stream_share_its_place() {
    let (mut set, layer, _intake, mut publish) = one_at_a_time();
    let mut tasks = Tasks::waiting(&layer, write_bytes);
    acknowledge(&mut set, &mut publish, 0);
    assert_eq!(tasks.run(&[]), [0], "it was the first to wait");
    let last = tasks.writers.pop().expect("four write");
    let last = IntoShared::<SyncShare>::into_shared(last);
    let mut another = last.clone();
    let input = &mut Bytes::from(vec![1; 5000]);
    assert!(poll_write(&mut another, input, &tasks.wakers[STREAMS]).is_pending());
    acknowledge(&mut set, &mut publish, 0);
    assert_eq!(tasks.woken(), [1, 2, 3, STREAMS, 0]);
}

/// A write made after another of its handle was given up, here in another task,
/// waits in its stead.
#[test]
fn a_write_waits_where_one_given_up_did() {
    let (mut set, layer, _intake, mut publish) = one_at_a_time();
    let mut tasks = Tasks::waiting(&layer, write_bytes);
    acknowledge(&mut set, &mut publish, 0);
    assert_eq!(tasks.run(&[]), [0], "it was the first to wait");
    let another = &tasks.wakers[STREAMS];
    assert!(write_bytes(&mut tasks.writers[1], another).is_pending());
    acknowledge(&mut set, &mut publish, 0);
    assert_eq!(tasks.woken(), [STREAMS, 2, 3, 0]);
}

/// A write taken as it is whose input panics took nothing, so the stream keeps
/// its place; the others go on meanwhile.
#[test]
fn a_write_whose_input_panics_holds_up_no_other() {
    let (mut set, layer, _intake, mut publish) = one_at_a_time();
    let mut tasks = Tasks::waiting(&layer, write_bytes);
    acknowledge(&mut set, &mut publish, 0);
    assert_eq!(tasks.run(&[]), [0], "it was the first to wait");
    acknowledge(&mut set, &mut publish, 0);
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut input = wakes::PanickingInput(|| (), Bytes::from(vec![1; 5000]));
        Pin::new(&mut tasks.writers[1]).poll_write(
            &mut Context::from_waker(&tasks.wakers[1]),
            &mut input,
            &(),
        )
    }));
    assert!(unwound.is_err());
    assert_eq!(tasks.run(&[1]), [2]);
    assert_eq!(tasks.poll(1), 0);
    acknowledge(&mut set, &mut publish, 2);
    assert_eq!(tasks.run(&[]), [1]);
}

/// A write of no bytes is no turn.
#[test]
fn a_write_of_nothing_leaves_the_stream_its_place() {
    let (mut set, layer, _intake, mut publish) = one_at_a_time();
    let mut tasks = Tasks::waiting(&layer, write_bytes);
    acknowledge(&mut set, &mut publish, 0);
    assert_eq!(tasks.run(&[]), [0], "it was the first to wait");
    let nothing = poll_write(&mut tasks.writers[1], &mut Bytes::new(), &tasks.wakers[1]);
    assert_eq!(nothing, Poll::Ready(0));
    assert_eq!(tasks.poll(1), 0);
    acknowledge(&mut set, &mut publish, 0);
    // ahead of its turn it gives way to nobody, as it takes nothing
    let nothing = poll_write(&mut tasks.writers[3], &mut Bytes::new(), &tasks.wakers[3]);
    assert_eq!(nothing, Poll::Ready(0));
    assert_eq!(tasks.run(&[]), [1]);
}

/// Room for several writes, of which one stream took all at first.
fn some_at_a_time() -> (Set, Layer, Intake, Publish) {
    client_with_budget(1_000_000, 1_000_000, fixed(5000))
}

/// While data is kept, room that comes back wakes one stream, whose turn it
/// is, and it alone.
#[test]
fn room_that_comes_back_wakes_one_stream_at_a_time() {
    let (mut set, layer, _intake, mut publish) = some_at_a_time();
    let mut tasks = Tasks::waiting(&layer, write_bytes);
    for stream in 0..STREAMS {
        acknowledge_some(&mut set, &mut publish, 0, 1000);
        assert_eq!(tasks.woken(), [stream]);
        assert!(tasks.poll(stream) > 0);
        assert_eq!(tasks.woken(), [0; 0]);
    }
}

/// A write that leaves room has the next stream woken, and it alone.
#[test]
fn a_write_that_leaves_room_wakes_the_next_stream() {
    let (mut set, layer, _intake, mut publish) = some_at_a_time();
    let mut tasks = Tasks::waiting(&layer, write_bytes);
    acknowledge_some(&mut set, &mut publish, 0, 2000);
    assert_eq!(tasks.woken(), [0]);
    // of more than a block, so that it is kept as it is and takes no loan,
    // which would give room back
    let mut some = Bytes::from(vec![1; 1100]);
    let written = poll_write(&mut tasks.writers[0], &mut some, &tasks.wakers[0]);
    assert_eq!(written, Poll::Ready(1100));
    assert_eq!(tasks.woken(), [1]);
}

/// The application may drop a write that waits and keep the stream, which
/// tells nobody: the next room that comes back wakes another stream.
#[test]
fn a_write_that_never_comes_back_holds_up_no_other_for_long() {
    let (mut set, layer, _intake, mut publish) = some_at_a_time();
    let mut tasks = Tasks::waiting(&layer, write_bytes);
    for stream in 0..STREAMS {
        acknowledge_some(&mut set, &mut publish, 0, 500);
        assert_eq!(tasks.woken(), [stream]);
    }
    // whoever comes late takes what there is all the same, once it gave way
    assert_eq!(tasks.poll(2), 0);
    assert_eq!(tasks.woken(), [2]);
    assert!(tasks.poll(2) > 0);
    assert_eq!(tasks.woken(), [0; 0]);
}

/// A stream given up, closed or reset after it was woken has the next one
/// woken at once.
#[test]
fn a_stream_that_ends_passes_its_turn_on() {
    type End = fn(&mut Option<Writer>);
    let ends: [(End, &[usize]); 3] = [
        (|writer| drop(writer.take()), &[2]),
        // its own write is told
        (
            |writer| writer.as_mut().expect("there").close().expect("open"),
            &[1, 2],
        ),
        (
            |writer| {
                let code = ApplicationErrorCode::new(v(1));
                writer.as_mut().expect("there").reset(code).expect("open");
            },
            &[1, 2],
        ),
    ];
    for (end, woken) in ends {
        let (mut set, layer, _intake, mut publish) = some_at_a_time();
        let mut tasks = Tasks::waiting(&layer, write_bytes);
        for stream in 0..2 {
            acknowledge_some(&mut set, &mut publish, 0, 500);
            assert_eq!(tasks.woken(), [stream]);
        }
        // it keeps no data, so no room comes back with it
        let mut writer = Some(tasks.writers.remove(1));
        end(&mut writer);
        assert_eq!(tasks.woken(), woken);
    }
}

/// A write woken for the budget that has to wait for the stream's own limit
/// now has the next stream woken at once.
#[test]
fn a_write_that_waits_for_its_own_limit_passes_its_turn_on() {
    // the last write is of more than a block, so that it is kept as it is and
    // takes no loan, which would give room back
    const LIMIT: usize = 3000;
    const LAST: usize = 1100;
    let piece = LIMIT + SharedSendBufferBudget::PIECE_OVERHEAD;
    let (mut set, layer, _intake, mut publish) =
        client_with_budget(LIMIT as u32, 1_000_000, fixed(3 * piece - LAST));
    let mut tasks = Tasks::new(&layer, write_bytes);
    let last = tasks.writers.pop().expect("four write");
    let mut last = IntoShared::<SyncShare>::into_shared(last);
    let mut another = last.clone();
    let wakers = tasks.wakers.clone();
    let bytes = |count| Bytes::from(vec![1; count]);
    for writer in tasks.writers.iter_mut().take(2) {
        let wrote = poll_write(writer, &mut bytes(LIMIT), &wakers[0]);
        assert_eq!(wrote, Poll::Ready(LIMIT));
    }
    assert_eq!(
        poll_write(&mut last, &mut bytes(LIMIT - LAST), &wakers[3]),
        Poll::Ready(LIMIT - LAST)
    );
    assert!(poll_write(&mut last, &mut bytes(100), &wakers[3]).is_pending());
    assert!(poll_write(&mut tasks.writers[2], &mut bytes(100), &wakers[2]).is_pending());
    acknowledge_some(&mut set, &mut publish, 0, 10_000);
    assert_eq!(tasks.woken(), [3]);
    // another holder takes what the stream may still write
    let wrote = poll_write(&mut another, &mut bytes(LAST), &wakers[STREAMS]);
    assert_eq!(wrote, Poll::Ready(LAST));
    assert_eq!(tasks.woken(), [0; 0]);
    assert!(poll_write(&mut last, &mut bytes(100), &wakers[3]).is_pending());
    assert_eq!(tasks.woken(), [2]);
}

/// Once only lent storage is kept, room may never come back again: all are
/// woken, as one that was woken before may not come back.
#[test]
fn all_are_woken_once_only_lent_storage_is_kept() {
    let (mut set, layer, _intake, mut publish) = some_at_a_time();
    let lender = layer.try_open_uni().expect("a stream");
    let lender = lender.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let mut lender: views::SharedWriter = IntoShared::<SyncShare>::into_shared(lender);
    let mut view = views::view(&mut lender);
    views::write(&mut view, 1, 10);
    let tasks = Tasks::waiting(&layer, write_bytes);
    acknowledge_some(&mut set, &mut publish, 0, 500);
    assert_eq!(tasks.woken(), [0]);
    acknowledge_some(&mut set, &mut publish, 0, 10_000);
    assert_eq!(tasks.woken(), [1, 2, 3]);
    drop(view);
}

/// The I/O adapter must not inspect the input before the view can withdraw
/// an old registration, even when the application keeps the writer.
#[test]
fn the_first_buffer_call_through_the_writer_can_unwind() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    struct Input;
    impl bytes::Buf for Input {
        fn remaining(&self) -> usize {
            panic!("inspecting input")
        }
        fn chunk(&self) -> &[u8] {
            unreachable!()
        }
        fn advance(&mut self, _: usize) {
            unreachable!()
        }
    }
    let (mut set, layer, _intake, mut publish) = some_at_a_time();
    let mut tasks = Tasks::waiting(&layer, write_bytes);
    acknowledge_some(&mut set, &mut publish, 0, 1000);
    assert_eq!(tasks.woken(), [0]);
    let panic = catch_unwind(AssertUnwindSafe(|| {
        let _ = Pin::new(&mut tasks.writers[0]).poll_write(
            &mut Context::from_waker(&tasks.wakers[0]),
            &mut Input,
            &(),
        );
    }))
    .unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"inspecting input"));
    assert_eq!(tasks.woken(), [1]);
    assert!(tasks.poll(1) > 0);
    assert_eq!(tasks.poll(0), 0);
}
