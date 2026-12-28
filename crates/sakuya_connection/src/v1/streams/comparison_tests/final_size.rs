//! Where a stream ends, asked and waited for, on both sets: the peer's final
//! size and how it was stated, the accounted end, and the final size of this
//! side's sending.

use crate::v1::streams::comparison_tests::{lend_segment, visit, write_segment};
use alloc::sync::Arc;
use core::{
    future::Future as _,
    pin::{Pin, pin},
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};
use std::task::Wake;

use bytes::{BufMut as _, Bytes};
use nitori_sync::{IntoShared as _, LocalShare};
use sakuya_stream_v1::{
    connection::{CloseReason, LayerEnd},
    send_options::{SendOptions, destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    encryption_level::EncryptionLevel,
    frame::{
        max_data::MaxDataFrame, max_stream_data::MaxStreamDataFrame,
        reset_stream::ResetStreamFrame, stop_sending::StopSendingFrame, stream::StreamFrame,
    },
    role::Role,
    stream_count::StreamCount,
    stream_id::{Directionality, StreamId},
    transport_parameters::integer::{
        InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
        InitialMaxStreamDataUni, InitialMaxStreamsBidi, InitialMaxStreamsUni,
    },
};

use super::{
    super::{
        FlowControlParameters, SendBufferLimit, StreamSetFacts, StreamWaiter,
        frame_release_tests::Intake,
        held_ends::HeldEnds,
        locked::tests::{Read, TestPublisher, TestTypes, publisher, written_through},
        send::{StreamIntentKey, StreamSetFrameSummary, StreamSummary},
        test_resets::ExtensionTestResets,
    },
    ComparedSet, ComparedWriter, Lender, Lent, Locked, Owned, Place, Rc, RefCell, role,
};
use crate::v1::application_handles::{
    layer_call::{LayerCall, LayerLender as _},
    stream::{
        AbortReading as _, AccountedEnd, CloseStream as _, IsReadingEnded as _,
        LocalFinalSize as _, RemoteFinalSize, RemoteTermination, ResetReceived as _,
        ResetStream as _, StopStream as _,
    },
    stream_layer::ApplicationStreams,
};

pub(super) type Sending<S> = <S as ApplicationStreams<Lender<S>, Place, role::Client>>::SendStream;
pub(super) type Receiving<S> =
    <S as ApplicationStreams<Lender<S>, Place, role::Client>>::ReceiveStream;
pub(super) type Writer<S> = <Sending<S> as nitori_sync::IntoShared<LocalShare>>::Shared;
pub(super) type Reader<S> = <Receiving<S> as nitori_sync::IntoShared<LocalShare>>::Shared;

/// Run `scenario`, generic over the set, on both sets.
macro_rules! on_both_sets {
    ($($scenario:ident),* $(,)?) => {
        mod owned {
            $(#[test]
            fn $scenario() {
                super::$scenario::<super::Owned>();
            })*
        }

        mod locked {
            $(#[test]
            fn $scenario() {
                super::$scenario::<super::Locked>();
            })*
        }
    };
}

pub(super) use on_both_sets;

mod observations;
on_both_sets!(
    a_fin_behind_a_gap_is_told_and_leaves_the_reading_as_it_is,
    a_reset_after_the_fin_changes_the_answer,
    a_reset_owes_nothing,
    the_waits_go_on_once_reading_is_given_up,
    the_accounted_end_is_the_farthest_data,
    a_known_final_size_leaves_the_wait_beyond_it_to_the_layers_end,
    each_share_keeps_one_waker_for_each_wait,
    a_dropped_share_withdraws_its_waits,
    a_share_takes_along_the_waits_of_the_handle_it_was,
    a_close_and_a_reset_fix_the_final_size_of_the_sending,
    the_peers_stop_fixes_the_final_size_of_the_sending,
    only_the_end_wakes_the_wait_for_the_final_size_of_the_sending,
    a_close_with_storage_lent_out_fixes_the_final_size_once_it_is_back,
    a_reset_with_storage_lent_out_fixes_the_final_size_of_a_close_at_once,
    the_layers_end_ends_every_wait,
    a_drivers_panic_ends_every_wait,
    a_reclaimed_stream_still_answers,
    the_borrowed_halves_keep_their_waits_in_the_stream,
    an_answer_to_a_borrowed_half_ends_its_wait,
    the_layers_end_ends_the_waits_of_borrowed_halves,
    the_borrowed_halves_of_a_reclaimed_stream_still_answer_and_wait,
);

// ---- the set and its peer ----

pub(super) fn v(value: u32) -> VarInt {
    VarInt::from_u32(value)
}

fn field(stream: u32) -> VarIntField<StreamId> {
    VarIntField::shortest(StreamId::from(v(stream)))
}

/// The first unidirectional stream of the peer, a server.
pub(super) const PEER_UNI: u32 = 3;

static SEVENS: [u8; 64] = [7; 64];

/// A set of a client and what its peer sends it.
pub(super) struct Harness<S> {
    pub(super) lender: Lender<S>,
    intake: Intake,
}

impl<S: ComparedSet> Harness<S> {
    pub(super) fn new() -> Self {
        Self::with_limits(1000, SendBufferLimit::default())
    }

    /// With `credit` bytes for all the streams together, on both sides.
    pub(super) fn with_limits(credit: u32, limit: SendBufferLimit) -> Self {
        Self::made(credit, 100, limit)
    }

    /// With `connection` bytes for all the streams together and `stream`
    /// for each unidirectional one, on both sides.
    pub(super) fn with_credit(connection: u32, stream: u32) -> Self {
        Self::made(connection, stream, SendBufferLimit::default())
    }

    pub(super) fn made(connection: u32, stream: u32, limit: SendBufferLimit) -> Self {
        let flow = FlowControlParameters {
            initial_max_data: InitialMaxData::new(v(connection)),
            initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(100)),
            initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(100)),
            initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(stream)),
            initial_max_streams_bidi: InitialMaxStreamsBidi::new(
                StreamCount::new(4).expect("a small count"),
            ),
            initial_max_streams_uni: InitialMaxStreamsUni::new(
                StreamCount::new(4).expect("a small count"),
            ),
        };
        let facts = StreamSetFacts {
            role: Role::Client,
            granted_to_peer: flow,
            granted_by_peer: flow,
            peer_reset_support: false,
        };
        let intake = Intake::default();
        let lent = Lent {
            set: S::made(facts, limit, &intake),
            publish: publisher(),
            end: None,
        };
        Self {
            lender: Lender(Rc::new(RefCell::new(lent))),
            intake,
        }
    }

    pub(super) fn published(&self) -> Vec<StreamIntentKey> {
        self.drive(|_, publish| S::published(publish, &self.intake))
    }

    pub(super) fn drive<R>(&self, op: impl FnOnce(&mut S, &mut TestPublisher) -> R) -> R {
        let lent = &mut *self.lender.0.borrow_mut();
        op(&mut lent.set, &mut lent.publish)
    }

    /// A STREAM frame of the peer with `len` bytes of `stream` at `offset`.
    pub(super) fn data(&self, stream: u32, offset: u32, len: usize, fin: bool) {
        assert!(self.takes_data(stream, offset, len, fin), "a frame refused");
    }

    /// As [`data`](Self::data); whether the set takes the frame.
    pub(super) fn takes_data(&self, stream: u32, offset: u32, len: usize, fin: bool) -> bool {
        let at = (offset > 0).then(|| VarIntField::shortest(v(offset)));
        let frame = StreamFrame::new(field(stream), at, &SEVENS[..len], fin)
            .expect("a short frame")
            .into_without_length()
            .into();
        self.drive(|set, publish| set.on_stream_frame(publish, EncryptionLevel::OneRtt, frame))
            .is_ok()
    }

    pub(super) fn reset(&self, stream: u32, final_size: u32) {
        let frame = ResetStreamFrame::new(
            field(stream),
            VarIntField::shortest(ApplicationErrorCode::new(v(2))),
            VarIntField::shortest(v(final_size)),
        );
        self.drive(|set, publish| set.on_reset_stream(publish, frame))
            .expect("the final size stands");
    }

    pub(super) fn stop_sending(&self, stream: u32) {
        let frame = StopSendingFrame::new(
            field(stream),
            VarIntField::shortest(ApplicationErrorCode::new(v(3))),
        );
        self.drive(|set, publish| set.on_stop_sending(publish, frame))
            .expect("a stream of this side");
    }

    /// The peer raises its limits of `stream` and of the connection.
    pub(super) fn more_credit(&self, stream: u32) {
        let frame = MaxStreamDataFrame::new(field(stream), VarIntField::shortest(v(500)));
        self.drive(|set, publish| set.on_max_stream_data(publish, frame))
            .expect("a stream of this side");
        self.more_data(5000);
    }

    /// The peer raises its limit of the connection.
    pub(super) fn more_data(&self, limit: u32) {
        let frame = MaxDataFrame::new(VarIntField::shortest(v(limit)));
        self.drive(|set, publish| set.on_max_data(publish, frame))
            .expect("a higher limit");
    }

    /// Have the set write what `stream` has into a packet.
    pub(super) fn send(&self, stream: u32) -> Vec<Read> {
        let key = StreamIntentKey::Stream(StreamId::from(v(stream)));
        let frames = self.drive(|set, publish| written_through(set, publish, key, 100, true));
        assert!(!frames.is_empty(), "nothing to send");
        frames
    }

    /// [`send`](Self::send), and the peer acknowledges it.
    pub(super) fn send_and_acknowledge(&self, stream: u32) {
        for frame in self.send(stream) {
            let Read::Stream {
                stream,
                offset,
                len,
                fin,
            } = frame
            else {
                panic!("not a STREAM frame: {frame:?}");
            };
            let summary = StreamSetFrameSummary::Stream(StreamSummary {
                stream_id: stream,
                offset,
                len,
                fin,
            });
            self.drive(|set, publish| set.on_frame_delivered(publish, summary));
        }
    }

    pub(super) fn end(&self, panicked: bool) {
        let end: LayerEnd<()> = LayerEnd::ConnectionClosed(CloseReason::IdleTimeout);
        self.drive(|set, publish| {
            if panicked {
                set.driver_panicked(end.clone());
            } else {
                set.layer_ended(publish, end.clone());
            }
        });
        self.lender.0.borrow_mut().end = Some(end);
    }

    /// Accept the peer's unidirectional stream, which it has opened.
    pub(super) fn accept_uni(&self) -> Receiving<S> {
        let call = LayerCall::new(self.lender.clone(), S::accept_uni());
        match pin!(call).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Ok(reader)) => reader,
            _ => panic!("the peer opened a stream"),
        }
    }

    /// A reader of the peer's unidirectional stream, opened by ten bytes at
    /// `offset`.
    pub(super) fn reader(&self, offset: u32) -> Reader<S> {
        self.data(PEER_UNI, offset, 10, false);
        self.accept_uni().into_shared()
    }

    pub(super) fn open_uni(&self) -> Sending<S> {
        let lender = self.lender.clone();
        let opened = lender.with(|set, publish| S::try_open_uni(set, publish, &lender));
        match opened {
            Ok(Ok(writer)) => writer.share,
            _ => panic!("a stream"),
        }
    }

    pub(super) fn writer(&self) -> (Writer<S>, u32) {
        let writer: Writer<S> = self.open_uni().into_shared();
        // the client's first unidirectional stream
        (writer, 2)
    }

    /// The reads of the peer's unidirectional stream give MAX_STREAMS once
    /// the stream is reclaimed.
    fn reclaimed_a_peer_stream(&self) -> bool {
        let lent = &mut *self.lender.0.borrow_mut();
        S::published(&mut lent.publish, &self.intake)
            .iter()
            .any(|key| matches!(key, StreamIntentKey::MaxStreams(_)))
    }
}

/// A waker that counts its wakes. Its clones beside the test's are those a
/// part or a registry keeps.
#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

pub(super) struct Task {
    wakes: Arc<Wakes>,
    waker: Waker,
}

impl Task {
    pub(super) fn new() -> Self {
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&wakes));
        Self { wakes, waker }
    }

    pub(super) fn cx(&self) -> Context<'_> {
        Context::from_waker(&self.waker)
    }

    pub(super) fn woken(&self) -> usize {
        self.wakes.0.load(Ordering::SeqCst)
    }

    /// Whether something else keeps the waker.
    pub(super) fn kept(&self) -> bool {
        // the task's own two
        Arc::strong_count(&self.wakes) > 2
    }
}

fn fin(final_size: u32) -> RemoteTermination {
    RemoteTermination::Fin {
        final_size: v(final_size),
    }
}

fn reset(final_size: u32) -> RemoteTermination {
    RemoteTermination::Reset {
        final_size: v(final_size),
        owed_end: v(0),
    }
}

/// The answer of a wait for the peer's end that is there at once, or `None`
/// while it waits.
fn answer<R: RemoteFinalSize<CloseCause = ()>>(
    reader: &mut R,
    task: &Task,
    known: Option<RemoteTermination>,
) -> Option<RemoteTermination> {
    match reader.poll_final_size(&mut task.cx(), known) {
        Poll::Ready(answer) => Some(answer.expect("the layer goes on")),
        Poll::Pending => None,
    }
}

fn beyond<R: AccountedEnd<CloseCause = ()>>(
    reader: &mut R,
    task: &Task,
    offset: u32,
) -> Option<VarInt> {
    match reader.poll_accounted_beyond(&mut task.cx(), v(offset)) {
        Poll::Ready(end) => Some(end.expect("the layer goes on")),
        Poll::Pending => None,
    }
}

fn accounted<R: AccountedEnd<CloseCause = ()>>(reader: &R) -> VarInt {
    reader.accounted_end().expect("the layer goes on")
}

/// One read of at most 64 bytes: the bytes it gave, zero at the end of the
/// stream, or `None` while it waits.
pub(super) fn read<R>(reader: &mut R, task: &Task) -> Option<usize>
where
    R: nitori_io::Read<Error: core::fmt::Debug> + nitori_call::Receiver<Family = R> + Unpin,
{
    let mut into = Vec::new().limit(64);
    let view = pin!(nitori_call::Receiver::view(Pin::new(reader)));
    match <R as nitori_io::Read>::poll_read(view, &mut task.cx(), &mut into) {
        Poll::Ready(read) => {
            read.expect("no failure");
            Some(into.into_inner().len())
        }
        Poll::Pending => None,
    }
}

pub(super) fn write<W: ComparedWriter>(writer: &mut W, len: usize) {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut input = Bytes::from(vec![1; len]);
    let written = write_segment::<W>(
        &mut visit(writer, &options),
        &mut Context::from_waker(Waker::noop()),
        &mut input,
    );
    assert!(matches!(written, Poll::Ready(Ok(_))), "{written:?}");
}

/// The final size of the sending, or `None` while it is waited for.
macro_rules! sent {
    ($writer:expr, $task:expr) => {
        match $writer.poll_final_size(&mut $task.cx()) {
            Poll::Ready(size) => Some(size.expect("the layer goes on")),
            Poll::Pending => None,
        }
    };
}

// ---- receiving ----

fn a_fin_behind_a_gap_is_told_and_leaves_the_reading_as_it_is<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(10);
    let task = Task::new();
    assert_eq!(answer(&mut reader, &task, None), None);
    harness.data(PEER_UNI, 20, 5, false);
    assert_eq!(task.woken(), 0, "more data says nothing of the end");
    harness.data(PEER_UNI, 25, 5, true);
    assert_eq!(task.woken(), 1);
    assert_eq!(answer(&mut reader, &task, None), Some(fin(30)));
    assert_eq!(answer(&mut reader, &task, Some(fin(30))), None);
    assert!(!reader.is_reading_ended());
    assert_eq!(
        read(&mut reader, &Task::new()),
        None,
        "the gap is still there"
    );

    harness.data(PEER_UNI, 0, 10, false);
    let mut read_all = 0;
    while let Some(len) = read(&mut reader, &Task::new()) {
        if len == 0 {
            break;
        }
        read_all += len;
    }
    assert_eq!(read_all, 20 + 10, "the data, then the normal end");
    assert!(reader.is_reading_ended());
}

fn a_reset_after_the_fin_changes_the_answer<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(10);
    harness.data(PEER_UNI, 20, 10, true);
    let task = Task::new();
    assert_eq!(answer(&mut reader, &task, None), Some(fin(30)));
    assert_eq!(answer(&mut reader, &task, Some(fin(30))), None);
    harness.data(PEER_UNI, 20, 10, true);
    assert_eq!(task.woken(), 0, "the FIN again says nothing new");
    harness.reset(PEER_UNI, 30);
    assert_eq!(task.woken(), 1);
    assert_eq!(answer(&mut reader, &task, Some(fin(30))), Some(reset(30)));
    assert_eq!(answer(&mut reader, &task, Some(reset(30))), None);
    harness.reset(PEER_UNI, 30);
    assert_eq!(task.woken(), 1, "the reset again says nothing new");
    assert_eq!(answer(&mut reader, &task, Some(reset(30))), None);
}

fn a_reset_owes_nothing<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(0);
    let task = Task::new();
    assert_eq!(answer(&mut reader, &task, None), None);
    harness.reset(PEER_UNI, 40);
    assert_eq!(task.woken(), 1);
    assert_eq!(answer(&mut reader, &task, None), Some(reset(40)));
    assert_eq!(accounted(&reader), v(40));
}

fn the_waits_go_on_once_reading_is_given_up<S: ComparedSet>() {
    for abandon in [false, true] {
        let harness = Harness::<S>::new();
        let mut reader = harness.reader(0);
        let (end, further) = (Task::new(), Task::new());
        assert_eq!(answer(&mut reader, &end, None), None);
        assert_eq!(beyond(&mut reader, &further, 10), None);
        if abandon {
            reader.abort_reading(ApplicationErrorCode::new(v(7)));
        } else {
            reader.stop(ApplicationErrorCode::new(v(7))).expect("open");
        }
        assert_eq!((end.woken(), further.woken()), (0, 0));
        assert!(end.kept() && further.kept());
        harness.data(PEER_UNI, 10, 10, false);
        assert_eq!(further.woken(), 1);
        assert_eq!(beyond(&mut reader, &further, 10), Some(v(20)));
        harness.reset(PEER_UNI, 30);
        assert_eq!(end.woken(), 1);
        assert_eq!(answer(&mut reader, &end, None), Some(reset(30)));
        assert_eq!(accounted(&reader), v(30));
    }
}

fn the_accounted_end_is_the_farthest_data<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(10);
    assert_eq!(accounted(&reader), v(20), "gaps before the data count");
    let task = Task::new();
    assert_eq!(beyond(&mut reader, &task, 19), Some(v(20)));
    assert_eq!(beyond(&mut reader, &task, 20), None, "equal is not beyond");
    harness.data(PEER_UNI, 0, 10, false);
    harness.data(PEER_UNI, 10, 10, false);
    assert_eq!(task.woken(), 0);
    assert_eq!(read(&mut reader, &Task::new()), Some(20));
    assert_eq!(accounted(&reader), v(20), "reading does not change it");
    assert_eq!(task.woken(), 0);
    harness.data(PEER_UNI, 30, 1, false);
    assert_eq!(task.woken(), 1);
    assert_eq!(beyond(&mut reader, &task, 20), Some(v(31)));

    // two shares wait for different offsets
    let mut other = reader.clone();
    let (near, far) = (Task::new(), Task::new());
    assert_eq!(beyond(&mut other, &near, 40), None);
    assert_eq!(beyond(&mut reader, &far, 60), None);
    harness.data(PEER_UNI, 40, 1, false);
    assert_eq!(near.woken(), 1);
    assert_eq!(beyond(&mut other, &near, 40), Some(v(41)));
    assert_eq!(beyond(&mut reader, &far, 60), None, "it registers again");
    harness.data(PEER_UNI, 60, 1, false);
    assert_eq!(beyond(&mut reader, &far, 60), Some(v(61)));
}

fn a_known_final_size_leaves_the_wait_beyond_it_to_the_layers_end<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(0);
    harness.data(PEER_UNI, 10, 10, true);
    let task = Task::new();
    assert_eq!(beyond(&mut reader, &task, 20), None);
    harness.reset(PEER_UNI, 20);
    assert_eq!(task.woken(), 0);
    assert!(task.kept());
    harness.end(false);
    assert_eq!(task.woken(), 1);
    assert!(matches!(
        reader.poll_accounted_beyond(&mut task.cx(), v(20)),
        Poll::Ready(Err(_))
    ));
}

fn each_share_keeps_one_waker_for_each_wait<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(0);
    assert_eq!(read(&mut reader, &Task::new()), Some(10));
    let [data, reset_wait, replaced, end, further] = core::array::from_fn(|_| Task::new());
    assert_eq!(read(&mut reader, &data), None);
    assert!(
        reader
            .poll_reset_received(&mut reset_wait.cx())
            .is_pending()
    );
    assert_eq!(answer(&mut reader, &replaced, None), None);
    assert_eq!(beyond(&mut reader, &further, 10), None);
    assert_eq!(answer(&mut reader, &end, None), None);
    assert!(!replaced.kept(), "a later poll takes its place");
    assert!(data.kept() && reset_wait.kept() && end.kept() && further.kept());

    harness.data(PEER_UNI, 10, 10, false);
    assert_eq!((data.woken(), further.woken()), (1, 1));
    assert_eq!((reset_wait.woken(), end.woken()), (0, 0));
    harness.reset(PEER_UNI, 20);
    assert_eq!((reset_wait.woken(), end.woken()), (1, 1));
    assert_eq!(replaced.woken(), 0);
}

fn a_dropped_share_withdraws_its_waits<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(0);
    let mut other = reader.clone();
    let [end, further, other_end, other_further] = core::array::from_fn(|_| Task::new());
    assert_eq!(answer(&mut reader, &end, None), None);
    assert_eq!(beyond(&mut reader, &further, 10), None);
    // a clone starts with no registration: dropping it takes none
    drop(reader.clone());
    assert!(end.kept() && further.kept());
    assert_eq!(answer(&mut other, &other_end, None), None);
    assert_eq!(beyond(&mut other, &other_further, 10), None);
    drop(reader);
    assert!(!end.kept() && !further.kept());
    harness.data(PEER_UNI, 10, 10, true);
    assert_eq!((end.woken(), further.woken()), (0, 0));
    assert_eq!((other_end.woken(), other_further.woken()), (1, 1));

    let (mut writer, _) = harness.writer();
    let mut other = writer.clone();
    let (mine, theirs) = (Task::new(), Task::new());
    assert_eq!(sent!(writer, mine), None);
    drop(writer.clone());
    assert!(mine.kept());
    assert_eq!(sent!(other, theirs), None);
    drop(writer);
    assert!(!mine.kept());
    other.close().expect("open");
    assert_eq!((mine.woken(), theirs.woken()), (0, 1));
}

fn a_share_takes_along_the_waits_of_the_handle_it_was<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    harness.data(PEER_UNI, 0, 10, false);
    let mut reader = harness.accept_uni();
    let (end, further) = (Task::new(), Task::new());
    assert_eq!(answer(&mut reader, &end, None), None);
    assert_eq!(beyond(&mut reader, &further, 10), None);
    let _shared: Reader<S> = reader.into_shared();
    assert!(end.kept() && further.kept());
    harness.data(PEER_UNI, 10, 10, true);
    assert_eq!((end.woken(), further.woken()), (1, 1));

    let mut writer = harness.open_uni();
    let task = Task::new();
    assert_eq!(sent!(writer, task), None);
    let mut shared: Writer<S> = writer.into_shared();
    assert!(task.kept());
    shared.close().expect("open");
    assert_eq!(task.woken(), 1);
}

// ---- sending ----

fn a_close_and_a_reset_fix_the_final_size_of_the_sending<S: ComparedSet>() {
    for close in [false, true] {
        let harness = Harness::<S>::new();
        let (mut writer, stream) = harness.writer();
        write(&mut writer, 12);
        if !close {
            // a reset keeps what was sent
            harness.send(stream);
        }
        let task = Task::new();
        assert_eq!(sent!(writer, task), None);
        if close {
            writer.close().expect("open");
        } else {
            writer.reset(ApplicationErrorCode::new(v(7))).expect("open");
        }
        assert_eq!(task.woken(), 1);
        assert_eq!(sent!(writer, task), Some(v(12)), "nothing was acknowledged");
        if close {
            writer
                .reset(ApplicationErrorCode::new(v(7)))
                .expect("not acknowledged");
            assert_eq!(sent!(writer, task), Some(v(12)));
        }
    }
}

fn the_peers_stop_fixes_the_final_size_of_the_sending<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let (mut writer, stream) = harness.writer();
    write(&mut writer, 9);
    harness.send(stream);
    let task = Task::new();
    assert_eq!(sent!(writer, task), None);
    harness.stop_sending(stream);
    assert_eq!(task.woken(), 1);
    assert_eq!(sent!(writer, task), Some(v(9)));
}

fn only_the_end_wakes_the_wait_for_the_final_size_of_the_sending<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let (mut writer, stream) = harness.writer();
    write(&mut writer, 8);
    let (task, acknowledged) = (Task::new(), Task::new());
    assert_eq!(sent!(writer, task), None);
    let mut other = writer.clone();
    let mut all = pin!(other.all_acknowledged());
    assert!(all.as_mut().poll(&mut acknowledged.cx()).is_pending());
    assert!(
        task.kept() && acknowledged.kept(),
        "neither takes the other's"
    );
    harness.more_credit(stream);
    write(&mut writer, 8);
    harness.send_and_acknowledge(stream);
    assert_eq!(task.woken(), 0);
    assert!(task.kept());
    writer.close().expect("open");
    assert_eq!(task.woken(), 1);
    assert_eq!(sent!(writer, task), Some(v(16)));
}

fn a_close_with_storage_lent_out_fixes_the_final_size_once_it_is_back<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let (mut writer, _) = harness.writer();
    write(&mut writer, 5);
    let mut other = writer.clone();
    let task = Task::new();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let written = lend_segment::<Writer<S>, _, _>(
        &mut visit(&mut writer, &options),
        &mut Context::from_waker(Waker::noop()),
        core::num::NonZeroUsize::new(7).expect("not zero"),
        |lent| {
            other.close().expect("open");
            assert_eq!(sent!(other, task), None, "the storage is still out");
            let granted = lent.granted().get();
            lent.buffer().put_bytes(1, granted);
            Ok::<_, ()>(granted)
        },
    );
    assert!(matches!(written, Poll::Ready(Ok(_))), "{written:?}");
    assert_eq!(task.woken(), 1);
    assert_eq!(sent!(other, task), Some(v(5 + 7)));
}

/// A close with storage lent out fixes nothing; a reset does, without waiting
/// for the storage, to what was sent, and the storage's return changes
/// nothing of the answer.
fn a_reset_with_storage_lent_out_fixes_the_final_size_of_a_close_at_once<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let (mut writer, stream) = harness.writer();
    write(&mut writer, 5);
    harness.send(stream);
    write(&mut writer, 3);
    let mut other = writer.clone();
    let task = Task::new();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let written = lend_segment::<Writer<S>, _, _>(
        &mut visit(&mut writer, &options),
        &mut Context::from_waker(Waker::noop()),
        core::num::NonZeroUsize::new(7).expect("not zero"),
        |lent| {
            other.close().expect("open");
            assert_eq!(sent!(other, task), None, "the storage is still out");
            other
                .reset(ApplicationErrorCode::new(v(7)))
                .expect("not acknowledged");
            assert_eq!(task.woken(), 1);
            assert_eq!(sent!(other, task), Some(v(5)));
            let granted = lent.granted().get();
            lent.buffer().put_bytes(1, granted);
            Ok::<_, ()>(granted)
        },
    );
    assert!(matches!(written, Poll::Ready(_)), "{written:?}");
    assert_eq!(task.woken(), 1);
    assert_eq!(sent!(other, task), Some(v(5)));
}

// ---- the borrowed halves of a selected set ----

/// The halves keep no registration: the stream keeps their waker once the
/// borrow of the set ends, one for each wait, until the next poll or until
/// the holder gives the half back.
fn the_borrowed_halves_keep_their_waits_in_the_stream<S>()
where
    S: ComparedSet + HeldEnds<(), TestTypes, ExtensionTestResets, SendParameters = Urgency>,
{
    let harness = Harness::<S>::new();
    harness.data(PEER_UNI, 0, 10, false);
    let accepted = harness.drive(|set, _| {
        set.poll_accept_held(
            Directionality::Unidirectional,
            StreamWaiter::new(&mut None, Waker::noop()),
        )
    });
    let Poll::Ready(Ok(receiving)) = accepted else {
        panic!("the peer opened a stream");
    };
    let sending = harness.drive(|set, publish| {
        set.open_held::<_, _>(publish, Directionality::Unidirectional, None)
            .expect("a stream")
    });
    let remote = |task: &Task| {
        harness.drive(|set, _| set.poll_remote_final_size(receiving, &mut task.cx(), None))
    };
    let further = |task: &Task, offset| {
        harness.drive(|set, _| set.poll_accounted_beyond(receiving, &mut task.cx(), v(offset)))
    };
    let local =
        |task: &Task| harness.drive(|set, _| set.poll_local_final_size(sending, &mut task.cx()));

    let [replaced, end, beyond, size] = core::array::from_fn(|_| Task::new());
    assert!(remote(&replaced).is_pending());
    assert!(remote(&end).is_pending());
    assert!(further(&beyond, 10).is_pending());
    assert!(local(&size).is_pending());
    assert!(!replaced.kept(), "a later poll takes its place");
    assert!(end.kept() && beyond.kept() && size.kept());

    harness.data(PEER_UNI, 10, 10, false);
    assert_eq!((end.woken(), beyond.woken()), (0, 1));
    harness.data(PEER_UNI, 20, 10, true);
    assert_eq!(end.woken(), 1);
    assert!(matches!(remote(&end), Poll::Ready(Ok(answer)) if answer == fin(30)));
    harness.drive(|set, publish| {
        set.reset::<_, _>(publish, sending, ApplicationErrorCode::new(v(7)))
            .expect("open");
    });
    assert_eq!(size.woken(), 1);
    assert!(matches!(local(&size), Poll::Ready(Ok(given)) if given == v(0)));

    // given back with a wait under way: nobody is woken, nothing is kept
    let abandoned = Task::new();
    assert!(further(&abandoned, 30).is_pending());
    harness.drive(|set, publish| set.reclaim_reader::<_, _>(publish, receiving));
    assert_eq!(abandoned.woken(), 0);
    assert!(!abandoned.kept());
    let sending = harness.drive(|set, publish| {
        set.open_held::<_, _>(publish, Directionality::Unidirectional, None)
            .expect("a stream")
    });
    let abandoned = Task::new();
    assert!(
        harness
            .drive(|set, _| set.poll_local_final_size(sending, &mut abandoned.cx()))
            .is_pending()
    );
    harness.drive(|set, publish| set.reclaim_writer::<_, _>(publish, sending));
    assert_eq!(abandoned.woken(), 0);
    assert!(!abandoned.kept());
}

/// Asked again for something that is there already, a borrowed half has its
/// answer and waits no more.
fn an_answer_to_a_borrowed_half_ends_its_wait<S>()
where
    S: ComparedSet + HeldEnds<(), TestTypes, ExtensionTestResets, SendParameters = Urgency>,
{
    let harness = Harness::<S>::new();
    harness.data(PEER_UNI, 0, 10, false);
    let accepted = harness.drive(|set, _| {
        set.poll_accept_held(
            Directionality::Unidirectional,
            StreamWaiter::new(&mut None, Waker::noop()),
        )
    });
    let Poll::Ready(Ok(receiving)) = accepted else {
        panic!("the peer opened a stream");
    };
    let further = |task: &Task, offset| {
        harness.drive(|set, _| set.poll_accounted_beyond(receiving, &mut task.cx(), v(offset)))
    };
    let remote = |task: &Task, known| {
        harness.drive(|set, _| set.poll_remote_final_size(receiving, &mut task.cx(), known))
    };

    let [beyond, changed, asks] = core::array::from_fn(|_| Task::new());
    assert!(further(&beyond, 10).is_pending());
    assert!(matches!(further(&asks, 9), Poll::Ready(Ok(end)) if end == v(10)));
    assert!(!beyond.kept());
    // the FIN is behind a gap: the data in it may still come
    harness.data(PEER_UNI, 20, 10, true);
    assert_eq!(beyond.woken(), 0);

    assert!(remote(&changed, Some(fin(30))).is_pending());
    assert!(matches!(remote(&asks, None), Poll::Ready(Ok(answer)) if answer == fin(30)));
    assert!(!changed.kept());
    harness.end(false);
    assert_eq!(changed.woken(), 0);
    assert!(!asks.kept());
}

/// The end of the layer wakes the waits the streams keep for borrowed halves.
fn the_layers_end_ends_the_waits_of_borrowed_halves<S>()
where
    S: ComparedSet + HeldEnds<(), TestTypes, ExtensionTestResets, SendParameters = Urgency>,
{
    for panicked in [false, true] {
        let harness = Harness::<S>::new();
        harness.data(PEER_UNI, 0, 10, false);
        let accepted = harness.drive(|set, _| {
            set.poll_accept_held(
                Directionality::Unidirectional,
                StreamWaiter::new(&mut None, Waker::noop()),
            )
        });
        let Poll::Ready(Ok(receiving)) = accepted else {
            panic!("the peer opened a stream");
        };
        let sending = harness.drive(|set, publish| {
            set.open_held::<_, _>(publish, Directionality::Unidirectional, None)
                .expect("a stream")
        });
        let [end, beyond, size] = core::array::from_fn(|_| Task::new());
        harness.drive(|set, _| {
            assert!(
                set.poll_remote_final_size(receiving, &mut end.cx(), None)
                    .is_pending()
            );
            assert!(
                set.poll_accounted_beyond(receiving, &mut beyond.cx(), v(10))
                    .is_pending()
            );
            assert!(
                set.poll_local_final_size(sending, &mut size.cx())
                    .is_pending()
            );
        });
        harness.end(panicked);
        assert_eq!((end.woken(), beyond.woken(), size.woken()), (1, 1, 1));
        // the lent halves come from a layer that goes on: the set answers
        // with its end all the same
        harness.drive(|set, _| {
            assert!(matches!(
                set.poll_remote_final_size(receiving, &mut end.cx(), None),
                Poll::Ready(Err(_))
            ));
            assert!(set.accounted_end(receiving).is_err());
            assert!(matches!(
                set.poll_local_final_size(sending, &mut size.cx()),
                Poll::Ready(Err(_))
            ));
        });
    }
}

/// A borrowed half finds its part by the stream's ID also once the stream was
/// reclaimed: what was settled is answered, and what can still be waited for
/// is ended by the layer's end.
fn the_borrowed_halves_of_a_reclaimed_stream_still_answer_and_wait<S>()
where
    S: ComparedSet + HeldEnds<(), TestTypes, ExtensionTestResets, SendParameters = Urgency>,
{
    for panicked in [false, true] {
        let harness = Harness::<S>::new();
        harness.data(PEER_UNI, 0, 10, true);
        let accepted = harness.drive(|set, _| {
            set.poll_accept_held(
                Directionality::Unidirectional,
                StreamWaiter::new(&mut None, Waker::noop()),
            )
        });
        let Poll::Ready(Ok(receiving)) = accepted else {
            panic!("the peer opened a stream");
        };
        for expected in [10, 0] {
            harness.drive(|set, publish| {
                let mut into = Vec::new();
                let read = set.poll_read_into(
                    publish,
                    receiving,
                    &mut Context::from_waker(Waker::noop()),
                    &mut into,
                );
                assert!(matches!(read, Poll::Ready(Ok(len)) if len == expected));
            });
        }
        assert!(harness.reclaimed_a_peer_stream());

        let [end, further] = core::array::from_fn(|_| Task::new());
        harness.drive(|set, _| {
            assert!(matches!(
                set.poll_remote_final_size(receiving, &mut end.cx(), None),
                Poll::Ready(Ok(answer)) if answer == fin(10)
            ));
            assert!(matches!(set.accounted_end(receiving), Ok(at) if at == v(10)));
            assert!(matches!(
                set.poll_accounted_beyond(receiving, &mut further.cx(), v(9)),
                Poll::Ready(Ok(at)) if at == v(10)
            ));
            assert!(
                set.poll_remote_final_size(receiving, &mut end.cx(), Some(fin(10)))
                    .is_pending()
            );
            assert!(
                set.poll_accounted_beyond(receiving, &mut further.cx(), v(10))
                    .is_pending()
            );
        });
        assert!(end.kept() && further.kept());
        assert_eq!((end.woken(), further.woken()), (0, 0));

        harness.end(panicked);
        assert_eq!((end.woken(), further.woken()), (1, 1));
        harness.drive(|set, _| {
            assert!(matches!(
                set.poll_remote_final_size(receiving, &mut end.cx(), Some(fin(10))),
                Poll::Ready(Err(_))
            ));
            assert!(matches!(
                set.poll_accounted_beyond(receiving, &mut further.cx(), v(10)),
                Poll::Ready(Err(_))
            ));
        });
    }

    // the sending half: all of it is settled once the stream is reclaimed
    let harness = Harness::<S>::new();
    let sending = harness.drive(|set, publish| {
        set.open_held::<_, _>(publish, Directionality::Unidirectional, None)
            .expect("a stream")
    });
    let task = Task::new();
    harness.drive(|set, publish| {
        let written = set.poll_write(
            publish,
            sending,
            &mut task.cx(),
            &mut None,
            &mut Bytes::from_static(b"sealed"),
            &SendOptions::default(),
        );
        assert!(matches!(written, Poll::Ready(Ok(_))));
        set.close::<_, _>(publish, sending).expect("open");
    });
    harness.send_and_acknowledge(2);
    harness.drive(|set, _| {
        assert!(matches!(
            set.poll_local_final_size(sending, &mut task.cx()),
            Poll::Ready(Ok(size)) if size == v(6)
        ));
    });
    assert!(!task.kept());
}

// ---- the end of the layer ----

fn ends_every_wait<S: ComparedSet>(panicked: bool) {
    let harness = Harness::<S>::new();
    let mut reader = harness.reader(0);
    let (mut writer, _) = harness.writer();
    let [end, further, size] = core::array::from_fn(|_| Task::new());
    assert_eq!(answer(&mut reader, &end, None), None);
    assert_eq!(beyond(&mut reader, &further, 10), None);
    assert_eq!(sent!(writer, size), None);
    harness.end(panicked);
    assert_eq!((end.woken(), further.woken(), size.woken()), (1, 1, 1));
    assert!(matches!(
        reader.poll_final_size(&mut end.cx(), None),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        reader.poll_accounted_beyond(&mut further.cx(), v(10)),
        Poll::Ready(Err(_))
    ));
    assert!(reader.accounted_end().is_err());
    assert!(matches!(
        writer.poll_final_size(&mut size.cx()),
        Poll::Ready(Err(_))
    ));
    assert!(!end.kept() && !further.kept() && !size.kept());
}

fn the_layers_end_ends_every_wait<S: ComparedSet>() {
    ends_every_wait::<S>(false);
}

fn a_drivers_panic_ends_every_wait<S: ComparedSet>() {
    ends_every_wait::<S>(true);
}

fn a_reclaimed_stream_still_answers<S: ComparedSet>() {
    for panicked in [false, true] {
        let harness = Harness::<S>::new();
        harness.data(PEER_UNI, 0, 10, true);
        let mut reader: Reader<S> = harness.accept_uni().into_shared();
        let mut kept = reader.clone();
        assert_eq!(read(&mut reader, &Task::new()), Some(10));
        assert_eq!(read(&mut reader, &Task::new()), Some(0));
        assert!(harness.reclaimed_a_peer_stream());
        let task = Task::new();
        assert_eq!(answer(&mut kept, &task, None), Some(fin(10)));
        assert_eq!(accounted(&kept), v(10));
        assert_eq!(beyond(&mut kept, &task, 9), Some(v(10)));
        assert_eq!(answer(&mut kept, &task, Some(fin(10))), None);
        let further = Task::new();
        assert_eq!(beyond(&mut kept, &further, 10), None);
        harness.end(panicked);
        assert_eq!((task.woken(), further.woken()), (1, 1));
    }

    let harness = Harness::<S>::new();
    let (mut writer, stream) = harness.writer();
    write(&mut writer, 6);
    writer.close().expect("open");
    harness.send_and_acknowledge(stream);
    assert_eq!(sent!(writer, Task::new()), Some(v(6)));
}
