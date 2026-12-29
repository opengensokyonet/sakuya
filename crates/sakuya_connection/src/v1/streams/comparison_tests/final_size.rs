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
        AbortReading as _, CloseStream as _, LocalSend, OffsetProgress, PeerEnd, PeerReceive,
        PeerReceiveResult as Outcome, PeerReceiveTarget as Target, ReadProgress as _,
        ResetStream as _, ResetWhen, SendProgress, SendTarget, StopStream as _,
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
    empty_write_keeps_the_credit_wait,
    confirmation_and_stop_have_independent_waits,
    a_stop_after_close_precedes_confirmation,
    a_fin_behind_a_gap_is_told_and_leaves_the_reading_as_it_is,
    a_reset_after_the_fin_changes_the_answer,
    a_reset_owes_nothing,
    the_waits_go_on_once_reading_is_given_up,
    the_accounted_end_is_the_farthest_data,
    known_size_terminates_beyond,
    empty_fin_can_still_be_reset,
    one_target_per_share,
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

type Reset = sakuya_stream_v1::receive::remote_reset::RemoteReset;
fn fin(n: u32) -> PeerEnd<Reset> {
    PeerEnd::Fin { final_size: v(n) }
}
fn reset(n: u32) -> PeerEnd<Reset> {
    PeerEnd::Reset(Reset {
        code: ApplicationErrorCode::new(v(2)),
        final_size: v(n),
    })
}
fn answer<R: PeerReceive<CloseCause = (), Reset = Reset>>(
    r: &mut R,
    t: &Task,
    known: Option<PeerEnd<Reset>>,
) -> Option<PeerEnd<Reset>> {
    let result = match known {
        None => r.poll_peer_end(&mut t.cx()).map_ok(Some),
        Some(end) => r
            .poll_peer_reset(
                &mut t.cx(),
                ResetWhen::OwedBelow(match end {
                    PeerEnd::Fin { final_size } => final_size,
                    PeerEnd::Reset(_) => v(0),
                }),
            )
            .map_ok(|r| r.map(PeerEnd::Reset)),
    };
    match result {
        Poll::Pending => None,
        Poll::Ready(answer) => answer.unwrap(),
    }
}
fn beyond<R: PeerReceive<CloseCause = ()>>(r: &mut R, t: &Task, offset: u32) -> Option<VarInt> {
    match r.poll_beyond(&mut t.cx(), v(offset)) {
        Poll::Pending => None,
        Poll::Ready(Ok(OffsetProgress::Reached(n))) => Some(n),
        answer => panic!("{answer:?}"),
    }
}
fn accounted<R: PeerReceive<CloseCause = ()>>(r: &R) -> VarInt {
    r.accounted_end().unwrap()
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

mod receiving;
use receiving::*;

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
    let mut all = pin!(other.confirmation());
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

mod borrowed;
use borrowed::*;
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
    assert_eq!((end.woken(), further.woken(), size.woken()), (0, 1, 1));
    assert!(matches!(
        reader.poll_peer_end(&mut end.cx()),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        reader.poll_beyond(&mut further.cx(), v(10)),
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
        let further = Task::new();
        assert_eq!(
            kept.poll_beyond(&mut further.cx(), v(10)),
            Poll::Ready(Ok(OffsetProgress::FinalSize(v(10))))
        );
        harness.end(panicked);
        assert_eq!((task.woken(), further.woken()), (0, 0));
        assert!(kept.reading_ended().is_err());
    }

    let harness = Harness::<S>::new();
    let (mut writer, stream) = harness.writer();
    write(&mut writer, 6);
    writer.close().expect("open");
    harness.send_and_acknowledge(stream);
    assert_eq!(sent!(writer, Task::new()), Some(v(6)));
}

fn confirmation_and_stop_have_independent_waits<S: ComparedSet>() {
    use sakuya_stream_v1::send::ConfirmedEnd;
    for panicked in [false, true] {
        let h = Harness::<S>::new();
        let (mut writer, id) = h.writer();
        let mut other = writer.clone();
        let [old, stop, ack, size] = core::array::from_fn(|_| Task::new());
        assert!(writer.poll_final_size(&mut old.cx()).is_pending());
        assert!(writer.poll_stopped(&mut stop.cx()).is_pending());
        assert!(writer.poll_confirmed(&mut ack.cx()).is_pending());
        assert!(!old.kept() && stop.kept() && ack.kept());
        assert!(other.poll_final_size(&mut size.cx()).is_pending());
        write(&mut writer, 6);
        writer.close().unwrap();
        assert_eq!(
            (old.woken(), size.woken(), ack.woken(), stop.woken()),
            (0, 1, 0, 0)
        );
        assert_eq!(
            writer.poll_final_size(&mut size.cx()),
            Poll::Ready(Ok(v(6)))
        );
        assert!(!ack.kept() && stop.kept());
        {
            let mut future = pin!(writer.confirmation());
            assert!(future.as_mut().poll(&mut old.cx()).is_pending());
            assert!(old.kept());
        }
        assert!(!old.kept() && stop.kept());
        assert!(writer.poll_confirmed(&mut ack.cx()).is_pending());
        h.send_and_acknowledge(id);
        assert_eq!((ack.woken(), stop.woken()), (1, 1));
        assert!(!ack.kept() && !stop.kept());
        assert_eq!(writer.poll_stopped(&mut stop.cx()), Poll::Ready(Ok(None)));
        h.stop_sending(id);
        assert_eq!(writer.poll_stopped(&mut stop.cx()), Poll::Ready(Ok(None)));
        assert!(
            matches!(writer.poll_confirmed(&mut ack.cx()), Poll::Ready(Ok(done))
            if done.final_size == v(6) && done.end == ConfirmedEnd::Fin)
        );
        h.end(panicked);
        assert!(matches!(
            writer.poll_confirmed(&mut ack.cx()),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            writer.poll_stopped(&mut stop.cx()),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            other.poll_final_size(&mut size.cx()),
            Poll::Ready(Err(_))
        ));
    }
}

fn a_stop_after_close_precedes_confirmation<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let (mut writer, id) = h.writer();
    write(&mut writer, 6);
    writer.close().unwrap();
    let [stop, ack] = core::array::from_fn(|_| Task::new());
    assert!(writer.poll_stopped(&mut stop.cx()).is_pending());
    assert!(writer.poll_confirmed(&mut ack.cx()).is_pending());
    h.stop_sending(id);
    assert_eq!((stop.woken(), ack.woken()), (1, 0));
    assert_eq!(
        writer.poll_stopped(&mut stop.cx()),
        Poll::Ready(Ok(Some(ApplicationErrorCode::new(v(3)))))
    );
    assert!(!stop.kept() && ack.kept());
    writer.withdraw_send_wait();
    assert!(!ack.kept());
}

fn empty_write_keeps_the_credit_wait<S: ComparedSet>() {
    let h = Harness::<S>::with_credit(1, 100);
    let (mut writer, _) = h.writer();
    write(&mut writer, 1);
    let task = Task::new();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    assert!(
        write_segment::<Writer<S>>(
            &mut visit(&mut writer, &options),
            &mut task.cx(),
            &mut Bytes::from_static(b"x")
        )
        .is_pending()
    );
    assert!(task.kept());
    write(&mut writer, 0);
    assert!(task.kept());
    assert_eq!(task.woken(), 0);
    h.more_data(100);
    assert_eq!(task.woken(), 1);
    write(&mut writer, 1);
    assert!(!task.kept());
}
