//! The strategy's publisher panics in an operation that had taken out who
//! waits on the set, on both sets: they are woken all the same, with no lock
//! of the set held, and the driver's panic that follows leaves none behind.
//! After an operation of the application, what they waited for is there without
//! that panic. The waker that a new wait to open replaces is dropped with no
//! lock held.

use crate::v1::application_handles::stream::{PeerReceive as _, ResetWhen};
use crate::v1::streams::comparison_tests::{visit, write_segment};
use alloc::{sync::Arc, vec::Vec};
use core::{
    future::Future as _,
    pin::{Pin, pin},
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};
use std::task::Wake;

use bytes::{BufMut as _, Bytes};
use sakuya_stream_v1::send_options::{
    SendOptions, destination::AnyActiveLinkPath, urgency::Urgency,
};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    stream_count::StreamCount,
    stream_id::Directionality,
    transport_parameters::integer::{
        InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
        InitialMaxStreamDataUni, InitialMaxStreamsBidi, InitialMaxStreamsUni,
    },
};

use super::{
    super::{
        FlowControlParameters, frame_release_tests::publisher_panics, set_state::max_streams_frame,
    },
    ComparedSet, LockWatch, Locked, Owned,
    final_size::{Harness, PEER_UNI, Reader, Writer, on_both_sets, v},
};
use crate::v1::application_handles::{
    layer_call::{LayerCall, LayerLender as _},
    stream::{AbortReading as _, LocalSend as _, ResetStream as _},
};

on_both_sets!(
    a_stop_of_the_peer_wakes_who_waits_on_the_sending,
    a_reset_of_the_application_wakes_who_waits_on_the_sending,
    giving_up_the_reading_wakes_who_waits_to_read,
    a_frame_that_ends_a_stream_wakes_who_waits_on_it,
    a_larger_stream_limit_wakes_who_waits_to_open,
    the_peers_parameters_wake_who_waits_to_open,
    a_waker_a_wait_to_open_replaces_is_dropped_outside_the_locks,
);

// ---- who waits ----

/// What a waker of the tests saw.
struct Seen {
    wakes: AtomicUsize,
    /// How often it was woken while a lock was held.
    under_a_lock: AtomicUsize,
    locks_free: LockWatch,
}

impl Wake for Seen {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
        if !(self.locks_free)() {
            self.under_a_lock.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// A task that waits on the set.
pub(super) struct Task {
    seen: Arc<Seen>,
    waker: Waker,
}

impl Task {
    /// One that looks at the locks of the set of `harness`, and of the
    /// streams it has now.
    pub(super) fn new<S: ComparedSet>(harness: &Harness<S>) -> Self {
        let seen = Arc::new(Seen {
            wakes: AtomicUsize::new(0),
            under_a_lock: AtomicUsize::new(0),
            locks_free: harness.drive(|set, _| S::lock_watch(set)),
        });
        let waker = Waker::from(Arc::clone(&seen));
        Self { seen, waker }
    }

    pub(super) fn cx(&self) -> Context<'_> {
        Context::from_waker(&self.waker)
    }

    #[track_caller]
    pub(super) fn assert_quiet(&self) {
        assert_eq!(self.seen.wakes.load(Ordering::SeqCst), 0);
    }

    #[track_caller]
    pub(super) fn assert_woken(&self, waits: &str) {
        assert!(
            self.seen.wakes.load(Ordering::SeqCst) > 0,
            "the task that waits {waits} was not woken"
        );
        assert_eq!(
            self.seen.under_a_lock.load(Ordering::SeqCst),
            0,
            "the task that waits {waits} was woken under a lock"
        );
    }
}

// ---- a waker that is let go ----

/// What became of a waker only the set keeps.
#[derive(Default)]
pub(super) struct Dropped {
    times: AtomicUsize,
    /// How often it was woken.
    wakes: AtomicUsize,
    /// How often it was dropped while a lock was held.
    under_a_lock: AtomicUsize,
}

impl Dropped {
    /// The set still keeps the waker, to be let go by what follows.
    #[track_caller]
    pub(super) fn assert_kept(&self) {
        assert_eq!(
            self.times.load(Ordering::SeqCst),
            0,
            "the waker was dropped already"
        );
    }

    #[track_caller]
    pub(super) fn assert_dropped_outside(&self) {
        assert_eq!(
            self.times.load(Ordering::SeqCst),
            1,
            "the waker was not dropped"
        );
        assert_eq!(
            self.under_a_lock.load(Ordering::SeqCst),
            0,
            "the waker was dropped under a lock"
        );
        assert_eq!(
            self.wakes.load(Ordering::SeqCst),
            0,
            "the waker was woken, not let go"
        );
    }
}

struct DropWatch {
    seen: Arc<Dropped>,
    locks_free: LockWatch,
}

impl Wake for DropWatch {
    fn wake(self: Arc<Self>) {
        self.seen.wakes.fetch_add(1, Ordering::SeqCst);
    }
}

impl Drop for DropWatch {
    fn drop(&mut self) {
        self.seen.times.fetch_add(1, Ordering::SeqCst);
        if !(self.locks_free)() {
            self.seen.under_a_lock.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// A waker that looks at the locks of the set of `harness` as it is dropped,
/// and what it saw.
pub(super) fn drop_watch<S: ComparedSet>(harness: &Harness<S>) -> (Arc<Dropped>, Waker) {
    let seen = Arc::new(Dropped::default());
    let waker = Waker::from(Arc::new(DropWatch {
        seen: Arc::clone(&seen),
        locks_free: harness.drive(|set, _| S::lock_watch(set)),
    }));
    (seen, waker)
}

fn code() -> ApplicationErrorCode {
    ApplicationErrorCode::new(v(7))
}

// ---- the sending ----

/// Waits to write, for the final size and for the acknowledgment, then an
/// operation that ends the sending and has the reset frame published.
fn the_sendings_waits_are_woken<S: ComparedSet>(
    end_sending: impl FnOnce(&Harness<S>, &mut Writer<S>, u32),
) {
    let harness = Harness::<S>::new();
    let (mut writer, stream) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let write = |writer: &mut Writer<S>, task: &Task, len| {
        let mut input = Bytes::from(vec![1; len]);
        write_segment::<Writer<S>>(&mut visit(writer, &options), &mut task.cx(), &mut input)
    };
    let [writing, size, acknowledged] = core::array::from_fn(|_| Task::new(&harness));
    // the peer's limit of the stream
    assert!(matches!(
        write(&mut writer, &writing, 100),
        Poll::Ready(Ok(_))
    ));
    assert!(write(&mut writer, &writing, 1).is_pending());
    let mut sizes = writer.clone();
    assert!(sizes.poll_final_size(&mut size.cx()).is_pending());
    let mut acknowledging = writer.clone();
    let mut all = pin!(acknowledging.confirmation());
    assert!(all.as_mut().poll(&mut acknowledged.cx()).is_pending());

    let mut other = writer.clone();
    publisher_panics(|| end_sending(&harness, &mut other, stream));
    // by the operation itself, and what they waited for is there: no panic of
    // the driver follows one of the application on the locked set
    writing.assert_woken("to write");
    size.assert_woken("for the final size");
    acknowledged.assert_quiet();

    assert!(matches!(
        write(&mut writer, &writing, 1),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        sizes.poll_final_size(&mut size.cx()),
        Poll::Ready(Ok(_))
    ));
    assert!(matches!(
        all.as_mut().poll(&mut acknowledged.cx()),
        Poll::Pending
    ));
}

fn a_stop_of_the_peer_wakes_who_waits_on_the_sending<S: ComparedSet>() {
    the_sendings_waits_are_woken::<S>(|harness, _, stream| harness.stop_sending(stream));
}

fn a_reset_of_the_application_wakes_who_waits_on_the_sending<S: ComparedSet>() {
    the_sendings_waits_are_woken::<S>(|_, writer, _| {
        let _ = writer.reset(code());
    });
}

// ---- the receiving ----

/// One read into no more than 64 bytes; how many it gave, or `None` while it
/// waits.
pub(super) fn read<R>(reader: &mut R, task: &Task) -> Option<Result<usize, ()>>
where
    R: nitori_io::Read<Error: core::fmt::Debug> + nitori_call::Receiver<Family = R> + Unpin,
{
    let mut into = Vec::new().limit(64);
    let view = pin!(nitori_call::Receiver::view(Pin::new(reader)));
    match <R as nitori_io::Read>::poll_read(view, &mut task.cx(), &mut into) {
        Poll::Ready(read) => Some(read.map(|_| into.into_inner().len()).map_err(|_| ())),
        Poll::Pending => None,
    }
}

fn giving_up_the_reading_wakes_who_waits_to_read<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader: Reader<S> = harness.reader(0);
    let mut waiting = reader.clone();
    let [data, reset] = core::array::from_fn(|_| Task::new(&harness));
    assert_eq!(read(&mut waiting, &data), Some(Ok(10)));
    assert_eq!(read(&mut waiting, &data), None);
    assert!(
        waiting
            .poll_peer_reset(&mut reset.cx(), ResetWhen::Any)
            .is_pending()
    );

    publisher_panics(|| reader.abort_reading(code()));
    // as for the sending
    data.assert_woken("for data");
    reset.assert_quiet();

    assert_eq!(read(&mut waiting, &data), Some(Err(())));
    assert!(
        waiting
            .poll_peer_reset(&mut reset.cx(), ResetWhen::Any)
            .is_pending()
    );
}

/// The reset of a stream whose reading was given up leaves it done: it is
/// reclaimed, which has MAX_STREAMS published. Peer observations survive local abandonment.
fn a_frame_that_ends_a_stream_wakes_who_waits_on_it<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader: Reader<S> = harness.reader(0);
    reader.abort_reading(code());
    let mut copy = reader.clone();
    let [size, accounted] = core::array::from_fn(|_| Task::new(&harness));
    assert!(reader.poll_peer_end(&mut size.cx()).is_pending());
    assert!(copy.poll_beyond(&mut accounted.cx(), v(10)).is_pending());

    publisher_panics(|| harness.reset(PEER_UNI, 30));
    size.assert_woken("for the peer's final size");
    accounted.assert_woken("for the accounted end");
    for task in [&size, &accounted] {
        assert_eq!(task.seen.wakes.load(Ordering::SeqCst), 1);
        assert_eq!(Arc::strong_count(&task.seen), 2);
    }
    harness.end(true);
    assert!(matches!(
        reader.poll_peer_end(&mut size.cx()),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        reader.poll_beyond(&mut accounted.cx(), v(10)),
        Poll::Ready(Err(_))
    ));
}

// ---- opening ----

/// A task waits to open a unidirectional stream while a STREAMS_BLOCKED of
/// the bidirectional ones is due and not published, then `raise` raises the
/// limit it waits under.
fn the_wait_to_open_is_woken<S: ComparedSet>(raise: impl FnOnce(&Harness<S>)) {
    let harness = Harness::<S>::new();
    let lender = harness.lender.clone();
    let open_bi = || {
        lender
            .with(|set, publish| S::try_open_bi(set, publish, &lender))
            .expect("the layer goes on")
    };
    // the peer allows four of each
    let _unidirectional: [_; 4] = core::array::from_fn(|_| harness.open_uni());
    let _bidirectional: [_; 4] = core::array::from_fn(|_| open_bi().expect("a stream"));
    let opening = Task::new(&harness);
    let mut open = pin!(LayerCall::new(lender.clone(), S::open_uni()));
    assert!(open.as_mut().poll(&mut opening.cx()).is_pending());
    publisher_panics(open_bi);

    publisher_panics(|| raise(&harness));
    harness.end(true);

    opening.assert_woken("to open");
    assert!(matches!(
        open.as_mut().poll(&mut opening.cx()),
        Poll::Ready(Err(_))
    ));
}

fn a_larger_stream_limit_wakes_who_waits_to_open<S: ComparedSet>() {
    the_wait_to_open_is_woken::<S>(|harness| {
        let limit = StreamCount::new(8).expect("a small count");
        let frame = max_streams_frame(Directionality::Unidirectional, limit);
        harness
            .drive(|set, publish| set.on_max_streams(publish, frame))
            .expect("a larger limit");
    });
}

fn the_peers_parameters_wake_who_waits_to_open<S: ComparedSet>() {
    the_wait_to_open_is_woken::<S>(|harness| {
        let stream = v(100);
        let granted = FlowControlParameters {
            initial_max_data: InitialMaxData::new(v(1000)),
            initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(stream),
            initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(stream),
            initial_max_stream_data_uni: InitialMaxStreamDataUni::new(stream),
            initial_max_streams_bidi: InitialMaxStreamsBidi::new(
                StreamCount::new(4).expect("a small count"),
            ),
            initial_max_streams_uni: InitialMaxStreamsUni::new(
                StreamCount::new(8).expect("a small count"),
            ),
        };
        harness.drive(|set, publish| set.peer_transport_parameters_known(publish, granted, false));
    });
}

/// A poll that waits again lets the waker of the last one go, and then the
/// publisher panics, at a STREAMS_BLOCKED of the bidirectional streams that
/// did not go out before.
fn a_waker_a_wait_to_open_replaces_is_dropped_outside_the_locks<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let lender = harness.lender.clone();
    let open_bi = || {
        lender
            .with(|set, publish| S::try_open_bi(set, publish, &lender))
            .expect("the layer goes on")
    };
    // the peer allows four of each
    let _unidirectional: [_; 4] = core::array::from_fn(|_| harness.open_uni());
    let _bidirectional: [_; 4] = core::array::from_fn(|_| open_bi().expect("a stream"));
    let mut open = pin!(LayerCall::new(lender.clone(), S::open_uni()));
    let (dropped, waker) = drop_watch(&harness);
    assert!(
        open.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    publisher_panics(open_bi);
    dropped.assert_kept();

    publisher_panics(|| {
        open.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    });

    dropped.assert_dropped_outside();
}
