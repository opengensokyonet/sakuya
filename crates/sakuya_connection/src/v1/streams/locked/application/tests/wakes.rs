//! Whoever waits on the set is woken with every lock of the set free, and
//! its waker is dropped so too: a waker may run code of its executor that
//! uses the same stream, or another of the set, at once.

use std::sync::Weak;

use sakuya_wire_v1::frame::{reset_stream::ResetStreamFrame, stop_sending::StopSendingFrame};

use super::*;

/// The shared state of a set whose intents are published through `H`, with
/// the tickets `K`.
type SharedOf<K, H, E = NoEvents> = StreamSetShare<(), K, H, Rfc9000StreamResets, Urgency, E>;

/// What a [`Probe`] saw.
#[derive(Default)]
pub(super) struct Seen {
    wakes: AtomicUsize,
    /// How often it was woken or dropped while a lock of the set was held.
    under_a_lock: AtomicUsize,
}

impl Seen {
    /// How often its task was woken.
    pub(super) fn count(&self) -> usize {
        self.wakes.load(Ordering::SeqCst)
    }

    /// Its task was woken, and no lock was held whenever its waker ran.
    #[track_caller]
    pub(super) fn assert_woken_outside(&self) {
        assert!(self.wakes.load(Ordering::SeqCst) > 0, "nobody was woken");
        self.assert_outside();
    }

    #[track_caller]
    pub(super) fn assert_outside(&self) {
        assert_eq!(
            self.under_a_lock.load(Ordering::SeqCst),
            0,
            "a waker ran under a lock of the set"
        );
    }
}

/// A waker that tries every lock of the set when it is woken and when it is
/// dropped.
struct Probe<K, H> {
    set: Weak<SharedOf<K, H>>,
    seen: Arc<Seen>,
}

impl<K, H> Probe<K, H> {
    fn look(&self) {
        if let Some(set) = self.set.upgrade()
            && !every_lock_is_free(&set)
        {
            self.seen.under_a_lock.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl<K, H> Wake for Probe<K, H> {
    fn wake(self: Arc<Self>) {
        self.seen.wakes.fetch_add(1, Ordering::SeqCst);
        self.look();
    }
}

impl<K, H> Drop for Probe<K, H> {
    fn drop(&mut self) {
        self.look();
    }
}

/// Whether the lock could be taken, also after a holder of it panicked.
fn is_free<X>(taken: &std::sync::TryLockResult<X>) -> bool {
    !matches!(taken, Err(std::sync::TryLockError::WouldBlock))
}

pub(super) fn every_lock_is_free<K, H, E>(set: &SharedOf<K, H, E>) -> bool {
    let state = match set.set.try_lock() {
        Ok(state) => state,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return false,
    };
    let senders: Vec<_> = state.senders.values().cloned().collect();
    let receivers: Vec<_> = state.receivers.values().cloned().collect();
    drop(state);
    is_free(&set.connection_receive.try_lock())
        && senders.iter().all(|part| is_free(&part.end.try_lock()))
        && receivers.iter().all(|part| is_free(&part.end.try_lock()))
}

pub(super) fn probe(layer: &Layer) -> (Arc<Seen>, Waker) {
    probe_of(&layer.shared)
}

/// A waker that looks at the locks of `set`, and what it saw.
pub(super) fn probe_of<K, H>(set: &Arc<SharedOf<K, H>>) -> (Arc<Seen>, Waker)
where
    SharedOf<K, H>: Send + Sync + 'static,
{
    let seen = Arc::new(Seen::default());
    let waker = Waker::from(Arc::new(Probe {
        set: Arc::downgrade(set),
        seen: Arc::clone(&seen),
    }));
    (seen, waker)
}

type Reader = TestReader<Option<kasen_handshake::extension::alpn::ProtocolName<Bytes>>, NoEvents>;

/// A stream of this side whose read waits; only the set keeps its waker.
fn waiting_reader(layer: &Layer) -> (Arc<Seen>, Reader, TestWriter<NoEvents>) {
    let (writer, reader) = layer.try_open_bi().expect("a stream");
    let (seen, waker) = probe(layer);
    assert!(
        reader
            .access()
            .poll_read_chunk(
                &mut None,
                &mut Context::from_waker(&waker),
                NonZeroUsize::MAX,
            )
            .is_pending()
    );
    (seen, reader, writer)
}

/// A stream of this side whose write waits, once it took what it could.
fn waiting_writer(layer: &Layer) -> (Arc<Seen>, Writer) {
    let mut writer = open_writer(layer);
    let (seen, waker) = probe(layer);
    let mut input = Bytes::from(vec![1; 100]);
    while poll_write(&mut writer, &mut input, &waker).is_ready() {}
    assert!(!input.is_empty());
    (seen, writer)
}

fn stop_sending(stream: u32) -> StopSendingFrame {
    StopSendingFrame::new(
        VarIntField::shortest(id(stream)),
        VarIntField::shortest(ApplicationErrorCode::new(v(2))),
    )
}

#[test]
fn the_frames_of_the_peer_wake_a_reader_outside_the_locks() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (seen, _reader, _writer) = waiting_reader(&layer);
    lent(&mut set)
        .on_stream_frame(
            &mut publish,
            EncryptionLevel::OneRtt,
            stream_frame(0, 0, 10),
        )
        .expect("taken");
    seen.assert_woken_outside();

    let (seen, _reader, _writer) = waiting_reader(&layer);
    lent(&mut set)
        .on_reset_stream(
            &mut publish,
            ResetStreamFrame::new(
                VarIntField::shortest(id(4)),
                VarIntField::shortest(ApplicationErrorCode::new(v(2))),
                VarIntField::shortest(v(0)),
            ),
        )
        .expect("taken");
    seen.assert_woken_outside();
}

#[test]
fn a_stop_and_a_larger_limit_wake_a_writer_outside_the_locks() {
    let (mut set, layer, _intake, mut publish) = client(4, 1000);
    let (seen, _writer) = waiting_writer(&layer);
    lent(&mut set)
        .on_max_stream_data(&mut publish, max_stream_data(0, 50))
        .expect("taken");
    seen.assert_woken_outside();

    let (seen, _writer) = waiting_writer(&layer);
    lent(&mut set)
        .on_stop_sending(&mut publish, stop_sending(4))
        .expect("taken");
    seen.assert_woken_outside();
}

/// The peer's own limits replace the remembered ones a write waits under.
#[test]
fn the_parameters_of_the_peer_wake_a_writer_outside_the_locks() {
    let (mut set, layer, _intake, mut publish) = client(100, 10);
    let (seen, _writer) = waiting_writer(&layer);
    lent(&mut set).peer_transport_parameters_known(
        &mut publish,
        FlowControlParameters {
            initial_max_data: InitialMaxData::new(v(500)),
            initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(100)),
            initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(100)),
            initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(100)),
            initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(3)),
            initial_max_streams_uni: InitialMaxStreamsUni::new(count(3)),
        },
        (),
    );
    seen.assert_woken_outside();
}

/// A write that waits for what the streams share is registered there as
/// well: a stop lets the registration go, with its waker, outside the
/// locks too.
#[test]
fn a_stop_ends_a_shared_wait_outside_the_locks() {
    for (mut set, layer, mut publish, _full) in exhausted_sets() {
        let (seen, _writer) = waiting_writer(&layer);
        lent(&mut set)
            .on_stop_sending(&mut publish, stop_sending(4))
            .expect("taken");
        seen.assert_woken_outside();
    }
}

#[test]
fn an_acknowledgment_wakes_outside_the_locks() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let mut writer = open_writer(&layer);
    let mut input = Bytes::from_static(b"data");
    assert_eq!(
        poll_write(&mut writer, &mut input, Waker::noop()),
        Poll::Ready(4)
    );
    writer.close().expect("open");
    let (seen, waker) = probe(&layer);
    let mut registration = None;
    assert!(
        writer
            .share
            .access()
            .poll_all_acknowledged(&mut registration, &mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    send_and_acknowledge(&mut set, &mut publish, &writer);
    seen.assert_woken_outside();
}

/// The acknowledgment of a reset frame, and the loss of one, which has the
/// frame sent again.
#[test]
fn the_fate_of_a_reset_frame_wakes_outside_the_locks() {
    use crate::v1::streams::send::ResetStreamSummary;

    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let mut writer = open_writer(&layer);
    writer
        .reset(ApplicationErrorCode::new(v(3)))
        .expect("still open");
    let key = StreamIntentKey::ResetStream(id(0));
    super::super::super::tests::written(&mut set, key, 100, false);
    let (seen, waker) = probe(&layer);
    // the reset woke whoever waited; one that waits all the same
    writer.share.part.lock().keep_writer(waker);
    let summary = StreamSetFrameSummary::ResetStream(ResetStreamSummary {
        stream_id: id(0),
        final_size: v(0),
        reliable_size: v(0),
        acknowledged_state: SendTerminalState::ResetRecvd,
    });
    lent(&mut set).on_frame_lost(&mut publish, summary);
    seen.assert_outside();
    super::super::super::tests::written(&mut set, key, 100, false);
    lent(&mut set).on_frame_delivered(&mut publish, summary);
    seen.assert_woken_outside();
}

#[test]
fn an_intent_nobody_can_carry_wakes_outside_the_locks() {
    let (mut set, layer, _intake, mut publish) = client(4, 1000);
    let (seen, _writer) = waiting_writer(&layer);
    lent(&mut set).on_intent_unfulfilled(
        &mut publish,
        StreamIntentKey::Stream(id(0)),
        sakuya_stream_v1::send_options::destination::Unfulfilled::Ended,
    );
    seen.assert_woken_outside();
}

#[test]
fn the_end_of_the_layer_wakes_everyone_outside_the_locks() {
    let (mut set, layer, _intake, mut publish) = client(4, 1000);
    let (reading, _reader, _writer) = waiting_reader(&layer);
    let (writing, _other) = waiting_writer(&layer);
    let (opening, waker) = probe(&layer);
    let mut open = pin!(layer.open_bi());
    assert!(poll_once(open.as_mut(), &waker).is_pending());
    let (accepting, waker) = probe(&layer);
    let mut accept = pin!(layer.accept_bi());
    assert!(poll_once(accept.as_mut(), &waker).is_pending());
    drop(waker);
    lent(&mut set).layer_ended(&mut publish, idle_end());
    for seen in [reading, writing, opening, accepting] {
        seen.assert_woken_outside();
    }
}

#[test]
fn a_stream_of_the_peer_wakes_who_accepts_outside_the_locks() {
    let (mut set, layer, _intake, mut publish) = client(4, 1000);
    let (seen, waker) = probe(&layer);
    let mut accept = pin!(layer.accept_bi());
    assert!(poll_once(accept.as_mut(), &waker).is_pending());
    drop(waker);
    lent(&mut set)
        .on_stream_frame(
            &mut publish,
            EncryptionLevel::OneRtt,
            stream_frame(1, 0, 10),
        )
        .expect("taken");
    seen.assert_woken_outside();
}

/// The application's own operations wake those that wait on the stream as the
/// sending ends, and drop the wakers a handle no longer waits with: polled
/// again with another, and after a result.
#[test]
fn the_applications_operations_wake_outside_the_locks() {
    for (_set, layer, _publish, _full) in exhausted_sets() {
        let (seen, mut writer) = waiting_writer(&layer);
        writer
            .reset(ApplicationErrorCode::new(v(3)))
            .expect("still open");
        seen.assert_woken_outside();
    }

    let (_set, layer, _intake, _publish) = client_with_budget(10_000, 10_000, fixed(100));
    let mut writer = open_writer(&layer);
    let budget = &layer.shared.send_buffer_budget;
    assert_eq!(budget.reserve_up_to(v(100)), v(100));
    let mut input = Bytes::from(vec![1; 10]);
    let mut waits = |writer: &mut _| {
        let (seen, waker) = probe(&layer);
        assert!(poll_write(writer, &mut input, &waker).is_pending());
        seen
    };
    let let_go = |seen: Arc<Seen>, how| {
        seen.assert_outside();
        assert_eq!(Arc::strong_count(&seen), 1, "no waker is kept: {how}");
    };
    let first = waits(&mut writer);
    let second = waits(&mut writer);
    let_go(first, "polled again");
    assert!(budget.release_without_wake(budget.used()));
    assert_eq!(
        poll_write(&mut writer, &mut input, Waker::noop()),
        Poll::Ready(10)
    );
    let_go(second, "a result");
}

/// Room comes back, and one of two writers of a stream takes some of it before
/// those that wait are woken: only its own wait ends, and the other, whose turn
/// it is with the room left, is woken, once.
#[test]
fn a_result_leaves_the_other_writers_of_the_stream_waiting() {
    let (_set, layer, _intake, _publish) = client_with_budget(10_000, 10_000, fixed(5000));
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let mut first = IntoShared::<SyncShare>::into_shared(writer)
        .with_send_options(Urgency::default(), AnyActiveLinkPath);
    let mut second = first.clone();
    let budget = &layer.shared.send_buffer_budget;
    while budget.reserve_up_to(v(5000)) != v(0) {}
    let write = |writer: &mut _, waker: &Waker| {
        // long enough to be taken without lent storage, which wakes the
        // others as it is given back
        poll_write(writer, &mut Bytes::from(vec![1; 2000]), waker)
    };
    let (first_wakes, first_waker) = counting();
    let (second_wakes, second_waker) = counting();
    assert!(write(&mut first, &first_waker).is_pending());
    assert!(write(&mut second, &second_waker).is_pending());
    drop((first_waker, second_waker));

    assert!(budget.release_without_wake(budget.used()));
    assert_eq!(write(&mut first, Waker::noop()), Poll::Ready(2000));
    assert_eq!(Arc::strong_count(&first_wakes), 1, "no waker is kept");
    assert!(Arc::strong_count(&second_wakes) > 1, "it waits still");
    assert_eq!(second_wakes.count(), 1);
    budget.wake_all();
    assert_eq!((first_wakes.count(), second_wakes.count()), (0, 1));
}

/// A write waits for room in the send buffers, and then for the stream's limit,
/// which another writer used up meanwhile: room wakes it no more.
#[test]
fn a_writer_that_waits_for_something_else_is_not_woken_for_the_first() {
    let (_set, layer, _intake, _publish) = client_with_budget(3000, 10_000, fixed(5000));
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let mut waits = IntoShared::<SyncShare>::into_shared(writer)
        .with_send_options(Urgency::default(), AnyActiveLinkPath);
    let mut other = waits.clone();
    let budget = &layer.shared.send_buffer_budget;
    while budget.reserve_up_to(v(5000)) != v(0) {}
    let write =
        |writer: &mut _, waker: &Waker| poll_write(writer, &mut Bytes::from(vec![1; 4000]), waker);
    let (for_room, waker) = counting();
    assert!(write(&mut waits, &waker).is_pending());
    drop(waker);
    assert!(budget.release_without_wake(budget.used()));
    assert_eq!(write(&mut other, Waker::noop()), Poll::Ready(3000));

    let (for_limit, waker) = counting();
    assert!(write(&mut waits, &waker).is_pending());
    drop(waker);
    assert_eq!(Arc::strong_count(&for_room), 1, "no waker is kept");
    budget.wake_all();
    assert_eq!((for_room.count(), for_limit.count()), (0, 0));
    assert!(Arc::strong_count(&for_limit) > 1, "it waits still");
}

/// A handle dropped while another holds the stream drops its waker outside the
/// locks.
#[test]
fn a_handle_of_several_drops_its_waker_outside_the_locks() {
    for (_set, layer, _publish, _full) in exhausted_sets() {
        let (writer, reader) = layer.try_open_bi().expect("a stream");
        let writer = IntoShared::<SyncShare>::into_shared(writer);
        let reader = IntoShared::<SyncShare>::into_shared(reader);
        let mut waiting = writer
            .clone()
            .with_send_options(Urgency::default(), AnyActiveLinkPath);
        let (seen, waker) = probe(&layer);
        let mut input = Bytes::from(vec![1; 10]);
        assert!(poll_write(&mut waiting, &mut input, &waker).is_pending());
        drop(waker);
        drop(waiting);
        seen.assert_outside();
        assert_eq!(Arc::strong_count(&seen), 1, "no waker of the write");

        let mut waiting = reader.clone();
        let (seen, waker) = probe(&layer);
        let read = pin!(waiting.read_chunk_unpin(NonZeroUsize::MAX));
        assert!(read.poll(&mut Context::from_waker(&waker)).is_pending());
        drop(waker);
        drop(waiting);
        seen.assert_outside();
        assert_eq!(Arc::strong_count(&seen), 1, "no waker of the read");
    }
}

/// What a stream took of the connection's credit or of the send buffers and
/// did not send goes back as its sending ends, which wakes a write that waits
/// for it on another stream.
#[test]
fn what_a_stream_gives_back_wakes_the_others_outside_the_locks() {
    type End = fn(Writer, &mut Set, &mut Publish);
    let ends: [(&str, End); 3] = [
        ("reset", |mut full, _, _| {
            full.reset(ApplicationErrorCode::new(v(3)))
                .expect("still open");
        }),
        ("given up", |full, _, _| drop(full)),
        ("stopped by the peer", |_full, set, publish| {
            lent(set)
                .on_stop_sending(publish, stop_sending(0))
                .expect("taken");
        }),
    ];
    for (how, end) in ends {
        for (mut set, layer, mut publish, full) in exhausted_sets() {
            let (seen, _writer) = waiting_writer(&layer);
            end(full, &mut set, &mut publish);
            assert_eq!(seen.wakes.load(Ordering::SeqCst), 1, "{how}");
            assert_eq!(seen.under_a_lock.load(Ordering::SeqCst), 0, "{how}");
        }
    }
}

/// Giving a stream up wakes nobody, and drops the wakers of what waited on
/// it outside the locks.
#[test]
fn giving_a_stream_up_drops_its_wakers_outside_the_locks() {
    for (_set, layer, _publish, _full) in exhausted_sets() {
        let (seen, writer) = waiting_writer(&layer);
        drop(writer);
        seen.assert_outside();
        assert_eq!(Arc::strong_count(&seen), 1, "no waker is kept");
    }
    let (_set, layer, _intake, _publish) = client(4, 1000);
    let (seen, reader, _writer) = waiting_reader(&layer);
    drop(reader);
    seen.assert_outside();
    assert_eq!(Arc::strong_count(&seen), 1, "no waker is kept");
}

/// An input that runs its first part once its bytes were read, and then panics.
pub(super) struct PanickingInput<F: FnMut()>(pub(super) F, pub(super) Bytes);

impl<F: FnMut()> Buf for PanickingInput<F> {
    fn remaining(&self) -> usize {
        self.1.len()
    }

    fn chunk(&self) -> &[u8] {
        &self.1
    }

    fn advance(&mut self, _: usize) {
        (self.0)();
        panic!("the input panics");
    }

    fn copy_to_bytes(&mut self, _: usize) -> Bytes {
        (self.0)();
        panic!("the input panics");
    }
}

/// A write whose input panics gives back what it had reserved, here all there
/// was, which wakes a write of another stream that found none meanwhile, with
/// the writer still held. An input of `len` bytes is copied into lent storage,
/// or taken without a copy when it is long.
fn a_write_whose_input_panics_wakes_the_other(layer: &Layer, len: usize) {
    let mut first = open_writer(layer);
    let mut other = open_writer(layer);
    let (seen, waker) = probe(layer);
    let mut waiting = Bytes::from(vec![2; 5]);
    let mut input = PanickingInput(
        || assert!(poll_write(&mut other, &mut waiting, &waker).is_pending()),
        Bytes::from(vec![1; len]),
    );

    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        Pin::new(&mut first).poll_write(&mut Context::from_waker(Waker::noop()), &mut input, &())
    }));

    assert!(unwound.is_err());
    drop(input);
    seen.assert_woken_outside();
    assert_eq!(poll_write(&mut other, &mut waiting, &waker), Poll::Ready(5));
}

#[test]
fn a_write_whose_input_panics_wakes_who_waits_for_the_credit_it_took() {
    for len in [10, 2000] {
        let (_set, layer, _intake, _publish) = client(1000, 10);
        a_write_whose_input_panics_wakes_the_other(&layer, len);
    }
}

/// The driver panicked while it took an acknowledgment, after the data was let
/// go and before the budget was told: the writer's operations and its drop
/// leave the budget as it is, and wake nobody.
#[test]
fn a_writer_gives_no_budget_back_once_the_driver_panicked() {
    let (mut set, layer, _intake, _publish) = client_with_budget(1000, 1000, fixed(10));
    let mut writer = open_writer(&layer);
    let mut input = Bytes::from(vec![1; 10]);
    assert_eq!(
        poll_write(&mut writer, &mut input, Waker::noop()),
        Poll::Ready(10)
    );
    {
        let mut end = writer.share.part.lock();
        assert_eq!(end.send_all().len(), 1);
        end.sender.on_data_acknowledged(v(0)..v(10));
    }
    lent(&mut set).driver_panicked(idle_end());
    let used = set.shared.send_buffer_budget.used();
    assert!(used >= 10, "the budget was not told");
    let (wakes, waker) = counting();
    let _waits = set.shared.send_buffer_budget.register_waker(&waker);

    assert!(matches!(
        writer.close(),
        Err(CloseError::LayerEnded { source }) if source == LayerEndedError::new(idle_end())
    ));
    assert_eq!(set.shared.send_buffer_budget.used(), used);
    drop(writer);
    assert_eq!(set.shared.send_buffer_budget.used(), used);
    assert_eq!(wakes.count(), 0);
}

#[test]
fn a_write_whose_input_panics_wakes_who_waits_for_the_budget_it_took() {
    for len in [10, 2000] {
        let (_set, layer, _intake, _publish) = client_with_budget(1000, 1000, fixed(10));
        a_write_whose_input_panics_wakes_the_other(&layer, len);
    }
}

/// The driver's panic is marked after a write found that it must wait and
/// before it keeps its waker: it keeps none, and tries again to get the end.
#[test]
fn a_write_the_driver_panics_for_before_it_waits_keeps_no_waker() {
    for wait in [WriteWait::ConnectionCredit, WriteWait::Admission] {
        let (mut set, layer, _intake, _publish) = client_with_budget(1000, 10, fixed(10));
        let mut writer = open_writer(&layer);
        let mut input = Bytes::from(vec![1; 10]);
        assert_eq!(
            poll_write(&mut writer, &mut input, Waker::noop()),
            Poll::Ready(10)
        );
        lent(&mut set).driver_panicked(idle_end());
        let (wakes, waker) = counting();
        let waits = writer
            .share
            .access()
            .wait_for_shared(wait, &mut None, &waker);
        assert!(matches!(waits, SharedWaiting::Ended));
        drop(waker);
        assert_eq!(Arc::strong_count(&wakes), 1, "no waker is kept");
    }
}

/// The driver's panic is marked after the reader found its part done and
/// before it takes the set's lock: the set is not changed any more.
#[test]
fn a_stream_is_not_reclaimed_for_a_driver_that_panicked_meanwhile() {
    let (mut set, layer, intake, mut publish) = client(100, 1000);
    lent(&mut set)
        .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, fin_frame(1, 0, 5))
        .expect("taken");
    let (mut writer, reader) = now(layer.accept_bi()).expect("stream 1");
    writer.close().expect("open");
    send_and_acknowledge(&mut set, &mut publish, &writer);
    intake.published();

    std::thread::scope(|scope| {
        let mut locked = lock(&set.shared.set);
        // the driver's change of the set that the panic cut short: its
        // intent is not published yet
        locked.connection.data_blocked_signal.on_write_blocked(v(0));
        scope.spawn(move || drop(reader));
        // Should the reader take longer, it finds the panic marked before it
        // changes anything, which passes too.
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(set.shared.panic_end.set(idle_end()).is_ok());
        drop(locked);
    });
    assert!(!is_reclaimed(&set, 1));
    assert_eq!(intake.published(), []);
}

/// A part leaves the tables with whatever it still holds, here a waker: that
/// is dropped once the set's lock is let go.
#[test]
fn a_reclaimed_part_is_dropped_outside_the_locks() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (writer, reader) = layer.try_open_bi().expect("a stream");
    let mut writer = writer.with_send_options(Urgency::default(), AnyActiveLinkPath);
    writer.close().expect("open");
    send_and_acknowledge(&mut set, &mut publish, &writer);
    drop(writer);
    let (seen, waker) = probe(&layer);
    let part = lock(&set.shared.set).senders.get(&id(0)).cloned();
    part.expect("the reader is still there")
        .lock()
        .keep_writer(waker);

    lent(&mut set)
        .on_reset_stream(
            &mut publish,
            ResetStreamFrame::new(
                VarIntField::shortest(id(0)),
                VarIntField::shortest(ApplicationErrorCode::new(v(2))),
                VarIntField::shortest(v(0)),
            ),
        )
        .expect("taken");
    drop(reader);
    assert!(is_reclaimed(&set, 0));
    assert_eq!(Arc::strong_count(&seen), 1, "the part is gone");
    seen.assert_outside();
}
