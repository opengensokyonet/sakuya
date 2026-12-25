//! The handles the set gives, over a layer that lends the set and its
//! publisher.

use alloc::rc::Rc;
use core::{cell::RefCell, future::Future, pin::Pin};

use kasen_handshake::role;
use nitori_hetero::position::In;
use nitori_io::ReadChunkHostExt as _;
use nitori_sync::{IntoShared, IsExclusive, LocalShare, SendShare, SyncShare};
use sakuya_wire_v1::frame::max_streams::MaxStreamsFrame;

use super::{
    super::ends::{AcceptUni, LentStreamReceive, LentStreamSend, OpenUni},
    *,
};
use crate::v1::application_handles::{
    layer_call::{LayerCall, LayerLender, LayerOperation},
    stream::{
        AbortReading, IsReadingEnded, ResetReceived, ResetStream, StopStream, StreamIdAccess,
        StreamWrite, StreamWriter,
    },
    stream_layer::ApplicationStreams,
};

pub(super) struct Lent {
    set: TestSet,
    watched: Watched,
    end: Option<LayerEnd<()>>,
}

#[derive(Clone)]
pub(super) struct Layer(Rc<RefCell<Lent>>);

impl LayerLender for Layer {
    type Set = TestSet;
    type Publisher = TestPublisher;
    type CloseCause = ();

    fn with<R>(
        &self,
        op: impl FnOnce(&mut TestSet, &mut TestPublisher) -> R,
    ) -> Result<R, LayerEndedError<()>> {
        let lent = &mut *self.0.borrow_mut();
        match &lent.end {
            Some(end) => Err(LayerEndedError::new(end.clone())),
            None => Ok(op(&mut lent.set, &mut lent.watched.publisher)),
        }
    }
}

/// The stream intents are the first of the first part of the intents.
pub(super) type Place = (In<0>, In<0>);
pub(super) type Writer = StreamWriter<LentStreamSend<Layer, Place>>;
pub(super) type Reader<Ro = role::Client> = LentStreamReceive<Layer, Place, Ro>;

impl Layer {
    pub(super) fn new() -> Self {
        Self::granting(1000)
    }

    /// The peer may send `receive_credit` bytes on the connection at first.
    fn granting(receive_credit: u32) -> Self {
        Self(Rc::new(RefCell::new(Lent {
            set: client_set(500, receive_credit),
            watched: Watched::new(),
            end: None,
        })))
    }

    fn call<Op: LayerOperation<Self>>(&self, operation: Op) -> LayerCall<Self, Op> {
        LayerCall::new(self.clone(), operation)
    }

    fn accept_uni(&self) -> LayerCall<Self, AcceptUni<Place, role::Client>> {
        self.call(<TestSet as ApplicationStreams<Self, Place, role::Client>>::accept_uni())
    }

    fn open_uni(&self) -> LayerCall<Self, OpenUni<Place>> {
        self.call(<TestSet as ApplicationStreams<Self, Place, role::Client>>::open_uni())
    }

    /// The next bidirectional stream the peer opened, on the side `Ro`.
    pub(super) fn accepted_bi<Ro: 'static>(&self) -> (Writer, Reader<Ro>) {
        let mut accept = self.call(<TestSet as ApplicationStreams<Self, Place, Ro>>::accept_bi());
        let Poll::Ready(Ok(ends)) = poll(&mut accept, Waker::noop()) else {
            panic!("the peer opened a stream");
        };
        ends
    }

    /// A bidirectional stream of this side, if the peer's limit allows one.
    pub(super) fn try_open_bi(&self) -> Result<(Writer, Reader), TryOpenStreamError<()>> {
        self.with(|set, publish| {
            <TestSet as ApplicationStreams<Self, Place, role::Client>>::try_open_bi(
                set, publish, self,
            )
        })?
    }

    /// The intents published and withdrawn since the last call.
    pub(super) fn seen(&self) -> Vec<Seen> {
        self.0.borrow_mut().watched.seen()
    }

    /// The peer allows this side `streams` unidirectional streams.
    fn allow_uni(&self, streams: u64) {
        let lent = &mut *self.0.borrow_mut();
        super::lent(&mut lent.set)
            .on_max_streams(
                &mut lent.watched.publisher,
                MaxStreamsFrame::new(
                    Directionality::Unidirectional,
                    VarIntField::shortest(count(streams)),
                ),
            )
            .expect("a valid limit");
    }

    /// `len` bytes of the peer on `stream`.
    pub(super) fn data(&self, stream: u32, len: usize, fin: bool) {
        self.data_at(EncryptionLevel::OneRtt, stream, len, fin);
    }

    /// As [`data`](Self::data), in a packet of `level`.
    fn data_at(&self, level: EncryptionLevel, stream: u32, len: usize, fin: bool) {
        let lent = &mut *self.0.borrow_mut();
        super::lent(&mut lent.set)
            .on_stream_frame(
                &mut lent.watched.publisher,
                level,
                stream_frame(stream, len, fin),
            )
            .expect("within the limits");
    }

    /// The peer resets `stream`, of `final_size` bytes.
    fn reset(&self, stream: u32, final_size: u32) {
        let lent = &mut *self.0.borrow_mut();
        super::lent(&mut lent.set)
            .on_reset_stream(
                &mut lent.watched.publisher,
                ResetStreamFrame::new(
                    VarIntField::shortest(id(stream)),
                    VarIntField::shortest(code(2)),
                    VarIntField::shortest(v(final_size)),
                ),
            )
            .expect("within the limits");
    }

    pub(super) fn end(&self, end: LayerEnd<()>) {
        let lent = &mut *self.0.borrow_mut();
        super::lent(&mut lent.set).layer_ended(&mut lent.watched.publisher, end.clone());
        lent.end = Some(end);
    }

    /// The one STREAM frame of `stream` sent next.
    pub(super) fn sent(&self, stream: StreamId) -> StreamSummary {
        let lent = &mut *self.0.borrow_mut();
        sent_stream(
            &mut lent.set,
            &mut lent.watched.publisher,
            stream,
            100,
            false,
        )
    }

    /// The peer allows this side `limit` bytes on `stream`.
    pub(super) fn allow_data(&self, stream: StreamId, limit: u32) {
        let lent = &mut *self.0.borrow_mut();
        let frame = MaxStreamDataFrame::new(
            VarIntField::shortest(stream),
            VarIntField::shortest(v(limit)),
        );
        super::lent(&mut lent.set)
            .on_max_stream_data(&mut lent.watched.publisher, frame)
            .expect("a stream of this side");
    }

    /// The connection's credit the streams hold.
    pub(super) fn reserved(&self) -> VarInt {
        self.0.borrow().set.connection_send.reserved()
    }

    fn is_reclaimed(&self, stream: u32) -> bool {
        self.0.borrow().set.set.ledger.is_reclaimed(id(stream))
    }
}

fn poll<F: Future + Unpin>(future: &mut F, waker: &Waker) -> Poll<F::Output> {
    Pin::new(future).poll(&mut Context::from_waker(waker))
}

#[test]
fn an_accepted_reader_reads_its_stream_and_gives_it_back_when_dropped() {
    let layer = Layer::new();
    let (wakes, waker) = counting();
    let mut accept = layer.accept_uni();
    assert!(poll(&mut accept, &waker).is_pending());
    layer.data(3, 4, true);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    let Poll::Ready(Ok(mut reader)) = poll(&mut accept, &waker) else {
        panic!("the peer opened a stream");
    };
    let maximum = NonZeroUsize::new(64).unwrap();
    let mut read = core::pin::pin!(reader.read_chunk_unpin(maximum));
    let Poll::Ready(Ok(Some(segment))) =
        read.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("the data is there");
    };
    assert_eq!(segment.chunk.as_ref(), [7; 4]);
    assert!(!layer.is_reclaimed(3), "the end was not read");
    drop(reader);
    assert!(layer.is_reclaimed(3), "nobody reads it any more");
}

/// The stream ID is in the handle, so it is told whatever became of the
/// stream.
#[test]
fn a_handle_tells_its_stream_id_once_its_stream_was_reset_or_reclaimed() {
    let layer = Layer::new();
    layer.data(1, 4, false);
    let (mut writer, _reader) = layer.accepted_bi::<role::Client>();
    writer.reset(code(3)).expect("open");
    assert_eq!(writer.stream_id(), id(1));

    layer.data(3, 4, true);
    let mut accept = layer.accept_uni();
    let Poll::Ready(Ok(mut reader)) = poll(&mut accept, Waker::noop()) else {
        panic!("the peer opened a stream");
    };
    let maximum = NonZeroUsize::new(64).unwrap();
    for last in [false, true] {
        let read = core::pin::pin!(reader.read_chunk_unpin(maximum))
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(read, Poll::Ready(Ok(chunk)) if chunk.is_none() == last));
    }
    assert!(layer.is_reclaimed(3), "its end was read");
    assert_eq!(reader.stream_id(), id(3));
}

/// The first of two waits was woken for the stream and is given up: the
/// second is woken for it.
#[test]
fn a_dropped_accept_leaves_its_stream_to_the_next() {
    let layer = Layer::new();
    let ((_, first), (wakes, second)) = (counting(), counting());
    let mut given_up = layer.accept_uni();
    let mut next = layer.accept_uni();
    assert!(poll(&mut given_up, &first).is_pending());
    assert!(poll(&mut next, &second).is_pending());
    layer.data(3, 4, false);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    drop(given_up);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(poll(&mut next, &second).is_ready());
}

#[test]
fn the_end_of_the_layer_ends_an_accept_and_a_read() {
    let layer = Layer::new();
    layer.data(3, 4, false);
    let Poll::Ready(Ok(mut reader)) = poll(&mut layer.accept_uni(), Waker::noop()) else {
        panic!("the peer opened a stream");
    };
    let mut accept = layer.accept_uni();
    assert!(poll(&mut accept, Waker::noop()).is_pending());
    layer.end(LayerEnd::ZeroRttRejected);
    assert!(matches!(
        poll(&mut accept, Waker::noop()),
        Poll::Ready(Err(_))
    ));
    let maximum = NonZeroUsize::new(64).unwrap();
    let read = core::pin::pin!(reader.read_chunk_unpin(maximum))
        .poll(&mut Context::from_waker(Waker::noop()));
    assert!(matches!(
        read,
        Poll::Ready(Err(ReadError::LayerEnded { .. }))
    ));
}

/// Of this side's streams the peer allows two of a type at first.
#[test]
fn an_open_waits_for_the_peers_limit_and_one_dropped_leaves_it_to_the_next() {
    let layer = Layer::new();
    let _opened = [(); 2].map(|()| {
        let Poll::Ready(Ok(writer)) = poll(&mut layer.open_uni(), Waker::noop()) else {
            panic!("within the limit");
        };
        writer
    });
    let ((_, first), (wakes, second)) = (counting(), counting());
    let (mut given_up, mut next) = (layer.open_uni(), layer.open_uni());
    assert!(poll(&mut given_up, &first).is_pending());
    assert!(poll(&mut next, &second).is_pending());
    layer.allow_uni(3);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    drop(given_up);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    let Poll::Ready(Ok(writer)) = poll(&mut next, &second) else {
        panic!("the peer allows a third stream");
    };
    assert_eq!(writer.stream_id(), id(10));
}

#[test]
fn a_try_to_open_fails_at_the_peers_limit_and_reports_it() {
    let layer = Layer::new();
    let _opened = [(); 2].map(|()| layer.try_open_bi().expect("within the limit"));
    layer.seen();
    assert!(matches!(
        layer.try_open_bi(),
        Err(TryOpenStreamError::AtLimit)
    ));
    assert!(
        matches!(&layer.seen()[..], [Seen::Published(_)]),
        "STREAMS_BLOCKED is to be sent"
    );
}

/// Both ends of an accepted stream name it; the writer writes and closes, and
/// one dropped before it closed resets.
#[test]
fn an_accepted_writer_writes_closes_and_gives_up_when_dropped() {
    let layer = Layer::new();
    layer.data(5, 1, false);
    let (mut writer, reader) = layer.accepted_bi::<role::Client>();
    assert_eq!((writer.stream_id(), reader.stream_id()), (id(1), id(1)));
    layer.seen();
    let mut input = Bytes::from_static(&[1; 4]);
    let written = writer.poll_write_with(
        &mut Context::from_waker(Waker::noop()),
        &mut input,
        &Urgency::default(),
        &AnyActiveLinkPath,
    );
    assert!(matches!(written, Poll::Ready(Ok(report)) if report.new_bytes == v(4)));
    assert!(matches!(&layer.seen()[..], [Seen::Published(_)]));
    writer.close().expect("open");
    writer.reset(code(3)).expect("not acknowledged yet");
    assert!(writer.close().is_err(), "it was reset");

    let (writer, _reader) = layer.accepted_bi::<role::Client>();
    layer.seen();
    drop(writer);
    assert!(
        matches!(&layer.seen()[..], [Seen::Published(intent)] if intent.key() == StreamIntentKey::ResetStream(id(5))),
        "the stream is given up"
    );
}

#[test]
fn a_reader_stops_and_abandons_reading() {
    let layer = Layer::new();
    layer.data(1, 4, false);
    let (_writer, mut reader) = layer.accepted_bi::<role::Client>();
    layer.seen();
    reader.stop(code(3)).expect("the stream goes on");
    assert_eq!(layer.seen().len(), 1, "STOP_SENDING is to be sent");
    reader.abort_reading(code(4));
    let maximum = NonZeroUsize::new(64).unwrap();
    let read = core::pin::pin!(reader.read_chunk_unpin(maximum))
        .poll(&mut Context::from_waker(Waker::noop()));
    assert!(matches!(
        read,
        Poll::Ready(Err(ReadError::Abandoned { code: given })) if given == code(4)
    ));
}

/// What was found of 0-RTT data stays once the layer ended, as the ID does.
#[test]
fn a_servers_reader_tells_of_zero_rtt_data_also_after_the_layer() {
    let layer = Layer::new();
    layer.data_at(EncryptionLevel::ZeroRtt, 1, 4, false);
    layer.data(5, 4, false);
    let (mut writer, early) = layer.accepted_bi::<role::Server>();
    let (_writer, late) = layer.accepted_bi::<role::Server>();
    layer.end(LayerEnd::ZeroRttRejected);
    assert!(early.received_zero_rtt());
    assert!(!late.received_zero_rtt());
    assert_eq!((writer.stream_id(), early.stream_id()), (id(1), id(1)));
    assert!(matches!(
        writer.close(),
        Err(sakuya_stream_v1::send::finish::CloseError::LayerEnded { .. })
    ));
    let acknowledged = core::pin::pin!(writer.all_acknowledged());
    assert!(
        acknowledged
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    );
}

/// An entry on its way between threads that no two threads use at once.
#[derive(Clone)]
struct SendOnly(#[allow(dead_code)] core::cell::Cell<()>);

/// Which ways of sharing there are follows from the entry alone.
#[test]
fn a_handle_is_shared_as_its_entry_allows() {
    fn shares<R, H: IntoShared<R>>() {}
    shares::<LocalShare, LentStreamSend<Rc<()>, Place>>();
    shares::<LocalShare, LentStreamReceive<Rc<()>, Place, role::Client>>();
    shares::<SendShare, LentStreamSend<SendOnly, Place>>();
    shares::<SendShare, LentStreamReceive<SendOnly, Place, role::Client>>();
    shares::<SyncShare, LentStreamSend<Arc<()>, Place>>();
    shares::<SyncShare, LentStreamReceive<Arc<()>, Place, role::Client>>();
    shares::<LocalShare, Writer>();
}

/// The writing and the reading are given up apart, each once, by the last
/// copy.
#[test]
fn the_last_copy_of_each_part_gives_it_up() {
    let layer = Layer::new();
    layer.data(1, 4, false);
    let (mut writer, reader) = layer.accepted_bi::<role::Client>();
    writer.set_urgency(Urgency::new(1).expect("an urgency"));
    assert!(writer.is_exclusive() && reader.is_exclusive());
    let mut writer = IntoShared::<LocalShare>::into_shared(writer);
    let reader = IntoShared::<LocalShare>::into_shared(reader);
    assert_eq!(
        writer.send_options_mut().parameters(),
        &Urgency::new(1).expect("an urgency"),
        "the options go with it"
    );
    let (writers, readers) = (writer.clone(), reader.clone());
    assert!(!writer.is_exclusive() && !reader.is_exclusive());
    assert_eq!((writers.stream_id(), readers.stream_id()), (id(1), id(1)));
    layer.seen();
    drop((writer, reader));
    assert!(layer.seen().is_empty(), "a copy of each is left");
    assert!(writers.is_exclusive() && readers.is_exclusive());
    drop(writers);
    assert_eq!(layer.seen().len(), 1, "RESET_STREAM is to be sent");
    drop(readers);
    assert_eq!(layer.seen().len(), 1, "STOP_SENDING is to be sent");
}

/// An upper protocol keeps a copy of what it gave the application, and ends
/// what the application waits for. What was not read counts as released to the
/// connection's flow control: the peer may send as much more.
#[test]
fn a_copy_abandons_the_read_another_waits_for() {
    let layer = Layer::granting(10);
    // four bytes behind a gap of two, so a read waits
    {
        let lent = &mut *layer.0.borrow_mut();
        let frame = StreamFrame::new(
            VarIntField::shortest(id(1)),
            Some(VarIntField::shortest(v(2))),
            &SEVENS[..4],
            false,
        )
        .expect("a short frame");
        super::lent(&mut lent.set)
            .on_stream_frame(
                &mut lent.watched.publisher,
                EncryptionLevel::OneRtt,
                frame.into_without_length().into(),
            )
            .expect("within the limits");
    }
    let flow = || {
        let lent = layer.0.borrow();
        let flow = &lent.set.connection_receive.flow;
        (flow.used(), flow.released())
    };
    let (_writer, reader) = layer.accepted_bi::<role::Client>();
    let mut kept = IntoShared::<LocalShare>::into_shared(reader);
    let mut given = kept.clone();
    let (wakes, waker) = counting();
    let maximum = NonZeroUsize::new(64).unwrap();
    let mut read = core::pin::pin!(given.read_chunk_unpin(maximum));
    let cx = &mut Context::from_waker(&waker);
    assert!(read.as_mut().poll(cx).is_pending());
    assert_eq!(flow(), (v(6), v(0)));
    layer.seen();
    kept.abort_reading(code(4));
    assert_eq!(flow(), (v(6), v(6)));
    let seen = layer.seen();
    assert!(
        seen.iter()
            .any(|seen| matches!(seen, Seen::Published(StreamIntent::MaxData { .. }))),
        "MAX_DATA is to be sent: {seen:?}"
    );
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(matches!(
        read.poll(cx),
        Poll::Ready(Err(ReadError::Abandoned { .. }))
    ));
}

/// It is told before the data, which is still read; the normal end is no
/// reset, and the end of the layer ends the wait.
#[test]
fn a_reader_waits_for_a_reset_without_reading() {
    let layer = Layer::new();
    layer.data(1, 4, false);
    layer.data(5, 4, true);
    let (_writer, mut reader) = layer.accepted_bi::<role::Client>();
    let (_second_writer, mut ended) = layer.accepted_bi::<role::Client>();
    let (wakes, waker) = counting();
    let cx = &mut Context::from_waker(&waker);
    assert!(reader.poll_reset_received(cx).is_pending());
    assert!(ended.poll_reset_received(cx).is_pending());
    layer.reset(1, 10);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(matches!(
        reader.poll_reset_received(cx),
        Poll::Ready(ReadError::Reset { reset, .. }) if reset.code == code(2)
    ));
    assert!(!reader.is_reading_ended());
    let maximum = NonZeroUsize::new(64).unwrap();
    let read = core::pin::pin!(reader.read_chunk_unpin(maximum)).poll(cx);
    assert!(matches!(read, Poll::Ready(Ok(Some(segment))) if segment.chunk.len() == 4));
    let read = core::pin::pin!(reader.read_chunk_unpin(maximum)).poll(cx);
    assert!(matches!(read, Poll::Ready(Err(ReadError::Reset { .. }))));
    assert!(reader.is_reading_ended());

    assert!(!ended.is_reading_ended());
    layer.end(LayerEnd::ZeroRttRejected);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
    assert!(matches!(
        ended.poll_reset_received(cx),
        Poll::Ready(ReadError::LayerEnded { .. })
    ));
    assert!(ended.is_reading_ended());
}

#[test]
fn a_copy_that_abandons_ends_the_wait_for_a_reset() {
    let layer = Layer::new();
    layer.data(1, 4, false);
    let (_writer, reader) = layer.accepted_bi::<role::Client>();
    let mut kept = IntoShared::<LocalShare>::into_shared(reader);
    let mut waiting = kept.clone();
    let (wakes, waker) = counting();
    let cx = &mut Context::from_waker(&waker);
    assert!(waiting.poll_reset_received(cx).is_pending());
    assert!(!kept.is_reading_ended());
    kept.abort_reading(code(4));
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(matches!(
        waiting.poll_reset_received(cx),
        Poll::Ready(ReadError::Abandoned { code: given }) if given == code(4)
    ));
    assert!(waiting.is_reading_ended());
}

#[test]
fn the_drivers_panic_ends_the_wait_for_a_reset() {
    let layer = Layer::new();
    layer.data(1, 4, false);
    let (_writer, mut reader) = layer.accepted_bi::<role::Client>();
    let (wakes, waker) = counting();
    let cx = &mut Context::from_waker(&waker);
    assert!(reader.poll_reset_received(cx).is_pending());
    super::lent(&mut layer.0.borrow_mut().set).driver_panicked(LayerEnd::ZeroRttRejected);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(matches!(
        reader.poll_reset_received(cx),
        Poll::Ready(ReadError::LayerEnded { .. })
    ));
    assert!(reader.is_reading_ended());
}

/// The end of the layer wakes and ends a reset wait on a stream that was
/// already reclaimed after a normal end, and drops its waker.
#[test]
fn the_layers_end_ends_the_wait_on_a_reclaimed_stream() {
    let layer = Layer::new();
    layer.data(3, 4, true);
    let mut accept = layer.accept_uni();
    let Poll::Ready(Ok(reader)) = poll(&mut accept, Waker::noop()) else {
        panic!("the peer opened stream 3");
    };
    let mut reading = IntoShared::<LocalShare>::into_shared(reader);
    let mut kept = reading.clone();
    let max = NonZeroUsize::new(64).unwrap();
    let cx_noop = &mut Context::from_waker(Waker::noop());
    assert!(matches!(
        core::pin::pin!(reading.read_chunk_unpin(max)).poll(cx_noop),
        Poll::Ready(Ok(Some(_)))
    ));
    assert!(matches!(
        core::pin::pin!(reading.read_chunk_unpin(max)).poll(cx_noop),
        Poll::Ready(Ok(None))
    ));
    assert!(layer.0.borrow().set.set.held_receivers.contains_key(&id(3)));
    assert!(kept.is_reading_ended());

    let (wakes, waker) = counting();
    assert!(
        kept.poll_reset_received(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    assert_eq!(Arc::strong_count(&wakes), 2);

    layer.end(LayerEnd::ZeroRttRejected);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert_eq!(Arc::strong_count(&wakes), 1);
    assert!(matches!(
        kept.poll_reset_received(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(ReadError::LayerEnded { source })
            if source == LayerEndedError::new(LayerEnd::ZeroRttRejected)
    ));
}

/// The driver's panic also wakes and ends a reset wait on a reclaimed stream,
/// and drops its waker.
#[test]
fn the_drivers_panic_ends_the_wait_on_a_reclaimed_stream() {
    let layer = Layer::new();
    layer.data(3, 4, true);
    let mut accept = layer.accept_uni();
    let Poll::Ready(Ok(reader)) = poll(&mut accept, Waker::noop()) else {
        panic!("the peer opened stream 3");
    };
    let mut reading = IntoShared::<LocalShare>::into_shared(reader);
    let mut kept = reading.clone();
    let max = NonZeroUsize::new(64).unwrap();
    let cx_noop = &mut Context::from_waker(Waker::noop());
    assert!(matches!(
        core::pin::pin!(reading.read_chunk_unpin(max)).poll(cx_noop),
        Poll::Ready(Ok(Some(_)))
    ));
    assert!(matches!(
        core::pin::pin!(reading.read_chunk_unpin(max)).poll(cx_noop),
        Poll::Ready(Ok(None))
    ));
    assert!(layer.0.borrow().set.set.held_receivers.contains_key(&id(3)));

    let (wakes, waker) = counting();
    assert!(
        kept.poll_reset_received(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    assert_eq!(Arc::strong_count(&wakes), 2);

    super::lent(&mut layer.0.borrow_mut().set).driver_panicked(LayerEnd::ZeroRttRejected);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert_eq!(Arc::strong_count(&wakes), 1);
    assert!(matches!(
        kept.poll_reset_received(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(ReadError::LayerEnded { source })
            if source == LayerEndedError::new(LayerEnd::ZeroRttRejected)
    ));
}

/// Polling the same handle with a new waker drops the earlier waker and wakes
/// only the last one when the stream resets.
#[test]
fn polling_with_a_new_waker_replaces_and_drops_the_earlier_one() {
    let layer = Layer::new();
    layer.data(1, 4, false);
    let (_writer, mut reader) = layer.accepted_bi::<role::Client>();
    let (first, first_waker) = counting();
    let (second, second_waker) = counting();
    assert!(
        reader
            .poll_reset_received(&mut Context::from_waker(&first_waker))
            .is_pending()
    );
    drop(first_waker);
    assert_eq!(Arc::strong_count(&first), 2);

    assert!(
        reader
            .poll_reset_received(&mut Context::from_waker(&second_waker))
            .is_pending()
    );
    drop(second_waker);
    assert_eq!(Arc::strong_count(&first), 1);
    assert_eq!(Arc::strong_count(&second), 2);

    layer.reset(1, 10);
    assert_eq!(first.0.load(Ordering::Relaxed), 0);
    assert_eq!(second.0.load(Ordering::Relaxed), 1);
    assert_eq!(Arc::strong_count(&second), 1);
    assert!(matches!(
        reader.poll_reset_received(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(ReadError::Reset { .. })
    ));
}

/// Dropping a handle that waited withdraws its waker immediately, even while
/// another share keeps the stream alive.
#[test]
fn dropping_a_waiting_share_withdraws_its_waker() {
    let layer = Layer::new();
    layer.data(1, 4, false);
    let (_writer, reader) = layer.accepted_bi::<role::Client>();
    let _reading = IntoShared::<LocalShare>::into_shared(reader);
    let mut kept = _reading.clone();

    let (wakes, waker) = counting();
    assert!(
        kept.poll_reset_received(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    assert_eq!(Arc::strong_count(&wakes), 2);

    drop(kept);
    assert_eq!(Arc::strong_count(&wakes), 1);

    layer.reset(1, 10);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
}

/// Normal stream data leaves the last reset waker intact; the layer's end
/// wakes that last waker once and releases it. Reader handles retain their
/// `Clone`, `Send`, `Sync`, and `Unpin` properties.
#[test]
fn last_waker_wakes_once_on_layer_end_and_reader_traits_hold() {
    fn assert_exclusive<T: Send + Sync + Unpin>() {}
    fn assert_shared<T: Clone + Send + Sync + Unpin>() {}
    fn assert_local<T: Clone + Unpin>() {}

    assert_exclusive::<LentStreamReceive<Arc<()>, Place, role::Client>>();
    assert_shared::<
        LentStreamReceive<
            Arc<()>,
            Place,
            role::Client,
            crate::v1::application_handles::stream::holder::ArcCounted,
        >,
    >();
    assert_local::<
        LentStreamReceive<
            Layer,
            Place,
            role::Client,
            crate::v1::application_handles::stream::holder::RcCounted,
        >,
    >();

    let layer = Layer::new();
    layer.data(1, 4, false);
    let (_writer, mut reader) = layer.accepted_bi::<role::Client>();
    let (first, first_waker) = counting();
    let (second, second_waker) = counting();
    assert!(
        reader
            .poll_reset_received(&mut Context::from_waker(&first_waker))
            .is_pending()
    );
    drop(first_waker);
    assert!(
        reader
            .poll_reset_received(&mut Context::from_waker(&second_waker))
            .is_pending()
    );
    drop(second_waker);

    layer.data(1, 4, false);
    assert_eq!(first.0.load(Ordering::Relaxed), 0);
    assert_eq!(second.0.load(Ordering::Relaxed), 0);
    assert_eq!(Arc::strong_count(&second), 2);

    layer.end(LayerEnd::ZeroRttRejected);
    assert_eq!(first.0.load(Ordering::Relaxed), 0);
    assert_eq!(second.0.load(Ordering::Relaxed), 1);
    assert_eq!(Arc::strong_count(&second), 1);
}
