use std::{
    pin::{Pin, pin},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    task::Wake,
    thread,
    time::Duration,
};

use bytes::Bytes;
use nitori_io::{Filled, PollWriteExt as _, ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use nitori_sync::{IntoShared, SyncShare};
use sakuya_stream_sets::resets::Rfc9000StreamResets;
use sakuya_stream_v1::{
    connection::CloseReason,
    send_options::{SendOptions, urgency::Urgency},
};
use sakuya_var_int::VarIntField;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        max_data::MaxDataFrame, max_stream_data::MaxStreamDataFrame, max_streams::MaxStreamsFrame,
        stream::StreamFrame,
    },
    role::Role,
    stream_count::StreamCount,
    transport_parameters::integer::{
        InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
        InitialMaxStreamDataUni, InitialMaxStreamsBidi, InitialMaxStreamsUni,
    },
};

use super::super::tests::{TestPublisher, TestTypes, lent, publisher, share_lender::ShareLender};
use super::*;
use crate::v1::application_handles::{
    established_layer::{LayerSelection, TryOpenStreamError},
    layer_call::{LayerCall, LayerLender},
    stream_layer::ApplicationStreams,
};
use crate::v1::events::{
    DataLocation, DataMovedAdditionalInfo, StreamDataMoved, StreamStateChange,
};
use crate::v1::streams::{CongestionScaledSendBufferLimit, SendBufferLimit};
use crate::{
    send_strategy::{IntentTicketResize, IntentTicketWithdraw, MinimumLengths},
    v1::streams::{
        FlowControlParameters, StreamSet, StreamSetFacts,
        locked::{LockedStreamSet, LockedStreamSetConfig},
        send::{StreamIntentKey, StreamSetFrameSummary, StreamSummary},
    },
};
use sakuya_stream_v1::send::SendStreamState;
use sakuya_stream_v1::{
    receive::{ReceiveStreamState, read::ReadError},
    send::{SendTerminalState, flow_control::SharedSendBufferBudget},
};

// ---- a handle that records what is published ----

/// A ticket that does nothing.
#[derive(Debug)]
struct Ticket;

impl IntentTicketResize for Ticket {
    fn resize(&mut self, _: MinimumLengths) {}
}

impl IntentTicketWithdraw for Ticket {
    type Report = ();

    fn withdraw(self) {}
}

/// A handle of an intake that records the keys of the intents published
/// through it, by any thread; its clones share the record.
#[derive(Debug, Default)]
struct Intake {
    published: Arc<Mutex<Vec<StreamIntentKey>>>,
    /// Whether to panic instead.
    panics: Arc<AtomicBool>,
    /// Which withdrawal from now on panics, counted from one; zero for none.
    panicking_withdrawal: Arc<AtomicUsize>,
}

thread_local! {
    static FAIL_AT: std::cell::Cell<usize> = const {std::cell::Cell::new(0)};
    static FAIL_CLONE:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
    static FAIL_HOLD:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
}
impl Clone for Intake {
    fn clone(&self) -> Self {
        let remaining = FAIL_AT.get();
        FAIL_AT.set(remaining.saturating_sub(1));
        assert!(!FAIL_CLONE.get() && remaining != 1, "intake clone");
        Self {
            published: self.published.clone(),
            panics: self.panics.clone(),
            panicking_withdrawal: self.panicking_withdrawal.clone(),
        }
    }
}
impl Intake {
    /// The keys published since the last call.
    fn published(&self) -> Vec<StreamIntentKey> {
        core::mem::take(&mut *self.published.lock().expect("not poisoned"))
    }
}

impl HoldWakes for Intake {
    type Hold = ();

    fn hold_wakes(&self) {
        assert!(!FAIL_HOLD.take(), "intake hold");
    }
}

impl<P: Clone + PartialEq> IntentPublisher<StreamIntent<P>, AnyActiveLinkPath> for Intake {
    type Ticket = Ticket;

    fn publish_to(&mut self, intent: StreamIntent<P>, _: AnyActiveLinkPath) -> Ticket {
        assert!(!self.panics.load(Ordering::Relaxed), "the intake panics");
        self.published
            .lock()
            .expect("not poisoned")
            .push(intent.key());
        Ticket
    }

    fn resize(&mut self, ticket: &mut Ticket, min: MinimumLengths) {
        ticket.resize(min);
    }

    fn withdraw(&mut self, ticket: Ticket) {
        let left = &self.panicking_withdrawal;
        let at = left.load(Ordering::Relaxed);
        if at > 0 {
            left.store(at - 1, Ordering::Relaxed);
            assert!(at > 1, "the intake panics");
        }
        ticket.withdraw();
    }

    fn release_written(&mut self, _: Ticket) {}

    fn waits_too_large(&self, _: &Ticket) -> bool {
        false
    }
}

/// The set that gives its events through `E`.
type SetOf<E> = LockedStreamSet<(), Ticket, Intake, Rfc9000StreamResets, Urgency, E>;
type Set = SetOf<NoEvents>;
/// What opens and accepts the streams of a set that gives its events
/// through `E`, as the handle of its layer does once it is lent the set:
/// the set's shared state, on the side of the selection `A`.
struct LayerWith<A, E> {
    shared: Arc<StreamSetShare<(), Ticket, Intake, Rfc9000StreamResets, Urgency, E>>,
    side: PhantomData<fn() -> A>,
}
/// What opens and accepts the streams of a set that gives no events.
type LayerOf<A> = LayerWith<A, NoEvents>;
/// A client's.
type Layer = LayerOf<Option<kasen_handshake::extension::alpn::ProtocolName<Bytes>>>;
/// A server's.
type ServerLayer = LayerOf<kasen_handshake::server::targets::SelectedTarget<()>>;
/// The strategy's publisher the tests lend the sets.
type Publish = TestPublisher;
/// A writer of the tests' sets.
type TestWriter<E> = WriterOf<(), Ticket, Rfc9000StreamResets, Urgency, Intake, E>;
/// A reader of the tests' sets, on the side of the selection `A`.
type TestReader<A, E> =
    ReaderOf<(), Ticket, Rfc9000StreamResets, Urgency, Intake, <A as LayerSelection>::Role, E>;

/// The entry to the layer of a set that gives its events through `E`.
type Lender<E> = ShareLender<(), Ticket, Intake, Rfc9000StreamResets, Urgency, E>;

/// The operations of the set, called on its layer.
#[allow(clippy::type_complexity)] // a writer and a reader
impl<A: LayerSelection, E: SharedEvents> LayerWith<A, E> {
    fn lender(&self) -> Lender<E> {
        ShareLender(Arc::clone(&self.shared))
    }

    fn open_bi(&self) -> LayerCall<Lender<E>, operations::OpenBi<A::Role>> {
        LayerCall::new(
            self.lender(),
            <SetOf<E> as ApplicationStreams<Lender<E>, (), A::Role>>::open_bi(),
        )
    }

    fn try_open_bi(&self) -> Result<(TestWriter<E>, TestReader<A, E>), TryOpenStreamError<()>> {
        let lender = self.lender();
        lender.with(|set, publish| {
            <SetOf<E> as ApplicationStreams<_, (), A::Role>>::try_open_bi(set, publish, &lender)
        })?
    }

    fn try_open_uni(&self) -> Result<TestWriter<E>, TryOpenStreamError<()>> {
        let lender = self.lender();
        lender.with(|set, publish| {
            <SetOf<E> as ApplicationStreams<_, (), A::Role>>::try_open_uni(set, publish, &lender)
        })?
    }

    fn accept_bi(&self) -> LayerCall<Lender<E>, operations::AcceptBi<A::Role>> {
        LayerCall::new(
            self.lender(),
            <SetOf<E> as ApplicationStreams<Lender<E>, (), A::Role>>::accept_bi(),
        )
    }

    fn accept_uni(&self) -> LayerCall<Lender<E>, operations::AcceptUni<A::Role>> {
        LayerCall::new(
            self.lender(),
            <SetOf<E> as ApplicationStreams<Lender<E>, (), A::Role>>::accept_uni(),
        )
    }
}

/// A client's set and the handle of its layer: the server, the peer, grants
/// the client two streams of each type, `stream` bytes of each stream and
/// `connection` bytes of the connection; the client grants the server
/// three streams of each type and 1000 bytes of each stream and of the
/// connection.
fn client(stream: u32, connection: u32) -> (Set, Layer, Intake, Publish) {
    client_receiving(stream, connection, 1000)
}

/// As [`client`], with `receive` bytes the client grants of each stream and
/// of the connection.
fn client_receiving(stream: u32, connection: u32, receive: u32) -> (Set, Layer, Intake, Publish) {
    made(Role::Client, None, stream, connection, receive)
}

/// A server's set and the handle of its layer, as [`client`] with the
/// sides swapped.
fn server(stream: u32, connection: u32) -> (Set, ServerLayer, Intake, Publish) {
    let selected = kasen_handshake::server::targets::SelectedTarget {
        target: (),
        application_protocol: None,
    };
    made(Role::Server, selected, stream, connection, 1000)
}

/// The set of `role` and the handle of its layer, running with `selection`,
/// as [`client_receiving`] describes them.
fn made<A>(
    role: Role,
    selection: A,
    stream: u32,
    connection: u32,
    receive: u32,
) -> (Set, LayerOf<A>, Intake, Publish) {
    made_with(role, selection, stream, connection, receive, NoEvents)
}

/// As [`made`], with a set that gives its events through `events`.
fn made_with<A, E: SharedEvents + Clone + 'static>(
    role: Role,
    selection: A,
    stream: u32,
    connection: u32,
    receive: u32,
    events: E,
) -> (SetOf<E>, LayerWith<A, E>, Intake, Publish) {
    let granted_to_peer = FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(receive)),
        initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(receive)),
        initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(receive)),
        initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(receive)),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(3)),
        initial_max_streams_uni: InitialMaxStreamsUni::new(count(3)),
    };
    let granted_by_peer = FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(connection)),
        initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(stream)),
        initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(stream)),
        initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(stream)),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(2)),
        initial_max_streams_uni: InitialMaxStreamsUni::new(count(2)),
    };
    let intake = Intake::default();
    let set = <SetOf<E> as StreamSet<(), TestTypes, Rfc9000StreamResets>>::new(
        StreamSetFacts {
            role,
            granted_to_peer,
            granted_by_peer,
            peer_reset_support: (),
        },
        LockedStreamSetConfig::default(),
        events,
        intake.clone(),
    );
    let _ = selection;
    let layer = LayerWith {
        shared: Arc::clone(&set.shared),
        side: PhantomData,
    };
    (set, layer, intake, publisher())
}

fn v(value: u32) -> VarInt {
    VarInt::from_u32(value)
}

fn count(value: u64) -> StreamCount {
    StreamCount::new(value).expect("a small count")
}

fn id(value: u32) -> StreamId {
    StreamId::from(v(value))
}

/// The data of the test frames: `len` bytes of 7.
static SEVENS: [u8; 16384] = [7; 16384];

/// A STREAM frame of `stream` with `len` bytes at `offset`.
fn stream_frame(stream: u32, offset: u32, len: usize) -> StreamFrame<&'static [u8]> {
    let offset = (offset > 0).then(|| VarIntField::shortest(v(offset)));
    StreamFrame::new(
        VarIntField::shortest(id(stream)),
        offset,
        &SEVENS[..len],
        false,
    )
    .expect("a short frame")
    .into_without_length()
    .into()
}

fn max_streams(directionality: Directionality, maximum: u64) -> MaxStreamsFrame {
    MaxStreamsFrame::new(directionality, VarIntField::shortest(count(maximum)))
}

fn max_stream_data(stream: u32, maximum: u32) -> MaxStreamDataFrame {
    MaxStreamDataFrame::new(
        VarIntField::shortest(id(stream)),
        VarIntField::shortest(v(maximum)),
    )
}

fn max_data(maximum: u32) -> MaxDataFrame {
    MaxDataFrame::new(VarIntField::shortest(v(maximum)))
}

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl Wakes {
    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

fn counting() -> (Arc<Wakes>, Waker) {
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    (wakes, waker)
}

fn poll_once<F: Future>(future: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(waker))
}

/// The output of a future that is ready at once.
fn now<F: Future>(future: F) -> F::Output {
    match poll_once(pin!(future), Waker::noop()) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("not ready"),
    }
}

/// A waker that unparks the thread that made it.
struct Unpark(thread::Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Run `future` to its end on this thread.
fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut future = pin!(future);
    loop {
        match poll_once(future.as_mut(), &waker) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park_timeout(Duration::from_millis(50)),
        }
    }
}

type Writer<C = Exclusive> = StreamWriter<
    LockedStreamSendShare<(), Ticket, Rfc9000StreamResets, Urgency, Intake, NoEvents, C>,
>;

/// Write `input` once through `writer`.
fn poll_write<C: StreamHolder>(
    writer: &mut Writer<C>,
    input: &mut Bytes,
    waker: &Waker,
) -> Poll<usize> {
    let mut cx = Context::from_waker(waker);
    match Pin::new(writer).poll_write(&mut cx, input, &()) {
        Poll::Ready(Ok(taken)) => Poll::Ready(taken.map_or(0, |taken| taken.count.get())),
        Poll::Ready(Err(error)) => panic!("the write fails: {error:?}"),
        Poll::Pending => Poll::Pending,
    }
}

fn idle_end() -> LayerEnd<()> {
    LayerEnd::ConnectionClosed(CloseReason::IdleTimeout)
}

// ---- the tests ----

// ---- reclaiming a stream ----

/// A STREAM frame of `stream` with `len` bytes at `offset` and the FIN.
fn fin_frame(stream: u32, offset: u32, len: usize) -> StreamFrame<&'static [u8]> {
    let offset = (offset > 0).then(|| VarIntField::shortest(v(offset)));
    StreamFrame::new(
        VarIntField::shortest(id(stream)),
        offset,
        &SEVENS[..len],
        true,
    )
    .expect("a short frame")
    .into_without_length()
    .into()
}

/// Send what `writer` wrote and its FIN, and acknowledge it all, as the
/// driver does.
fn send_and_acknowledge(set: &mut Set, publish: &mut Publish, writer: &Writer) {
    let sent = writer.share.part.lock().send_all();
    for summary in sent {
        lent(set).on_frame_delivered(publish, StreamSetFrameSummary::Stream(summary));
    }
}

/// Whether `stream` was reclaimed: the ledger records it, and its parts
/// left the tables.
fn is_reclaimed<E>(set: &SetOf<E>, stream: u32) -> bool {
    let state = lock(&set.shared.set);
    let reclaimed = state.ledger.is_reclaimed(id(stream));
    let in_tables =
        state.senders.contains_key(&id(stream)) || state.receivers.contains_key(&id(stream));
    assert_eq!(
        reclaimed, !in_tables,
        "stream {stream} leaves the tables when it is reclaimed"
    );
    reclaimed
}

// ---- the events of the streams ----

/// One event of the streams, as [`Recording`] keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StreamEvent {
    State(StreamId, StreamStateChange, EventInitiator),
    Moved(StreamDataMoved),
}

/// A handle that records the events of the streams; its clones share the
/// record.
#[derive(Debug, Clone, Default)]
struct Recording(Arc<Mutex<Vec<StreamEvent>>>);

impl Recording {
    /// The events since the last call.
    fn taken(&self) -> Vec<StreamEvent> {
        core::mem::take(&mut *self.0.lock().expect("not poisoned"))
    }

    fn push(&self, event: StreamEvent) {
        self.0.lock().expect("not poisoned").push(event);
    }
}

impl SharedEvents for Recording {
    const ENABLED: bool = true;
    fn enabled(&self) -> bool {
        true
    }
    fn stream_state(
        &self,
        stream_id: StreamId,
        change: StreamStateChange,
        trigger: EventInitiator,
    ) {
        self.push(StreamEvent::State(stream_id, change, trigger));
    }
    fn stream_data_moved(&self, moved: &StreamDataMoved) {
        self.push(StreamEvent::Moved(*moved));
    }
    type PartEvents = crate::v1::events::NoPartEvents;
    fn part_event(&self, event: Self::PartEvents) {
        match event {}
    }
}

fn sending(
    stream: u32,
    old: Option<SendStreamState>,
    new: Option<SendStreamState>,
    trigger: EventInitiator,
) -> StreamEvent {
    StreamEvent::State(id(stream), StreamStateChange::Sending { old, new }, trigger)
}

fn receiving(
    stream: u32,
    old: Option<ReceiveStreamState>,
    new: Option<ReceiveStreamState>,
    trigger: EventInitiator,
) -> StreamEvent {
    StreamEvent::State(
        id(stream),
        StreamStateChange::Receiving { old, new },
        trigger,
    )
}

/// `length` bytes of `stream` at `offset` moved from `from` to `to`, with
/// `additional_info`.
fn moved(
    stream: u32,
    offset: u64,
    length: u64,
    from: DataLocation,
    additional_info: Option<DataMovedAdditionalInfo>,
) -> StreamEvent {
    let to = match from {
        DataLocation::Application => DataLocation::Transport,
        DataLocation::Transport | DataLocation::Network => DataLocation::Application,
    };
    StreamEvent::Moved(StreamDataMoved {
        stream_id: id(stream),
        offset,
        length,
        from,
        to,
        additional_info,
    })
}

/// What the driver writes of `stream`'s data and FIN into one packet, as
/// the summaries of its acknowledgment.
fn supplied<E: SharedEvents + 'static>(set: &mut SetOf<E>, stream: u32) -> Vec<StreamSummary> {
    let read = super::super::tests::written(set, StreamIntentKey::Stream(id(stream)), 100, false);
    read.into_iter()
        .map(|read| match read {
            super::super::tests::Read::Stream {
                stream,
                offset,
                len,
                fin,
            } => StreamSummary {
                stream_id: stream,
                offset,
                len,
                fin,
            },
            other => panic!("a STREAM frame is written: {other:?}"),
        })
        .collect()
}

mod abort_reading;
mod accepting;
mod acknowledged;
mod await_reset;
mod data_blocked;
mod driver_wakes;
mod lending;
mod local_end;
mod publisher_panics;
mod read_write;
mod reclaimed_end;
mod send_buffer_limit;
mod sharing;
mod small_reads;
mod stop_sending;
mod turns;
mod views;
mod wakes;

/// A fixed send buffer limit of `bytes`.
fn fixed(bytes: usize) -> SendBufferLimit {
    SendBufferLimit::Fixed(NonZeroUsize::new(bytes).expect("a test limit is non-zero"))
}

fn client_with_budget(
    stream: u32,
    connection: u32,
    send_buffer_limit: SendBufferLimit,
) -> (Set, Layer, Intake, Publish) {
    let granted_to_peer = FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(1000)),
        initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(1000)),
        initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(1000)),
        initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(1000)),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(3)),
        initial_max_streams_uni: InitialMaxStreamsUni::new(count(3)),
    };
    let granted_by_peer = FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(connection)),
        initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(stream)),
        initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(stream)),
        initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(stream)),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(4)),
        initial_max_streams_uni: InitialMaxStreamsUni::new(count(4)),
    };
    let intake = Intake::default();
    let set = <Set as StreamSet<(), TestTypes, Rfc9000StreamResets>>::new(
        StreamSetFacts {
            role: Role::Client,
            granted_to_peer,
            granted_by_peer,
            peer_reset_support: (),
        },
        LockedStreamSetConfig {
            send_buffer_limit,
            ..Default::default()
        },
        NoEvents,
        intake.clone(),
    );
    let layer = Layer {
        shared: Arc::clone(&set.shared),
        side: PhantomData,
    };
    (set, layer, intake, publisher())
}

/// Two sets whose first stream took all that the streams share: the
/// connection's credit in one, the send buffer budget in the other.
fn exhausted_sets() -> [(Set, Layer, Publish, Writer); 2] {
    [
        client_with_budget(10_000, 100, SendBufferLimit::Unbounded),
        client_with_budget(10_000, 10_000, fixed(100)),
    ]
    .map(|(set, layer, _intake, publish)| {
        let mut full = open_writer(&layer);
        let mut input = Bytes::from(vec![1; 100]);
        assert_eq!(
            poll_write(&mut full, &mut input, Waker::noop()),
            Poll::Ready(100)
        );
        (set, layer, publish, full)
    })
}

fn open_writer(layer: &Layer) -> Writer {
    let (writer, _) = layer.try_open_bi().expect("the peer allows four");
    writer.with_send_options(Urgency::default(), AnyActiveLinkPath)
}

mod option_panics;

mod budget;
mod handle_operations;
mod lifecycle;
