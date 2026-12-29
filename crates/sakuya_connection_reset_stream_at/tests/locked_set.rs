//! Both stream sets with the reliable stream reset extension: the
//! frames the set takes, the operations of a stream's writer, the frames
//! the set writes into a packet, and the acknowledgment of those frames.

#[path = "locked_set/await_reset.rs"]
mod await_reset;
#[path = "locked_set/buffer_panics.rs"]
mod buffer_panics;
#[path = "locked_set/events_panics.rs"]
mod events_panics;
#[path = "locked_set/final_size.rs"]
mod final_size;
#[path = "locked_set/publisher_panics.rs"]
mod publisher_panics;
#[path = "locked_set/reliable_acknowledged.rs"]
mod reliable_acknowledged;

use core::{
    cell::RefCell,
    marker::PhantomData,
    pin::pin,
    task::{Context, Poll, Waker},
};
use std::{
    pin::Pin,
    rc::Rc,
    sync::{Arc, Mutex},
};

use bytes::{Bytes, BytesMut};
use kasen_handshake::role;
use nitori_io::PollWriteExt as _;
use sakuya_connection::{
    prelude::*,
    send_strategy::{
        AnyActiveLinkPath, FrameSourceSet, HoldWakes, IntentPublisher, IntentTicketResize,
        IntentTicketWithdraw, MinimumLengths, SendIntent as _, SendStrategyTypes,
        ranked::{RankedSendPublisher, RankedSendStrategy},
    },
    v1::{
        application_handles::stream::StreamWriter,
        events::{EventInitiator, NoPartEvents, SharedEvents, StreamDataMoved, StreamStateChange},
        send_planning::HostSendStrategyTypes,
        streams::{
            FlowControlParameters, StreamSet, StreamSetFacts, StreamSetFrameError,
            locked::{
                LockedStreamSet, LockedStreamSetConfig,
                application::{LockedStreamReceiveShare, LockedStreamSendShare},
            },
            native_set::peer_reset_support::PeerResetSupport as _,
            send::{
                ResetStreamSummary, StreamIntent, StreamIntentKey, StreamSetFrameSummary,
                StreamSummary,
            },
        },
    },
    write::{NotLast, OpenPacket, PacketWriting},
};
use sakuya_connection_reset_stream_at::{ReliableStreamResets, ResetAtError, ResetStreamAt as _};
use sakuya_stream_reset_stream_at::{
    receive::OnResetStreamError,
    send::{PeerResetStreamAtSupport, ResetAtError as SendResetAtError},
};
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    send::{SendStreamState, SendTerminalState},
    send_options::urgency::Urgency,
    stream_end::ResetCodeChangeError,
};
use sakuya_test_support::lent_layer::LentLayer;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire::parts::{List, Sum1, Sum2, uninject};
use sakuya_wire_reset_stream_at::{ResetStreamAt, ResetStreamAtFrame};
use sakuya_wire_v1 as v1;
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    encryption_level::EncryptionLevel,
    frame::{
        FrameRun,
        reset_stream::ResetStreamFrame,
        set::Frames,
        stream::StreamFrame,
        write::{FlightClass, InFlightClass},
    },
    packet_number::PacketNumber,
    role::Role,
    stream_count::StreamCount,
    stream_id::StreamId,
    transport_error::TransportErrorCode,
    transport_parameters::integer::{
        InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
        InitialMaxStreamDataUni, InitialMaxStreamsBidi, InitialMaxStreamsUni,
    },
};

// ---- the strategy types the set is lent the publisher of ----

/// The sum of intents of the tests: the stream intents alone.
type TestIntents = Sum1<Sum1<StreamIntent<Urgency>>>;

fn inner(intent: &TestIntents) -> &StreamIntent<Urgency> {
    match intent {
        Sum1::V0(Sum1::V0(intent)) => intent,
        Sum1::V0(Sum1::Next(never)) => match *never {},
        Sum1::Next(never) => match *never {},
    }
}

/// Every kind of packet carries the stream intents.
#[derive(Debug)]
enum TestSources {}

impl FrameSourceSet for TestSources {
    type Intents = TestIntents;
    type Item<'a> = &'a StreamIntent<Urgency>;

    fn item(intent: &TestIntents) -> Option<&StreamIntent<Urgency>> {
        Some(inner(intent))
    }
}

/// The strategy types the set is made over: the ranked strategy's, whose
/// publisher the set is lent.
#[derive(Debug)]
enum TestTypes {}

impl SendStrategyTypes for TestTypes {
    type SendIntents = TestIntents;
    type FrameSourceId = StreamIntentKey;
    type LinkPathIdentifier = u8;
    type CloseCause = ();
    type InitialFrameSources = TestSources;
    type HandshakeFrameSources = TestSources;
    type ZeroRttFrameSources = TestSources;
    type OneRttFrameSources = TestSources;
    type ProbeFrameSources = TestSources;
    type SettlingFrameSources = TestSources;

    fn frame_source(intent: &TestIntents) -> StreamIntentKey {
        inner(intent).source_key()
    }

    fn min_lengths(intent: &TestIntents) -> MinimumLengths {
        // the publisher asks this of every intent it takes
        publishing();
        inner(intent).min_lengths()
    }

    fn flight_class(_: &TestIntents) -> FlightClass {
        FlightClass::InFlight
    }
}

impl HostSendStrategyTypes for TestTypes {
    type Strategy = RankedSendStrategy<TestTypes>;
}

/// The publisher the set is lent.
type TestPublisher = RankedSendPublisher<TestTypes>;

/// A publisher for one call.
fn publisher() -> TestPublisher {
    TestPublisher::default()
}

/// The ticket of what the set publishes through its own handle.
#[derive(Debug)]
struct TestTicket;

impl IntentTicketResize for TestTicket {
    fn resize(&mut self, _: MinimumLengths) {}
}

impl IntentTicketWithdraw for TestTicket {
    type Report = ();

    fn withdraw(self) {}
}

/// The handle of the strategy's intake the set publishes through.
#[derive(Debug, Clone)]
struct TestPublish;

impl HoldWakes for TestPublish {
    type Hold = ();

    fn hold_wakes(&self) {}
}

impl<P> IntentPublisher<StreamIntent<P>, AnyActiveLinkPath> for TestPublish {
    type Ticket = TestTicket;

    fn publish_to(&mut self, intent: StreamIntent<P>, _: AnyActiveLinkPath) -> TestTicket {
        events_panics::comparison::note(&intent);
        publishing();
        TestTicket
    }

    fn resize(&mut self, ticket: &mut TestTicket, min: MinimumLengths) {
        ticket.resize(min);
    }

    fn withdraw(&mut self, ticket: TestTicket) {
        ticket.withdraw();
    }

    fn release_written(&mut self, _: TestTicket) {}

    fn waits_too_large(&self, _: &TestTicket) -> bool {
        false
    }
}

thread_local! {
    /// Whether publishing an intent panics on this thread.
    static PUBLISHING_PANICS: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Panic if publishing is to panic.
fn publishing() {
    assert!(!PUBLISHING_PANICS.get(), "publishing panics");
}

// ---- the set ----

type ReliableSet =
    LockedStreamSet<(), TestTicket, TestPublish, ReliableStreamResets, Urgency, SendingState>;

/// The writer of a stream of the set.
type Writer = StreamWriter<
    LockedStreamSendShare<(), TestTicket, ReliableStreamResets, Urgency, TestPublish, SendingState>,
>;

/// The reader of a stream of the set.
type Reader = LockedStreamReceiveShare<
    (),
    TestTicket,
    ReliableStreamResets,
    Urgency,
    TestPublish,
    role::Client,
    SendingState,
>;

/// The state the sending part of a stream reached last, as the set reports
/// it.
#[derive(Debug, Clone, Default)]
struct SendingState(Arc<Mutex<SendingEvents>>);

#[derive(Debug, Default)]
struct SendingEvents {
    last: Option<SendStreamState>,
    reclaimed: bool,
}

impl SendingState {
    fn get(&self) -> Option<SendStreamState> {
        self.0.lock().unwrap().last
    }

    fn reclaimed(&self) -> bool {
        self.0.lock().unwrap().reclaimed
    }
}

impl SharedEvents for SendingState {
    const ENABLED: bool = true;

    fn enabled(&self) -> bool {
        true
    }

    fn stream_state(&self, _: StreamId, change: StreamStateChange, _: EventInitiator) {
        if let StreamStateChange::Sending { new, .. } = change {
            let mut events = self.0.lock().unwrap();
            match new {
                Some(state) => events.last = Some(state),
                None => events.reclaimed = true,
            }
        }
    }

    fn stream_data_moved(&self, _: &StreamDataMoved) {}

    type PartEvents = NoPartEvents;

    fn part_event(&self, event: NoPartEvents) {
        match event {}
    }
}

/// The set `set` as the driver lends it: a stream set over the test
/// strategy types, so that its methods know them.
fn lent(
    set: &mut ReliableSet,
) -> &mut impl StreamSet<(), TestTypes, ReliableStreamResets, SendParameters = Urgency> {
    set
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

fn field(stream: u32) -> VarIntField<StreamId> {
    VarIntField::shortest(id(stream))
}

/// What each side of the test sets grants the other.
fn flow() -> FlowControlParameters {
    FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(1000)),
        initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(100)),
        initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(100)),
        initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(100)),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(3)),
        initial_max_streams_uni: InitialMaxStreamsUni::new(count(3)),
    }
}

/// The set of a client whose peer, a server, opens the streams 1, 5, 9, …
/// (bidirectional); each side grants the other three streams of each type,
/// 100 bytes of each stream and 1000 bytes of the connection. The peer
/// allows RESET_STREAM_AT if `peer_allows`.
fn reliable_client_set(peer_allows: bool) -> ReliableSet {
    reliable_client_set_reporting(peer_allows, SendingState::default())
}

/// As [`reliable_client_set`], reporting to `sending`.
fn reliable_client_set_reporting(peer_allows: bool, sending: SendingState) -> ReliableSet {
    let flow = flow();
    <ReliableSet as StreamSet<(), TestTypes, ReliableStreamResets>>::new(
        StreamSetFacts {
            role: Role::Client,
            granted_to_peer: flow,
            granted_by_peer: flow,
            peer_reset_support: peer_allows
                .then(|| PeerResetStreamAtSupport::from_peer_parameter(ResetStreamAt)),
        },
        LockedStreamSetConfig::default(),
        sending,
        TestPublish,
    )
}

/// The data of the test frames: `len` bytes of 7.
static SEVENS: [u8; 16384] = [7; 16384];

/// A STREAM frame of `stream` with `len` bytes at offset 0.
fn stream_frame(stream: u32, len: usize, fin: bool) -> StreamFrame<&'static [u8]> {
    StreamFrame::new(field(stream), None, &SEVENS[..len], fin)
        .expect("a short frame")
        .into_without_length()
        .into()
}

fn reset_stream_at(stream: u32, code: u32, final_size: u32, reliable: u32) -> ResetStreamAtFrame {
    ResetStreamAtFrame::new(
        field(stream),
        VarIntField::shortest(ApplicationErrorCode::new(v(code))),
        VarIntField::shortest(v(final_size)),
        VarIntField::shortest(v(reliable)),
    )
    .expect("the reliable size is within the final size")
}

fn reset_stream_with_code(stream: u32, code: u32, final_size: u32) -> ResetStreamFrame {
    ResetStreamFrame::new(
        field(stream),
        VarIntField::shortest(ApplicationErrorCode::new(v(code))),
        VarIntField::shortest(v(final_size)),
    )
}

fn context() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

// ---- what the set writes ----

/// The summaries of the frames the tests have the set write.
type Summary = Sum1<Sum2<StreamSummary, ResetStreamSummary>>;

/// What a [`SummaryWriter`] wrote: its bytes, once it is dropped, and the
/// frames' summaries.
#[derive(Debug, Default)]
struct Written {
    bytes: Vec<u8>,
    summaries: Vec<Summary>,
}

/// A packet writer with `room` bytes, that keeps what it wrote in `out`.
#[derive(Debug)]
struct SummaryWriter {
    buffer: BytesMut,
    room: usize,
    out: Rc<RefCell<Written>>,
}

impl Drop for SummaryWriter {
    fn drop(&mut self) {
        self.out.borrow_mut().bytes = self.buffer.to_vec();
    }
}

impl PacketWriting for SummaryWriter {
    type Attempt = NoAttempt;
    type FillToken = ();

    fn room(&self, _: FlightClass) -> usize {
        self.room - self.buffer.len()
    }

    fn buffer(&mut self) -> &mut BytesMut {
        &mut self.buffer
    }

    fn buffer_len(&self) -> usize {
        self.buffer.len()
    }

    fn frame_written(&mut self, summary: Summary, _: bool, _: bool, _: bool) {
        self.out.borrow_mut().summaries.push(summary);
    }

    fn close(&mut self) {}

    fn conclude(&mut self, _: bool) {}
}

/// The send attempt of [`SummaryWriter`]: nothing makes one.
#[derive(Debug)]
enum NoAttempt {}

impl sakuya_recovery_v1::send_journals::PacketSendAttempt for NoAttempt {
    type Summary = Summary;
    type Sealed = ();

    fn packet_number(&self) -> PacketNumber {
        match *self {}
    }

    fn record_frame(&mut self, _: Summary, _: bool, _: bool) {
        match *self {}
    }

    fn seal(self, _: usize, _: bool, _: sakuya_link::EcnMarking) -> Option<()> {
        match self {}
    }
}

/// A frame as the peer reads it from a packet the set wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Read {
    Stream {
        stream: StreamId,
        offset: VarInt,
        len: usize,
        fin: bool,
    },
    ResetStream {
        stream: StreamId,
        final_size: VarInt,
    },
    ResetStreamAt {
        stream: StreamId,
        final_size: VarInt,
        reliable_size: VarInt,
    },
}

/// What the peer reads of the packet supplied for `key` in `room` bytes.
fn written(
    set: &mut impl StreamSet<(), TestTypes, ReliableStreamResets, SendParameters = Urgency>,
    key: StreamIntentKey,
    room: usize,
) -> Vec<Read> {
    read_packet(&write_packet(set, key, room))
}

/// The packet bytes and feedback recorded by the frame source.
fn write_packet(
    set: &mut impl StreamSet<(), TestTypes, ReliableStreamResets, SendParameters = Urgency>,
    key: StreamIntentKey,
    room: usize,
) -> Written {
    let out = Rc::default();
    {
        let packet = OpenPacket::<_, InFlightClass, NotLast>::new(
            SummaryWriter {
                buffer: BytesMut::new(),
                room,
                out: Rc::clone(&out),
            },
            &(),
        );
        let supplied = match key {
            StreamIntentKey::Stream(stream) => {
                set.supply_stream(&mut publisher(), stream, Urgency::default(), packet)
            }
            StreamIntentKey::ResetStream(stream) => {
                set.supply_reset_stream(&mut publisher(), stream, packet)
            }
            other => panic!("the tests write no {other:?}"),
        };
        drop(supplied);
    }
    Rc::into_inner(out)
        .expect("the packet is dropped")
        .into_inner()
}

/// Check each recorded summary against the frame decoded from the wire.
fn read_packet(packet: &Written) -> Vec<Read> {
    let Written { bytes, summaries } = packet;
    let mut summaries = summaries.iter();
    let mut read = Vec::new();
    for run in Frames::new(
        &bytes[..],
        PhantomData::<List![v1::Part, sakuya_wire_reset_stream_at::Part]>,
    ) {
        let run = run.expect("the set writes frames that read");
        let summary = summaries.next().expect("a summary for each frame");
        read.push(match uninject::<FrameRun<&[u8]>, _, _>(run) {
            Ok(FrameRun::Stream(frame)) => {
                let read = Read::Stream {
                    stream: frame.stream_id().get(),
                    offset: frame.data_offset(),
                    len: frame.data().len(),
                    fin: frame.fin(),
                };
                assert_eq!(
                    *summary,
                    Sum1::V0(Sum2::V0(StreamSummary {
                        stream_id: frame.stream_id().get(),
                        offset: frame.data_offset(),
                        len: frame.data().len(),
                        fin: frame.fin(),
                    }))
                );
                read
            }
            Ok(FrameRun::ResetStream(frame)) => {
                assert_eq!(
                    *summary,
                    Sum1::V0(Sum2::V1(ResetStreamSummary {
                        stream_id: frame.stream_id().get(),
                        final_size: frame.final_size().get(),
                        reliable_size: VarInt::ZERO,
                        acknowledged_state: SendTerminalState::ResetRecvd,
                    }))
                );
                Read::ResetStream {
                    stream: frame.stream_id().get(),
                    final_size: frame.final_size().get(),
                }
            }
            Ok(other) => panic!("the tests write no {other:?}"),
            Err(other) => {
                let frame: ResetStreamAtFrame = other.extract();
                assert_eq!(
                    *summary,
                    Sum1::V0(Sum2::V1(ResetStreamSummary {
                        stream_id: frame.stream_id().get(),
                        final_size: frame.final_size().get(),
                        reliable_size: frame.reliable_size().get(),
                        acknowledged_state: SendTerminalState::DataRecvd,
                    }))
                );
                Read::ResetStreamAt {
                    stream: frame.stream_id().get(),
                    final_size: frame.final_size().get(),
                    reliable_size: frame.reliable_size().get(),
                }
            }
        });
    }
    assert!(summaries.next().is_none());
    read
}

/// The actual feedback of one reset frame, checked against its encoding.
fn written_reset(
    set: &mut impl StreamSet<(), TestTypes, ReliableStreamResets, SendParameters = Urgency>,
    stream: StreamId,
) -> ResetStreamSummary {
    let packet = write_packet(set, StreamIntentKey::ResetStream(stream), 100);
    let frames = read_packet(&packet);
    let [Sum1::V0(Sum2::V1(summary))] = packet.summaries.as_slice() else {
        panic!("expected one reset frame, got {frames:?}");
    };
    assert_eq!(summary.stream_id, stream);
    *summary
}

// ---- the tests ----

/// RESET_STREAM_AT with code 1, then RESET_STREAM with code 2, on the
/// peer's stream: the second changes the error code, which the extension
/// makes a STREAM_STATE_ERROR (draft §5.2).
#[test]
fn a_reset_that_changes_the_code_of_a_reset_stream_at_is_a_stream_state_error() {
    let mut set = reliable_client_set(true);
    lent(&mut set)
        .on_reset_frame(&mut publisher(), reset_stream_at(1, 1, 10, 4))
        .expect("the first reset of stream 1");
    let error = lent(&mut set)
        .on_reset_stream(&mut publisher(), reset_stream_with_code(1, 2, 10))
        .expect_err("another code");
    assert!(matches!(
        error,
        StreamSetFrameError::ResetStream {
            source: OnResetStreamError::ResetCodeChanged {
                source: ResetCodeChangeError { .. }
            }
        }
    ));
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::STREAM_STATE_ERROR
    );
    // the same code lowers the reliable size to zero, and is taken
    lent(&mut set)
        .on_reset_stream(&mut publisher(), reset_stream_with_code(1, 1, 10))
        .expect("the same code");
}

/// Accept the peer's stream 1 and write `len` bytes into its sending part:
/// its writer, and its reader to keep the receiving part held.
fn written_peer_stream(set: &mut ReliableSet, len: usize) -> (Writer, Reader) {
    lent(set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 1, false),
        )
        .expect("stream 1");
    let mut publisher = publisher();
    let layer = LentLayer::<_, _, ()>::over(set, &mut publisher);
    let Poll::Ready(Ok((mut writer, reader))) =
        pin!(layer.accept_bi::<(), role::Client>()).poll(&mut context())
    else {
        panic!("the peer opened stream 1");
    };
    assert_eq!(writer.stream_id(), id(1));
    let wrote =
        Pin::new(&mut writer).poll_write(&mut context(), &mut Bytes::from(vec![9; len]), &());
    assert!(matches!(wrote, Poll::Ready(Ok(_))));
    (writer, reader)
}

/// A reset at a reliable size writes RESET_STREAM_AT; its acknowledgment
/// and that of the data below the reliable size end the sending part in
/// "Data Recvd" (draft §5.3), and a later frame with a lower reliable size
/// has to be acknowledged in its turn.
#[test]
fn a_reset_at_a_reliable_size_ends_once_its_frame_and_prefix_are_acknowledged() {
    let sending = SendingState::default();
    let mut set = reliable_client_set_reporting(true, sending.clone());
    let (mut writer, _reader) = written_peer_stream(&mut set, 10);
    let code = ApplicationErrorCode::new(v(3));
    writer.reset_at(code, v(6)).expect("not done");
    let reset = StreamIntentKey::ResetStream(id(1));
    let data = StreamIntentKey::Stream(id(1));
    assert_eq!(
        written(&mut set, data, 100),
        [Read::Stream {
            stream: id(1),
            offset: v(0),
            len: 6,
            fin: false,
        }]
    );
    assert_eq!(
        written(&mut set, reset, 100),
        [Read::ResetStreamAt {
            stream: id(1),
            final_size: v(6),
            reliable_size: v(6),
        }]
    );
    // the reliable size is lowered before anything is acknowledged: its
    // frame is due again
    writer.reset_at(code, v(2)).expect("lower");
    let summary = |reliable: u32| {
        StreamSetFrameSummary::ResetStream(ResetStreamSummary {
            stream_id: id(1),
            final_size: v(6),
            reliable_size: v(reliable),
            acknowledged_state: SendTerminalState::DataRecvd,
        })
    };
    lent(&mut set).on_frame_delivered(
        &mut publisher(),
        StreamSetFrameSummary::Stream(StreamSummary {
            stream_id: id(1),
            offset: v(0),
            len: 6,
            fin: false,
        }),
    );
    // the frame of the earlier, larger reliable size is not the one in
    // effect: the sending part has not ended, and is reset
    lent(&mut set).on_frame_delivered(&mut publisher(), summary(6));
    assert_eq!(sending.get(), Some(SendStreamState::DataSent));
    assert!(matches!(
        pin!(writer.confirmation()).poll(&mut context()),
        Poll::Pending
    ));
    assert_eq!(
        written(&mut set, reset, 100),
        [Read::ResetStreamAt {
            stream: id(1),
            final_size: v(6),
            reliable_size: v(2),
        }]
    );
    lent(&mut set).on_frame_delivered(&mut publisher(), summary(2));
    // everything the reliable size keeps was acknowledged, but that is not
    // all that was written
    assert_eq!(sending.get(), Some(SendStreamState::DataRecvd));
    assert!(matches!(
        pin!(writer.confirmation()).poll(&mut context()),
        Poll::Ready(Ok(confirmed)) if matches!(confirmed.end,sakuya_stream_v1::send::ConfirmedEnd::Reset(sakuya_stream_reset_stream_at::send::ConfirmedResetAt::Reliable{reliable_size,..}) if reliable_size==v(2))
    ));
}

/// The set tells what the peer allows: at first what the set was made on,
/// then what the peer's parameters of this handshake say.
#[test]
fn the_set_tells_what_the_peer_allows_the_resets() {
    assert!(reliable_client_set(true).peer_reset_support().is_some());

    let mut set = reliable_client_set(false);
    assert_eq!(set.peer_reset_support(), None);
    let support = PeerResetStreamAtSupport::from_peer_parameter(ResetStreamAt);
    lent(&mut set).peer_transport_parameters_known(&mut publisher(), flow(), Some(support));
    assert_eq!(set.peer_reset_support(), Some(support));
}

/// A reset at a reliable size reports `LayerEnded` rather than
/// `NotSupportedByPeer` once the layer ended normally.
#[test]
fn a_reset_at_a_reliable_size_reports_layer_ended_before_not_supported() {
    let mut set = reliable_client_set(false);
    let (mut writer, _reader) = written_peer_stream(&mut set, 4);
    lent(&mut set).layer_ended(&mut publisher(), LayerEnd::ZeroRttRejected);

    let err = writer
        .reset_at(ApplicationErrorCode::new(v(7)), v(0))
        .expect_err("layer ended before peer support check");
    assert_eq!(
        err,
        ResetAtError::Stream {
            source: SendResetAtError::LayerEnded {
                source: LayerEndedError::new(LayerEnd::ZeroRttRejected),
            },
        }
    );
}
