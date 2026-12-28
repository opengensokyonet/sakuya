use crate::v1::streams::set_state::{DATA_DUE_CALLS, DataIntentSync};
use bytes::Bytes;
use core::{
    num::NonZeroUsize,
    task::{Context, Poll, Waker},
};
use sakuya_stream_sets::resets::Rfc9000StreamResets;
use sakuya_stream_v1::{
    connection::{CloseReason, LayerEnd},
    send::write::FlushError,
};

use crate::{
    send_strategy::{
        FrameSourceSet, IntentTicketResize, MinimumLengths, SendStrategyTypes,
        ranked::{RankedSendPublisher, RankedSendStrategy},
    },
    v1::streams::StreamSetFrameError,
};
use nitori_hetero::sum::{Sum1, get};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::frame::write::FlightClass;
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    encryption_level::EncryptionLevel,
    frame::{
        max_stream_data::MaxStreamDataFrame, max_streams::MaxStreamsFrame,
        reset_stream::ResetStreamFrame, stop_sending::StopSendingFrame, stream::StreamFrame,
    },
    role::Role,
    stream_count::StreamCount,
    stream_id::{Directionality, StreamId},
    transport_error::TransportErrorCode,
    transport_parameters::integer::{
        InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
        InitialMaxStreamDataUni, InitialMaxStreamsBidi, InitialMaxStreamsUni,
    },
};

use super::*;
use crate::send_strategy::SendIntent;
use crate::v1::streams::{
    FlowControlParameters, StreamWaiter, StreamWaiterToken, held_ends::HeldEnds,
};
use crate::v1::streams::{send::shortest_stream_frame, set_state::max_streams_frame};
use sakuya_stream_v1::{send::SendTerminalState, send_options::SendOptions};

/// The set the tests use: no close cause, the test ticket, publishing
/// through the test handle.
type TestSet = LockedStreamSet<(), TestTicket, TestPublish, Rfc9000StreamResets>;

// ---- the strategy types the set is lent the publisher of ----

/// The sum of intents of the tests: the stream intents alone.
pub(in crate::v1::streams) type TestIntents = Sum1<Sum1<StreamIntent<Urgency>>>;

fn inner(intent: &TestIntents) -> &StreamIntent<Urgency> {
    match intent {
        Sum1::V0(Sum1::V0(intent)) => intent,
        Sum1::V0(Sum1::Next(never)) | Sum1::Next(never) => match *never {},
    }
}

/// Every kind of packet carries the stream intents.
#[derive(Debug)]
pub(in crate::v1::streams) enum TestSources {}

impl FrameSourceSet for TestSources {
    type Intents = TestIntents;
    type Item<'a> = &'a StreamIntent<Urgency>;

    fn item(intent: &TestIntents) -> Option<&StreamIntent<Urgency>> {
        Some(inner(intent))
    }
}

/// The strategy types the set is made over: the ranked strategy's, whose
/// publisher the set is lent and ignores.
#[derive(Debug)]
pub(in crate::v1::streams) enum TestTypes {}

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
        crate::v1::streams::frame_release_tests::publishing();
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
pub(in crate::v1::streams) type TestPublisher = RankedSendPublisher<TestTypes>;

/// A set of `facts`, publishing through the test handle.
fn new_set<Rs>(
    facts: StreamSetFacts<Rs::PeerSupport>,
    config: LockedStreamSetConfig,
    events: NoEvents,
) -> LockedStreamSet<(), TestTicket, TestPublish, Rs>
where
    Rs: StreamResets,
    LockedStreamSet<(), TestTicket, TestPublish, Rs>: StreamSet<
            (),
            TestTypes,
            Rs,
            Config = LockedStreamSetConfig,
            Events = NoEvents,
            Intake = TestPublish,
        >,
{
    <LockedStreamSet<(), TestTicket, TestPublish, Rs> as StreamSet<(), TestTypes, Rs>>::new(
        facts,
        config,
        events,
        TestPublish,
    )
}

/// Whether the locks of `set` are free, as far as a waker can tell that
/// looks at them: the set's, the receive flow controller's, and that of each
/// part the set has now, also one that leaves the tables later.
pub(in crate::v1::streams) fn lock_watch<Lc, K, H, Rs, P, E>(
    set: &LockedStreamSet<Lc, K, H, Rs, P, E>,
) -> impl Fn() -> bool + use<Lc, K, H, Rs, P, E>
where
    Rs: StreamResets,
{
    use std::sync::TryLockError::WouldBlock;

    let shared = Arc::clone(&set.shared);
    let (senders, receivers): (Vec<_>, Vec<_>) = {
        let state = lock(&shared.set);
        (
            state.senders.values().cloned().collect(),
            state.receivers.values().cloned().collect(),
        )
    };
    move || {
        !matches!(shared.set.try_lock(), Err(WouldBlock))
            && !matches!(shared.connection_receive.try_lock(), Err(WouldBlock))
            && senders
                .iter()
                .all(|part| !matches!(part.end.try_lock(), Err(WouldBlock)))
            && receivers
                .iter()
                .all(|part| !matches!(part.end.try_lock(), Err(WouldBlock)))
    }
}

/// The set `set` as the driver lends it: a stream set over the test
/// strategy types, so that its methods know them.
pub(in crate::v1::streams) fn lent<X, Rs>(
    set: &mut X,
) -> &mut impl HeldEnds<(), TestTypes, Rs, SendParameters = Urgency>
where
    X: HeldEnds<(), TestTypes, Rs, SendParameters = Urgency>,
    Rs: StreamResets,
{
    set
}

/// A publisher for one call: the set publishes through its own handle.
pub(in crate::v1::streams) fn publisher() -> TestPublisher {
    TestPublisher::default()
}

/// What happened to the intents the set published.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Published(StreamIntent<Urgency>),
    Resized(StreamIntentKey, MinimumLengths),
    /// How much one supply could write changed.
    ReadyLenSet(StreamIntentKey, usize),
    Withdrawn(StreamIntentKey),
    /// Let go once its frame was written, not withdrawn.
    Released(StreamIntentKey),
}

thread_local! {
    static EVENTS: std::cell::RefCell<Vec<Event>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The events since the last call, of this thread.
fn events() -> Vec<Event> {
    EVENTS.with(|events| core::mem::take(&mut *events.borrow_mut()))
}

fn record(event: Event) {
    EVENTS.with(|events| events.borrow_mut().push(event));
}

/// A ticket that records what is done with it.
#[derive(Debug)]
struct TestTicket {
    key: StreamIntentKey,
}

impl IntentTicketResize for TestTicket {
    fn resize(&mut self, min: MinimumLengths) {
        record(Event::Resized(self.key, min));
    }

    fn set_ready_len(&mut self, ready_len: usize) {
        record(Event::ReadyLenSet(self.key, ready_len));
    }
}

impl IntentTicketWithdraw for TestTicket {
    type Report = ();

    fn withdraw(self) {
        record(Event::Withdrawn(self.key));
    }
}

/// A handle that records what it publishes, and what is done with its
/// tickets.
#[derive(Debug, Clone)]
struct TestPublish;

impl HoldWakes for TestPublish {
    type Hold = ();

    fn hold_wakes(&self) {}
}

impl IntentPublisher<StreamIntent<Urgency>, AnyActiveLinkPath> for TestPublish {
    type Ticket = TestTicket;

    fn publish_to(&mut self, intent: StreamIntent<Urgency>, _: AnyActiveLinkPath) -> TestTicket {
        let key = intent.key();
        record(Event::Published(intent));
        TestTicket { key }
    }

    fn resize(&mut self, ticket: &mut TestTicket, min: MinimumLengths) {
        ticket.resize(min);
    }

    fn set_ready_len(&mut self, ticket: &mut TestTicket, ready_len: usize) {
        ticket.set_ready_len(ready_len);
    }

    fn withdraw(&mut self, ticket: TestTicket) {
        ticket.withdraw();
    }

    fn release_written(&mut self, ticket: TestTicket) {
        record(Event::Released(ticket.key));
    }

    fn waits_too_large(&self, _: &TestTicket) -> bool {
        false
    }
}

/// The set of a client: the peer, a server, opens the streams 1, 5, 9, …
/// (bidirectional) and 3, 7, … (unidirectional). The client grants the
/// server three streams of each type, 100 bytes of each bidirectional
/// stream the server opens, 60 of each unidirectional one, and 1000 bytes
/// of the connection; the server grants each bidirectional stream it opens
/// 50 bytes.
fn client_set() -> TestSet {
    client_set_with_connection_limit(1000)
}

fn client_set_with_connection_limit(initial_max_data: u32) -> TestSet {
    client_set_with_config(initial_max_data, LockedStreamSetConfig::default())
}

fn client_set_with_config(initial_max_data: u32, config: LockedStreamSetConfig) -> TestSet {
    let granted_to_peer = FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(initial_max_data)),
        initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(70)),
        initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(100)),
        initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(60)),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(3)),
        initial_max_streams_uni: InitialMaxStreamsUni::new(count(3)),
    };
    let granted_by_peer = FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(500)),
        initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(50)),
        initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(40)),
        initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(30)),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(2)),
        initial_max_streams_uni: InitialMaxStreamsUni::new(count(2)),
    };
    new_set(
        StreamSetFacts {
            role: Role::Client,
            granted_to_peer,
            granted_by_peer,
            peer_reset_support: (),
        },
        config,
        NoEvents,
    )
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

/// The data of the test frames: `len` bytes of 7.
static SEVENS: [u8; 16384] = [7; 16384];

/// A STREAM frame of `stream` with `len` bytes at offset 0.
fn stream_frame(stream: u32, len: usize, fin: bool) -> StreamFrame<&'static [u8]> {
    StreamFrame::new(field(stream), None, &SEVENS[..len], fin)
        .expect("a short frame")
        .into_without_length()
        .into()
}

fn stop_sending(stream: u32) -> StopSendingFrame {
    StopSendingFrame::new(
        field(stream),
        VarIntField::shortest(ApplicationErrorCode::new(v(4))),
    )
}

fn max_stream_data(stream: u32, maximum: u32) -> MaxStreamDataFrame {
    MaxStreamDataFrame::new(field(stream), VarIntField::shortest(v(maximum)))
}

fn reset_stream(stream: u32, final_size: u32) -> ResetStreamFrame {
    ResetStreamFrame::new(
        field(stream),
        VarIntField::shortest(ApplicationErrorCode::new(v(2))),
        VarIntField::shortest(v(final_size)),
    )
}

/// The streams of `directionality` waiting to be accepted, in order.
fn to_accept(set: &TestSet, directionality: Directionality) -> Vec<StreamId> {
    let mut ledger = lock(&set.shared.set).ledger.clone();
    core::iter::from_fn(|| ledger.accept_peer(directionality)).collect()
}

fn receiver(
    set: &TestSet,
    stream: u32,
) -> Option<ReceivingPart<(), TestTicket, Rfc9000StreamResets, Urgency>> {
    lock(&set.shared.set).receivers.get(&id(stream)).cloned()
}

fn sender(
    set: &TestSet,
    stream: u32,
) -> Option<SendingPart<(), TestTicket, Rfc9000StreamResets, Urgency>> {
    lock(&set.shared.set).senders.get(&id(stream)).cloned()
}

/// What reclaiming the state of a stream does: the ledger records it, and
/// its parts leave the tables.
fn reclaim(set: &TestSet, stream: u32) {
    let mut state = lock(&set.shared.set);
    state.ledger.reclaim(id(stream)).expect("a created stream");
    state.receivers.remove(&id(stream));
    state.senders.remove(&id(stream));
}

/// The scenario of stream-events «流进连接»: the first frame of the peer's
/// stream 9 opens 1 and 5 as well, and all three wait to be accepted, but
/// only 9 gets its parts; 1 gets them with its own first frame.
#[test]
fn a_peer_stream_opens_the_lower_ones_but_only_it_is_built() {
    let mut set = client_set();
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(9, 4, false),
        )
        .expect("stream 9 is within the limit");
    assert!(receiver(&set, 9).is_some());
    assert!(
        sender(&set, 9).is_some(),
        "a bidirectional stream sends too"
    );
    assert!(receiver(&set, 1).is_none());
    assert!(receiver(&set, 5).is_none());
    let opened = [id(1), id(5), id(9)];
    assert_eq!(to_accept(&set, Directionality::Bidirectional), opened);

    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 2, false),
        )
        .expect("stream 1 was opened with 9");
    assert!(receiver(&set, 1).is_some());
    assert_eq!(to_accept(&set, Directionality::Bidirectional), opened);
    // nor does a later frame of 9 change what waits
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(9, 6, false),
        )
        .expect("more data of 9");
    assert_eq!(to_accept(&set, Directionality::Bidirectional), opened);
    assert!(to_accept(&set, Directionality::Unidirectional).is_empty());
}

/// The parts of the peer's streams start with the limits RFC 9000 §18.2
/// gives them: a bidirectional stream receives up to this side's
/// `initial_max_stream_data_bidi_remote` and sends up to the peer's
/// `initial_max_stream_data_bidi_local`; a unidirectional one receives up
/// to this side's `initial_max_stream_data_uni` and does not send.
#[test]
fn the_parts_of_peer_streams_start_with_their_limits() {
    let mut set = client_set();
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 1, false),
        )
        .expect("a bidirectional stream");
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(3, 1, false),
        )
        .expect("a unidirectional stream");
    let bidirectional = receiver(&set, 1).expect("built");
    assert_eq!(bidirectional.lock().receiver.opened_limit(), v(100));
    let sending = sender(&set, 1).expect("built");
    assert_eq!(sending.lock().sender.peer_stream_limit(), v(50));
    let unidirectional = receiver(&set, 3).expect("built");
    assert_eq!(unidirectional.lock().receiver.opened_limit(), v(60));
    assert!(sender(&set, 3).is_none());
    assert_eq!(to_accept(&set, Directionality::Unidirectional), [id(3)]);
}

#[test]
fn a_late_frame_of_a_reclaimed_stream_is_ignored() {
    let mut set = client_set();
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 4, true),
        )
        .expect("stream 1");
    reclaim(&set, 1);
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 4, true),
        )
        .expect("ignored");
    lent(&mut set)
        .on_reset_stream(&mut publisher(), reset_stream(1, 4))
        .expect("ignored");
    lent(&mut set)
        .on_max_stream_data(&mut publisher(), max_stream_data(1, 90))
        .expect("ignored");
    assert!(receiver(&set, 1).is_none());
    assert!(sender(&set, 1).is_none());
    assert!(to_accept(&set, Directionality::Bidirectional).is_empty());
}

#[test]
fn a_frame_of_a_stream_this_side_has_not_opened_is_a_stream_state_error() {
    let mut set = client_set();
    let error = lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(0, 1, false),
        )
        .expect_err("stream 0 is the client's, not opened");
    assert!(matches!(
        error,
        StreamSetFrameError::ReceivingPartFrame { .. }
    ));
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::STREAM_STATE_ERROR
    );
    let error = lent(&mut set)
        .on_stop_sending(&mut publisher(), stop_sending(4))
        .expect_err("stream 4 is the client's, not opened");
    assert!(matches!(
        error,
        StreamSetFrameError::SendingPartFrame { .. }
    ));
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::STREAM_STATE_ERROR
    );
}

#[test]
fn a_sending_part_frame_of_a_peer_unidirectional_stream_is_a_stream_state_error() {
    let mut set = client_set();
    let error = lent(&mut set)
        .on_max_stream_data(&mut publisher(), max_stream_data(3, 10))
        .expect_err("stream 3 only receives here");
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::STREAM_STATE_ERROR
    );
}

#[test]
fn a_stream_beyond_the_limit_granted_to_the_peer_is_a_stream_limit_error() {
    let mut set = client_set();
    // index 3 of the server's bidirectional streams: the fourth, of three
    let error = lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(13, 1, false),
        )
        .expect_err("beyond the limit");
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::STREAM_LIMIT_ERROR
    );
    assert!(to_accept(&set, Directionality::Bidirectional).is_empty());
}

#[test]
fn data_beyond_the_connection_limit_is_a_flow_control_error() {
    let mut set = client_set_with_connection_limit(10);
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 6, false),
        )
        .expect("within the connection's limit");
    let error = lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(5, 6, false),
        )
        .expect_err("12 bytes of the connection, beyond 10");
    assert!(matches!(error, StreamSetFrameError::Stream { .. }));
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::FLOW_CONTROL_ERROR
    );
}

#[test]
fn max_stream_data_raises_the_limit_of_the_sending_part() {
    let mut set = client_set();
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 1, false),
        )
        .expect("stream 1");
    lent(&mut set)
        .on_max_stream_data(&mut publisher(), max_stream_data(1, 80))
        .expect("a sending part");
    let part = sender(&set, 1).expect("built");
    assert_eq!(part.lock().sender.peer_stream_limit(), v(80));
    // a lower limit is ignored
    lent(&mut set)
        .on_max_stream_data(&mut publisher(), max_stream_data(1, 60))
        .expect("a sending part");
    assert_eq!(part.lock().sender.peer_stream_limit(), v(80));
}

/// A frame for the sending part of a bidirectional stream of the peer opens
/// it (RFC 9000 §3.2, §19.5): both its parts are built and it waits to be
/// accepted.
#[test]
fn stop_sending_opens_a_peer_bidirectional_stream() {
    let mut set = client_set();
    lent(&mut set)
        .on_stop_sending(&mut publisher(), stop_sending(5))
        .expect("within the limit");
    assert!(receiver(&set, 5).is_some());
    let part = sender(&set, 5).expect("built");
    assert_eq!(
        part.lock().sender.stop_sending_code(),
        Some(ApplicationErrorCode::new(v(4)))
    );
    assert_eq!(
        to_accept(&set, Directionality::Bidirectional),
        [id(1), id(5)]
    );
}

#[test]
fn max_streams_raises_the_limit_on_this_sides_streams() {
    let mut set = client_set();
    let frame = MaxStreamsFrame::new(
        Directionality::Bidirectional,
        VarIntField::shortest(count(5)),
    );
    lent(&mut set)
        .on_max_streams(&mut publisher(), frame)
        .expect("no rule to break");
    let state = lock(&set.shared.set);
    assert_eq!(
        state.ledger.local_limit(Directionality::Bidirectional),
        count(5)
    );
}

/// The peer's transport parameters of this handshake raise the limits the
/// set was made on: the connection's send credit, the limit of a sending
/// part made, the limit on this side's streams, and the limit a part made
/// after gets; a lower one changes nothing.
#[test]
fn the_peers_parameters_of_this_handshake_raise_the_limits() {
    let mut set = client_set_with_connection_limit(1000);
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 1, false),
        )
        .expect("stream 1");
    let granted = |data, bidi_local, streams| FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(data)),
        initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(bidi_local)),
        initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(100)),
        initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(30)),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(streams)),
        initial_max_streams_uni: InitialMaxStreamsUni::new(count(2)),
    };
    lent(&mut set).peer_transport_parameters_known(&mut publisher(), granted(800, 90, 4), ());
    let part = sender(&set, 1).expect("built");
    assert_eq!(part.lock().sender.peer_stream_limit(), v(90));
    assert_eq!(set.shared.connection_send.limit(), v(800));
    assert_eq!(
        lock(&set.shared.set)
            .ledger
            .local_limit(Directionality::Bidirectional),
        count(4)
    );
    lent(&mut set)
        .on_stop_sending(&mut publisher(), stop_sending(5))
        .expect("within the limit");
    let later = sender(&set, 5).expect("built");
    assert_eq!(later.lock().sender.peer_stream_limit(), v(90));
    // a lower one is ignored, as MAX_DATA, MAX_STREAM_DATA and MAX_STREAMS
    // that do not grow
    lent(&mut set).peer_transport_parameters_known(&mut publisher(), granted(600, 60, 3), ());
    assert_eq!(part.lock().sender.peer_stream_limit(), v(90));
    assert_eq!(set.shared.connection_send.limit(), v(800));
    assert_eq!(
        lock(&set.shared.set)
            .ledger
            .local_limit(Directionality::Bidirectional),
        count(4)
    );
}

#[test]
fn a_stream_frame_in_a_zero_rtt_packet_marks_its_stream() {
    let mut set = client_set();
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 1, false),
        )
        .expect("stream 1");
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(5, 1, false),
        )
        .expect("stream 5");
    let one = receiver(&set, 1).expect("built");
    assert!(!one.lock().receiver.received_zero_rtt());
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::ZeroRtt,
            stream_frame(1, 3, false),
        )
        .expect("more data of 1");
    assert!(one.lock().receiver.received_zero_rtt());
    let five = receiver(&set, 5).expect("built");
    assert!(!five.lock().receiver.received_zero_rtt());

    // the holder of a part is told the same
    for (stream, zero_rtt) in [(1, true), (5, false)] {
        assert!(matches!(
            lent(&mut set).poll_accept_held(
                Directionality::Bidirectional,
                StreamWaiter::new(&mut None, Waker::noop()),
            ),
            Poll::Ready(Ok(accepted)) if accepted == id(stream)
        ));
        assert_eq!(lent(&mut set).received_zero_rtt(id(stream)), zero_rtt);
    }
}

#[test]
fn every_part_hears_the_same_end_of_the_layer() {
    let mut set = client_set();
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 1, false),
        )
        .expect("a bidirectional stream");
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(3, 1, false),
        )
        .expect("a unidirectional stream");
    let end = LayerEnd::ConnectionClosed(CloseReason::IdleTimeout);
    lent(&mut set).layer_ended(&mut publisher(), end.clone());
    for stream in [1, 3] {
        let part = receiver(&set, stream).expect("built");
        let part = part.lock();
        let closed = part.receiver.closed().expect("the layer ended");
        assert_eq!(closed.end(), &end);
    }
    let part = sender(&set, 1).expect("built");
    let Err(FlushError::LayerEnded { source }) = part.lock().sender.flush() else {
        panic!("the layer ended");
    };
    assert_eq!(source.end(), &end);
    assert_eq!(lock(&set.shared.set).end.as_ref(), Some(&end));

    // a second end changes nothing, and frames are ignored from now on
    lent(&mut set).layer_ended(&mut publisher(), LayerEnd::ZeroRttRejected);
    assert_eq!(lock(&set.shared.set).end.as_ref(), Some(&end));
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(5, 1, false),
        )
        .expect("ignored");
    assert!(receiver(&set, 5).is_none());
}

// ---- the intents and the frames of the streams ----

/// A frame as the peer reads it from a packet the set wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::v1::streams) enum Read {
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
    DataBlocked {
        limit: VarInt,
    },
    StreamDataBlocked {
        stream: StreamId,
        limit: VarInt,
    },
    MaxStreamData {
        stream: StreamId,
        limit: VarInt,
    },
    MaxStreams {
        directionality: Directionality,
        limit: StreamCount,
    },
    MaxData {
        limit: VarInt,
    },
    Other,
}

/// Give the item `key` to `set` with `packet`, lent the publisher
/// `publish`.
///
/// `I1` to `I9` are the places of the summaries of the nine kinds of frames
/// in the packet's summary; the compiler infers them.
#[allow(clippy::too_many_arguments)] // the places of the nine summaries
fn supply_key<X, Rs, W, Q, I1, I2, I3, I4, I5, I6, I7, I8, I9>(
    set: &mut X,
    publish: &mut TestPublisher,
    key: StreamIntentKey,
    packet: OpenPacket<W, InFlightClass, Q>,
) -> Supplied<W, InFlightClass, Q>
where
    X: StreamSet<(), TestTypes, Rs, SendParameters = Urgency>,
    Rs: StreamResets,
    W: PacketWriting,
    Q: PacketPosition,
    SummaryOf<W>: InjectSummary<StreamSummary, I1>
        + InjectSummary<ResetStreamSummary, I2>
        + InjectSummary<StopSendingSummary, I3>
        + InjectSummary<MaxDataSummary, I4>
        + InjectSummary<MaxStreamDataSummary, I5>
        + InjectSummary<MaxStreamsSummary, I6>
        + InjectSummary<DataBlockedSummary, I7>
        + InjectSummary<StreamDataBlockedSummary, I8>
        + InjectSummary<StreamsBlockedSummary, I9>,
{
    match key {
        StreamIntentKey::Stream(id) => set.supply_stream(publish, id, Urgency::default(), packet),
        StreamIntentKey::ResetStream(id) => set.supply_reset_stream(publish, id, packet),
        StreamIntentKey::StopSending(id) => set.supply_stop_sending(publish, id, packet),
        StreamIntentKey::MaxData => set.supply_max_data(publish, packet),
        StreamIntentKey::MaxStreamData(id) => set.supply_max_stream_data(publish, id, packet),
        StreamIntentKey::MaxStreams(directionality) => {
            set.supply_max_streams(publish, directionality, packet)
        }
        StreamIntentKey::DataBlocked => set.supply_data_blocked(publish, packet),
        StreamIntentKey::StreamDataBlocked(id) => {
            set.supply_stream_data_blocked(publish, id, packet)
        }
        StreamIntentKey::StreamsBlocked(directionality) => {
            set.supply_streams_blocked(publish, directionality, packet)
        }
    }
}

/// What the peer reads of the 1-RTT packet the item `key` of `set` is
/// written into, with `room` bytes for frames, the last packet of its
/// datagram if `last`.
pub(in crate::v1::streams) fn written<X, Rs>(
    set: &mut X,
    key: StreamIntentKey,
    room: usize,
    last: bool,
) -> Vec<Read>
where
    X: StreamSet<(), TestTypes, Rs, SendParameters = Urgency>,
    Rs: StreamResets,
{
    written_through(set, &mut publisher(), key, room, last)
}

/// What the peer reads of the packet the item `key` of `set` is written
/// into, as [`written`] has it, lent the publisher `publish`.
pub(in crate::v1::streams) fn written_through<X, Rs>(
    set: &mut X,
    publish: &mut TestPublisher,
    key: StreamIntentKey,
    room: usize,
    last: bool,
) -> Vec<Read>
where
    X: StreamSet<(), TestTypes, Rs, SendParameters = Urgency>,
    Rs: StreamResets,
{
    use core::marker::PhantomData;

    use bytes::BytesMut;
    use sakuya_recovery_v1::send_journals::{DequeSendJournals, SendJournals as _};
    use sakuya_wire_v1::frame::{FrameRun, set::Frames};

    use crate::v1::{
        aead_usage::AeadUsage,
        datagram_batch::tests::{Accounts, Batch, one_rtt_keys},
        feedback::FeedbackSummary,
        packet_writer::FILL_TOKEN,
        receive::open_one_rtt,
    };

    // a 1-RTT packet takes 26 bytes beyond its frames here
    let max_len = 26 + room;
    let (sender, receiver) = one_rtt_keys();
    let mut journals = DequeSendJournals::<u64, Sum1<FeedbackSummary<u64>>, ()>::new();
    let mut usage = AeadUsage::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, max_len, max_len, false);
        let packet = datagram
            .start_one_rtt_packet(
                journals.start_attempt(()),
                sender.send().unwrap(),
                &mut usage,
                None,
            )
            .unwrap();
        let open = packet.open::<InFlightClass>();
        assert_eq!(open.remaining(), room);
        if last {
            let _ = supply_key(set, publish, key, open.make_last(&FILL_TOKEN));
        } else {
            let _ = supply_key(set, publish, key, open);
        }
    }
    let summaries: Vec<_> = journals
        .take_link_path(&())
        .flat_map(|record| record.summaries)
        .filter_map(|summary| match summary {
            Sum1::V0(summary) => get::<StreamSummary, _, _>(&summary).copied(),
            Sum1::Next(never) => match never {},
        })
        .collect();
    let Some(datagram) = batch.datagrams().next() else {
        return Vec::new();
    };
    let mut packet = BytesMut::from(datagram);
    let (opened, _) = open_one_rtt(
        receiver.receive().unwrap(),
        &crate::share::SoleLogicalPath,
        None,
        &mut packet,
        9,
        None,
    )
    .unwrap();
    let payload = &packet[opened.payload.clone()];
    let mut frames = Frames::new(payload, PhantomData::<TestFrameSet>).peekable();
    let mut summaries = summaries.iter();
    let mut read = Vec::new();
    while let Some(run) = frames.next() {
        let run = run.unwrap();
        let run = run.extract();
        read.push(match run {
            FrameRun::Padding(_) => continue,
            FrameRun::Stream(frame) => {
                assert_eq!(frame.length().is_left(), last && frames.peek().is_none());
                assert_eq!(
                    summaries.next(),
                    Some(&StreamSummary {
                        stream_id: frame.stream_id().get(),
                        offset: frame.data_offset(),
                        len: frame.data().len(),
                        fin: frame.fin(),
                    })
                );
                Read::Stream {
                    stream: frame.stream_id().get(),
                    offset: frame.data_offset(),
                    len: frame.data().len(),
                    fin: frame.fin(),
                }
            }
            FrameRun::ResetStream(frame) => Read::ResetStream {
                stream: frame.stream_id().get(),
                final_size: frame.final_size().get(),
            },
            FrameRun::DataBlocked(frame) => Read::DataBlocked {
                limit: frame.maximum_data().get(),
            },
            FrameRun::StreamDataBlocked(frame) => Read::StreamDataBlocked {
                stream: frame.stream_id().get(),
                limit: frame.maximum_stream_data().get(),
            },
            FrameRun::MaxStreamData(frame) => Read::MaxStreamData {
                stream: frame.stream_id().get(),
                limit: frame.maximum_stream_data().get(),
            },
            FrameRun::MaxStreams(frame) => Read::MaxStreams {
                directionality: frame.directionality(),
                limit: frame.maximum_streams().get(),
            },
            FrameRun::MaxData(frame) => Read::MaxData {
                limit: frame.maximum_data().get(),
            },
            _ => Read::Other,
        });
    }
    assert!(summaries.next().is_none());
    read
}

/// Writes and decodes exactly one STREAM frame, returning its feedback summary.
pub(in crate::v1::streams) fn sent_stream<X, Rs>(
    set: &mut X,
    publish: &mut TestPublisher,
    stream: StreamId,
    room: usize,
    last: bool,
) -> StreamSummary
where
    X: StreamSet<(), TestTypes, Rs, SendParameters = Urgency>,
    Rs: StreamResets,
{
    let read = written_through(set, publish, StreamIntentKey::Stream(stream), room, last);
    let [
        Read::Stream {
            stream: actual,
            offset,
            len,
            fin,
        },
    ] = read[..]
    else {
        panic!("one STREAM frame written: {read:?}");
    };
    assert_eq!(actual, stream);
    StreamSummary {
        stream_id: stream,
        offset,
        len,
        fin,
    }
}

/// The frame set the tests read what the set wrote with: version 1's.
type TestFrameSet = sakuya_wire::parts::List![sakuya_wire_v1::Part];

fn options() -> SendOptions<Urgency, AnyActiveLinkPath> {
    SendOptions::new(Urgency::default(), AnyActiveLinkPath)
}

/// A client set whose peer opened its bidirectional stream 1; the events
/// of that are forgotten.
fn set_with_peer_stream() -> TestSet {
    let mut set = client_set();
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 1, false),
        )
        .expect("stream 1");
    events();
    set
}

/// Write `len` bytes into the sending part of `stream`, as the
/// application's writer does, and bring its intents up to date.
fn write(set: &TestSet, stream: u32, len: usize) {
    let part = sender(set, stream).expect("built");
    let mut end = part.lock();
    end.sender
        .write(&mut Bytes::from(vec![9; len]), &options())
        .expect("within the limits");
    end.sync_intents_after(&mut TestPublish, DataIntentSync::Refresh);
}

#[test]
fn one_supply_fills_the_packet_from_matching_segments() {
    let key = StreamIntentKey::Stream(id(1));
    let frame = |offset, len, fin| Read::Stream {
        stream: id(1),
        offset: v(offset),
        len,
        fin,
    };
    for (last, tail) in [(true, 3), (false, 2)] {
        let mut set = set_with_peer_stream();
        write(&set, 1, 3);
        write(&set, 1, 5);
        let part = sender(&set, 1).unwrap();
        {
            let mut end = part.lock();
            end.sender.close().unwrap();
            end.sync_intents_after(&mut TestPublish, DataIntentSync::Refresh);
        }
        // The first frame is delimited. Only the last position can spend
        // its Length byte on another byte of the second frame's data.
        assert_eq!(
            written(&mut set, key, 12, last),
            [frame(0, 3, false), frame(3, tail, false)]
        );
        assert_eq!(
            written(&mut set, key, 12, last),
            [frame(3 + tail as u32, 5 - tail, true)]
        );
        // Only the first frame is lost. Its acknowledged neighbor stays
        // out of the retransmission.
        let summary = |offset, len| {
            StreamSetFrameSummary::Stream(StreamSummary {
                stream_id: id(1),
                offset: v(offset),
                len,
                fin: false,
            })
        };
        lent(&mut set).on_frame_delivered(&mut publisher(), summary(3, tail));
        lent(&mut set).on_frame_lost(&mut publisher(), summary(0, 3));
        assert_eq!(written(&mut set, key, 12, last), [frame(0, 3, false)]);
    }
}

#[test]
fn the_next_stream_frame_has_room_for_its_offset_and_one_byte() {
    let key = StreamIntentKey::Stream(id(1));
    // At 64 both the first frame's Length and the next frame's Offset
    // occupy two bytes. The delimited first frame needs 68 bytes; the
    // next needs at least five even in the last position.
    for room in [72, 73] {
        let mut set = set_with_peer_stream();
        lent(&mut set)
            .on_max_stream_data(&mut publisher(), max_stream_data(1, 100))
            .unwrap();
        write(&set, 1, 64);
        write(&set, 1, 5);
        let mut expected = vec![Read::Stream {
            stream: id(1),
            offset: v(0),
            len: 64,
            fin: false,
        }];
        if room == 73 {
            expected.push(Read::Stream {
                stream: id(1),
                offset: v(64),
                len: 1,
                fin: false,
            });
        }
        assert_eq!(written(&mut set, key, room, true), expected);
    }
}

#[test]
fn a_supply_stops_at_a_different_urgency_even_with_room_left() {
    let mut set = set_with_peer_stream();
    let key = StreamIntentKey::Stream(id(1));
    write(&set, 1, 2);
    let part = sender(&set, 1).unwrap();
    let low = SendOptions::new(Urgency::new(7).unwrap(), AnyActiveLinkPath);
    {
        let mut end = part.lock();
        end.sender
            .write(&mut Bytes::from_static(b"later"), &low)
            .unwrap();
        end.sync_intents_after(&mut TestPublish, DataIntentSync::Refresh);
    }
    assert_eq!(
        written(&mut set, key, 32, true),
        [Read::Stream {
            stream: id(1),
            offset: v(0),
            len: 2,
            fin: false,
        }]
    );
    // A cursor still carrying the old urgency cannot take the new head.
    assert!(written(&mut set, key, 32, true).is_empty());
    let end = part.lock();
    let next = end.sender.next_segment(&AnyActiveLinkPath).unwrap();
    assert_eq!(
        (next.offset, next.len, next.marker.parameters()),
        (v(2), 5, low.parameters())
    );
}

/// A set with the peer's stream 1 and flow control allowing far more than a
/// datagram.
fn set_with_wide_flow_control() -> TestSet {
    let mut set = set_with_peer_stream();
    lent(&mut set)
        .on_max_data(
            &mut publisher(),
            sakuya_wire_v1::frame::max_data::MaxDataFrame::new(VarIntField::shortest(v(100_000))),
        )
        .expect("raised");
    lent(&mut set)
        .on_max_stream_data(&mut publisher(), max_stream_data(1, 100_000))
        .expect("raised");
    events();
    set
}

fn published_stream(ready_len: usize) -> Event {
    Event::Published(StreamIntent::Stream {
        stream_id: id(1),
        parameters: Urgency::default(),
        ready_len,
        min: MinimumLengths {
            with_length: 4,
            as_last: 3,
        },
    })
}

/// Write `len` bytes with `options` into the sending part of `stream`, and
/// bring its intents up to date.
fn write_with(
    set: &TestSet,
    stream: u32,
    len: usize,
    options: &SendOptions<Urgency, AnyActiveLinkPath>,
) {
    let part = sender(set, stream).expect("built");
    let mut end = part.lock();
    end.sender
        .write(&mut Bytes::from(vec![9; len]), options)
        .expect("within the limits");
    end.sync_intents_after(&mut TestPublish, DataIntentSync::Refresh);
}

/// The intent tells how much of the data one supply could write: all of
/// one write, small or large.
#[test]
fn a_stream_intent_tells_how_much_one_supply_could_write() {
    for len in [1, 1199, 1200, 5000] {
        let set = set_with_wide_flow_control();
        write(&set, 1, len);
        assert_eq!(events(), [published_stream(len)], "{len} bytes");
    }
}

/// Small writes add up in the intent's count, which follows each of them
/// through its ticket: the intent is neither withdrawn nor published again.
#[test]
fn small_writes_add_up_without_a_new_ticket() {
    let set = set_with_wide_flow_control();
    let key = StreamIntentKey::Stream(id(1));
    write(&set, 1, 500);
    assert_eq!(events(), [published_stream(500)]);
    write(&set, 1, 500);
    assert_eq!(events(), [Event::ReadyLenSet(key, 1000)]);
    write(&set, 1, 500);
    assert_eq!(events(), [Event::ReadyLenSet(key, 1500)]);
}

/// Data with other parameters is not counted with the next data, even when
/// more data with the same parameters follows it in the stream; it sends
/// after, and only the same parameters add up.
#[test]
fn only_data_with_the_same_parameters_adds_up() {
    let set = set_with_wide_flow_control();
    let key = StreamIntentKey::Stream(id(1));
    let later = SendOptions::new(Urgency::new(7).unwrap(), AnyActiveLinkPath);
    write(&set, 1, 500);
    assert_eq!(events(), [published_stream(500)]);
    write_with(&set, 1, 700, &later);
    assert_eq!(events(), [], "a later urgency does not count");
    write(&set, 1, 300);
    assert_eq!(events(), [Event::ReadyLenSet(key, 800)]);
}

/// A supply changes the count through the ticket as it leaves less data,
/// down to the FIN alone, which counts 0; the intent is only withdrawn once
/// nothing is due.
#[test]
fn a_supply_lowers_the_count_without_a_new_ticket() {
    let mut set = set_with_wide_flow_control();
    let key = StreamIntentKey::Stream(id(1));
    write(&set, 1, 1300);
    assert_eq!(events(), [published_stream(1300)]);
    // 100 bytes are left, at an offset that takes two bytes
    assert_eq!(written(&mut set, key, 1204, false).len(), 1);
    assert_eq!(
        events(),
        [
            Event::Resized(
                key,
                MinimumLengths {
                    with_length: 6,
                    as_last: 5,
                }
            ),
            Event::ReadyLenSet(key, 100),
        ]
    );
    // all of it goes, then the FIN is due alone
    let _ = written(&mut set, key, 1000, true);
    assert_eq!(events(), [Event::Withdrawn(key)]);
    let part = sender(&set, 1).unwrap();
    {
        let mut end = part.lock();
        end.sender.close().unwrap();
        end.sync_intents_after(&mut TestPublish, DataIntentSync::Refresh);
    }
    let fin = events();
    assert!(
        matches!(
            fin.as_slice(),
            [Event::Published(StreamIntent::Stream { ready_len: 0, .. })]
        ),
        "{fin:?}"
    );
}

/// Data lost and waiting to be sent again counts with the data written
/// after it with the same parameters, although the two are not contiguous.
#[test]
fn data_sent_again_adds_up_with_the_data_after_it() {
    let mut set = set_with_wide_flow_control();
    let key = StreamIntentKey::Stream(id(1));
    write(&set, 1, 1000);
    events();
    // 600 bytes at offset 0 go; 400 wait at offset 600
    assert_eq!(
        written(&mut set, key, 602, true),
        [Read::Stream {
            stream: id(1),
            offset: v(0),
            len: 600,
            fin: false,
        }]
    );
    assert!(events().contains(&Event::ReadyLenSet(key, 400)));
    write(&set, 1, 500);
    assert_eq!(events(), [Event::ReadyLenSet(key, 900)]);
    lent(&mut set).on_frame_lost(
        &mut publisher(),
        StreamSetFrameSummary::Stream(StreamSummary {
            stream_id: id(1),
            offset: v(0),
            len: 600,
            fin: false,
        }),
    );
    let lost = events();
    assert!(
        lost.contains(&Event::ReadyLenSet(key, 1500)),
        "the lost 600 bytes and the 900 after them: {lost:?}"
    );
    assert!(
        !lost
            .iter()
            .any(|event| matches!(event, Event::Published(_) | Event::Withdrawn(_))),
        "{lost:?}"
    );
}

/// The count stops after 64 pieces: past them it counts less than waits.
#[test]
fn the_count_stops_after_64_pieces() {
    let set = set_with_wide_flow_control();
    let key = StreamIntentKey::Stream(id(1));
    write(&set, 1, 10);
    assert_eq!(events(), [published_stream(10)]);
    for _ in 1..70 {
        write(&set, 1, 10);
    }
    let counts: Vec<_> = events()
        .into_iter()
        .map(|event| match event {
            Event::ReadyLenSet(k, len) if k == key => len,
            other => panic!("only the count changes: {other:?}"),
        })
        .collect();
    assert_eq!(counts.last(), Some(&640));
    assert_eq!(counts.len(), 63, "the writes past 64 pieces change nothing");
}

/// The scenario of connection-driver «消耗»: data written is published; a
/// supply that writes part of it resizes the intent to what is left, one
/// that writes the rest withdraws it; lost data is published again, and
/// withdrawn once a late acknowledgment of it arrives.
#[test]
fn a_stream_intent_follows_the_data_waiting() {
    let mut set = set_with_peer_stream();
    write(&set, 1, 30);
    assert_eq!(
        events(),
        [Event::Published(StreamIntent::Stream {
            stream_id: id(1),
            parameters: Urgency::default(),
            ready_len: 30,
            min: MinimumLengths {
                with_length: 4,
                as_last: 3,
            },
        })]
    );

    // with a Length field, 12 bytes take 9 of the data
    let key = StreamIntentKey::Stream(id(1));
    assert_eq!(
        written(&mut set, key, 12, false),
        [Read::Stream {
            stream: id(1),
            offset: v(0),
            len: 9,
            fin: false,
        }]
    );
    // the next byte is at offset 9: one byte more for the Offset field,
    // and 21 bytes are left
    assert_eq!(
        events(),
        [
            Event::Resized(
                key,
                MinimumLengths {
                    with_length: 5,
                    as_last: 4,
                }
            ),
            Event::ReadyLenSet(key, 21),
        ]
    );

    // the rest, as the last frame of its packet
    assert_eq!(
        written(&mut set, key, 100, true),
        [Read::Stream {
            stream: id(1),
            offset: v(9),
            len: 21,
            fin: false,
        }]
    );
    assert_eq!(events(), [Event::Withdrawn(key)]);

    let first = StreamSummary {
        stream_id: id(1),
        offset: v(0),
        len: 9,
        fin: false,
    };
    lent(&mut set).on_frame_lost(&mut publisher(), StreamSetFrameSummary::Stream(first));
    assert_eq!(
        events(),
        [Event::Published(StreamIntent::Stream {
            stream_id: id(1),
            parameters: Urgency::default(),
            ready_len: 9,
            min: MinimumLengths {
                with_length: 4,
                as_last: 3,
            },
        })]
    );
    lent(&mut set).on_frame_delivered(&mut publisher(), StreamSetFrameSummary::Stream(first));
    assert_eq!(events(), [Event::Withdrawn(key)]);
}

#[test]
fn acknowledging_a_prefix_preserves_the_locked_intent_and_releases_budget_once() {
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Wakes(AtomicUsize);

    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let mut set = client_set_with_config(
        1000,
        LockedStreamSetConfig {
            send_buffer_limit: SendBufferLimit::Fixed(
                NonZeroUsize::new(30 + 2 * SharedSendBufferBudget::PIECE_OVERHEAD).unwrap(),
            ),
            ..Default::default()
        },
    );
    let mut publish = publisher();
    let stream = lent(&mut set)
        .open_held(&mut publish, Directionality::Bidirectional, None)
        .unwrap();
    let other = lent(&mut set)
        .open_held(&mut publish, Directionality::Bidirectional, None)
        .unwrap();
    write(&set, 0, 30);
    events();

    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut input = Bytes::from_static(b"twenty bytes to send");
    let mut write_other = |set: &mut TestSet, publish: &mut TestPublisher| {
        lent(set)
            .poll_write(
                publish,
                other,
                &mut Context::from_waker(&waker),
                &mut None,
                &mut input,
                &SendOptions::default(),
            )
            .map(|result| match result {
                Ok(report) => report.new_bytes.get(),
                Err(_) => panic!("the write fails"),
            })
    };
    assert!(write_other(&mut set, &mut publish).is_pending());
    assert!(events().is_empty());

    let prefix = sent_stream(&mut set, &mut publish, stream, 12, false);
    assert_eq!(
        prefix,
        StreamSummary {
            stream_id: stream,
            offset: v(0),
            len: 9,
            fin: false
        }
    );
    let key = StreamIntentKey::Stream(stream);
    assert!(events().contains(&Event::ReadyLenSet(key, 21)));
    let part = sender(&set, 0).unwrap();
    let intent = part.lock().data.as_ref().unwrap().intent;
    assert!(matches!(intent, StreamIntent::Stream { ready_len: 21, .. }));

    DATA_DUE_CALLS.set(0);
    for _ in 0..2 {
        lent(&mut set).on_frame_delivered(&mut publish, StreamSetFrameSummary::Stream(prefix));
        assert_eq!(DATA_DUE_CALLS.get(), 0);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(events().is_empty());
        assert_eq!(part.lock().data.as_ref().unwrap().intent, intent);
    }
    assert_eq!(write_other(&mut set, &mut publish), Poll::Ready(9));
    assert!(write_other(&mut set, &mut publish).is_pending());

    assert_eq!(
        sent_stream(&mut set, &mut publish, stream, 100, true),
        StreamSummary {
            stream_id: stream,
            offset: v(9),
            len: 21,
            fin: false
        },
    );
}

#[test]
fn a_late_ack_removes_only_one_locked_retransmission() {
    let mut set = set_with_peer_stream();
    let mut publish = publisher();
    let stream = id(1);
    let key = StreamIntentKey::Stream(stream);
    write(&set, 1, 30);
    events();

    let first = sent_stream(&mut set, &mut publish, stream, 12, false);
    let second = sent_stream(&mut set, &mut publish, stream, 13, false);
    assert_eq!(
        (first.offset, first.len, second.offset, second.len),
        (v(0), 9, v(9), 9)
    );
    events();

    for lost in [first, second] {
        lent(&mut set).on_frame_lost(&mut publish, StreamSetFrameSummary::Stream(lost));
    }
    assert!(events().contains(&Event::ReadyLenSet(key, 30)));
    DATA_DUE_CALLS.set(0);
    lent(&mut set).on_frame_delivered(&mut publish, StreamSetFrameSummary::Stream(first));
    assert_eq!(DATA_DUE_CALLS.get(), 1);
    assert_eq!(
        events(),
        [
            Event::Resized(key, shortest_stream_frame(stream, second.offset, true)),
            Event::ReadyLenSet(key, 21),
        ]
    );

    assert_eq!(
        sent_stream(&mut set, &mut publish, stream, 13, false),
        second
    );
    assert_eq!(
        sent_stream(&mut set, &mut publish, stream, 100, true),
        StreamSummary {
            stream_id: stream,
            offset: v(18),
            len: 12,
            fin: false
        },
    );
}

/// A closed stream sends its FIN alone once its data went; the
/// acknowledgment of the FIN and all data makes the sending part done.
#[test]
fn the_fin_goes_alone_and_its_acknowledgment_ends_the_sending_part() {
    let mut set = set_with_peer_stream();
    write(&set, 1, 5);
    let key = StreamIntentKey::Stream(id(1));
    assert_eq!(
        written(&mut set, key, 100, false),
        [Read::Stream {
            stream: id(1),
            offset: v(0),
            len: 5,
            fin: false,
        }]
    );
    let part = sender(&set, 1).expect("built");
    {
        let mut end = part.lock();
        end.sender.close().expect("open");
        end.sync_intents_after(&mut TestPublish, DataIntentSync::Refresh);
    }
    events();
    assert_eq!(
        written(&mut set, key, 100, false),
        [Read::Stream {
            stream: id(1),
            offset: v(5),
            len: 0,
            fin: true,
        }]
    );
    assert_eq!(events(), [Event::Withdrawn(key)]);
    let fin = StreamSummary {
        stream_id: id(1),
        offset: v(5),
        len: 0,
        fin: true,
    };
    // the FIN lost is sent again
    lent(&mut set).on_frame_lost(&mut publisher(), StreamSetFrameSummary::Stream(fin));
    assert!(matches!(
        events().as_slice(),
        [Event::Published(StreamIntent::Stream { .. })]
    ));
    lent(&mut set).on_frame_delivered(&mut publisher(), StreamSetFrameSummary::Stream(fin));
    assert_eq!(part.lock().sender.terminal_state(), None);
    lent(&mut set).on_frame_delivered(
        &mut publisher(),
        StreamSetFrameSummary::Stream(StreamSummary {
            stream_id: id(1),
            offset: v(0),
            len: 5,
            fin: false,
        }),
    );
    assert_eq!(
        part.lock().sender.terminal_state(),
        Some(SendTerminalState::DataRecvd)
    );
    assert_eq!(events(), [Event::Withdrawn(key)]);
}

/// A reset withdraws the data and publishes its RESET_STREAM, at the
/// least final size, as nothing was sent; the frame is sent again when lost
/// and ends the sending part once acknowledged.
#[test]
fn a_reset_is_sent_until_acknowledged() {
    let mut set = set_with_peer_stream();
    write(&set, 1, 5);
    events();
    let part = sender(&set, 1).expect("built");
    {
        let mut end = part.lock();
        end.sender
            .reset(ApplicationErrorCode::new(v(6)))
            .expect("not done");
        end.sync_intents_after(&mut TestPublish, DataIntentSync::Refresh);
    }
    let key = StreamIntentKey::ResetStream(id(1));
    assert_eq!(
        events(),
        [
            Event::Published(StreamIntent::ResetStream {
                stream_id: id(1),
                len: 4,
            }),
            Event::Withdrawn(StreamIntentKey::Stream(id(1))),
        ]
    );
    assert_eq!(
        written(&mut set, key, 100, false),
        [Read::ResetStream {
            stream: id(1),
            final_size: v(0),
        }]
    );
    assert_eq!(events(), [Event::Released(key)]);
    let summary = ResetStreamSummary {
        stream_id: id(1),
        final_size: v(0),
        reliable_size: v(0),
        acknowledged_state: SendTerminalState::ResetRecvd,
    };
    lent(&mut set).on_frame_lost(
        &mut publisher(),
        StreamSetFrameSummary::ResetStream(summary),
    );
    assert_eq!(
        events(),
        [Event::Published(StreamIntent::ResetStream {
            stream_id: id(1),
            len: 4,
        })]
    );
    lent(&mut set).on_frame_delivered(
        &mut publisher(),
        StreamSetFrameSummary::ResetStream(summary),
    );
    assert_eq!(
        part.lock().sender.terminal_state(),
        Some(SendTerminalState::ResetRecvd)
    );
    assert_eq!(events(), [Event::Withdrawn(key)]);
    // lost after it was acknowledged: nothing more
    lent(&mut set).on_frame_lost(
        &mut publisher(),
        StreamSetFrameSummary::ResetStream(summary),
    );
    assert_eq!(events(), []);
}

/// A client set whose peer's bidirectional streams get a window of 40.
fn narrow_window_set() -> TestSet {
    let mut granted_to_peer = FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(1000)),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(3)),
        ..FlowControlParameters::default()
    };
    granted_to_peer.initial_max_stream_data_bidi_remote =
        InitialMaxStreamDataBidiRemote::new(v(40));
    new_set(
        StreamSetFacts {
            role: Role::Client,
            granted_to_peer,
            granted_by_peer: FlowControlParameters::default(),
            peer_reset_support: (),
        },
        LockedStreamSetConfig::default(),
        NoEvents,
    )
}

/// Read `len` bytes of `stream`, as the application's reader does, and
/// bring its intents up to date.
fn read(set: &TestSet, stream: u32, len: usize) {
    let part = receiver(set, stream).expect("built");
    let mut end = part.lock();
    end.receiver
        .read_chunk(core::num::NonZeroUsize::new(len).unwrap())
        .expect("data to read");
    end.sync_intents(id(stream), &mut TestPublish);
}

/// The window of 40 slides by what is read: at 20 bytes read the limit 60
/// is advertised, a frame of 3 bytes; at 24 the limit 64 takes one byte
/// more, and the intent is resized. Written, the limit is open; lost, the
/// limit in effect is sent again.
#[test]
fn a_wider_max_stream_data_resizes_its_intent() {
    let mut set = narrow_window_set();
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 24, false),
        )
        .expect("within the window");
    events();
    read(&set, 1, 20);
    let key = StreamIntentKey::MaxStreamData(id(1));
    assert_eq!(
        events(),
        [Event::Published(StreamIntent::MaxStreamData {
            stream_id: id(1),
            len: 3,
        })]
    );
    read(&set, 1, 4);
    assert_eq!(
        events(),
        [Event::Resized(
            key,
            MinimumLengths {
                with_length: 4,
                as_last: 4,
            }
        )]
    );
    assert_eq!(
        written(&mut set, key, 100, false),
        [Read::MaxStreamData {
            stream: id(1),
            limit: v(64),
        }]
    );
    assert_eq!(events(), [Event::Released(key)]);
    let part = receiver(&set, 1).expect("built");
    assert_eq!(part.lock().receiver.opened_limit(), v(64));

    lent(&mut set).on_frame_lost(
        &mut publisher(),
        StreamSetFrameSummary::MaxStreamData(MaxStreamDataSummary {
            stream_id: id(1),
            maximum_stream_data: v(64),
        }),
    );
    assert_eq!(
        events(),
        [Event::Published(StreamIntent::MaxStreamData {
            stream_id: id(1),
            len: 4,
        })]
    );
}

/// Once the layer ended, nothing is written: the frame sources find the
/// streams ended with it.
#[test]
fn nothing_is_written_once_the_layer_ended() {
    let mut set = set_with_peer_stream();
    write(&set, 1, 5);
    events();
    lent(&mut set).layer_ended(
        &mut publisher(),
        LayerEnd::ConnectionClosed(CloseReason::IdleTimeout),
    );
    assert_eq!(
        written(&mut set, StreamIntentKey::Stream(id(1)), 100, false),
        []
    );
}

// ---- reclaiming a stream ----

impl<Lc, K, Rs: StreamResets, P> SendingEnd<Lc, K, Rs, P>
where
    K: IntentTicketResize + IntentTicketWithdraw,
    P: Clone + PartialEq + Default + SendUrgency,
{
    /// Send the data waiting and the FIN, if due, as `write_stream` writes
    /// them into packets, but without packets; the summaries of what was
    /// sent, for a test to acknowledge.
    pub(in crate::v1::streams::locked) fn send_all(&mut self) -> Vec<StreamSummary> {
        let stream_id = self.sender.stream_id();
        let mut sent = Vec::new();
        while let Some(selected) = self.sender.select(&AnyActiveLinkPath, usize::MAX) {
            let len = selected.bytes.len();
            let end = VarInt::try_from(selected.offset.get() + len as u64).expect("a short stream");
            let fin = self.fin_due() == Some(end);
            self.sender
                .expose_usage_through(end)
                .expect("selected data is exposed");
            if fin {
                self.fin_exposed();
            }
            sent.push(StreamSummary {
                stream_id,
                offset: selected.offset,
                len,
                fin,
            });
        }
        if let Some(final_size) = self.fin_due() {
            self.fin_exposed();
            sent.push(StreamSummary {
                stream_id,
                offset: final_size,
                len: 0,
                fin: true,
            });
        }
        sent
    }
}

/// Change the receiving part of `stream` as the application's reader does:
/// under the part's lock, bring its intents up to date and mark whether it
/// is done; with the lock let go, reclaim the stream if it is done.
fn as_reader(
    set: &TestSet,
    stream: u32,
    change: impl FnOnce(&mut ReceivingEnd<(), TestTicket, Rfc9000StreamResets, Urgency>),
) {
    let part = receiver(set, stream).expect("built");
    {
        let mut end = part.lock();
        change(&mut end);
        end.sync_intents(id(stream), &mut TestPublish);
        part.note_done(&end);
    }
    if part.is_done() {
        set.shared
            .reclaim_if_done(id(stream), false, &mut TestPublish);
    }
}

/// Change the sending part of `stream` as the application's writer does, as
/// [`as_reader`] the receiving part.
fn as_writer(
    set: &TestSet,
    stream: u32,
    change: impl FnOnce(&mut SendingEnd<(), TestTicket, Rfc9000StreamResets, Urgency>),
) {
    let part = sender(set, stream).expect("built");
    {
        let mut end = part.lock();
        change(&mut end);
        end.sync_intents_after(&mut TestPublish, DataIntentSync::Refresh);
        part.note_done(&end);
    }
    if part.is_done() {
        set.shared
            .reclaim_if_done(id(stream), false, &mut TestPublish);
    }
}

/// Read `stream` to its end, as the application's reader does.
fn read_to_end(set: &TestSet, stream: u32) {
    as_reader(set, stream, |end| {
        loop {
            match end.receiver.read_chunk(core::num::NonZeroUsize::MAX) {
                Ok(sakuya_stream_v1::receive::read::ReadOutcome::Data(_)) => {}
                Ok(sakuya_stream_v1::receive::read::ReadOutcome::End) => break,
                other => panic!("the stream is read to its end: {other:?}"),
            }
        }
    });
}

/// Accept the peer's stream `stream`, the next of its type.
fn accept(set: &TestSet, stream: u32) {
    let directionality = id(stream).directionality();
    let accepted = lock(&set.shared.set).ledger.accept_peer(directionality);
    assert_eq!(accepted, Some(id(stream)));
}

/// Write `len` bytes into `stream` and close it, as the application's
/// writer does, and send them and the FIN; the summaries of what was sent.
fn answer(set: &TestSet, stream: u32, len: usize) -> Vec<StreamSummary> {
    as_writer(set, stream, |end| {
        end.sender
            .write(&mut Bytes::from(vec![9; len]), &options())
            .expect("within the limits");
        end.sender.close().expect("open");
    });
    let part = sender(set, stream).expect("built");
    let mut end = part.lock();
    let sent = end.send_all();
    end.sync_intents_after(&mut TestPublish, DataIntentSync::Refresh);
    sent
}

/// Acknowledge what `sent` summarizes, as the driver does.
fn acknowledge(set: &mut TestSet, sent: Vec<StreamSummary>) {
    for summary in sent {
        lent(set).on_frame_delivered(&mut publisher(), StreamSetFrameSummary::Stream(summary));
    }
}

thread_local! {
    pub(in crate::v1::streams) static BEFORE_DROP_CHANGE: core::cell::Cell<Option<Box<dyn FnOnce()>>> = const { core::cell::Cell::new(None) };
}

/// Observe the queue after reclaim without keeping the sender alive.
pub(in crate::v1::streams) fn sender_backlog<Lc, K, H, Rs: StreamResets, P, E>(
    set: &LockedStreamSet<Lc, K, H, Rs, P, E>,
    stream: u32,
) -> impl Fn() -> Option<usize> + use<Lc, K, H, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
{
    let weak = Arc::downgrade(&lock(&set.shared.set).senders[&id(stream)]);
    move || {
        weak.upgrade()
            .map(|part| part.lock().events_due().position())
    }
}

pub(in crate::v1::streams) fn receiver_retained<Lc, K, H, Rs: StreamResets, P, E>(
    set: &LockedStreamSet<Lc, K, H, Rs, P, E>,
    stream: u32,
) -> impl Fn() -> bool + use<Lc, K, H, Rs, P, E> {
    let weak = Arc::downgrade(&lock(&set.shared.set).receivers[&id(stream)]);
    move || weak.upgrade().is_some()
}

pub(in crate::v1::streams) fn is_reclaimed<Lc, K, H, Rs: StreamResets, P, E>(
    set: &LockedStreamSet<Lc, K, H, Rs, P, E>,
    stream: u32,
) -> bool {
    let state = lock(&set.shared.set);
    let reclaimed = state.ledger.is_reclaimed(id(stream));
    let in_tables =
        state.receivers.contains_key(&id(stream)) || state.senders.contains_key(&id(stream));
    assert_eq!(
        reclaimed, !in_tables,
        "stream {stream} leaves the tables when it is reclaimed"
    );
    reclaimed
}

/// The intent of the MAX_STREAMS frame of `directionality` at `limit`.
fn max_streams_intent(directionality: Directionality, limit: u64) -> Event {
    Event::Published(StreamIntent::MaxStreams {
        directionality,
        len: max_streams_frame(directionality, count(limit)).encoded_len(),
    })
}

/// The peer's bidirectional stream 1 carries a request with its end and an
/// answer with its end: once the request is read and the answer
/// acknowledged, the stream is reclaimed, and the peer may open one stream
/// more than the three it was granted (RFC 9000 §4.6). Late frames of the
/// stream are ignored.
#[test]
fn a_peer_stream_is_reclaimed_once_its_request_is_read_and_its_answer_acknowledged() {
    let mut set = client_set();
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 4, true),
        )
        .expect("stream 1");
    accept(&set, 1);
    read_to_end(&set, 1);
    assert!(!is_reclaimed(&set, 1), "the answer is not acknowledged");
    let sent = answer(&set, 1, 5);
    events();
    acknowledge(&mut set, sent);
    assert!(is_reclaimed(&set, 1));
    let directionality = Directionality::Bidirectional;
    assert_eq!(events(), [max_streams_intent(directionality, 4)]);
    assert_eq!(
        written(
            &mut set,
            StreamIntentKey::MaxStreams(directionality),
            100,
            false
        ),
        [Read::MaxStreams {
            directionality,
            limit: count(4),
        }]
    );
    events();

    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 4, true),
        )
        .expect("ignored");
    lent(&mut set)
        .on_stop_sending(&mut publisher(), stop_sending(1))
        .expect("ignored");
    acknowledge(
        &mut set,
        vec![StreamSummary {
            stream_id: id(1),
            offset: v(0),
            len: 5,
            fin: true,
        }],
    );
    assert!(is_reclaimed(&set, 1));
    assert_eq!(events(), []);
    assert!(to_accept(&set, Directionality::Bidirectional).is_empty());
}

/// The other order: the answer is acknowledged first, and the reader's
/// read of the request's end reclaims the stream.
#[test]
fn reading_the_end_after_the_answer_is_acknowledged_reclaims_the_stream() {
    let mut set = client_set();
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 4, true),
        )
        .expect("stream 1");
    accept(&set, 1);
    let sent = answer(&set, 1, 5);
    acknowledge(&mut set, sent);
    assert_eq!(
        sender(&set, 1)
            .expect("built")
            .lock()
            .sender
            .terminal_state(),
        Some(SendTerminalState::DataRecvd)
    );
    assert!(
        !is_reclaimed(&set, 1),
        "the request was received but not read"
    );
    events();
    read_to_end(&set, 1);
    assert!(is_reclaimed(&set, 1));
    assert_eq!(
        events(),
        [max_streams_intent(Directionality::Bidirectional, 4)]
    );
}

/// A dropped reader leaves the stream in the tables while its final size
/// is unknown; the frame with the FIN reclaims it.
#[test]
fn a_dropped_reader_waits_for_the_final_size_to_reclaim_the_stream() {
    let mut set = client_set();
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 4, false),
        )
        .expect("stream 1");
    accept(&set, 1);
    let sent = answer(&set, 1, 0);
    acknowledge(&mut set, sent);
    as_reader(&set, 1, |end| end.receiver.reader_dropped());
    assert!(
        !is_reclaimed(&set, 1),
        "the peer may still send: the final size is unknown"
    );
    events();
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 4, true),
        )
        .expect("the end of stream 1");
    assert!(is_reclaimed(&set, 1));
    assert!(
        events().contains(&max_streams_intent(Directionality::Bidirectional, 4)),
        "the peer may open one more stream"
    );
}

/// The peer's stream 3 lacks its start and its reader is gone: the STOP_SENDING
/// frame written is the last thing the stream owes, and reclaims it.
#[test]
fn writing_the_stop_sending_of_an_ended_stream_with_a_gap_reclaims_it() {
    let mut set = client_set();
    let end = StreamFrame::new(
        field(3),
        Some(VarIntField::shortest(v(4))),
        &SEVENS[..4],
        true,
    )
    .expect("a short frame");
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            end.into_without_length().into(),
        )
        .expect("stream 3");
    accept(&set, 3);
    as_reader(&set, 3, |end| end.receiver.reader_dropped());
    assert!(!is_reclaimed(&set, 3), "the STOP_SENDING frame is due");
    events();
    let read = written_through(
        &mut set,
        &mut publisher(),
        StreamIntentKey::StopSending(id(3)),
        100,
        false,
    );
    assert_eq!(read, [Read::Other]);
    assert!(is_reclaimed(&set, 3));
    assert!(events().contains(&max_streams_intent(Directionality::Unidirectional, 4)));
}

/// A unidirectional stream of the peer has only its receiving part: read
/// to its end, it is reclaimed.
#[test]
fn a_peer_unidirectional_stream_read_to_its_end_is_reclaimed() {
    let mut set = client_set();
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(3, 4, true),
        )
        .expect("stream 3");
    accept(&set, 3);
    events();
    read_to_end(&set, 3);
    assert!(is_reclaimed(&set, 3));
    assert_eq!(
        events(),
        [max_streams_intent(Directionality::Unidirectional, 4)]
    );
    assert_eq!(
        lock(&set.shared.set)
            .ledger
            .max_streams(Directionality::Bidirectional),
        None
    );
}

/// The locked set with a reset kind that stands for an extension's.
mod extension_resets {
    use super::*;
    use crate::v1::streams::test_resets::{
        ExtensionTestResets, TestResetError, TestResetFrame, TestResetRequest,
    };
    use crate::v1::{
        application_handles::{layer_call::LayerLender, stream_layer::ApplicationStreams},
        streams::locked::tests::share_lender::ShareLender,
    };
    use kasen_handshake::role;

    type ExtensionSet = LockedStreamSet<(), TestTicket, TestPublish, ExtensionTestResets>;

    /// The set `set` as the driver lends it, as [`super::lent`] gives it,
    /// with the kind's frame too.
    fn lent(
        set: &mut ExtensionSet,
    ) -> &mut impl StreamSet<(), TestTypes, ExtensionTestResets, SendParameters = Urgency> {
        set
    }

    /// A client set as [`client_set`] is, whose peer allows the kind's
    /// resets if `peer_allows`.
    fn extension_client_set(peer_allows: bool) -> ExtensionSet {
        let flow = FlowControlParameters {
            initial_max_data: InitialMaxData::new(v(1000)),
            initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(100)),
            initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(100)),
            initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(100)),
            initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(3)),
            initial_max_streams_uni: InitialMaxStreamsUni::new(count(3)),
        };
        new_set(
            StreamSetFacts {
                role: Role::Client,
                granted_to_peer: flow,
                granted_by_peer: flow,
                peer_reset_support: peer_allows,
            },
            LockedStreamSetConfig::default(),
            NoEvents,
        )
    }

    /// The kind's frame on `stream`, with error code `code` and final size
    /// `final_size`.
    fn test_reset_frame(stream: u32, code: u32, final_size: u32) -> TestResetFrame {
        TestResetFrame(ResetStreamFrame::new(
            field(stream),
            VarIntField::shortest(ApplicationErrorCode::new(v(code))),
            VarIntField::shortest(v(final_size)),
        ))
    }

    /// A set made on parameters that do not allow the kind's resets, as a
    /// client's early layer on remembered ones, refuses a reset the kind's
    /// request asks for until the server's parameters of this handshake
    /// allow it; from then on its writers reset so.
    #[test]
    fn the_peers_parameters_of_this_handshake_allow_the_kinds_reset() {
        let mut set = extension_client_set(false);
        let lender = ShareLender(Arc::clone(&set.shared));
        let (mut writer, _reader) = lender
            .with(|set, publish| {
                <ExtensionSet as ApplicationStreams<_, (), role::Client>>::try_open_bi(
                    set, publish, &lender,
                )
            })
            .expect("the layer has not ended")
            .expect("the peer allows three");
        let mut reset = || {
            writer.share.reset_with(TestResetRequest {
                code: ApplicationErrorCode::new(v(3)),
            })
        };
        assert!(matches!(reset(), Err(TestResetError::NotSupportedByPeer)));
        let granted = set.shared.facts.granted_by_peer;
        lent(&mut set).peer_transport_parameters_known(&mut publisher(), granted, true);
        reset().expect("the peer allows it now");
        events();
    }

    /// The termination policy resets the stream as the frame that ends it is
    /// first sent. The acknowledgment of all the data and that frame settles
    /// the reset, as if it came later (RFC 9000 §13.3), with and without a
    /// gap in what was outstanding then.
    #[test]
    fn a_reset_as_the_fin_is_first_sent_is_settled_by_its_delivery() {
        for acknowledged_before in [false, true] {
            let mut set = extension_client_set(true);
            let lender = ShareLender(Arc::clone(&set.shared));
            let _streams = lender
                .with(|set, publish| {
                    <ExtensionSet as ApplicationStreams<_, (), role::Client>>::try_open_bi(
                        set, publish, &lender,
                    )
                })
                .expect("the layer has not ended")
                .expect("the peer allows three");
            let part = lock(&set.shared.set).senders[&id(0)].clone();
            let write = |len: usize, last: bool| {
                let mut end = part.lock();
                let mut input = Bytes::from(vec![9; len]);
                end.sender
                    .write(&mut input, &options())
                    .expect("within the limits");
                if last {
                    end.adapt_termination(|policy| {
                        policy.sent_after_close = Some(ApplicationErrorCode::new(v(3)));
                    })
                    .expect("the stream is open");
                    end.sender.close().expect("the stream is open");
                }
                end.sync_intents_after(&mut TestPublish, DataIntentSync::Refresh);
            };
            let send = |set: &mut _| sent_stream(lent(set), &mut publisher(), id(0), 100, true);
            let acknowledge = |set: &mut _, data| {
                let data = StreamSetFrameSummary::Stream(data);
                lent(set).on_frame_delivered(&mut publisher(), data);
            };

            write(10, false);
            let first = send(&mut set);
            write(10, false);
            let middle = send(&mut set);
            if acknowledged_before {
                acknowledge(&mut set, middle);
            }
            write(70, true);
            let last = send(&mut set);
            assert!(last.fin);
            assert!(part.lock().reset_due().is_some());

            acknowledge(&mut set, last);
            acknowledge(&mut set, first);
            if !acknowledged_before {
                assert!(!part.is_done(), "ten bytes are outstanding");
                acknowledge(&mut set, middle);
            }
            assert_eq!(
                part.lock().sender.terminal_state(),
                Some(SendTerminalState::DataRecvd)
            );
            events();
        }
    }

    /// The kind's reset frame names a stream as RESET_STREAM does: one of
    /// this side's not opened yet is a STREAM_STATE_ERROR.
    #[test]
    fn a_reset_frame_of_the_kind_on_a_stream_not_opened_is_a_stream_state_error() {
        let mut set = extension_client_set(true);
        let error = lent(&mut set)
            .on_reset_frame(&mut publisher(), test_reset_frame(0, 1, 10))
            .expect_err("stream 0 is not open");
        assert!(matches!(
            error,
            StreamSetFrameError::ReceivingPartFrame { .. }
        ));
        assert_eq!(
            error.transport_error_code(),
            TransportErrorCode::STREAM_STATE_ERROR
        );
    }
}

/// Data with other parameters is no part of the intent of what goes before
/// it: once that was sent, the intent is withdrawn, and one with the
/// parameters of what is next is published.
#[test]
fn the_next_data_with_other_parameters_gets_an_intent_of_its_own() {
    let mut set = set_with_wide_flow_control();
    let key = StreamIntentKey::Stream(id(1));
    let later = Urgency::new(7).unwrap();
    write(&set, 1, 500);
    write_with(&set, 1, 700, &SendOptions::new(later, AnyActiveLinkPath));
    assert_eq!(events(), [published_stream(500)]);
    assert_eq!(written(&mut set, key, 1000, true).len(), 1);
    let sent = events();
    assert!(
        matches!(
            sent.as_slice(),
            [
                Event::Withdrawn(withdrawn),
                Event::Published(StreamIntent::Stream {
                    parameters,
                    ready_len: 700,
                    ..
                }),
            ] if *withdrawn == key && *parameters == later
        ),
        "{sent:?}"
    );
}

pub(super) mod share_lender;
mod stream_waiters;
