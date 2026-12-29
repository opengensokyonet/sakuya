//! The stream receiver with [`RemoteResetAt`] facts: `RESET_STREAM_AT` and
//! `RESET_STREAM` in every order, the reliable prefix in reads, STOP requests
//! and the termination policy contract, and the violations of both frames.
use super::ResetStreamAtReceiver;
use crate::receive::StreamReceiver;
use bytes::{BufMut, Bytes};
use core::fmt::Debug;
use core::num::NonZeroUsize;
use sakuya_stream_receive_buffer_fragmented::FragmentedStreamReceiveBuffer;
use sakuya_stream_reset_stream_at::receive::{
    OnResetStreamError as ResetAtOnResetStreamError, RemoteResetAt, RemoteResetAtChange,
};
use sakuya_stream_v1::connection::{LayerEnd, LayerEndedError};
use sakuya_stream_v1::connection_receive_flow::{
    ConnectionReceiveFlowController, RecordUsageError,
};
use sakuya_stream_v1::receive::BoundaryMode;
use sakuya_stream_v1::receive::flow_control::{
    AdvertisementIntent, ReceiveFlowControlPolicy, ReceiveFlowEvent, ReceiveFlowView,
};
use sakuya_stream_v1::receive::read::{ReadError, ReadOutcome};
use sakuya_stream_v1::receive::stop::{StopError, StopNotNeededReason};
use sakuya_stream_v1::receive::termination::{
    BoundaryUpdate, FollowingTermination, ReceiveTerminationPolicy, TerminationDecision,
    TerminationEvent, TerminationView,
};
use sakuya_stream_v1::receive::violation::{
    FinalSizeBelowReceivedError, OnRemoteResetError, OnResetStreamError, StreamLimitExceededError,
};
use sakuya_stream_v1::receive_buffer::{StreamDataInput, StreamReceiveBuffer};
use sakuya_stream_v1::send::test_support::TestCloseCause;
use sakuya_stream_v1::stream_end::{FinalSizeChangeError, ResetCodeChangeError};
use sakuya_var_int::VarInt;
use sakuya_var_int::VarIntField;
use sakuya_wire_reset_stream_at::ResetStreamAtFrame;
use sakuya_wire_v1::application_error::ApplicationErrorCode;
use sakuya_wire_v1::frame::reset_stream::ResetStreamFrame;
use sakuya_wire_v1::transport_error::TransportErrorCode;

use sakuya_stream_v1::receive::test_support::{
    LendFrame as _, c, close_reason, data, destroy, fix_both, reset, restrict, stream, stream_id, v,
};

/// The events a policy of these receivers observes.
type Event = TerminationEvent<RemoteResetAtChange>;

/// The state a policy of these receivers decides on.
type View = TerminationView<RemoteResetAt>;

/// A later reset lowered the effective reliable size.
const LOWERED: Event = TerminationEvent::ResetChanged(RemoteResetAtChange::ReliablePrefixLowered);

fn reset_at(code: u32, final_size: u32, reliable_size: u32) -> ResetStreamAtFrame {
    ResetStreamAtFrame::new(
        stream_id(),
        VarIntField::shortest(c(code)),
        VarIntField::shortest(v(final_size)),
        VarIntField::shortest(v(reliable_size)),
    )
    .expect("a reliable size within the final size")
}

fn facts(code: u32, final_size: u32, reliable_size: u32) -> RemoteResetAt {
    RemoteResetAt::new(c(code), v(final_size), v(reliable_size)).unwrap()
}

/// A termination policy that answers each event with a closure.
struct Scripted<S>(S);

impl<S> ReceiveTerminationPolicy<RemoteResetAt> for Scripted<S>
where
    S: FnMut(Event, &View) -> TerminationDecision<&'static str>,
{
    type Reason = &'static str;

    fn on_termination_event(
        &mut self,
        event: Event,
        view: &View,
    ) -> TerminationDecision<&'static str> {
        (self.0)(event, view)
    }
}

fn scripted<S>(script: S) -> Scripted<S>
where
    S: FnMut(Event, &View) -> TerminationDecision<&'static str>,
{
    Scripted(script)
}

fn keep(_: Event, _: &View) -> TerminationDecision<&'static str> {
    TerminationDecision::keep()
}

fn keep_all() -> Scripted<impl FnMut(Event, &View) -> TerminationDecision<&'static str>> {
    scripted(keep)
}

/// The components of the receivers under test: the fragmented buffer, a
/// flow control policy that withholds, and a termination policy. Both
/// policies log the events they observe.
struct Parts<T> {
    buffer: FragmentedStreamReceiveBuffer,
    flow_events: Vec<ReceiveFlowEvent>,
    termination: T,
    events: Vec<Event>,
}

impl<T> Parts<T> {
    fn count(&self, kind: Event) -> usize {
        self.events.iter().filter(|event| **event == kind).count()
    }
}

impl<T> StreamReceiveBuffer for Parts<T> {
    type Chunk = Bytes;

    fn receive_data(&mut self, input: StreamDataInput<'_>) {
        self.buffer.receive_data(input);
    }

    fn receive_final_size(&mut self, final_size: VarInt) {
        self.buffer.receive_final_size(final_size);
    }

    fn accounted_end(&self) -> VarInt {
        self.buffer.accounted_end()
    }

    fn final_size(&self) -> Option<VarInt> {
        self.buffer.final_size()
    }

    fn delivered_end(&self) -> VarInt {
        self.buffer.delivered_end()
    }

    fn contiguous_end(&self) -> VarInt {
        self.buffer.contiguous_end()
    }

    fn read_chunk(&mut self, limit: VarInt) -> Option<Bytes> {
        self.buffer.read_chunk(limit)
    }

    fn read_into<B: BufMut + ?Sized>(&mut self, limit: VarInt, target: &mut B) -> usize {
        self.buffer.read_into(limit, target)
    }

    fn release_from(&mut self, end: VarInt) {
        self.buffer.release_from(end);
    }

    fn destroy(&mut self) {
        self.buffer.destroy();
    }
}

impl<T> ReceiveFlowControlPolicy for Parts<T> {
    fn on_receive_flow_event(&mut self, event: ReceiveFlowEvent, _view: &ReceiveFlowView) {
        self.flow_events.push(event);
    }

    fn advertisement_intent(&self) -> AdvertisementIntent {
        AdvertisementIntent::Withhold
    }
}

impl<T: ReceiveTerminationPolicy<RemoteResetAt>> ReceiveTerminationPolicy<RemoteResetAt>
    for Parts<T>
{
    type Reason = T::Reason;

    fn on_termination_event(
        &mut self,
        event: Event,
        view: &View,
    ) -> TerminationDecision<T::Reason> {
        self.events.push(event);
        self.termination.on_termination_event(event, view)
    }
}

type Receiver<T> = StreamReceiver<Parts<T>, TestCloseCause, RemoteResetAt>;

/// The result of one chunk read.
type ChunkRead<R = &'static str> =
    Result<ReadOutcome<Bytes>, ReadError<R, TestCloseCause, RemoteResetAt>>;

/// A receiver with stream limit `stream_limit` on a connection with limit
/// `connection_limit`.
fn receiver_with<T: ReceiveTerminationPolicy<RemoteResetAt>>(
    termination: T,
    stream_limit: u32,
    connection_limit: u32,
) -> (Receiver<T>, ConnectionReceiveFlowController) {
    let parts = Parts {
        buffer: FragmentedStreamReceiveBuffer::new(),
        flow_events: Vec::new(),
        termination,
        events: Vec::new(),
    };
    (
        StreamReceiver::new(parts, v(stream_limit)),
        ConnectionReceiveFlowController::new(v(connection_limit)),
    )
}

/// A receiver with generous limits.
fn new_receiver<T: ReceiveTerminationPolicy<RemoteResetAt>>(
    termination: T,
) -> (Receiver<T>, ConnectionReceiveFlowController) {
    receiver_with(termination, 1 << 20, 1 << 20)
}

/// Reads chunks until a read returns something else than data.
fn read_all<T: ReceiveTerminationPolicy<RemoteResetAt>>(
    receiver: &mut Receiver<T>,
) -> (Vec<u8>, ChunkRead<T::Reason>) {
    let mut out = Vec::new();
    loop {
        match receiver.read_chunk(NonZeroUsize::MAX) {
            Ok(ReadOutcome::Data(chunk)) => {
                assert!(!chunk.is_empty());
                out.extend_from_slice(&chunk);
            }
            other => return (out, other),
        }
    }
}

fn reset_error<R>(code: u32, final_size: u32, reliable_size: u32, complete: bool) -> ChunkRead<R> {
    Err(ReadError::Reset {
        reset: facts(code, final_size, reliable_size),
        complete,
    })
}

fn plain_reset_error<R>(code: u32, final_size: u32, complete: bool) -> ChunkRead<R> {
    Err(ReadError::Reset {
        reset: RemoteResetAt::plain(c(code), v(final_size)),
        complete,
    })
}

fn delivery_limit(
    reason: &'static str,
    trigger: Event,
    remote: Option<RemoteResetAt>,
) -> ChunkRead {
    Err(ReadError::DeliveryLimitReached {
        reason,
        trigger,
        remote,
    })
}

fn acceptance_limit(
    reason: &'static str,
    trigger: Event,
    remote: Option<RemoteResetAt>,
) -> ChunkRead {
    Err(ReadError::AcceptanceLimitReached {
        reason,
        trigger,
        remote,
    })
}

/// A receiver whose policy answers `StopSent` with `on_stop` and everything
/// else with `later`, with [0, 500) received and the STOP request sent.
fn stopped_with(
    on_stop: TerminationDecision<&'static str>,
    later: impl FnMut(Event, &View) -> TerminationDecision<&'static str> + 'static,
) -> (
    Receiver<impl ReceiveTerminationPolicy<RemoteResetAt, Reason = &'static str>>,
    ConnectionReceiveFlowController,
) {
    let mut on_stop = Some(on_stop);
    let mut later = later;
    let (mut receiver, mut connection) = new_receiver(scripted(move |event, view| {
        if event == TerminationEvent::StopSent {
            on_stop.take().unwrap()
        } else {
            later(event, view)
        }
    }));
    receiver
        .on_stream_frame(stream(0, 500, false).lent(), &mut connection)
        .unwrap();
    receiver.stop(c(1)).unwrap();
    receiver.on_stop_sent().unwrap();
    (receiver, connection)
}

/// Everything about a receiver and its connection that an observer can see
/// without reading.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    accounted_end: VarInt,
    final_size: Option<VarInt>,
    delivered_end: VarInt,
    held_len: usize,
    destroyed: bool,
    reset: Option<RemoteResetAt>,
    pending_stop: Option<ApplicationErrorCode>,
    acceptance: BoundaryMode,
    delivery: BoundaryMode,
    flow_events: Vec<ReceiveFlowEvent>,
    termination_events: Vec<Event>,
    used: VarInt,
    released: VarInt,
}

fn snapshot<T: ReceiveTerminationPolicy<RemoteResetAt>>(
    receiver: &Receiver<T>,
    connection: &ConnectionReceiveFlowController,
) -> Snapshot {
    let parts = receiver.parts();
    Snapshot {
        accounted_end: parts.accounted_end(),
        final_size: parts.final_size(),
        delivered_end: parts.delivered_end(),
        held_len: parts.buffer.held_len(),
        destroyed: parts.buffer.is_destroyed(),
        reset: receiver.remote_reset(),
        pending_stop: receiver.pending_stop(),
        acceptance: receiver.acceptance_limit(),
        delivery: receiver.delivery_limit(),
        flow_events: parts.flow_events.clone(),
        termination_events: parts.events.clone(),
        used: connection.used(),
        released: connection.released(),
    }
}

/// Runs a frame that is expected to violate the protocol, checks that the
/// receiver and the connection are as before it, and returns the violation.
fn violation<T, E>(
    receiver: &mut Receiver<T>,
    connection: &mut ConnectionReceiveFlowController,
    frame: impl FnOnce(&mut Receiver<T>, &mut ConnectionReceiveFlowController) -> Result<(), E>,
) -> E
where
    T: ReceiveTerminationPolicy<RemoteResetAt>,
    E: Debug,
{
    let before = snapshot(receiver, connection);
    let error = frame(receiver, connection).expect_err("the frame violates the protocol");
    assert_eq!(snapshot(receiver, connection), before, "{error:?}");
    error
}

fn reset_violation<T: ReceiveTerminationPolicy<RemoteResetAt>>(
    receiver: &mut Receiver<T>,
    connection: &mut ConnectionReceiveFlowController,
    frame: ResetStreamFrame,
) -> ResetAtOnResetStreamError {
    violation(receiver, connection, |receiver, connection| {
        receiver.on_reset_stream(frame, connection)
    })
}

fn reset_at_violation<T: ReceiveTerminationPolicy<RemoteResetAt>>(
    receiver: &mut Receiver<T>,
    connection: &mut ConnectionReceiveFlowController,
    frame: ResetStreamAtFrame,
) -> ResetAtOnResetStreamError {
    violation(receiver, connection, |receiver, connection| {
        receiver.on_reset_stream_at(frame, connection)
    })
}

/// The violation of a rule that `RESET_STREAM_AT` shares with
/// `RESET_STREAM`, as each of the two frame methods reports it: alike.
fn shared(
    source: impl Into<ResetAtOnResetStreamError>,
) -> (ResetAtOnResetStreamError, ResetAtOnResetStreamError) {
    let source = source.into();
    (source, source)
}

/// The violation of a rule of RFC 9000 for resets.
fn rfc9000(source: impl Into<OnResetStreamError>) -> ResetAtOnResetStreamError {
    ResetAtOnResetStreamError::ResetStream {
        source: source.into(),
    }
}

/// The following termination policy, end to end.
mod following {
    use super::*;

    #[test]
    fn reliable_prefix_gap_waits() {
        let (mut receiver, mut connection) = new_receiver(FollowingTermination::new(c(9)));
        receiver
            .on_reset_stream_at(reset_at(4, 1000, 500), &mut connection)
            .unwrap();
        receiver
            .on_stream_frame(stream(0, 200, false).lent(), &mut connection)
            .unwrap();
        let (read, outcome) = read_all(&mut receiver);
        assert_eq!(read, data(0, 200));
        assert_eq!(outcome, Ok(ReadOutcome::Wait));
        receiver
            .on_stream_frame(stream(200, 400, false).lent(), &mut connection)
            .unwrap();
        let (read, end) = read_all(&mut receiver);
        assert_eq!(read, data(200, 400));
        assert_eq!(end, reset_error(4, 1000, 500, false));
    }
}

/// Remote end facts in every order of observation, and the reliable prefix.
mod order;

/// The STOP request and the reliable prefix.
mod stop {
    use super::*;

    #[test]
    fn a_lost_stop_of_a_live_reader_waits_again_while_the_reliable_prefix_is_missing() {
        let (mut receiver, mut connection) = new_receiver(keep_all());
        receiver
            .on_reset_stream_at(reset_at(7, 100, 50), &mut connection)
            .unwrap();
        receiver.stop(c(9)).unwrap();
        receiver.on_stop_sent().unwrap();
        receiver.on_stop_lost();
        assert!(!receiver.is_reading_ended());
        assert_eq!(receiver.pending_stop(), Some(c(9)));
    }

    #[test]
    fn received_reliable_prefix_needs_no_request() {
        let (mut receiver, mut connection) = new_receiver(keep_all());
        receiver
            .on_stream_frame(stream(0, 400, false).lent(), &mut connection)
            .unwrap();
        receiver
            .on_reset_stream_at(reset_at(4, 1000, 400), &mut connection)
            .unwrap();
        assert_eq!(
            receiver.stop(c(1)),
            Err(StopError::StopNotNeeded {
                reason: StopNotNeededReason::PeerReset,
            })
        );
    }
}

/// The reliable prefix once the buffer is gone.
mod completion {
    use super::*;

    #[test]
    fn reliable_prefix_arriving_after_destruction_leaves_the_request() {
        let (mut receiver, mut connection) = new_receiver(FollowingTermination::new(c(9)));
        receiver
            .on_reset_stream_at(reset_at(4, 1000, 100), &mut connection)
            .unwrap();
        receiver
            .on_stream_frame(stream(0, 50, false).lent(), &mut connection)
            .unwrap();
        receiver.reader_dropped();
        assert_eq!(receiver.pending_stop(), Some(c(9)));
        receiver
            .on_stream_frame(stream(50, 50, false).lent(), &mut connection)
            .unwrap();
        assert_eq!(receiver.pending_stop(), Some(c(9)));
        receiver.on_stop_sent().unwrap();
        assert!(receiver.is_terminal());
    }
}

/// Limit actions of the receive termination policy and the reliable prefix.
mod boundary;

/// The violations of the two frame methods and the absence of any trace
/// they leave.
mod violation;

/// When the receive direction is terminal with a reliable prefix: a reader
/// waits for the prefix, and a dropped one only for the request to be sent.
mod terminal {
    use super::*;

    #[test]
    fn reading_the_reset_after_the_reliable_prefix_is_terminal() {
        let (mut receiver, mut connection) = new_receiver(keep_all());
        receiver
            .on_reset_stream_at(reset_at(4, 1000, 500), &mut connection)
            .unwrap();
        receiver
            .on_stream_frame(stream(0, 200, false).lent(), &mut connection)
            .unwrap();
        let (_, outcome) = read_all(&mut receiver);
        assert_eq!(outcome, Ok(ReadOutcome::Wait));
        assert!(!receiver.is_terminal(), "[200, 500) is still owed");
        receiver
            .on_stream_frame(stream(200, 300, false).lent(), &mut connection)
            .unwrap();
        assert!(
            !receiver.is_terminal(),
            "the prefix arrived, but the application has not read the reset"
        );
        let (read, outcome) = read_all(&mut receiver);
        assert_eq!(read, data(200, 300));
        assert_eq!(outcome, reset_error(4, 1000, 500, false));
        assert!(receiver.is_terminal());
    }

    #[test]
    fn a_dropped_reader_does_not_wait_for_the_reliable_prefix() {
        let (mut receiver, mut connection) = new_receiver(FollowingTermination::new(c(9)));
        receiver
            .on_stream_frame(stream(0, 200, false).lent(), &mut connection)
            .unwrap();
        receiver.reader_dropped();
        receiver
            .on_reset_stream_at(reset_at(4, 1000, 500), &mut connection)
            .unwrap();
        assert!(
            !receiver.is_terminal(),
            "the final size is known, but the request waits to be sent"
        );
        receiver.on_stop_sent().unwrap();
        assert!(receiver.is_terminal());
    }
}

// ---------------------------------------------------------------------------
// States (draft §5.3)

/// A `RESET_STREAM_AT` acts as a FIN: Size Known, Data Recvd once the prefix
/// it owes was received, and Data Read once the application read up to the
/// reset.
#[test]
fn reset_stream_at_reaches_size_known_data_recvd_and_data_read() {
    use sakuya_stream_v1::receive::ReceiveStreamState as State;
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 20, false).lent(), &mut connection)
        .unwrap();
    receiver
        .on_reset_stream_at(reset_at(4, 100, 40), &mut connection)
        .unwrap();
    assert_eq!(receiver.receive_state(), State::SizeKnown);
    receiver
        .on_stream_frame(stream(20, 20, false).lent(), &mut connection)
        .unwrap();
    assert_eq!(receiver.receive_state(), State::DataRecvd);
    let (read, outcome) = read_all(&mut receiver);
    assert_eq!(read.len(), 40);
    assert_eq!(outcome, reset_error(4, 100, 40, false));
    assert_eq!(receiver.receive_state(), State::DataRead);
}

/// A `RESET_STREAM` after a `RESET_STREAM_AT` owes nothing: Reset Recvd.
#[test]
fn reset_stream_after_reset_stream_at_reaches_reset_recvd() {
    use sakuya_stream_v1::receive::ReceiveStreamState as State;
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_reset_stream_at(reset_at(4, 100, 40), &mut connection)
        .unwrap();
    assert_eq!(receiver.receive_state(), State::SizeKnown);
    receiver
        .on_reset_stream(reset(4, 100), &mut connection)
        .unwrap();
    assert_eq!(receiver.receive_state(), State::ResetRecvd);
    let (_, outcome) = read_all(&mut receiver);
    assert_eq!(outcome, plain_reset_error(4, 100, false));
    assert_eq!(receiver.receive_state(), State::ResetRead);
}

/// Regression test for sakuya-stream-sets/3: a `RESET_STREAM_AT` with
/// `reliable_size == 0` acts as a FIN (draft-ietf-quic-reliable-stream-reset-11
/// §5.3), reaching `DataRecvd` and then `DataRead`.
#[test]
fn reset_stream_at_zero_reliable_size_reaches_data_recvd_and_data_read() {
    use sakuya_stream_v1::receive::ReceiveStreamState as State;
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 20, false).lent(), &mut connection)
        .unwrap();
    receiver
        .on_reset_stream_at(reset_at(4, 100, 0), &mut connection)
        .unwrap();
    assert_eq!(receiver.receive_state(), State::DataRecvd);
    let (read, outcome) = read_all(&mut receiver);
    assert_eq!(read, data(0, 20));
    assert_eq!(outcome, reset_error(4, 100, 0, false));
    assert_eq!(receiver.receive_state(), State::DataRead);
}

/// A `RESET_STREAM` arriving after a `RESET_STREAM_AT` with `reliable_size == 0`
/// transitions the receive state from `DataRecvd` to `ResetRecvd` and then
/// `ResetRead`.
#[test]
fn reset_stream_after_zero_reliable_size_reset_stream_at_reaches_reset_recvd() {
    use sakuya_stream_v1::receive::ReceiveStreamState as State;
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_reset_stream_at(reset_at(4, 100, 0), &mut connection)
        .unwrap();
    assert_eq!(receiver.receive_state(), State::DataRecvd);
    receiver
        .on_reset_stream(reset(4, 100), &mut connection)
        .unwrap();
    assert_eq!(receiver.receive_state(), State::ResetRecvd);
    let (_, outcome) = read_all(&mut receiver);
    assert_eq!(outcome, plain_reset_error(4, 100, false));
    assert_eq!(receiver.receive_state(), State::ResetRead);
}

#[test]
fn dropping_reader_after_committed_zero_reliable_size_reset_at_and_later_plain_reset_keeps_data_read()
 {
    use sakuya_stream_v1::receive::ReceiveStreamState as State;
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_reset_stream_at(reset_at(4, 100, 0), &mut connection)
        .unwrap();
    assert_eq!(receiver.receive_state(), State::DataRecvd);

    let (read, outcome) = read_all(&mut receiver);
    assert!(read.is_empty());
    assert_eq!(outcome, reset_error(4, 100, 0, false));
    assert_eq!(receiver.receive_state(), State::DataRead);

    receiver
        .on_reset_stream(reset(4, 100), &mut connection)
        .unwrap();
    assert_eq!(receiver.receive_state(), State::DataRead);

    receiver.reader_dropped();
    assert_eq!(receiver.receive_state(), State::DataRead);
}
