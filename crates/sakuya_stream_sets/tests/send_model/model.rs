mod comparison;
mod operations;
use super::dialect;
use bytes::{Buf, Bytes};
use comparison::run;
use core::num::NonZeroUsize;
use core::task::Poll;
use proptest::prelude::*;
use sakuya_stream_sets::send::lending::LendOutcome;
use sakuya_stream_sets::send::termination::ResetOnAbandonTermination;
use sakuya_stream_sets::send::{EnterTerminalStateError, SenderExposeUsageError, StreamSender};
use sakuya_stream_v1::connection::{CloseReason, LayerEnd, LayerEndedError};
use sakuya_stream_v1::connection_send_credit::{
    AtomicConnectionCreditReservation, AtomicConnectionSendFlowController,
    ConnectionSendFlowController,
};
use sakuya_stream_v1::send::composition::SendComposition;
use sakuya_stream_v1::send::finish::{
    CloseError, ProtocolTerminalError, ResetError, ResetWithFinalSizeError,
};
use sakuya_stream_v1::send::flow_control::{
    AdmissionGuard, FullCeilingAdmission, SendFlowContext, SendFlowControlPolicy,
    StreamCreditEvent, WriteAttempt,
};
use sakuya_stream_v1::send::local_reset::LocalResetTarget;
use sakuya_stream_v1::send::termination::{
    FinalSizeRequest, SendTerminationContext, SendTerminationEvent, SendTerminationPolicy,
    TerminationAction,
};
use sakuya_stream_v1::send::write::{FlushError, WriteError, WriteOutcome, WriteWait};
use sakuya_stream_v1::send::{
    ConfirmedEnd, EndSource, SendEndState, SendProgress, SendTerminalState, StreamEndFrame,
    StreamResetError,
};
use sakuya_stream_v1::send_buffer::offset_map::OffsetMapStreamSendBuffer;
use sakuya_stream_v1::send_buffer::visibility::FinalSizeBelowExposureError;
use sakuya_stream_v1::send_buffer::{FinalSizeBeyondWrittenEndError, UsageBeyondWrittenEndError};
use sakuya_stream_v1::send_options::SendOptions;
use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;
use sakuya_stream_v1::send_options::urgency::Urgency;
use sakuya_stream_v1::stream_end::{
    BeyondFinalSizeError, FinalSizeChangeError, ResetCodeChangeError,
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::application_error::ApplicationErrorCode;
use sakuya_wire_v1::frame::UndecidedLength;
use sakuya_wire_v1::frame::reset_stream::ResetStreamFrame;
use sakuya_wire_v1::frame::stream::StreamFrame;
use sakuya_wire_v1::stream_id::StreamId;
use std::sync::Arc;

/// The reset target of the senders under test.
type Target = dialect::Target;

/// The end frame they give.
type EndFrame = StreamEndFrame<<Target as LocalResetTarget>::Frame>;

/// The marker the senders under test write with: the default send options.
pub(super) type Options = SendOptions<Urgency, AnyActiveLinkPath>;

/// The options of every write here.
fn options() -> Options {
    SendOptions::new(Urgency::default(), AnyActiveLinkPath)
}

/// The sender under test over the composition `C`.
pub(super) type SenderOf<C> =
    StreamSender<C, AtomicConnectionSendFlowController, TestCloseCause, Target>;

/// The failure of a reset request, whichever operation it was made with.
/// The failures only a reset with a reliable size meets carry plain numbers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ResetFailure {
    ConnectionClosed(LayerEndedError<TestCloseCause>),
    ErrorCodeConflict(ResetCodeChangeError),
    FinalSizeConflictsWithReset(FinalSizeChangeError),
    FinalSizeConflictsWithClose(FinalSizeChangeError),
    ProtocolTerminal(ProtocolTerminalError),
    ReliableSizeIncrease { effective: u64, requested: u64 },
    PlainResetEffective,
    ReliablePrefixNotPrepared { reliable: u64, written: u64 },
    FinalSizeBelowReliableSize { final_size: u64, reliable: u64 },
    FinalSizeBelowExposure(FinalSizeBelowExposureError),
    FinalSizeBeyondWrittenEnd(FinalSizeBeyondWrittenEndError),
}

impl From<ResetError<TestCloseCause>> for ResetFailure {
    fn from(error: ResetError<TestCloseCause>) -> Self {
        match error {
            ResetError::LayerEnded { source } => Self::ConnectionClosed(source),
            ResetError::ErrorCodeConflict { source } => Self::ErrorCodeConflict(source),
            ResetError::ProtocolTerminal { source } => Self::ProtocolTerminal(source),
        }
    }
}

impl From<ResetWithFinalSizeError<TestCloseCause>> for ResetFailure {
    fn from(error: ResetWithFinalSizeError<TestCloseCause>) -> Self {
        use ResetWithFinalSizeError as E;
        match error {
            E::LayerEnded { source } => Self::ConnectionClosed(source),
            E::ErrorCodeConflict { source } => Self::ErrorCodeConflict(source),
            E::FinalSizeConflictsWithReset { source } => Self::FinalSizeConflictsWithReset(source),
            E::FinalSizeConflictsWithClose { source } => Self::FinalSizeConflictsWithClose(source),
            E::ProtocolTerminal { source } => Self::ProtocolTerminal(source),
            E::FinalSizeBelowExposure { source } => Self::FinalSizeBelowExposure(source),
            E::FinalSizeBeyondWrittenEnd { source } => Self::FinalSizeBeyondWrittenEnd(source),
        }
    }
}

/// The reset in effect as the model states it: `reliable` is `None` for one
/// committed with `reset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EffectiveReset {
    pub(super) code: ApplicationErrorCode,
    pub(super) reliable: Option<VarInt>,
    pub(super) final_size: VarInt,
}

const STREAMS: usize = 2;
const ABANDON_CODE: u32 = 77;
/// The model never loses data, so no destination is ever exhausted.
const EXHAUSTED_CODE: u32 = 78;

pub(super) fn v(value: u64) -> VarInt {
    VarInt::new(value).unwrap()
}

pub(super) fn code(value: u32) -> ApplicationErrorCode {
    ApplicationErrorCode::new(VarInt::from_u32(value))
}

/// The byte a stream carries at `offset`.
fn byte_at(stream: usize, offset: u64) -> u8 {
    u8::try_from((offset * 7 + stream as u64 * 13 + 1) % 251).unwrap()
}

fn source(stream: usize, offset: u64, len: u64) -> Bytes {
    (offset..offset + len)
        .map(|at| byte_at(stream, at))
        .collect()
}

#[derive(Clone, Debug)]
enum Op {
    Write {
        stream: usize,
        len: u64,
        /// Into storage the sender lends.
        lent: bool,
    },
    Flush {
        stream: usize,
    },
    MaxStreamData {
        stream: usize,
        limit: u64,
    },
    MaxData {
        limit: u64,
    },
    ExposeData {
        stream: usize,
        usage_end: u64,
    },
    /// Prepares the end frame that is due and, if `expose`, exposes it;
    /// otherwise drops the guard.
    SendEndFrame {
        stream: usize,
        expose: bool,
    },
    Close {
        stream: usize,
    },
    Reset {
        stream: usize,
        /// `reset_at` (with a reliable size) instead of `reset`.
        at: bool,
        code: u32,
        reliable: u64,
        final_size: Option<u64>,
    },
    StopSending {
        stream: usize,
        code: u32,
    },
    WriterAbandoned {
        stream: usize,
    },
    BlockedSent {
        stream: usize,
    },
    Terminal {
        stream: usize,
        reset: bool,
    },
    ConnectionClosed {
        stream: usize,
    },
}

fn op() -> impl Strategy<Value = Op> {
    let stream = 0..STREAMS;
    prop_oneof![
        8 => (stream.clone(), 0u64..120, any::<bool>())
            .prop_map(|(stream, len, lent)| Op::Write { stream, len, lent }),
        1 => stream.clone().prop_map(|stream| Op::Flush { stream }),
        2 => (stream.clone(), 0u64..600)
            .prop_map(|(stream, limit)| Op::MaxStreamData { stream, limit }),
        2 => (0u64..900).prop_map(|limit| Op::MaxData { limit }),
        5 => (stream.clone(), 0u64..500)
            .prop_map(|(stream, usage_end)| Op::ExposeData { stream, usage_end }),
        3 => (stream.clone(), any::<bool>())
            .prop_map(|(stream, expose)| Op::SendEndFrame { stream, expose }),
        2 => stream.clone().prop_map(|stream| Op::Close { stream }),
        4 => (stream.clone(), any::<bool>(), 1u32..4, 0u64..300, prop::option::of(0u64..400))
            .prop_map(|(stream, at, code, reliable, final_size)| Op::Reset {
                stream,
                at: at && dialect::RESETS_AT,
                code,
                reliable,
                final_size,
            }),
        2 => (stream.clone(), 1u32..4).prop_map(|(stream, code)| Op::StopSending { stream, code }),
        1 => stream.clone().prop_map(|stream| Op::WriterAbandoned { stream }),
        2 => stream.clone().prop_map(|stream| Op::BlockedSent { stream }),
        1 => (stream.clone(), any::<bool>())
            .prop_map(|(stream, reset)| Op::Terminal { stream, reset }),
        1 => stream.prop_map(|stream| Op::ConnectionClosed { stream }),
    ]
}

/// How the composition under test decides, as far as the model must know.
trait PolicyModel {
    /// The grant for a `ceiling` above zero.
    fn grant(&self, ceiling: u64) -> u64;
    /// The final size a reset that names none gets.
    fn complete(&self, minimum: u64, maximum: u64) -> u64;
    /// What happens on `STOP_SENDING`.
    fn on_stop(&self, stream: &mut ModelStream, code: u32);
    /// What happens to an abandoned writer.
    fn on_abandon(&self, stream: &mut ModelStream);
    /// Whether the composition's signal logic is the default one.
    fn signals(&self) -> bool;
}

/// The default composition: full ceiling, smallest final size, reset on
/// `STOP_SENDING` and on an abandoned writer.
struct DefaultPolicy;

impl PolicyModel for DefaultPolicy {
    fn grant(&self, ceiling: u64) -> u64 {
        ceiling
    }

    fn complete(&self, minimum: u64, _maximum: u64) -> u64 {
        minimum
    }

    fn on_stop(&self, stream: &mut ModelStream, code: u32) {
        match stream.end {
            ModelEnd::ResetAt {
                code: fixed,
                final_size,
                reliable,
            } if reliable > 0 => {
                stream.commit_reset_at(fixed, 0, final_size, EndSource::Policy);
            }
            ModelEnd::Reset { .. } | ModelEnd::ResetAt { .. } => {}
            ModelEnd::Closed { final_size, .. } => {
                stream.commit_reset(code, final_size, EndSource::Policy);
            }
            ModelEnd::Open => {
                stream.commit_reset(code, stream.exposure, EndSource::Policy);
            }
        }
    }

    fn on_abandon(&self, stream: &mut ModelStream) {
        if matches!(stream.end, ModelEnd::Open) {
            stream.commit_reset(ABANDON_CODE, stream.exposure, EndSource::Policy);
        }
    }

    fn signals(&self) -> bool {
        true
    }
}

/// A composition that grants in chunks, keeps the largest final size and
/// answers `STOP_SENDING` only by narrowing the write limit.
struct PatientPolicy {
    chunk: u64,
    headroom: u64,
}

impl PolicyModel for PatientPolicy {
    fn grant(&self, ceiling: u64) -> u64 {
        ceiling.min(self.chunk)
    }

    fn complete(&self, _minimum: u64, maximum: u64) -> u64 {
        maximum
    }

    fn on_stop(&self, stream: &mut ModelStream, _code: u32) {
        if matches!(stream.end, ModelEnd::Open) {
            let target = stream.written + self.headroom;
            match stream.write_limit {
                Some((current, _)) if target >= current => {}
                _ => {
                    stream.write_limit = Some((target, stream.stops));
                }
            }
        }
    }

    fn on_abandon(&self, _stream: &mut ModelStream) {}

    fn signals(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Chunked {
    chunk: u64,
}

impl<T: LocalResetTarget> SendFlowControlPolicy<T> for Chunked {
    fn admit_write(
        &mut self,
        attempt: &WriteAttempt,
        _context: &SendFlowContext<T>,
    ) -> Option<AdmissionGuard> {
        AdmissionGuard::new(attempt, attempt.ceiling.min(v(self.chunk))).ok()
    }

    fn on_admission_used(&mut self, _: AdmissionGuard, _: VarInt, _: &SendFlowContext<T>) {}

    fn on_admission_abandoned(&mut self, _: AdmissionGuard, _: &SendFlowContext<T>) {}

    fn on_flow_event(&mut self, _: StreamCreditEvent, _: &SendFlowContext<T>) {}

    fn wants_stream_data_blocked(&self, _: &SendFlowContext<T>) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Narrowing {
    headroom: u64,
    stops: u64,
}

impl<T: LocalResetTarget> SendTerminationPolicy<T> for Narrowing {
    type WriteLimitReason = u64;

    fn on_termination_event(
        &mut self,
        event: SendTerminationEvent,
        context: &SendTerminationContext<T>,
    ) -> TerminationAction<u64, T> {
        if let SendTerminationEvent::StopSendingReceived { .. } = event {
            self.stops += 1;
            if !context.connection_closed
                && context.terminal_state.is_none()
                && context.end_state == SendEndState::Open
            {
                let target = v(context.written_end.get() + self.headroom);
                let write_limit_end = context
                    .write_limit_end
                    .map_or(target, |end| end.min(target));
                return TerminationAction::NarrowWriteLimit {
                    write_limit_end,
                    reason: self.stops,
                };
            }
        }
        TerminationAction::Keep
    }

    fn complete_final_size(
        &mut self,
        request: FinalSizeRequest<T>,
        _context: &SendTerminationContext<T>,
    ) -> VarInt {
        request.maximum
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModelEnd {
    Open,
    Closed {
        final_size: u64,
        source: EndSource,
    },
    Reset {
        code: u32,
        final_size: u64,
    },
    ResetAt {
        code: u32,
        reliable: u64,
        final_size: u64,
    },
}

/// The reset frame exposed last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModelResetFrame {
    ResetStream,
    ResetStreamAt { reliable: u64 },
}

#[derive(Clone, Debug)]
struct ModelStream {
    written: u64,
    limit: u64,
    exposure: u64,
    /// The end of the coverage kept: the written end, or a reset's final size.
    coverage_end: u64,
    end: ModelEnd,
    end_source: EndSource,
    reset_error: Option<StreamResetError>,
    exposed_final: Option<u64>,
    /// The end frames whose exposure succeeded.
    sent_fin: bool,
    last_reset_frame: Option<ModelResetFrame>,
    terminal: Option<SendTerminalState>,
    stop_code: Option<u32>,
    stops: u64,
    write_limit: Option<(u64, u64)>,
    connection_closed: bool,
    wants_signal: bool,
    signalled: Option<u64>,
}

impl ModelStream {
    fn new(limit: u64) -> Self {
        Self {
            written: 0,
            limit,
            exposure: 0,
            coverage_end: 0,
            end: ModelEnd::Open,
            end_source: EndSource::Application,
            reset_error: None,
            exposed_final: None,
            sent_fin: false,
            last_reset_frame: None,
            terminal: None,
            stop_code: None,
            stops: 0,
            write_limit: None,
            connection_closed: false,
            wants_signal: false,
            signalled: None,
        }
    }

    fn final_size(&self) -> Option<u64> {
        match self.end {
            ModelEnd::Open => None,
            ModelEnd::Closed { final_size, .. }
            | ModelEnd::Reset { final_size, .. }
            | ModelEnd::ResetAt { final_size, .. } => Some(final_size),
        }
    }

    fn commit_reset(&mut self, code: u32, final_size: u64, source: EndSource) {
        self.end = ModelEnd::Reset { code, final_size };
        self.end_source = source;
        self.coverage_end = final_size;
    }

    fn commit_reset_at(&mut self, code: u32, reliable: u64, final_size: u64, source: EndSource) {
        self.end = ModelEnd::ResetAt {
            code,
            reliable,
            final_size,
        };
        self.end_source = source;
        self.coverage_end = final_size;
    }

    fn is_reset(&self) -> bool {
        matches!(self.end, ModelEnd::Reset { .. } | ModelEnd::ResetAt { .. })
    }

    /// Whether a `RESET_STREAM` was the reset frame exposed last.
    fn sent_reset_stream(&self) -> bool {
        self.last_reset_frame == Some(ModelResetFrame::ResetStream)
    }

    fn reliable_size(&self) -> u64 {
        match self.end {
            ModelEnd::Open => self.written,
            ModelEnd::Closed { final_size, .. } => final_size,
            ModelEnd::Reset { .. } => 0,
            ModelEnd::ResetAt { reliable, .. } => reliable,
        }
    }
}

struct Model<P> {
    policy: P,
    streams: [ModelStream; STREAMS],
    limit: u64,
}

impl<P: PolicyModel> Model<P> {
    fn reserved(&self) -> u64 {
        self.streams
            .iter()
            .map(|s| s.coverage_end - s.exposure)
            .sum()
    }

    fn committed(&self) -> u64 {
        self.streams.iter().map(|s| s.exposure).sum()
    }

    fn available(&self) -> u64 {
        self.limit - self.reserved() - self.committed()
    }
}

/// A sender as the driver sees it.
trait Sender {
    fn write_lent(&mut self, source: &mut Bytes) -> Result<WriteOutcome, WriteFailure>;
    fn write_len(&mut self, source: &mut Bytes) -> Result<WriteOutcome, WriteFailure>;
    fn sender_flush(&self) -> Result<(), FlushError<TestCloseCause>>;
    fn on_max(&mut self, limit: VarInt);
    fn expose(&mut self, usage_end: VarInt) -> Result<VarInt, SenderExposeUsageError>;
    /// Prepares the end frame that is due; exposes it if `expose`, drops the
    /// guard otherwise. Returns the frame and the newly committed credit.
    fn end_frame(&mut self, expose: bool) -> Option<(EndFrame, Option<VarInt>)>;
    fn sender_close(&mut self) -> Result<(), CloseError<TestCloseCause>>;
    /// Requests a reset: with `reset_at` and its variant if `reliable` is a
    /// size, with `reset` and its variant otherwise.
    fn request(
        &mut self,
        reliable: Option<VarInt>,
        code: ApplicationErrorCode,
        final_size: Option<VarInt>,
    ) -> Result<(), ResetFailure>;
    fn stop(&mut self, code: ApplicationErrorCode);
    fn abandon(&mut self);
    fn blocked_limit(&self) -> Option<VarInt>;
    fn blocked_sent(&mut self, limit: VarInt);
    fn terminal(&mut self, state: SendTerminalState) -> Result<(), EnterTerminalStateError>;
    fn close_connection(&mut self);
    fn snapshot(&self) -> Snapshot;
}

/// The kinds of write failure the contract distinguishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteFailure {
    ConnectionClosed,
    Reset(StreamResetError),
    Closed,
    Limit { end: VarInt, reason: u64 },
    Exhausted,
}

#[derive(Debug)]
struct Snapshot {
    written: VarInt,
    limit: VarInt,
    exposure: VarInt,
    end: SendEndState<Target>,
    reliable: VarInt,
    write_limit: Option<VarInt>,
    write_limit_reason: Option<u64>,
    stop_code: Option<ApplicationErrorCode>,
    stopped: Poll<Result<Option<ApplicationErrorCode>, LayerEndedError<TestCloseCause>>>,
    progress: Result<
        SendProgress<<Target as LocalResetTarget>::Confirmed>,
        LayerEndedError<TestCloseCause>,
    >,
    terminal: Option<SendTerminalState>,
    retained: Vec<(u64, Bytes)>,
    covered: VarInt,
    exposed_final: Option<VarInt>,
}

/// The failure `error` tells, with the reason of a write limit as `reason`
/// tells it.
fn write_failure<R>(
    error: WriteError<R, TestCloseCause>,
    reason_of: impl FnOnce(&R) -> u64,
) -> WriteFailure {
    match error {
        WriteError::LayerEnded { .. } => WriteFailure::ConnectionClosed,
        WriteError::Reset { source } => WriteFailure::Reset(source),
        WriteError::Closed => WriteFailure::Closed,
        WriteError::WriteLimitReached {
            write_limit_end,
            reason,
        } => WriteFailure::Limit {
            end: write_limit_end,
            reason: reason_of(&reason),
        },
        WriteError::StreamSizeExhausted => WriteFailure::Exhausted,
    }
}

macro_rules! impl_sender {
    ($composition:ty, $reason:expr) => {
        impl Sender for SenderOf<$composition> {
            fn write_len(&mut self, source: &mut Bytes) -> Result<WriteOutcome, WriteFailure> {
                self.write(source, &options())
                    .map_err(|error| write_failure(error, $reason))
            }

            fn write_lent(&mut self, source: &mut Bytes) -> Result<WriteOutcome, WriteFailure> {
                let wanted = NonZeroUsize::new(source.remaining()).expect("data");
                let mut loan = match self
                    .lend(wanted)
                    .map_err(|error| write_failure(error, $reason))?
                {
                    LendOutcome::Lent(loan) => loan,
                    LendOutcome::Wait(wait) => return Ok(WriteOutcome::Wait(wait)),
                };
                let part = source.split_to(loan.granted().get());
                loan.storage_mut().put_slice(&part);
                let report = self
                    .append_loan(loan, &options())
                    .expect("the stream is open");
                Ok(WriteOutcome::Written(report))
            }

            fn sender_flush(&self) -> Result<(), FlushError<TestCloseCause>> {
                self.flush()
            }

            fn on_max(&mut self, limit: VarInt) {
                self.on_max_stream_data(limit);
            }

            fn expose(&mut self, usage_end: VarInt) -> Result<VarInt, SenderExposeUsageError> {
                self.expose_usage_through(usage_end)
            }

            fn end_frame(&mut self, expose: bool) -> Option<(EndFrame, Option<VarInt>)> {
                let prepared = self.prepare_end_frame()?;
                let frame = *prepared;
                Some((frame, expose.then(|| prepared.expose())))
            }

            fn sender_close(&mut self) -> Result<(), CloseError<TestCloseCause>> {
                self.close()
            }

            fn request(
                &mut self,
                reliable: Option<VarInt>,
                code: ApplicationErrorCode,
                final_size: Option<VarInt>,
            ) -> Result<(), ResetFailure> {
                dialect::request(self, reliable, code, final_size)
            }

            fn stop(&mut self, code: ApplicationErrorCode) {
                self.on_stop_sending(code);
            }

            fn abandon(&mut self) {
                self.on_writer_abandoned();
            }

            fn blocked_limit(&self) -> Option<VarInt> {
                self.stream_data_blocked_limit()
            }

            fn blocked_sent(&mut self, limit: VarInt) {
                self.on_stream_data_blocked_sent(limit);
            }

            fn terminal(
                &mut self,
                state: SendTerminalState,
            ) -> Result<(), EnterTerminalStateError> {
                self.enter_terminal_state(state)
            }

            fn close_connection(&mut self) {
                self.on_layer_ended(LayerEnd::ConnectionClosed(close_reason()));
            }

            #[allow(clippy::redundant_closure_call)]
            fn snapshot(&self) -> Snapshot {
                let buffer = &self.composition().buffer;
                Snapshot {
                    written: self.written_end(),
                    limit: self.peer_stream_limit(),
                    exposure: self.exposure_end(),
                    end: self.end_state(),
                    reliable: self.reliable_size(),
                    write_limit: self.write_limit_end(),
                    write_limit_reason: self
                        .write_limit_reason()
                        .map(|reason| ($reason)(&**reason)),
                    stop_code: self.stop_sending_code(),
                    stopped: self.stopped(),
                    progress: self.send_progress(),
                    terminal: self.terminal_state(),
                    retained: buffer
                        .retained()
                        .map(|(offset, bytes)| (offset.get(), Bytes::copy_from_slice(bytes)))
                        .collect(),
                    covered: buffer.visibility().covered(),
                    exposed_final: buffer.visibility().exposed_final_size(),
                }
            }
        }
    };
}

type Patient = SendComposition<
    OffsetMapStreamSendBuffer<Bytes, AtomicConnectionCreditReservation, Options>,
    Chunked,
    Narrowing,
>;
impl_sender!(
    SendComposition<
        OffsetMapStreamSendBuffer<Bytes, AtomicConnectionCreditReservation, Options>,
        FullCeilingAdmission,
        ResetOnAbandonTermination,
    >,
    |reason: &!| match *reason {}
);
impl_sender!(Patient, |reason: &u64| *reason);

fn stream_id(index: usize) -> StreamId {
    StreamId::from_var_int(VarInt::from_u32(u32::try_from(index).unwrap() * 4))
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 2000,
        max_shrink_iters: 4000,
        ..ProptestConfig::default()
    })]

    #[test]
    fn default_composition_follows_the_model(
        ops in prop::collection::vec(op(), 0..60),
        limits in [0u64..300, 0u64..300],
        connection_limit in 0u64..500,
    ) {
        run(
            &ops,
            DefaultPolicy,
            |index, limit, connection| StreamSender::new(
                stream_id(index),
                v(limit),
                SendComposition::new(
                    OffsetMapStreamSendBuffer::new(),
                    FullCeilingAdmission::new(),
                    ResetOnAbandonTermination::new(code(ABANDON_CODE), code(EXHAUSTED_CODE)),
                ),
                connection,
            ),
            limits,
            connection_limit,
        );
    }

    #[test]
    fn chunked_composition_follows_the_model(
        ops in prop::collection::vec(op(), 0..60),
        limits in [0u64..300, 0u64..300],
        connection_limit in 0u64..500,
        chunk in 1u64..50,
        headroom in 0u64..80,
    ) {
        run(
            &ops,
            PatientPolicy { chunk, headroom },
            |index, limit, connection| StreamSender::new(
                stream_id(index),
                v(limit),
                SendComposition::new(
                    OffsetMapStreamSendBuffer::new(),
                    Chunked { chunk },
                    Narrowing { headroom, stops: 0 },
                ),
                connection,
            ),
            limits,
            connection_limit,
        );
    }
}

/// The reason the tests close connections for.
fn close_reason() -> CloseReason<TestCloseCause> {
    CloseReason::Local(Arc::new(TestCloseCause("done")))
}

/// The type of the local close cause of the test connections.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TestCloseCause(&'static str);

impl core::fmt::Display for TestCloseCause {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for TestCloseCause {}
