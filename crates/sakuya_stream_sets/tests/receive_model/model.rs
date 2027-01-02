mod comparison;
mod transitions;
use super::dialect;
use bytes::{BufMut, Bytes, BytesMut};
use comparison::run;
use core::num::NonZeroUsize;
use proptest::prelude::*;
use sakuya_stream_receive_buffer_fragmented::FragmentedStreamReceiveBuffer;
use sakuya_stream_sets::receive::StreamReceiver;
use sakuya_stream_v1::connection::{
    CloseReason, ImmediateClose, LayerEnd, LayerEndedError, TransportImmediateClose,
};
use sakuya_stream_v1::connection_receive_flow::{
    ConnectionReceiveFlowController, RecordUsageError,
};
use sakuya_stream_v1::receive::BoundaryMode;
use sakuya_stream_v1::receive::flow_control::{
    AdvertisementIntent, ReceiveFlowControlPolicy, ReceiveFlowEvent, ReceiveFlowView,
};
use sakuya_stream_v1::receive::peer::PeerReceiveState;
use sakuya_stream_v1::receive::read::{ReadError, ReadOutcome};
use sakuya_stream_v1::receive::remote_reset::RemoteResetFacts;
use sakuya_stream_v1::receive::stop::{StopError, StopNotNeededReason};
use sakuya_stream_v1::receive::termination::{
    BoundaryAction, BoundaryUpdate, ReceiveTerminationPolicy, ResetPresentation,
    TerminationDecision, TerminationEvent, TerminationView,
};
use sakuya_stream_v1::receive::violation::{
    FinalSizeBelowReceivedError, OnResetStreamError, OnStreamFrameError, StreamLimitExceededError,
};
use sakuya_stream_v1::receive_buffer::{StreamDataInput, StreamReceiveBuffer};
use sakuya_stream_v1::stream_end::{BeyondFinalSizeError, FinalSizeChangeError};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::application_error::ApplicationErrorCode;
use sakuya_wire_v1::frame::UndecidedLength;
use sakuya_wire_v1::frame::{reset_stream::ResetStreamFrame, stream::StreamFrame};
use sakuya_wire_v1::stream_id::StreamId;
use sakuya_wire_v1::transport_error::TransportErrorCode;

const STREAMS: usize = 2;

/// The reset facts of the receivers under test.
type Facts = dialect::Facts;

/// The events their termination policy observes.
pub(super) type Event = TerminationEvent<<Facts as RemoteResetFacts>::Change>;

/// The receiver under test.
pub(super) type Receiver = StreamReceiver<Parts, TestCloseCause, Facts>;

pub(super) fn v(value: u64) -> VarInt {
    VarInt::new(value).unwrap()
}

pub(super) fn code(value: u32) -> ApplicationErrorCode {
    ApplicationErrorCode::new(VarInt::from_u32(value))
}

fn byte_at(stream: usize, offset: u64) -> u8 {
    u8::try_from((offset * 3 + stream as u64 * 17 + 5) % 251).unwrap()
}

/// The Stream ID the frames state; the receivers do not look at it.
fn stream_id() -> VarIntField<StreamId> {
    VarIntField::shortest(StreamId::from_var_int(v(0)))
}

/// A STREAM frame with `data` at `offset`.
fn stream_frame(offset: u64, data: &[u8], fin: bool) -> StreamFrame<&[u8], UndecidedLength> {
    StreamFrame::new(
        stream_id(),
        Some(VarIntField::shortest(v(offset))),
        data,
        fin,
    )
    .unwrap()
}

/// A RESET_STREAM frame.
pub(super) fn reset_frame(value: u32, final_size: u64) -> ResetStreamFrame {
    ResetStreamFrame::new(
        stream_id(),
        VarIntField::shortest(code(value)),
        VarIntField::shortest(v(final_size)),
    )
}

fn content(stream: usize, offset: u64, len: u64) -> Bytes {
    (offset..offset + len)
        .map(|at| byte_at(stream, at))
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OnReset {
    Nothing,
    Destroy,
    Restrict {
        acceptance: Option<u64>,
        delivery: Option<u64>,
    },
}

/// A termination policy that only takes legal decisions. Both the policy and
/// the model ask [`Script::decide`], from their own view of the state.
#[derive(Clone, Copy, Debug)]
struct Script {
    on_stop_sent: Option<(Option<u64>, Option<u64>)>,
    on_reset: OnReset,
    suppress_on_complete: bool,
    abandon: u32,
}

/// The facts [`Script::decide`] reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PolicyFacts {
    final_size: Option<u64>,
    delivered: u64,
    /// The end of the prefix the peer still owes, once it reset the stream.
    owed: Option<u64>,
    acceptance: Option<u64>,
    delivery: Option<u64>,
    destroyed: bool,
    committed: bool,
    stop_sent: bool,
    reader_dropped: bool,
    failed: bool,
    stop_allowed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Keep,
    Destroy {
        reason: u32,
    },
    Restrict {
        acceptance: Option<u64>,
        delivery: Option<u64>,
        reason: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Choice {
    action: Action,
    stop: Option<u32>,
    presentation: Option<ResetPresentation>,
}

impl Script {
    fn decide(&self, event: Event, facts: &PolicyFacts) -> Choice {
        let mut choice = Choice {
            action: Action::Keep,
            stop: None,
            presentation: None,
        };
        match event {
            TerminationEvent::ReaderDropped if facts.stop_allowed => {
                choice.stop = Some(self.abandon);
            }
            TerminationEvent::DataComplete if self.suppress_on_complete => {
                choice.presentation = Some(ResetPresentation::Suppress);
            }
            TerminationEvent::StopSent => {
                if let Some((acceptance, delivery)) = self.on_stop_sent {
                    choice.action = restrict(acceptance, delivery, 1, facts);
                }
            }
            TerminationEvent::RemoteReset | TerminationEvent::ResetChanged(_) => {
                match self.on_reset {
                    OnReset::Nothing => {}
                    OnReset::Destroy => {
                        let cancelled = facts.stop_sent || facts.reader_dropped;
                        let owed = facts.owed.unwrap_or(0);
                        if !facts.destroyed
                            && !facts.failed
                            && (cancelled || facts.delivered >= owed || facts.committed)
                        {
                            choice.action = Action::Destroy { reason: 3 };
                        }
                    }
                    OnReset::Restrict {
                        acceptance,
                        delivery,
                    } => {
                        choice.action = restrict(acceptance, delivery, 2, facts);
                    }
                }
            }
            _ => {}
        }
        choice
    }
}

fn restrict(
    acceptance: Option<u64>,
    delivery: Option<u64>,
    reason: u32,
    facts: &PolicyFacts,
) -> Action {
    if facts.destroyed || facts.committed || facts.failed {
        return Action::Keep;
    }
    let cancelled = facts.stop_sent || facts.reader_dropped;
    let floor = match facts.owed {
        Some(owed) if !cancelled => owed,
        _ => 0,
    };
    let legal = |wanted: Option<u64>, current: Option<u64>| {
        wanted.map(|wanted| {
            let limit = wanted.max(floor);
            let limit = facts.final_size.map_or(limit, |size| limit.min(size));
            current.map_or(limit, |current| limit.min(current))
        })
    };
    Action::Restrict {
        acceptance: legal(acceptance, facts.acceptance),
        delivery: legal(delivery, facts.delivery),
        reason,
    }
}

/// The components: buffer, a fixed advertisement intent, and the script.
pub(super) struct Parts {
    buffer: FragmentedStreamReceiveBuffer,
    intent: AdvertisementIntent,
    script: Script,
}

impl StreamReceiveBuffer for Parts {
    type Chunk = Bytes;

    fn receive_data(&mut self, input: StreamDataInput) {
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

    fn read_into<T: BufMut + ?Sized>(&mut self, limit: VarInt, target: &mut T) -> usize {
        self.buffer.read_into(limit, target)
    }

    fn release_from(&mut self, end: VarInt) {
        self.buffer.release_from(end);
    }

    fn destroy(&mut self) {
        self.buffer.destroy();
    }
}

impl ReceiveFlowControlPolicy for Parts {
    fn on_receive_flow_event(&mut self, _: ReceiveFlowEvent, _: &ReceiveFlowView) {}

    fn advertisement_intent(&self) -> AdvertisementIntent {
        self.intent
    }
}

fn fixed(mode: BoundaryMode) -> Option<u64> {
    match mode {
        BoundaryMode::Following => None,
        BoundaryMode::Fixed(limit) => Some(limit.get()),
    }
}

impl ReceiveTerminationPolicy<Facts> for Parts {
    type Reason = u32;

    fn on_termination_event(
        &mut self,
        event: Event,
        view: &TerminationView<Facts>,
    ) -> TerminationDecision<u32> {
        let facts = PolicyFacts {
            final_size: view.final_size.map(VarInt::get),
            delivered: view.delivered_end.get(),
            owed: view.reset.map(|reset| reset.owed_end().get()),
            acceptance: fixed(view.acceptance),
            delivery: fixed(view.delivery),
            destroyed: view.destroyed,
            committed: view.read_result_committed,
            stop_sent: view.stop_sent,
            reader_dropped: view.reader_dropped,
            failed: view.connection_closed,
            stop_allowed: view.stop_allowed,
        };
        let choice = self.script.decide(event, &facts);
        let update =
            |limit: Option<u64>| limit.map_or(BoundaryUpdate::Keep, |l| BoundaryUpdate::Fix(v(l)));
        let action = match choice.action {
            Action::Keep => BoundaryAction::Keep,
            Action::Destroy { reason } => BoundaryAction::Destroy { reason },
            Action::Restrict {
                acceptance,
                delivery,
                reason,
            } => BoundaryAction::Restrict {
                acceptance: update(acceptance),
                delivery: update(delivery),
                reason,
            },
        };
        TerminationDecision {
            action,
            stop: choice.stop.map(code),
            reset_presentation: choice.presentation,
        }
    }
}

#[derive(Clone, Debug)]
enum Op {
    Honest {
        stream: usize,
        at: prop::sample::Index,
        len: u64,
    },
    Wild {
        stream: usize,
        offset: u64,
        len: u64,
        fin: bool,
    },
    Reset {
        stream: usize,
        code: u32,
        final_size: Option<u64>,
    },
    /// A reset that keeps the prefix `[0, owed)`.
    PartialReset {
        stream: usize,
        code: u32,
        final_size: Option<u64>,
        owed: u64,
    },
    ReadChunk {
        stream: usize,
        maximum: NonZeroUsize,
    },
    ReadInto {
        stream: usize,
        room: usize,
    },
    Stop {
        stream: usize,
        code: u32,
    },
    StopSent {
        stream: usize,
    },
    AbortReading {
        stream: usize,
        code: u32,
    },
    ReaderDropped {
        stream: usize,
    },
    ConnectionClosed {
        stream: usize,
    },
    OpenLimit {
        stream: usize,
        limit: u64,
    },
    RaiseConnection {
        limit: u64,
    },
    ReportRelease {
        stream: usize,
    },
    Blocked {
        stream: usize,
    },
}

fn op() -> impl Strategy<Value = Op> {
    let stream = 0..STREAMS;
    prop_oneof![
        12 => (stream.clone(), any::<prop::sample::Index>(), 0u64..48)
            .prop_map(|(stream, at, len)| Op::Honest { stream, at, len }),
        1 => (stream.clone(), 0u64..260, 0u64..48, any::<bool>())
            .prop_map(|(stream, offset, len, fin)| Op::Wild { stream, offset, len, fin }),
        1 => (stream.clone(), 1u32..3, prop::option::weighted(0.1, 0u64..260))
            .prop_map(|(stream, code, final_size)| Op::Reset { stream, code, final_size }),
        2 => (stream.clone(), 1u32..3, prop::option::weighted(0.1, 0u64..260), 0u64..240).prop_map(
            |(stream, code, final_size, owed)| if dialect::PARTIAL_RESETS {
                Op::PartialReset { stream, code, final_size, owed }
            } else {
                Op::Reset { stream, code, final_size }
            }
        ),
        6 => (stream.clone(), 1usize..40).prop_map(|(stream, maximum)| Op::ReadChunk {
            stream,
            maximum: NonZeroUsize::new(maximum).unwrap(),
        }),
        6 => (stream.clone(), 0usize..40).prop_map(|(stream, room)| Op::ReadInto { stream, room }),
        2 => (stream.clone(), 1u32..3).prop_map(|(stream, code)| Op::Stop { stream, code }),
        2 => stream.clone().prop_map(|stream| Op::StopSent { stream }),
        1 => (stream.clone(), 1u32..3)
            .prop_map(|(stream, code)| Op::AbortReading { stream, code }),
        1 => stream.clone().prop_map(|stream| Op::ReaderDropped { stream }),
        1 => stream.clone().prop_map(|stream| Op::ConnectionClosed { stream }),
        1 => (stream.clone(), 0u64..400).prop_map(|(stream, limit)| Op::OpenLimit { stream, limit }),
        1 => (0u64..800).prop_map(|limit| Op::RaiseConnection { limit }),
        2 => stream.clone().prop_map(|stream| Op::ReportRelease { stream }),
        1 => stream.prop_map(|stream| Op::Blocked { stream }),
    ]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    None,
    Pending(u32),
    Sent(u32),
}

impl Stop {
    fn code(self) -> Option<u32> {
        match self {
            Self::None => None,
            Self::Pending(code) | Self::Sent(code) => Some(code),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Phase {
    Live,
    Destroyed(Option<(u32, Event)>),
}

/// How far the connection's end has reached the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    Open,
    /// A frame violated the protocol; the connection has not closed yet.
    Violated,
    Closed,
}

/// A violation shared by the model and the frame methods under test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Violation {
    FinalSizeChanged(FinalSizeChangeError),
    BeyondFinalSize(BeyondFinalSizeError),
    FinalSizeBelowReceived(FinalSizeBelowReceivedError),
    StreamLimitExceeded(StreamLimitExceededError),
    ConnectionLimitExceeded {
        used: VarInt,
        increase: VarInt,
        limit: VarInt,
    },
    /// A violation of a rule that only some kinds of reset have.
    Extra(dialect::Extra),
}

impl Violation {
    fn connection_limit(source: RecordUsageError) -> Self {
        Self::ConnectionLimitExceeded {
            used: source.used(),
            increase: source.increase(),
            limit: source.limit(),
        }
    }

    fn from_stream_frame(error: OnStreamFrameError) -> Self {
        match error {
            OnStreamFrameError::FinalSizeChanged { source } => Self::FinalSizeChanged(source),
            OnStreamFrameError::BeyondFinalSize { source } => Self::BeyondFinalSize(source),
            OnStreamFrameError::FinalSizeBelowReceived { source } => {
                Self::FinalSizeBelowReceived(source)
            }
            OnStreamFrameError::StreamLimitExceeded { source } => Self::StreamLimitExceeded(source),
            OnStreamFrameError::ConnectionLimitExceeded { source } => {
                Self::connection_limit(source)
            }
        }
    }

    pub(super) fn from_reset_stream(error: OnResetStreamError) -> Self {
        match error {
            OnResetStreamError::FinalSizeChanged { source } => Self::FinalSizeChanged(source),
            OnResetStreamError::FinalSizeBelowReceived { source } => {
                Self::FinalSizeBelowReceived(source)
            }
            OnResetStreamError::StreamLimitExceeded { source } => Self::StreamLimitExceeded(source),
            OnResetStreamError::ConnectionLimitExceeded { source } => {
                Self::connection_limit(source)
            }
        }
    }
}

/// A read result that does not need the data.
#[derive(Clone, Copy, Debug)]
enum Settled {
    End,
    Wait,
}

impl Settled {
    fn outcome<T>(self) -> ReadOutcome<T> {
        match self {
            Self::End => ReadOutcome::End,
            Self::Wait => ReadOutcome::Wait,
        }
    }
}

/// A read error as the model predicts it.
#[derive(Clone, Debug, PartialEq)]
enum Expected {
    ReaderDropped,
    ConnectionClosed(LayerEndedError<TestCloseCause>),
    Reset {
        reset: Facts,
        complete: bool,
    },
    Abandoned(ApplicationErrorCode),
    Local {
        cause: LocalCause,
        reason: u32,
        trigger: Event,
        remote: Option<Facts>,
    },
}

/// Which local termination a read error reports.
#[derive(Clone, Copy, Debug, PartialEq)]
enum LocalCause {
    BufferDestroyed,
    DeliveryLimitReached,
    AcceptanceLimitReached,
}

/// The model's view of a read error of the stream receiver.
fn observed(error: ReadError<u32, TestCloseCause, Facts>) -> Expected {
    match error {
        ReadError::Unavailable { .. } => Expected::ReaderDropped,
        ReadError::LayerEnded { source } => Expected::ConnectionClosed(source),
        ReadError::Reset { reset, complete } => Expected::Reset { reset, complete },
        ReadError::Abandoned { code } => Expected::Abandoned(code),
        ReadError::BufferDestroyed {
            reason,
            trigger,
            remote,
        } => Expected::Local {
            cause: LocalCause::BufferDestroyed,
            reason,
            trigger,
            remote,
        },
        ReadError::DeliveryLimitReached {
            reason,
            trigger,
            remote,
        } => Expected::Local {
            cause: LocalCause::DeliveryLimitReached,
            reason,
            trigger,
            remote,
        },
        ReadError::AcceptanceLimitReached {
            reason,
            trigger,
            remote,
        } => Expected::Local {
            cause: LocalCause::AcceptanceLimitReached,
            reason,
            trigger,
            remote,
        },
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Reading {
    Open,
    End,
    Error(Expected),
    Dropped { committed: bool },
}

#[derive(Clone, Copy, Debug)]
struct Limit {
    at: u64,
    reason: u32,
    trigger: Event,
}

#[derive(Clone, Copy, Debug)]
struct Reset {
    code: u32,
    final_size: u64,
    /// The end of the prefix the peer still owes.
    owed: u64,
    plain: bool,
}

impl Reset {
    fn remote(self) -> Facts {
        dialect::facts(self.code, self.final_size, self.owed, self.plain)
    }
}

struct Model {
    total: u64,
    script: Script,
    held: Vec<bool>,
    /// How far payload arrived without a gap while it was kept.
    received_end: u64,
    delivered: u64,
    accounted: u64,
    final_size: Option<u64>,
    reset: Option<Reset>,
    frozen: Option<PeerReceiveState<Facts>>,
    stop: Stop,
    acceptance: Option<Limit>,
    delivery: Option<Limit>,
    presentation: ResetPresentation,
    phase: Phase,
    link: Link,
    reading: Reading,
    data_complete_notified: bool,
    opened_limit: u64,
    released: u64,
}

#[derive(Debug, Default)]
struct ModelConnection {
    limit: u64,
    used: u64,
    released: u64,
}

fn script() -> impl Strategy<Value = Script> {
    let limit = prop::option::of(0u64..240);
    let on_reset = prop_oneof![
        3 => Just(OnReset::Nothing),
        1 => Just(OnReset::Destroy),
        2 => (limit.clone(), limit.clone())
            .prop_map(|(acceptance, delivery)| OnReset::Restrict { acceptance, delivery }),
    ];
    (
        prop::option::of((limit.clone(), limit)),
        on_reset,
        any::<bool>(),
    )
        .prop_map(|(on_stop_sent, on_reset, suppress_on_complete)| Script {
            on_stop_sent,
            on_reset,
            suppress_on_complete,
            abandon: 9,
        })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 3000,
        max_shrink_iters: 6000,
        ..ProptestConfig::default()
    })]

    #[test]
    fn receiver_follows_the_model(
        ops in prop::collection::vec(op(), 0..70),
        script in script(),
        totals in [0u64..240, 0u64..240],
        extra in [0u64..300, 0u64..40],
        connection_extra in 0u64..500,
        target in 0u64..500,
    ) {
        let limits = [totals[0] + extra[0], totals[1] + extra[1]];
        run(
            &ops,
            script,
            totals,
            limits,
            totals[0] + totals[1] + connection_extra,
            target,
        );
    }

    /// Tight limits make flow-control violations common.
    #[test]
    fn receiver_follows_the_model_under_tight_limits(
        ops in prop::collection::vec(op(), 0..50),
        script in script(),
        totals in [0u64..240, 0u64..240],
        limits in [0u64..120, 0u64..120],
        connection_limit in 0u64..160,
    ) {
        run(&ops, script, totals, limits, connection_limit, 0);
    }
}

/// The reason the tests close connections for.
fn close_reason() -> CloseReason<TestCloseCause> {
    CloseReason::Peer(ImmediateClose::Transport(TransportImmediateClose {
        code: TransportErrorCode::PROTOCOL_VIOLATION,
        frame_type: Some(VarInt::from(0x08u8)),
        reason_phrase: Bytes::from_static(b"bad stream"),
    }))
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
