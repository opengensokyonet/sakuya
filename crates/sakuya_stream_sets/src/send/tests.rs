//! The stream sender with [`LocalReset`] targets: writing, close and
//! `RESET_STREAM`, end frames, terminal states and both policy contracts.
use super::termination::ResetOnAbandonTermination;
use super::test_support::{
    Action, CODE, Connection, DirectOnly, EXHAUSTED_CODE, OTHER_CODE, Options, RecordingFlow,
    Reservation, ScriptedTermination, TestCloseCause, TestSender, close_reason, code,
    completing_sender, direct, direct_sender, due_end_frame, end_commits, expose, keep,
    new_connection, options, send_end, source, stream, v, write_all, written,
};
use super::*;
use bytes::{Buf, Bytes};
use core::ops::Range;
use sakuya_stream_v1::connection::{
    CloseReason, ImmediateClose, LayerEnd, LayerEndedError, TransportImmediateClose,
};
use sakuya_stream_v1::connection_send_credit::AtomicConnectionCreditReservation;
use sakuya_stream_v1::send::composition::SendComposition;
use sakuya_stream_v1::send::finish::{
    CloseError, ProtocolTerminalError, ResetError, ResetWithFinalSizeError,
};
use sakuya_stream_v1::send::flow_control::{FullCeilingAdmission, StreamCreditEvent};
use sakuya_stream_v1::send::local_reset::LocalReset;
use sakuya_stream_v1::send::termination::{
    FinalSizeRequest, SendTerminationContext, SendTerminationEvent, SendTerminationPolicy,
    TerminationAction,
};
use sakuya_stream_v1::send::write::{FlushError, WriteError, WriteOutcome, WriteWait};
use sakuya_stream_v1::send_buffer::covered_bytes::CoveredBytes;
use sakuya_stream_v1::send_buffer::offset_map::OffsetMapStreamSendBuffer;
use sakuya_stream_v1::send_buffer::visibility::FinalSizeBelowExposureError;
use sakuya_stream_v1::send_buffer::{
    AppendError, ApplyResetError, DestinationChanges, ExposedContent,
    FinalSizeBeyondWrittenEndError, ResetRetention,
};
use sakuya_stream_v1::send_options::destination::{AnyActiveLinkPath, Unfulfilled};
use sakuya_stream_v1::stream_end::{
    BeyondFinalSizeError, FinalSizeChangeError, ResetCodeChangeError,
};
use sakuya_var_int::VarIntWidth;
use std::sync::Arc;

mod lending;
mod reset_reason;

const APPLICATION_RESET: StreamResetError = StreamResetError::Local {
    reset_code: CODE,
    initiated_by: EndSource::Application,
};

/// A sender whose policy answers events with `script`.
fn scripted_sender<S>(
    connection: &Arc<Connection>,
    peer_stream_limit: u32,
    script: S,
) -> TestSender<S, LocalReset>
where
    S: FnMut(&SendTerminationEvent, &SendTerminationContext) -> Action<LocalReset>,
{
    super::test_support::scripted_sender(connection, peer_stream_limit, script)
}

/// A sender whose policy never acts.
fn test_sender(
    connection: &Arc<Connection>,
    peer_stream_limit: u32,
) -> TestSender<
    impl FnMut(&SendTerminationEvent, &SendTerminationContext) -> Action<LocalReset>,
    LocalReset,
> {
    scripted_sender(connection, peer_stream_limit, keep)
}

/// A sender over the default composition.
#[allow(clippy::type_complexity)] // the composition written out
fn default_sender(
    connection: &Arc<Connection>,
    peer_stream_limit: u32,
) -> StreamSender<
    SendComposition<
        OffsetMapStreamSendBuffer<
            Bytes,
            AtomicConnectionCreditReservation,
            SendOptions<Urgency, AnyActiveLinkPath>,
        >,
        FullCeilingAdmission,
        ResetOnAbandonTermination,
    >,
    Connection,
    TestCloseCause,
> {
    super::test_support::default_sender(connection, peer_stream_limit)
}

/// A narrowing policy: on `STOP_SENDING`, the write limit end becomes `end`.
fn narrow_on_stop_sending(
    end: u32,
) -> impl FnMut(&SendTerminationEvent, &SendTerminationContext) -> Action<LocalReset> {
    super::test_support::narrow_on_stop_sending(end)
}

// ---------------------------------------------------------------------------
// Write flow

/// Input and stream limit allow 1000 bytes, the policy grants
/// 600 and the connection has 400 left; 400 are appended with their
/// reservation, the guard settles 400, and the input keeps the rest.
#[test]
fn write_takes_the_reserved_part_of_the_grant() {
    let connection = new_connection(400);
    let mut sender = test_sender(&connection, 1000);
    sender.composition.flow_control.grant_cap = Some(v(600));

    let mut input = source(1000);
    assert_eq!(sender.write(&mut input, &options()).unwrap(), written(400));
    assert_eq!(input.remaining(), 600);
    assert_eq!(sender.written_end(), v(400));
    assert_eq!(
        (connection.reserved(), connection.committed()),
        (v(400), v(0))
    );

    let flow = &sender.composition.flow_control;
    assert_eq!(flow.settlements, [(v(600), Some(v(400)))]);
    let attempt = flow.attempts[0];
    assert_eq!(
        (
            attempt.requested,
            attempt.ceiling,
            attempt.connection_available
        ),
        (v(1000), v(1000), v(400))
    );
    assert_eq!(
        sender.composition.termination.events,
        [SendTerminationEvent::DataAppended {
            appended_range: v(0)..v(400),
        }]
    );
}

#[test]
fn write_without_connection_credit_waits_and_consumes_nothing() {
    let connection = new_connection(0);
    let mut sender = test_sender(&connection, 1000);
    let mut input = source(100);
    assert_eq!(
        sender.write(&mut input, &options()).unwrap(),
        WriteOutcome::Wait(WriteWait::ConnectionCredit)
    );
    assert_eq!(input.remaining(), 100);
    assert_eq!(sender.written_end(), v(0));
    assert_eq!(
        sender.composition.flow_control.settlements,
        [(v(100), None)]
    );
    assert!(sender.composition.termination.events.is_empty());

    connection.on_max_data(v(60));
    assert_eq!(sender.write(&mut input, &options()).unwrap(), written(60));
    assert_eq!(input.remaining(), 40);
}

#[test]
fn write_at_the_stream_limit_waits_after_consulting_the_policy() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 100);
    write_all(&mut sender, 100);
    let mut input = source(10);
    assert_eq!(
        sender.write(&mut input, &options()).unwrap(),
        WriteOutcome::Wait(WriteWait::StreamCredit)
    );
    assert_eq!(input.remaining(), 10);
    let attempt = *sender.composition.flow_control.attempts.last().unwrap();
    assert_eq!((attempt.stream_available, attempt.ceiling), (v(0), v(0)));
    assert!(attempt.is_stream_limited());
}

#[test]
fn write_waits_when_the_policy_admits_nothing() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    sender.composition.flow_control.admit_nothing = true;
    let mut input = source(10);
    assert_eq!(
        sender.write(&mut input, &options()).unwrap(),
        WriteOutcome::Wait(WriteWait::Admission)
    );
    assert_eq!(input.remaining(), 10);
    assert_eq!(connection.reserved(), v(0));
}

#[test]
fn write_accepts_a_prefix_of_a_chained_source() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 5);
    let mut input = Bytes::from_static(b"abc").chain(Bytes::from_static(b"defg"));
    assert_eq!(sender.write(&mut input, &options()).unwrap(), written(5));
    assert_eq!(input.chunk(), b"fg");
}

#[test]
#[should_panic(expected = "1: a grant of 11 bytes exceeds the ceiling 10")]
fn grant_beyond_the_ceiling_is_a_policy_violation() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 100);
    sender.composition.flow_control.over_grant = true;
    let mut input = source(10);
    let _ = sender.write(&mut input, &options());
}

#[test]
#[should_panic(expected = "for another attempt")]
fn guard_for_another_attempt_is_a_policy_violation() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 100);
    sender.composition.flow_control.foreign_attempt = true;
    let mut input = source(10);
    let _ = sender.write(&mut input, &options());
}

/// A buffer with a fixed written end for testing admission.
struct StubBuffer(VarInt);

impl StreamSendBuffer<Bytes, Reservation, Options> for StubBuffer {
    fn written_end(&self) -> VarInt {
        self.0
    }

    fn exposure_end(&self) -> VarInt {
        VarInt::ZERO
    }

    fn append(
        &mut self,
        data: CoveredBytes<Bytes, Reservation, Options>,
    ) -> Result<(), AppendError<Bytes, Reservation, Options>> {
        Err(AppendError::WrittenEndOverflow {
            written_end: VarInt::MAX,
            data,
        })
    }

    fn apply_reset(&mut self, _: ResetRetention) -> Result<(), ApplyResetError> {
        Ok(())
    }

    fn expose_usage_through(
        &mut self,
        _: VarInt,
        _: ExposedContent,
    ) -> Result<VarInt, ExposeUsageError> {
        Ok(VarInt::ZERO)
    }

    fn destinations(&self) -> Vec<AnyActiveLinkPath> {
        Vec::new()
    }

    fn next(&self, _: &AnyActiveLinkPath) -> Option<NextSegment<'_, Options>> {
        None
    }

    fn select(&mut self, _: &AnyActiveLinkPath, _: usize) -> Option<SelectedData<Bytes>> {
        None
    }

    fn on_acknowledged(&mut self, _: Range<VarInt>) -> Vec<AnyActiveLinkPath> {
        Vec::new()
    }

    fn on_lost(&mut self, _: Range<VarInt>) -> DestinationChanges<AnyActiveLinkPath> {
        DestinationChanges::default()
    }

    fn on_unfulfilled(
        &mut self,
        _: &AnyActiveLinkPath,
        _: Unfulfilled,
    ) -> DestinationChanges<AnyActiveLinkPath> {
        DestinationChanges::default()
    }
}

/// At the largest stream offset a write fails before it consumes input;
/// growth of the peer's limit cannot help.
#[test]
fn write_at_the_largest_offset_is_a_permanent_error() {
    let connection = new_connection(1000);
    let mut sender = StreamSender::<_, _, LocalReset>::new(
        stream(),
        VarInt::MAX,
        SendComposition::new(
            StubBuffer(VarInt::MAX),
            RecordingFlow::default(),
            ScriptedTermination::new(keep),
        ),
        Arc::clone(&connection),
    );
    let mut input = source(10);
    assert!(matches!(
        sender.write(&mut input, &options()),
        Err(WriteError::StreamSizeExhausted)
    ));
    assert_eq!(input.remaining(), 10);
    assert!(sender.composition.flow_control.attempts.is_empty());
    assert_eq!(connection.reserved(), VarInt::ZERO);
    // Empty input still succeeds with zero bytes.
    assert_eq!(
        sender.write(&mut Bytes::new(), &options()).unwrap(),
        written(0)
    );
}

#[test]
fn terminal_state_needs_a_committed_end() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    assert_eq!(
        sender.enter_terminal_state(SendTerminalState::DataRecvd),
        Err(EnterTerminalStateError::EndNotCommitted)
    );
    assert_eq!(sender.terminal_state(), None);
    sender.close().unwrap();
    // The committed close is not enough: its FIN must have been sent.
    assert_eq!(
        sender.enter_terminal_state(SendTerminalState::DataRecvd),
        Err(EnterTerminalStateError::DataRecvdEndNotSent)
    );
    assert_eq!(sender.terminal_state(), None);
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Fin(_)));
    sender
        .enter_terminal_state(SendTerminalState::DataRecvd)
        .unwrap();
    // Only the first terminal state is kept.
    sender
        .enter_terminal_state(SendTerminalState::DataRecvd)
        .unwrap();
    assert_eq!(sender.terminal_state(), Some(SendTerminalState::DataRecvd));
}

#[test]
fn reset_recvd_needs_a_committed_reset() {
    let connection = new_connection(1000);

    // Closed and never reset: neither before nor after Data Recvd.
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 10);
    sender.close().unwrap();
    let events = sender.composition.termination.events.len();
    assert_eq!(
        sender.enter_terminal_state(SendTerminalState::ResetRecvd),
        Err(EnterTerminalStateError::ResetNotCommitted)
    );
    assert_eq!(sender.terminal_state(), None);
    assert_eq!(sender.composition.termination.events.len(), events);
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Fin(_)));
    sender
        .enter_terminal_state(SendTerminalState::DataRecvd)
        .unwrap();
    assert_eq!(
        sender.enter_terminal_state(SendTerminalState::ResetRecvd),
        Err(EnterTerminalStateError::ResetNotCommitted)
    );
    assert_eq!(sender.terminal_state(), Some(SendTerminalState::DataRecvd));

    // A reset that replaced a close can be acknowledged.
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 10);
    sender.close().unwrap();
    sender.reset(CODE).unwrap();
    // The committed reset is not enough: its RESET_STREAM must have been
    // sent.
    assert_eq!(
        sender.enter_terminal_state(SendTerminalState::ResetRecvd),
        Err(EnterTerminalStateError::ResetStreamNotSent)
    );
    assert_eq!(sender.terminal_state(), None);
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Reset(_)));
    sender
        .enter_terminal_state(SendTerminalState::ResetRecvd)
        .unwrap();
    assert_eq!(sender.terminal_state(), Some(SendTerminalState::ResetRecvd));
}

/// After a plain reset, Data Recvd needs the FIN sent before: a
/// `RESET_STREAM` does not let the peer learn that all data arrived.
#[test]
fn data_recvd_after_a_plain_reset_needs_the_fin() {
    let connection = new_connection(1000);

    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 10);
    sender.close().unwrap();
    sender.reset(CODE).unwrap();
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Reset(_)));
    assert_eq!(
        sender.enter_terminal_state(SendTerminalState::DataRecvd),
        Err(EnterTerminalStateError::DataRecvdEndNotSent)
    );
    assert_eq!(sender.terminal_state(), None);

    // FIN sent, then reset: all data with the FIN acknowledged.
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 10);
    sender.close().unwrap();
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Fin(_)));
    sender.reset(CODE).unwrap();
    sender
        .enter_terminal_state(SendTerminalState::DataRecvd)
        .unwrap();
    assert_eq!(sender.terminal_state(), Some(SendTerminalState::DataRecvd));
}

// ---------------------------------------------------------------------------
// End frames

/// The FIN carries no data, the final size as its offset and the FIN bit,
/// and leaves its Length field to the packet writer.
#[test]
fn the_guard_gives_the_fin_of_a_close_once() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 100);
    assert!(due_end_frame(&mut sender).is_none(), "input is open");
    sender.close().unwrap();

    let Some(StreamEndFrame::Fin(fin)) = due_end_frame(&mut sender) else {
        panic!("the FIN is due");
    };
    assert_eq!(fin.stream_id().get(), stream());
    assert_eq!(fin.data_offset(), v(100));
    assert!(fin.fin());
    assert!(fin.data().is_empty());
    let fin = fin.into_without_length();
    assert_eq!(fin.type_value(), v(0x0d));

    // Dropping the guard changes nothing.
    {
        let prepared = sender.prepare_end_frame().unwrap();
        assert!(matches!(*prepared, StreamEndFrame::Fin(_)));
    }
    assert!(due_end_frame(&mut sender).is_some());
    assert_eq!(connection.committed(), VarInt::ZERO);
    assert_eq!(sender.exposure_end(), VarInt::ZERO);

    // Exposing commits the credit up to the final size once.
    let prepared = sender.prepare_end_frame().unwrap();
    assert_eq!(prepared.expose(), v(100));
    assert_eq!(connection.committed(), v(100));
    assert_eq!(sender.exposure_end(), v(100));
    assert!(due_end_frame(&mut sender).is_none());

    // A FIN at offset zero states no Offset field.
    let mut empty = test_sender(&connection, 1000);
    empty.close().unwrap();
    let Some(StreamEndFrame::Fin(fin)) = due_end_frame(&mut empty) else {
        panic!("the FIN is due");
    };
    assert_eq!(fin.offset(), None);
}

/// A reset gives its `RESET_STREAM` in the shortest encodings, once: the
/// same request again gives nothing.
#[test]
fn the_guard_gives_the_reset_frame_once() {
    let connection = new_connection(10_000);
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 1000);
    sender.reset_with_final_size(CODE, v(900)).unwrap();

    let Some(StreamEndFrame::Reset(frame)) = due_end_frame(&mut sender) else {
        panic!("RESET_STREAM is due");
    };
    assert_eq!(frame.stream_id().get(), stream());
    assert_eq!(frame.application_error_code().get(), CODE);
    assert_eq!(frame.final_size().get(), v(900));
    assert_eq!(frame.final_size().width(), VarIntWidth::Two);
    assert_eq!(send_end(&mut sender), StreamEndFrame::Reset(frame));
    assert!(due_end_frame(&mut sender).is_none());

    sender.reset(CODE).unwrap();
    assert!(due_end_frame(&mut sender).is_none());
}

/// A reset replaces a close: the reset frame is due whether or not the FIN
/// was exposed, and the FIN is not due after it.
#[test]
fn a_reset_that_replaces_a_close_gives_the_reset_frame() {
    let connection = new_connection(1000);
    for fin_exposed in [false, true] {
        let mut sender = test_sender(&connection, 1000);
        write_all(&mut sender, 100);
        sender.close().unwrap();
        if fin_exposed {
            assert!(matches!(send_end(&mut sender), StreamEndFrame::Fin(_)));
        }
        sender.reset(CODE).unwrap();
        assert!(matches!(send_end(&mut sender), StreamEndFrame::Reset(_)));
        assert!(due_end_frame(&mut sender).is_none());
    }
}

/// No end frame is due while input is open, once a terminal state is
/// entered or after the connection closed.
#[test]
fn no_end_frame_is_due_in_a_terminal_state_or_after_the_connection_closed() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    assert!(due_end_frame(&mut sender).is_none());
    sender.close().unwrap();
    send_end(&mut sender);
    sender
        .enter_terminal_state(SendTerminalState::DataRecvd)
        .unwrap();
    assert!(due_end_frame(&mut sender).is_none());

    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 10);
    sender.reset(CODE).unwrap();
    assert!(due_end_frame(&mut sender).is_some());
    sender.on_layer_ended(LayerEnd::ConnectionClosed(close_reason()));
    assert!(due_end_frame(&mut sender).is_none());
}

/// Exposing an end frame reports the grown exposure end to both policies.
#[test]
fn exposing_an_end_frame_reports_the_exposure() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 100);
    sender.close().unwrap();
    send_end(&mut sender);
    assert_eq!(
        sender.composition.flow_control.events.last(),
        Some(&StreamCreditEvent::FirstExposed {
            exposure_end: v(100)
        })
    );
    assert_eq!(
        sender.composition.termination.events.last(),
        Some(&SendTerminationEvent::FirstExposed {
            exposure_end: v(100)
        })
    );
}

/// A reservation the sender's buffer still holds is released when the sender
/// is dropped, and one that was exposed stays committed.
#[test]
fn dropping_the_sender_releases_unexposed_credit() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 300);
    expose(&mut sender, 100);
    assert_eq!(
        (connection.reserved(), connection.committed()),
        (v(200), v(100))
    );
    drop(sender);
    assert_eq!(
        (connection.reserved(), connection.committed()),
        (v(0), v(100))
    );
    assert_eq!(connection.available(), v(900));
}

// ---------------------------------------------------------------------------
// Empty input and flush

/// A state, a sender in it, and the expected empty-write and flush results.
type Row<S> = (
    &'static str,
    S,
    Result<(), &'static str>,
    Result<(), FlushError<TestCloseCause>>,
);

/// Empty input and flush, one row per state.
#[test]
fn empty_input_and_flush_table() {
    let connection = new_connection(10_000);
    // One script type for every row, so that the rows share a type.
    let sender = |peer_stream_limit| {
        scripted_sender(&connection, peer_stream_limit, narrow_on_stop_sending(100))
    };

    let open = sender(1000);

    let mut no_credit = sender(0);
    no_credit.composition.flow_control.admit_nothing = true;

    let mut limited = sender(1000);
    write_all(&mut limited, 100);
    limited.on_stop_sending(CODE);
    assert_eq!(limited.write_limit_end(), Some(v(100)));

    let mut closed = sender(1000);
    write_all(&mut closed, 10);
    closed.close().unwrap();

    let mut reset = sender(1000);
    write_all(&mut reset, 10);
    reset.reset(CODE).unwrap();

    let mut reset_delivered = sender(1000);
    reset_delivered.reset(CODE).unwrap();
    assert!(matches!(
        send_end(&mut reset_delivered),
        StreamEndFrame::Reset(_)
    ));
    reset_delivered
        .enter_terminal_state(SendTerminalState::ResetRecvd)
        .unwrap();

    let mut connection_closed = sender(1000);
    connection_closed.on_layer_ended(LayerEnd::ConnectionClosed(close_reason()));

    let rows: Vec<Row<_>> = vec![
        ("open", open, Ok(()), Ok(())),
        ("credit or admission short", no_credit, Ok(()), Ok(())),
        ("write limit reached", limited, Ok(()), Ok(())),
        ("closed", closed, Err("closed"), Ok(())),
        (
            "reset",
            reset,
            Err("reset"),
            Err(FlushError::Reset {
                source: APPLICATION_RESET,
            }),
        ),
        (
            "reset, nothing left to deliver",
            reset_delivered,
            Err("reset"),
            Err(FlushError::Reset {
                source: APPLICATION_RESET,
            }),
        ),
        (
            "connection closed",
            connection_closed,
            Err("connection closed"),
            Err(FlushError::LayerEnded {
                source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason())),
            }),
        ),
    ];
    for (state, mut sender, empty_write, flush) in rows {
        let written_end = sender.written_end();
        let reserved = connection.reserved();
        let attempts = sender.composition.flow_control.attempts.len();
        let events = sender.composition.termination.events.len();

        let result = sender.write(&mut Bytes::new(), &options());
        let result = match result {
            Ok(outcome) => {
                assert_eq!(outcome, written(0), "{state}");
                Ok(())
            }
            Err(WriteError::Closed) => Err("closed"),
            Err(WriteError::Reset {
                source: APPLICATION_RESET,
            }) => Err("reset"),
            Err(WriteError::LayerEnded { .. }) => Err("connection closed"),
            Err(error) => panic!("{state}: unexpected {error:?}"),
        };
        assert_eq!(result, empty_write, "{state}: empty write");
        assert_eq!(sender.flush(), flush, "{state}: flush");

        // Empty input asks for nothing and reports nothing.
        assert_eq!(sender.written_end(), written_end, "{state}");
        assert_eq!(connection.reserved(), reserved, "{state}");
        assert_eq!(
            sender.composition.flow_control.attempts.len(),
            attempts,
            "{state}"
        );
        assert_eq!(
            sender.composition.termination.events.len(),
            events,
            "{state}"
        );
    }
}

/// A received `STOP_SENDING` that the policy has not answered does not make
/// writes or flushes fail.
#[test]
fn unanswered_stop_sending_leaves_writes_open() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    sender.on_stop_sending(CODE);
    assert_eq!(sender.stop_sending_code(), Some(CODE));
    write_all(&mut sender, 10);
    assert_eq!(sender.flush(), Ok(()));
}

// ---------------------------------------------------------------------------
// Error check order

#[test]
fn write_errors_follow_the_check_order() {
    let connection = new_connection(1000);

    // Connection closed before reset.
    let mut sender = test_sender(&connection, 1000);
    sender.reset(CODE).unwrap();
    sender.on_layer_ended(LayerEnd::ConnectionClosed(close_reason()));
    assert!(matches!(
        sender.write(&mut source(1), &options()),
        Err(WriteError::LayerEnded { .. })
    ));

    // Reset before closed, when a reset replaced a close.
    let mut sender = test_sender(&connection, 1000);
    sender.close().unwrap();
    sender.reset(CODE).unwrap();
    assert!(matches!(
        sender.write(&mut source(1), &options()),
        Err(WriteError::Reset {
            source: APPLICATION_RESET
        })
    ));

    // A close before the write limit, when both apply.
    let mut sender = scripted_sender(&connection, 1000, narrow_on_stop_sending(0));
    sender.on_stop_sending(CODE);
    sender.close().unwrap();
    assert!(matches!(
        sender.write(&mut source(1), &options()),
        Err(WriteError::Closed)
    ));

    // The write limit before temporary admission: no attempt is made.
    let mut sender = scripted_sender(&connection, 0, narrow_on_stop_sending(0));
    sender.on_stop_sending(CODE);
    let error = sender.write(&mut source(1), &options()).unwrap_err();
    let WriteError::WriteLimitReached {
        write_limit_end,
        reason,
    } = error
    else {
        panic!("unexpected {error:?}");
    };
    assert_eq!((write_limit_end, *reason), (v(0), "stopped"));
    assert!(sender.composition.flow_control.attempts.is_empty());
}

#[test]
fn close_errors_follow_the_check_order() {
    let connection = new_connection(10_000);
    let mut sender = test_sender(&connection, 1000);
    sender.reset(CODE).unwrap();
    assert_eq!(
        sender.close(),
        Err(CloseError::AlreadyReset {
            source: APPLICATION_RESET
        })
    );
    sender.on_layer_ended(LayerEnd::ConnectionClosed(close_reason()));
    assert_eq!(
        sender.close(),
        Err(CloseError::LayerEnded {
            source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason()))
        })
    );
}

#[test]
fn reset_errors_follow_the_check_order() {
    let connection = new_connection(1000);

    // A conflict with the fixed target is reported before the terminal state.
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 100);
    sender.reset(CODE).unwrap();
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Reset(_)));
    sender
        .enter_terminal_state(SendTerminalState::ResetRecvd)
        .unwrap();
    assert!(matches!(
        sender.reset(OTHER_CODE),
        Err(ResetError::ErrorCodeConflict { .. })
    ));
    assert!(matches!(
        sender.reset_with_final_size(OTHER_CODE, v(5)),
        Err(ResetWithFinalSizeError::ErrorCodeConflict { .. })
    ));
    assert!(matches!(
        sender.reset_with_final_size(CODE, v(5)),
        Err(ResetWithFinalSizeError::FinalSizeConflictsWithReset { .. })
    ));
    assert_eq!(
        sender.reset(CODE),
        Ok(()),
        "an identical target is a no-op even in a terminal state"
    );

    // The terminal state before an invalid final size.
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 100);
    sender.close().unwrap();
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Fin(_)));
    sender
        .enter_terminal_state(SendTerminalState::DataRecvd)
        .unwrap();
    assert!(matches!(
        sender.reset_with_final_size(CODE, v(90)),
        Err(ResetWithFinalSizeError::FinalSizeConflictsWithClose { .. })
    ));
    assert_eq!(
        sender.reset_with_final_size(CODE, v(100)),
        Err(ResetWithFinalSizeError::ProtocolTerminal {
            source: ProtocolTerminalError::check(Some(SendTerminalState::DataRecvd)).unwrap_err(),
        })
    );

    // Failed requests change nothing and never reach the policy.
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 100);
    assert_eq!(
        sender.reset_with_final_size(CODE, v(2000)),
        Err(ResetWithFinalSizeError::FinalSizeBeyondWrittenEnd {
            source: FinalSizeBeyondWrittenEndError::check(v(2000), v(100)).unwrap_err(),
        })
    );
    assert_eq!(sender.end_state(), SendEndState::Open);
    assert!(sender.composition.termination.completions.is_empty());
    assert_eq!(end_commits(&sender), 0);
}

// ---------------------------------------------------------------------------
// State transitions, idempotence and conflicts

/// State transitions, idempotence and conflicts, row by row.
#[test]
fn state_transition_table() {
    let connection = new_connection(10_000);

    // Close, then close again: success without a new action.
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 100);
    sender.close().unwrap();
    sender.close().unwrap();
    assert_eq!(end_commits(&sender), 1);
    assert_eq!(
        sender.end_state(),
        SendEndState::Closed {
            final_size: v(100),
            source: EndSource::Application,
        }
    );

    // Reset, then the identical target: a no-op, also in a terminal state.
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 100);
    expose(&mut sender, 80);
    sender.reset(CODE).unwrap();
    let target = sender.end_state();
    assert_eq!(
        target,
        SendEndState::Reset {
            target: LocalReset {
                error_code: CODE,
                final_size: v(80),
            },
            source: EndSource::Application,
        }
    );
    sender.reset(CODE).unwrap();
    sender.reset_with_final_size(CODE, v(80)).unwrap();
    assert_eq!(end_commits(&sender), 1);
    assert_eq!(sender.composition.termination.completions.len(), 1);

    // A different error code or final size conflicts: the content of a
    // RESET_STREAM does not change.
    assert_eq!(
        sender.reset(OTHER_CODE),
        Err(ResetError::ErrorCodeConflict {
            source: ResetCodeChangeError::check(CODE, OTHER_CODE).unwrap_err(),
        })
    );
    assert_eq!(
        sender.reset_with_final_size(CODE, v(90)),
        Err(ResetWithFinalSizeError::FinalSizeConflictsWithReset {
            source: FinalSizeChangeError::check(v(80), v(90)).unwrap_err(),
        })
    );
    assert_eq!(sender.end_state(), target);
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Reset(_)));
    sender
        .enter_terminal_state(SendTerminalState::ResetRecvd)
        .unwrap();
    sender.reset(CODE).unwrap();
    assert_eq!(sender.end_state(), target);
    assert_eq!(end_commits(&sender), 1);

    // Close, then reset: legal, keeping the fixed final size.
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 100);
    sender.close().unwrap();
    sender.reset(CODE).unwrap();
    assert_eq!(
        sender.end_state(),
        SendEndState::Reset {
            target: LocalReset {
                error_code: CODE,
                final_size: v(100),
            },
            source: EndSource::Application,
        }
    );
    assert!(sender.composition.termination.completions.is_empty());
    let mut closed = test_sender(&connection, 1000);
    write_all(&mut closed, 100);
    closed.close().unwrap();
    assert_eq!(
        closed.reset_with_final_size(CODE, v(90)),
        Err(ResetWithFinalSizeError::FinalSizeConflictsWithClose {
            source: FinalSizeChangeError::check(v(100), v(90)).unwrap_err(),
        })
    );

    // Reset, then close: an error.
    assert_eq!(
        sender.close(),
        Err(CloseError::AlreadyReset {
            source: APPLICATION_RESET
        })
    );

    // A terminal state after complete delivery takes no new reset.
    assert!(matches!(send_end(&mut closed), StreamEndFrame::Fin(_)));
    closed
        .enter_terminal_state(SendTerminalState::DataRecvd)
        .unwrap();
    assert_eq!(
        closed.reset(CODE),
        Err(ResetError::ProtocolTerminal {
            source: ProtocolTerminalError::check(Some(SendTerminalState::DataRecvd)).unwrap_err(),
        })
    );
    assert_eq!(closed.close(), Ok(()));

    // A closed connection fails every new call, ahead of no-ops and empty
    // input.
    sender.on_layer_ended(LayerEnd::ConnectionClosed(close_reason()));
    assert_eq!(
        sender.reset(CODE),
        Err(ResetError::LayerEnded {
            source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason()))
        })
    );
    assert_eq!(
        sender.close(),
        Err(CloseError::LayerEnded {
            source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason()))
        })
    );
    assert!(matches!(
        sender.write(&mut Bytes::new(), &options()),
        Err(WriteError::LayerEnded { .. })
    ));
    assert_eq!(
        sender.flush(),
        Err(FlushError::LayerEnded {
            source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason()))
        })
    );
    closed.on_layer_ended(LayerEnd::ConnectionClosed(close_reason()));
    assert_eq!(
        closed.close(),
        Err(CloseError::LayerEnded {
            source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason()))
        })
    );
}

#[test]
fn connection_closed_error_carries_the_first_reason() {
    let connection = new_connection(10_000);
    let mut sender = test_sender(&connection, 1000);
    sender.on_layer_ended(LayerEnd::ConnectionClosed(close_reason()));
    sender.on_layer_ended(LayerEnd::ConnectionClosed(CloseReason::IdleTimeout));
    let Err(CloseError::LayerEnded { source }) = sender.close() else {
        panic!("expected a closed connection");
    };
    assert_eq!(source.end(), &LayerEnd::ConnectionClosed(close_reason()));
    assert_eq!(
        source.to_string(),
        "the layer has ended: the connection is closed: closed locally: done"
    );
    let peer = LayerEndedError::new(LayerEnd::ConnectionClosed(
        CloseReason::<TestCloseCause>::Peer(ImmediateClose::Transport(TransportImmediateClose {
            code: sakuya_wire_v1::transport_error::TransportErrorCode::PROTOCOL_VIOLATION,
            frame_type: None,
            reason_phrase: Bytes::new(),
        })),
    ));
    assert!(peer.to_string().starts_with(
        "the layer has ended: the connection is closed: closed by the peer with transport error"
    ));
    assert!(!peer.to_string().contains("frame type"));
}

// ---------------------------------------------------------------------------
// Final size range and credit retention

/// Written end 1000 and exposure end 400: the final size of a reset ranges
/// from 400 to 1000.
#[test]
fn reset_final_size_range() {
    let connection = new_connection(10_000);
    let prepare = || {
        let mut sender = test_sender(&connection, 1000);
        write_all(&mut sender, 1000);
        expose(&mut sender, 400);
        sender
    };

    let mut sender = prepare();
    sender.reset(CODE).unwrap();
    assert_eq!(
        sender.composition.termination.completions,
        [FinalSizeRequest {
            request: CODE,
            minimum: v(400),
            maximum: v(1000),
        }]
    );

    for (final_size, expected) in [
        (
            399,
            Err(ResetWithFinalSizeError::FinalSizeBelowExposure {
                source: FinalSizeBelowExposureError::check(v(399), v(400)).unwrap_err(),
            }),
        ),
        (400, Ok(())),
        (1000, Ok(())),
        (
            1001,
            Err(ResetWithFinalSizeError::FinalSizeBeyondWrittenEnd {
                source: FinalSizeBeyondWrittenEndError::check(v(1001), v(1000)).unwrap_err(),
            }),
        ),
    ] {
        let mut sender = prepare();
        let result = sender.reset_with_final_size(CODE, v(final_size));
        assert_eq!(result, expected, "final size {final_size}");
        if expected.is_ok() {
            assert_eq!(sender.end_state().final_size(), Some(v(final_size)));
        }
        // An explicit final size never asks the policy.
        assert!(sender.composition.termination.completions.is_empty());
    }
}

/// A final size of 800 keeps the coverage up to 800 and cancels the 200
/// beyond; all data is abandoned.
#[test]
fn reset_keeps_coverage_up_to_the_final_size() {
    let connection = new_connection(10_000);
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 1000);
    expose(&mut sender, 400);
    assert_eq!(
        (connection.reserved(), connection.committed()),
        (v(600), v(400))
    );

    sender.reset_with_final_size(CODE, v(800)).unwrap();
    assert_eq!(
        (connection.reserved(), connection.committed()),
        (v(400), v(400))
    );
    assert_eq!(connection.available(), v(10_000 - 800));
    assert_eq!(sender.written_end(), v(1000));
    assert_eq!(sender.reliable_size(), VarInt::ZERO);
    assert_eq!(sender.composition.buffer.retained().count(), 0);

    // Exposing the reset's final size commits the retained coverage.
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Reset(_)));
    assert_eq!(
        (connection.reserved(), connection.committed()),
        (v(0), v(800))
    );
}

/// L = 100: writing 80, exposing 30 and resetting at the
/// exposure end leaves 70 available.
#[test]
fn connection_credit_example_through_a_stream() {
    let connection = new_connection(100);
    let mut sender = default_sender(&connection, 1000);
    write_all(&mut sender, 80);
    assert_eq!(connection.available(), v(20));
    expose(&mut sender, 30);
    assert_eq!(
        (connection.reserved(), connection.committed()),
        (v(50), v(30))
    );
    assert_eq!(connection.available(), v(20));
    sender.reset(CODE).unwrap();
    assert_eq!(sender.end_state().final_size(), Some(v(30)));
    assert_eq!(
        (connection.reserved(), connection.committed()),
        (v(0), v(30))
    );
    assert_eq!(connection.available(), v(70));
}

/// Close succeeded, FIN not yet exposed: a later reset keeps the final
/// size and its existing coverage, and needs no available credit.
#[test]
fn reset_after_close_before_the_fin_is_exposed() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 1000);
    expose(&mut sender, 300);
    sender.close().unwrap();
    assert_eq!(connection.available(), v(0));

    sender.reset(CODE).unwrap();
    assert_eq!(sender.end_state().final_size(), Some(v(1000)));
    assert_eq!(
        (connection.reserved(), connection.committed()),
        (v(700), v(300))
    );
    // The reset frame replaces the FIN that was never exposed.
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Reset(_)));
    assert_eq!(
        (connection.reserved(), connection.committed()),
        (v(0), v(1000))
    );
    assert!(sender.prepare_end_frame().is_none());
}

/// FIN possibly visible: the final size is committed; a later reset adds
/// no usage, works without available credit and returns nothing.
#[test]
fn reset_after_the_fin_is_exposed() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 1000);
    sender.close().unwrap();
    let fin = sender.prepare_end_frame().unwrap();
    assert!(matches!(*fin, StreamEndFrame::Fin(_)));
    assert_eq!(fin.expose(), v(1000));
    assert_eq!(connection.available(), v(0));

    sender.reset(CODE).unwrap();
    assert_eq!(
        (connection.reserved(), connection.committed()),
        (v(0), v(1000))
    );
    // The reset frame adds no usage.
    let reset = sender.prepare_end_frame().unwrap();
    assert!(matches!(*reset, StreamEndFrame::Reset(_)));
    assert_eq!(reset.expose(), VarInt::ZERO);
    assert!(sender.prepare_end_frame().is_none());
}

/// Only data is exposed through the one-step entry, and it must not pass the
/// final size; end frames come from the guard.
#[test]
fn data_exposure_stops_at_the_final_size() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 100);
    assert!(sender.prepare_end_frame().is_none());
    expose(&mut sender, 50);
    assert_eq!(
        sender.composition.flow_control.events,
        [StreamCreditEvent::FirstExposed {
            exposure_end: v(50)
        }]
    );
    assert_eq!(
        sender.composition.termination.events.last(),
        Some(&SendTerminationEvent::FirstExposed {
            exposure_end: v(50)
        })
    );
    sender.reset_with_final_size(CODE, v(70)).unwrap();
    assert_eq!(
        sender.expose_usage_through(v(80)),
        Err(SenderExposeUsageError::BeyondFinalSize {
            source: BeyondFinalSizeError::check(v(70), v(80)).unwrap_err(),
        })
    );
    assert_eq!(sender.exposure_end(), v(50));
}

// ---------------------------------------------------------------------------
// Write limit

/// The write limit only narrows; an attempt crossing it takes the permitted
/// part first and the next attempt fails, also after the peer raises its
/// limit.
#[test]
fn write_limit_narrows_and_stops_new_input() {
    let connection = new_connection(10_000);
    let mut sender = scripted_sender(&connection, 1000, |event, _| match event {
        SendTerminationEvent::StopSendingReceived { .. } => TerminationAction::NarrowWriteLimit {
            write_limit_end: v(700),
            reason: "first",
        },
        SendTerminationEvent::WriterAbandoned => TerminationAction::NarrowWriteLimit {
            write_limit_end: v(700),
            reason: "second",
        },
        _ => TerminationAction::Keep,
    });
    write_all(&mut sender, 600);
    sender.on_stop_sending(CODE);
    assert_eq!(sender.write_limit_end(), Some(v(700)));

    let mut input = source(300);
    assert_eq!(sender.write(&mut input, &options()).unwrap(), written(100));
    assert_eq!(input.remaining(), 200);
    sender.on_max_stream_data(v(5000));
    let error = sender.write(&mut input, &options()).unwrap_err();
    assert!(matches!(
        error,
        WriteError::WriteLimitReached { write_limit_end, ref reason }
            if write_limit_end == v(700) && **reason == "first"
    ));
    assert_eq!(input.remaining(), 200);

    // An equal limit keeps the original reason.
    sender.on_writer_abandoned();
    assert_eq!(
        sender.write_limit_reason().map(|reason| **reason),
        Some("first")
    );
    assert_eq!(
        sender
            .composition
            .flow_control
            .events
            .iter()
            .filter(|event| matches!(event, StreamCreditEvent::WriteLimitNarrowed { .. }))
            .count(),
        1
    );
    // Closing ends normally at the written end, not at the write limit.
    sender.close().unwrap();
    assert_eq!(sender.end_state().final_size(), Some(v(700)));
}

#[test]
#[should_panic(expected = "widened the write limit")]
fn widening_the_write_limit_is_a_policy_violation() {
    let connection = new_connection(10_000);
    let mut limits = [v(500), v(600)].into_iter();
    let mut sender = scripted_sender(&connection, 1000, move |event, _| match event {
        SendTerminationEvent::StopSendingReceived { .. } => TerminationAction::NarrowWriteLimit {
            write_limit_end: limits.next().unwrap(),
            reason: "stopped",
        },
        _ => TerminationAction::Keep,
    });
    sender.on_stop_sending(CODE);
    sender.on_stop_sending(CODE);
}

#[test]
#[should_panic(expected = "without a STOP_SENDING request")]
fn narrowing_without_stop_sending_is_a_policy_violation() {
    let connection = new_connection(10_000);
    let mut sender = scripted_sender(&connection, 1000, |event, _| match event {
        SendTerminationEvent::WriterAbandoned => TerminationAction::NarrowWriteLimit {
            write_limit_end: v(0),
            reason: "abandoned",
        },
        _ => TerminationAction::Keep,
    });
    sender.on_writer_abandoned();
}

// ---------------------------------------------------------------------------
// Policy violations

#[test]
#[should_panic(expected = "chose a final size beyond the written end")]
fn final_size_beyond_the_written_end_is_a_policy_violation() {
    let connection = new_connection(10_000);
    let mut sender = completing_sender::<LocalReset>(&connection, 1000, 1200);
    write_all(&mut sender, 1000);
    expose(&mut sender, 400);
    let _ = sender.reset(CODE);
}

#[test]
#[should_panic(expected = "chose a final size below the exposure end")]
fn final_size_below_the_exposure_end_is_a_policy_violation() {
    let connection = new_connection(10_000);
    let mut sender = completing_sender::<LocalReset>(&connection, 1000, 300);
    write_all(&mut sender, 1000);
    expose(&mut sender, 400);
    let _ = sender.reset(CODE);
}

#[test]
#[should_panic(expected = "illegal reset")]
fn changing_the_error_code_automatically_is_a_policy_violation() {
    let connection = new_connection(10_000);
    let mut sender = scripted_sender(&connection, 1000, |event, context| {
        match (event, context.end_state) {
            (
                SendTerminationEvent::StopSendingReceived { .. },
                SendEndState::Reset { target, .. },
            ) => TerminationAction::Reset(LocalReset {
                error_code: OTHER_CODE,
                ..target
            }),
            _ => TerminationAction::Keep,
        }
    });
    sender.reset(CODE).unwrap();
    sender.on_stop_sending(CODE);
}

#[test]
#[should_panic(expected = "illegal reset")]
fn automatic_reset_below_the_exposure_end_is_a_policy_violation() {
    let connection = new_connection(10_000);
    let mut sender = scripted_sender(&connection, 1000, |event, _| match event {
        SendTerminationEvent::WriterAbandoned => TerminationAction::Reset(LocalReset {
            error_code: CODE,
            final_size: v(10),
        }),
        _ => TerminationAction::Keep,
    });
    write_all(&mut sender, 100);
    expose(&mut sender, 50);
    sender.on_writer_abandoned();
}

#[test]
#[should_panic(expected = "1: the stream was reset")]
fn closing_after_a_reset_is_a_policy_violation() {
    let connection = new_connection(10_000);
    let mut sender = scripted_sender(&connection, 1000, |event, _| match event {
        SendTerminationEvent::WriterAbandoned => TerminationAction::Close,
        _ => TerminationAction::Keep,
    });
    sender.reset(CODE).unwrap();
    sender.on_writer_abandoned();
}

#[test]
#[should_panic(expected = "1: the connection is closed")]
fn closing_after_the_connection_closed_is_a_policy_violation() {
    let connection = new_connection(10_000);
    let mut sender = scripted_sender(&connection, 1000, |event, _| match event {
        SendTerminationEvent::ConnectionClosed => TerminationAction::Close,
        _ => TerminationAction::Keep,
    });
    sender.on_layer_ended(LayerEnd::ConnectionClosed(close_reason()));
}

#[test]
#[should_panic(expected = "illegal reset")]
fn acting_after_the_connection_closed_is_a_policy_violation() {
    let connection = new_connection(10_000);
    let mut sender = scripted_sender(&connection, 1000, |event, context| match event {
        SendTerminationEvent::ConnectionClosed => TerminationAction::Reset(LocalReset {
            error_code: CODE,
            final_size: context.written_end,
        }),
        _ => TerminationAction::Keep,
    });
    sender.on_layer_ended(LayerEnd::ConnectionClosed(close_reason()));
}

/// An automatic action committed after data was appended does not turn the
/// write into an error.
#[test]
fn automatic_end_after_an_append_keeps_the_write_successful() {
    let connection = new_connection(10_000);
    let mut sender = scripted_sender(&connection, 1000, |event, _| match event {
        SendTerminationEvent::DataAppended { .. } => TerminationAction::Close,
        _ => TerminationAction::Keep,
    });
    write_all(&mut sender, 10);
    assert_eq!(
        sender.end_state(),
        SendEndState::Closed {
            final_size: v(10),
            source: EndSource::Policy,
        }
    );
    // The policy observed its own close, and the chain stopped there.
    assert_eq!(
        sender.composition.termination.events,
        [
            SendTerminationEvent::DataAppended {
                appended_range: v(0)..v(10),
            },
            SendTerminationEvent::EndCommitted {
                source: EndSource::Policy,
            },
        ]
    );
}

// ---------------------------------------------------------------------------
// Default composition

#[test]
fn default_flow_control_admits_all_room() {
    let connection = new_connection(10_000);
    let mut sender = default_sender(&connection, 700);
    let mut input = source(1000);
    assert_eq!(sender.write(&mut input, &options()).unwrap(), written(700));
    assert_eq!(input.remaining(), 300);
}

#[test]
fn default_flow_control_signals_only_when_stream_limited() {
    let connection = new_connection(10_000);
    let mut sender = default_sender(&connection, 700);
    write_all(&mut sender, 500);
    assert_eq!(sender.stream_data_blocked_limit(), None);

    // Limited by the connection, not the stream: no signal.
    let small = new_connection(10);
    let mut tight = default_sender(&small, 700);
    let mut input = source(100);
    assert_eq!(tight.write(&mut input, &options()).unwrap(), written(10));
    assert_eq!(tight.stream_data_blocked_limit(), None);

    // Limited by the stream: signal the current limit, until sent.
    let mut input = source(500);
    assert_eq!(sender.write(&mut input, &options()).unwrap(), written(200));
    assert_eq!(sender.stream_data_blocked_limit(), Some(v(700)));
    sender.on_stream_data_blocked_sent(v(700));
    assert_eq!(sender.stream_data_blocked_limit(), None);

    // Blocked again at the same limit: not repeated at once.
    assert_eq!(
        sender.write(&mut input, &options()).unwrap(),
        WriteOutcome::Wait(WriteWait::StreamCredit)
    );
    assert_eq!(sender.stream_data_blocked_limit(), None);

    // A larger limit clears the intent; blocking at it signals the new limit.
    sender.on_max_stream_data(v(800));
    assert_eq!(sender.stream_data_blocked_limit(), None);
    assert_eq!(sender.write(&mut input, &options()).unwrap(), written(100));
    assert_eq!(sender.stream_data_blocked_limit(), Some(v(800)));

    // An acknowledgement of the old value clears nothing.
    sender.on_stream_data_blocked_acknowledged(v(700));
    assert_eq!(sender.stream_data_blocked_limit(), Some(v(800)));

    // No signal once the stream is reset.
    sender.reset(CODE).unwrap();
    assert_eq!(sender.stream_data_blocked_limit(), None);
}

#[test]
fn default_flow_control_signals_again_when_the_frame_is_lost() {
    let connection = new_connection(10_000);
    let mut sender = default_sender(&connection, 700);
    let mut input = source(1000);
    assert_eq!(sender.write(&mut input, &options()).unwrap(), written(700));
    sender.on_stream_data_blocked_sent(v(700));
    assert_eq!(sender.stream_data_blocked_limit(), None);

    // Lost while the limit holds: wanted again.
    sender.on_stream_data_blocked_lost(v(700));
    assert_eq!(sender.stream_data_blocked_limit(), Some(v(700)));
    sender.on_stream_data_blocked_sent(v(700));

    // Lost after the limit grew: the old value is not wanted.
    sender.on_max_stream_data(v(800));
    sender.on_stream_data_blocked_lost(v(700));
    assert_eq!(sender.stream_data_blocked_limit(), None);
}

#[test]
fn default_termination_chooses_the_smallest_final_size() {
    let connection = new_connection(10_000);
    let mut sender = default_sender(&connection, 1000);
    write_all(&mut sender, 1000);
    expose(&mut sender, 400);
    sender.reset(CODE).unwrap();
    assert_eq!(sender.end_state().final_size(), Some(v(400)));
}

#[test]
fn default_termination_resets_on_stop_sending() {
    let connection = new_connection(10_000);
    let reset = |error_code, final_size, source| SendEndState::Reset {
        target: LocalReset {
            error_code,
            final_size: v(final_size),
        },
        source,
    };

    // Open: reset at once with the request's error code.
    let mut sender = default_sender(&connection, 1000);
    write_all(&mut sender, 1000);
    expose(&mut sender, 250);
    sender.on_stop_sending(OTHER_CODE);
    assert_eq!(
        sender.end_state(),
        reset(OTHER_CODE, 250, EndSource::Policy)
    );

    // Closed: reset with the fixed final size.
    let mut sender = default_sender(&connection, 1000);
    write_all(&mut sender, 100);
    sender.close().unwrap();
    sender.on_stop_sending(OTHER_CODE);
    assert_eq!(
        sender.end_state(),
        reset(OTHER_CODE, 100, EndSource::Policy)
    );

    // A reset already: nothing changes.
    let mut sender = default_sender(&connection, 1000);
    write_all(&mut sender, 1000);
    sender.reset(CODE).unwrap();
    sender.on_stop_sending(OTHER_CODE);
    assert_eq!(sender.end_state(), reset(CODE, 0, EndSource::Application));

    // Terminal: nothing new.
    let mut sender = default_sender(&connection, 1000);
    write_all(&mut sender, 100);
    sender.close().unwrap();
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Fin(_)));
    sender
        .enter_terminal_state(SendTerminalState::DataRecvd)
        .unwrap();
    sender.on_stop_sending(OTHER_CODE);
    assert!(matches!(sender.end_state(), SendEndState::Closed { .. }));
}

#[test]
fn default_termination_resets_an_abandoned_open_writer() {
    let connection = new_connection(10_000);
    let mut sender = default_sender(&connection, 1000);
    write_all(&mut sender, 100);
    sender.on_writer_abandoned();
    assert_eq!(
        sender.end_state(),
        SendEndState::Reset {
            target: LocalReset {
                error_code: code(0x10c),
                final_size: v(0),
            },
            source: EndSource::Policy,
        }
    );

    // An abandoned writer of a closed stream changes nothing.
    let mut sender = default_sender(&connection, 1000);
    write_all(&mut sender, 100);
    sender.close().unwrap();
    sender.on_writer_abandoned();
    assert_eq!(
        sender.end_state(),
        SendEndState::Closed {
            final_size: v(100),
            source: EndSource::Application,
        }
    );
}

/// A policy that keeps the stream open after its writer is abandoned leaves
/// the accepted data with the stream sender, which still handles
/// `STOP_SENDING`.
#[test]
fn keeping_an_abandoned_stream_retains_its_data() {
    let connection = new_connection(10_000);
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 100);
    sender.on_writer_abandoned();
    assert_eq!(sender.end_state(), SendEndState::Open);
    assert_eq!(sender.composition.buffer.retained().count(), 1);
    assert_eq!(connection.reserved(), v(100));
    sender.on_stop_sending(CODE);
    assert_eq!(
        sender.composition.termination.events.last(),
        Some(&SendTerminationEvent::StopSendingReceived { error_code: CODE })
    );
}

/// A layer ended by a rejected 0-RTT attempt fails later writes with
/// `LayerEnded`, carrying that end.
#[test]
fn a_rejected_zero_rtt_attempt_fails_the_write_with_layer_ended() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    sender.on_layer_ended(LayerEnd::ZeroRttRejected);
    let mut input = source(4);
    let Err(WriteError::LayerEnded { source }) = sender.write(&mut input, &options()) else {
        panic!("the write must fail with LayerEnded");
    };
    assert_eq!(source.end(), &LayerEnd::ZeroRttRejected);
}

// ---------------------------------------------------------------------------
// Selection, feedback and destinations without a fallback

/// A write copies its marker onto the data; the sender selects it by its
/// destination and takes feedback by range.
#[test]
fn written_data_is_selected_by_its_destination() {
    let connection = new_connection(1000);
    let mut sender = default_sender(&connection, 1000);
    write_all(&mut sender, 100);
    assert_eq!(sender.send_destinations(), [AnyActiveLinkPath]);
    let next = sender.next_segment(&AnyActiveLinkPath).unwrap();
    assert_eq!(
        (next.offset, next.len, *next.marker),
        (v(0), 100, options())
    );
    let selected = sender.select(&AnyActiveLinkPath, 40).unwrap();
    assert_eq!((selected.offset, selected.bytes.len()), (v(0), 40));
    sender.expose_usage_through(v(40)).unwrap();
    // Any active link path stays where it is: the lost data waits again.
    assert_eq!(sender.on_data_lost(v(0)..v(40)), [AnyActiveLinkPath]);
    assert_eq!(
        sender.next_segment(&AnyActiveLinkPath).unwrap().offset,
        v(0)
    );
    assert_eq!(
        sender.on_unfulfilled(&AnyActiveLinkPath, Unfulfilled::Rejected),
        [AnyActiveLinkPath]
    );
    assert_eq!(
        sender.on_data_acknowledged(v(0)..v(100)),
        [AnyActiveLinkPath]
    );
    assert!(sender.send_destinations().is_empty());
    assert_eq!(sender.end_state(), SendEndState::Open);
    assert_eq!(sender.written_end(), v(100));
}

/// Nothing is selected once the layer has ended.
#[test]
fn nothing_is_selected_after_the_layer_ended() {
    let connection = new_connection(1000);
    let mut sender = default_sender(&connection, 1000);
    write_all(&mut sender, 100);
    sender.on_layer_ended(LayerEnd::ConnectionClosed(close_reason()));
    assert!(sender.send_destinations().is_empty());
    assert!(sender.next_segment(&AnyActiveLinkPath).is_none());
    assert!(sender.select(&AnyActiveLinkPath, 100).is_none());
}

/// Lost data whose destination has nothing to fall back to is reported to
/// the termination policy, and the default policy resets the stream with
/// the code it was built with.
#[test]
fn an_exhausted_destination_resets_the_stream_by_default() {
    let connection = new_connection(1000);
    let mut sender = direct_sender::<LocalReset>(&connection);
    let mut input = source(100);
    assert_eq!(sender.write(&mut input, &direct()).unwrap(), written(100));
    sender.select(&DirectOnly, 100).unwrap();
    sender.expose_usage_through(v(100)).unwrap();
    assert!(sender.on_data_lost(v(20)..v(50)).is_empty());
    assert_eq!(
        sender.end_state(),
        SendEndState::Reset {
            target: LocalReset {
                error_code: EXHAUSTED_CODE,
                final_size: v(100),
            },
            source: EndSource::Policy,
        }
    );
    assert!(sender.composition().buffer.retained().next().is_none());
    sender.on_stop_sending(EXHAUSTED_CODE);
    assert_eq!(
        sender.flush(),
        Err(FlushError::Reset {
            source: StreamResetError::Local {
                reset_code: EXHAUSTED_CODE,
                initiated_by: EndSource::Policy,
            }
        })
    );
}

/// An unfulfilled intent without a fallback resets the stream too; a reset
/// in effect stays as it is.
#[test]
fn an_exhausted_unfulfilled_intent_resets_once() {
    let connection = new_connection(1000);
    let mut sender = direct_sender::<LocalReset>(&connection);
    let mut input = source(100);
    sender.write(&mut input, &direct()).unwrap();
    sender.close().unwrap();
    assert!(
        sender
            .on_unfulfilled(&DirectOnly, Unfulfilled::Ended)
            .contains(&DirectOnly)
    );
    let reset = SendEndState::Reset {
        target: LocalReset {
            error_code: EXHAUSTED_CODE,
            final_size: v(100),
        },
        source: EndSource::Policy,
    };
    assert_eq!(sender.end_state(), reset);
    // A later exhaustion keeps the reset in effect.
    let mut policy = ResetOnAbandonTermination::new(code(0x10c), EXHAUSTED_CODE);
    let context = sender.termination_context();
    assert_eq!(
        SendTerminationPolicy::<LocalReset>::on_termination_event(
            &mut policy,
            SendTerminationEvent::DestinationExhausted { range: v(0)..v(10) },
            &context,
        ),
        TerminationAction::Keep
    );
}

// ---------------------------------------------------------------------------
// States (RFC 9000 §3.1)

#[test]
fn the_first_stream_data_blocked_opens_the_sending_part() {
    let connection = new_connection(1000);
    let mut sender = default_sender(&connection, 0);
    let mut input = source(1);
    assert_eq!(
        sender.write(&mut input, &options()).unwrap(),
        WriteOutcome::Wait(WriteWait::StreamCredit)
    );
    assert_eq!(sender.stream_data_blocked_limit(), Some(v(0)));
    assert_eq!(sender.send_state(), SendStreamState::Ready);
    sender.on_stream_data_blocked_sent(v(0));
    assert_eq!(sender.send_state(), SendStreamState::Send);
    sender.on_stream_data_blocked_lost(v(0));
    assert_eq!(sender.send_state(), SendStreamState::Send);
    sender.on_max_stream_data(v(10));
    assert_eq!(sender.exposure_end(), v(0));
    assert_eq!(sender.send_state(), SendStreamState::Send);
}

/// Ready, Send, Data Sent and Data Recvd; a FIN without data leads from
/// Ready to Data Sent.
#[test]
fn a_close_reaches_data_sent_and_data_recvd() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    assert_eq!(sender.send_state(), SendStreamState::Ready);
    write_all(&mut sender, 100);
    assert_eq!(
        sender.send_state(),
        SendStreamState::Ready,
        "nothing exposed"
    );
    expose(&mut sender, 100);
    assert_eq!(sender.send_state(), SendStreamState::Send);
    sender.close().unwrap();
    assert_eq!(sender.send_state(), SendStreamState::Send, "FIN not sent");
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Fin(_)));
    assert_eq!(sender.send_state(), SendStreamState::DataSent);
    sender
        .enter_terminal_state(SendTerminalState::DataRecvd)
        .unwrap();
    assert_eq!(sender.send_state(), SendStreamState::DataRecvd);

    let mut sender = test_sender(&connection, 1000);
    sender.close().unwrap();
    assert_eq!(sender.send_state(), SendStreamState::Ready);
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Fin(_)));
    assert_eq!(sender.send_state(), SendStreamState::DataSent);
}

/// A reset leads to Reset Sent once its frame was sent, also from Data Sent,
/// and to Reset Recvd once acknowledged.
#[test]
fn a_reset_reaches_reset_sent_and_reset_recvd() {
    let connection = new_connection(1000);
    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 100);
    expose(&mut sender, 50);
    sender.reset(CODE).unwrap();
    assert_eq!(sender.send_state(), SendStreamState::Send, "not sent yet");
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Reset(_)));
    assert_eq!(sender.send_state(), SendStreamState::ResetSent);
    sender
        .enter_terminal_state(SendTerminalState::ResetRecvd)
        .unwrap();
    assert_eq!(sender.send_state(), SendStreamState::ResetRecvd);

    let mut sender = test_sender(&connection, 1000);
    write_all(&mut sender, 10);
    sender.close().unwrap();
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Fin(_)));
    sender.reset(CODE).unwrap();
    assert_eq!(sender.send_state(), SendStreamState::DataSent);
    assert!(matches!(send_end(&mut sender), StreamEndFrame::Reset(_)));
    assert_eq!(sender.send_state(), SendStreamState::ResetSent);
}

#[test]
fn direct_write_abandons_each_interrupted_admission_once() {
    use sakuya_stream_v1::send_options::urgency::SendUrgency;
    #[derive(Debug, PartialEq)]
    struct Marker(u8);
    impl Clone for Marker {
        fn clone(&self) -> Self {
            assert_ne!(self.0, 1, "marker");
            Self(self.0)
        }
    }
    impl SendUrgency for Marker {
        fn urgency(&self) -> Urgency {
            assert_ne!(self.0, 2, "placement");
            Urgency::default()
        }
    }
    struct Input;
    impl Buf for Input {
        fn remaining(&self) -> usize {
            6
        }
        fn chunk(&self) -> &[u8] {
            panic!("input")
        }
        fn advance(&mut self, _: usize) {
            panic!("input")
        }
    }
    let connection = new_connection(6);
    let mut sender: StreamSender<
        _,
        Connection,
        TestCloseCause,
        LocalReset,
        Bytes,
        SendOptions<Marker, AnyActiveLinkPath>,
    > = StreamSender::new(
        stream(),
        v(6),
        SendComposition::new(
            OffsetMapStreamSendBuffer::new(),
            RecordingFlow::default(),
            ResetOnAbandonTermination::new(CODE, EXHAUSTED_CODE),
        ),
        connection.clone(),
    );
    for fault in 0..3 {
        let marker = SendOptions::new(Marker(fault), AnyActiveLinkPath);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if fault == 0 {
                    sender.write(&mut Input, &marker)
                } else {
                    sender.write(&mut source(6), &marker)
                }
            }))
            .is_err()
        );
        assert_eq!(connection.reserved(), v(0));
        assert_eq!(sender.written_end(), v(0));
        assert_eq!(
            sender.composition().flow_control.settlements,
            vec![(v(6), None); usize::from(fault) + 1]
        );
    }
    let ok = SendOptions::new(Marker(0), AnyActiveLinkPath);
    assert_eq!(sender.write(&mut source(6), &ok).unwrap(), written(6));
    assert_eq!(
        sender.composition().flow_control.settlements[3..],
        [(v(6), Some(v(6)))]
    );
}

mod credit_fault {
    use super::*;
    use nitori_bytes::{SplitTo, SplitToError};
    use sakuya_stream_v1::connection_send_credit::{AbsorbError, ConnectionCreditReservation};
    use std::sync::atomic::{AtomicBool, Ordering};

    pub(super) struct Controller {
        inner: Arc<Connection>,
        reserve: bool,
        failing: AtomicBool,
    }
    #[derive(Debug)]
    pub(super) struct Credit(Reservation, bool);

    thread_local! {
        static AMOUNT_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    impl ConnectionSendFlowController for Controller {
        type Reservation = Credit;
        type WaitRegistration = <Connection as ConnectionSendFlowController>::WaitRegistration;
        fn limit(&self) -> VarInt {
            self.inner.limit()
        }
        fn available(&self) -> VarInt {
            self.inner.available()
        }
        fn register_credit_waker(&self, task: &std::task::Waker) -> Self::WaitRegistration {
            self.inner.register_credit_waker(task)
        }
        fn on_max_data(&self, max: VarInt) {
            self.inner.on_max_data(max);
        }
        fn reserve_up_to(&self, id: StreamId, amount: VarInt) -> Option<Credit> {
            let fail = self.failing.swap(false, Ordering::Relaxed);
            assert!(!fail || !self.reserve, "reserve");
            self.inner
                .reserve_up_to(id, amount)
                .map(|r| Credit(r, fail))
        }
    }
    impl SplitTo for Credit {
        fn split_to(&mut self, at: usize) -> Result<Self, SplitToError> {
            self.0.split_to(at).map(|r| Self(r, false))
        }
    }
    impl ConnectionCreditReservation for Credit {
        fn amount(&self) -> VarInt {
            AMOUNT_CALLS.set(AMOUNT_CALLS.get() + 1);
            assert!(!self.1, "amount");
            self.0.amount()
        }
        fn commit(self) -> VarInt {
            self.0.commit()
        }
        fn release(self) -> VarInt {
            self.0.release()
        }
        fn absorb(&mut self, other: Self) -> Result<(), AbsorbError<Self>> {
            self.0
                .absorb(other.0)
                .map_err(|err| AbsorbError::ForeignController {
                    other: Self(err.into_other(), false),
                })
        }
    }
    type Composition = SendComposition<
        OffsetMapStreamSendBuffer<Bytes, Credit, Options>,
        RecordingFlow,
        ResetOnAbandonTermination,
    >;
    #[test]
    fn cover_reuses_the_checked_amount() {
        let connection = Arc::new(Controller {
            inner: new_connection(12),
            reserve: false,
            failing: AtomicBool::new(false),
        });
        let mut sender: StreamSender<Composition, Controller, TestCloseCause> = StreamSender::new(
            stream(),
            v(12),
            SendComposition::new(
                OffsetMapStreamSendBuffer::new(),
                RecordingFlow::default(),
                ResetOnAbandonTermination::new(CODE, EXHAUSTED_CODE),
            ),
            connection.clone(),
        );
        for end in [6, 12] {
            AMOUNT_CALLS.set(0);
            assert_eq!(
                sender.write(&mut source(6), &options()).unwrap(),
                written(6)
            );
            assert_eq!(AMOUNT_CALLS.get(), 2);
            assert_eq!(sender.written_end(), v(end));
            assert_eq!(connection.inner.reserved(), v(end));
        }
    }

    pub(super) fn check(
        mut attempt: impl FnMut(&mut StreamSender<Composition, Controller, TestCloseCause>),
    ) {
        for reserve in [true, false] {
            let connection = Arc::new(Controller {
                inner: new_connection(6),
                reserve,
                failing: AtomicBool::new(true),
            });
            let mut sender = StreamSender::new(
                stream(),
                v(6),
                SendComposition::new(
                    OffsetMapStreamSendBuffer::new(),
                    RecordingFlow::default(),
                    ResetOnAbandonTermination::new(CODE, EXHAUSTED_CODE),
                ),
                connection.clone(),
            );
            let failure =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| attempt(&mut sender)))
                    .unwrap_err();
            assert_eq!(
                failure.downcast_ref::<&str>(),
                Some(&if reserve { "reserve" } else { "amount" })
            );
            assert_eq!(connection.inner.reserved(), v(0));
            assert_eq!(
                sender.composition().flow_control.settlements,
                [(v(6), None)]
            );
            attempt(&mut sender);
            assert_eq!(sender.composition().flow_control.settlements.len(), 2);
        }
    }
}

#[test]
fn direct_credit_panics_abandon_once_then_allow_retry() {
    credit_fault::check(|sender| {
        assert_eq!(
            sender.write(&mut source(6), &options()).unwrap(),
            written(6)
        )
    });
}
