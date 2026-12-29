use super::operations::step;
use super::*;

fn check<S: Sender, P: PolicyModel>(
    model: &Model<P>,
    senders: &[S; STREAMS],
    connection: &AtomicConnectionSendFlowController,
) {
    for (index, (s, sender)) in model.streams.iter().zip(senders).enumerate() {
        let snapshot = sender.snapshot();
        assert_eq!(snapshot.written.get(), s.written, "written end");
        assert_eq!(snapshot.limit.get(), s.limit, "peer stream limit");
        assert_eq!(snapshot.exposure.get(), s.exposure, "exposure end");
        assert_eq!(
            snapshot.covered.get(),
            s.coverage_end - s.exposure,
            "coverage"
        );
        assert_eq!(snapshot.reliable.get(), s.reliable_size(), "reliable size");
        assert_eq!(
            snapshot.write_limit.map(VarInt::get),
            s.write_limit.map(|l| l.0)
        );
        assert_eq!(snapshot.write_limit_reason, s.write_limit.map(|l| l.1));
        assert_eq!(snapshot.stop_code, s.stop_code.map(code));
        assert_eq!(snapshot.terminal, s.terminal);
        if s.connection_closed {
            let error = LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason()));
            assert_eq!(snapshot.stopped, Poll::Ready(Err(error.clone())));
            assert_eq!(snapshot.progress, Err(error));
        } else {
            let stopped = match s.stop_code {
                Some(value) => Poll::Ready(Some(code(value))),
                None if s.terminal.is_some() => Poll::Ready(None),
                None => Poll::Pending,
            };
            assert_eq!(snapshot.stopped, stopped.map(Ok));
            let progress = match (s.final_size(), s.terminal) {
                (None, _) => SendProgress::Open,
                (Some(size), None) => SendProgress::Fixed {
                    final_size: v(size),
                },
                (Some(size), Some(state)) => {
                    let end = match s.end {
                        ModelEnd::ResetAt {
                            code: value,
                            reliable,
                            ..
                        } => {
                            ConfirmedEnd::Reset(dialect::confirmed(code(value), Some(v(reliable))))
                        }
                        ModelEnd::Reset { code: value, .. }
                            if state == SendTerminalState::ResetRecvd =>
                        {
                            ConfirmedEnd::Reset(dialect::confirmed(code(value), None))
                        }
                        _ => ConfirmedEnd::Fin,
                    };
                    SendProgress::Confirmed {
                        final_size: v(size),
                        end,
                    }
                }
            };
            assert_eq!(snapshot.progress, Ok(progress));
        }
        assert_eq!(snapshot.exposed_final.map(VarInt::get), s.exposed_final);
        match (s.end, snapshot.end) {
            (ModelEnd::Open, SendEndState::Open) => {}
            (
                ModelEnd::Closed {
                    final_size,
                    source: expected,
                },
                SendEndState::Closed {
                    final_size: actual,
                    source,
                },
            ) => {
                assert_eq!(actual.get(), final_size);
                assert_eq!(source, expected);
            }
            (
                ModelEnd::Reset {
                    code: c,
                    final_size,
                },
                SendEndState::Reset { target, source },
            ) => {
                assert_eq!(
                    dialect::effective(target),
                    EffectiveReset {
                        code: code(c),
                        reliable: None,
                        final_size: v(final_size),
                    }
                );
                assert_eq!(source, s.end_source);
            }
            (
                ModelEnd::ResetAt {
                    code: c,
                    reliable,
                    final_size,
                },
                SendEndState::Reset { target, source },
            ) => {
                assert_eq!(
                    dialect::effective(target),
                    EffectiveReset {
                        code: code(c),
                        reliable: Some(v(reliable)),
                        final_size: v(final_size),
                    }
                );
                assert_eq!(source, s.end_source);
            }
            (expected, actual) => panic!("end state: expected {expected:?}, got {actual:?}"),
        }
        // RFC 9000 §4.1, §4.5: the sender never exceeds the limits, and the
        // final size bounds everything exposed.
        assert!(s.written <= s.limit);
        assert!(s.exposure <= s.written);
        if let Some(final_size) = s.final_size() {
            assert!(s.exposure <= final_size);
            assert!(final_size <= s.written);
            assert!(s.reliable_size() <= final_size);
        }
        // Reset drops the tail: only `[0, reliable)` stays selectable, and
        // retained bytes keep their offsets.
        let selectable = match s.end {
            ModelEnd::Reset { .. } => 0,
            ModelEnd::ResetAt { reliable, .. } => reliable,
            ModelEnd::Open | ModelEnd::Closed { .. } => s.written,
        };
        let mut cursor = 0;
        for (offset, bytes) in &snapshot.retained {
            assert_eq!(*offset, cursor, "retained data is contiguous");
            assert_eq!(*bytes, source(index, *offset, bytes.len() as u64));
            cursor += bytes.len() as u64;
        }
        assert_eq!(cursor, selectable, "retained end");
        // Once input ends no write can be blocked by the stream limit.
        let blocked = sender.blocked_limit();
        if !matches!(s.end, ModelEnd::Open) || s.terminal.is_some() || s.connection_closed {
            assert_eq!(blocked, None);
        } else if model.policy.signals() {
            assert_eq!(blocked, s.wants_signal.then(|| v(s.limit)));
        }
    }
    assert_eq!(connection.limit().get(), model.limit, "L");
    assert_eq!(connection.reserved().get(), model.reserved(), "R");
    assert_eq!(connection.committed().get(), model.committed(), "C");
    assert_eq!(connection.available().get(), model.available(), "available");
}

pub(super) fn run<S: Sender, P: PolicyModel>(
    ops: &[Op],
    policy: P,
    make: impl Fn(usize, u64, Arc<AtomicConnectionSendFlowController>) -> S,
    limits: [u64; STREAMS],
    connection_limit: u64,
) {
    let connection = Arc::new(AtomicConnectionSendFlowController::new(v(connection_limit)));
    let mut senders = [
        make(0, limits[0], Arc::clone(&connection)),
        make(1, limits[1], Arc::clone(&connection)),
    ];
    let mut model = Model {
        policy,
        streams: limits.map(ModelStream::new),
        limit: connection_limit,
    };
    for op in ops {
        let (old_limit, old_committed, old_streams) =
            (model.limit, model.committed(), model.streams.clone());
        step(op, &mut model, &mut senders, &connection);
        check(&model, &senders, &connection);
        // Monotonic facts of RFC 9000 §4.1 and §4.5, stated apart from the
        // model's own transitions.
        assert!(model.limit >= old_limit);
        assert!(model.committed() >= old_committed);
        for ((old, new), sender) in old_streams.iter().zip(&mut model.streams).zip(&senders) {
            assert!(new.limit >= old.limit && new.written >= old.written);
            assert!(new.exposure >= old.exposure);
            if let Some(final_size) = old.final_size() {
                assert_eq!(new.final_size(), Some(final_size), "final size changed");
            }
            let reset_code = |end: ModelEnd| match end {
                ModelEnd::Reset { code, .. } | ModelEnd::ResetAt { code, .. } => Some(code),
                ModelEnd::Open | ModelEnd::Closed { .. } => None,
            };
            // Both model policies either answer the stop immediately or
            // only narrow the write limit. Observe the first transition,
            // independently of the source of later targets.
            if !old.is_reset()
                && let Some(first) = reset_code(new.end)
            {
                let reset_code = code(first);
                new.reset_error = Some(match op {
                    Op::StopSending { .. } => StreamResetError::ForStopSending {
                        reset_code,
                        stop_sending_code: code(new.stop_code.unwrap()),
                    },
                    _ => StreamResetError::Local {
                        reset_code,
                        initiated_by: new.end_source,
                    },
                });
            }
            if let Some(source) = new.reset_error
                && !new.connection_closed
            {
                assert_eq!(sender.sender_flush(), Err(FlushError::Reset { source }));
            }
            if let (Some(a), Some(b)) = (reset_code(old.end), reset_code(new.end)) {
                assert_eq!(a, b, "error code changed");
                assert!(
                    new.reliable_size() <= old.reliable_size(),
                    "reliable size rose"
                );
            }
            // A `reset_at` never follows a `reset`.
            if matches!(old.end, ModelEnd::Reset { .. }) {
                assert!(matches!(new.end, ModelEnd::Reset { .. }));
            }
        }
    }
    // Dropping every sender cancels what was never exposed and nothing else.
    let committed = model.committed();
    drop(senders);
    assert_eq!(
        connection.reserved(),
        VarInt::ZERO,
        "uncommitted credit leaked"
    );
    assert_eq!(connection.committed().get(), committed);
}
