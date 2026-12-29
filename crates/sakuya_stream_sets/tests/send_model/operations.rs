use super::*;

/// Applies `op` to the model and to the implementation and compares.
pub(super) fn step<S: Sender, P: PolicyModel>(
    op: &Op,
    model: &mut Model<P>,
    senders: &mut [S; STREAMS],
    connection: &AtomicConnectionSendFlowController,
) {
    match *op {
        Op::Write { stream, len, lent } => write(stream, len, lent, model, senders),
        Op::Flush { stream } => {
            let s = &model.streams[stream];
            let expected = if s.connection_closed {
                Err(FlushError::LayerEnded {
                    source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason())),
                })
            } else if let Some(source) = s.reset_error {
                Err(FlushError::Reset { source })
            } else {
                Ok(())
            };
            assert_eq!(senders[stream].sender_flush(), expected);
        }
        Op::MaxStreamData { stream, limit } => {
            senders[stream].on_max(v(limit));
            let s = &mut model.streams[stream];
            if limit > s.limit {
                s.limit = limit;
                s.wants_signal = false;
            }
        }
        Op::MaxData { limit } => {
            connection.on_max_data(v(limit));
            model.limit = model.limit.max(limit);
        }
        Op::ExposeData { stream, usage_end } => {
            expose_data(stream, usage_end, model, senders);
        }
        Op::SendEndFrame { stream, expose } => {
            send_end_frame(stream, expose, model, senders);
        }
        Op::Close { stream } => {
            let s = &mut model.streams[stream];
            let expected = if s.connection_closed {
                Err(CloseError::LayerEnded {
                    source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason())),
                })
            } else if let Some(source) = s.reset_error {
                Err(CloseError::AlreadyReset { source })
            } else {
                if s.end == ModelEnd::Open {
                    s.end = ModelEnd::Closed {
                        final_size: s.written,
                        source: EndSource::Application,
                    };
                    s.end_source = EndSource::Application;
                }
                Ok(())
            };
            assert_eq!(senders[stream].sender_close(), expected);
        }
        Op::Reset {
            stream,
            at,
            code: requested,
            reliable,
            final_size,
        } => {
            reset(stream, at, requested, reliable, final_size, model, senders);
        }
        Op::StopSending { stream, code: stop } => {
            senders[stream].stop(code(stop));
            let s = &mut model.streams[stream];
            if s.connection_closed || s.terminal.is_some() {
                return;
            }
            s.stops += 1;
            if s.stop_code.is_none() {
                s.stop_code = Some(stop);
            }
            model.policy.on_stop(s, stop);
        }
        Op::WriterAbandoned { stream } => {
            senders[stream].abandon();
            let s = &mut model.streams[stream];
            if !s.connection_closed && s.terminal.is_none() {
                model.policy.on_abandon(s);
            }
        }
        Op::BlockedSent { stream } => {
            if let Some(limit) = senders[stream].blocked_limit() {
                let s = &mut model.streams[stream];
                assert_eq!(limit, v(s.limit), "the frame carries the current limit");
                senders[stream].blocked_sent(limit);
                s.signalled = Some(s.limit);
                s.wants_signal = false;
            }
        }
        Op::Terminal { stream, reset } => {
            let state = if reset {
                SendTerminalState::ResetRecvd
            } else {
                SendTerminalState::DataRecvd
            };
            // A terminal state needs a committed end that can reach it, then
            // the current frame. Only a plain reset may also settle
            // through an earlier FIN.
            let s = &mut model.streams[stream];
            let expected = match (s.end, reset) {
                (ModelEnd::Open, _) => Err(EnterTerminalStateError::EndNotCommitted),
                (ModelEnd::Closed { .. }, true) => Err(EnterTerminalStateError::ResetNotCommitted),
                (ModelEnd::ResetAt { reliable, .. }, false) => {
                    if s.last_reset_frame == Some(ModelResetFrame::ResetStreamAt { reliable }) {
                        Ok(())
                    } else {
                        Err(EnterTerminalStateError::DataRecvdEndNotSent)
                    }
                }
                (_, false) if !s.sent_fin => Err(EnterTerminalStateError::DataRecvdEndNotSent),
                (_, true) if !s.sent_reset_stream() => {
                    Err(EnterTerminalStateError::ResetStreamNotSent)
                }
                _ => Ok(()),
            };
            assert_eq!(senders[stream].terminal(state), expected);
            if expected.is_ok() {
                s.terminal.get_or_insert(state);
            }
        }
        Op::ConnectionClosed { stream } => {
            senders[stream].close_connection();
            model.streams[stream].connection_closed = true;
        }
    }
}

fn write<S: Sender, P: PolicyModel>(
    stream: usize,
    len: u64,
    lent: bool,
    model: &mut Model<P>,
    senders: &mut [S; STREAMS],
) {
    let available = model.available();
    let signals = model.policy.signals();
    let s = &mut model.streams[stream];
    let offset = s.written;
    let mut input = source(stream, offset, len);
    let expected = if s.connection_closed {
        Err(WriteFailure::ConnectionClosed)
    } else if let Some(source) = s.reset_error {
        Err(WriteFailure::Reset(source))
    } else if matches!(s.end, ModelEnd::Closed { .. }) {
        Err(WriteFailure::Closed)
    } else if len == 0 {
        Ok(Ok(0))
    } else if let Some((end, reason)) = s.write_limit.filter(|(end, _)| s.written >= *end) {
        Err(WriteFailure::Limit {
            end: v(end),
            reason,
        })
    } else {
        let limit_room = s.write_limit.map(|(end, _)| end - s.written);
        let stream_room = s.limit - s.written;
        // storage is lent for as much as there is room for: the stream is
        // blocked only without any
        let asked = if lent && stream_room > 0 {
            len.min(stream_room)
        } else {
            len
        };
        let wanted = limit_room.map_or(asked, |room| room.min(asked));
        if signals && stream_room < wanted && s.signalled != Some(s.limit) {
            s.wants_signal = true;
        }
        let ceiling = wanted.min(stream_room);
        if ceiling == 0 {
            Ok(Err(WriteWait::StreamCredit))
        } else if available == 0 {
            Ok(Err(WriteWait::ConnectionCredit))
        } else {
            Ok(Ok(model.policy.grant(ceiling).min(available)))
        }
    };
    let outcome = if lent && len > 0 {
        senders[stream].write_lent(&mut input)
    } else {
        senders[stream].write_len(&mut input)
    };
    match (expected, outcome) {
        (Err(failure), Err(actual)) => {
            assert_eq!(failure, actual);
            assert_eq!(
                input.remaining() as u64,
                len,
                "a failed write consumes nothing"
            );
        }
        (Ok(Ok(used)), Ok(WriteOutcome::Written(report))) => {
            assert_eq!(report.new_bytes.get(), used);
            assert_eq!(input.remaining() as u64, len - used);
            let s = &mut model.streams[stream];
            s.written += used;
            s.coverage_end = s.written;
        }
        (Ok(Err(wait)), Ok(WriteOutcome::Wait(actual))) => {
            assert_eq!(wait, actual);
            assert_eq!(
                input.remaining() as u64,
                len,
                "a waiting write consumes nothing"
            );
        }
        (expected, actual) => panic!("expected {expected:?}, got {actual:?}"),
    }
}

fn expose_data<S: Sender, P: PolicyModel>(
    stream: usize,
    usage_end: u64,
    model: &mut Model<P>,
    senders: &mut [S; STREAMS],
) {
    let s = &mut model.streams[stream];
    let expected = match s.final_size() {
        Some(final_size) if usage_end > final_size => {
            Err(SenderExposeUsageError::BeyondFinalSize {
                source: BeyondFinalSizeError::check(v(final_size), v(usage_end)).unwrap_err(),
            })
        }
        _ if usage_end > s.written => Err(SenderExposeUsageError::BeyondWrittenEnd {
            source: UsageBeyondWrittenEndError::check(v(usage_end), v(s.written)).unwrap_err(),
        }),
        _ => Ok(usage_end.saturating_sub(s.exposure)),
    };
    let actual = senders[stream].expose(v(usage_end));
    assert_eq!(actual, expected.map(v));
    if let Ok(newly) = expected {
        s.exposure += newly;
    }
}

/// The end frame the contract says is due, if any.
fn due_frame(index: usize, s: &ModelStream) -> Option<(EndFrame, ModelEndFrame)> {
    if s.connection_closed || s.terminal.is_some() {
        return None;
    }
    let sid = stream_id(index);
    match s.end {
        ModelEnd::Open => None,
        ModelEnd::Closed { final_size, .. } => (!s.sent_fin).then(|| {
            (
                StreamEndFrame::Fin(fin_frame(sid, final_size)),
                ModelEndFrame::Fin,
            )
        }),
        ModelEnd::Reset {
            code: c,
            final_size,
        } => (!s.sent_reset_stream()).then(|| {
            (
                StreamEndFrame::Reset(dialect::frame(
                    sid,
                    reset_stream_frame(sid, c, final_size),
                    None,
                )),
                ModelEndFrame::Reset(ModelResetFrame::ResetStream),
            )
        }),
        ModelEnd::ResetAt {
            code: c,
            reliable,
            final_size,
        } => (s.last_reset_frame != Some(ModelResetFrame::ResetStreamAt { reliable })).then(|| {
            (
                StreamEndFrame::Reset(dialect::frame(
                    sid,
                    reset_stream_frame(sid, c, final_size),
                    Some(v(reliable)),
                )),
                ModelEndFrame::Reset(ModelResetFrame::ResetStreamAt { reliable }),
            )
        }),
    }
}

fn reset_stream_frame(stream: StreamId, code_value: u32, final_size: u64) -> ResetStreamFrame {
    ResetStreamFrame::new(
        VarIntField::shortest(stream),
        VarIntField::shortest(code(code_value)),
        VarIntField::shortest(v(final_size)),
    )
}

/// An end frame as the model records it once exposed.
#[derive(Clone, Copy, Debug)]
enum ModelEndFrame {
    Fin,
    Reset(ModelResetFrame),
}

fn fin_frame(stream: StreamId, final_size: u64) -> StreamFrame<&'static [u8], UndecidedLength> {
    let offset = (final_size > 0).then(|| VarIntField::shortest(v(final_size)));
    StreamFrame::new(VarIntField::shortest(stream), offset, &[][..], true).unwrap()
}

fn send_end_frame<S: Sender, P: PolicyModel>(
    stream: usize,
    expose: bool,
    model: &mut Model<P>,
    senders: &mut [S; STREAMS],
) {
    let s = &mut model.streams[stream];
    let expected = due_frame(stream, s);
    let actual = senders[stream].end_frame(expose);
    match (expected, actual) {
        (None, None) => {}
        (Some((frame, recorded)), Some((actual, committed))) => {
            assert_eq!(actual, frame, "the end frame that is due");
            if !expose {
                assert_eq!(committed, None);
                return;
            }
            let final_size = s
                .final_size()
                .expect("an end frame follows a committed end");
            assert_eq!(committed, Some(v(final_size.saturating_sub(s.exposure))));
            s.exposure = s.exposure.max(final_size);
            s.exposed_final = Some(final_size);
            match recorded {
                ModelEndFrame::Fin => s.sent_fin = true,
                ModelEndFrame::Reset(reset) => s.last_reset_frame = Some(reset),
            }
        }
        (expected, actual) => panic!("expected {expected:?}, got {actual:?}"),
    }
}

fn reset<S: Sender, P: PolicyModel>(
    stream: usize,
    at: bool,
    requested: u32,
    reliable: u64,
    final_size: Option<u64>,
    model: &mut Model<P>,
    senders: &mut [S; STREAMS],
) {
    // A plain reset has reliable size zero, whatever the generator drew.
    let reliable = if at { reliable } else { 0 };
    let s = &model.streams[stream];
    let code_value = code(requested);
    // The order in which the sender checks a reset: connection, identical
    // target, error code and final size, terminal state, what a reset with a
    // reliable size adds (reliable size, kind, prefix), final size range.
    let expected: Result<Option<(u64, u64)>, ResetFailure> = (|| {
        use ResetFailure as E;
        if s.connection_closed {
            return Err(E::ConnectionClosed(LayerEndedError::new(
                LayerEnd::ConnectionClosed(close_reason()),
            )));
        }
        // The reset in effect: its kind, error code, reliable size and final
        // size.
        let effective = match s.end {
            ModelEnd::Reset {
                code: current,
                final_size: fixed,
            } => Some((false, current, 0, fixed)),
            ModelEnd::ResetAt {
                code: current,
                reliable: effective,
                final_size: fixed,
            } => Some((true, current, effective, fixed)),
            ModelEnd::Closed { .. } | ModelEnd::Open => None,
        };
        match s.end {
            ModelEnd::Reset { .. } | ModelEnd::ResetAt { .. } => {
                let (effective_at, current, effective, fixed) = effective.unwrap();
                if effective_at == at
                    && current == requested
                    && effective == reliable
                    && final_size.is_none_or(|size| size == fixed)
                {
                    return Ok(None);
                }
                if current != requested {
                    return Err(E::ErrorCodeConflict(
                        ResetCodeChangeError::check(code(current), code_value).unwrap_err(),
                    ));
                }
                if let Some(size) = final_size.filter(|size| *size != fixed) {
                    return Err(E::FinalSizeConflictsWithReset(
                        FinalSizeChangeError::check(v(fixed), v(size)).unwrap_err(),
                    ));
                }
            }
            ModelEnd::Closed {
                final_size: fixed, ..
            } => {
                if let Some(size) = final_size.filter(|size| *size != fixed) {
                    return Err(E::FinalSizeConflictsWithClose(
                        FinalSizeChangeError::check(v(fixed), v(size)).unwrap_err(),
                    ));
                }
            }
            ModelEnd::Open => {}
        }
        if let Some(state) = s.terminal {
            return Err(E::ProtocolTerminal(
                ProtocolTerminalError::check(Some(state)).unwrap_err(),
            ));
        }
        if let Some((effective_at, _, effective, _)) = effective {
            if reliable > effective {
                return Err(E::ReliableSizeIncrease {
                    effective,
                    requested: reliable,
                });
            }
            if at && !effective_at {
                return Err(E::PlainResetEffective);
            }
        }
        if reliable > s.written {
            return Err(E::ReliablePrefixNotPrepared {
                reliable,
                written: s.written,
            });
        }
        let chosen = match s.final_size() {
            Some(fixed) => fixed,
            None => {
                let minimum = s.exposure.max(reliable);
                match final_size {
                    Some(size) if size < reliable => {
                        return Err(E::FinalSizeBelowReliableSize {
                            final_size: size,
                            reliable,
                        });
                    }
                    Some(size) if size < s.exposure => {
                        return Err(E::FinalSizeBelowExposure(
                            FinalSizeBelowExposureError::check(v(size), v(s.exposure)).unwrap_err(),
                        ));
                    }
                    Some(size) if size > s.written => {
                        return Err(E::FinalSizeBeyondWrittenEnd(
                            FinalSizeBeyondWrittenEndError::check(v(size), v(s.written))
                                .unwrap_err(),
                        ));
                    }
                    Some(size) => size,
                    None => model.policy.complete(minimum, s.written),
                }
            }
        };
        Ok(Some((reliable, chosen)))
    })();
    let actual = senders[stream].request(at.then(|| v(reliable)), code_value, final_size.map(v));
    assert_eq!(actual, expected.clone().map(|_| ()));
    if let Ok(Some((reliable, chosen))) = expected {
        let s = &mut model.streams[stream];
        if at {
            s.commit_reset_at(requested, reliable, chosen, EndSource::Application);
        } else {
            s.commit_reset(requested, chosen, EndSource::Application);
        }
    }
}
