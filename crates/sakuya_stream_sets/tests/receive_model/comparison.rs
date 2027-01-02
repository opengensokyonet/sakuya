use super::*;
use core::task::Poll;
use sakuya_stream_v1::receive::peer::{
    OffsetProgress, PeerEnd, PeerReceiveResult as Outcome, PeerReceiveTarget as Target, ResetWhen,
};

fn check_observations(model: &mut Model, receiver: &Receiver) {
    let current = match (model.reset, model.final_size) {
        (Some(reset), _) => PeerReceiveState::Reset(reset.remote()),
        (_, Some(size)) => PeerReceiveState::Fin {
            final_size: v(size),
        },
        _ => PeerReceiveState::Open {
            accounted_end: v(model.accounted),
        },
    };
    if model.terminal() {
        model.frozen.get_or_insert(current);
    }
    let state = model.frozen.unwrap_or(current);
    if model.closed() {
        let error = LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason()));
        assert_eq!(receiver.peer_receive_state(), Err(error.clone()));
        assert_eq!(receiver.delivered_end(), Err(error.clone()));
        assert_eq!(
            receiver.observe_peer(Target::Reset(ResetWhen::Any)),
            Poll::Ready(Err(error))
        );
        return;
    }
    assert_eq!(receiver.peer_receive_state(), Ok(state));
    assert_eq!(receiver.delivered_end(), Ok(v(model.delivered)));
    let termination = match state {
        PeerReceiveState::Open { .. } => Poll::Pending,
        PeerReceiveState::Fin { final_size } => {
            Poll::Ready(Outcome::FinalSize(PeerEnd::Fin { final_size }))
        }
        PeerReceiveState::Reset(reset) => Poll::Ready(Outcome::FinalSize(PeerEnd::Reset(reset))),
    };
    assert_eq!(
        receiver.observe_peer(Target::FinalSize),
        termination.map(Ok)
    );
    let reset = match state {
        PeerReceiveState::Reset(reset) => Some(reset),
        _ => None,
    };
    for offset in [
        0,
        model.delivered,
        model.accounted,
        model.accounted.saturating_sub(1),
    ] {
        let expected = if offset < model.accounted {
            Poll::Ready(Outcome::Beyond(OffsetProgress::Reached(v(model.accounted))))
        } else if let Some(size) = model.final_size {
            Poll::Ready(Outcome::Beyond(OffsetProgress::FinalSize(v(size))))
        } else {
            Poll::Pending
        };
        assert_eq!(
            receiver.observe_peer(Target::Beyond(v(offset))),
            expected.map(Ok)
        );
    }
    for when in [
        ResetWhen::Any,
        ResetWhen::OwedBelow(v(0)),
        ResetWhen::OwedBelow(v(model.accounted)),
        ResetWhen::OwedBelow(v(model.delivered)),
    ] {
        let matches = match when {
            ResetWhen::Any => reset,
            ResetWhen::OwedBelow(threshold) => reset.filter(|r| r.owed_end() < threshold),
        };
        let expected =
            if matches.is_some() || model.frozen.is_some() || when == ResetWhen::OwedBelow(v(0)) {
                Poll::Ready(Outcome::Reset(matches))
            } else {
                Poll::Pending
            };
        assert_eq!(receiver.observe_peer(Target::Reset(when)), expected.map(Ok));
    }
}

fn read_chunk(
    stream: usize,
    maximum: NonZeroUsize,
    model: &mut Model,
    receiver: &mut Receiver,
) -> Result<ReadOutcome<Bytes>, ReadError<u32, TestCloseCause, Facts>> {
    let actual = receiver.read_chunk(maximum);
    let expected = match model.settled() {
        Some(settled) => settled.map(Settled::outcome),
        None => {
            let run = model.deliverable();
            if run > 0 {
                let Ok(ReadOutcome::Data(chunk)) = &actual else {
                    panic!("expected data of up to {run} bytes, got {actual:?}");
                };
                assert!(!chunk.is_empty(), "a data item is never empty");
                assert!(chunk.len() as u64 <= run);
                assert!(
                    chunk.len() <= maximum.get(),
                    "a data item is at most the maximum"
                );
                assert_eq!(*chunk, content(stream, model.delivered, chunk.len() as u64));
                model.take_delivered(chunk.len() as u64);
                return actual;
            }
            model.end_or_wait().map(|outcome| match outcome {
                ReadOutcome::End => ReadOutcome::End,
                ReadOutcome::Wait => ReadOutcome::Wait,
                ReadOutcome::Data(()) | ReadOutcome::NoProgress => unreachable!(),
            })
        }
    };
    assert_eq!(actual.clone().map_err(observed), expected);
    actual
}

fn read_into(
    stream: usize,
    room: usize,
    model: &mut Model,
    receiver: &mut Receiver,
) -> Result<ReadOutcome<usize>, ReadError<u32, TestCloseCause, Facts>> {
    let mut target = BytesMut::with_capacity(room).limit(room);
    let actual = receiver
        .read_into(&mut target)
        .map(|outcome| match outcome {
            ReadOutcome::Data(copied) => ReadOutcome::Data(copied.get()),
            ReadOutcome::NoProgress => ReadOutcome::NoProgress,
            ReadOutcome::End => ReadOutcome::End,
            ReadOutcome::Wait => ReadOutcome::Wait,
        });
    let bytes = target.into_inner().freeze();
    let expected = match model.settled() {
        Some(settled) => settled.map(Settled::outcome),
        None if room == 0 => Ok(ReadOutcome::NoProgress),
        None => {
            let run = model.deliverable();
            if run > 0 {
                let copied = run.min(room as u64);
                assert_eq!(bytes, content(stream, model.delivered, copied));
                model.take_delivered(copied);
                Ok(ReadOutcome::Data(copied as usize))
            } else {
                model.end_or_wait().map(|outcome| match outcome {
                    ReadOutcome::End => ReadOutcome::End,
                    ReadOutcome::Wait => ReadOutcome::Wait,
                    ReadOutcome::Data(()) | ReadOutcome::NoProgress => unreachable!(),
                })
            }
        }
    };
    assert_eq!(actual.clone().map_err(observed), expected);
    if !matches!(expected, Ok(ReadOutcome::Data(_))) {
        assert!(bytes.is_empty(), "nothing is copied without a data result");
    }
    actual
}

fn step(
    op: &Op,
    models: &mut [Model; STREAMS],
    receivers: &mut [Receiver; STREAMS],
    connection: &mut ConnectionReceiveFlowController,
    ledger: &mut ModelConnection,
) {
    match *op {
        Op::Honest { stream, at, len } => {
            let total = models[stream].total;
            let offset = at.index(total as usize + 1) as u64;
            let len = len.min(total - offset);
            let fin = offset + len == total;
            let data = content(stream, offset, len);
            let frame = stream_frame(offset, &data, fin);
            let actual = receivers[stream].on_stream_frame(frame, connection);
            let expected = models[stream].on_frame(offset, len, fin, ledger);
            assert_eq!(actual.map_err(Violation::from_stream_frame), expected);
        }
        Op::Wild {
            stream,
            offset,
            len,
            fin,
        } => {
            let data = content(stream, offset, len);
            let frame = stream_frame(offset, &data, fin);
            let actual = receivers[stream].on_stream_frame(frame, connection);
            let expected = models[stream].on_frame(offset, len, fin, ledger);
            assert_eq!(actual.map_err(Violation::from_stream_frame), expected);
        }
        Op::Reset {
            stream,
            code: value,
            final_size,
        } => {
            let size = final_size.unwrap_or(models[stream].total);
            let frame = reset_frame(value, size);
            let expected = models[stream].on_reset(value, size, 0, true, ledger);
            dialect::on_reset_stream(&mut receivers[stream], frame, connection, expected);
        }
        Op::PartialReset {
            stream,
            code: value,
            final_size,
            owed,
        } => {
            let size = final_size.unwrap_or(models[stream].total);
            // A frame cannot state a reliable size above its final size.
            let owed = owed.min(size);
            let frame = reset_frame(value, size);
            let expected = models[stream].on_reset(value, size, owed, false, ledger);
            dialect::on_partial_reset(&mut receivers[stream], frame, owed, connection, expected);
        }
        Op::ReadChunk { stream, maximum } => {
            drop(read_chunk(
                stream,
                maximum,
                &mut models[stream],
                &mut receivers[stream],
            ));
        }
        Op::ReadInto { stream, room } => {
            drop(read_into(
                stream,
                room,
                &mut models[stream],
                &mut receivers[stream],
            ));
        }
        Op::Stop {
            stream,
            code: value,
        } => {
            let actual = receivers[stream].stop(code(value));
            let model = &mut models[stream];
            let expected = if model.closed() {
                Err(StopError::LayerEnded {
                    source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason())),
                })
            } else if let Some(installed) = model.stop.code() {
                if installed == value {
                    Ok(())
                } else {
                    Err(StopError::StopConflict {
                        installed: code(installed),
                        requested: code(value),
                    })
                }
            } else if let Some(reason) = model.stop_not_needed() {
                Err(StopError::StopNotNeeded { reason })
            } else {
                model.stop = Stop::Pending(value);
                model.event(TerminationEvent::StopRequested);
                Ok(())
            };
            assert_eq!(actual, expected);
        }
        Op::StopSent { stream } => {
            let actual = receivers[stream].on_stop_sent();
            let model = &mut models[stream];
            match model.stop {
                Stop::None => assert!(actual.is_err()),
                Stop::Sent(_) => assert!(actual.is_ok()),
                Stop::Pending(value) => {
                    assert!(actual.is_ok());
                    model.stop = Stop::Sent(value);
                    model.event(TerminationEvent::StopSent);
                }
            }
        }
        Op::AbortReading {
            stream,
            code: value,
        } => {
            receivers[stream].abort_reading(code(value));
            let model = &mut models[stream];
            if !model.closed() {
                if model.stop == Stop::None && model.stop_not_needed().is_none() {
                    model.stop = Stop::Pending(value);
                    model.event(TerminationEvent::StopRequested);
                }
                if model.reading == Reading::Open {
                    model.commit_error(Expected::Abandoned(code(value)));
                }
            }
        }
        Op::ReaderDropped { stream } => {
            receivers[stream].reader_dropped();
            let model = &mut models[stream];
            if !model.reader_dropped() {
                model.reading = Reading::Dropped {
                    committed: model.committed(),
                };
                model.destroy(None);
                model.event(TerminationEvent::ReaderDropped);
            }
        }
        Op::ConnectionClosed { stream } => {
            receivers[stream].layer_ended(LayerEnd::ConnectionClosed(close_reason()));
            let model = &mut models[stream];
            if !model.closed() {
                model.close();
            }
        }
        Op::OpenLimit { stream, limit } => {
            receivers[stream].open_limit(v(limit));
            let model = &mut models[stream];
            model.opened_limit = model.opened_limit.max(limit);
        }
        Op::RaiseConnection { limit } => {
            assert_eq!(connection.raise_limit(v(limit)), limit > ledger.limit);
            ledger.limit = ledger.limit.max(limit);
        }
        Op::ReportRelease { stream } => {
            receivers[stream].report_release(connection).unwrap();
            models[stream].report(ledger);
        }
        Op::Blocked { stream } => receivers[stream].on_stream_data_blocked(v(0)),
    }
}

fn check(
    models: &mut [Model; STREAMS],
    receivers: &[Receiver; STREAMS],
    connection: &ConnectionReceiveFlowController,
    ledger: &ModelConnection,
    target: u64,
) {
    for (model, receiver) in models.iter_mut().zip(receivers) {
        check_observations(model, receiver);
        let buffer = &receiver.parts().buffer;
        assert_eq!(
            buffer.accounted_end().get(),
            model.accounted,
            "accounted end"
        );
        assert_eq!(
            buffer.final_size().map(VarInt::get),
            model.final_size,
            "final size"
        );
        assert_eq!(
            buffer.delivered_end().get(),
            model.delivered,
            "delivered end"
        );
        assert_eq!(
            buffer.held_len(),
            model.held.iter().filter(|held| **held).count(),
            "held bytes"
        );
        assert_eq!(buffer.is_destroyed(), model.destroyed(), "destroyed");
        assert_eq!(receiver.is_terminal(), model.terminal(), "terminal");
        assert_eq!(
            receiver.is_reading_ended(),
            model.closed() || model.committed_or_dropped(),
            "reading ended"
        );
        assert_eq!(
            receiver.reset_received().map(observed),
            model.reset_received(),
            "reset received"
        );
        assert_eq!(
            receiver.closed().cloned(),
            model
                .closed()
                .then(|| LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason()))),
            "closure"
        );
        assert_eq!(
            receiver.remote_reset(),
            model.reset.map(Reset::remote),
            "reset facts"
        );
        assert_eq!(
            fixed(receiver.acceptance_limit()),
            model.acceptance.map(|l| l.at)
        );
        assert_eq!(
            fixed(receiver.delivery_limit()),
            model.delivery.map(|l| l.at)
        );
        assert_eq!(receiver.opened_limit().get(), model.opened_limit);
        let pending = match model.stop {
            Stop::Pending(value) if !model.closed() && model.stop_not_needed().is_none() => {
                Some(code(value))
            }
            _ => None,
        };
        assert_eq!(receiver.pending_stop(), pending, "pending STOP");
        let advertised =
            (!model.closed() && model.final_size.is_none() && target > model.opened_limit)
                .then(|| v(target));
        assert_eq!(receiver.advertisement(), advertised, "advertisement");
        // RFC 9000 §4.5: everything delivered lies within the final size, also
        // after a violation, which leaves no trace.
        if let Some(final_size) = model.final_size {
            assert!(model.delivered <= final_size);
            assert!(model.accounted <= final_size);
        }
    }
    assert_eq!(connection.limit().get(), ledger.limit, "connection limit");
    assert_eq!(connection.used().get(), ledger.used, "connection usage");
    assert_eq!(connection.released().get(), ledger.released, "released");
    assert!(ledger.released <= ledger.used);
    let accounted: u64 = models.iter().map(|m| m.accounted).sum();
    assert!(
        ledger.used <= accounted,
        "usage counts every stream's accounted end once"
    );
}

/// After the sequence the peer delivers the whole stream; a reader that keeps
/// reading must reach a terminal result, never wait for a gap that nothing can
/// fill, and read exactly the stream's bytes.
fn drain(
    stream: usize,
    model: &mut Model,
    receiver: &mut Receiver,
    connection: &mut ConnectionReceiveFlowController,
    ledger: &mut ModelConnection,
) {
    if model.link != Link::Open {
        return;
    }
    // The limits that belong to the peer are not what is tested here.
    receiver.open_limit(v(model.total));
    model.opened_limit = model.opened_limit.max(model.total);
    if ledger.limit < ledger.used + model.total {
        ledger.limit = ledger.used + model.total;
        connection.raise_limit(v(ledger.limit));
    }
    let total = model.final_size.unwrap_or(model.total);
    if model.accounted > total {
        return;
    }
    let data = content(stream, 0, total);
    let frame = stream_frame(0, &data, true);
    let actual = receiver.on_stream_frame(frame, connection);
    let expected = model.on_frame(0, total, true, ledger);
    assert_eq!(actual.map_err(Violation::from_stream_frame), expected);
    if actual.is_err() {
        return;
    }
    loop {
        match read_chunk(stream, NonZeroUsize::MAX, model, receiver) {
            Ok(ReadOutcome::Data(_)) => {}
            Ok(ReadOutcome::Wait) => panic!("a reader waits although nothing can arrive"),
            Ok(ReadOutcome::End | ReadOutcome::NoProgress) | Err(_) => break,
        }
    }
    let first = read_chunk(stream, NonZeroUsize::MAX, model, receiver);
    let second = read_chunk(stream, NonZeroUsize::MAX, model, receiver);
    assert_eq!(first, second, "repeated reads return one result");
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run(
    ops: &[Op],
    script: Script,
    totals: [u64; STREAMS],
    limits: [u64; STREAMS],
    connection_limit: u64,
    target: u64,
) {
    let mut connection = ConnectionReceiveFlowController::new(v(connection_limit));
    let mut ledger = ModelConnection {
        limit: connection_limit,
        ..ModelConnection::default()
    };
    let make = |limit| -> Receiver {
        StreamReceiver::new(
            Parts {
                buffer: FragmentedStreamReceiveBuffer::new(),
                intent: AdvertisementIntent::Advertise {
                    target_limit: v(target),
                },
                script,
            },
            v(limit),
        )
    };
    let mut receivers = [make(limits[0]), make(limits[1])];
    let mut models = [
        Model::new(totals[0], script, limits[0]),
        Model::new(totals[1], script, limits[1]),
    ];
    for op in ops {
        let before: Vec<_> = models
            .iter()
            .map(|m| (m.accounted, m.delivered, m.final_size))
            .collect();
        step(
            op,
            &mut models,
            &mut receivers,
            &mut connection,
            &mut ledger,
        );
        check(&mut models, &receivers, &connection, &ledger, target);
        for ((accounted, delivered, final_size), model) in before.into_iter().zip(&models) {
            assert!(model.accounted >= accounted, "accounted end fell");
            assert!(model.delivered >= delivered, "delivery moved back");
            if let Some(final_size) = final_size {
                assert_eq!(model.final_size, Some(final_size), "final size changed");
            }
        }
    }
    let [first, second] = &mut models;
    let [one, two] = &mut receivers;
    drain(0, first, one, &mut connection, &mut ledger);
    drain(1, second, two, &mut connection, &mut ledger);
    check(&mut models, &receivers, &connection, &ledger, target);
}
