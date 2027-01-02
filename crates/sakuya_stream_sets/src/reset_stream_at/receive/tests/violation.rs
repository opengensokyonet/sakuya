use super::*;

#[test]
fn final_size_changed() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, true).lent(), &mut connection)
        .unwrap();
    let (expected, expected_at) = shared(rfc9000(
        FinalSizeChangeError::check(v(100), v(200)).unwrap_err(),
    ));
    let error = reset_at_violation(&mut receiver, &mut connection, reset_at(1, 200, 0));
    assert_eq!(error, expected_at);
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::FINAL_SIZE_ERROR
    );

    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, true).lent(), &mut connection)
        .unwrap();
    let error = reset_violation(&mut receiver, &mut connection, reset(1, 200));
    assert_eq!(error, expected);
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::FINAL_SIZE_ERROR
    );
}

#[test]
fn final_size_below_received() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    let (_, expected) = shared(rfc9000(
        FinalSizeBelowReceivedError::check(v(50), v(100)).unwrap_err(),
    ));
    let error = reset_at_violation(&mut receiver, &mut connection, reset_at(1, 50, 10));
    assert_eq!(error, expected);
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::FINAL_SIZE_ERROR
    );
}

/// `RESET_STREAM_AT` after `RESET_STREAM` with another error code.
#[test]
fn reset_code_changed() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_reset_stream(reset(1, 100), &mut connection)
        .unwrap();
    let (_, expected) = shared(ResetCodeChangeError::check(c(1), c(2)).unwrap_err());
    let error = reset_at_violation(&mut receiver, &mut connection, reset_at(2, 100, 10));
    assert_eq!(error, expected);
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::STREAM_STATE_ERROR
    );
}

/// `RESET_STREAM` after `RESET_STREAM_AT` with another error code.
#[test]
fn reset_stream_changes_the_code() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_reset_stream_at(reset_at(1, 100, 50), &mut connection)
        .unwrap();
    let error = reset_violation(&mut receiver, &mut connection, reset(2, 100));
    assert_eq!(
        error,
        ResetAtOnResetStreamError::ResetCodeChanged {
            source: ResetCodeChangeError::check(c(1), c(2)).unwrap_err(),
        }
    );
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::STREAM_STATE_ERROR
    );
}

/// Two `RESET_STREAM` frames with different error codes violate the
/// protocol on a stream that takes `RESET_STREAM_AT`.
#[test]
fn second_reset_stream_changes_the_code() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_reset_stream(reset(1, 100), &mut connection)
        .unwrap();
    let error = reset_violation(&mut receiver, &mut connection, reset(2, 100));
    assert_eq!(
        error,
        ResetAtOnResetStreamError::ResetCodeChanged {
            source: ResetCodeChangeError::check(c(1), c(2)).unwrap_err(),
        }
    );
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::STREAM_STATE_ERROR
    );
    // The stream waits for the connection to close.
    assert_eq!(
        receiver.read_chunk(NonZeroUsize::MAX),
        Ok(ReadOutcome::Wait)
    );
}

/// The final size is checked before the error code.
#[test]
fn final_size_is_checked_before_the_code() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_reset_stream(reset(1, 100), &mut connection)
        .unwrap();
    let error = reset_violation(&mut receiver, &mut connection, reset(2, 200));
    assert_eq!(
        error,
        rfc9000(FinalSizeChangeError::check(v(100), v(200)).unwrap_err())
    );
}

#[test]
fn stream_limit_exceeded() {
    let (mut receiver, mut connection) = receiver_with(keep_all(), 1000, 1 << 20);
    let (expected, expected_at) = shared(rfc9000(
        StreamLimitExceededError::check(v(1001), v(1000)).unwrap_err(),
    ));
    let error = reset_at_violation(&mut receiver, &mut connection, reset_at(1, 1001, 10));
    assert_eq!(error, expected_at);
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::FLOW_CONTROL_ERROR
    );

    let (mut receiver, mut connection) = receiver_with(keep_all(), 1000, 1 << 20);
    let error = reset_violation(&mut receiver, &mut connection, reset(1, 1001));
    assert_eq!(error, expected);
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::FLOW_CONTROL_ERROR
    );
}

#[test]
fn connection_limit_exceeded() {
    let (mut receiver, mut connection) = receiver_with(keep_all(), 1000, 100);
    let error = reset_at_violation(&mut receiver, &mut connection, reset_at(1, 101, 10));
    let ResetAtOnResetStreamError::ResetStream {
        source: OnResetStreamError::ConnectionLimitExceeded { source },
    } = error
    else {
        panic!("expected a connection limit violation, got {error:?}");
    };
    assert_eq!(
        (source.used(), source.increase(), source.limit()),
        (VarInt::ZERO, v(101), v(100))
    );
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::FLOW_CONTROL_ERROR
    );
}

/// The entry point every kind of reset shares tells the two kinds of
/// failure apart.
#[test]
fn the_shared_entry_point_keeps_the_kinds_apart() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_remote_reset(reset_at(1, 100, 50), &mut connection)
        .unwrap();
    assert_eq!(receiver.remote_reset(), Some(facts(1, 100, 50)));
    let error = violation(&mut receiver, &mut connection, |receiver, connection| {
        receiver.on_remote_reset(reset(2, 100), connection)
    });
    assert_eq!(
        error,
        OnRemoteResetError::Conflict {
            source: ResetCodeChangeError::check(c(1), c(2)).unwrap_err(),
        }
    );
}

/// Between a violation and the connection's closure, and after the
/// closure, both reset frames are ignored, also a malformed one.
#[test]
fn frames_are_ignored_after_a_violation_and_after_the_close() {
    let (mut receiver, mut connection) = receiver_with(keep_all(), 1000, 1 << 20);
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    reset_at_violation(&mut receiver, &mut connection, reset_at(1, 2000, 10));
    let before = snapshot(&receiver, &connection);
    assert_eq!(
        receiver.on_reset_stream(reset(1, 300), &mut connection),
        Ok(())
    );
    assert_eq!(
        receiver.on_reset_stream_at(reset_at(1, 300, 200), &mut connection),
        Ok(())
    );
    assert_eq!(
        receiver.on_reset_stream_at(reset_at(1, 50, 40), &mut connection),
        Ok(())
    );
    assert_eq!(snapshot(&receiver, &connection), before);
    assert_eq!(
        receiver.read_chunk(NonZeroUsize::MAX),
        Ok(ReadOutcome::Wait)
    );

    receiver.layer_ended(LayerEnd::ConnectionClosed(close_reason()));
    let before = snapshot(&receiver, &connection);
    assert_eq!(
        receiver.on_reset_stream(reset(1, 300), &mut connection),
        Ok(())
    );
    assert_eq!(
        receiver.on_reset_stream_at(reset_at(1, 50, 40), &mut connection),
        Ok(())
    );
    assert_eq!(snapshot(&receiver, &connection), before);
    assert_eq!(
        receiver.read_chunk(NonZeroUsize::MAX),
        Err(ReadError::LayerEnded {
            source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason())),
        })
    );
}
