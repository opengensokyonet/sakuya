//! Read results and their priorities.
use super::*;
use sakuya_stream_v1::connection::{LayerEnd, LayerEndedError};

fn nz(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).unwrap()
}

#[test]
fn connection_closed_keeps_the_first_reason() {
    let (mut receiver, _connection) = new_receiver(keep_all());
    receiver.layer_ended(LayerEnd::ConnectionClosed(close_reason()));
    receiver.layer_ended(LayerEnd::ConnectionClosed(CloseReason::StatelessReset));
    let Err(ReadError::LayerEnded { source }) = receiver.read_chunk(NonZeroUsize::MAX) else {
        panic!("expected a closed connection");
    };
    assert_eq!(source.end(), &LayerEnd::ConnectionClosed(close_reason()));
}

#[test]
fn connection_failure_is_not_hidden_by_held_data() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    receiver.layer_ended(LayerEnd::ConnectionClosed(close_reason()));
    let closed = Err(ReadError::LayerEnded {
        source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason())),
    });
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), closed);
    // Not by an empty target either.
    let mut empty = [0u8; 0];
    assert_eq!(
        receiver.read_into(&mut &mut empty[..]),
        Err(ReadError::LayerEnded {
            source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason())),
        })
    );
    assert!(receiver.parts().buffer.is_destroyed());
}

#[test]
fn connection_failure_overrides_a_committed_result() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 10, true).lent(), &mut connection)
        .unwrap();
    let (_, end) = read_all(&mut receiver);
    assert_eq!(end, Ok(ReadOutcome::End));
    receiver.layer_ended(LayerEnd::ConnectionClosed(close_reason()));
    assert_eq!(
        receiver.read_chunk(NonZeroUsize::MAX),
        Err(ReadError::LayerEnded {
            source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason())),
        })
    );
}

/// An empty target makes no progress and commits nothing, even when the end
/// or a reset is already known.
#[test]
fn empty_target_commits_nothing() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    receiver
        .on_reset_stream(reset(4, 200), &mut connection)
        .unwrap();
    let mut out = Vec::new();
    assert_eq!(receiver.read_into(&mut out), Ok(ReadOutcome::Data(nz(100))));
    let mut empty = [0u8; 0];
    assert_eq!(
        receiver.read_into(&mut &mut empty[..]),
        Ok(ReadOutcome::NoProgress)
    );
    assert_eq!(
        receiver
            .parts()
            .count(TerminationEvent::ReadResultCommitted),
        0
    );
    // The gap can still be filled, and the stream completes.
    receiver
        .on_stream_frame(stream(100, 100, false).lent(), &mut connection)
        .unwrap();
    let (read, end) = read_all(&mut receiver);
    assert_eq!(read, data(100, 100));
    assert_eq!(end, reset_error(4, 200, true));
}

#[test]
fn empty_target_does_not_report_the_end() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 0, true).lent(), &mut connection)
        .unwrap();
    let mut empty = [0u8; 0];
    assert_eq!(
        receiver.read_into(&mut &mut empty[..]),
        Ok(ReadOutcome::NoProgress)
    );
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), Ok(ReadOutcome::End));
    // A committed end is returned before the empty-target shortcut.
    assert_eq!(
        receiver.read_into(&mut &mut empty[..]),
        Ok(ReadOutcome::End)
    );
}

/// Data and the end are never returned by the same call.
#[test]
fn data_then_end_in_separate_calls() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 10, true).lent(), &mut connection)
        .unwrap();
    let mut out = Vec::new();
    assert_eq!(receiver.read_into(&mut out), Ok(ReadOutcome::Data(nz(10))));
    assert_eq!(out, data(0, 10));
    assert_eq!(receiver.read_into(&mut out), Ok(ReadOutcome::End));
    assert_eq!(receiver.read_into(&mut out), Ok(ReadOutcome::End));
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), Ok(ReadOutcome::End));
}

#[test]
fn both_ways_of_reading_share_one_position() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, true).lent(), &mut connection)
        .unwrap();
    let mut first = [0u8; 30];
    assert_eq!(
        receiver.read_into(&mut &mut first[..]),
        Ok(ReadOutcome::Data(nz(30)))
    );
    assert_eq!(
        receiver.read_chunk(NonZeroUsize::MAX),
        Ok(ReadOutcome::Data(data(30, 70)))
    );
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), Ok(ReadOutcome::End));
}

/// A block longer than the maximum is cut: the rest stays undelivered and
/// the next read continues from it; the end comes only after the last byte.
#[test]
fn chunk_reads_are_cut_at_the_maximum() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(
        receiver.read_chunk(nz(30)),
        Ok(ReadOutcome::Data(data(0, 30)))
    );
    assert_eq!(receiver.parts().buffer.delivered_end(), v(30));
    assert_eq!(
        receiver.read_chunk(nz(1)),
        Ok(ReadOutcome::Data(data(30, 1)))
    );
    assert_eq!(
        receiver.read_chunk(nz(200)),
        Ok(ReadOutcome::Data(data(31, 69)))
    );
    assert_eq!(receiver.read_chunk(nz(1)), Ok(ReadOutcome::End));
}

/// The maximum and a fixed delivery limit bound a chunk together: the nearer
/// one cuts it.
#[test]
fn chunk_reads_are_cut_at_the_nearer_of_maximum_and_delivery_limit() {
    let (mut receiver, mut connection) = new_receiver(scripted(|event, _| match event {
        TerminationEvent::RemoteReset => fix_both(50, "truncate"),
        _ => TerminationDecision::keep(),
    }));
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    receiver
        .on_reset_stream(reset(3, 100), &mut connection)
        .unwrap();
    assert_eq!(
        receiver.read_chunk(nz(40)),
        Ok(ReadOutcome::Data(data(0, 40)))
    );
    assert_eq!(
        receiver.read_chunk(nz(40)),
        Ok(ReadOutcome::Data(data(40, 10)))
    );
    assert!(matches!(
        receiver.read_chunk(nz(40)),
        Err(ReadError::DeliveryLimitReached { .. })
    ));
}

/// After a terminal error, reads keep returning it, and late frames do not
/// change it.
#[test]
fn terminal_error_is_stable() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_reset_stream(reset(4, 100), &mut connection)
        .unwrap();
    let error = reset_error(4, 100, false);
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), error);
    receiver
        .on_stream_frame(stream(0, 100, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), error);
    let mut out = Vec::new();
    assert_eq!(receiver.read_into(&mut out).map(|_| ()), error.map(|_| ()));
    assert_eq!(
        receiver
            .parts()
            .count(TerminationEvent::ReadResultCommitted),
        1
    );
}

/// A normal end is not rewritten by a later reset.
#[test]
fn committed_end_is_not_rewritten_by_a_reset() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 10, true).lent(), &mut connection)
        .unwrap();
    let (_, end) = read_all(&mut receiver);
    assert_eq!(end, Ok(ReadOutcome::End));
    receiver
        .on_reset_stream(reset(4, 10), &mut connection)
        .unwrap();
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), Ok(ReadOutcome::End));
}

/// A completely delivered stream that was reset reports the reset with
/// completeness, unless the policy suppresses it.
#[test]
fn complete_but_reset_presentation() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    receiver
        .on_reset_stream(reset(4, 100), &mut connection)
        .unwrap();
    let (read, end) = read_all(&mut receiver);
    assert_eq!(read.len(), 100);
    assert_eq!(end, reset_error(4, 100, true));

    let (mut receiver, mut connection) = new_receiver(scripted(|event, _| match event {
        TerminationEvent::RemoteReset => {
            TerminationDecision::keep().with_reset_presentation(ResetPresentation::Suppress)
        }
        _ => TerminationDecision::keep(),
    }));
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    receiver
        .on_reset_stream(reset(4, 100), &mut connection)
        .unwrap();
    let (read, end) = read_all(&mut receiver);
    assert_eq!(read.len(), 100);
    assert_eq!(end, Ok(ReadOutcome::End));
}

/// Waiting happens only while missing data is still expected.
#[test]
fn waits_for_expected_data_only() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    assert_eq!(
        receiver.read_chunk(NonZeroUsize::MAX),
        Ok(ReadOutcome::Wait)
    );
    receiver
        .on_stream_frame(stream(10, 10, false).lent(), &mut connection)
        .unwrap();
    assert_eq!(
        receiver.read_chunk(NonZeroUsize::MAX),
        Ok(ReadOutcome::Wait)
    );
    receiver
        .on_stream_frame(stream(0, 10, false).lent(), &mut connection)
        .unwrap();
    let (read, outcome) = read_all(&mut receiver);
    assert_eq!(read, data(0, 20));
    assert_eq!(outcome, Ok(ReadOutcome::Wait));
}

#[test]
fn read_error_delegates_to_the_closed_connection() {
    let error: ReadError<&str, TestCloseCause> = ReadError::LayerEnded {
        source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason())),
    };
    assert_eq!(
        error.to_string(),
        LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason())).to_string()
    );
    let report = snafu::Report::from_error(error).to_string();
    assert!(report.contains("the connection is closed"), "{report}");
}

#[test]
fn a_rejected_zero_rtt_attempt_fails_the_read_with_layer_ended() {
    let (mut receiver, _connection) = new_receiver(keep_all());
    receiver.layer_ended(LayerEnd::ZeroRttRejected);
    let Err(ReadError::LayerEnded { source }) = receiver.read_chunk(NonZeroUsize::MAX) else {
        panic!("the read must fail with LayerEnded");
    };
    assert_eq!(source.end(), &LayerEnd::ZeroRttRejected);
}
