//! Abandoning reception on this side.
use super::*;
use sakuya_stream_v1::connection::{LayerEnd, LayerEndedError};

fn abandoned<R>(code: u32) -> ChunkRead<R> {
    Err(ReadError::Abandoned { code: c(code) })
}

#[test]
fn unread_data_is_dropped_and_a_stop_requested() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    receiver.abort_reading(c(7));
    assert_eq!(receiver.pending_stop(), Some(c(7)));
    assert!(receiver.parts().buffer.is_destroyed());
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), abandoned(7));
    let mut target = Vec::new();
    assert_eq!(
        receiver.read_into(&mut target),
        Err(ReadError::Abandoned { code: c(7) })
    );
    assert_eq!(
        receiver.parts().event_kinds(),
        [
            TerminationEvent::StopRequested,
            TerminationEvent::ReadResultCommitted
        ]
    );
    // what was held counts as released, and later data as it arrives
    receiver.report_release(&mut connection).unwrap();
    receiver
        .on_stream_frame(stream(100, 100, false).lent(), &mut connection)
        .unwrap();
    assert_eq!(connection.released(), v(200));
    assert_eq!(receiver.parts().buffer.held_len(), 0);
}

#[test]
fn an_installed_request_keeps_its_code() {
    let (mut receiver, _connection) = new_receiver(keep_all());
    receiver.stop(c(3)).unwrap();
    receiver.abort_reading(c(7));
    assert_eq!(receiver.pending_stop(), Some(c(3)));
    assert_eq!(receiver.parts().count(TerminationEvent::StopRequested), 1);
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), abandoned(7));
}

#[test]
fn a_sent_request_is_not_sent_again() {
    let (mut receiver, _connection) = new_receiver(keep_all());
    receiver.stop(c(3)).unwrap();
    receiver.on_stop_sent().unwrap();
    receiver.abort_reading(c(7));
    assert_eq!(receiver.pending_stop(), None);
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), abandoned(7));
}

#[test]
fn the_first_abandonment_stays() {
    let (mut receiver, _connection) = new_receiver(keep_all());
    receiver.abort_reading(c(7));
    receiver.abort_reading(c(8));
    assert_eq!(receiver.pending_stop(), Some(c(7)));
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), abandoned(7));
}

#[test]
fn a_complete_or_reset_stream_is_not_asked_to_stop() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, true).lent(), &mut connection)
        .unwrap();
    receiver.abort_reading(c(7));
    assert_eq!(receiver.pending_stop(), None);
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), abandoned(7));
    assert!(receiver.is_terminal());

    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_reset_stream(reset(4, 100), &mut connection)
        .unwrap();
    receiver.abort_reading(c(7));
    assert_eq!(receiver.pending_stop(), None);
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), abandoned(7));
    assert!(receiver.is_terminal());
}

#[test]
fn an_abandoned_stream_ends_once_the_peer_finished() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver.abort_reading(c(7));
    assert!(!receiver.is_terminal(), "the peer may still send");
    receiver
        .on_reset_stream(reset(4, 100), &mut connection)
        .unwrap();
    assert!(receiver.is_terminal());
    assert_eq!(connection.released(), v(100));
    // the peer's reset does not replace what the application was told
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), abandoned(7));
}

#[test]
fn a_committed_result_stays() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, true).lent(), &mut connection)
        .unwrap();
    let (_, end) = read_all(&mut receiver);
    assert_eq!(end, Ok(ReadOutcome::End));
    assert_eq!(receiver.reset_received(), None);
    receiver.abort_reading(c(7));
    receiver.abort_reading(c(8));
    assert_eq!(
        receiver.reset_received(),
        Some(ReadError::Abandoned { code: c(7) })
    );
    assert_eq!(receiver.pending_stop(), None);
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), Ok(ReadOutcome::End));
}

/// A result that only this side decided stays, once a read returned it.
#[test]
fn a_committed_local_result_stays() {
    let (mut receiver, _connection) = new_receiver(scripted(|event, _| match event {
        TerminationEvent::StopSent => destroy("stopped"),
        _ => TerminationDecision::keep(),
    }));
    receiver.stop(c(3)).unwrap();
    receiver.on_stop_sent().unwrap();
    let committed = receiver.read_chunk(NonZeroUsize::MAX);
    assert!(matches!(committed, Err(ReadError::BufferDestroyed { .. })));
    receiver.abort_reading(c(7));
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), committed);
}

#[test]
fn an_ended_layer_keeps_its_error() {
    let ended = Err(ReadError::LayerEnded {
        source: LayerEndedError::new(LayerEnd::ConnectionClosed(close_reason())),
    });
    let (mut receiver, _connection) = new_receiver(keep_all());
    receiver.layer_ended(LayerEnd::ConnectionClosed(close_reason()));
    receiver.abort_reading(c(7));
    assert_eq!(receiver.pending_stop(), None);
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), ended);

    let (mut receiver, _connection) = new_receiver(keep_all());
    receiver.abort_reading(c(7));
    receiver.layer_ended(LayerEnd::ConnectionClosed(close_reason()));
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX), ended);
}

#[test]
fn empty_eof_remains_readable_while_reset_wait_reports_abandonment() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 0, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(receiver.read_chunk(NonZeroUsize::MIN), Ok(ReadOutcome::End));
    assert_eq!(receiver.reset_received(), None);
    receiver.abort_reading(c(17));
    for _ in 0..2 {
        assert_eq!(receiver.read_chunk(NonZeroUsize::MIN), Ok(ReadOutcome::End));
        assert_eq!(
            receiver.reset_received(),
            Some(ReadError::Abandoned { code: c(17) })
        );
    }
}
