//! The peer's reset ahead of the data a read would still deliver, and whether
//! reading ended.
use super::*;
use sakuya_stream_v1::connection::{LayerEnd, LayerEndedError};

fn reset_facts(receiver: &Receiver<impl ReceiveTerminationPolicy>) -> RemoteReset {
    receiver.remote_reset().expect("the stream was reset")
}

#[test]
fn a_reset_is_told_before_the_data_and_takes_none_of_it() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    assert_eq!(receiver.reset_received(), None);
    receiver
        .on_reset_stream(reset(4, 200), &mut connection)
        .unwrap();
    let told = Some(ReadError::Reset {
        reset: reset_facts(&receiver),
        complete: false,
    });
    assert_eq!(receiver.reset_received(), told);
    assert_eq!(receiver.reset_received(), told);
    assert!(!receiver.is_reading_ended(), "no read returned the reset");
    assert_eq!(
        receiver
            .parts()
            .count(TerminationEvent::ReadResultCommitted),
        0
    );
    let (read, end) = read_all(&mut receiver);
    assert_eq!(read.len(), 100, "the data is still read");
    assert_eq!(end, reset_error(4, 200, false));
    assert_eq!(receiver.reset_received(), told);
    assert!(receiver.is_reading_ended());
}

/// Neither before nor after a read returned it.
#[test]
fn a_normal_end_is_no_reset() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(receiver.reset_received(), None);
    assert!(!receiver.is_reading_ended());
    let (_, end) = read_all(&mut receiver);
    assert_eq!(end, Ok(ReadOutcome::End));
    assert_eq!(receiver.reset_received(), None);
    assert!(receiver.is_reading_ended());
}

/// A reset of a stream whose every byte arrived counts as the reads present
/// it.
#[test]
fn a_reset_after_all_data_counts_unless_the_policy_suppresses_it() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    receiver
        .on_reset_stream(reset(4, 100), &mut connection)
        .unwrap();
    assert!(matches!(
        receiver.reset_received(),
        Some(ReadError::Reset {
            complete: false,
            ..
        })
    ));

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
    assert_eq!(receiver.reset_received(), None);
    let (_, end) = read_all(&mut receiver);
    assert_eq!(end, Ok(ReadOutcome::End));
}

#[test]
fn abandoning_dropping_and_the_layers_end_are_told_and_end_reading() {
    let (mut receiver, _connection) = new_receiver(keep_all());
    receiver.abort_reading(c(7));
    assert_eq!(
        receiver.reset_received(),
        Some(ReadError::Abandoned { code: c(7) })
    );
    assert!(receiver.is_reading_ended());
    assert!(!receiver.is_terminal(), "the STOP request waits to be sent");

    let (mut receiver, _connection) = new_receiver(keep_all());
    receiver.reader_dropped();
    assert_eq!(
        receiver.reset_received(),
        Some(ReadError::Unavailable {
            source: ReaderDroppedError
        })
    );
    assert!(receiver.is_reading_ended());

    let (mut receiver, _connection) = new_receiver(keep_all());
    receiver.layer_ended(LayerEnd::ZeroRttRejected);
    assert_eq!(
        receiver.reset_received(),
        Some(ReadError::LayerEnded {
            source: LayerEndedError::new(LayerEnd::ZeroRttRejected)
        })
    );
    assert!(receiver.is_reading_ended());
}

/// The connection is about to close for the violation: nothing is told until
/// it did.
#[test]
fn a_violation_is_told_once_the_layer_ended() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, true).lent(), &mut connection)
        .unwrap();
    receiver
        .on_reset_stream(reset(4, 50), &mut connection)
        .expect_err("another final size");
    assert_eq!(receiver.reset_received(), None);
    assert!(!receiver.is_reading_ended());
    receiver.layer_ended(LayerEnd::ZeroRttRejected);
    assert!(matches!(
        receiver.reset_received(),
        Some(ReadError::LayerEnded { .. })
    ));
}

#[test]
fn a_buffer_the_policy_destroyed_is_told_and_not_committed() {
    let (mut receiver, mut connection) = new_receiver(scripted(|event, _| match event {
        TerminationEvent::RemoteReset => TerminationDecision {
            action: BoundaryAction::Destroy { reason: "reset" },
            ..TerminationDecision::keep()
        },
        _ => TerminationDecision::keep(),
    }));
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    receiver
        .on_reset_stream(reset(4, 200), &mut connection)
        .unwrap();
    let told = receiver.reset_received();
    assert!(matches!(told, Some(ReadError::BufferDestroyed { .. })));
    assert!(!receiver.is_reading_ended());
    assert_eq!(receiver.read_chunk(NonZeroUsize::MAX).err(), told);
    assert!(receiver.is_reading_ended());
}

/// Data taken before the acceptance limit was fixed below it is still read, so
/// the limit is told only once it was.
#[test]
fn an_acceptance_limit_is_told_once_the_data_before_the_gap_was_read() {
    let (mut receiver, mut connection) = new_receiver(scripted(|event, _| match event {
        TerminationEvent::StopSent => TerminationDecision {
            action: BoundaryAction::Restrict {
                acceptance: BoundaryUpdate::Fix(v(50)),
                delivery: BoundaryUpdate::Keep,
                reason: "stopped",
            },
            ..TerminationDecision::keep()
        },
        _ => TerminationDecision::keep(),
    }));
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    receiver.stop(c(3)).unwrap();
    receiver.on_stop_sent().unwrap();
    let read =
        |receiver: &mut Receiver<_>| receiver.read_chunk(NonZeroUsize::new(60).expect("not zero"));
    assert!(matches!(read(&mut receiver), Ok(ReadOutcome::Data(_))));
    assert_eq!(receiver.reset_received(), None);
    assert!(matches!(read(&mut receiver), Ok(ReadOutcome::Data(_))));
    let told = receiver.reset_received();
    assert!(matches!(
        told,
        Some(ReadError::AcceptanceLimitReached { .. })
    ));
    assert_eq!(read(&mut receiver).err(), told);
}
