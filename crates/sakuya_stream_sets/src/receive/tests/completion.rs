//! Reception completes from the ranges the frames stated, whatever became of
//! the payload.
use super::*;
use sakuya_stream_v1::connection::LayerEnd;
use sakuya_stream_v1::receive::stop::{StopError, StopNotNeededReason};

fn completed<T: ReceiveTerminationPolicy>(receiver: &Receiver<T>) -> usize {
    receiver.parts().count(TerminationEvent::DataComplete)
}

/// The reader is gone and the buffer destroyed before the rest arrives, so
/// the destroyed buffer never sees the data that completes the stream.
#[test]
fn data_arriving_after_destruction_completes_the_stream() {
    let (mut receiver, mut connection) = new_receiver(FollowingTermination::new(c(9)));
    receiver
        .on_stream_frame(stream(0, 50, false).lent(), &mut connection)
        .unwrap();
    receiver.reader_dropped();
    assert!(receiver.parts().buffer.is_destroyed());
    assert_eq!(receiver.pending_stop(), Some(c(9)));
    assert_eq!(completed(&receiver), 0);
    receiver
        .on_stream_frame(stream(50, 50, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(receiver.parts().buffer.held_len(), 0);
    assert_eq!(completed(&receiver), 1);
    assert_eq!(receiver.pending_stop(), None);
}

#[test]
fn a_gap_filled_after_destruction_completes_the_stream() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(50, 50, true).lent(), &mut connection)
        .unwrap();
    receiver.reader_dropped();
    assert_eq!(completed(&receiver), 0);
    receiver.stop(c(1)).unwrap();
    receiver
        .on_stream_frame(stream(0, 50, false).lent(), &mut connection)
        .unwrap();
    assert_eq!(completed(&receiver), 1);
    assert_eq!(receiver.pending_stop(), None);
}

#[test]
fn complete_data_after_destruction_needs_no_request() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 50, false).lent(), &mut connection)
        .unwrap();
    receiver.reader_dropped();
    receiver
        .on_stream_frame(stream(50, 50, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(
        receiver.stop(c(1)),
        Err(StopError::StopNotNeeded {
            reason: StopNotNeededReason::DataComplete,
        })
    );
}

/// The acceptance limit cuts every later payload, yet the frames still state
/// the ranges that complete the stream.
#[test]
fn data_cut_at_the_acceptance_limit_still_counts() {
    let (mut receiver, mut connection) = new_receiver(scripted(|event, _| match event {
        TerminationEvent::StopSent => {
            restrict(BoundaryUpdate::Fix(v(100)), BoundaryUpdate::Keep, "cut")
        }
        _ => TerminationDecision::keep(),
    }));
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    receiver.stop(c(1)).unwrap();
    receiver.on_stop_sent().unwrap();
    receiver
        .on_stream_frame(stream(200, 100, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(completed(&receiver), 0);
    receiver
        .on_stream_frame(stream(100, 100, false).lent(), &mut connection)
        .unwrap();
    assert_eq!(receiver.parts().buffer.held_len(), 100);
    assert_eq!(completed(&receiver), 1);
}

/// Releasing the held tail leaves the ranges recorded.
#[test]
fn data_released_by_a_delivery_limit_still_counts() {
    let (mut receiver, mut connection) = new_receiver(scripted(|event, _| match event {
        TerminationEvent::StopSent => restrict(
            BoundaryUpdate::Keep,
            BoundaryUpdate::Fix(v(200)),
            "released",
        ),
        _ => TerminationDecision::keep(),
    }));
    receiver
        .on_stream_frame(stream(0, 500, false).lent(), &mut connection)
        .unwrap();
    receiver.stop(c(1)).unwrap();
    receiver.on_stop_sent().unwrap();
    assert_eq!(receiver.parts().buffer.held_len(), 200);
    receiver
        .on_stream_frame(stream(500, 100, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(receiver.parts().buffer.held_len(), 200);
    assert_eq!(completed(&receiver), 1);
}

/// Delivered bytes are received bytes.
#[test]
fn delivered_data_counts() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    let (read, _) = read_all(&mut receiver);
    assert_eq!(read, data(0, 100));
    receiver
        .on_stream_frame(stream(100, 100, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(completed(&receiver), 1);
}

/// Out of order, overlapping and repeated frames merge into the ranges that
/// complete the stream exactly when the last gap closes.
#[test]
fn out_of_order_overlapping_and_repeated_frames_merge() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    let frames = [
        stream(300, 50, true),
        stream(0, 100, false),
        stream(200, 100, false),
        stream(50, 100, false),
        stream(0, 100, false),
        stream(300, 50, true),
        stream(50, 100, false),
        stream(190, 20, false),
    ];
    for frame in frames {
        receiver
            .on_stream_frame(frame.lent(), &mut connection)
            .unwrap();
        assert_eq!(completed(&receiver), 0, "[150, 190) is still missing");
    }
    // Adjacent to both neighbours on each side.
    receiver
        .on_stream_frame(stream(150, 40, false).lent(), &mut connection)
        .unwrap();
    assert_eq!(completed(&receiver), 1);
}

#[test]
fn a_gap_of_one_byte_keeps_the_stream_incomplete() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 99, false).lent(), &mut connection)
        .unwrap();
    receiver
        .on_stream_frame(stream(100, 100, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(completed(&receiver), 0);
    receiver
        .on_stream_frame(stream(99, 1, false).lent(), &mut connection)
        .unwrap();
    assert_eq!(completed(&receiver), 1);
}

/// A frame that violates the protocol records no range: had its range been
/// kept, the stream below would be complete when the connection closes.
#[test]
fn a_violating_frame_records_no_range() {
    let violating = [
        // Beyond the final size of 100.
        stream(0, 150, false),
        // Changes the final size.
        stream(0, 60, true),
    ];
    for frame in violating {
        let (mut receiver, mut connection) = new_receiver(keep_all());
        receiver
            .on_stream_frame(stream(50, 50, true).lent(), &mut connection)
            .unwrap();
        assert!(
            receiver
                .on_stream_frame(frame.lent(), &mut connection)
                .is_err()
        );
        receiver.layer_ended(LayerEnd::ConnectionClosed(close_reason()));
        let (event, view) = receiver.parts().events.last().unwrap();
        assert_eq!(*event, TerminationEvent::ConnectionClosed);
        assert!(!view.fully_received);
        assert_eq!(completed(&receiver), 0);
    }
}

/// Regression test for sakuya-stream-sets/2: once the receive buffer is
/// destroyed and connection credit is released immediately, disjoint
/// out-of-order frames cannot grow `ReceivedRanges` unboundedly.
#[test]
fn disjoint_ranges_stay_bounded_after_buffer_destruction() {
    let (mut receiver, mut connection) = receiver_with(keep_all(), 64 * 1024, 4096);
    receiver.reader_dropped();

    for offset in (1u32..4096).step_by(2) {
        receiver
            .on_stream_frame(stream(offset, 1, false).lent(), &mut connection)
            .unwrap();
        if let Some(next) = connection.advertisement() {
            connection.raise_limit(next);
        } else if connection.used() == connection.limit() {
            connection.raise_limit(v(connection.released().get() as u32 + 4096));
        }
    }

    assert!(
        receiver.received.len() <= crate::receive::MAX_DESTROYED_DISJOINT_RANGES,
        "received ranges grew to {}",
        receiver.received.len()
    );
}

/// Disjoint ranges accumulated before buffer destruction are trimmed to the
/// bound when the buffer is destroyed.
#[test]
fn buffer_destruction_trims_preexisting_disjoint_ranges() {
    let (mut receiver, mut connection) = receiver_with(keep_all(), 64 * 1024, 64 * 1024);
    for offset in (1u32..400).step_by(2) {
        receiver
            .on_stream_frame(stream(offset, 1, false).lent(), &mut connection)
            .unwrap();
    }
    assert!(receiver.received.len() > crate::receive::MAX_DESTROYED_DISJOINT_RANGES);

    receiver.reader_dropped();
    assert!(
        receiver.received.len() <= crate::receive::MAX_DESTROYED_DISJOINT_RANGES,
        "received ranges remained at {}",
        receiver.received.len()
    );
}

#[test]
fn contiguous_prefix_completes_stream_after_32_high_offset_disjoint_segments() {
    let (mut receiver, mut connection) = new_receiver(FollowingTermination::new(c(9)));
    receiver.reader_dropped();

    for index in 0..crate::receive::MAX_DESTROYED_DISJOINT_RANGES {
        let offset = 1000 + (index as u32) * 2;
        receiver
            .on_stream_frame(stream(offset, 1, false).lent(), &mut connection)
            .unwrap();
    }
    assert_eq!(
        receiver.received.len(),
        crate::receive::MAX_DESTROYED_DISJOINT_RANGES
    );
    assert_eq!(completed(&receiver), 0);
    assert!(!receiver.is_terminal());

    let final_size = 1100u32;
    for start in (0..final_size).step_by(50) {
        let len = 50.min(final_size - start);
        let fin = start + len == final_size;
        receiver
            .on_stream_frame(stream(start, len, fin).lent(), &mut connection)
            .unwrap();
    }

    assert!(receiver.fully_received());
    assert_eq!(completed(&receiver), 1);
    assert!(receiver.is_terminal());
    assert_eq!(receiver.pending_stop(), None);
}
