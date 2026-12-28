//! Full delivery of a FIN and its data can settle a later RESET_STREAM.

use crate::v1::streams::comparison_tests::{visit, write_segment};
use core::{
    future::Future as _,
    num::NonZeroUsize,
    pin::pin,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use sakuya_stream_v1::{
    send::SendTerminalState,
    send_options::{SendOptions, destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_wire_v1::{application_error::ApplicationErrorCode, stream_id::StreamId};

use super::{
    super::{
        SendBufferLimit,
        locked::tests::{Read, sent_stream, written_through},
        send::{ResetStreamSummary, StreamIntentKey, StreamSetFrameSummary, StreamSummary},
    },
    ComparedSet, Locked, Owned,
    final_size::{Harness, Writer, on_both_sets, v, write},
    publisher_panics::Task,
};
use crate::v1::application_handles::stream::{
    AllAcknowledgedError, CloseStream as _, ResetStream as _,
};

on_both_sets!(
    a_fin_with_data_settles_an_unsent_reset,
    a_fin_alone_leaves_the_data_outstanding,
    data_without_an_exposed_fin_cannot_settle_a_reset,
    a_late_acknowledgment_fills_the_last_gap_after_reset,
    a_reset_lost_after_full_delivery_stays_withdrawn,
    a_stop_after_the_fin_keeps_the_same_delivery_proof,
    a_lost_fin_can_finish_delivery_across_an_acknowledged_gap,
    what_is_kept_of_the_data_counts_as_buffered,
);

fn id() -> StreamId {
    StreamId::from(v(2))
}

fn code() -> ApplicationErrorCode {
    ApplicationErrorCode::new(v(7))
}

fn send<S: ComparedSet>(h: &Harness<S>) -> StreamSummary {
    h.drive(|set, publish| sent_stream(set, publish, id(), 100, true))
}

fn ack<S: ComparedSet>(h: &Harness<S>, data: StreamSummary) {
    h.drive(|set, publish| set.on_frame_delivered(publish, StreamSetFrameSummary::Stream(data)));
}

fn reset<S: ComparedSet>(h: &Harness<S>) -> Vec<Read> {
    h.drive(|set, publish| {
        written_through(set, publish, StreamIntentKey::ResetStream(id()), 100, true)
    })
}

fn lose_reset<S: ComparedSet>(h: &Harness<S>, size: u32) {
    let summary = StreamSetFrameSummary::ResetStream(ResetStreamSummary {
        stream_id: id(),
        final_size: v(size),
        reliable_size: v(0),
        acknowledged_state: SendTerminalState::ResetRecvd,
    });
    h.drive(|set, publish| set.on_frame_lost(publish, summary));
}

fn a_fin_with_data_settles_an_unsent_reset<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let (mut writer, _) = h.writer();
    write(&mut writer, 1);
    writer.close().unwrap();
    let data = send(&h);
    assert!(data.fin);
    writer.reset(code()).unwrap();
    ack(&h, data);
    assert!(reset(&h).is_empty());
    assert!(matches!(
        pin!(writer.all_acknowledged()).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(AllAcknowledgedError::Reset { .. }))
    ));
}

fn a_fin_alone_leaves_the_data_outstanding<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let (mut writer, _) = h.writer();
    write(&mut writer, 10);
    let data = send(&h);
    writer.close().unwrap();
    let fin = send(&h);
    assert!(fin.fin && fin.len == 0);
    writer.reset(code()).unwrap();
    ack(&h, fin);
    assert_eq!(
        reset(&h),
        [Read::ResetStream {
            stream: id(),
            final_size: v(10)
        }]
    );
    lose_reset(&h, 10);
    ack(&h, data);
    assert!(reset(&h).is_empty());
}

fn data_without_an_exposed_fin_cannot_settle_a_reset<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let (mut writer, _) = h.writer();
    write(&mut writer, 1);
    let data = send(&h);
    writer.close().unwrap();
    writer.reset(code()).unwrap();
    ack(&h, data);
    assert_eq!(
        reset(&h),
        [Read::ResetStream {
            stream: id(),
            final_size: v(1)
        }]
    );
}

fn a_late_acknowledgment_fills_the_last_gap_after_reset<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let (mut writer, _) = h.writer();
    write(&mut writer, 65);
    let first = send(&h);
    write(&mut writer, 10);
    let middle = send(&h);
    write(&mut writer, 10);
    writer.close().unwrap();
    let last = send(&h);
    assert!(last.fin);
    writer.reset(code()).unwrap();
    h.drive(|set, publish| set.on_frame_lost(publish, StreamSetFrameSummary::Stream(middle)));
    assert!(
        h.drive(|set, publish| written_through(
            set,
            publish,
            StreamIntentKey::Stream(id()),
            100,
            true
        ))
        .is_empty()
    );
    ack(&h, last);
    ack(&h, first);
    ack(&h, first);
    assert_eq!(
        reset(&h),
        [Read::ResetStream {
            stream: id(),
            final_size: v(85)
        }]
    );
    lose_reset(&h, 85);
    ack(&h, middle);
    assert!(reset(&h).is_empty());
}

fn a_reset_lost_after_full_delivery_stays_withdrawn<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let (mut writer, _) = h.writer();
    write(&mut writer, 10);
    writer.close().unwrap();
    let data = send(&h);
    writer.reset(code()).unwrap();
    assert_eq!(
        reset(&h),
        [Read::ResetStream {
            stream: id(),
            final_size: v(10)
        }]
    );
    ack(&h, data);
    lose_reset(&h, 10);
    assert!(reset(&h).is_empty());
}

fn a_stop_after_the_fin_keeps_the_same_delivery_proof<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let (mut writer, stream) = h.writer();
    write(&mut writer, 10);
    writer.close().unwrap();
    let data = send(&h);
    h.stop_sending(stream);
    assert_eq!(
        reset(&h),
        [Read::ResetStream {
            stream: id(),
            final_size: v(10)
        }]
    );
    lose_reset(&h, 10);
    ack(&h, data);
    assert!(reset(&h).is_empty());
}

fn a_lost_fin_can_finish_delivery_across_an_acknowledged_gap<S: ComparedSet>() {
    let h = Harness::<S>::new();
    let (mut writer, _) = h.writer();
    write(&mut writer, 10);
    let first = send(&h);
    write(&mut writer, 10);
    let gap = send(&h);
    write(&mut writer, 10);
    writer.close().unwrap();
    let last = send(&h);
    ack(&h, gap);
    h.drive(|set, publish| set.on_frame_lost(publish, StreamSetFrameSummary::Stream(last)));
    writer.reset(code()).unwrap();
    ack(&h, first);
    ack(&h, last);
    assert!(reset(&h).is_empty());
}

/// With a send buffer that takes one write at a time, the write of another
/// stream waits until the data of the reset stream is acknowledged.
fn what_is_kept_of_the_data_counts_as_buffered<S: ComparedSet>() {
    let h = Harness::<S>::with_limits(1000, SendBufferLimit::Fixed(NonZeroUsize::MIN));
    let (mut writer, _) = h.writer();
    let (mut other, _) = h.writer();
    let waiting = Task::new(&h);
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut write_other = || {
        write_segment::<Writer<S>>(
            &mut visit(&mut other, &options),
            &mut waiting.cx(),
            &mut Bytes::from_static(&[1]),
        )
    };
    write(&mut writer, 1);
    writer.close().unwrap();
    let data = send(&h);
    writer.reset(code()).unwrap();
    assert!(write_other().is_pending());
    ack(&h, data);
    waiting.assert_woken("for the send buffer");
    assert!(matches!(write_other(), Poll::Ready(Ok(_))));
}
