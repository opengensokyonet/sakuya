//! Flow-control signals, from a blocked write through packet feedback.

use crate::v1::streams::comparison_tests::{visit, write_segment};
use core::{
    cell::RefCell,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use sakuya_stream_v1::{
    send::SendStreamState,
    send_options::{SendOptions, destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_var_int::VarIntField;
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode, frame::max_stream_data::MaxStreamDataFrame,
    stream_id::StreamId,
};

use super::{
    super::{
        frame_release_tests::{Intake, Ticket},
        locked::{
            LockedStreamSet,
            tests::{Read, written_through},
        },
        owned::OwnedStreamSet,
        send::{
            DataBlockedSummary, StreamDataBlockedSummary, StreamIntentKey, StreamSetFrameSummary,
        },
        test_resets::ExtensionTestResets,
    },
    ComparedSet, ComparedWriter,
    final_size::{Harness, Writer, on_both_sets, v, write},
};
use crate::{
    send_strategy::ranked::KeyIntentTicket,
    v1::application_handles::stream::{CloseStream as _, ResetStream as _},
    v1::events::{EventInitiator, NoPartEvents, SharedEvents, StreamDataMoved, StreamStateChange},
};

type Owned = OwnedStreamSet<(), KeyIntentTicket, ExtensionTestResets, Urgency, Events>;
type Locked = LockedStreamSet<(), Ticket, Intake, ExtensionTestResets, Urgency, Events>;

on_both_sets!(
    the_first_stream_data_blocked_opens_the_sending_part,
    returned_credit_suppresses_a_lost_data_blocked,
    returned_credit_leaves_a_queued_data_blocked,
    a_sent_data_blocked_is_not_repeated_at_the_same_limit,
    a_lost_data_blocked_is_sent_again_while_blocked,
    closing_withdraws_a_queued_stream_data_blocked,
    closing_suppresses_a_lost_stream_data_blocked,
    resetting_suppresses_a_lost_stream_data_blocked,
    a_lost_stream_data_blocked_is_sent_again_while_open,
);

#[derive(Clone, Default)]
struct Events;

std::thread_local! {
    static CHANGES: RefCell<Vec<StreamStateChange>> = const { RefCell::new(Vec::new()) };
}

impl SharedEvents for Events {
    const ENABLED: bool = true;

    fn enabled(&self) -> bool {
        true
    }

    fn stream_state(&self, _: StreamId, change: StreamStateChange, _: EventInitiator) {
        CHANGES.with_borrow_mut(|changes| changes.push(change));
    }

    fn stream_data_moved(&self, _: &StreamDataMoved) {}

    type PartEvents = NoPartEvents;

    fn part_event(&self, event: NoPartEvents) {
        match event {}
    }
}

fn stream() -> StreamId {
    StreamId::from(v(2))
}

fn blocked_write<W: ComparedWriter>(writer: &mut W) {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut input = Bytes::from_static(&[1]);
    assert!(
        write_segment::<W>(
            &mut visit(writer, &options),
            &mut Context::from_waker(Waker::noop()),
            &mut input
        )
        .is_pending()
    );
}

fn frames<S: ComparedSet>(h: &Harness<S>, key: StreamIntentKey, room: usize) -> Vec<Read> {
    h.drive(|set, publish| written_through(set, publish, key, room, false))
}

fn lose_stream_signal<S: ComparedSet>(h: &Harness<S>) {
    let summary = StreamSetFrameSummary::StreamDataBlocked(StreamDataBlockedSummary {
        stream_id: stream(),
        maximum_stream_data: v(0),
    });
    h.drive(|set, publish| set.on_frame_lost(publish, summary));
}

fn the_first_stream_data_blocked_opens_the_sending_part<S: ComparedSet>() {
    use SendStreamState::{Ready, Send};

    let h = Harness::<S>::with_credit(100, 0);
    CHANGES.take();
    let (mut writer, _) = h.writer();
    let key = StreamIntentKey::StreamDataBlocked(stream());
    assert_eq!(
        CHANGES.take(),
        [StreamStateChange::Sending {
            old: None,
            new: Some(Ready)
        }]
    );
    blocked_write(&mut writer);
    assert_eq!(h.published(), [key]);
    assert!(CHANGES.take().is_empty());
    assert!(frames(&h, key, 0).is_empty());
    assert!(CHANGES.take().is_empty());
    assert_eq!(
        frames(&h, key, 100),
        [Read::StreamDataBlocked {
            stream: stream(),
            limit: v(0)
        }]
    );
    assert_eq!(
        CHANGES.take(),
        [StreamStateChange::Sending {
            old: Some(Ready),
            new: Some(Send)
        }]
    );
    lose_stream_signal(&h);
    assert_eq!(h.published(), [key]);
    assert!(CHANGES.take().is_empty());
    let more = MaxStreamDataFrame::new(
        VarIntField::shortest(stream()),
        VarIntField::shortest(v(10)),
    );
    h.drive(|set, publish| set.on_max_stream_data(publish, more))
        .unwrap();
    assert!(frames(&h, key, 100).is_empty());
    assert!(CHANGES.take().is_empty());
}

const CONNECTION: StreamIntentKey = StreamIntentKey::DataBlocked;

fn lose_connection_signal<S: ComparedSet>(h: &Harness<S>) {
    let summary = StreamSetFrameSummary::DataBlocked(DataBlockedSummary {
        maximum_data: v(100),
    });
    h.drive(|set, publish| set.on_frame_lost(publish, summary));
}

fn send_connection_signal<S: ComparedSet>(h: &Harness<S>) {
    assert_eq!(
        frames(h, CONNECTION, 100),
        [Read::DataBlocked { limit: v(100) }]
    );
}

/// The first view holds all 100 bytes until it gives back the unused 99.
/// The second stream still has ample stream credit.
fn while_lent<S: ComparedSet>(
    h: &Harness<S>,
    action: impl FnOnce(&Harness<S>),
) -> (Writer<S>, Writer<S>) {
    let (mut first, _) = h.writer();
    let (mut second, _) = h.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut first, &options);
    let result = write_segment::<Writer<S>>(
        &mut view,
        &mut Context::from_waker(Waker::noop()),
        &mut Bytes::from_static(&[1]),
    );
    assert!(matches!(result, Poll::Ready(Ok(_))));
    blocked_write(&mut second);
    assert_eq!(h.published(), [CONNECTION]);
    action(h);
    drop(view);
    (first, second)
}

fn returned_credit_suppresses_a_lost_data_blocked<S: ComparedSet>() {
    let h = Harness::<S>::with_credit(100, 200);
    let (_first, mut second) = while_lent(&h, send_connection_signal);
    write(&mut second, 1);
    assert!(!h.published().contains(&CONNECTION));
    lose_connection_signal(&h);
    assert!(!h.published().contains(&CONNECTION));
    assert!(frames(&h, CONNECTION, 100).is_empty());
    write(&mut second, 98);
    blocked_write(&mut second);
    assert!(h.published().contains(&CONNECTION));
    send_connection_signal(&h);
}

/// The frame is only a hint, and one that waits to be sent is not looked for
/// each time credit returns.
fn returned_credit_leaves_a_queued_data_blocked<S: ComparedSet>() {
    let h = Harness::<S>::with_credit(100, 200);
    let (_first, _second) = while_lent(&h, |_| {});
    send_connection_signal(&h);
    lose_connection_signal(&h);
    assert!(frames(&h, CONNECTION, 100).is_empty());
}

fn a_sent_data_blocked_is_not_repeated_at_the_same_limit<S: ComparedSet>() {
    let h = Harness::<S>::with_credit(100, 200);
    let (_first, mut second) = while_lent(&h, send_connection_signal);
    write(&mut second, 99);
    blocked_write(&mut second);
    assert!(!h.published().contains(&CONNECTION));
    assert!(frames(&h, CONNECTION, 100).is_empty());
}

fn a_lost_data_blocked_is_sent_again_while_blocked<S: ComparedSet>() {
    let h = Harness::<S>::with_credit(100, 200);
    let (_first, _second) = while_lent(&h, |h| {
        send_connection_signal(h);
        lose_connection_signal(h);
        assert_eq!(h.published(), [CONNECTION]);
        send_connection_signal(h);
    });
}

fn send_stream_signal<S: ComparedSet>(h: &Harness<S>) {
    assert_eq!(
        frames(h, StreamIntentKey::StreamDataBlocked(stream()), 100),
        [Read::StreamDataBlocked {
            stream: stream(),
            limit: v(0)
        }]
    );
}

fn closing_withdraws_a_queued_stream_data_blocked<S: ComparedSet>() {
    let h = Harness::<S>::with_credit(100, 0);
    let (mut writer, _) = h.writer();
    blocked_write(&mut writer);
    let key = StreamIntentKey::StreamDataBlocked(stream());
    assert_eq!(h.published(), [key]);
    writer.close().unwrap();
    assert!(frames(&h, key, 100).is_empty());
}

fn after_end<S: ComparedSet>(end: impl FnOnce(&mut Writer<S>)) {
    let h = Harness::<S>::with_credit(100, 0);
    let (mut writer, _) = h.writer();
    blocked_write(&mut writer);
    send_stream_signal(&h);
    end(&mut writer);
    h.published();
    lose_stream_signal(&h);
    let key = StreamIntentKey::StreamDataBlocked(stream());
    assert!(!h.published().contains(&key));
    assert!(frames(&h, key, 100).is_empty());
}

fn closing_suppresses_a_lost_stream_data_blocked<S: ComparedSet>() {
    after_end::<S>(|writer| writer.close().unwrap());
}

fn resetting_suppresses_a_lost_stream_data_blocked<S: ComparedSet>() {
    after_end::<S>(|writer| writer.reset(ApplicationErrorCode::new(v(1))).unwrap());
}

fn a_lost_stream_data_blocked_is_sent_again_while_open<S: ComparedSet>() {
    let h = Harness::<S>::with_credit(100, 0);
    let (mut writer, _) = h.writer();
    blocked_write(&mut writer);
    send_stream_signal(&h);
    h.published();
    lose_stream_signal(&h);
    assert_eq!(
        h.published(),
        [StreamIntentKey::StreamDataBlocked(stream())]
    );
    send_stream_signal(&h);
}
