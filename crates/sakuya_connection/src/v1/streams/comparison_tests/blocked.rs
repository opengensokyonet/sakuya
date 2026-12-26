//! Flow-control signals, from a blocked write through packet feedback.

use core::{
    cell::RefCell,
    task::{Context, Waker},
};

use bytes::Bytes;
use sakuya_stream_sets::resets::Rfc9000StreamResets;
use sakuya_stream_v1::{
    send::SendStreamState,
    send_options::{SendOptions, destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_var_int::VarIntField;
use sakuya_wire_v1::{frame::max_stream_data::MaxStreamDataFrame, stream_id::StreamId};

use super::{
    super::{
        frame_release_tests::{Intake, Ticket},
        locked::{
            LockedStreamSet,
            tests::{Read, written_through},
        },
        owned::OwnedStreamSet,
        send::{StreamDataBlockedSummary, StreamIntentKey, StreamSetFrameSummary},
    },
    ComparedSet, ComparedWriter,
    final_size::{Harness, on_both_sets, v},
};
use crate::{
    send_strategy::ranked::KeyIntentTicket,
    v1::events::{EventInitiator, NoPartEvents, SharedEvents, StreamDataMoved, StreamStateChange},
};

type Owned = OwnedStreamSet<(), KeyIntentTicket, Rfc9000StreamResets, Urgency, Events>;
type Locked = LockedStreamSet<(), Ticket, Intake, Rfc9000StreamResets, Urgency, Events>;

on_both_sets!(the_first_stream_data_blocked_opens_the_sending_part);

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
        W::poll_write(
            &mut writer.write_view(&options),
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
