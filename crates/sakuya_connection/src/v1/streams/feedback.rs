//! Shared delivery, loss and unfulfilled-intent feedback handling for both
//! [`OwnedStreamSet`](super::owned::OwnedStreamSet) and
//! [`LockedStreamSet`](super::locked::LockedStreamSet).
//!
//! Both stream sets interpret the same [`StreamSetFrameSummary`] and
//! [`StreamIntentKey`] variants with identical per-part, connection-receive
//! and connection-intent transitions and wakeups, while preserving each set's
//! own locking, state-event emission, intent synchronization and reclamation.

use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::send_options::{
    destination::{AnyActiveLinkPath, Unfulfilled},
    urgency::SendUrgency,
};
use sakuya_wire_v1::stream_id::StreamId;

use super::{
    send::{StreamIntent, StreamIntentKey, StreamSetFrameSummary},
    set_state::{
        ConnectionIntents, ConnectionReceive, DataIntentSync, ReceivingEnd, SendingEnd,
        WriterWakes, forget_ticket,
    },
};
use crate::{send_strategy::IntentPublisher, v1::events::EventInitiator};

/// How a stream set applies feedback to one of its sending parts, receiving
/// parts, connection receive controller or connection-level frame state.
pub(super) trait StreamFeedbackHost<Lc, K, Rs: StreamResets, P, H>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
{
    /// Change the sending part of `id` with `change`, which has the writers
    /// that wait woken through what it is given last: the set wakes them once
    /// it let go of what it keeps the part under.
    fn on_sending_end(
        &mut self,
        id: StreamId,
        trigger: EventInitiator,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &mut H, &mut WriterWakes) -> DataIntentSync,
    );

    fn on_receiving_end(
        &mut self,
        id: StreamId,
        trigger: EventInitiator,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &mut H),
    );

    fn on_connection_receive(&mut self, change: impl FnOnce(&mut ConnectionReceive<K, P>, &mut H));

    fn on_connection_frame_lost(&mut self, summary: &StreamSetFrameSummary);

    fn on_connection_intents(&mut self, change: impl FnOnce(&mut ConnectionIntents<K, P>, &mut H));
}

/// Applies acknowledgment feedback for a frame summarized by `summary`.
pub(super) fn on_frame_delivered<Lc, K, Rs, P, H, T>(host: &mut T, summary: StreamSetFrameSummary)
where
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    T: StreamFeedbackHost<Lc, K, Rs, P, H>,
{
    let trigger = EventInitiator::Remote;
    match summary {
        StreamSetFrameSummary::Stream(summary) => {
            host.on_sending_end(summary.stream_id, trigger, |end, _, wakes| {
                let data_sync = end.stream_delivered(summary);
                end.wake_own_waits(wakes);
                data_sync
            });
        }
        StreamSetFrameSummary::ResetStream(summary) => {
            host.on_sending_end(summary.stream_id, trigger, |end, _, wakes| {
                end.reset_delivered(summary, wakes);
                DataIntentSync::Refresh
            });
        }
        StreamSetFrameSummary::StreamDataBlocked(summary) => {
            host.on_sending_end(summary.stream_id, trigger, |end, _, _| {
                end.sender
                    .on_stream_data_blocked_acknowledged(summary.maximum_stream_data);
                DataIntentSync::Refresh
            });
        }
        StreamSetFrameSummary::StopSending(_)
        | StreamSetFrameSummary::MaxData(_)
        | StreamSetFrameSummary::MaxStreamData(_)
        | StreamSetFrameSummary::MaxStreams(_)
        | StreamSetFrameSummary::DataBlocked(_)
        | StreamSetFrameSummary::StreamsBlocked(_) => {}
    }
}

/// Applies loss feedback for a frame summarized by `summary`.
pub(super) fn on_frame_lost<Lc, K, Rs, P, H, T>(host: &mut T, summary: StreamSetFrameSummary)
where
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    T: StreamFeedbackHost<Lc, K, Rs, P, H>,
{
    let trigger = EventInitiator::Local;
    match summary {
        StreamSetFrameSummary::Stream(summary) => {
            host.on_sending_end(summary.stream_id, trigger, |end, _, _| {
                end.stream_lost(summary);
                DataIntentSync::Refresh
            });
        }
        StreamSetFrameSummary::ResetStream(summary) => {
            host.on_sending_end(summary.stream_id, trigger, |end, _, _| {
                end.reset_lost(summary);
                DataIntentSync::Refresh
            });
        }
        StreamSetFrameSummary::StreamDataBlocked(summary) => {
            host.on_sending_end(summary.stream_id, trigger, |end, _, _| {
                end.sender
                    .on_stream_data_blocked_lost(summary.maximum_stream_data);
                DataIntentSync::Refresh
            });
        }
        StreamSetFrameSummary::StopSending(summary) => {
            host.on_receiving_end(summary.stream_id, trigger, |end, _| {
                end.receiver.on_stop_lost();
            });
        }
        StreamSetFrameSummary::MaxStreamData(summary) => {
            host.on_receiving_end(summary.stream_id, trigger, |end, _| {
                end.max_stream_data_lost(summary.maximum_stream_data);
            });
        }
        StreamSetFrameSummary::MaxData(summary) => {
            host.on_connection_receive(|connection, _| {
                connection.max_data_lost(summary.maximum_data);
            });
        }
        StreamSetFrameSummary::MaxStreams(_)
        | StreamSetFrameSummary::DataBlocked(_)
        | StreamSetFrameSummary::StreamsBlocked(_) => {
            host.on_connection_frame_lost(&summary);
        }
    }
}

/// Withdraws and forgets the ticket of an unfulfilled intent, falling back a
/// stream's data destination and waking its writers when needed.
pub(super) fn on_intent_unfulfilled<Lc, K, Rs, P, H, T>(
    host: &mut T,
    key: StreamIntentKey,
    cause: Unfulfilled,
) where
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    T: StreamFeedbackHost<Lc, K, Rs, P, H>,
{
    let trigger = EventInitiator::Local;
    match key {
        StreamIntentKey::Stream(id) => {
            host.on_sending_end(id, trigger, |end, publish, wakes| {
                forget_ticket(&mut end.data, publish);
                let _ = end.sender.on_unfulfilled(&AnyActiveLinkPath, cause);
                // a destination left without fallback may end the stream
                end.wake_writers(wakes);
                DataIntentSync::Refresh
            });
        }
        StreamIntentKey::ResetStream(id) => {
            host.on_sending_end(id, trigger, |end, publish, _| {
                forget_ticket(&mut end.reset, publish);
                DataIntentSync::Refresh
            });
        }
        StreamIntentKey::StreamDataBlocked(id) => {
            host.on_sending_end(id, trigger, |end, publish, _| {
                forget_ticket(&mut end.blocked, publish);
                DataIntentSync::Refresh
            });
        }
        StreamIntentKey::StopSending(id) => {
            host.on_receiving_end(id, trigger, |end, publish| {
                forget_ticket(&mut end.stop, publish);
            });
        }
        StreamIntentKey::MaxStreamData(id) => {
            host.on_receiving_end(id, trigger, |end, publish| {
                forget_ticket(&mut end.max_stream_data, publish);
            });
        }
        StreamIntentKey::MaxData => {
            host.on_connection_receive(|connection, publish| {
                forget_ticket(&mut connection.max_data, publish);
            });
        }
        StreamIntentKey::MaxStreams(directionality) => {
            host.on_connection_intents(|connection, publish| {
                forget_ticket(connection.max_streams.get_mut(directionality), publish);
            });
        }
        StreamIntentKey::StreamsBlocked(directionality) => {
            host.on_connection_intents(|connection, publish| {
                forget_ticket(connection.streams_blocked.get_mut(directionality), publish);
            });
        }
        StreamIntentKey::DataBlocked => {
            host.on_connection_intents(|connection, publish| {
                forget_ticket(&mut connection.data_blocked, publish);
            });
        }
    }
}
