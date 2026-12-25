//! The host's receiver of the stream events panics, on both sets: in a frame
//! that creates a stream, those who wait to accept one are woken all the
//! same, with no lock of the set held; in a reclaim, the parts stay where the
//! driver's panic finds who waits on them.

use core::{cell::Cell, future::Future, pin::pin, task::Poll};
use std::panic::{AssertUnwindSafe, catch_unwind};

use sakuya_stream_sets::resets::Rfc9000StreamResets;
use sakuya_stream_v1::send_options::urgency::Urgency;
use sakuya_wire_v1::stream_id::StreamId;

use super::{
    super::{
        frame_release_tests::{Intake, Ticket},
        locked::LockedStreamSet,
        owned::OwnedStreamSet,
    },
    ComparedSet, Lender,
    final_size::{Harness, PEER_UNI, Reader, on_both_sets, v},
    publisher_panics::{Task, read},
};
use crate::{
    send_strategy::ranked::KeyIntentTicket,
    v1::{
        application_handles::{
            layer_call::LayerCall,
            stream::{
                AccountedEnd as _, IsReadingEnded as _, RemoteFinalSize as _, RemoteTermination,
            },
        },
        events::{EventInitiator, NoPartEvents, SharedEvents, StreamDataMoved, StreamStateChange},
    },
};

type Owned = OwnedStreamSet<(), KeyIntentTicket, Rfc9000StreamResets, Urgency, PanickingEvents>;
type Locked = LockedStreamSet<(), Ticket, Intake, Rfc9000StreamResets, Urgency, PanickingEvents>;

on_both_sets!(
    a_stream_frame_wakes_who_waits_to_accept,
    a_stop_of_the_peer_wakes_who_waits_to_accept,
    a_reclaim_leaves_who_waits_to_the_drivers_panic,
);

// ---- the receiver of the events ----

/// The events of a part the receiver panics at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PanicsAt {
    Made,
    Reclaimed,
}

std::thread_local! {
    static PANICS_AT: Cell<Option<PanicsAt>> = const { Cell::new(None) };
}

#[derive(Debug, Clone, Copy, Default)]
struct PanickingEvents;

impl SharedEvents for PanickingEvents {
    const ENABLED: bool = true;

    fn enabled(&self) -> bool {
        true
    }

    fn stream_state(&self, _: StreamId, change: StreamStateChange, _: EventInitiator) {
        let (had, has) = match change {
            StreamStateChange::Sending { old, new } => (old.is_some(), new.is_some()),
            StreamStateChange::Receiving { old, new } => (old.is_some(), new.is_some()),
        };
        let at = match (had, has) {
            (false, _) => PanicsAt::Made,
            (_, false) => PanicsAt::Reclaimed,
            _ => return,
        };
        assert!(PANICS_AT.get() != Some(at), "the events' receiver panics");
    }

    fn stream_data_moved(&self, _: &StreamDataMoved) {}

    type PartEvents = NoPartEvents;

    fn part_event(&self, event: NoPartEvents) {
        match event {}
    }
}

/// Run `operation`, in which the receiver panics at an event of `at`, and
/// catch the panic.
#[track_caller]
fn events_panic<R>(at: PanicsAt, operation: impl FnOnce() -> R) {
    PANICS_AT.set(Some(at));
    let unwound = catch_unwind(AssertUnwindSafe(operation));
    PANICS_AT.set(None);
    assert!(unwound.is_err(), "no such event was given");
}

// ---- accepting ----

/// A task waits with `accept` for a stream of the peer, then `frame` creates
/// one.
fn the_wait_to_accept_is_woken<S: ComparedSet, F, T, X>(
    accept: impl FnOnce(Lender<S>) -> F,
    frame: impl FnOnce(&Harness<S>),
) where
    F: Future<Output = Result<T, X>>,
{
    let harness = Harness::<S>::new();
    let accepting = Task::new(&harness);
    let mut accept = pin!(accept(harness.lender.clone()));
    assert!(accept.as_mut().poll(&mut accepting.cx()).is_pending());

    events_panic(PanicsAt::Made, || frame(&harness));
    harness.end(true);

    accepting.assert_woken("to accept");
    assert!(matches!(
        accept.as_mut().poll(&mut accepting.cx()),
        Poll::Ready(Err(_))
    ));
}

fn a_stream_frame_wakes_who_waits_to_accept<S: ComparedSet>() {
    the_wait_to_accept_is_woken::<S, _, _, _>(
        |lender| LayerCall::new(lender, S::accept_uni()),
        |harness| harness.data(PEER_UNI, 0, 10, false),
    );
}

/// STOP_SENDING is for the sending part: it creates the peer's bidirectional
/// stream through that part.
fn a_stop_of_the_peer_wakes_who_waits_to_accept<S: ComparedSet>() {
    the_wait_to_accept_is_woken::<S, _, _, _>(
        |lender| LayerCall::new(lender, S::accept_bi()),
        // the first bidirectional stream of the peer
        |harness| harness.stop_sending(1),
    );
}

// ---- reclaiming ----

/// The read to the end of a stream leaves it done: it is reclaimed. The waits
/// beyond its final size and beyond the answer the caller knows go on, on the
/// part the reader holds.
fn a_reclaim_leaves_who_waits_to_the_drivers_panic<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader: Reader<S> = harness.reader(0);
    harness.data(PEER_UNI, 10, 5, true);
    let known = RemoteTermination::Fin { final_size: v(15) };
    let mut waiting = reader.clone();
    let [size, accounted, data] = core::array::from_fn(|_| Task::new(&harness));
    assert!(
        waiting
            .poll_final_size(&mut size.cx(), Some(known))
            .is_pending()
    );
    assert!(
        waiting
            .poll_accounted_beyond(&mut accounted.cx(), v(15))
            .is_pending()
    );

    events_panic(PanicsAt::Reclaimed, || {
        while matches!(read(&mut reader, &data), Some(Ok(1..))) {}
    });
    harness.end(true);

    size.assert_woken("for another final size");
    accounted.assert_woken("beyond the final size");
    assert!(waiting.is_reading_ended());
    assert!(matches!(
        waiting.poll_final_size(&mut size.cx(), Some(known)),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        waiting.poll_accounted_beyond(&mut accounted.cx(), v(15)),
        Poll::Ready(Err(_))
    ));
}
