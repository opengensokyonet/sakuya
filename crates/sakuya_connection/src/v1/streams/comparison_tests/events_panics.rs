//! The host's receiver of the stream events panics, on both sets: in a frame
//! that creates a stream, those who wait to accept one are woken all the
//! same, with no lock of the set held; in a reclaim, the parts stay where the
//! driver's panic finds who waits on them; as a loan is given back, what was
//! put there is sent, a close that waited for it ends the stream, and those
//! who wait are woken; and in an accept, the waker it lets go is dropped
//! under no lock.

use core::{
    cell::Cell,
    future::Future,
    num::NonZeroUsize,
    pin::pin,
    task::{Context, Poll, Waker},
};
use std::panic::{AssertUnwindSafe, catch_unwind};

use bytes::{BufMut as _, Bytes};
use sakuya_stream_sets::resets::Rfc9000StreamResets;
use sakuya_stream_v1::send_options::{
    SendOptions, destination::AnyActiveLinkPath, urgency::Urgency,
};
use sakuya_wire_v1::stream_id::StreamId;

use super::{
    super::{
        frame_release_tests::{Intake, Ticket},
        locked::{LockedStreamSet, tests::Read},
        owned::OwnedStreamSet,
        send::StreamIntentKey,
    },
    ComparedSet, Lender,
    final_size::{Harness, PEER_UNI, Reader, Writer, on_both_sets, v},
    publisher_panics::{Task, drop_watch, read},
};
use crate::{
    send_strategy::ranked::KeyIntentTicket,
    v1::{
        application_handles::{
            layer_call::LayerCall,
            stream::{
                AccountedEnd as _, CloseStream as _, IsReadingEnded as _, LocalFinalSize as _,
                RemoteFinalSize as _, RemoteTermination, StreamWrite,
                lending::StreamWriteLent as _,
            },
        },
        events::{
            DataLocation, EventInitiator, NoPartEvents, SharedEvents, StreamDataMoved,
            StreamStateChange,
        },
    },
};

type Owned = OwnedStreamSet<(), KeyIntentTicket, Rfc9000StreamResets, Urgency, PanickingEvents>;
type Locked = LockedStreamSet<(), Ticket, Intake, Rfc9000StreamResets, Urgency, PanickingEvents>;

on_both_sets!(
    a_stream_frame_wakes_who_waits_to_accept,
    a_stop_of_the_peer_wakes_who_waits_to_accept,
    a_reclaim_leaves_who_waits_to_the_drivers_panic,
    giving_a_loan_back_wakes_who_waits_to_write,
    a_view_dropped_gives_its_loan_back_wherever_the_receiver_panics,
    a_write_gives_the_loan_before_back_wherever_the_receiver_panics,
    a_view_unwound_past_gives_its_loan_back,
    a_waker_an_accept_lets_go_is_dropped_outside_the_locks,
);

// ---- the receiver of the events ----

/// The events the receiver panics at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PanicsAt {
    Made,
    Reclaimed,
    /// Data moving from the application to the transport.
    Appended,
    /// Every question whether the events are recorded, after so many.
    Asked(usize),
}

std::thread_local! {
    static PANICS_AT: Cell<Option<PanicsAt>> = const { Cell::new(None) };
}

#[derive(Debug, Clone, Copy, Default)]
struct PanickingEvents;

impl SharedEvents for PanickingEvents {
    const ENABLED: bool = true;

    fn enabled(&self) -> bool {
        if let Some(PanicsAt::Asked(before)) = PANICS_AT.get() {
            let left = before.checked_sub(1);
            PANICS_AT.set(Some(PanicsAt::Asked(
                left.expect("the events' receiver panics"),
            )));
        }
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

    fn stream_data_moved(&self, moved: &StreamDataMoved) {
        if matches!(moved.to, DataLocation::Transport) {
            assert!(
                PANICS_AT.get() != Some(PanicsAt::Appended),
                "the events' receiver panics"
            );
        }
    }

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

/// A frame that opens two streams takes two of the three who wait to accept
/// one. The third, polled again, gets the first of them, whose parts are made
/// then; the waker its wait kept is let go.
fn a_waker_an_accept_lets_go_is_dropped_outside_the_locks<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let accept = || LayerCall::new(harness.lender.clone(), S::accept_uni());
    let [mut first, mut second, mut third] = [pin!(accept()), pin!(accept()), pin!(accept())];
    let mut idle = Context::from_waker(Waker::noop());
    assert!(first.as_mut().poll(&mut idle).is_pending());
    assert!(second.as_mut().poll(&mut idle).is_pending());
    let (dropped, waker) = drop_watch(&harness);
    assert!(
        third
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    // the peer's second unidirectional stream, which opens the first too
    harness.data(PEER_UNI + 4, 0, 10, false);
    dropped.assert_kept();

    events_panic(PanicsAt::Made, || third.as_mut().poll(&mut idle).is_ready());

    dropped.assert_dropped_outside();
}

// ---- giving a loan back ----

/// A write waits while the storage lent for another takes all that the peer
/// allows of the stream; the storage comes back with less in it.
fn giving_a_loan_back_wakes_who_waits_to_write<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let (mut writer, _) = harness.writer();
    let mut other = writer.clone();
    let waiting = Task::new(&harness);
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let write = |writer: &mut Writer<S>| {
        let mut input = Bytes::from_static(b"w");
        <Writer<S>>::poll_write(
            &mut writer.write_view(&options),
            &mut waiting.cx(),
            &mut input,
        )
    };

    events_panic(PanicsAt::Appended, || {
        <Writer<S>>::poll_write_lent(
            &mut writer.write_view(&options),
            &mut Context::from_waker(Waker::noop()),
            NonZeroUsize::new(100).expect("not zero"),
            |lent| {
                assert!(write(&mut other).is_pending());
                lent.buffer().put_bytes(1, 10);
                Ok::<_, ()>(10)
            },
        )
        .is_ready()
    });

    // with no panic of the driver, as for what the application ends
    waiting.assert_woken("to write");
    assert!(matches!(write(&mut other), Poll::Ready(Ok(_))));
}

/// A view holds one byte in storage lent to it, and a close of the stream
/// waits for that. The view writes `more` bytes, if any, before it is
/// dropped, either of which gives the storage back. The receiver panics at
/// each question of it in turn and at every one after: the byte and the FIN
/// are sent all the same.
fn the_loan_comes_back_wherever_the_receiver_panics<S: ComparedSet>(more: usize) {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let write = |view: &mut <Writer<S> as StreamWrite>::WriteView<'_>, len| {
        let mut idle = Context::from_waker(Waker::noop());
        <Writer<S>>::poll_write(view, &mut idle, &mut Bytes::from(vec![7; len]))
    };
    for asked in 0.. {
        let harness = Harness::<S>::new();
        let (mut writer, stream) = harness.writer();
        let mut closing = writer.clone();
        let size = Task::new(&harness);
        let mut view = writer.write_view(&options);
        assert!(matches!(write(&mut view, 1), Poll::Ready(Ok(_))));
        closing.close().expect("the stream is open");
        assert!(closing.poll_final_size(&mut size.cx()).is_pending());

        PANICS_AT.set(Some(PanicsAt::Asked(asked)));
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            if more > 0 {
                // the stream was closed: it takes nothing more
                let _ = write(&mut view, more);
            }
            drop(view);
        }));
        PANICS_AT.set(None);

        size.assert_woken("for the final size");
        assert!(matches!(
            closing.poll_final_size(&mut size.cx()),
            Poll::Ready(Ok(end)) if end == v(1)
        ));
        let stream_id = StreamId::from(v(stream));
        let published = harness.published();
        assert!(
            published.contains(&StreamIntentKey::Stream(stream_id)),
            "after {asked} questions only {published:?} is to be sent"
        );
        let whole = Read::Stream {
            stream: stream_id,
            offset: v(0),
            len: 1,
            fin: true,
        };
        assert_eq!(harness.send(stream), [whole]);
        if unwound.is_ok() {
            assert!(asked > 0, "the receiver is asked");
            return;
        }
    }
}

fn a_view_dropped_gives_its_loan_back_wherever_the_receiver_panics<S: ComparedSet>() {
    the_loan_comes_back_wherever_the_receiver_panics::<S>(0);
}

/// More bytes than a view takes room for are written behind what it holds.
fn a_write_gives_the_loan_before_back_wherever_the_receiver_panics<S: ComparedSet>() {
    the_loan_comes_back_wherever_the_receiver_panics::<S>(2000);
}

/// The view is made, written through and dropped where the receiver panics,
/// so that a panic in the first write would drop it as that unwinds. What the
/// write was granted beyond its byte is there for another stream again.
fn a_view_unwound_past_gives_its_loan_back<S: ComparedSet>() {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    for asked in 0.. {
        let harness = Harness::<S>::with_credit(100, 200);
        let (mut writer, stream) = harness.writer();
        let (mut other, _) = harness.writer();
        let write = |writer: &mut Writer<S>, len| {
            let mut idle = Context::from_waker(Waker::noop());
            let mut input = Bytes::from(vec![7; len]);
            <Writer<S>>::poll_write(&mut writer.write_view(&options), &mut idle, &mut input)
        };

        PANICS_AT.set(Some(PanicsAt::Asked(asked)));
        let unwound = catch_unwind(AssertUnwindSafe(|| write(&mut writer, 1)));
        PANICS_AT.set(None);

        assert!(matches!(
            harness.send(stream)[..],
            [Read::Stream { len: 1, .. }]
        ));
        assert!(matches!(
            write(&mut other, 99),
            Poll::Ready(Ok(report)) if report.new_bytes == v(99)
        ));
        if unwound.is_ok() {
            assert!(asked > 0, "the receiver is asked");
            return;
        }
    }
}
