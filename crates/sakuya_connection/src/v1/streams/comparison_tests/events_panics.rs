//! The host's receiver of the stream events panics, on both sets: in a frame
//! that creates a stream, those who wait to accept one are woken all the
//! same, with no lock of the set held; in a reclaim, those who wait on its
//! parts stay where the driver's panic finds them; at the last change of a
//! stream, it is reclaimed; as a loan is given back, what was put there is
//! sent, a close that waited for it ends the stream, and those who wait are
//! woken in turn. A write that took data had its turn even if the receiver
//! panics. In an accept, the waker it lets go is dropped under no lock.
//! So is what was written before a write whose input panics.
//! A receiver that panicked is not called again, by what its panic unwinds
//! past either. A view or a handle dropped as the publisher panics still
//! publishes: a publisher that panics at each call aborts the process.

use crate::v1::streams::comparison_tests::{TestOptions, lend_segment, visit, write_segment};
use alloc::{sync::Arc, task::Wake, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    future::Future,
    num::NonZeroUsize,
    pin::pin,
    task::{Context, Poll, Waker},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
    sync::Mutex,
};

use bytes::{Buf, BufMut as _, Bytes};
use nitori_sync::IntoShared as _;
use sakuya_stream_v1::{
    receive::ReceiveStreamState,
    send::{SendStreamState, flow_control::SharedSendBufferBudget, write::WriteError},
    send_options::{SendOptions, destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_wire_v1::{application_error::ApplicationErrorCode, stream_id::StreamId};

use super::{
    super::{
        SendBufferLimit,
        frame_release_tests::{Intake, Ticket, publisher_panics},
        lending::{LoanExchange, StorageLender},
        locked::{LockedStreamSet, tests::Read},
        owned::OwnedStreamSet,
        send::StreamIntentKey,
        test_resets::{ExtensionTestResets, SENT_AFTER_CLOSE},
    },
    ComparedSet, Lender,
    final_size::{Harness, PEER_UNI, Reader, Task as Counted, Writer, on_both_sets, v},
    publisher_panics::{Task, drop_watch, read},
};
use crate::{
    send_strategy::ranked::KeyIntentTicket,
    v1::{
        application_handles::{
            layer_call::LayerCall,
            stream::{
                AccountedEnd as _, CloseStream as _, IsReadingEnded as _, LocalFinalSize as _,
                RemoteFinalSize as _, RemoteTermination,
            },
        },
        events::{
            DataLocation, DataMovedAdditionalInfo, EventInitiator, NoPartEvents, SharedEvents,
            StreamDataMoved, StreamStateChange,
        },
    },
};

mod unwind;

type Owned = OwnedStreamSet<(), KeyIntentTicket, ExtensionTestResets, Urgency, PanickingEvents>;
type Locked = LockedStreamSet<(), Ticket, Intake, ExtensionTestResets, Urgency, PanickingEvents>;

on_both_sets!(
    reenter_from_enabled_and_delivery,
    a_stream_frame_wakes_who_waits_to_accept,
    a_stop_of_the_peer_wakes_who_waits_to_accept,
    the_frame_that_creates_a_stream_is_taken_where_the_receiver_panics,
    a_stop_that_creates_a_stream_is_taken_where_the_receiver_panics,
    the_events_of_a_stream_a_frame_creates_come_in_order,
    a_reclaim_leaves_who_waits_to_the_drivers_panic,
    giving_a_loan_back_wakes_who_waits_to_write,
    a_loan_given_back_wakes_the_streams_in_their_turn,
    a_write_that_panics_was_its_streams_turn,
    a_view_dropped_gives_its_loan_back_wherever_the_receiver_panics,
    a_write_gives_the_loan_before_back_wherever_the_receiver_panics,
    a_view_unwound_past_gives_its_loan_back,
    the_publisher_panics_where_the_receiver_would,
    views_unwound_past_as_the_receiver_panics_give_their_loans_back,
    a_write_that_took_data_waits_no_more_where_the_receiver_panics,
    a_write_waits_for_the_connection_where_the_receiver_panics,
    a_short_write_finishes_before_the_previous_loan_is_reported,
    a_write_into_a_new_loan_precedes_the_previous_loans_event,
    a_write_waits_for_room_where_the_receiver_panics,
    a_stream_is_reclaimed_before_the_receiver_panics_at_its_last_change,
    what_was_written_before_an_input_that_panics_is_sent,
    a_fill_that_panics_leaves_the_previous_move_for_the_next_change,
    a_waker_an_accept_lets_go_is_dropped_outside_the_locks,
);

// ---- the receiver of the events ----

/// The events the receiver panics at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PanicsAt {
    Made,
    /// A change between two states of a part.
    Changed,
    Reclaimed,
    /// Data moving from the application to the transport.
    Appended,
    /// Every question whether the events are recorded, after so many.
    Asked(usize),
}

/// The first bidirectional stream of the peer.
const PEER_BI: u32 = 1;

std::thread_local! {
    static CHECK_LOCKS: RefCell<Option<Box<dyn Fn()>>> = const {RefCell::new(None)};
    static ON_ENABLED: RefCell<Option<Box<dyn FnOnce()>>> = const {RefCell::new(None)};
    static ON_MOVED: RefCell<Option<Box<dyn FnOnce()>>> = const {RefCell::new(None)};
    static PANICS_AT: Cell<Option<PanicsAt>> = const { Cell::new(None) };
    /// Moves from the application to the transport.
    static FIN_SET: Cell<usize> = const { Cell::new(0) };
    static APPENDED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    /// The changes of state the receiver was given.
    static CHANGES: RefCell<Vec<StreamStateChange>> = const { RefCell::new(Vec::new()) };
}

#[derive(Debug, Clone, Copy, Default)]
struct PanickingEvents;

impl SharedEvents for PanickingEvents {
    const ENABLED: bool = true;

    fn enabled(&self) -> bool {
        unwind::note_receiver_call();
        CHECK_LOCKS.with_borrow(|check| {
            if let Some(check) = check {
                check()
            }
        });
        if let Some(action) = ON_ENABLED.take() {
            action();
        }
        if let Some(PanicsAt::Asked(before)) = PANICS_AT.get() {
            let left = before.checked_sub(1);
            PANICS_AT.set(Some(PanicsAt::Asked(
                left.expect("the events' receiver panics"),
            )));
        }
        true
    }

    fn stream_state(&self, _: StreamId, change: StreamStateChange, _: EventInitiator) {
        unwind::note_receiver_call();
        CHECK_LOCKS.with_borrow(|check| {
            if let Some(check) = check {
                check()
            }
        });
        let (had, has) = match change {
            StreamStateChange::Sending { old, new } => (old.is_some(), new.is_some()),
            StreamStateChange::Receiving { old, new } => (old.is_some(), new.is_some()),
        };
        let at = match (had, has) {
            (false, _) => PanicsAt::Made,
            (_, false) => PanicsAt::Reclaimed,
            _ => PanicsAt::Changed,
        };
        assert!(PANICS_AT.get() != Some(at), "the events' receiver panics");
        CHANGES.with_borrow_mut(|changes| changes.push(change));
    }

    fn stream_data_moved(&self, moved: &StreamDataMoved) {
        unwind::note_receiver_call();
        CHECK_LOCKS.with_borrow(|check| {
            if let Some(check) = check {
                check()
            }
        });
        if matches!(moved.to, DataLocation::Transport) {
            if let Some(action) = ON_MOVED.take() {
                action();
            }
            APPENDED.with_borrow_mut(|offsets| offsets.push(moved.offset));
            if moved.additional_info == Some(DataMovedAdditionalInfo::FinSet) {
                FIN_SET.set(FIN_SET.get() + 1);
            }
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
        |harness| harness.stop_sending(PEER_BI),
    );
}

/// The first frame of a stream carries all its data and its FIN. The receiver
/// panics as it hears of the stream: the data and the FIN are there to read.
fn the_frame_that_creates_a_stream_is_taken_where_the_receiver_panics<S: ComparedSet>() {
    let harness = Harness::<S>::new();

    events_panic(PanicsAt::Made, || harness.data(PEER_UNI, 0, 10, true));

    let mut reader: Reader<S> = harness.accept_uni().into_shared();
    let data = Task::new(&harness);
    assert!(matches!(read(&mut reader, &data), Some(Ok(10))));
    assert!(matches!(read(&mut reader, &data), Some(Ok(0))));
}

/// The peer opens a stream with a STOP_SENDING, which is answered with a
/// reset though the receiver panics as it hears of the stream.
fn a_stop_that_creates_a_stream_is_taken_where_the_receiver_panics<S: ComparedSet>() {
    let harness = Harness::<S>::new();

    events_panic(PanicsAt::Made, || harness.stop_sending(PEER_BI));

    let reset = StreamIntentKey::ResetStream(StreamId::from(v(PEER_BI)));
    let published = harness.published();
    assert!(
        published.contains(&reset),
        "only {published:?} is to be sent"
    );
}

/// Both parts are made before the frame that creates them changes one.
fn the_events_of_a_stream_a_frame_creates_come_in_order<S: ComparedSet>() {
    use ReceiveStreamState::{DataRecvd, Recv};
    let receiving = |old, new| StreamStateChange::Receiving { old, new };
    let made = [
        receiving(None, Some(Recv)),
        StreamStateChange::Sending {
            old: None,
            new: Some(SendStreamState::Ready),
        },
    ];

    let harness = Harness::<S>::new();
    CHANGES.take();
    harness.data(PEER_BI, 0, 10, true);
    let all_received = receiving(Some(Recv), Some(DataRecvd));
    assert_eq!(CHANGES.take(), [&made[..], &[all_received]].concat());

    let harness = Harness::<S>::new();
    harness.stop_sending(PEER_BI);
    assert_eq!(CHANGES.take(), made);

    // refused, as it goes past the limit of the stream
    let harness = Harness::<S>::new();
    assert!(!harness.takes_data(PEER_BI, 200, 10, true));
    assert_eq!(CHANGES.take(), made);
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
        write_segment::<Writer<S>>(&mut visit(writer, &options), &mut waiting.cx(), &mut input)
    };

    events_panic(PanicsAt::Appended, || {
        lend_segment::<Writer<S>, _, _>(
            &mut visit(&mut writer, &options),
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
    let write = |view: &mut (
        <Writer<S> as nitori_call::ReceiverFamily>::ReceiverView<'_>,
        TestOptions,
    ),
                 len| {
        let mut idle = Context::from_waker(Waker::noop());
        write_segment::<Writer<S>>(view, &mut idle, &mut Bytes::from(vec![7; len]))
    };
    for asked in 0.. {
        let harness = Harness::<S>::new();
        let (mut writer, stream) = harness.writer();
        let mut closing = writer.clone();
        let size = Task::new(&harness);
        let mut view = visit(&mut writer, &options);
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
            write_segment::<Writer<S>>(&mut visit(writer, &options), &mut idle, &mut input)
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

/// Write `len` bytes through `view`, with `waker` to wait with.
fn write_with<S: ComparedSet>(
    view: &mut (
        <Writer<S> as nitori_call::ReceiverFamily>::ReceiverView<'_>,
        TestOptions,
    ),
    waker: &Waker,
    len: usize,
) -> bool {
    let mut input = Bytes::from(vec![7; len]);
    match write_segment::<Writer<S>>(view, &mut Context::from_waker(waker), &mut input) {
        Poll::Ready(written) => written.is_ok_and(|report| report.new_bytes > v(0)),
        Poll::Pending => false,
    }
}

/// What a view wrote is published for the first time as it gives its loan
/// back. The publisher panics there, and the receiver would at the byte: only
/// one of them is called, and what the loan held beyond the byte is free.
fn the_publisher_panics_where_the_receiver_would<S: ComparedSet>() {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let harness = Harness::<S>::with_credit(100, 200);
    let (mut writer, stream) = harness.writer();
    let (mut other, _) = harness.writer();
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<S>(&mut view, Waker::noop(), 1));

    PANICS_AT.set(Some(PanicsAt::Appended));
    publisher_panics(|| drop(view));
    PANICS_AT.set(None);

    assert!(matches!(
        harness.send(stream)[..],
        [Read::Stream { len: 1, .. }]
    ));
    let mut view = visit(&mut other, &options);
    assert!(write_with::<S>(&mut view, Waker::noop(), 99));
}

/// Two views of one stream hold a byte each. The receiver panics at every
/// byte it hears of: at that of the view dropped first, whose panic drops the
/// other. Both bytes are published and sent.
fn views_unwound_past_as_the_receiver_panics_give_their_loans_back<S: ComparedSet>() {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let harness = Harness::<S>::with_credit(1 << 20, 1 << 20);
    let (mut writer, stream) = harness.writer();
    let mut second = writer.clone();

    events_panic(PanicsAt::Appended, || {
        let mut one = visit(&mut writer, &options);
        let mut two = visit(&mut second, &options);
        assert!(write_with::<S>(&mut one, Waker::noop(), 1));
        assert!(write_with::<S>(&mut two, Waker::noop(), 1));
        drop(two);
        drop(one);
    });

    let key = StreamIntentKey::Stream(StreamId::from(v(stream)));
    assert!(harness.published().contains(&key));
    let sent: usize = harness
        .send(stream)
        .iter()
        .map(|frame| match frame {
            Read::Stream { len, .. } => *len,
            _ => 0,
        })
        .sum();
    assert_eq!(sent, 2);
}

/// A write too long for a loan waits for the credit of the connection, which
/// comes; polled again with another waker, it takes its data, at which the
/// receiver panics. The stream keeps neither waker.
fn a_write_that_took_data_waits_no_more_where_the_receiver_panics<S: ComparedSet>() {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let harness = Harness::<S>::with_credit(10, 5000);
    let (mut other, _) = harness.writer();
    let mut writer: Writer<S> = nitori_sync::IntoShared::into_shared(harness.open_uni());
    assert!(write_with::<S>(
        &mut visit(&mut other, &options),
        Waker::noop(),
        10
    ));
    let waiting = Counted::new();
    assert!(!write_with::<S>(
        &mut visit(&mut writer, &options),
        waiting.cx().waker(),
        2000
    ));
    assert!(waiting.kept());
    harness.more_data(5000);

    events_panic(PanicsAt::Appended, || {
        write_with::<S>(&mut visit(&mut writer, &options), Waker::noop(), 2000)
    });

    assert!(!waiting.kept(), "the write that took its data still waits");
}

/// A view holds a byte, and gives its loan back, at which the receiver panics,
/// for a write too long for it, with the waker of `waiting`.
fn the_receiver_panics_as_a_write_waits<S: ComparedSet>(writer: &mut Writer<S>, waiting: &Task) {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(writer, &options);
    assert!(write_with::<S>(&mut view, Waker::noop(), 1));
    events_panic(PanicsAt::Appended, || {
        write_with::<S>(&mut view, waiting.cx().waker(), 2000)
    });
}

/// The send buffer has room for a byte of each of two streams, and none for the
/// write that gives the loan back. It waits for some all the same, and is woken
/// for what the other stream gives back.
fn a_write_waits_for_room_where_the_receiver_panics<S: ComparedSet>() {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let room = 2 * (SharedSendBufferBudget::PIECE_OVERHEAD + 1);
    let limit = SendBufferLimit::Fixed(NonZeroUsize::new(room).expect("not zero"));
    let harness = Harness::<S>::with_limits(1000, limit);
    let (mut other, stream) = harness.writer();
    let mut writer: Writer<S> = harness.open_uni().into_shared();
    assert!(write_with::<S>(
        &mut visit(&mut other, &options),
        Waker::noop(),
        1
    ));
    let waiting = Task::new(&harness);

    the_receiver_panics_as_a_write_waits::<S>(&mut writer, &waiting);

    harness.send_and_acknowledge(stream);
    waiting.assert_woken("for room in the send buffer");
}

/// The write that gives the loan back finds no credit of the connection left.
/// It waits for some all the same, and the peer is told.
fn a_write_waits_for_the_connection_where_the_receiver_panics<S: ComparedSet>() {
    let harness = Harness::<S>::with_credit(1, 5000);
    let (mut writer, _) = harness.writer();
    let waiting = Task::new(&harness);

    the_receiver_panics_as_a_write_waits::<S>(&mut writer, &waiting);

    let published = harness.published();
    assert!(
        published.contains(&StreamIntentKey::DataBlocked),
        "only {published:?} is to be sent"
    );
    harness.more_data(5000);
    waiting.assert_woken("for the credit of the connection");
}

/// The read to the end of a stream of the peer leaves it done. The receiver
/// panics at the state that read leaves the stream in, and nothing else is
/// done with the stream: the peer may open another all the same.
fn a_stream_is_reclaimed_before_the_receiver_panics_at_its_last_change<S: ComparedSet>() {
    let harness = Harness::<S>::new();
    let mut reader: Reader<S> = harness.reader(0);
    harness.data(PEER_UNI, 10, 5, true);
    let data = Task::new(&harness);
    harness.published();

    events_panic(PanicsAt::Changed, || {
        while matches!(read(&mut reader, &data), Some(Ok(1..))) {}
    });

    let published = harness.published();
    assert!(
        published
            .iter()
            .any(|key| matches!(key, StreamIntentKey::MaxStreams(_))),
        "only {published:?} is to be sent"
    );
}

/// A long input that panics when its bytes are asked for.
struct PanickingInput;

impl Buf for PanickingInput {
    fn remaining(&self) -> usize {
        20_000
    }

    fn chunk(&self) -> &[u8] {
        panic!("the input panics")
    }

    fn advance(&mut self, _: usize) {
        panic!("the input panics")
    }
}

/// A view gives its loan back for a write too long for it, whose input
/// panics: the byte the loan held is published and sent.
fn what_was_written_before_an_input_that_panics_is_sent<S: ComparedSet>() {
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let harness = Harness::<S>::with_credit(1 << 20, 1 << 20);
    let (mut writer, stream) = harness.writer();

    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let mut view = visit(&mut writer, &options);
        assert!(write_with::<S>(&mut view, Waker::noop(), 1));
        let cx = &mut Context::from_waker(Waker::noop());
        let _ = write_segment::<Writer<S>>(&mut view, cx, &mut PanickingInput);
    }));
    assert!(unwound.is_err());

    let key = StreamIntentKey::Stream(StreamId::from(v(stream)));
    assert!(harness.published().contains(&key));
    assert!(matches!(
        harness.send(stream)[..],
        [Read::Stream { len: 1, .. }]
    ));
}

/// Dropping the last reader releases what it left unread, and leaves the
/// stream done. The publisher panics at the MAX_DATA that makes due: the
/// stream is reclaimed all the same, and its MAX_STREAMS is published with
/// the next change of what the connection sends about its streams.
#[test]
fn a_stream_is_reclaimed_as_the_publisher_panics() {
    let harness = Harness::<Locked>::with_credit(100, 100);
    let reader = harness.reader(0);
    harness.data(PEER_UNI, 10, 50, true);
    harness.published();

    publisher_panics(|| drop(reader));
    assert!(harness.published().is_empty());

    harness.open_uni();
    let published = harness.published();
    assert!(
        published
            .iter()
            .any(|key| matches!(key, StreamIntentKey::MaxStreams(_))),
        "only {published:?} is to be sent"
    );
}

/// The publisher left a state change on the part. A write refused at the
/// entrance must not give it to the receiver.
#[test]
fn a_write_after_the_driver_panicked_leaves_old_events_alone() {
    SENT_AFTER_CLOSE.set(Some(ApplicationErrorCode::new(v(7))));
    let harness = Harness::<Locked>::new();
    let (mut writer, stream) = harness.writer();
    SENT_AFTER_CLOSE.set(None);
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    assert!(write_with::<Locked>(
        &mut visit(&mut writer, &options),
        Waker::noop(),
        10
    ));
    writer.close().expect("the stream is open");
    publisher_panics(|| harness.send(stream));
    harness.end(true);

    CHANGES.take();
    PANICS_AT.set(Some(PanicsAt::Asked(0)));
    let result = write_segment::<Writer<Locked>>(
        &mut visit(&mut writer, &options),
        &mut Context::from_waker(Waker::noop()),
        &mut Bytes::from_static(b"x"),
    );
    PANICS_AT.set(None);
    assert!(matches!(
        result,
        Poll::Ready(Err(WriteError::LayerEnded { .. }))
    ));
    assert!(CHANGES.take().is_empty());
}

/// The next loan has room for only one of two bytes. The direct write
/// takes that byte and tells the peer before the old loan is reported.
fn a_short_write_finishes_before_the_previous_loan_is_reported<S: ComparedSet>() {
    let harness = Harness::<S>::with_credit(1000, 2);
    let (mut writer, stream) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<S>(&mut view, Waker::noop(), 1));
    let mut input = Bytes::from_static(b"ab");
    events_panic(PanicsAt::Appended, || {
        write_segment::<Writer<S>>(
            &mut view,
            &mut Context::from_waker(Waker::noop()),
            &mut input,
        )
    });
    assert_eq!(&input[..], b"b");
    let id = StreamId::from(v(stream));
    assert!(
        harness
            .published()
            .contains(&StreamIntentKey::StreamDataBlocked(id))
    );
}

/// The intake releases its hold just after the part was unlocked, before
/// the writer registers with the connection. Run another share then.
#[test]
fn another_write_cannot_report_a_loan_before_the_credit_wait() {
    let harness = Harness::<Locked>::with_credit(1, 5000);
    let (_writer, waiting) = interleave_empty_write(&harness);
    assert!(harness.published().contains(&StreamIntentKey::DataBlocked));
    harness.more_data(5000);
    assert!(waiting.woken() > 0);
    assert!(APPENDED.take().is_empty());
}

#[test]
fn another_write_cannot_report_a_loan_before_the_budget_wait() {
    let room = 2 * (SharedSendBufferBudget::PIECE_OVERHEAD + 1);
    let limit = SendBufferLimit::Fixed(NonZeroUsize::new(room).expect("not zero"));
    let harness = Harness::<Locked>::with_limits(1000, limit);
    let (mut other, stream) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    assert!(write_with::<Locked>(
        &mut visit(&mut other, &options),
        Waker::noop(),
        1
    ));
    let (_writer, waiting) = interleave_empty_write(&harness);
    harness.send_and_acknowledge(stream);
    assert!(waiting.woken() > 0);
    assert!(APPENDED.take().is_empty());
}

fn interleave_empty_write(harness: &Harness<Locked>) -> (Writer<Locked>, Counted) {
    let (mut writer, _) = harness.writer();
    let mut other = writer.clone();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<Locked>(&mut view, Waker::noop(), 1));
    let waiting = Counted::new();
    APPENDED.take();
    let ran = Rc::new(Cell::new(false));
    let mark = ran.clone();
    Intake::on_release(move || {
        let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
        let result = write_segment::<Writer<Locked>>(
            &mut visit(&mut other, &options),
            &mut Context::from_waker(Waker::noop()),
            &mut Bytes::new(),
        );
        assert!(matches!(result, Poll::Ready(Ok(report)) if report.new_bytes == v(0)));
        assert!(APPENDED.take().is_empty());
        mark.set(true);
    });
    assert!(
        write_segment::<Writer<Locked>>(
            &mut view,
            &mut waiting.cx(),
            &mut Bytes::from(vec![1; 2000])
        )
        .is_pending()
    );
    assert!(ran.get());
    assert!(waiting.kept());
    assert_eq!(APPENDED.take(), [0]);
    drop(view);
    (writer, waiting)
}

/// A replacement loan that fits keeps its bytes even when the event for
/// the old loan unwinds the write.
fn a_write_into_a_new_loan_precedes_the_previous_loans_event<S: ComparedSet>() {
    let harness = Harness::<S>::with_credit(5000, 5000);
    let (mut writer, _) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<S>(&mut view, Waker::noop(), 1000));
    let mut input = Bytes::from(vec![9; 100]);
    events_panic(PanicsAt::Appended, || {
        write_segment::<Writer<S>>(
            &mut view,
            &mut Context::from_waker(Waker::noop()),
            &mut input,
        )
    });
    assert!(input.is_empty());
}

/// The peer grants credit between unlocking and registering. The first
/// event waits for both the frame and the successful retry.
#[test]
fn a_credit_retry_releases_both_moves_in_order() {
    let harness = Rc::new(Harness::<Locked>::with_credit(1, 5000));
    let (mut writer, _) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<Locked>(&mut view, Waker::noop(), 1));
    APPENDED.take();
    let peer = harness.clone();
    Intake::on_release(move || {
        peer.more_data(5000);
        assert!(APPENDED.take().is_empty());
    });
    assert!(write_with::<Locked>(&mut view, Waker::noop(), 2000));
    assert_eq!(APPENDED.take(), [0, 1]);
    assert!(!harness.published().contains(&StreamIntentKey::DataBlocked));
}

/// Unlike a write refused from the outset, this one has returned a loan.
#[test]
fn a_layer_end_during_registration_releases_the_move() {
    let harness = Harness::<Locked>::with_credit(1, 5000);
    let (mut writer, _) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<Locked>(&mut view, Waker::noop(), 1));
    APPENDED.take();
    Intake::on_release(move || harness.end(true));
    let result = write_segment::<Writer<Locked>>(
        &mut view,
        &mut Context::from_waker(Waker::noop()),
        &mut Bytes::from(vec![1; 2000]),
    );
    assert!(matches!(
        result,
        Poll::Ready(Err(WriteError::LayerEnded { .. }))
    ));
    assert_eq!(APPENDED.take(), [0]);
}

/// Unwinding leaves the events ready for the next change, without
/// calling the receiver in the middle of a publisher's panic.
#[test]
fn unwinding_a_credit_wait_leaves_the_move_ready() {
    let harness = Harness::<Locked>::with_credit(2, 5000);
    let (mut writer, _) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    // Publish STREAM first so that only DATA_BLOCKED needs a new ticket.
    assert!(write_with::<Locked>(
        &mut visit(&mut writer, &options),
        Waker::noop(),
        1
    ));
    let mut view = visit(&mut writer, &options);
    assert!(write_with::<Locked>(&mut view, Waker::noop(), 1));
    APPENDED.take();
    let waiting = Counted::new();
    publisher_panics(|| write_with::<Locked>(&mut view, waiting.cx().waker(), 2000));
    assert!(waiting.kept());
    assert!(APPENDED.take().is_empty());
    harness.more_data(5000);
    assert!(waiting.woken() > 0);
    assert!(write_with::<Locked>(&mut view, Waker::noop(), 2000));
    assert_eq!(APPENDED.take(), [1, 2]);
}

fn sending(old: SendStreamState, new: Option<SendStreamState>) -> StreamStateChange {
    StreamStateChange::Sending {
        old: Some(old),
        new,
    }
}

#[test]
fn ending_during_a_fill_reports_the_previous_loan() {
    use SendStreamState::{Ready, Send};

    let harness = Harness::<Owned>::with_credit(5000, 5000);
    let (mut writer, stream) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    APPENDED.take();
    CHANGES.take();
    assert!(write_with::<Owned>(&mut view, Waker::noop(), 1024));
    let result = lend_segment::<Writer<Owned>, _, _>(
        &mut view,
        &mut Context::from_waker(Waker::noop()),
        NonZeroUsize::MIN,
        |lent| {
            harness.send(stream);
            assert!(APPENDED.take().is_empty());
            assert!(CHANGES.take().is_empty());
            harness.end(false);
            assert!(APPENDED.take().is_empty());
            assert!(CHANGES.take().is_empty());
            lent.buffer().put_u8(7);
            Ok::<_, ()>(())
        },
    );
    assert!(matches!(
        result,
        Poll::Ready(Ok(nitori_io::LentOutcome::Kept(_)))
    ));
    drop(view);
    assert_eq!(APPENDED.take(), [0]);
    assert_eq!(CHANGES.take(), [sending(Ready, Some(Send))]);
}

/// Pause the write just after its direct handover, with no loan or lock
/// left, and return the last step of the view's exchange.
fn short_write<W>(mut writer: W) -> impl FnOnce()
where
    W: StorageLender<Parameters = Urgency, Destination = AnyActiveLinkPath>,
{
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let cx = &mut Context::from_waker(Waker::noop());
    let wanted = NonZeroUsize::new(2).expect("two bytes");
    let mut retry = None;
    let mut exchange = LoanExchange {
        loan: &mut None,
        deferred: None,
    };
    assert!(matches!(
        writer.poll_lend(cx, &mut exchange, &options, wanted, &mut retry),
        Poll::Ready(Ok(()))
    ));
    let loan = exchange.loan.as_mut().expect("the first loan");
    loan.raw.storage_mut().block_mut().put_u8(7);
    assert!(matches!(
        writer.poll_lend(cx, &mut exchange, &options, wanted, &mut retry),
        Poll::Ready(Ok(()))
    ));
    let deferred = exchange.deferred.expect("the previous loan's move");
    let mut input = Bytes::from_static(b"ab");
    let written = writer.poll_write_after(cx, exchange.loan, &options, &mut input);
    assert!(matches!(written, Poll::Ready(Ok(report)) if report.new_bytes == v(1)));
    assert_eq!(&input[..], b"b");
    move || {
        writer.finish_exchange(deferred);
        drop(retry)
    }
}

#[test]
fn ending_after_reclaim_reports_the_previous_loan_and_the_last_changes() {
    use SendStreamState::{DataRecvd, DataSent, Ready};

    let harness = Harness::<Owned>::with_credit(1000, 2);
    let (mut writer, stream) = harness.writer();
    APPENDED.take();
    CHANGES.take();
    let finish = short_write(writer.clone());
    writer.close().expect("the stream is open");
    harness.send_and_acknowledge(stream);
    assert!(APPENDED.take().is_empty());
    assert!(CHANGES.take().is_empty());
    harness.end(false);
    assert!(APPENDED.take().is_empty());
    assert!(CHANGES.take().is_empty());
    finish();
    assert_eq!(APPENDED.take(), [0, 1, 2]);
    assert_eq!(
        CHANGES.take(),
        [
            sending(Ready, Some(DataSent)),
            sending(DataSent, Some(DataRecvd)),
            sending(DataRecvd, None),
        ]
    );
}

#[test]
fn a_write_cannot_report_the_last_ack_before_reclaim() {
    use SendStreamState::{DataRecvd, DataSent, Ready};

    let harness = Harness::<Locked>::with_credit(1000, 2);
    let (mut writer, stream) = harness.writer();
    APPENDED.take();
    CHANGES.take();
    let finish = short_write(writer.clone());
    writer.close().expect("the stream is open");

    // After supplying the frame the driver holds wakes for the ACK,
    // then again for reclaim, just after unlocking the sending part.
    Intake::on_nested_hold(move || {
        finish();
        assert_eq!(APPENDED.take(), [0, 1, 2]);
        assert_eq!(CHANGES.take(), [sending(Ready, Some(DataSent))]);
    });
    harness.send_and_acknowledge(stream);
    assert_eq!(
        CHANGES.take(),
        [sending(DataSent, Some(DataRecvd)), sending(DataRecvd, None)]
    );
}

fn leave_a_move_on_the_part(harness: &Harness<Locked>) -> Writer<Locked> {
    let (mut writer, _) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    APPENDED.take();
    assert!(write_with::<Locked>(&mut view, Waker::noop(), 1));
    publisher_panics(|| drop(view));
    assert!(APPENDED.take().is_empty());
    writer
}

#[test]
fn a_credit_wait_precedes_even_a_previous_writes_move() {
    let harness = Harness::<Locked>::with_credit(1, 5000);
    let mut writer = leave_a_move_on_the_part(&harness);
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let mut view = visit(&mut writer, &options);
    let waiting = Counted::new();
    events_panic(PanicsAt::Appended, || {
        write_with::<Locked>(&mut view, waiting.cx().waker(), 2000)
    });
    assert_eq!(APPENDED.take(), [0]);
    assert!(harness.published().contains(&StreamIntentKey::DataBlocked));
    assert!(waiting.kept());
    assert_eq!(waiting.woken(), 0);
    harness.more_data(5000);
    assert!(waiting.woken() > 0);
}

#[test]
fn a_write_refused_after_normal_layer_end_leaves_old_events_alone() {
    let harness = Harness::<Locked>::with_credit(1, 5000);
    let mut writer = leave_a_move_on_the_part(&harness);
    harness.end(false);
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    let result = write_segment::<Writer<Locked>>(
        &mut visit(&mut writer, &options),
        &mut Context::from_waker(Waker::noop()),
        &mut Bytes::from(vec![1; 2000]),
    );
    assert!(matches!(
        result,
        Poll::Ready(Err(WriteError::LayerEnded { .. }))
    ));
    assert!(APPENDED.take().is_empty());
}

fn a_fill_that_panics_leaves_the_previous_move_for_the_next_change<S: ComparedSet>() {
    let harness = Harness::<S>::with_credit(5000, 5000);
    let (mut writer, stream) = harness.writer();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
    APPENDED.take();
    let mut entered = false;
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let mut view = visit(&mut writer, &options);
        assert!(write_with::<S>(&mut view, Waker::noop(), 1024));
        let _ = lend_segment::<Writer<S>, _, _>(
            &mut view,
            &mut Context::from_waker(Waker::noop()),
            NonZeroUsize::MIN,
            |_| -> Result<(), ()> {
                entered = true;
                panic!("the fill panics")
            },
        );
    }));
    assert!(entered && unwound.is_err());
    assert!(APPENDED.take().is_empty());
    harness.send(stream);
    assert_eq!(APPENDED.take(), [0]);
}

// ---- the turns of the streams ----

/// Notes the number of the task that is woken, as an executor queues it.
struct Queued {
    queue: Arc<Mutex<Vec<usize>>>,
    task: usize,
}

impl Wake for Queued {
    fn wake(self: Arc<Self>) {
        self.queue.lock().expect("no panic").push(self.task);
    }
}

/// Tasks that write to streams of one connection.
struct Turns<const N: usize> {
    wakers: [Waker; N],
    queue: Arc<Mutex<Vec<usize>>>,
}

impl<const N: usize> Turns<N> {
    fn new() -> Self {
        let queue = Arc::<Mutex<Vec<usize>>>::default();
        let wakers = core::array::from_fn(|task| {
            let queue = Arc::clone(&queue);
            Waker::from(Arc::new(Queued { queue, task }))
        });
        Self { wakers, queue }
    }

    /// Those woken since this was asked, in that order.
    fn woken(&self) -> Vec<usize> {
        core::mem::take(&mut *self.queue.lock().expect("no panic"))
    }

    /// `task` tries once to write `len` bytes, more than there is credit for.
    fn write<S: ComparedSet>(
        &self,
        task: usize,
        writer: &mut Writer<S>,
        len: usize,
        expected: usize,
    ) -> bool {
        let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
        let mut input = Bytes::from(vec![1; len]);
        let written = write_segment::<Writer<S>>(
            &mut visit(writer, &options),
            &mut Context::from_waker(&self.wakers[task]),
            &mut input,
        );
        match written {
            Poll::Ready(written) => {
                let report = written.expect("the stream goes on");
                assert!(report.new_bytes > v(0));
                assert_eq!(report.new_bytes.get(), expected as u64);
                assert_eq!(len - input.remaining(), expected);
                true
            }
            Poll::Pending => {
                assert_eq!(input.remaining(), len);
                assert_eq!(expected, 0);
                false
            }
        }
    }
}

/// The storage lent for one stream takes the credit of the connection, for
/// which others wait, and another write of that stream among them. As it comes
/// back with less in it, they are woken in the order they came: that stream
/// does not go ahead.
fn a_loan_given_back_wakes_the_streams_in_their_turn<S: ComparedSet>() {
    let harness = Harness::<S>::with_credit(100, 10_000);
    let [mut lending, mut first, mut last]: [Writer<S>; 3] =
        core::array::from_fn(|_| harness.open_uni().into_shared());
    let mut beside = lending.clone();
    let turns = Turns::<3>::new();
    let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);

    events_panic(PanicsAt::Appended, || {
        lend_segment::<Writer<S>, _, _>(
            &mut visit(&mut lending, &options),
            &mut Context::from_waker(Waker::noop()),
            NonZeroUsize::new(1000).expect("not zero"),
            |lent| {
                assert!(!turns.write::<S>(0, &mut first, 1000, 0));
                assert!(!turns.write::<S>(1, &mut beside, 1000, 0));
                assert!(!turns.write::<S>(2, &mut last, 1000, 0));
                assert_eq!(turns.woken(), [0; 0]);
                lent.buffer().put_bytes(1, 10);
                Ok::<_, ()>(10)
            },
        )
        .is_ready()
    });

    assert_eq!(turns.woken(), [0, 1, 2]);
    assert!(
        turns.write::<S>(0, &mut first, 1000, 90),
        "there is credit again"
    );
}

/// A stream whose write was taken had its turn, though the write then panics,
/// in the events' receiver or in the publisher: it waits behind the others
/// from then on, and those woken with it do not take it for one that has yet
/// to come.
fn a_write_that_panics_was_its_streams_turn<S: ComparedSet>() {
    let panics: [fn(&mut dyn FnMut()); 2] = [
        |write| events_panic(PanicsAt::Appended, write),
        |write| publisher_panics(write),
    ];
    // copied into lent storage, and taken as it is
    let lens = [1000, 5000];
    for (panics, len) in panics
        .iter()
        .flat_map(|panics| lens.map(|len| (panics, len)))
    {
        let harness = Harness::<S>::with_credit(100, 10_000);
        let mut writers: [Writer<S>; 4] =
            core::array::from_fn(|_| harness.open_uni().into_shared());
        let turns = Turns::<4>::new();
        assert!(turns.write::<S>(0, &mut writers[0], len, 100));
        for task in [1, 2, 3, 0] {
            assert!(!turns.write::<S>(task, &mut writers[task], len, 0));
        }
        harness.more_data(200);
        assert_eq!(turns.woken(), [1, 2, 3, 0]);

        panics(&mut || {
            turns.write::<S>(1, &mut writers[1], len, 100);
        });
        harness.more_data(300);

        assert!(
            turns.write::<S>(2, &mut writers[2], len, 100),
            "nobody is before it"
        );
        for task in [1, 2, 3, 0] {
            assert!(!turns.write::<S>(task, &mut writers[task], len, 0));
        }
        assert_eq!(turns.woken(), [0; 0]);
        harness.more_data(400);
        assert_eq!(turns.woken(), [3, 0, 1, 2]);
    }
}

fn reenter_from_enabled_and_delivery<S: ComparedSet>() {
    use super::final_size::write;
    let h = Harness::<S>::new();
    let (mut writer, _) = h.writer();
    let locks = h.drive(|s, _| S::lock_watch(s));
    let lender = h.lender.clone();
    CHECK_LOCKS.set(Some(Box::new(move || {
        assert!(locks(), "stream or set lock held in callback");
        assert!(
            lender.0.try_borrow_mut().is_ok(),
            "connection still borrowed"
        );
    })));
    APPENDED.take();
    let mut second = writer.clone();
    let mut third = writer.clone();
    ON_ENABLED.set(Some(Box::new(move || write(&mut second, 2))));
    ON_MOVED.set(Some(Box::new(move || write(&mut third, 3))));
    {
        let _outer = crate::v1::streams::delivery::scope();
        write(&mut writer, 1);
        assert!(APPENDED.take().is_empty());
    }
    CHECK_LOCKS.take();
    assert_eq!(APPENDED.take(), [0, 1, 3]);
}
