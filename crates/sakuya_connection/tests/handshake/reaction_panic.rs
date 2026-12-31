//! A panic while the layer is lent, when the same lend already made a handle:
//! it reaches the caller, and it stops the driver as any other panic does,
//! whatever wrapper the host shares the connection in. The handle borrows the
//! connection again as it is dropped, which must not end the process.

use std::{
    future::Future,
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    pin::Pin,
    rc::Rc,
    sync::{
        Arc, Mutex, PoisonError, TryLockError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use nitori_sync::SharedState;
use sakuya_connection::{
    prelude::*,
    v1::{
        CloseCauseOf,
        application_handles::{
            connection::{ConnectionHandle, LayerSelectionOf},
            established_layer::{LayerSelection, TryOpenStreamError},
            layer_call::{LayerCall, LayerLender},
            stream_layer::{ApplicationStreams, StreamLayerLender},
        },
        close::LocalCloseCause,
        streams::{StreamsOf, native_set::StreamSetPositions},
    },
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};
use sakuya_wire_v1::{role::Role, stream_count::StreamCount};

use super::{
    ClientChoices, ClientDriver, Parts, common,
    fixtures::{Waiting, poll_now, ready},
    loopback::{ClientShared, Options, handshake},
};

/// What the wrapper of the host does besides lending the connection.
enum Lock {
    /// Nothing: a borrow while another runs panics.
    None,
    /// It locks, whether or not a panic poisoned the lock.
    TakenPoisoned(Rc<Mutex<()>>),
    /// It locks, and panics once a panic poisoned the lock.
    RefusedPoisoned(Rc<Mutex<()>>),
}

/// The client's connection as a host shares it.
struct Host {
    connection: ClientShared,
    lock: Lock,
}

impl Clone for Host {
    fn clone(&self) -> Self {
        Self {
            connection: Rc::clone(&self.connection),
            lock: match &self.lock {
                Lock::None => Lock::None,
                Lock::TakenPoisoned(lock) => Lock::TakenPoisoned(Rc::clone(lock)),
                Lock::RefusedPoisoned(lock) => Lock::RefusedPoisoned(Rc::clone(lock)),
            },
        }
    }
}

impl nitori_sync::MutState for Host {
    type State = sakuya_connection::connection_driver::Connection<ClientDriver>;

    fn with_mut<R>(&mut self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        nitori_sync::SharedState::with(self, op)
    }
}

impl SharedState for Host {
    /// Where a lock would never be taken, as this thread holds it, it panics.
    fn with<R>(&self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        let _held = match &self.lock {
            Lock::None => None,
            Lock::TakenPoisoned(lock) => Some(match lock.try_lock() {
                Err(TryLockError::WouldBlock) => panic!("the connection is lent already"),
                locked => locked.unwrap_or_else(|error| match error {
                    TryLockError::Poisoned(poisoned) => PoisonError::into_inner(poisoned),
                    TryLockError::WouldBlock => unreachable!("matched above"),
                }),
            }),
            Lock::RefusedPoisoned(lock) => Some(lock.try_lock().expect("a lock no panic poisoned")),
        };
        self.connection.with(op)
    }
}

struct InjectedPanic;

/// The waker of the task that drives the connection: it panics the next time
/// it is woken once it is armed, and counts its wakes after that.
#[derive(Default)]
struct PanickingWake {
    armed: AtomicBool,
    wakes: AtomicUsize,
}

impl PanickingWake {
    fn arm(&self) {
        self.armed.store(true, Ordering::Relaxed);
    }
}

impl Wake for PanickingWake {
    fn wake(self: Arc<Self>) {
        if self.armed.swap(false, Ordering::Relaxed) {
            self.wakes.store(0, Ordering::Relaxed);
            panic_any(InjectedPanic);
        }
        self.wakes.fetch_add(1, Ordering::Relaxed);
    }
}

type Place = <Parts as StreamSetPositions>::Intent;
type Side = <LayerSelectionOf<ClientChoices> as LayerSelection>::Role;
type Lender = StreamLayerLender<Host>;
type Streams = StreamsOf<ClientChoices, Parts>;
type Publisher = <Lender as LayerLender>::Publisher;
type Cause = CloseCauseOf<ClientChoices, Parts>;

fn try_open_uni(
    set: &mut Streams,
    publish: &mut Publisher,
    lender: &Lender,
) -> Result<impl Sized + use<>, TryOpenStreamError<Cause>> {
    <Streams as ApplicationStreams<Lender, Place, Side>>::try_open_uni(set, publish, lender)
}

fn try_open_bi(
    set: &mut Streams,
    publish: &mut Publisher,
    lender: &Lender,
) -> Result<impl Sized + use<>, TryOpenStreamError<Cause>> {
    <Streams as ApplicationStreams<Lender, Place, Side>>::try_open_bi(set, publish, lender)
}

/// On a client whose server allows one unidirectional stream and four
/// bidirectional ones, `op` runs in one lend, after `before`, and panics with
/// [`InjectedPanic`] in it or as it is left. The panic is the caller's; the
/// driver is woken and is done at once, and a task that waits for a stream is
/// woken and gets the layer's end. If `op` returned, the handles it gave
/// change no stream as they are dropped after that, and ask to send nothing.
/// Why the connection closed.
fn panicked_in_a_lend<R>(
    lock: Lock,
    opened_parts: usize,
    before: impl FnOnce(&ConnectionHandle<Host>),
    op: impl FnOnce(&mut Streams, &mut Publisher, &Lender, &PanickingWake) -> R,
) -> CloseReason<Cause> {
    let mut given = Some((lock, before, op));
    let mut reason = None;
    let options = Options {
        server_max_streams_uni: Some(StreamCount::new(1).expect("a stream count")),
        ..Options::default()
    };
    handshake(options, |run| {
        let Poll::Ready(established) = poll_now(run.client_handle.established()) else {
            return false;
        };
        established.expect("the client's handshake completed");
        let (lock, before, op) = given.take().expect("it runs once");
        let handle = ConnectionHandle::new(Host {
            connection: Rc::clone(&run.client),
            lock,
        })
        .unwrap();
        let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
            panic!("the layer is established");
        };
        let lender: Lender = StreamLayerLender::new(layer.reach().clone());
        let mut accepting = Waiting::new(LayerCall::new(
            lender.clone(),
            <Streams as ApplicationStreams<Lender, Place, Side>>::accept_uni(),
        ));
        assert!(accepting.poll().is_pending());
        let wake = Arc::new(PanickingWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        let drive = || {
            Pin::new(run.client_driver.borrow_mut().as_mut().unwrap())
                .poll(&mut Context::from_waker(&waker))
        };
        assert!(drive().is_pending());
        before(&handle);

        // the changes of the streams' states, and what a set with an intake of
        // its own asks to send
        let changes = || {
            (
                common::events::shared_recorded(Role::Client).len(),
                common::ending::published(""),
            )
        };
        let before_open = changes().0;
        let mut made = None;
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            lender.with(|set, publish| {
                let given = op(set, publish, &lender, &wake);
                made = Some(changes());
                given
            })
        }));
        let Err(panic) = unwound else {
            panic!("nothing panicked, or the panic was lost");
        };
        assert!(panic.is::<InjectedPanic>(), "the first panic goes on");
        assert!(
            wake.wakes.load(Ordering::Relaxed) > 0,
            "the driver is woken"
        );
        assert!(drive().is_ready(), "the driver is done");
        if let Some(made) = made {
            use common::events::SharedRecorded;
            use sakuya_connection::v1::events::{EventInitiator, StreamStateChange};
            // Only the openings committed in the lend are reported after
            // the borrow. Dropping the returned handles adds no event.
            assert_eq!(made.0, before_open, "no callback inside the borrow");
            assert_eq!(changes(), (before_open + opened_parts, made.1));
            let recorded = common::events::shared_recorded(Role::Client);
            for event in &recorded[before_open..] {
                assert!(
                    matches!(
                        event,
                        SharedRecorded::StreamState {
                            trigger: EventInitiator::Local,
                            change: StreamStateChange::Sending {
                                old: None,
                                new: Some(_)
                            } | StreamStateChange::Receiving {
                                old: None,
                                new: Some(_)
                            },
                            ..
                        }
                    ),
                    "{event:?}"
                );
            }
        }
        assert!(accepting.wakes() > 0, "the task that waits is woken");
        let closed = ready(handle.closed());
        let Poll::Ready(Err(ended)) = accepting.poll() else {
            panic!("the wait ends with the layer");
        };
        let Err(again) = lender.with(|_, _| ()) else {
            panic!("the layer has ended");
        };
        for end in [ended.end(), again.end()] {
            assert!(matches!(
                (end, &closed),
                (
                    LayerEnd::ConnectionClosed(CloseReason::Aborted(AbortCause::Panicked)),
                    CloseReason::Aborted(AbortCause::Panicked)
                ) | (
                    LayerEnd::ConnectionClosed(CloseReason::Local(_)),
                    CloseReason::Local(_)
                )
            ));
        }
        reason = Some(closed);
        true
    });
    reason.expect("the connection was established")
}

/// It opens the one stream the server allows and, in the same lend, fails to
/// open a second: STREAMS_BLOCKED is to be sent, so the waiting driver is
/// woken by the reaction to it. A set with an intake of its own asks for that
/// in the operation, which then does not return.
fn a_reaction_panics_with_a_writer_made(lock: Lock) {
    let reason = panicked_in_a_lend(
        lock,
        1,
        |_| (),
        |set, publish, lender, wake| {
            wake.arm();
            let writer = try_open_uni(set, publish, lender).expect("one stream is allowed");
            assert!(matches!(
                try_open_uni(set, publish, lender),
                Err(TryOpenStreamError::AtLimit)
            ));
            writer
        },
    );
    assert!(matches!(reason, CloseReason::Aborted(AbortCause::Panicked)));
}

#[test]
fn a_reaction_panics_in_a_cell() {
    a_reaction_panics_with_a_writer_made(Lock::None);
}

#[test]
fn a_reaction_panics_in_a_lock_taken_though_poisoned() {
    a_reaction_panics_with_a_writer_made(Lock::TakenPoisoned(Rc::default()));
}

#[test]
fn a_reaction_panics_in_a_lock_refused_once_poisoned() {
    a_reaction_panics_with_a_writer_made(Lock::RefusedPoisoned(Rc::default()));
}

/// Several handles are dropped, each borrowing the connection.
#[test]
fn a_reaction_panics_with_both_ends_of_streams_made() {
    let reason = panicked_in_a_lend(
        Lock::RefusedPoisoned(Rc::default()),
        8,
        |_| (),
        |set, publish, lender, wake| {
            wake.arm();
            let opened: Vec<_> =
                std::iter::from_fn(|| try_open_bi(set, publish, lender).ok()).collect();
            assert_eq!(opened.len(), 4);
            opened
        },
    );
    assert!(matches!(reason, CloseReason::Aborted(AbortCause::Panicked)));
}

/// No reaction runs, as a stream opened within the limit is not told to
/// anyone. The request to close waits for the driver's next poll, so each
/// entry wakes the driver once more as it is left.
#[test]
fn leaving_the_driver_panics_with_both_ends_of_a_stream_made() {
    let reason = panicked_in_a_lend(
        Lock::RefusedPoisoned(Rc::default()),
        2,
        |handle| handle.close(common::AppClose(7)),
        |set, publish, lender, wake| {
            let opened = try_open_bi(set, publish, lender).expect("four streams are allowed");
            wake.arm();
            opened
        },
    );
    // recorded as it was asked for, before the panic
    assert!(matches!(
        reason,
        CloseReason::Local(cause) if matches!(&*cause, LocalCloseCause::Application(common::AppClose(7)))
    ));
}

/// It gives nothing, and the driver stops all the same.
#[test]
fn an_operation_panics() {
    let reason = panicked_in_a_lend(
        Lock::RefusedPoisoned(Rc::default()),
        0,
        |_| (),
        |_, _, _, _| panic_any(InjectedPanic),
    );
    assert!(matches!(reason, CloseReason::Aborted(AbortCause::Panicked)));
}
