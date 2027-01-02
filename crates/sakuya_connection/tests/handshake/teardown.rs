//! What a connection leaves behind as its driving future goes: a wait that
//! is dropped takes its waker with it, and the tree is dropped after the
//! connection is let go, so that a waker's own code can enter the connection
//! again. Whoever enters while the tree is being dropped finds the end that
//! stays recorded.

use std::{
    cell::{Cell, RefCell},
    future::Future,
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    pin::{Pin, pin},
    ptr,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, RawWaker, RawWakerVTable, Wake, Waker},
};

use bytes::Bytes;
use nitori_driver::{request::NodeRequest, structure::KeyAddress};
use nitori_hetero::list_pat;
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    kind::{ConnectionRequest, StartInitialPath},
    prelude::*,
    v1::{
        CloseCauseOf,
        application_handles::{connection::ConnectionHandle, established_layer::AcceptStreams},
        close::LocalCloseCause,
    },
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};

use super::{
    Parts, ServerChoices,
    common::{self, Outer, RunsOnDrop, advance_to, ms},
    fixtures::{CLIENT_CID, Routing, cid, client_configuration, link, poll_now, tls_clock},
    loopback::{Options, Run, ServerRoot, ServerShared, handshake, make_client},
};

type Cause = CloseCauseOf<ServerChoices, Parts>;

/// How many waits each test makes and drops.
const WAITS: usize = 1000;

/// A task that does nothing when woken.
struct Task;

#[expect(
    clippy::manual_noop_waker,
    reason = "the no-op waker keeps nothing whose drop could be seen"
)]
impl Wake for Task {
    fn wake(self: Arc<Self>) {}
}

/// Polls a wait of `make` once and drops it, [`WAITS`] times and each time
/// from another task, and returns how many of the tasks something still
/// keeps.
fn kept_after_dropping<F: Future>(mut make: impl FnMut() -> F) -> usize {
    (0..WAITS)
        .filter(|_| {
            let task = Arc::new(Task);
            let watched = Arc::downgrade(&task);
            let waker = Waker::from(task);
            {
                let mut wait = pin!(make());
                assert!(
                    wait.as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
            }
            drop(waker);
            watched.upgrade().is_some()
        })
        .count()
}

#[test]
fn a_dropped_wait_of_an_established_connection_takes_its_waker_along() {
    let mut checked = false;
    handshake(Options::default(), |run| {
        let Poll::Ready(layer) = run.server_established() else {
            return false;
        };
        if !run.confirmed() {
            return false;
        }
        let handle = run.server_handle().expect("the server runs");
        assert_eq!(kept_after_dropping(|| handle.closed()), 0);
        assert_eq!(kept_after_dropping(|| layer.ended()), 0);
        checked = true;
        true
    });
    assert!(checked);
}

#[test]
fn a_dropped_wait_of_a_handshake_takes_its_waker_along() {
    common::reset_links();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let started = make_client(Bytes::new(), &routing, receiver, &link(), None);
    let shared = sakuya_test_support::driving::share(
        started,
        client_configuration(&tls_clock(), 1),
        |driver| Rc::new(RefCell::new(driver)),
    );
    let handle = ConnectionHandle::new(shared.connection.clone()).unwrap();

    assert_eq!(kept_after_dropping(|| handle.early()), 0);
    assert_eq!(kept_after_dropping(|| handle.established()), 0);
    assert_eq!(kept_after_dropping(|| handle.exporter()), 0);
    assert_eq!(kept_after_dropping(|| handle.handshake_completed()), 0);
}

#[test]
fn a_wait_keeps_the_waker_of_its_last_poll_only() {
    common::reset_links();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let started = make_client(Bytes::new(), &routing, receiver, &link(), None);
    let shared = sakuya_test_support::driving::share(
        started,
        client_configuration(&tls_clock(), 1),
        |driver| Rc::new(RefCell::new(driver)),
    );
    let handle = ConnectionHandle::new(shared.connection.clone()).unwrap();

    let mut closed = pin!(handle.closed());
    let tasks: Vec<_> = (0..WAITS)
        .map(|_| {
            let task = Arc::new(Task);
            let watched = Arc::downgrade(&task);
            let waker = Waker::from(task);
            assert!(
                closed
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            watched
        })
        .collect();
    let kept = tasks.iter().filter(|task| task.upgrade().is_some()).count();
    assert_eq!(kept, 1);
}

/// Polls `wait` once from a [`RunsOnDrop`] whose only waker the
/// connection then keeps.
fn wait_entering<F: Future>(wait: F) -> std::pin::Pin<Box<F>> {
    let mut wait = Box::pin(wait);
    let waker = RunsOnDrop::waker();
    assert!(
        wait.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    wait
}

/// What an entry found while the tree was being dropped.
#[derive(Debug)]
struct Found {
    closed: Poll<CloseReason<Cause>>,
    ended: Poll<LayerEnd<Cause>>,
    /// Whether the handshake is still known to have completed, with its layer.
    established: bool,
}

/// Enters the connection, or finds it borrowed.
type Look = Rc<dyn Fn() -> Option<Found>>;

/// Runs a handshake, lets `before` change the server's connection, drops
/// the driving futures with a waker of an accept and one of `closed` in the
/// server's tree, and returns what the entries of these wakers found: `None`
/// for one that came while the connection was borrowed.
fn entries_of_the_dropped_tree(
    before: impl Fn(&Run, &ServerShared),
) -> (Vec<Option<Found>>, Found) {
    let entries = Rc::new(RefCell::new(Vec::new()));
    let last: Cell<Option<Look>> = Cell::new(None);
    let mut waits: Vec<Box<dyn core::any::Any>> = Vec::new();
    handshake(Options::default(), |run| {
        let Poll::Ready(layer) = run.server_established() else {
            return false;
        };
        if !run.confirmed() {
            return false;
        }
        let connection = run.server().expect("the server runs").clone();
        let handle = Box::leak(Box::new(ConnectionHandle::new(connection.clone()).unwrap()));
        let layer = Box::leak(Box::new(layer));
        let (handle, layer) = (&*handle, &*layer);
        let look: Look = Rc::new({
            let connection = connection.clone();
            move || {
                drop(connection.try_borrow_mut().ok()?);
                Some(Found {
                    closed: poll_now(handle.closed()),
                    ended: poll_now(layer.ended()),
                    established: matches!(poll_now(handle.established()), Poll::Ready(Ok(_)))
                        && matches!(poll_now(handle.handshake_completed()), Poll::Ready(Ok(_))),
                })
            }
        });
        last.set(Some(Rc::clone(&look)));

        waits.push(Box::new(wait_entering(handle.closed())));
        waits.push(Box::new(wait_entering(layer.accept_bi())));
        common::on_waker_drop(Some(Rc::new({
            let entries = Rc::clone(&entries);
            move || entries.borrow_mut().push(look())
        })));
        before(run, &connection);
        true
    });
    common::on_waker_drop(None);
    drop(waits);
    let recorded = last.take().expect("the handshake completed")()
        .expect("nothing borrows the connection any more");
    let entries = entries.take();
    (entries, recorded)
}

/// Checks that each of the two wakers entered the connection, and found the
/// ends that stay.
fn assert_entries(
    (entries, recorded): (Vec<Option<Found>>, Found),
    closed: impl Fn(&CloseReason<Cause>) -> bool,
    ended: impl Fn(&LayerEnd<Cause>) -> bool,
) {
    assert_eq!(entries.len(), 2, "{entries:?}");
    for found in entries.iter().map(Option::as_ref).chain([Some(&recorded)]) {
        let found = found.expect("the connection was let go before its tree was dropped");
        assert!(found.established, "{found:?}");
        assert!(
            matches!(&found.closed, Poll::Ready(reason) if closed(reason)),
            "{found:?}"
        );
        assert!(
            matches!(&found.ended, Poll::Ready(end) if ended(end)),
            "{found:?}"
        );
    }
}

fn aborted(cause: AbortCause) -> impl Fn(&CloseReason<Cause>) -> bool + Copy {
    move |reason| matches!(reason, CloseReason::Aborted(found) if *found == cause)
}

fn closed_with(reason: impl Fn(&CloseReason<Cause>) -> bool) -> impl Fn(&LayerEnd<Cause>) -> bool {
    move |end| matches!(end, LayerEnd::ConnectionClosed(found) if reason(found))
}

#[test]
fn a_waker_of_a_dropped_tree_finds_the_driver_dropped() {
    let dropped = aborted(AbortCause::DriverDropped);
    assert_entries(
        entries_of_the_dropped_tree(|_, _| {}),
        dropped,
        closed_with(dropped),
    );
}

#[test]
fn a_waker_of_a_dropped_tree_finds_the_first_reason() {
    fn application(reason: &CloseReason<Cause>) -> bool {
        matches!(
            reason,
            CloseReason::Local(cause)
                if matches!(**cause, LocalCloseCause::Application(common::AppClose(7)))
        )
    }
    // The close wakes and drops the waker of `closed` itself, in the loan that
    // records the reason; what is left in the tree is the accept's.
    let (entries, recorded) = entries_of_the_dropped_tree(|run, _| {
        let handler = common::on_waker_drop(None);
        run.server_handle()
            .expect("the server runs")
            .close(common::AppClose(7));
        common::on_waker_drop(handler);
    });
    assert_eq!(entries.len(), 1, "{entries:?}");
    for found in entries.into_iter().chain([Some(recorded)]) {
        let found = found.expect("the connection was let go before its tree was dropped");
        assert!(found.established);
        assert!(matches!(&found.closed, Poll::Ready(reason) if application(reason)));
        assert!(matches!(
            &found.ended,
            Poll::Ready(LayerEnd::ConnectionClosed(reason)) if application(reason)
        ));
    }
}

#[test]
fn a_waker_of_a_dropped_tree_finds_the_rejection_that_ended_its_layer() {
    let root = KeyAddress::<ServerRoot, ServerRoot>::here();
    // The rejection ends the layer and wakes its waits; `closed` is polled
    // again to be left in the tree.
    let (entries, recorded) = {
        let again: Cell<Option<Box<dyn core::any::Any>>> = Cell::new(None);
        let found = entries_of_the_dropped_tree(|run, server| {
            let handler = common::on_waker_drop(None);
            server
                .borrow_mut()
                .test_lend::<_, StartInitialPath<ServerChoices, Parts>, _>(
                    &root,
                    |list_pat![requests, _]| {
                        requests.push(NodeRequest::new(
                            root.clone(),
                            ConnectionRequest::test_rebuild_established(),
                        ));
                    },
                )
                .expect("the server runs")
                .expect("the server has its root");
            let handle = Box::leak(Box::new(run.server_handle().unwrap().clone()));
            again.set(Some(Box::new(wait_entering(handle.closed()))));
            common::on_waker_drop(handler);
        });
        drop(again);
        found
    };
    assert_eq!(entries.len(), 1, "{entries:?}");
    for found in entries.into_iter().chain([Some(recorded)]) {
        let found = found.expect("the connection was let go before its tree was dropped");
        assert!(matches!(
            found.closed,
            Poll::Ready(CloseReason::Aborted(AbortCause::DriverDropped))
        ));
        assert!(
            matches!(found.ended, Poll::Ready(LayerEnd::ZeroRttRejected)),
            "{found:?}"
        );
    }
}

#[test]
fn a_waker_of_a_tree_dropped_after_a_panic_finds_the_panic() {
    struct InjectedPanic;

    let panicked = aborted(AbortCause::Panicked);
    assert_entries(
        entries_of_the_dropped_tree(|run, _| {
            let handle = run.server_handle().expect("the server runs");
            let unwound = catch_unwind(AssertUnwindSafe(|| {
                handle.lend_connection::<nitori_hetero::list::List0, (), ()>(|_| {
                    panic_any(InjectedPanic)
                });
            }));
            assert!(unwound.is_err_and(|payload| payload.is::<InjectedPanic>()));
            // The unwinding borrow has already published the reason and
            // released the tree outside the shared storage.
            assert!(matches!(
                poll_now(handle.closed()),
                Poll::Ready(CloseReason::Aborted(AbortCause::Panicked))
            ));
        }),
        panicked,
        closed_with(panicked),
    );
}

#[test]
fn a_waker_of_a_dropped_tree_can_lock_the_connection() {
    common::reset_links();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let started = make_client(Bytes::new(), &routing, receiver, &link(), None);
    #[allow(
        clippy::arc_with_non_send_sync,
        reason = "the tests' link stays on one thread; what matters is the lock"
    )]
    let shared = sakuya_test_support::driving::share(
        started,
        client_configuration(&tls_clock(), 1),
        |driver| Arc::new(Mutex::new(driver)),
    );
    let connection = shared.connection.clone();
    let mut driving = shared.driver;
    assert!(Outer::new().poll(&mut driving).is_pending());

    let handle = ConnectionHandle::new(connection.clone()).unwrap();
    let closed = wait_entering(handle.closed());
    let locked = Rc::new(RefCell::new(Vec::new()));
    common::on_waker_drop(Some(Rc::new({
        let locked = Rc::clone(&locked);
        let connection = connection.clone();
        // A lock taken twice by one thread would not return.
        move || locked.borrow_mut().push(connection.try_lock().is_ok())
    })));
    drop(driving);
    common::on_waker_drop(None);

    assert_eq!(*locked.borrow(), [true]);
    drop(closed);
    assert!(matches!(
        poll_now(handle.closed()),
        Poll::Ready(CloseReason::Aborted(AbortCause::DriverDropped))
    ));
}

#[test]
fn a_finished_connection_drops_its_tree_once_let_go_while_its_future_and_handles_stay() {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let started = make_client(Bytes::new(), &routing, receiver, &link(), None);
    let shared = sakuya_test_support::driving::share(
        started,
        client_configuration(&tls_clock(), 1),
        |driver| Rc::new(RefCell::new(driver)),
    );
    let connection = shared.connection;
    let mut driving = shared.driver;
    let outer = Outer::new();
    assert!(outer.poll(&mut driving).is_pending());

    // Whether the connection could be borrowed at each drop of its link's wait.
    let found = Rc::new(RefCell::new(Vec::new()));
    common::on_link_wait_drop(Some(Rc::new({
        let (found, connection) = (Rc::clone(&found), Rc::clone(&connection));
        move || {
            found.borrow_mut().push(connection.try_borrow_mut().is_ok());
        }
    })));

    let handle = ConnectionHandle::new(connection).unwrap();
    handle.close(common::AppClose(7));
    let reason = (0..100)
        .find_map(|round| {
            advance_to(ms(round * 1000));
            match outer.poll(&mut driving) {
                Poll::Ready(reason) => Some(reason),
                Poll::Pending => None,
            }
        })
        .expect("the closing period ends");
    let found = found.take();
    common::on_link_wait_drop(None);

    assert!(matches!(reason, CloseReason::Local(_)), "{reason:?}");
    assert!(!found.is_empty(), "the tree is dropped as the future ends");
    assert!(found.iter().all(|&free| free), "{found:?}");
    drop((driving, handle));
}

#[test]
fn a_replaced_waker_of_the_driving_future_is_dropped_once_the_connection_is_let_go() {
    common::reset_links();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let started = make_client(Bytes::new(), &routing, receiver, &link(), None);
    let connection = Rc::new(RefCell::new(started.connection));
    let mut driving = ConnectionDriver::new(connection.clone()).unwrap();
    assert!(
        Pin::new(&mut driving)
            .poll(&mut Context::from_waker(&RunsOnDrop::waker()))
            .is_pending()
    );

    // The connection polls every wait again for a new waker.
    common::drop_kept_wakers();

    let free = Rc::new(RefCell::new(Vec::new()));
    common::on_waker_drop(Some(Rc::new({
        let free = Rc::clone(&free);
        move || free.borrow_mut().push(connection.try_borrow_mut().is_ok())
    })));
    let pending = Outer::new().poll(&mut driving).is_pending();
    common::on_waker_drop(None);

    assert!(pending);
    assert_eq!(*free.borrow(), [true]);
    drop(started.handshake);
}

#[test]
fn a_panic_as_a_dropped_driver_wakes_the_handshake_still_drops_its_tree() {
    drop_with_failing_handshake_wake(false);
}

#[test]
fn handshake_cancellation_preserves_the_unwinding_driver_panic() {
    drop_with_failing_handshake_wake(true);
}

fn drop_with_failing_handshake_wake(unwinding: bool) {
    struct OuterPanic;
    struct InjectedPanic;
    #[derive(Default)]
    struct PanicsWhenWoken(AtomicBool);

    impl Wake for PanicsWhenWoken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
            panic_any(InjectedPanic);
        }
    }

    common::reset_links();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let mut started = make_client(Bytes::new(), &routing, receiver, &link(), None);
    let mut driver =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(started.connection)
            .unwrap();
    assert!(Outer::new().poll(&mut driver).is_pending());
    let task = Arc::new(PanicsWhenWoken::default());
    assert!(
        started
            .handshake
            .poll_stopped(&mut Context::from_waker(&task.clone().into()))
            .is_pending()
    );

    let drops = Rc::new(Cell::new(0));
    common::on_link_wait_drop(Some(Rc::new({
        let drops = Rc::clone(&drops);
        move || drops.set(drops.get() + 1)
    })));

    let failure = catch_unwind(AssertUnwindSafe(|| {
        let _driver = driver;
        if unwinding {
            panic_any(OuterPanic);
        }
    }))
    .unwrap_err();
    common::on_link_wait_drop(None);

    assert!(task.0.load(Ordering::SeqCst));
    if unwinding {
        assert!(failure.is::<OuterPanic>());
    } else {
        assert!(failure.is::<InjectedPanic>());
    }
    assert!(drops.get() > 0, "the tree is dropped all the same");
    drop(started.handshake);
}

thread_local! {
    /// Whether the next drop of a [`panicking_waker`] panics.
    static PANICS: Cell<bool> = const { Cell::new(false) };
}

/// A waker that does nothing, and panics the first time one is dropped once
/// [`PANICS`] is set.
fn panicking_waker() -> Waker {
    const VTABLE: RawWakerVTable = RawWakerVTable::new(
        |_| RawWaker::new(ptr::null(), &VTABLE),
        |_| (),
        |_| (),
        |_| {
            if PANICS.replace(false) {
                panic_any("the waker is dropped");
            }
        },
    );
    #[allow(unsafe_code)]
    // SAFETY: the functions ignore the data and keep nothing.
    unsafe {
        Waker::from_raw(RawWaker::new(ptr::null(), &VTABLE))
    }
}

struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// The tree is dropped all the same, which ends the waits in it.
#[test]
fn a_driving_future_whose_waker_panics_as_it_is_dropped_ends_the_waits() {
    common::reset_links();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let started = make_client(Bytes::new(), &routing, receiver, &link(), None);
    let shared = sakuya_test_support::driving::share(
        started,
        client_configuration(&tls_clock(), 1),
        |driver| Rc::new(RefCell::new(driver)),
    );
    let handle = ConnectionHandle::new(shared.connection.clone()).unwrap();
    let mut driving = shared.driver;
    {
        let waker = panicking_waker();
        let polled = Pin::new(&mut driving).poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
    }
    let woken = Arc::new(Woken(AtomicBool::new(false)));
    let mut closed = pin!(handle.closed());
    let waker = Waker::from(Arc::clone(&woken));
    let mut cx = Context::from_waker(&waker);
    assert!(closed.as_mut().poll(&mut cx).is_pending());

    PANICS.set(true);
    let dropped = catch_unwind(AssertUnwindSafe(|| drop(driving)));
    let failure = dropped.expect_err("the waker panicked");
    assert_eq!(
        failure.downcast_ref::<&str>(),
        Some(&"the waker is dropped")
    );
    assert!(!PANICS.get(), "the failing waker was released");
    assert!(woken.0.load(Ordering::Relaxed), "the wait is woken");
    assert!(matches!(
        closed.poll(&mut cx),
        Poll::Ready(CloseReason::Aborted(AbortCause::DriverDropped))
    ));
}
