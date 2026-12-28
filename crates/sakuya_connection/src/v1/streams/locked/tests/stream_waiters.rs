//! Those who wait to open a stream are woken by a larger MAX_STREAMS once
//! the set's lock is let go: each takes the lock again to open, so a wake
//! under it would have them wait on the driver. A wait that is given up
//! leaves nothing behind and passes a wake it got on.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::AtomicUsize;
use std::task::Wake;

use super::share_lender::ShareLender;
use super::*;
use crate::v1::application_handles::{
    established_layer::TryOpenStreamError,
    layer_call::{LayerCall, LayerOperation},
};

/// The share of the tests' set.
type Share = StreamSetShare<(), TestTicket, TestPublish, Rfc9000StreamResets, Urgency, NoEvents>;

/// The entry to the layer of the tests' set.
type Lender = ShareLender<(), TestTicket, TestPublish, Rfc9000StreamResets, Urgency, NoEvents>;

/// Opening a bidirectional stream, for its ID alone: nobody holds its parts.
struct OpenBiId;

impl LayerOperation<Lender> for OpenBiId {
    type Output = StreamId;
    type WaitRegistration = StreamWaiterToken;

    fn poll(
        &mut self,
        set: &mut TestSet,
        (): &mut (),
        _: &Lender,
        wait: &mut Option<StreamWaiterToken>,
        waker: &Waker,
    ) -> Poll<StreamId> {
        set.shared
            .open_in(
                lock(&set.shared.set),
                Directionality::Bidirectional,
                &mut TestPublish,
                Some(StreamWaiter::new(wait, waker)),
                true,
            )
            .map_or(Poll::Pending, |(id, _)| Poll::Ready(id))
    }

    fn cancel_wait(set: &mut TestSet, wait: StreamWaiterToken) -> Option<Waker> {
        set.shared.cancel_wait(wait)
    }
}

/// A waker that notes, each time it is woken, whether the set's lock was
/// free.
struct LockWatch {
    share: Arc<Share>,
    free: AtomicUsize,
    held: AtomicUsize,
}

impl Wake for LockWatch {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let woken = if self.share.set.try_lock().is_ok() {
            &self.free
        } else {
            &self.held
        };
        woken.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn a_larger_max_streams_wakes_those_who_wait_to_open_with_the_sets_lock_let_go() {
    let mut set = client_set();
    for _ in 0..2 {
        lent(&mut set)
            .open_held(&mut publisher(), Directionality::Bidirectional, None)
            .expect("the peer allows two");
    }
    let watch = Arc::new(LockWatch {
        share: Arc::clone(&set.shared),
        free: AtomicUsize::new(0),
        held: AtomicUsize::new(0),
    });
    let waker = Waker::from(Arc::clone(&watch));
    assert!(matches!(
        lent(&mut set).open_held(
            &mut publisher(),
            Directionality::Bidirectional,
            Some(StreamWaiter::new(&mut None, &waker))
        ),
        Err(TryOpenStreamError::AtLimit)
    ));
    lent(&mut set)
        .on_max_streams(
            &mut publisher(),
            MaxStreamsFrame::new(
                Directionality::Bidirectional,
                VarIntField::shortest(count(3)),
            ),
        )
        .expect("no rule to break");
    assert_eq!(
        watch.free.load(Ordering::Relaxed),
        1,
        "woken once, unlocked"
    );
    assert_eq!(
        watch.held.load(Ordering::Relaxed),
        0,
        "not woken under the lock"
    );
}

#[derive(Default)]
struct CountingWake(AtomicUsize);

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl CountingWake {
    fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

fn open_bi_future(set: &TestSet) -> LayerCall<Lender, OpenBiId> {
    LayerCall::new(ShareLender(Arc::clone(&set.shared)), OpenBiId)
}

#[test]
fn on_max_streams_wakes_only_up_to_granted_credit_in_fifo_order() {
    let mut set = client_set();
    for _ in 0..2 {
        lent(&mut set)
            .open_held(&mut publisher(), Directionality::Bidirectional, None)
            .expect("the peer allows two");
    }

    let wakes: Vec<Arc<CountingWake>> = (0..5).map(|_| Arc::default()).collect();
    let mut tokens = [None; 5];
    for (idx, wake) in wakes.iter().enumerate() {
        let waker = Waker::from(Arc::clone(wake));
        assert!(matches!(
            lent(&mut set).open_held(
                &mut publisher(),
                Directionality::Bidirectional,
                Some(StreamWaiter::new(&mut tokens[idx], &waker)),
            ),
            Err(TryOpenStreamError::AtLimit)
        ));
    }
    assert_eq!(
        lock(&set.shared.set).open_waiters.bidirectional.len(),
        5,
        "all five waiters queued"
    );

    // +1 credit wakes only the oldest waiter (#0).
    lent(&mut set)
        .on_max_streams(
            &mut publisher(),
            MaxStreamsFrame::new(
                Directionality::Bidirectional,
                VarIntField::shortest(count(3)),
            ),
        )
        .expect("no rule to break");
    assert_eq!(wakes[0].count(), 1);
    for wake in &wakes[1..] {
        assert_eq!(wake.count(), 0);
    }
    assert_eq!(lock(&set.shared.set).open_waiters.bidirectional.len(), 4);

    // +2 credit wakes the next two (#1, #2).
    lent(&mut set)
        .on_max_streams(
            &mut publisher(),
            MaxStreamsFrame::new(
                Directionality::Bidirectional,
                VarIntField::shortest(count(5)),
            ),
        )
        .expect("no rule to break");
    assert_eq!(wakes[1].count(), 1);
    assert_eq!(wakes[2].count(), 1);
    assert_eq!(wakes[3].count(), 0);
    assert_eq!(wakes[4].count(), 0);
    assert_eq!(lock(&set.shared.set).open_waiters.bidirectional.len(), 2);

    // +10 credit drains the remaining two (#3, #4).
    lent(&mut set)
        .on_max_streams(
            &mut publisher(),
            MaxStreamsFrame::new(
                Directionality::Bidirectional,
                VarIntField::shortest(count(15)),
            ),
        )
        .expect("no rule to break");
    assert_eq!(wakes[3].count(), 1);
    assert_eq!(wakes[4].count(), 1);
    assert_eq!(lock(&set.shared.set).open_waiters.bidirectional.len(), 0);
}

#[test]
fn dropping_cancelled_open_waiter_removes_waker_immediately() {
    let mut set = client_set();
    for _ in 0..2 {
        lent(&mut set)
            .open_held(&mut publisher(), Directionality::Bidirectional, None)
            .expect("the peer allows two");
    }

    let mut wakes = Vec::new();
    let mut futures = Vec::new();
    for _ in 0..10 {
        let wake = Arc::new(CountingWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        let mut fut = open_bi_future(&set);
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut fut).poll(&mut cx).is_pending());
        drop(waker);
        assert_eq!(Arc::strong_count(&wake), 2, "queue holds one waker clone");
        wakes.push(wake);
        futures.push(fut);
    }
    assert_eq!(lock(&set.shared.set).open_waiters.bidirectional.len(), 10);

    // Drop every future without raising MAX_STREAMS or ending the layer.
    drop(futures);
    assert_eq!(lock(&set.shared.set).open_waiters.bidirectional.len(), 0);
    for (idx, wake) in wakes.iter().enumerate() {
        assert_eq!(
            Arc::strong_count(wake),
            1,
            "waker {idx} was released immediately on drop"
        );
    }
}

#[test]
fn dropping_woken_waiter_before_repolling_passes_wake_to_next_waiter() {
    relay(false);
}

#[test]
fn cancelling_during_unwind_isolates_the_next_opener() {
    relay(true);
}

fn relay(unwind: bool) {
    struct Fails(Arc<CountingWake>);
    impl Wake for Fails {
        fn wake(self: Arc<Self>) {
            self.0.wake_by_ref();
            panic!("next opener");
        }
    }
    let mut set = client_set();
    for _ in 0..2 {
        lent(&mut set)
            .open_held(&mut publisher(), Directionality::Bidirectional, None)
            .expect("the peer allows two");
    }

    let w1 = Arc::new(CountingWake::default());
    let w2 = Arc::new(CountingWake::default());
    let waker1 = Waker::from(Arc::clone(&w1));
    let waker2 = if unwind {
        Waker::from(Arc::new(Fails(w2.clone())))
    } else {
        Waker::from(Arc::clone(&w2))
    };

    let mut fut1 = open_bi_future(&set);
    let mut fut2 = open_bi_future(&set);
    assert!(
        Pin::new(&mut fut1)
            .poll(&mut Context::from_waker(&waker1))
            .is_pending()
    );
    assert!(
        Pin::new(&mut fut2)
            .poll(&mut Context::from_waker(&waker2))
            .is_pending()
    );

    lent(&mut set)
        .on_max_streams(
            &mut publisher(),
            MaxStreamsFrame::new(
                Directionality::Bidirectional,
                VarIntField::shortest(count(3)),
            ),
        )
        .expect("no rule to break");
    assert_eq!(w1.count(), 1);
    assert_eq!(w2.count(), 0);

    // Cancel fut1 before it polls and consumes the 1 new stream credit.
    if unwind {
        let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _first = fut1;
            panic!("outer");
        }))
        .unwrap_err();
        assert_eq!(failure.downcast_ref::<&str>(), Some(&"outer"));
    } else {
        drop(fut1);
    }
    assert_eq!(
        w2.count(),
        1,
        "dropping woken fut1 wakes the next queued waiter"
    );
    assert!(matches!(
        Pin::new(&mut fut2).poll(&mut Context::from_waker(&waker2)),
        Poll::Ready(Ok(_))
    ));
    assert_eq!(lock(&set.shared.set).open_waiters.bidirectional.len(), 0);
}

#[test]
fn repolling_same_waiter_replaces_waker_without_duplicating() {
    let mut set = client_set();
    for _ in 0..2 {
        lent(&mut set)
            .open_held(&mut publisher(), Directionality::Bidirectional, None)
            .expect("the peer allows two");
    }

    let first = Arc::new(CountingWake::default());
    let second = Arc::new(CountingWake::default());
    let first_waker = Waker::from(Arc::clone(&first));
    let second_waker = Waker::from(Arc::clone(&second));

    let mut fut = open_bi_future(&set);
    assert!(
        Pin::new(&mut fut)
            .poll(&mut Context::from_waker(&first_waker))
            .is_pending()
    );
    drop(first_waker);
    assert_eq!(Arc::strong_count(&first), 2);
    assert!(
        Pin::new(&mut fut)
            .poll(&mut Context::from_waker(&second_waker))
            .is_pending()
    );
    drop(second_waker);
    assert_eq!(lock(&set.shared.set).open_waiters.bidirectional.len(), 1);
    assert_eq!(
        Arc::strong_count(&first),
        1,
        "replaced waker is dropped immediately"
    );
    assert_eq!(Arc::strong_count(&second), 2);

    lent(&mut set)
        .on_max_streams(
            &mut publisher(),
            MaxStreamsFrame::new(
                Directionality::Bidirectional,
                VarIntField::shortest(count(3)),
            ),
        )
        .expect("no rule to break");
    assert_eq!(first.count(), 0);
    assert_eq!(second.count(), 1);
}
