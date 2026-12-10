//! Regression tests for cancellable `OpenStreams` futures over a live
//! handshake connection.

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use sakuya_connection::v1::application_handles::established_layer::{
    OpenStreams, TryOpenStreamError,
};

use super::{
    fixtures::poll_now,
    loopback::{Options, handshake},
};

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

#[test]
fn dropping_open_bi_future_releases_its_waker_before_limit_grows() {
    let mut tested = false;
    handshake(Options::default(), |run| {
        if !tested && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established()) {
            let mut opened = Vec::new();
            loop {
                match layer.try_open_bi() {
                    Ok(stream) => opened.push(stream),
                    Err(TryOpenStreamError::AtLimit) => break,
                    Err(err) => panic!("unexpected open error: {err:?}"),
                }
            }

            let wakes: Vec<Arc<CountingWake>> = (0..4).map(|_| Arc::default()).collect();
            let mut pending = Vec::new();
            for wake in &wakes {
                let waker = Waker::from(Arc::clone(wake));
                let mut fut = Box::pin(layer.open_bi());
                let mut cx = Context::from_waker(&waker);
                assert!(Pin::as_mut(&mut fut).poll(&mut cx).is_pending());
                drop(waker);
                assert_eq!(Arc::strong_count(wake), 2);
                pending.push(fut);
            }

            // Drop all pending open futures while the layer is live and at limit.
            drop(pending);
            for (idx, wake) in wakes.iter().enumerate() {
                assert_eq!(
                    Arc::strong_count(wake),
                    1,
                    "open_bi waker {idx} was retained after future drop"
                );
            }
            drop(opened);
            tested = true;
        }
        tested
    });
    assert!(tested, "established layer was reached");
}
