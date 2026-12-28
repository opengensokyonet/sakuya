//! Regression tests for cancellable `OpenStreams` and `AcceptStreams`
//! futures over a live handshake connection.

use bytes::Bytes;
use nitori_io::calls::WriteAllHostExt as _;
use sakuya_connection::prelude::*;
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
    fixtures::{poll_now, ready},
    loopback::{Options, handshake},
};

/// A waker that counts how often it is woken.
#[derive(Default)]
pub(super) struct CountingWake(AtomicUsize);

impl CountingWake {
    pub(super) fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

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
            use sakuya_wire_v1::stream_id::Directionality::{Bidirectional, Unidirectional};
            let peer = layer.peer_limit(Bidirectional).unwrap();
            assert!(layer.can_open(Bidirectional).unwrap());
            ready(layer.wait_for_credit(Bidirectional)).unwrap();
            let uni = layer.peer_limit(Unidirectional).unwrap();
            let mut opened = Vec::new();
            loop {
                match layer.try_open_bi() {
                    Ok(stream) => opened.push(stream),
                    Err(TryOpenStreamError::AtLimit) => break,
                    Err(err) => panic!("unexpected open error: {err:?}"),
                }
            }

            assert!(!layer.can_open(Bidirectional).unwrap());
            assert_eq!(layer.peer_limit(Bidirectional).unwrap(), peer);
            assert_eq!(layer.peer_limit(Unidirectional).unwrap(), uni);
            let task = Arc::new(CountingWake::default());
            let waker = Waker::from(task.clone());
            let mut first = Box::pin(layer.wait_for_credit(Bidirectional));
            let mut second = Box::pin(layer.clone().wait_for_credit(Bidirectional));
            let mut cx = Context::from_waker(&waker);
            assert!(first.as_mut().poll(&mut cx).is_pending());
            assert!(second.as_mut().poll(&mut cx).is_pending());
            assert_eq!(Arc::strong_count(&task), 4);
            drop(first);
            assert_eq!(Arc::strong_count(&task), 3);
            drop(second);
            assert_eq!(Arc::strong_count(&task), 2);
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

#[test]
fn cancelling_an_accept_removes_only_its_own_registration() {
    let mut tested = false;
    handshake(Options::default(), |run| {
        let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        let shared = Arc::new(CountingWake::default());
        let replacement = Arc::new(CountingWake::default());
        let first = Waker::from(shared.clone());
        let second = Waker::from(replacement.clone());
        let mut cx = Context::from_waker(&first);
        let mut one = Box::pin(layer.accept_bi());
        let mut other = Box::pin(layer.accept_bi());
        assert!(one.as_mut().poll(&mut cx).is_pending());
        assert!(other.as_mut().poll(&mut cx).is_pending());
        assert_eq!(Arc::strong_count(&shared), 4);
        assert!(
            one.as_mut()
                .poll(&mut Context::from_waker(&second))
                .is_pending()
        );
        assert_eq!(Arc::strong_count(&shared), 3);
        assert_eq!(Arc::strong_count(&replacement), 3);
        drop(one);
        assert_eq!(Arc::strong_count(&replacement), 2);
        assert_eq!(Arc::strong_count(&shared), 3);
        drop(other);
        assert_eq!(Arc::strong_count(&shared), 2);
        tested = true;
        true
    });
    assert!(tested);
}

/// An accept that was woken for a stream and is dropped before it took it wakes
/// the next one that waits.
#[test]
fn a_woken_accept_that_is_dropped_wakes_the_next() {
    let mut waits = None;
    let mut opened = None;
    let mut tested = false;
    handshake(Options::default(), |run| {
        let Some((first, second)) = &mut waits else {
            if let Poll::Ready(layer) = run.server_established() {
                let wait = || {
                    let wakes = Arc::new(CountingWake::default());
                    let mut accept = Box::pin(layer.accept_bi());
                    let waker = Waker::from(Arc::clone(&wakes));
                    let polled = accept.as_mut().poll(&mut Context::from_waker(&waker));
                    assert!(polled.is_pending(), "the client opened no stream");
                    (wakes, Some(accept))
                };
                waits = Some((wait(), wait()));
            }
            return false;
        };
        if opened.is_none()
            && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established())
        {
            let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("written");
            opened = Some((writer, reader));
        }
        if first.0.count() == 0 {
            return false;
        }
        assert_eq!(second.0.count(), 0, "one stream wakes one");
        drop(first.1.take());
        assert_eq!(second.0.count(), 1, "it takes the place of the first");
        let accept = second.1.as_mut().expect("it still waits");
        let polled = accept
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(polled, Poll::Ready(Ok(_))), "the stream is there");
        tested = true;
        true
    });
    assert!(tested, "the client's stream woke the first");
}
