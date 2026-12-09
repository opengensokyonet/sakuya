//! Cancelling or closing is not wanting

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use super::support::{Probe, UnclaimedSink, route};

#[test]
fn a_candidate_dropped_with_a_cancelled_future_is_not_wanted() {
    let probes = [Probe::new(), Probe::new()];
    let sink = UnclaimedSink::default();
    route(
        b"cancelled",
        sink.policy(),
        &sink,
        &probes.iter().collect::<Vec<_>>(),
    );
    let [first, second] = probes.map(|probe| probe.candidate());
    // A receiver that waits for something before it judges, and is dropped
    // while it waits.
    let waiting = async move {
        std::future::pending::<()>().await;
        first.claim();
    };
    {
        let mut waiting = pin!(waiting);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(waiting.as_mut().poll(&mut cx), Poll::Pending));
    }
    assert_eq!(sink.handed(), 0);
    drop(second);
    assert_eq!(sink.handed(), 1);
}

#[test]
fn a_candidate_kept_undecided_keeps_the_reflow_copy() {
    let probes = [Probe::new(), Probe::new()];
    let sink = UnclaimedSink::default();
    route(
        b"kept",
        sink.policy(),
        &sink,
        &probes.iter().collect::<Vec<_>>(),
    );
    let [first, second] = probes.map(|probe| probe.candidate());
    drop(first);
    assert_eq!((sink.handed(), sink.dropped()), (0, 0));
    drop(second);
    assert_eq!(sink.handed(), 1);
}
