//! Unwinding is not wanting

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use sakuya_link::ReceivedDatagram;

use super::support::{
    Candidate, Probe, Reflowed, Target, TestLink, UnclaimedSink, arrived, route_info,
};
use crate::claim::deliverer::DatagramDeliverer;
use crate::claim::group::{dispatch_claim, prepare_claim};
use crate::claim::shared::DatagramFinishPolicy;

/// A deliverer that panics as it is given a datagram.
struct Panicking;

impl DatagramDeliverer<Reflowed, TestLink> for Panicking {
    type Handoff = UnclaimedSink;

    fn deliver(&self, _: &ReceivedDatagram<&[u8], TestLink>, _: Candidate) {
        panic!("simulated delivery panic");
    }
}

#[test]
fn a_panicking_deliverer_drops_the_candidates_not_yet_delivered() {
    let before = Probe::new();
    let after = Probe::new();
    let sink = UnclaimedSink::default();
    let datagram = arrived(b"panic");
    let entries: Vec<(Arc<Target>, _)> = vec![
        (Arc::clone(&before) as _, route_info()),
        (Arc::new(Panicking) as _, route_info()),
        (Arc::clone(&after) as _, route_info()),
    ];
    let prepared = prepare_claim(
        sink.clone(),
        datagram.payload().len(),
        || sink.reflow(&datagram),
        entries,
    );
    let unwound = catch_unwind(AssertUnwindSafe(|| prepared.dispatch(&datagram)));
    assert!(unwound.is_err());
    assert_eq!((before.delivered(), after.delivered()), (1, 0));
    // The candidate delivered before the panic is still undecided.
    assert_eq!(sink.handed(), 0);
    drop(before.candidate());
    assert_eq!(sink.handed(), 1);
}

#[test]
fn a_panicking_deliverer_ends_the_deliveries_under_last_takes() {
    let before = Probe::new();
    let after = Probe::new();
    let sink = UnclaimedSink::default();
    let datagram = arrived(b"panic");
    let entries: Vec<(Arc<Target>, _)> = vec![
        (Arc::clone(&before) as _, route_info()),
        (Arc::new(Panicking) as _, route_info()),
        (Arc::clone(&after) as _, route_info()),
    ];
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        dispatch_claim(
            &datagram,
            DatagramFinishPolicy::LastTakes,
            || sink.reflow(&datagram),
            entries,
        );
    }));
    assert!(unwound.is_err());
    assert_eq!((before.delivered(), after.delivered()), (1, 0));
    // Nothing keeps the deliverer that was not reached.
    assert_eq!(Arc::strong_count(&after), 1);
    drop(before.candidate());
    assert_eq!((sink.made(), sink.handed()), (0, 0));
}

#[test]
fn a_candidate_dropped_while_its_receiver_unwinds_is_not_wanted() {
    let probes = [Probe::new(), Probe::new()];
    let sink = UnclaimedSink::default();
    super::support::route(
        b"unwind",
        sink.policy(),
        &sink,
        &probes.iter().collect::<Vec<_>>(),
    );
    let [first, second] = probes.map(|probe| probe.candidate());
    let held = Mutex::new(Some(first));
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _candidate = held.lock().unwrap().take();
        panic!("simulated receiver panic");
    }));
    assert!(unwound.is_err());
    assert_eq!(sink.handed(), 0);
    drop(second);
    assert_eq!(sink.handed(), 1);
}

#[test]
fn a_claimed_candidate_dropped_while_unwinding_stays_claimed() {
    let probes = [Probe::new(), Probe::new()];
    let sink = UnclaimedSink::default();
    super::support::route(
        b"claimed",
        sink.policy(),
        &sink,
        &probes.iter().collect::<Vec<_>>(),
    );
    let [first, second] = probes.map(|probe| probe.candidate());
    let unwound = catch_unwind(AssertUnwindSafe(move || {
        first.claim();
        panic!("simulated panic after claiming");
    }));
    assert!(unwound.is_err());
    drop(second);
    assert_eq!(sink.handed(), 0);
}
