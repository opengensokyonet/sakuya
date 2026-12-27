//! Unwinding is not wanting

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sakuya_link::{ArrivalFacts, ReceivedDatagram, byte_quota::ByteQuota};

use super::support::{
    BLOCK, Candidate, Probe, Reflowed, Target, TestLink, UnclaimedSink, arrived, link_with_uses,
    route_info,
};
use crate::claim::candidate::DatagramClaimCandidate;
use crate::claim::deliverer::DatagramDeliverer;
use crate::claim::finish::ReleaseUnclaimed;
use crate::claim::group::{dispatch_claim, prepare_claim};
use crate::claim::queue::{
    DatagramDeliveryPoster, DatagramDeliveryQueue, PostRefusedError, RefCellDatagramDeliveryPoster,
    RefCellDatagramDeliveryQueue,
};
use crate::claim::shared::{ClaimCore, DatagramFinishPolicy, ReflowCopy};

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

#[test]
fn a_panicking_handoff_returns_the_taken_block_and_its_remaining_charges() {
    let mut queue = RefCellDatagramDeliveryQueue::<(), TestLink, fn(())>::new(2 * BLOCK).unwrap();
    let poster = queue.poster();
    let quota = ByteQuota::new(BLOCK);
    let other = quota.charge(1).unwrap();
    queue.lock().charge_to(Arc::clone(&quota)).unwrap();
    let post = |core| {
        poster
            .post(
                &arrived(b"data"),
                DatagramClaimCandidate::new(core, route_info()),
            )
            .unwrap();
    };
    post(None);
    let handoff: fn(()) = |()| panic!("handoff failed");
    let core = ClaimCore::new(ReflowCopy::Made(()), handoff);
    core.commit();
    post(Some(core));
    let mut batch = queue.lock().take_all();
    drop(batch.discard_front());
    assert!(quota.used() > other.bytes());
    assert!(queue.lock().taken_bytes() > 0);

    let panic = catch_unwind(AssertUnwindSafe(|| drop(batch))).unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"handoff failed"));
    assert_eq!(quota.used(), other.bytes());
    assert_eq!(queue.lock().taken_bytes(), 0);
    post(None);
    drop(queue.lock().discard_front());
    assert_eq!(quota.used(), other.bytes());
    let replacement = ByteQuota::new(BLOCK);
    queue.lock().charge_to(Arc::clone(&replacement)).unwrap();
    assert_eq!(quota.used(), other.bytes());
    post(None);
    assert!(replacement.used() > 0);
    drop(queue.lock().take_all());
    assert_eq!(replacement.used(), 0);
}

#[derive(Default)]
struct LinkEvents {
    clones: Cell<usize>,
    drops: Cell<usize>,
    panic_on_clone: Cell<bool>,
    reserved_at_clone: Cell<usize>,
}

struct ReenterOnDrop {
    poster: RefCellDatagramDeliveryPoster<(), TestLink<Self>, ReleaseUnclaimed>,
    quota: Arc<ByteQuota>,
    events: Rc<LinkEvents>,
}

impl Clone for ReenterOnDrop {
    fn clone(&self) -> Self {
        self.events.clones.set(self.events.clones.get() + 1);
        self.events.reserved_at_clone.set(self.quota.used());
        assert!(!self.events.panic_on_clone.get(), "link clone failed");
        Self {
            poster: self.poster.clone(),
            quota: Arc::clone(&self.quota),
            events: Rc::clone(&self.events),
        }
    }
}

impl Drop for ReenterOnDrop {
    fn drop(&mut self) {
        // Reborrowing would panic if a rejected post dropped a temporary
        // link while still holding the queue's RefMut.
        let _ = self.poster.is_closed();
        self.events.drops.set(self.events.drops.get() + 1);
    }
}

#[test]
fn quota_refusal_skips_link_cloning_and_a_panicking_clone_returns_the_reservation() {
    let mut queue =
        RefCellDatagramDeliveryQueue::<(), TestLink<ReenterOnDrop>, ReleaseUnclaimed>::new(
            2 * BLOCK,
        )
        .unwrap();
    let poster = queue.poster();
    let quota = ByteQuota::new(BLOCK);
    queue.lock().charge_to(Arc::clone(&quota)).unwrap();
    let events = Rc::new(LinkEvents::default());
    let link = link_with_uses(ReenterOnDrop {
        poster: poster.clone(),
        quota: Arc::clone(&quota),
        events: Rc::clone(&events),
    });
    let datagram =
        ReceivedDatagram::new(&b"data"[..], ArrivalFacts::new(link, Duration::ZERO, None));
    let post = || poster.post(&datagram, DatagramClaimCandidate::new(None, route_info()));
    let other = quota.charge(1).unwrap();
    let rest = quota.charge(BLOCK - 1).unwrap();
    assert_eq!(post(), Err(PostRefusedError::QuotaFull));
    assert_eq!((events.clones.get(), events.drops.get()), (0, 0));
    assert_eq!((quota.used(), quota.refused()), (BLOCK, 1));
    drop(rest);

    events.panic_on_clone.set(true);
    let panic = catch_unwind(AssertUnwindSafe(post)).unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"link clone failed"));
    assert!(events.reserved_at_clone.get() > other.bytes());
    assert_eq!((quota.used(), quota.refused()), (other.bytes(), 1));
    assert_eq!(queue.lock().held_bytes(), 0);

    events.panic_on_clone.set(false);
    post().unwrap();
    assert_eq!(quota.used(), events.reserved_at_clone.get());
    let discarded = queue.lock().discard_front().unwrap();
    drop(discarded);
    assert_eq!((events.clones.get(), events.drops.get()), (2, 1));
    assert_eq!(quota.used(), other.bytes());
}
