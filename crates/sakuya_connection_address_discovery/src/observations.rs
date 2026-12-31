//! What the peer reported on each link, and who waits for it to change.

use alloc::vec::Vec;
use core::{net::SocketAddr, task::Waker};
use sakuya_connection::protocol::{Releases, Retired};
use sakuya_connection::shared::DeferredWakes;

use sakuya_stream_v1::waker_registration::{WakerRegistration, WakerRegistry};
use sakuya_var_int::VarInt;

/// The newest report the peer sent on each link `L`.
#[derive(Debug)]
pub(crate) struct Observations<L: 'static> {
    pub(crate) ids: Releases<L>,
    latest: Vec<Observation<L>>,
    /// How many times `latest` changed.
    changes: u64,
    /// The waits for the next change.
    waiting: std::sync::OnceLock<Waiters>,
}

#[derive(Debug)]
struct Waiters {
    batch: WakerRegistry,
    wakes: DeferredWakes,
}

/// The newest report on a link.
#[derive(Debug)]
pub(crate) struct Observation<L: 'static> {
    pub(crate) link: Retired<L>,
    sequence_number: VarInt,
    pub(crate) address: SocketAddr,
}

impl<L> Default for Observations<L> {
    fn default() -> Self {
        Self {
            ids: Releases::default(),
            latest: Vec::new(),
            changes: 0,
            waiting: Default::default(),
        }
    }
}

impl<L> Observations<L> {
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Observation<L>> {
        self.latest.iter()
    }

    pub(crate) fn changes(&self) -> u64 {
        self.changes
    }

    /// Keep the waker of a wait until the next change, or until the wait
    /// drops the registration.
    pub(crate) fn register(&self, waker: Waker, wakes: DeferredWakes) -> WakerRegistration {
        let waits = self.waiting.get_or_init(|| Waiters {
            batch: WakerRegistry::default(),
            wakes,
        });
        waits.wakes.register(&waits.batch, waker)
    }

    /// Wake every wait, to look again.
    pub(crate) fn wake_waiting(&mut self) {
        if let Some(waits) = self.waiting.take() {
            waits.wakes.broadcast(waits.batch);
        }
    }

    fn advance(&mut self) {
        // A reused generation could silently strand a watch. Exhaustion
        // terminates this driver entry instead of publishing a collision.
        self.changes = self
            .changes
            .checked_add(1)
            .expect("address observation generations exhausted");
    }
}

impl<L: PartialEq> Observations<L> {
    /// The peer reported `address` on `link`. A report no newer than the one
    /// the link has is ignored.
    pub(crate) fn observed(&mut self, link: &L, sequence_number: VarInt, address: SocketAddr)
    where
        L: Clone,
    {
        if let Some(index) = self.latest.iter().position(|known| *known.link == *link) {
            if sequence_number <= self.latest[index].sequence_number {
                return;
            }
            self.advance();
            let known = &mut self.latest[index];
            known.sequence_number = sequence_number;
            known.address = address;
        } else {
            let link = self.ids.protect(link.clone());
            self.advance();
            self.latest.push(Observation {
                link,
                sequence_number,
                address,
            });
        }
        self.wake_waiting();
    }

    /// `link` ended, and what was reported on it goes with it.
    pub(crate) fn link_ended(&mut self, link: &L) {
        if let Some(index) = self.latest.iter().position(|known| *known.link == *link) {
            self.advance();
            self.latest.swap_remove(index);
            self.wake_waiting();
        }
    }
}

/// A connection that ends takes the waits with it: each then finds the
/// reason it closed for.
impl<L> Drop for Observations<L> {
    fn drop(&mut self) {
        self.wake_waiting();
    }
}

#[cfg(test)]
mod tests {
    use alloc::{sync::Arc, task::Wake};
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn queue() -> DeferredWakes {
        use sakuya_connection::v1::application_handles::connection::ConnectionHandleState;
        ConnectionHandleState::<(), (), (), ()>::new().deferred_wakes()
    }

    #[derive(Default)]
    struct Wakes(AtomicUsize);

    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Wakes {
        fn count(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn latest(observations: &Observations<u8>) -> Vec<(u8, SocketAddr)> {
        observations
            .iter()
            .map(|known| (*known.link, known.address))
            .collect()
    }

    #[test]
    fn a_link_keeps_only_its_newest_report() {
        let mut observations = Observations::default();
        let [first, second] = [addr("192.0.2.1:1"), addr("192.0.2.1:2")];
        observations.observed(&1, VarInt::from_u32(5), first);
        observations.observed(&1, VarInt::from_u32(5), second);
        observations.observed(&1, VarInt::from_u32(4), second);
        assert_eq!(latest(&observations), [(1, first)]);
        assert_eq!(observations.changes(), 1);

        // Sequence numbers are compared within a link.
        observations.observed(&2, VarInt::from_u32(4), second);
        observations.observed(&1, VarInt::from_u32(6), second);
        assert_eq!(latest(&observations), [(1, second), (2, second)]);
        assert_eq!(observations.changes(), 3);
    }

    #[test]
    fn a_link_that_ends_takes_its_report_away() {
        let mut observations = Observations::default();
        observations.observed(&1, VarInt::from_u32(5), addr("192.0.2.1:1"));
        observations.link_ended(&2);
        assert_eq!(observations.changes(), 1);
        observations.link_ended(&1);
        assert_eq!(latest(&observations), []);
        assert_eq!(observations.changes(), 2);
    }

    #[test]
    fn a_change_wakes_the_waits_that_are_left_once() {
        let mut observations = Observations::default();
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let _kept = observations.register(waker.clone(), queue());
        drop(observations.register(waker.clone(), queue()));

        observations.observed(&1, VarInt::from_u32(0), addr("192.0.2.1:1"));
        assert_eq!(wakes.count(), 1);
        observations.link_ended(&1);
        assert_eq!(wakes.count(), 1);
    }

    #[test]
    fn dropping_the_observations_wakes_the_waits() {
        let observations = Observations::<u8>::default();
        let wakes = Arc::new(Wakes::default());
        let _registration = observations.register(Waker::from(Arc::clone(&wakes)), queue());
        drop(observations);
        assert_eq!(wakes.count(), 1);
    }

    #[test]
    fn generations_never_wrap_or_publish_a_partial_change() {
        let mut observations = Observations {
            ids: Releases::default(),
            latest: Vec::new(),
            changes: u64::MAX - 1,
            waiting: Default::default(),
        };
        let first = addr("192.0.2.1:1");
        observations.observed(&1, VarInt::from_u32(1), first);
        observations.observed(&1, VarInt::from_u32(1), first);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observations.link_ended(&1)))
                .is_err()
        );
        assert_eq!(observations.changes(), u64::MAX);
        assert_eq!(latest(&observations), [(1, first)]);
    }

    #[test]
    fn reports_borrow_existing_endpoints_and_retire_them_outside_the_loan() {
        use sakuya_link::{BindingId, LinkId};
        use std::{
            cell::{Cell, RefCell},
            rc::Rc,
        };
        #[derive(Clone)]
        struct Endpoint(Rc<RefCell<()>>, Rc<Cell<usize>>);
        impl Drop for Endpoint {
            fn drop(&mut self) {
                assert!(self.0.try_borrow_mut().is_ok());
                self.1.set(self.1.get() + 1);
            }
        }
        for end in [true, false] {
            let root = Rc::new(RefCell::new(()));
            let drops = Rc::new(Cell::new(0));
            let endpoint = Endpoint(root.clone(), drops.clone());
            let id = LinkId::new::<()>(endpoint.clone(), endpoint, &BindingId::new());
            let mut paths = crate::link_paths::LinkPaths::default();
            let mut reports = Observations::default();
            let ids = reports.ids.clone();
            let identifiers = paths.identifiers.clone();
            paths.ids = ids.clone();
            ids.with_loan(|| {
                identifiers.with_loan(|| {
                    let _borrow = root.borrow_mut();
                    let _ = paths.started(&0, &id, id.clone(), None, true);
                    for sequence in [1, 1, 0, 2] {
                        let link = paths.link_for(&id).unwrap();
                        reports.observed(link, VarInt::from_u32(sequence), addr("192.0.2.1:1"));
                        assert_eq!(Rc::strong_count(&drops), 9);
                    }
                    assert_eq!(reports.changes(), 2);
                    ids.with_loan(|| {
                        identifiers.with_loan(|| {
                            if end {
                                reports.link_ended(&id);
                                paths.ended(&0, &id);
                            }
                            drop((reports, paths));
                        })
                    });
                    assert_eq!(drops.get(), 0);
                })
            });
            assert_eq!(drops.get(), 6);
        }
    }
}
