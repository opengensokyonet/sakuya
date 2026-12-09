//! A routing domain used on one thread
//!
//! A domain shared between threads is the one of `sakuya_sync_std`, whose
//! tests check that it is `Send`.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use super::support::{Local, TestLink, TestLinkId, arrival};
use sakuya_link::ReceivedDatagram;
use sakuya_wire_v1::header::VERSION;

use super::support::{cid, initial, lengths, link, local_end, nonempty};
use crate::claim::candidate::DatagramClaimCandidate;
use crate::claim::deliverer::DatagramDeliverer;
use crate::claim::erased::ErasedDatagramDeliverer;
use crate::route::acceptance::{
    InitialAcceptance, InitialDatagramReceiver, InitialReceiverFactory, PreparedReceiver,
    ReflowHandoff, ReflowProvider, UnclaimedWork,
};
use crate::route::association::{MatchAssociation, PacketForms, RouteMatcher};
use crate::route::index::{HashMapRouteEntryRegistration, HashMapRouteIndex, RouteIndex};
use crate::route::interpretation::RecognizedInitial;
use crate::route::router::DatagramRouter;

type LocalPayload = Rc<[u8]>;
type LocalLink = TestLink<Rc<TestLinkId>>;
type LocalDatagram = ReceivedDatagram<LocalPayload, LocalLink>;
type LocalWork = UnclaimedWork<LocalPayload, LocalLink>;
type LocalHandoff = ReflowHandoff<LocalReflow, Local>;
type LocalTarget = dyn ErasedDatagramDeliverer<LocalDatagram, LocalLink, LocalHandoff>;
type LocalIndex = HashMapRouteIndex<LocalTarget, Local, std::hash::RandomState>;

/// A reflow provider that keeps the work in a queue shared through `Rc`.
struct LocalReflow {
    queue: Rc<RefCell<Vec<LocalWork>>>,
}

impl ReflowProvider<LocalPayload, LocalLink> for LocalReflow {
    fn hand_off(&self, work: LocalWork) {
        self.queue.borrow_mut().push(work);
    }
}

/// One delivery as a local receiver keeps it: its own copy of the datagram
/// and the candidate.
type LocalDelivery = (
    LocalDatagram,
    DatagramClaimCandidate<LocalDatagram, Local, LocalHandoff>,
);

/// A deliverer whose deliveries stay on this thread.
struct LocalDeliverer {
    deliveries: RefCell<Vec<LocalDelivery>>,
}

impl LocalDeliverer {
    #[expect(
        clippy::arc_with_non_send_sync,
        reason = "a routing domain used on one thread is the point"
    )]
    fn new() -> Arc<Self> {
        Arc::new(Self {
            deliveries: RefCell::default(),
        })
    }
}

impl DatagramDeliverer<LocalDatagram, LocalLink> for LocalDeliverer {
    type Handoff = LocalHandoff;

    fn deliver(
        &self,
        datagram: &ReceivedDatagram<&[u8], LocalLink>,
        candidate: DatagramClaimCandidate<LocalDatagram, Local, LocalHandoff>,
    ) {
        let copy = ReceivedDatagram::new(
            LocalPayload::from(*datagram.payload()),
            datagram.arrival().clone(),
        );
        self.deliveries.borrow_mut().push((copy, candidate));
    }
}

/// What a local receiver received for a newly published Initial entry.
struct LocalAccepted {
    registration: HashMapRouteEntryRegistration<LocalTarget, Local, std::hash::RandomState>,
    datagram: LocalDatagram,
    deliverer: Arc<LocalDeliverer>,
}

struct LocalReceiver {
    deliverer: Arc<LocalDeliverer>,
    accepted: Rc<RefCell<Vec<LocalAccepted>>>,
}

impl InitialDatagramReceiver<LocalPayload, LocalLink, LocalIndex> for LocalReceiver {
    fn receive_first(
        self,
        registration: HashMapRouteEntryRegistration<LocalTarget, Local, std::hash::RandomState>,
        datagram: LocalDatagram,
        _initial: RecognizedInitial<Local>,
    ) {
        self.accepted.borrow_mut().push(LocalAccepted {
            registration,
            datagram,
            deliverer: self.deliverer,
        });
    }
}

struct LocalFactory {
    accepted: Rc<RefCell<Vec<LocalAccepted>>>,
}

impl InitialReceiverFactory<LocalPayload, LocalLink, LocalIndex> for LocalFactory {
    type Receiver = LocalReceiver;

    fn admits(&self, _: &RecognizedInitial<Local>, _: &ReceivedDatagram<&[u8], LocalLink>) -> bool {
        true
    }

    fn prepare(
        &self,
        _: &RecognizedInitial<Local>,
    ) -> Option<PreparedReceiver<LocalTarget, LocalReceiver>> {
        let deliverer = LocalDeliverer::new();
        let receiver = LocalReceiver {
            deliverer: Arc::clone(&deliverer),
            accepted: Rc::clone(&self.accepted),
        };
        Some(PreparedReceiver::new(
            deliverer as Arc<LocalTarget>,
            receiver,
        ))
    }
}

#[test]
#[expect(
    clippy::arc_with_non_send_sync,
    reason = "a routing domain used on one thread is the point"
)]
fn local_routing_domain_accepts_new_initials_without_send() {
    let queue = Rc::new(RefCell::new(Vec::new()));
    let accepted = Rc::new(RefCell::new(Vec::new()));
    let index = LocalIndex::new();
    let router = DatagramRouter::new(index.clone(), lengths(&[8])).with_initial_acceptance(
        InitialAcceptance::new(
            LocalFactory {
                accepted: Rc::clone(&accepted),
            },
            Arc::new(LocalReflow {
                queue: Rc::clone(&queue),
            }),
        ),
    );
    let existing = LocalDeliverer::new();
    let _existing = index.register(
        RouteMatcher::new(
            MatchAssociation::InitialDcid(nonempty(&cid(20))),
            PacketForms::INITIAL,
            VERSION,
        ),
        Arc::clone(&existing) as Arc<LocalTarget>,
    );
    let link = link(&local_end()).into_rc();
    let route = |bytes: Vec<u8>| {
        router.route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    };

    // The existing entry judges and exits; its last exit hands the work off.
    route(initial(&cid(20), &cid(9)));
    let Some((copy, candidate)) = existing.deliveries.borrow_mut().pop() else {
        panic!("the Initial is delivered to the existing entry");
    };
    assert!(candidate.undecided(), "the group waits for the entry");
    // The judgment keeps its own local state.
    let judged = Rc::new(Cell::new(0));
    judged.set(judged.get() + 1);
    assert_eq!(&copy.payload()[..], &initial(&cid(20), &cid(9))[..]);
    assert_eq!(judged.get(), 1);
    assert!(queue.borrow().is_empty());
    drop(candidate);
    assert_eq!(queue.borrow().len(), 1);

    // Resuming outside the exit publishes a local receiver.
    let work = queue.borrow_mut().pop().unwrap();
    router.resume(work);
    let [first] = <[_; 1]>::try_from(accepted.take()).ok().unwrap();
    assert_eq!(
        first.registration.entry().matcher().association(),
        &MatchAssociation::InitialDcid(nonempty(&cid(20)))
    );
    assert_eq!(
        &first.datagram.payload()[..],
        &initial(&cid(20), &cid(9))[..]
    );

    // The next Initial reaches both entries in one round.
    route(initial(&cid(20), &cid(10)));
    assert_eq!(existing.deliveries.borrow().len(), 1);
    assert_eq!(first.deliverer.deliveries.borrow().len(), 1);
}
