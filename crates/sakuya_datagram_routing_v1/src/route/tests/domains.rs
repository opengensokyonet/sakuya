//! A routing domain used on one thread
//!
//! A domain shared between threads is the one of `sakuya_sync_std`, whose
//! tests check that it is `Send`.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use super::support::{Local, TestLink, TestLinkId, arrival};
use sakuya_link::{
    ReceivedDatagram,
    byte_quota::{ByteCharge, ByteQuota},
};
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
type LocalWork = UnclaimedWork<LocalPayload, LocalLink, ByteCharge>;
type LocalHandoff = ReflowHandoff<LocalReflow, Local, ByteCharge>;
type LocalTarget = dyn ErasedDatagramDeliverer<LocalDatagram, LocalLink, LocalHandoff>;
type LocalIndex = HashMapRouteIndex<LocalTarget, Local, std::hash::RandomState>;

/// A reflow provider that keeps the work in a queue shared through `Rc`, and
/// counts the copies it admits in a byte quota.
struct LocalReflow {
    queue: Rc<RefCell<Vec<LocalWork>>>,
    quota: Arc<ByteQuota>,
    /// How often it was told that a datagram whose copy it declined was
    /// not claimed.
    refused: Rc<Cell<usize>>,
}

impl LocalReflow {
    /// A provider that admits any copy.
    fn unlimited(queue: &Rc<RefCell<Vec<LocalWork>>>) -> Self {
        Self::limited(queue, ByteQuota::new(usize::MAX))
    }

    fn limited(queue: &Rc<RefCell<Vec<LocalWork>>>, quota: Arc<ByteQuota>) -> Self {
        Self {
            queue: Rc::clone(queue),
            quota,
            refused: Rc::default(),
        }
    }
}

impl ReflowProvider<LocalPayload, LocalLink> for LocalReflow {
    type Ticket = ByteCharge;

    fn admit_copy(&self, len: usize) -> Option<ByteCharge> {
        self.quota.charge(len)
    }

    fn hand_off(&self, work: LocalWork) {
        self.queue.borrow_mut().push(work);
    }

    fn copy_refused(&self) {
        self.refused.set(self.refused.get() + 1);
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
            Arc::new(LocalReflow::unlimited(&queue)),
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

/// A local routing domain whose provider admits copies up to a quota, with
/// one existing entry under the Initial DCID `cid(20)`.
struct QuotaDomain {
    router: DatagramRouter<
        LocalPayload,
        LocalLink,
        LocalIndex,
        crate::route::recognizer::ConnectionIdLengths,
        (),
        (),
        InitialAcceptance<LocalFactory, LocalReflow>,
        (),
    >,
    /// The work the provider took over.
    queue: Rc<RefCell<Vec<LocalWork>>>,
    /// How often the provider was told a declined datagram was not claimed.
    refused: Rc<Cell<usize>>,
    existing: Arc<LocalDeliverer>,
    /// Keeps the existing entry registered.
    _registration: HashMapRouteEntryRegistration<LocalTarget, Local, std::hash::RandomState>,
    /// What the receivers of published entries received.
    accepted: Rc<RefCell<Vec<LocalAccepted>>>,
}

#[expect(
    clippy::arc_with_non_send_sync,
    reason = "a routing domain used on one thread is the point"
)]
fn quota_domain(quota: &Arc<ByteQuota>) -> QuotaDomain {
    let queue = Rc::new(RefCell::new(Vec::new()));
    let accepted = Rc::new(RefCell::new(Vec::new()));
    let index = LocalIndex::new();
    let provider = LocalReflow::limited(&queue, Arc::clone(quota));
    let refused = Rc::clone(&provider.refused);
    let router = DatagramRouter::new(index.clone(), lengths(&[8])).with_initial_acceptance(
        InitialAcceptance::new(
            LocalFactory {
                accepted: Rc::clone(&accepted),
            },
            Arc::new(provider),
        ),
    );
    let existing = LocalDeliverer::new();
    let registration = index.register(
        RouteMatcher::new(
            MatchAssociation::InitialDcid(nonempty(&cid(20))),
            PacketForms::INITIAL,
            VERSION,
        ),
        Arc::clone(&existing) as Arc<LocalTarget>,
    );
    QuotaDomain {
        router,
        queue,
        refused,
        existing,
        _registration: registration,
        accepted,
    }
}

#[test]
fn the_copy_counts_in_the_providers_quota_until_the_work_is_resumed() {
    let bytes = initial(&cid(20), &cid(9));
    // exactly the datagram's length
    let quota = ByteQuota::new(bytes.len());
    let domain = quota_domain(&quota);
    let QuotaDomain {
        router,
        queue,
        refused,
        existing,
        accepted,
        ..
    } = &domain;
    let link = link(&local_end()).into_rc();
    router.route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    assert_eq!(quota.used(), bytes.len());
    let (_, candidate) = existing.deliveries.borrow_mut().pop().unwrap();
    // the candidate holds the copy
    assert_eq!(quota.used(), bytes.len());
    drop(candidate);
    // handed off with its ticket
    let work = queue.borrow_mut().pop().unwrap();
    assert_eq!(quota.used(), bytes.len());
    router.resume(work);
    // published: the receiver has the datagram, and the ticket is gone
    assert_eq!(accepted.borrow().len(), 1);
    assert_eq!(quota.used(), 0);
    assert_eq!(refused.get(), 0);
}

#[test]
fn a_declined_copy_makes_no_work_and_is_told_when_unclaimed() {
    let bytes = initial(&cid(20), &cid(9));
    // one byte short
    let quota = ByteQuota::new(bytes.len() - 1);
    let domain = quota_domain(&quota);
    let QuotaDomain {
        router,
        queue,
        refused,
        existing,
        accepted,
        ..
    } = &domain;
    let link = link(&local_end()).into_rc();
    router.route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    // the entry still has its candidate, and no copy is held
    let (copy, candidate) = existing.deliveries.borrow_mut().pop().unwrap();
    assert_eq!(&copy.payload()[..], &bytes[..]);
    assert_eq!(quota.used(), 0);
    assert_eq!(refused.get(), 0);
    drop(candidate);
    assert_eq!(refused.get(), 1);
    assert!(queue.borrow().is_empty());
    assert!(accepted.borrow().is_empty());
    assert_eq!(quota.used(), 0);

    // a claim is not a loss
    router.route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    let (_, candidate) = existing.deliveries.borrow_mut().pop().unwrap();
    candidate.claim();
    assert_eq!(refused.get(), 1);
}

#[test]
fn another_round_keeps_the_ticket_of_the_copy_it_replaces() {
    let bytes = initial(&cid(20), &cid(9));
    // exactly full: a round that asked for a second ticket would be refused
    let quota = ByteQuota::new(bytes.len());
    let domain = quota_domain(&quota);
    let QuotaDomain {
        router,
        queue,
        refused,
        existing,
        accepted,
        ..
    } = &domain;
    let link = link(&local_end()).into_rc();
    router.route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    drop(existing.deliveries.borrow_mut().pop());
    let work = queue.borrow_mut().pop().unwrap();

    // An entry published after the work was handed off is offered the
    // datagram first, in a round of its own.
    let late = LocalDeliverer::new();
    let _late = router.index().register(
        RouteMatcher::new(
            MatchAssociation::InitialDcid(nonempty(&cid(20))),
            PacketForms::INITIAL,
            VERSION,
        ),
        Arc::clone(&late) as Arc<LocalTarget>,
    );
    let rest = router.offer_to_existing_entries(work);
    assert!(
        rest.is_none(),
        "the late entry applies, so the work is offered to it"
    );
    // its candidate holds the new copy, which has the old one's ticket
    assert_eq!(quota.used(), bytes.len());
    let (_, candidate) = late.deliveries.borrow_mut().pop().unwrap();
    drop(candidate);
    assert_eq!(refused.get(), 0);
    let work = queue.borrow_mut().pop().expect("handed off again");
    assert_eq!(quota.used(), bytes.len());
    drop(work);
    assert_eq!(quota.used(), 0);
    assert!(accepted.borrow().is_empty());
}
