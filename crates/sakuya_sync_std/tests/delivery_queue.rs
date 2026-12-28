//! Multi-thread stress tests for `MutexDatagramDeliveryQueue` and
//! `ByteQuota`, and what the queue does with a datagram it does not take.

mod support;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, mpsc};
use std::time::{Duration, Instant};

use sakuya_datagram_routing_v1::claim::candidate::DatagramClaimCandidate;
use sakuya_datagram_routing_v1::claim::deliverer::DatagramDeliverer;
use sakuya_datagram_routing_v1::claim::erased::SendDatagramDeliverer;
use sakuya_datagram_routing_v1::claim::finish::{ReleaseUnclaimed, UnclaimedHandoff};
use sakuya_datagram_routing_v1::claim::queue::{
    DatagramDeliveryPoster, DatagramDeliveryQueue, PostRefusedError,
};
use sakuya_datagram_routing_v1::route::acceptance::{
    InitialAcceptance, InitialDatagramReceiver, InitialReceiverFactory, PreparedReceiver,
    ReflowHandoff, ReflowProvider, UnclaimedWork,
};
use sakuya_datagram_routing_v1::route::association::{MatchAssociation, PacketForms, RouteMatcher};
use sakuya_datagram_routing_v1::route::index::RouteIndex;
use sakuya_datagram_routing_v1::route::interpretation::RecognizedInitial;
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdLengths;
use sakuya_datagram_routing_v1::route::router::DatagramRouter;
use sakuya_link::byte_quota::ByteQuota;
use sakuya_link::{MIN_DATAGRAM_SIZE, ReceivedDatagram};
use sakuya_sync_std::queue::{MutexDatagramDeliveryPoster, MutexDatagramDeliveryQueue};
use sakuya_sync_std::route::DashMapRouteIndex;
use sakuya_wire_v1::connection_id::{ConnectionIdLength, NonEmptyCid};
use sakuya_wire_v1::header::VERSION;

use support::{Datagram, Local, TestLink, datagram, link, zero_rtt};

const BLOCK: usize = 16 * 1024;
/// Room for one block and the fixed memory of a few of its records.
const AREA: usize = BLOCK + 1024;
type Queue = MutexDatagramDeliveryQueue<Datagram, TestLink, ReleaseUnclaimed>;
type Poster = MutexDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>;
type Target = dyn SendDatagramDeliverer<Datagram, TestLink, ReleaseUnclaimed>;
type Router =
    DatagramRouter<Vec<u8>, TestLink, DashMapRouteIndex<Target, Local>, ConnectionIdLengths, ()>;
type Registration = sakuya_sync_std::route::DashMapRouteEntryRegistration<Target, Local>;

#[derive(Default)]
struct Posts {
    accepted: AtomicUsize,
    quota_refused: AtomicUsize,
}

struct QueueDeliverer<H: UnclaimedHandoff<Datagram> = ReleaseUnclaimed> {
    poster: MutexDatagramDeliveryPoster<Datagram, TestLink, H>,
    posts: Arc<Posts>,
}

impl<H: UnclaimedHandoff<Datagram>> DatagramDeliverer<Datagram, TestLink> for QueueDeliverer<H> {
    type Handoff = H;

    fn deliver(
        &self,
        datagram: &ReceivedDatagram<&[u8], TestLink>,
        candidate: DatagramClaimCandidate<Datagram, Local, H>,
    ) {
        let counter = match self.poster.post(datagram, candidate) {
            Ok(()) => &self.posts.accepted,
            Err(PostRefusedError::QuotaFull) => &self.posts.quota_refused,
            Err(PostRefusedError::AreaFull | PostRefusedError::Closed) => return,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

fn router_for(dcid: [u8; 8], poster: Poster, posts: Arc<Posts>) -> (Router, Registration) {
    let index = DashMapRouteIndex::<Target, Local>::new();
    let key = NonEmptyCid::try_from(&dcid[..]).unwrap();
    let registration = index.register(
        RouteMatcher::new(MatchAssociation::LocalCid(key), PacketForms::ALL, VERSION),
        Arc::new(QueueDeliverer { poster, posts }) as Arc<Target>,
    );
    let router = DatagramRouter::new(
        index,
        ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    );
    (router, registration)
}

#[test]
fn full_receive_area_never_steals_shared_quota_from_another_queue_across_threads() {
    let quota = ByteQuota::new(2 * AREA);
    let mut full_queue = Queue::new(AREA).unwrap();
    full_queue.lock().charge_to(Arc::clone(&quota)).unwrap();
    let mut healthy_queue = Queue::new(AREA).unwrap();
    healthy_queue.lock().charge_to(Arc::clone(&quota)).unwrap();

    let full_posts = Arc::new(Posts::default());
    let healthy_posts = Arc::new(Posts::default());
    let (full_router, _full_reg) =
        router_for([0x11; 8], full_queue.poster(), Arc::clone(&full_posts));
    let (healthy_router, _healthy_reg) = router_for(
        [0x22; 8],
        healthy_queue.poster(),
        Arc::clone(&healthy_posts),
    );

    let full_fill = zero_rtt([0x11; 8], [0x01; 8], 20);
    let healthy_packet = zero_rtt([0x22; 8], [0x02; 8], 20);
    let arrival = link(1);

    // Fill `full_queue` so every subsequent packet fails `AreaFull`: it has
    // no room for a second 16 KiB block, nor for the fixed memory of
    // another record.
    for _ in 0..400 {
        full_router.route(datagram(&full_fill, &arrival));
    }
    let held = full_queue.lock().held_bytes();
    assert!((BLOCK..=AREA).contains(&held), "{held}");
    assert!(full_queue.lock().dropped() > 0);
    // The area owns a full block, while the shared quota covers only
    // each payload and its record costs.
    let full_charge = held - BLOCK + full_queue.lock().len() * full_fill.len();
    assert_eq!(quota.used(), full_charge);
    assert_eq!(quota.refused(), 0);

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut workers = support::Workers::default();
    let spam_arrival = arrival.clone();
    workers.spawn(move |stop_spammer| {
        while !stop_spammer.load(Ordering::Relaxed) && Instant::now() < deadline {
            full_router.route(datagram(&full_fill, &spam_arrival));
        }
    });

    let initial = full_queue.lock().dropped();
    let mut healthy = 0;
    while Instant::now() < deadline && (healthy < 2000 || full_queue.lock().dropped() == initial) {
        healthy_router.route(datagram(&healthy_packet, &arrival));
        let mut taken = healthy_queue.lock().take_all();
        if taken.len() != 1 {
            break;
        }
        healthy += 1;
        drop(taken.discard_front());
        drop(taken);
    }

    let final_drops = full_queue.lock().dropped();
    workers.finish();
    assert_eq!(quota.used(), full_charge);
    assert!(
        final_drops > initial && healthy >= 2000,
        "full area drops {initial} -> {final_drops}, healthy deliveries {healthy}, used {}",
        quota.used()
    );

    assert_eq!(healthy_posts.accepted.load(Ordering::Relaxed), healthy);
    assert_eq!(full_posts.quota_refused.load(Ordering::Relaxed), 0);
    assert_eq!(healthy_posts.quota_refused.load(Ordering::Relaxed), 0);
    assert_eq!(quota.refused(), 0);

    // Drain both queues and confirm everything returns cleanly to zero.
    {
        let mut area = full_queue.lock();
        while area.front().is_some() {
            drop(area.discard_front());
        }
        assert_eq!((area.held_bytes(), area.taken_bytes()), (0, 0));
    }
    {
        let area = healthy_queue.lock();
        assert_eq!((area.held_bytes(), area.taken_bytes()), (0, 0));
    }
    assert_eq!(quota.used(), 0);
}

#[test]
fn concurrent_post_take_put_back_stop_charging_and_drop_conserve_quota() {
    let deadline = Instant::now() + Duration::from_secs(10);
    for round in 0..8 {
        let quota = ByteQuota::new(4 * BLOCK);
        let mut queue = Queue::new(8 * BLOCK).unwrap();
        queue.lock().charge_to(Arc::clone(&quota)).unwrap();

        let posts = Arc::new(Posts::default());
        let (router, _reg) = router_for([0x33; 8], queue.poster(), Arc::clone(&posts));
        let router = Arc::new(router);
        let packet = zero_rtt([0x33; 8], [0x03; 8], 40);
        let mut workers = support::Workers::default();

        let progress = Arc::new([const { AtomicUsize::new(0) }; 4]);
        for thread in 0..4 {
            let router = Arc::clone(&router);
            let packet = packet.clone();
            let progress = Arc::clone(&progress);
            let arrival = link(thread);
            workers.spawn(move |stop| {
                while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
                    router.route(datagram(&packet, &arrival));
                    progress[thread as usize].fetch_add(1, Ordering::Relaxed);
                }
            });
        }

        let sample = || {
            progress
                .each_ref()
                .map(|posts| posts.load(Ordering::Relaxed))
        };
        let before = sample();
        let initial = posts.accepted.load(Ordering::Relaxed);
        // Start with room even if posters filled the queue before the
        // first sample. The first take below must leave a record to put back.
        let prior = queue.lock().take_all();
        drop(prior);
        while Instant::now() < deadline
            && (queue.lock().len() < 2 || posts.accepted.load(Ordering::Relaxed) == initial)
        {
            std::thread::yield_now();
        }
        let mut nonempty = 0;
        let mut put_backs = 0;
        let mut step = 0_usize;
        let advanced =
            |after: [usize; 4]| after.iter().zip(before).all(|(&end, start)| end > start);
        while Instant::now() < deadline
            && (step < 400
                || nonempty == 0
                || !advanced(sample())
                || posts.accepted.load(Ordering::Relaxed) == initial)
        {
            let mut taken = queue.lock().take_all();
            nonempty += usize::from(!taken.is_empty());
            if step.is_multiple_of(5) {
                let _ = taken.box_front();
            } else {
                drop(taken.discard_front());
            }
            if step.is_multiple_of(3) && !taken.is_empty() {
                queue.lock().put_back(taken);
                put_backs += 1;
            } else {
                drop(taken);
            }
            if round % 2 == 1 && step == 200 {
                let accepted = posts.accepted.load(Ordering::Relaxed);
                assert!(
                    accepted > initial && put_backs > 0,
                    "round {round} before stop_charging: accepted {initial} -> {accepted}, nonempty {nonempty}, put back {put_backs}, posts {:?}",
                    sample()
                );
                queue.lock().stop_charging();
                assert_eq!(quota.used(), 0);
            }
            step += 1;
            std::thread::yield_now();
        }
        let after = sample();
        let accepted = posts.accepted.load(Ordering::Relaxed);

        if round % 2 == 0 {
            // Leave some records taken out across the final queue drop on half
            // of the rounds, and stop charging after draining on the others.
            let taken = queue.lock().take_all();
            workers.finish();
            drop(queue);
            drop(taken);
        } else {
            workers.finish();
            {
                let mut area = queue.lock();
                while area.front().is_some() {
                    drop(area.discard_front());
                }
                assert_eq!((area.held_bytes(), area.taken_bytes()), (0, 0));
            }
            drop(queue);
        }

        assert!(
            step >= 400 && advanced(after) && nonempty > 0 && put_backs > 0 && accepted > initial,
            "round {round}: posts {before:?} -> {after:?}, steps {step}, nonempty {nonempty}, put back {put_backs}, accepted {initial} -> {accepted}, refused {}, used {}",
            posts.quota_refused.load(Ordering::Relaxed),
            quota.used()
        );
        assert_eq!(quota.used(), 0);
    }
}

#[test]
fn workers_join_every_thread_and_preserve_the_first_failure() {
    for reader_fails in [true, false] {
        let finished = Arc::new(AtomicUsize::new(0));
        let result = std::panic::catch_unwind(|| {
            let mut workers = support::Workers::default();
            for id in 0..3 {
                let finished = Arc::clone(&finished);
                workers.spawn(move |stop| {
                    let start = Instant::now();
                    while !stop.load(Ordering::Relaxed) && start.elapsed() < Duration::from_secs(5)
                    {
                        std::thread::yield_now();
                    }
                    assert!(stop.load(Ordering::Relaxed));
                    finished.fetch_add(1, Ordering::Relaxed);
                    if id < 2 {
                        std::panic::panic_any(id);
                    }
                });
            }
            if reader_fails {
                std::panic::panic_any(9_i32);
            }
            workers.finish();
        });
        assert_eq!(finished.load(Ordering::Relaxed), 3);
        assert_eq!(
            *result.unwrap_err().downcast::<i32>().unwrap(),
            if reader_fails { 9 } else { 0 }
        );
    }
}

/// Counts the Initials handed to it.
#[derive(Default)]
struct CountHandOffs(AtomicUsize);

impl ReflowProvider<Vec<u8>, TestLink> for CountHandOffs {
    type Ticket = ();

    fn admit_copy(&self, _len: usize) -> Option<()> {
        Some(())
    }

    fn hand_off(&self, _work: UnclaimedWork<Vec<u8>, TestLink>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

type CountedHandoff = ReflowHandoff<CountHandOffs, Local>;
type CountedTarget = dyn SendDatagramDeliverer<Datagram, TestLink, CountedHandoff>;
type CountedIndex = DashMapRouteIndex<CountedTarget, Local>;

/// Lets every Initial be handed off, and makes no receiver.
struct NoReceivers;

impl<I: RouteIndex<Local, Target = CountedTarget>> InitialReceiverFactory<Vec<u8>, TestLink, I>
    for NoReceivers
{
    type Receiver = Self;

    fn admits(
        &self,
        _initial: &RecognizedInitial<Local>,
        _datagram: &ReceivedDatagram<&[u8], TestLink>,
    ) -> bool {
        true
    }

    fn prepare(
        &self,
        _initial: &RecognizedInitial<Local>,
    ) -> Option<PreparedReceiver<CountedTarget, Self>> {
        None
    }
}

impl<I: RouteIndex<Local, Target = CountedTarget>> InitialDatagramReceiver<Vec<u8>, TestLink, I>
    for NoReceivers
{
    type Output = !;

    fn receive_first(
        self,
        _registration: I::Registration,
        _datagram: Datagram,
        _initial: RecognizedInitial<Local>,
    ) -> ! {
        unreachable!("no receiver is prepared")
    }
}

/// A version 1 Initial of the size a server requires.
fn initial(dcid: [u8; 8]) -> Vec<u8> {
    // long header, fixed bit, Initial, a two-byte packet number
    let mut packet = vec![0x80 | 0x40 | 0x01];
    packet.extend(VERSION.to_be_bytes());
    packet.push(8);
    packet.extend(dcid);
    packet.push(0);
    // no token
    packet.push(0);
    let length = u16::try_from(MIN_DATAGRAM_SIZE - packet.len() - 2).unwrap();
    // a two-byte variable-length integer
    packet.extend((0x4000 | length).to_be_bytes());
    packet.resize(MIN_DATAGRAM_SIZE, 0xa5);
    packet
}

#[test]
fn a_datagram_without_room_is_lost_and_one_after_the_receiver_closed_is_handed_off() {
    let mut queue =
        MutexDatagramDeliveryQueue::<Datagram, TestLink, CountedHandoff>::new(AREA).unwrap();
    let counts = Arc::new(Posts::default());
    let dcid = [0x44; 8];
    let index = CountedIndex::new();
    let _registration = index.register(
        RouteMatcher::new(
            MatchAssociation::InitialDcid(NonEmptyCid::try_from(&dcid[..]).unwrap()),
            PacketForms::ALL,
            VERSION,
        ),
        Arc::new(QueueDeliverer {
            poster: queue.poster(),
            posts: Arc::clone(&counts),
        }) as Arc<CountedTarget>,
    );
    let handed_off = Arc::new(CountHandOffs::default());
    let router = DatagramRouter::new(
        index,
        ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    )
    .with_initial_acceptance(InitialAcceptance::new(NoReceivers, Arc::clone(&handed_off)));
    let handed_off = || handed_off.0.load(Ordering::Relaxed);
    let packet = initial(dcid);
    let arrival = link(1);
    let route = || {
        router.route(datagram(&packet, &arrival));
    };

    // No room in the receive area.
    for _ in 0..=AREA / MIN_DATAGRAM_SIZE {
        route();
    }
    {
        let mut area = queue.lock();
        assert!(!area.is_empty());
        assert!(area.dropped() > 0);
        while let Some(delivery) = area.front() {
            delivery.claim();
            drop(area.discard_front());
        }
    }
    assert_eq!(handed_off(), 0);

    // No room in the quota.
    queue.lock().charge_to(ByteQuota::new(1)).unwrap();
    route();
    assert_eq!(counts.quota_refused.load(Ordering::Relaxed), 1);
    assert_eq!(handed_off(), 0);

    // The receiver closed, and then is gone.
    let closed = queue.lock().close();
    drop(closed);
    route();
    assert_eq!(handed_off(), 1);
    drop(queue);
    route();
    assert_eq!(handed_off(), 2);
}

/// Knows every datagram for its receiver's: takes the decision, and claims
/// unless the queue turns out to be closed.
struct DecidingDeliverer {
    poster: MutexDatagramDeliveryPoster<Datagram, TestLink, CountedHandoff>,
    closed: AtomicBool,
}

impl DatagramDeliverer<Datagram, TestLink> for DecidingDeliverer {
    type Handoff = CountedHandoff;

    fn deliver(
        &self,
        datagram: &ReceivedDatagram<&[u8], TestLink>,
        mut candidate: DatagramClaimCandidate<Datagram, Local, CountedHandoff>,
    ) {
        let decision = candidate.take_decision();
        if self.poster.post(datagram, candidate) == Err(PostRefusedError::Closed) {
            self.closed.store(true, Ordering::Relaxed);
            drop(decision);
        } else {
            decision.claim();
        }
    }
}

/// Gives its candidate to another thread to decide.
struct SendingDeliverer(mpsc::Sender<DatagramClaimCandidate<Datagram, Local, CountedHandoff>>);

impl DatagramDeliverer<Datagram, TestLink> for SendingDeliverer {
    type Handoff = CountedHandoff;

    fn deliver(
        &self,
        _datagram: &ReceivedDatagram<&[u8], TestLink>,
        candidate: DatagramClaimCandidate<Datagram, Local, CountedHandoff>,
    ) {
        self.0.send(candidate).unwrap();
    }
}

// The queue closes and another receiver of the same datagram decides, both
// while the first one posts: the datagram is handed off exactly when the
// queue was closed and the other did not want it.
#[test]
fn a_datagram_posted_as_the_queue_closes_is_queued_claimed_or_handed_off() {
    let dcid = [0x55; 8];
    let packet = initial(dcid);
    let arrival = link(1);
    for round in 0..400 {
        let other_claims = round % 2 == 0;
        let queue =
            MutexDatagramDeliveryQueue::<Datagram, TestLink, CountedHandoff>::new(AREA).unwrap();
        let deciding = Arc::new(DecidingDeliverer {
            poster: queue.poster(),
            closed: AtomicBool::new(false),
        });
        let (sender, receiver) = mpsc::channel();
        let index = CountedIndex::new();
        let matcher = || {
            RouteMatcher::new(
                MatchAssociation::InitialDcid(NonEmptyCid::try_from(&dcid[..]).unwrap()),
                PacketForms::ALL,
                VERSION,
            )
        };
        let _registrations = [
            index.register(
                matcher(),
                Arc::new(SendingDeliverer(sender)) as Arc<CountedTarget>,
            ),
            index.register(matcher(), Arc::clone(&deciding) as Arc<CountedTarget>),
        ];
        let handed_off = Arc::new(CountHandOffs::default());
        let router = DatagramRouter::new(
            index,
            ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
        )
        .with_initial_acceptance(InitialAcceptance::new(NoReceivers, Arc::clone(&handed_off)));
        let start = &Barrier::new(3);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                router.route(datagram(&packet, &arrival));
            });
            scope.spawn(|| {
                start.wait();
                drop(queue);
            });
            scope.spawn(move || {
                start.wait();
                let candidate = receiver
                    .recv_timeout(Duration::from_secs(10))
                    .expect("the datagram is routed to both");
                if other_claims {
                    candidate.claim();
                } else {
                    drop(candidate);
                }
            });
        });
        let unwanted = deciding.closed.load(Ordering::Relaxed) && !other_claims;
        assert_eq!(
            handed_off.0.load(Ordering::Relaxed),
            usize::from(unwanted),
            "round {round}"
        );
    }
}

#[test]
fn reflow_rechecks_clear_permission_in_both_indexes() {
    use sakuya_datagram_routing_v1::route::index::HashMapRouteIndex;
    struct Pending(std::sync::Mutex<Option<UnclaimedWork<Vec<u8>, TestLink>>>);
    impl ReflowProvider<Vec<u8>, TestLink> for Pending {
        type Ticket = ();
        fn admit_copy(&self, _: usize) -> Option<()> {
            Some(())
        }
        fn hand_off(&self, work: UnclaimedWork<Vec<u8>, TestLink>) {
            *self.0.lock().unwrap() = Some(work);
        }
    }
    type Handoff = ReflowHandoff<Pending, Local>;
    type Target = dyn SendDatagramDeliverer<Datagram, TestLink, Handoff>;
    struct Factory(Arc<AtomicBool>);
    struct Receiver;
    impl DatagramDeliverer<Datagram, TestLink> for Receiver {
        type Handoff = Handoff;
        fn deliver(
            &self,
            _: &ReceivedDatagram<&[u8], TestLink>,
            _: DatagramClaimCandidate<Datagram, Local, Handoff>,
        ) {
        }
    }
    impl<I: RouteIndex<Local, Target = Target>> InitialReceiverFactory<Vec<u8>, TestLink, I>
        for Factory
    {
        type Receiver = Receiver;
        fn admits(
            &self,
            _: &RecognizedInitial<Local>,
            _: &ReceivedDatagram<&[u8], TestLink>,
        ) -> bool {
            true
        }
        fn prepare(
            &self,
            _: &RecognizedInitial<Local>,
        ) -> Option<PreparedReceiver<Target, Receiver>> {
            Some(
                PreparedReceiver::new(Arc::new(Receiver) as Arc<Target>, Receiver)
                    .with_clear_quic_bit_until(self.0.clone()),
            )
        }
    }
    impl<I: RouteIndex<Local, Target = Target>> InitialDatagramReceiver<Vec<u8>, TestLink, I>
        for Receiver
    {
        type Output = I::Registration;
        fn receive_first(
            self,
            registration: I::Registration,
            _: Datagram,
            _: RecognizedInitial<Local>,
        ) -> Self::Output {
            registration
        }
    }
    fn run<I: RouteIndex<Local, Target = Target>>() {
        for revoked in [true, false] {
            let pending = Arc::new(Pending(std::sync::Mutex::new(None)));
            let flag = Arc::new(AtomicBool::new(false));
            let router = DatagramRouter::new(
                I::new(),
                ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
            )
            .with_initial_acceptance(InitialAcceptance::new(
                Factory(flag.clone()),
                pending.clone(),
            ));
            let mut packet = initial([1; 8]);
            packet[0] &= !0x40;
            router.route(datagram(&packet, &link(1)));
            let work = pending.0.lock().unwrap().take().unwrap();
            flag.store(revoked, Ordering::Release);
            let registration = router.resume(work);
            assert_eq!(registration.is_some(), !revoked);
            assert_eq!(router.index().registration_count(), usize::from(!revoked));
        }
    }
    run::<DashMapRouteIndex<Target, Local>>();
    run::<HashMapRouteIndex<Target, Local, std::hash::RandomState>>();
}

#[test]
fn strict_handover_between_decision_and_post_reflows_in_both_indexes() {
    use sakuya_datagram_routing_v1::route::index::HashMapRouteIndex;
    fn run<I: RouteIndex<Local, Target = CountedTarget>>() {
        let dcid = [0x55; 8];
        let index = I::new();
        let (tx, rx) = mpsc::channel();
        let _registration = index.register(
            RouteMatcher::new(
                MatchAssociation::InitialDcid(NonEmptyCid::try_from(&dcid[..]).unwrap()),
                PacketForms::ALL,
                VERSION,
            )
            .with_clear_quic_bit(true),
            Arc::new(SendingDeliverer(tx)) as Arc<CountedTarget>,
        );
        let handoffs = Arc::new(CountHandOffs::default());
        let router = DatagramRouter::new(
            index,
            ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
        )
        .with_initial_acceptance(InitialAcceptance::new(NoReceivers, handoffs.clone()));
        let arrival = link(1);
        let mut packet = initial(dcid);
        packet[0] &= !0x40;
        for (round, size) in [MIN_DATAGRAM_SIZE, AREA + 1].into_iter().enumerate() {
            packet.resize(size, 0);
            let mut queue =
                MutexDatagramDeliveryQueue::<Datagram, TestLink, CountedHandoff>::new(AREA)
                    .unwrap();
            let poster = queue.poster();
            router.route(datagram(&packet, &arrival));
            let mut candidate = rx.try_recv().unwrap();
            let decision = candidate.take_decision();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let mut state = queue.lock();
                    state.require_fixed_bit();
                    state.stop_charging();
                });
            });
            assert_eq!(
                poster.post(&datagram(&packet, &arrival), candidate),
                Err(PostRefusedError::Closed)
            );
            drop(decision);
            assert_eq!(handoffs.0.load(Ordering::Relaxed), round + 1);
            assert!(queue.lock().is_empty());
            assert_eq!(queue.lock().dropped(), 0);
        }
    }
    run::<DashMapRouteIndex<CountedTarget, Local>>();
    run::<HashMapRouteIndex<CountedTarget, Local, std::hash::RandomState>>();
}
