//! Multi-thread stress tests for `MutexDatagramDeliveryQueue` and `ByteQuota`.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use sakuya_datagram_routing_v1::claim::candidate::DatagramClaimCandidate;
use sakuya_datagram_routing_v1::claim::deliverer::DatagramDeliverer;
use sakuya_datagram_routing_v1::claim::erased::SendDatagramDeliverer;
use sakuya_datagram_routing_v1::claim::finish::ReleaseUnclaimed;
use sakuya_datagram_routing_v1::claim::queue::{
    DatagramDeliveryPoster, DatagramDeliveryQueue, PostRefusedError,
};
use sakuya_datagram_routing_v1::route::association::{MatchAssociation, PacketForms, RouteMatcher};
use sakuya_datagram_routing_v1::route::index::RouteIndex;
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdLengths;
use sakuya_datagram_routing_v1::route::router::DatagramRouter;
use sakuya_link::ReceivedDatagram;
use sakuya_link::byte_quota::ByteQuota;
use sakuya_sync_std::queue::{MutexDatagramDeliveryPoster, MutexDatagramDeliveryQueue};
use sakuya_sync_std::route::DashMapRouteIndex;
use sakuya_wire_v1::connection_id::{ConnectionIdLength, NonEmptyCid};
use sakuya_wire_v1::header::VERSION;

use support::{Datagram, Local, TestLink, datagram, link, zero_rtt};

const BLOCK: usize = 16 * 1024;
type Queue = MutexDatagramDeliveryQueue<Datagram, TestLink, ReleaseUnclaimed>;
type Poster = MutexDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>;
type Target = dyn SendDatagramDeliverer<Datagram, TestLink, ReleaseUnclaimed>;
type Router =
    DatagramRouter<Vec<u8>, TestLink, DashMapRouteIndex<Target, Local>, ConnectionIdLengths, ()>;
type Registration = sakuya_sync_std::route::DashMapRouteEntryRegistration<Target, Local>;

struct QueueDeliverer {
    poster: Poster,
    quota_refused: Arc<AtomicUsize>,
}

impl DatagramDeliverer<Datagram, TestLink> for QueueDeliverer {
    fn deliver(
        &self,
        datagram: &ReceivedDatagram<&[u8], TestLink>,
        candidate: DatagramClaimCandidate<Datagram, Local, ReleaseUnclaimed>,
    ) {
        if let Err(PostRefusedError::QuotaFull) = self.poster.post(datagram, candidate) {
            self.quota_refused.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn router_for(
    dcid: [u8; 8],
    poster: Poster,
    quota_refused: Arc<AtomicUsize>,
) -> (Router, Registration) {
    let index = DashMapRouteIndex::<Target, Local>::new();
    let key = NonEmptyCid::try_from(&dcid[..]).unwrap();
    let registration = index.register(
        RouteMatcher::new(MatchAssociation::LocalCid(key), PacketForms::ALL, VERSION),
        Arc::new(QueueDeliverer {
            poster,
            quota_refused,
        }) as Arc<Target>,
    );
    let router = DatagramRouter::new(
        index,
        ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    );
    (router, registration)
}

#[test]
fn full_receive_area_never_steals_shared_quota_from_another_queue_across_threads() {
    let quota = ByteQuota::new(2 * BLOCK);
    let mut full_queue = Queue::new(BLOCK).unwrap();
    full_queue.lock().charge_to(Arc::clone(&quota)).unwrap();
    let mut healthy_queue = Queue::new(BLOCK).unwrap();
    healthy_queue.lock().charge_to(Arc::clone(&quota)).unwrap();

    let full_refused = Arc::new(AtomicUsize::new(0));
    let healthy_refused = Arc::new(AtomicUsize::new(0));
    let (full_router, _full_reg) =
        router_for([0x11; 8], full_queue.poster(), Arc::clone(&full_refused));
    let (healthy_router, _healthy_reg) = router_for(
        [0x22; 8],
        healthy_queue.poster(),
        Arc::clone(&healthy_refused),
    );

    let full_fill = zero_rtt([0x11; 8], [0x01; 8], 20);
    let healthy_packet = zero_rtt([0x22; 8], [0x02; 8], 20);
    let arrival = link(1);

    // Fill `full_queue`'s single 16 KiB block so every subsequent packet needs
    // a second block and fails `AreaFull`.
    for _ in 0..400 {
        full_router.route(datagram(&full_fill, &arrival));
    }
    assert_eq!(full_queue.lock().held_bytes(), BLOCK);
    assert!(full_queue.lock().dropped() > 0);
    assert_eq!(quota.used(), BLOCK);
    assert_eq!(quota.refused(), 0);

    let stop = Arc::new(AtomicBool::new(false));
    let stop_spammer = Arc::clone(&stop);
    let spam_arrival = arrival.clone();
    let spammer = std::thread::spawn(move || {
        while !stop_spammer.load(Ordering::Relaxed) {
            full_router.route(datagram(&full_fill, &spam_arrival));
        }
    });

    for _ in 0..2_000 {
        healthy_router.route(datagram(&healthy_packet, &arrival));
        let mut taken = healthy_queue.lock().take_all();
        assert_eq!(taken.len(), 1);
        drop(taken.discard_front());
        drop(taken);
    }

    stop.store(true, Ordering::Relaxed);
    spammer.join().unwrap();

    assert_eq!(full_refused.load(Ordering::Relaxed), 0);
    assert_eq!(healthy_refused.load(Ordering::Relaxed), 0);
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
    for round in 0..8 {
        let quota = ByteQuota::new(4 * BLOCK);
        let mut queue = Queue::new(8 * BLOCK).unwrap();
        queue.lock().charge_to(Arc::clone(&quota)).unwrap();

        let refused = Arc::new(AtomicUsize::new(0));
        let (router, _reg) = router_for([0x33; 8], queue.poster(), Arc::clone(&refused));
        let router = Arc::new(router);
        let packet = zero_rtt([0x33; 8], [0x03; 8], 40);
        let stop = Arc::new(AtomicBool::new(false));

        let posters: Vec<_> = (0..4)
            .map(|thread| {
                let router = Arc::clone(&router);
                let packet = packet.clone();
                let stop = Arc::clone(&stop);
                let arrival = link(thread);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        router.route(datagram(&packet, &arrival));
                    }
                })
            })
            .collect();

        for step in 0..400 {
            let mut taken = queue.lock().take_all();
            if step % 5 == 0 {
                let _ = taken.box_front();
            } else {
                drop(taken.discard_front());
            }
            if step % 3 == 0 && !taken.is_empty() {
                queue.lock().put_back(taken);
            } else {
                drop(taken);
            }
            if round % 2 == 1 && step == 200 {
                queue.lock().stop_charging();
                assert_eq!(quota.used(), 0);
            }
            std::thread::yield_now();
        }

        if round % 2 == 0 {
            // Leave some records taken out across the final queue drop on half
            // of the rounds, and stop charging after draining on the others.
            let taken = queue.lock().take_all();
            stop.store(true, Ordering::Relaxed);
            for handle in posters {
                handle.join().unwrap();
            }
            drop(queue);
            drop(taken);
        } else {
            stop.store(true, Ordering::Relaxed);
            for handle in posters {
                handle.join().unwrap();
            }
            {
                let mut area = queue.lock();
                while area.front().is_some() {
                    drop(area.discard_front());
                }
                assert_eq!((area.held_bytes(), area.taken_bytes()), (0, 0));
            }
            drop(queue);
        }

        assert_eq!(quota.used(), 0);
    }
}
