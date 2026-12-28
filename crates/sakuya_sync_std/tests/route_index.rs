//! Multi-thread stress of the shared bucket of the index shared between
//! threads, on real threads and real `dashmap` shards.
//!
//! These tests can show that a bad interleaving exists; they cannot show that
//! none does.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sakuya_datagram_routing_v1::claim::candidate::DatagramClaimCandidate;
use sakuya_datagram_routing_v1::claim::deliverer::DatagramDeliverer;
use sakuya_datagram_routing_v1::claim::erased::SendDatagramDeliverer;
use sakuya_datagram_routing_v1::claim::finish::ReleaseUnclaimed;
use sakuya_datagram_routing_v1::route::association::{MatchAssociation, PacketForms, RouteMatcher};
use sakuya_datagram_routing_v1::route::index::RouteIndex;
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdLengths, ConnectionIdOccupancy};
use sakuya_datagram_routing_v1::route::router::DatagramRouter;
use sakuya_sync_std::route::DashMapRouteIndex;
use sakuya_wire_v1::connection_id::{ConnectionIdLength, NonEmptyCid};
use sakuya_wire_v1::header::VERSION;

use sakuya_link::ReceivedDatagram;

use support::{Datagram, Local, TestLink, datagram, link, zero_rtt};

type Target = dyn SendDatagramDeliverer<Datagram, TestLink, ReleaseUnclaimed>;

/// A deliverer that only counts its deliveries.
struct Counter(Arc<AtomicUsize>);

impl DatagramDeliverer<Datagram, TestLink> for Counter {
    fn deliver(
        &self,
        _datagram: &ReceivedDatagram<&[u8], TestLink>,
        _candidate: DatagramClaimCandidate<Datagram, Local, ReleaseUnclaimed>,
    ) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// While a 0-RTT datagram's key is handed from its Initial association to its
/// local association and back, at least one entry applies at every instant.
/// Both associations share one bucket so that a reader cannot miss both: the
/// lookup must see one state of the bucket, not two.
#[test]
fn a_lookup_does_not_combine_two_states_of_a_bucket() {
    const DEADLINE: Duration = Duration::from_secs(5);
    let index = DashMapRouteIndex::<Target, Local>::new();
    let router = Arc::new(DatagramRouter::new(
        index.clone(),
        ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    ));
    let key = NonEmptyCid::try_from(&[0x77; 8][..]).unwrap();
    let delivered = Arc::new(AtomicUsize::new(0));
    let mut workers = support::Workers::default();
    let matcher = |association| RouteMatcher::new(association, PacketForms::ALL, VERSION);
    let local = MatchAssociation::LocalCid(key);
    let initial = MatchAssociation::InitialDcid(key);
    let counter =
        |delivered: &Arc<AtomicUsize>| Arc::new(Counter(Arc::clone(delivered))) as Arc<Target>;
    let mut held = index.register(matcher(initial.clone()), counter(&delivered));
    let switches = Arc::new(AtomicUsize::new(0));
    {
        let switches = Arc::clone(&switches);
        let index = index.clone();
        let delivered = Arc::clone(&delivered);
        workers.spawn(move |done| {
            while !done.load(Ordering::Relaxed) {
                let next = index.register(matcher(local.clone()), counter(&delivered));
                drop(std::mem::replace(&mut held, next));
                let next = index.register(matcher(initial.clone()), counter(&delivered));
                drop(std::mem::replace(&mut held, next));
                switches.fetch_add(1, Ordering::Relaxed);
            }
            assert!(index.occupancy(&key) >= 1);
        });
    }
    let bytes = zero_rtt([0x77; 8], [0x10; 8], 20);
    let arrival = link(7);
    let started = Instant::now();
    let initial_switches = switches.load(Ordering::Relaxed);
    let mut routed = 0_u64;
    let mut missed = 0_u64;
    while started.elapsed() < DEADLINE && missed == 0 {
        for _ in 0..4096 {
            let before = delivered.load(Ordering::SeqCst);
            router.route(datagram(&bytes, &arrival));
            routed += 1;
            if delivered.load(Ordering::SeqCst) == before {
                missed += 1;
                break;
            }
        }
    }
    let completed = switches.load(Ordering::Relaxed);
    workers.finish();
    assert!(
        completed > initial_switches && routed > missed,
        "after {:?}: switches {initial_switches} -> {completed}, routed {routed}, missed {missed}",
        started.elapsed()
    );
    assert_eq!(
        missed, 0,
        "routed {routed} datagrams; a lookup found neither association"
    );
}

#[test]
fn route_with_hands_back_the_original_loan_and_bypasses_both_reply_services() {
    use std::cell::Cell;

    use sakuya_datagram_routing_v1::route::router::{
        StatelessResetService, Unmatched, VersionService,
    };
    use sakuya_link::Link as _;
    use sakuya_wire::version::Version;
    use sakuya_wire_v1::{
        connection_id::ConnectionId,
        header::{KeyPhase, ShortPacketHeader, codec::write_short_packet_header},
        packet_number::PacketNumberLength,
    };

    #[derive(Default)]
    struct Replies {
        versions: Cell<usize>,
        resets: Cell<usize>,
    }

    impl VersionService<Vec<u8>, TestLink> for &Replies {
        fn unsupported_version(&self, _: Version, _: Datagram) {
            self.versions.set(self.versions.get() + 1);
        }
    }

    impl StatelessResetService<Vec<u8>, TestLink> for &Replies {
        fn unclaimed_short_header(&self, _: Datagram) {
            self.resets.set(self.resets.get() + 1);
        }
    }

    let replies = Replies::default();
    let router = DatagramRouter::<Vec<u8>, TestLink, _, _>::new(
        DashMapRouteIndex::<Target, Local>::new(),
        ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    )
    .with_version_service(&replies)
    .with_stateless_reset_service(&replies);
    let arrival = link(7);
    let dcid = [0x77; 8];
    let mut short = Vec::new();
    write_short_packet_header(
        &mut short,
        ShortPacketHeader::new(
            false,
            KeyPhase::Zero,
            PacketNumberLength::One,
            ConnectionId::new(&dcid).unwrap(),
        ),
    );
    short.extend([0xa5; 32]);
    let mut coalesced = zero_rtt(dcid, [0x10; 8], 20);
    coalesced.extend_from_slice(&short);
    let version = Version::new(0x6b33_43cf);
    let mut unsupported = coalesced.clone();
    unsupported[1..5].copy_from_slice(&version.to_be_bytes());

    for (bytes, expected) in [
        (&coalesced, Unmatched::Long),
        (
            &short,
            Unmatched::Short {
                fixed_bit: true,
                nonempty_dcid: true,
            },
        ),
        (&unsupported, Unmatched::UnsupportedVersion(version)),
    ] {
        let mut received = None;
        router.route_with(datagram(bytes, &arrival), |reason, input| {
            assert_eq!(reason, expected);
            received = Some(input);
        });
        // The loan outlives the callback and includes the entire datagram.
        let received = received.expect("a direct miss");
        assert!(std::ptr::eq(*received.payload(), bytes.as_slice()));
        assert_eq!(received.link().id(), arrival.id());
        assert_eq!(received.arrival().at(), Duration::ZERO);
        assert_eq!(received.arrival().ecn(), None);
    }
    assert_eq!(replies.versions.get(), 0);
    assert_eq!(replies.resets.get(), 0);

    router.route(datagram(&unsupported, &arrival));
    router.route(datagram(&short, &arrival));
    assert_eq!(replies.versions.get(), 1);
    assert_eq!(replies.resets.get(), 1);
}
