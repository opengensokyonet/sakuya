//! Candidates decided on other threads

use super::support::{Candidate, Probe, UnclaimedSink, route};

const THREADS: usize = 8;

fn assert_send<T: Send>() {}

#[test]
fn candidates_of_send_parts_are_send() {
    assert_send::<Candidate>();
}

#[test]
fn concurrent_drops_hand_off_exactly_once() {
    for _ in 0..50 {
        let probes = (0..THREADS).map(|_| Probe::new()).collect::<Vec<_>>();
        let sink = UnclaimedSink::default();
        route(
            b"threads",
            sink.policy(),
            &sink,
            &probes.iter().collect::<Vec<_>>(),
        );
        std::thread::scope(|scope| {
            for probe in &probes {
                let candidate = probe.candidate();
                scope.spawn(move || drop(candidate));
            }
        });
        assert_eq!(sink.handed(), 1);
    }
}

#[test]
fn a_concurrent_claim_keeps_the_datagram_from_being_handed_off() {
    for round in 0..50 {
        let probes = (0..THREADS).map(|_| Probe::new()).collect::<Vec<_>>();
        let sink = UnclaimedSink::default();
        route(
            b"threads",
            sink.policy(),
            &sink,
            &probes.iter().collect::<Vec<_>>(),
        );
        let claiming = round % THREADS;
        std::thread::scope(|scope| {
            for (index, probe) in probes.iter().enumerate() {
                let candidate = probe.candidate();
                scope.spawn(move || {
                    if index == claiming {
                        candidate.claim();
                    } else {
                        drop(candidate);
                    }
                });
            }
        });
        assert_eq!(sink.handed(), 0);
        assert_eq!(sink.dropped(), 1);
    }
}

#[test]
fn concurrent_claims_all_stand() {
    let probes = (0..THREADS).map(|_| Probe::new()).collect::<Vec<_>>();
    let sink = UnclaimedSink::default();
    route(
        b"threads",
        sink.policy(),
        &sink,
        &probes.iter().collect::<Vec<_>>(),
    );
    let copies = std::thread::scope(|scope| {
        let handles = probes
            .iter()
            .map(|probe| {
                let (bytes, candidate) = probe.take();
                scope.spawn(move || {
                    candidate.claim();
                    bytes
                })
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert!(copies.iter().all(|bytes| bytes == b"threads"));
    assert_eq!(sink.handed(), 0);
}
