//! What becomes of a datagram once its candidates decide

use super::support::{Probe, UnclaimedSink, arrived, prepare, route};
use crate::claim::shared::DatagramFinishPolicy;

#[test]
fn the_last_to_decide_hands_off_once_when_none_claimed() {
    let probes = [Probe::new(), Probe::new(), Probe::new()];
    let sink = UnclaimedSink::default();
    route(
        b"unclaimed",
        sink.policy(),
        &sink,
        &probes.iter().collect::<Vec<_>>(),
    );
    assert_eq!(sink.made(), 1);
    let mut candidates = probes
        .iter()
        .map(|probe| probe.candidate())
        .collect::<Vec<_>>();
    drop(candidates.pop());
    drop(candidates.pop());
    // One is still undecided.
    assert_eq!(sink.handed(), 0);
    drop(candidates.pop());
    let handed = sink.take();
    assert_eq!(handed.len(), 1);
    assert_eq!(handed[0].bytes, b"unclaimed");
}

#[test]
fn a_claim_keeps_the_datagram_from_being_handed_off() {
    let probes = [Probe::new(), Probe::new(), Probe::new()];
    let sink = UnclaimedSink::default();
    route(
        b"claimed",
        sink.policy(),
        &sink,
        &probes.iter().collect::<Vec<_>>(),
    );
    let [first, second, third] = probes.map(|probe| probe.candidate());
    drop(first);
    second.claim();
    assert_eq!(sink.dropped(), 0);
    drop(third);
    assert_eq!(sink.handed(), 0);
    // The reflow copy is released with the core.
    assert_eq!((sink.made(), sink.dropped()), (1, 1));
}

#[test]
fn every_candidate_may_claim_and_each_keeps_its_own_copy() {
    let probes = [Probe::new(), Probe::new()];
    let sink = UnclaimedSink::default();
    route(
        b"both",
        sink.policy(),
        &sink,
        &probes.iter().collect::<Vec<_>>(),
    );
    let [(mut first_bytes, first), (second_bytes, second)] = probes.map(|probe| probe.take());
    first.claim();
    second.claim();
    // Each receiver processes its own copy: changing one leaves the other.
    first_bytes.fill(0);
    assert_eq!(second_bytes, b"both");
    assert_eq!(sink.handed(), 0);
    assert_eq!(sink.dropped(), 1);
}

#[test]
fn a_claim_that_decides_last_also_keeps_the_datagram() {
    let probes = [Probe::new(), Probe::new()];
    let sink = UnclaimedSink::default();
    route(
        b"last",
        sink.policy(),
        &sink,
        &probes.iter().collect::<Vec<_>>(),
    );
    let [first, second] = probes.map(|probe| probe.candidate());
    drop(first);
    second.claim();
    assert_eq!(sink.handed(), 0);
    assert_eq!(sink.dropped(), 1);
}

#[test]
fn last_takes_never_hands_off_nor_makes_a_reflow_copy() {
    let probes = [Probe::new(), Probe::new()];
    let sink = UnclaimedSink::default();
    route(
        b"last takes",
        DatagramFinishPolicy::LastTakes,
        &sink,
        &probes.iter().collect::<Vec<_>>(),
    );
    let [first, second] = probes.map(|probe| probe.candidate());
    assert!(!first.undecided() && !second.undecided());
    drop(first);
    drop(second);
    assert_eq!((sink.made(), sink.handed()), (0, 0));
}

#[test]
fn a_group_of_one_is_delivered_as_a_group() {
    for finish in [
        DatagramFinishPolicy::LastTakes,
        UnclaimedSink::default().policy(),
    ] {
        let probe = Probe::new();
        let sink = match &finish {
            DatagramFinishPolicy::OnUnclaimed(sink) => sink.clone(),
            DatagramFinishPolicy::LastTakes => UnclaimedSink::default(),
        };
        let on_unclaimed = matches!(finish, DatagramFinishPolicy::OnUnclaimed(_));
        route(b"one", finish, &sink, &[&probe]);
        let (bytes, candidate) = probe.take();
        assert_eq!(bytes, b"one");
        assert_eq!(candidate.undecided(), on_unclaimed);
        drop(candidate);
        assert_eq!(sink.handed(), usize::from(on_unclaimed));
    }
}

#[test]
fn without_entries_on_unclaimed_hands_off_at_dispatch() {
    let sink = UnclaimedSink::default();
    route(b"nobody", sink.policy(), &sink, &[]);
    assert_eq!(sink.handed(), 1);
    let sink = UnclaimedSink::default();
    route(b"nobody", DatagramFinishPolicy::LastTakes, &sink, &[]);
    assert_eq!((sink.made(), sink.handed()), (0, 0));
}

#[test]
fn a_set_dropped_before_dispatch_hands_nothing_off() {
    let probes = [Probe::new(), Probe::new()];
    let sink = UnclaimedSink::default();
    let datagram = arrived(b"never sent");
    let prepared = prepare(
        &datagram,
        sink.policy(),
        &sink,
        &probes.iter().collect::<Vec<_>>(),
    );
    drop(prepared);
    assert_eq!(
        probes.iter().map(|probe| probe.delivered()).sum::<usize>(),
        0
    );
    assert_eq!((sink.made(), sink.handed(), sink.dropped()), (1, 0, 1));
}

#[test]
fn the_candidate_keeps_its_route_match() {
    let probe = Probe::new();
    let sink = UnclaimedSink::default();
    route(b"route", DatagramFinishPolicy::LastTakes, &sink, &[&probe]);
    let candidate = probe.candidate();
    assert_eq!(candidate.route_match(), &super::support::route_info());
}

#[test]
fn a_declined_copy_is_not_made_and_an_unclaimed_datagram_is_reported_refused() {
    let probes = [Probe::new(), Probe::new()];
    let sink = UnclaimedSink::default();
    sink.decline_copies(true);
    route(
        b"declined",
        sink.policy(),
        &sink,
        &probes.iter().collect::<Vec<_>>(),
    );
    // asked once, with the datagram's length, and nothing was copied
    assert_eq!(sink.asked(), [8]);
    assert_eq!(sink.made(), 0);
    // every candidate still decides, and each has its own copy
    let [first, second] = probes.map(|probe| probe.take());
    assert_eq!(first.0, b"declined");
    drop(first.1);
    assert_eq!(sink.refused(), 0);
    drop(second.1);
    assert_eq!((sink.handed(), sink.refused()), (0, 1));
}

#[test]
fn a_claim_keeps_a_declined_datagram_from_being_reported_refused() {
    let probes = [Probe::new(), Probe::new()];
    let sink = UnclaimedSink::default();
    sink.decline_copies(true);
    route(
        b"claimed",
        sink.policy(),
        &sink,
        &probes.iter().collect::<Vec<_>>(),
    );
    let [first, second] = probes.map(|probe| probe.candidate());
    first.claim();
    drop(second);
    assert_eq!((sink.made(), sink.handed(), sink.refused()), (0, 0, 0));
}

#[test]
fn a_declined_copy_without_entries_is_reported_refused_at_dispatch() {
    let sink = UnclaimedSink::default();
    sink.decline_copies(true);
    route(b"nobody", sink.policy(), &sink, &[]);
    assert_eq!(sink.asked(), [6]);
    assert_eq!((sink.made(), sink.handed(), sink.refused()), (0, 0, 1));
}

#[test]
fn a_copy_is_asked_for_only_under_the_on_unclaimed_policy() {
    let probe = Probe::new();
    let sink = UnclaimedSink::default();
    sink.decline_copies(true);
    route(
        b"last takes",
        DatagramFinishPolicy::LastTakes,
        &sink,
        &[&probe],
    );
    assert_eq!(sink.asked(), Vec::<usize>::new());
    drop(probe.candidate());
    assert_eq!(sink.refused(), 0);
}

#[test]
fn a_dropped_prepared_set_reports_nothing_refused() {
    let probe = Probe::new();
    let sink = UnclaimedSink::default();
    sink.decline_copies(true);
    let datagram = arrived(b"never dispatched");
    drop(prepare(&datagram, sink.policy(), &sink, &[&probe]));
    assert_eq!((sink.handed(), sink.refused()), (0, 0));
}
