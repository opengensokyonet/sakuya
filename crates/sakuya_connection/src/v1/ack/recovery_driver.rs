//! Settle a validated ACK at each native recovery layer.

use core::{ops::RangeInclusive, time::Duration};

use frunk_core::{HList, hlist_pat};
use nitori_driver::need::{At, Cap, Members, Mut, OwnKey, Plus, PlusView, Pos, Ref, Under};
use sakuya_link::Link;
use sakuya_recovery_v1::{
    factory::LendCongestion,
    pmtu::PmtuPolicy,
    rtt::{RttEstimator, RttSample},
};
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::{InstantOf, LinkIdOf},
    dispatch::DispatchFacts,
    role::LinkPathRole,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices, EventsOf,
        component_events::{CongestionChanged, PmtuConcluded},
        confirmation::HandshakeConfirmation,
        ecn::LinkPathEcnState,
        events::{ConnectionEventSink, ConnectionEvents, LostPacket, RecoveryMetrics},
        link::LinkClone,
        loss_detection::{
            DeclaredBatch, LossFacts, driver::RecoveryLossDetection, timer::LossTimeChanged,
        },
        pto::{
            ProbeTimeout,
            driver::{ProbeTimeoutInputsChanged, RecoveryThresholds},
        },
        recovery::{
            CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
            congestion_driver::{CongestionNeeds, lend_congestion},
            datagram_size_limits,
            driver::RecoveryRtt,
            pacing_driver::CongestionDeadlineChanged,
            pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
            timeout_driver::RecoveryPeerLimits,
        },
        spaces::driver::PacketNumbers,
    },
};

use super::{
    congestion::{AckCongestionFacts, RecoveryAck, RecoveryAckState},
    packets::AcknowledgedPackets,
};

type Rtt<T, P> = Mut<RecoveryRtt<RttOf<T, P>>>;
type Pmtu<T, P> = Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>;
type Ecn<T> = Mut<LinkPathEcnState<InstantOf<T>>>;
type Flight<T> = Mut<LinkPathCongestionState<InstantOf<T>>>;
type Detection<T, P> = Mut<RecoveryLossDetection<T, P>>;
type Report<T, P> = Mut<ConnectionEventSink<EventsOf<T, P>>>;

type LinkDetails<T, P> = HList![
    At<PacketNumbers, OwnKey<PathKey<P>>>,
    At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>,
    At<HandshakeConfirmation, Under<HandshakeConfirmation, HList![
        OwnKey<LinkIdOf<T>>,
        Ref<LinkClone<<T as crate::clock::ConnectionChoices>::Link>>
    ]>>,
    Ref<RecoveryThresholds>,
];
type Sample<T, P> = HList![LinkDetails<T, P>, Rtt<T, P>, Flight<T>, Pmtu<T, P>];
type Settle<T, P> = HList![CongestionNeeds<T, P>, Flight<T>, Pmtu<T, P>, Ecn<T>, Detection<T, P>];
type Conclude<T, P> = HList![Rtt<T, P>, Flight<T>, Pmtu<T, P>, Mut<ProbeTimeout<InstantOf<T>>>];
pub(super) type RecoveryNeeds<T, P> = HList![
    Sample<T, P>,
    Settle<T, P>,
    Conclude<T, P>,
    Report<T, P>,
    Cap<LossTimeChanged>,
    Cap<ProbeTimeoutInputsChanged>,
    Cap<CongestionDeadlineChanged>,
    Cap<CongestionChanged>,
    Cap<PmtuDeadlineChanged>,
    Cap<PmtuConcluded>,
];

pub(super) type Apply<T, P> = Plus<RecoveryNeeds<T, P>>;

pub(super) struct RecoveryFacts<'a, I, P, S> {
    pub(super) packet: &'a DispatchFacts<I, P>,
    pub(super) ack: AckCongestionFacts<I>,
    pub(super) packets: &'a AcknowledgedPackets<I, S, P>,
    pub(super) ranges: &'a [RangeInclusive<PacketNumber>],
    pub(super) ack_delay: Duration,
    pub(super) peer: RecoveryPeerLimits,
    pub(super) backoff_resets: bool,
}

pub(super) struct DeferredLoss<I, P> {
    pub(super) identifier: P,
    pub(super) batch: DeclaredBatch<I>,
    pub(super) acked_sizes: Vec<usize>,
}

type FactsOf<'a, T, P, S> = RecoveryFacts<'a, InstantOf<T>, LinkPathIdentifierOf<T, P>, S>;
type DeferredOf<T, P> = DeferredLoss<InstantOf<T>, LinkPathIdentifierOf<T, P>>;

pub(super) fn settle_recovery<T, P, C, S, Ls, I>(
    mut needs: PlusView<'_, RecoveryNeeds<T, P>, I>,
    facts: &FactsOf<'_, T, P, C>,
    ecn_attributed: &mut bool,
) -> Option<DeferredOf<T, P>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    EventsOf<T, P>: 'static,
    S: 'static,
    Ls: Clone + 'static,
    I: Pos,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    let at = facts.packet.at();
    let space = facts.ack.space;
    // Check that the recovery still has this space before taking an RTT sample.
    let settled = {
        let hlist_pat![_, _, _, _, detection] = needs.take::<Settle<T, P>, _>();
        RecoveryAck::take(
            detection.0.get_mut(space)?,
            at,
            facts.ranges,
            &facts.packets.newly_marked,
        )
    };
    let (identifier, loss_facts) = {
        let hlist_pat![
            hlist_pat![path, link, entries, thresholds],
            rtt,
            state,
            pmtu
        ] = needs.take::<Sample<T, P>, _>();
        let identifier = P::link_path_identifier(&path, &link);
        let link_limit = entries.iter().find_map(|(_, hlist_pat![id, value])| {
            (id == &link)
                .then(|| value.0.max_datagram_size().ok())
                .flatten()
        });
        let rtt_sampled = if let Some((_, sent_at)) = facts
            .packets
            .largest_sent
            .as_ref()
            .filter(|(over, _)| facts.packets.eliciting && over == &identifier)
            && let Some(sample) = RttSample::new(
                *sent_at,
                at,
                facts.ack_delay,
                rtt.0.estimate().min,
                facts.packet.link_path().clone(),
            ) {
            state.rtt_sampled(*sample.at());
            rtt.0.on_sample(sample);
            true
        } else {
            false
        };
        let loss_facts = LossFacts {
            now: at,
            rtt: rtt.0.estimate(),
            thresholds: thresholds.0,
            peer_max_ack_delay: facts.peer.max_ack_delay,
            limits: datagram_size_limits(
                pmtu.policy.conclusion(),
                facts.peer.max_udp_payload,
                link_limit,
            ),
            rtt_sampled,
        };
        (identifier, loss_facts)
    };
    let newly_acked = settled.newly_acked();
    let (batch, window, mut pmtu_changed) = {
        let hlist_pat![
            hlist_pat![factory, path, link, mut members],
            state,
            pmtu,
            ecn,
            detection
        ] = needs.take::<Settle<T, P>, _>();
        let detection = detection
            .0
            .get_mut(space)
            .expect("the ACK's recovery space is still live");
        let ecn_counts = facts
            .packets
            .ecn_counts
            .filter(|_| !*ecn_attributed && ecn.marks_for(space));
        *ecn_attributed |= ecn_counts.is_some();
        let newly_marked = settled.newly_marked();
        let result =
            lend_congestion::<T, P, _>(factory, &path, &link, &mut members, |mut access| {
                settled.settle::<T::Link>(
                    RecoveryAckState {
                        state,
                        detection,
                        pmtu: &mut pmtu.policy,
                        ecn,
                    },
                    &mut access,
                    &loss_facts,
                    &facts.ack,
                    ecn_counts,
                )
            });
        ecn.on_acknowledged(space, newly_marked);
        result
    };
    let (deferred, metrics) = {
        let hlist_pat![rtt, state, pmtu, pto] = needs.take::<Conclude<T, P>, _>();
        if batch.as_ref().is_some_and(|batch| batch.persistent) {
            rtt.0.on_persistent_congestion();
        }
        if newly_acked {
            if facts.backoff_resets {
                pto.reset_backoff();
            }
            state.clear_probe_permits();
        }
        let metrics = window.map(|congestion_window| {
            let estimate = rtt.0.estimate();
            RecoveryMetrics {
                min_rtt: estimate.min,
                smoothed_rtt: estimate.smoothed,
                latest_rtt: estimate.latest,
                rtt_variance: estimate.variation,
                congestion_window,
                bytes_in_flight: state.bytes_in_flight(),
            }
        });
        let on_link = facts
            .packets
            .acknowledged
            .iter()
            .filter(|r| r.link_path == identifier);
        for probe in on_link.clone().filter(|r| r.pmtu_probe) {
            state.on_pmtu_probe_settled();
            pmtu_changed |= pmtu.policy.on_probe_acked(probe.bytes, at);
        }
        let sizes = on_link.filter(|r| !r.pmtu_probe).map(|r| r.bytes);
        let deferred = match batch {
            Some(batch) if !batch.numbers.is_empty() => Some(DeferredLoss {
                acked_sizes: sizes.collect(),
                identifier,
                batch,
            }),
            _ => {
                pmtu_changed |= pmtu.policy.on_packets(sizes, core::iter::empty(), at);
                None
            }
        };
        (deferred, metrics)
    };
    needs.take::<Cap<LossTimeChanged>, _>().fire(facts.peer);
    needs
        .take::<Cap<ProbeTimeoutInputsChanged>, _>()
        .fire(facts.peer);
    needs
        .take::<Cap<CongestionDeadlineChanged>, _>()
        .fire(facts.peer.max_udp_payload);
    needs.take::<Cap<CongestionChanged>, _>().fire(());
    if pmtu_changed {
        needs.take::<Cap<PmtuDeadlineChanged>, _>().fire(());
        needs.take::<Cap<PmtuConcluded>, _>().fire(());
    }
    if facts.ack.report_metrics
        && let Some(events) = needs.take::<Report<T, P>, _>().active()
    {
        for number in deferred.iter().flat_map(|lost| &lost.batch.numbers) {
            events.packet_lost(
                at,
                &LostPacket {
                    space,
                    number: number.get(),
                    trigger: None,
                },
            );
        }
        if let Some(metrics) = &metrics {
            events.recovery_metrics(at, metrics);
        }
    }
    deferred
}
