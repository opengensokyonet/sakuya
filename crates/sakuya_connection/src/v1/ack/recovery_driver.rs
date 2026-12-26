//! Settle a validated ACK at each native recovery layer.

use core::{ops::RangeInclusive, time::Duration};
use std::collections::BTreeSet;

mod declared;
pub use declared::ApplyAckSizes;
#[nitori_driver::reexport_declarations(Capability)]
pub use declared::{SettleAckRecovery, SettleAckSizes};

use nitori_driver::need::{EmptyPos, Mut, View};
use sakuya_recovery_v1::{
    ecn::EcnValidationOutcome,
    factory::LendCongestion,
    packet_number_space::PacketNumberSpaceKind,
    pmtu::PmtuPolicy,
    rtt::{RttEstimator, RttSample},
    send_journals::SentPacketState,
};
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::{InstantOf, LinkIdOf},
    dispatch::DispatchFacts,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices, EventsOf,
        ecn::LinkPathEcnState,
        events::{ConnectionEventSink, ConnectionEvents, LostPacket, RecoveryMetrics},
        loss_detection::{DeclaredBatch, LossFacts, driver::RecoveryLossDetection},
        pto::{ProbeTimeout, driver::RecoveryThresholds},
        recovery::{
            CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
            congestion_driver::SelectedCongestion, datagram_size_limits, driver::RecoveryRtt,
            pmtu_driver::RecoveryPmtu, timeout_driver::RecoveryPeerLimits,
        },
    },
};

use super::{
    congestion::{AckCongestionFacts, EcnCountsHere, RecoveryAck, RecoveryAckState},
    packets::AcknowledgedPackets,
};

type Rtt<T, P> = Mut<RecoveryRtt<RttOf<T, P>>>;
type Pmtu<T, P> = Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>;
type Flight<T> = Mut<LinkPathCongestionState<InstantOf<T>>>;
/// Data needed to sample the current recovery and determine its link limit.
#[doc(hidden)]
pub struct AckRecoverySample<'a, T: Choices, P: LogicalPathKeys>
where
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    pub path: PathKey<P>,
    pub link: LinkIdOf<T>,
    pub link_limit: Option<usize>,
    pub thresholds: &'a RecoveryThresholds,
    pub rtt: &'a mut RecoveryRtt<RttOf<T, P>>,
    pub state: &'a mut LinkPathCongestionState<InstantOf<T>>,
    pub pmtu: &'a mut RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
}

/// The recovery state and its congestion peers while settling one ACK.
#[doc(hidden)]
pub struct AckRecoverySettle<'a, T: Choices, P: LogicalPathKeys>
where
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    pub congestion: SelectedCongestion<'a, T, P>,
    pub state: &'a mut LinkPathCongestionState<InstantOf<T>>,
    pub pmtu: &'a mut RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
    pub ecn: &'a mut LinkPathEcnState<InstantOf<T>>,
    pub detection: &'a mut RecoveryLossDetection<T, P>,
}
#[doc(hidden)]
pub type AckRecoveryConclude<T, P> =
    ::nitori_hetero::List![Rtt<T, P>, Flight<T>, Pmtu<T, P>, Mut<ProbeTimeout<InstantOf<T>>>];

/// Short loans used while settling an ACK on one matching recovery.
#[doc(hidden)]
pub trait AckRecoveryPhases<T: Choices, P: LogicalPathKeys + 'static>
where
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
    EventsOf<T, P>: 'static,
{
    fn with_loss_detection<R>(
        &mut self,
        use_detection: impl FnOnce(&mut RecoveryLossDetection<T, P>) -> R,
    ) -> R;
    fn with_sample<R>(
        &mut self,
        sample: impl for<'a> FnOnce(AckRecoverySample<'a, T, P>) -> R,
    ) -> R;
    fn with_settle<R>(
        &mut self,
        settle: impl for<'a> FnOnce(AckRecoverySettle<'a, T, P>) -> R,
    ) -> R;
    fn with_conclude<R>(
        &mut self,
        conclude: impl for<'a> FnOnce(View<'a, AckRecoveryConclude<T, P>, EmptyPos>) -> R,
    ) -> R;
    /// Record that the loss time, the probe timeout inputs, the congestion
    /// deadline and what congestion control allows may have changed.
    fn recovery_changed(&mut self);
    fn pmtu_deadline_changed(&mut self);
    fn pmtu_concluded(&mut self);
    fn with_events<R>(
        &mut self,
        report: impl FnOnce(&mut ConnectionEventSink<EventsOf<T, P>>) -> R,
    ) -> R;
}

/// Apply the deferred ACK's ECN accounting and PMTU packet sizes together.
#[doc(hidden)]
pub fn settle_lost_pmtu<T: Choices, P: LogicalPathKeys>(
    ecn: &mut LinkPathEcnState<InstantOf<T>>,
    pmtu: &mut RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
    space: PacketNumberSpaceKind,
    marked: u64,
    acked: Vec<usize>,
    lost: Vec<usize>,
    at: InstantOf<T>,
) -> bool {
    ecn.on_lost(space, marked);
    pmtu.policy
        .on_packets(acked.into_iter(), lost.into_iter(), at)
}

/// Which link path the ECN counts of an ACK frame are for.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct EcnCountsTaken {
    /// A link path with marked packets outstanding took them for validation,
    /// regardless of the outcome.
    pub(super) validated: bool,
    /// The active link path has not started to mark: what they increased by
    /// is of link paths before it, and is not to count against it later.
    pub(super) before_active: bool,
    /// A link path keeps count of marked packets acknowledged late, which
    /// ends once the counts are the base of later ones.
    pub(super) late_elsewhere: bool,
}

pub(super) struct RecoveryFacts<'a, I, P, S> {
    pub(super) packet: &'a DispatchFacts<I, P>,
    /// The active link path, if its logical path sends application data.
    pub(super) active: Option<P>,
    pub(super) ack: AckCongestionFacts<I>,
    pub(super) packets: &'a AcknowledgedPackets<I, S, P>,
    pub(super) ranges: &'a [RangeInclusive<PacketNumber>],
    pub(super) ack_delay: Duration,
    pub(super) peer: RecoveryPeerLimits,
    pub(super) backoff_resets: bool,
}

/// What one recovery layer leaves once it settled an ACK: the losses it
/// declared, handed back after the delivered frames.
pub(super) struct SettledRecovery<I, P> {
    pub(super) deferred: Option<DeferredLoss<I, P>>,
}

pub(super) struct DeferredLoss<I, P> {
    pub(super) identifier: P,
    pub(super) batch: DeclaredBatch<I>,
    pub(super) acked_sizes: Vec<usize>,
}

type FactsOf<'a, T, P, S> = RecoveryFacts<'a, InstantOf<T>, LinkPathIdentifierOf<T, P>, S>;
type SettledOf<T, P> = SettledRecovery<InstantOf<T>, LinkPathIdentifierOf<T, P>>;

pub(super) fn settle_recovery<T, P, C, S, Ls>(
    needs: &mut impl AckRecoveryPhases<T, P>,
    facts: &FactsOf<'_, T, P, C>,
    ecn_taken: &mut EcnCountsTaken,
) -> Option<SettledOf<T, P>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    EventsOf<T, P>: 'static,
    S: 'static,
    Ls: Clone + 'static,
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
    let settled = needs.with_loss_detection(|detection| {
        Some(RecoveryAck::take(
            detection.0.get_mut(space)?,
            at,
            facts.ranges,
            &facts.packets.newly_marked,
            facts.packets.late_marked,
        ))
    })?;
    let (identifier, loss_facts) = needs.with_sample(
        |AckRecoverySample {
             path,
             link,
             link_limit,
             thresholds,
             rtt,
             state,
             pmtu,
         }| {
            let identifier = P::link_path_identifier(&path, &link);
            // The recovery that took the largest packet by its number gets the
            // sample: its record names the link path that sent it even after
            // the recovery moved, and another recovery may serve that one now.
            let rtt_sampled = if let Some(sent_at) = facts.packets.largest_sent
                && facts.packets.eliciting
                && settled.newly_acknowledges(facts.ack.largest)
                && let Some(sample) = RttSample::new(
                    sent_at,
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
        },
    );
    let newly_acked = settled.newly_acked();
    // A replacement can share the recorded link path with a recovery that
    // moved. Skip the set when this recovery took every newly ACKed packet.
    let sent_numbers = facts
        .packets
        .acknowledged
        .iter()
        .filter(|r| matches!(r.state, SentPacketState::Sent(_)))
        .map(|r| r.number);
    let own_numbers = (!settled.acked_numbers().eq(sent_numbers))
        .then(|| settled.acked_numbers().collect::<BTreeSet<_>>());
    let (batch, window, mut pmtu_changed) = needs.with_settle(
        |AckRecoverySettle {
             mut congestion,
             state,
             pmtu,
             ecn,
             detection,
         }| {
            let detection = detection
                .0
                .get_mut(space)
                .expect("the ACK's recovery space is still live");
            if facts.packets.late_marked {
                // not those this recovery sent before it moved here
                let elsewhere = facts
                    .packets
                    .late_marked_elsewhere(&identifier)
                    .filter(|number| !settled.lost_here(*number));
                ecn.on_late_elsewhere(space, elsewhere.count() as u64, facts.packets.late_ce);
            }
            // The active link path, and one with marked packets outstanding,
            // are given the counts of this frame or of a later one.
            let left = !ecn.marks_for(space)
                && facts
                    .active
                    .as_ref()
                    .is_some_and(|active| *active != identifier);
            let validated = facts
                .packets
                .ecn_counts
                .filter(|_| !ecn_taken.validated && ecn.marks_for(space));
            let ecn_counts = if let Some(counts) = validated {
                ecn_taken.validated = true;
                EcnCountsHere::Validate(counts)
            } else if left
                && ecn.outcome() != EcnValidationOutcome::Failed
                && let Some(ce) = facts.packets.late_ce.filter(|ce| *ce > 0)
                && let Some(late) = settled.late_ce(ce, facts.packets.late_marked_numbers())
            {
                // not counted again if the link path becomes active again
                ecn.on_late_elsewhere(space, late.marks, Some(ce));
                EcnCountsHere::LateCe(late)
            } else {
                EcnCountsHere::Elsewhere
            };
            ecn_taken.before_active |= facts.packets.ecn_counts.is_some()
                && !ecn.started_marking()
                && facts.active.as_ref() == Some(&identifier);
            ecn_taken.late_elsewhere |= ecn.late_elsewhere(space) > 0;
            let newly_marked = settled.newly_marked();
            // The permits left are those given before this ACK: what it shows
            // below can give one again.
            if newly_acked {
                state.clear_probe_permits();
            }
            let result = congestion.lend(|mut access| {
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
        },
    );
    let (deferred, metrics) = needs.with_conclude(
        |::nitori_driver::nitori_hetero::list_pat![rtt, state, pmtu, pto]| {
            if batch.as_ref().is_some_and(|batch| batch.persistent) {
                rtt.0.on_persistent_congestion();
            }
            if newly_acked && facts.backoff_resets {
                pto.reset_backoff();
            }
            let metrics = facts.ack.report_metrics.then(|| {
                let estimate = rtt.0.estimate();
                RecoveryMetrics {
                    min_rtt: estimate.min,
                    smoothed_rtt: estimate.smoothed,
                    latest_rtt: estimate.latest,
                    rtt_variance: estimate.variation,
                    congestion_window: window,
                    bytes_in_flight: state.bytes_in_flight(),
                }
            });
            let on_link = facts.packets.acknowledged.iter().filter(|r| match r.state {
                SentPacketState::Sent(_) => own_numbers
                    .as_ref()
                    .is_none_or(|numbers| numbers.contains(&r.number)),
                // Only the journal covers all late ACKs. The ECN lookup
                // requires a late marked packet, and loss detection never
                // keeps PMTU probes for congestion control.
                SentPacketState::Lost { .. } => r.link_path == identifier,
                SentPacketState::Sealed => false,
            });
            for probe in on_link.clone().filter(|r| r.pmtu_probe) {
                state.pmtu_probe_settled(probe.bytes);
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
        },
    );
    needs.recovery_changed();
    if pmtu_changed {
        needs.pmtu_deadline_changed();
        needs.pmtu_concluded();
    }
    if facts.ack.report_metrics {
        needs.with_events(|events| {
            let Some(events) = events.active() else {
                return;
            };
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
        });
    }
    Some(SettledRecovery { deferred })
}
