//! Remove a discarded packet space from a link's recovery.

use core::marker::PhantomData;

use nitori_driver::{
    id::Numbered,
    need::{LentClock, Pos, View},
    react::{Reaction, ReactionPoint},
};
use sakuya_link::Link;
use sakuya_recovery_v1::{
    congestion::{CongestionContext, CongestionController, RemovedPacket},
    factory::LendCongestion,
    pmtu::PmtuPolicy,
    rtt::RttEstimator,
};

use crate::{
    clock::InstantOf,
    kind,
    share::LogicalPathKeys,
    v1::{
        Choices, ecn::LinkPathEcnState, link::LinkClone,
        loss_detection::driver::RecoveryLossDetection, pto::ProbeTimeout,
        spaces::retirement_driver::RetiringSpace,
    },
};

use super::{
    CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    congestion_driver::SelectedCongestion,
    driver::RecoveryRtt,
    max_datagram_size_in_use,
    pmtu_driver::RecoveryPmtu,
    projection::{RecoveryNeeds, RecoveryProjection, RecoveryView},
    timeout_driver::RecoveryPeerLimits,
};

/// Retire an Initial or Handshake packet number space from this recovery.
#[derive(Numbered)]
pub struct RetireRecoverySpace;

impl ReactionPoint for RetireRecoverySpace {
    type Payload<'a> = (RetiringSpace, RecoveryPeerLimits);
}

/// Remove rejected 0-RTT packets from this recovery's application data space.
#[derive(Numbered)]
pub struct RemoveRejectedEarlyData;

impl ReactionPoint for RemoveRejectedEarlyData {
    type Payload<'a> = RecoveryPeerLimits;
}

type RetirementComposition<T, P, Q> = fn() -> (T, P, Q);

/// Remove retired or rejected packets from loss detection and release their bytes in flight.
pub struct RemoveRecoverySpace<T, P, S, Ls, Q> {
    choices: PhantomData<RetirementComposition<T, P, Q>>,
    packet_states: PhantomData<fn() -> (S, Ls)>,
}

/// The recovery, congestion, clock, and link fields borrowed while removing packets.
#[doc(hidden)]
pub struct Remove<'a, T: Choices, P: LogicalPathKeys>
where
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    /// The packet-space loss detection state.
    pub losses: &'a mut RecoveryLossDetection<T, P>,
    /// The selected recovery's bytes in flight.
    pub state: &'a mut LinkPathCongestionState<InstantOf<T>>,
    /// The selected recovery's probe timeout.
    pub pto: &'a mut ProbeTimeout<InstantOf<T>>,
    /// The selected recovery's ECN state.
    pub ecn: &'a mut LinkPathEcnState<InstantOf<T>>,
    /// The selected recovery's RTT estimator.
    pub rtt: &'a RecoveryRtt<RttOf<T, P>>,
    /// The selected recovery's path MTU policy.
    pub pmtu: &'a RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
    /// Congestion state selected for packet removal.
    pub congestion: SelectedCongestion<'a, T, P>,
    /// The clock of the current batch.
    pub clock: &'a LentClock<T::Clock>,
    /// The transport link underneath this recovery.
    pub link: &'a LinkClone<T::Link>,
}

/// The short borrows and notifications used to retire packets from a recovery layer.
pub trait RetirementPhases<T: Choices<Clock: 'static>, P: LogicalPathKeys + 'static>
where
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    /// Borrow the packet removal fields, returning `None` when their projection cannot be resolved.
    fn remove<R>(&mut self, use_fields: impl for<'a> FnOnce(Remove<'a, T, P>) -> R) -> Option<R>;
    /// Notify loss detection that removing packets may have changed the next loss time.
    fn loss_time(&mut self, peer: RecoveryPeerLimits);
    /// Refresh the congestion deadline with the peer's UDP payload limit, if known.
    fn congestion_deadline(&mut self, limit: Option<usize>);
    /// Notify listeners after the congestion controller processes the removed bytes in flight.
    fn congestion_changed(&mut self);
    /// Recompute the probe timeout after removing rejected early data using the supplied peer limits.
    fn probe_timeout(&mut self, peer: RecoveryPeerLimits);
}

enum Removal {
    Retired(RetiringSpace),
    RejectedEarlyData,
}

impl<T, P, S, Ls, Q> Reaction<RetireRecoverySpace> for RemoveRecoverySpace<T, P, S, Ls, Q>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    Q: RecoveryProjection<kind::Recovery<T, P>, Self>,
    for<'a> RecoveryView<'a, Q, kind::Recovery<T, P>, Self>: RetirementPhases<T, P>,
    S: 'static,
    Ls: 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    type Needs = RecoveryNeeds<Q, kind::Recovery<T, P>, Self>;

    fn run<I: Pos>(
        mut needs: View<'_, Self::Needs, I>,
        (space, peer): (RetiringSpace, RecoveryPeerLimits),
    ) {
        Self::remove(&mut needs, Removal::Retired(space), peer);
    }
}

impl<T, P, S, Ls, Q> Reaction<RemoveRejectedEarlyData> for RemoveRecoverySpace<T, P, S, Ls, Q>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    Q: RecoveryProjection<kind::Recovery<T, P>, Self>,
    for<'a> RecoveryView<'a, Q, kind::Recovery<T, P>, Self>: RetirementPhases<T, P>,
    S: 'static,
    Ls: 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    type Needs = RecoveryNeeds<Q, kind::Recovery<T, P>, Self>;

    fn run<I: Pos>(mut phases: View<'_, Self::Needs, I>, peer: RecoveryPeerLimits) {
        Self::remove(&mut phases, Removal::RejectedEarlyData, peer);
        phases.probe_timeout(peer);
    }
}

impl<T, P, S, Ls, Q> RemoveRecoverySpace<T, P, S, Ls, Q>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    Q: RecoveryProjection<kind::Recovery<T, P>, Self>,
    for<'a> RecoveryView<'a, Q, kind::Recovery<T, P>, Self>: RetirementPhases<T, P>,
    S: 'static,
    Ls: 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    fn remove(phases: &mut impl RetirementPhases<T, P>, cause: Removal, peer: RecoveryPeerLimits) {
        let Some(Some(changed)) = phases.remove(|fields| {
            let Remove {
                losses,
                state,
                pto,
                ecn,
                rtt,
                pmtu,
                mut congestion,
                clock,
                link,
            } = fields;
            let mut retired;
            let detection = match cause {
                Removal::Retired(space) => {
                    let detection = space.take(&mut losses.0)?;
                    pto.reset_backoff();
                    ecn.on_space_retired(space.kind());
                    retired = detection;
                    &mut retired
                }
                Removal::RejectedEarlyData => {
                    ecn.on_zero_rtt_rejected();
                    &mut losses.0.application_data
                }
            };
            let removed: Vec<_> = detection
                .take_all()
                .filter_map(|packet| {
                    let charge = packet.in_flight?;
                    state.remove_in_flight(charge.bytes);
                    Some(RemovedPacket {
                        bytes: charge.bytes,
                        sent_state: charge.sent_state,
                    })
                })
                .collect();
            if removed.is_empty() {
                Some(false)
            } else {
                let context = CongestionContext {
                    now: clock.now(),
                    bytes_in_flight: state.bytes_in_flight(),
                    rtt: rtt.0.estimate(),
                    rtt_sampled: false,
                    max_datagram_size: max_datagram_size_in_use(
                        pmtu.policy.conclusion(),
                        peer.max_udp_payload,
                        link.0.max_datagram_size().ok(),
                    ),
                };
                congestion.lend(|mut access| {
                    access.on_removed(removed.into_iter(), &context);
                });
                Some(true)
            }
        }) else {
            return;
        };
        phases.loss_time(peer);
        if changed {
            phases.congestion_deadline(peer.max_udp_payload);
            phases.congestion_changed();
        }
    }
}
