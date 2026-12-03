//! Rebuild the client link's recovery state after it accepts a Retry.

use core::time::Duration;

use nitori_driver::need::{EmptyPos, Mut, View};
use sakuya_recovery_v1::{
    factory::{LendCongestion, RecoveryFactory},
    loss_detection::LossDetectionState,
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    share::LogicalPathKeys,
    v1::{
        Choices, ecn::LinkPathEcnState, loss_detection::driver::RecoveryLossDetection,
        pto::ProbeTimeout,
    },
};

use super::{
    CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
    pmtu_driver::RecoveryPmtu,
    timeout_driver::RecoveryPeerLimits,
};

pub type RecoveryState<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
    Mut<RecoveryRtt<RttOf<T, P>>>,
    Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
    Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
    Mut<LinkPathCongestionState<InstantOf<T>>>,
    Mut<RecoveryLossDetection<T, P>>,
    Mut<ProbeTimeout<InstantOf<T>>>,
    Mut<LinkPathEcnState<InstantOf<T>>>,
];
/// The current logical path's link entry and its optional recovery child.
pub trait RestartLinkRecovery<T: Choices, P: LogicalPathKeys + 'static>
where
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    fn link(&mut self, over: &LinkIdOf<T>) -> Option<T::Link>;
    fn peer(&mut self) -> RecoveryPeerLimits;
    fn with_state<R>(
        &mut self,
        over: &LinkIdOf<T>,
        run: impl FnOnce(View<'_, RecoveryState<T, P>, EmptyPos>) -> R,
    ) -> Option<R>;
    fn loss_time(&mut self, over: &LinkIdOf<T>, peer: RecoveryPeerLimits);
    fn probe_timeout(&mut self, over: &LinkIdOf<T>, peer: RecoveryPeerLimits);
    fn pmtu_deadline(&mut self, over: &LinkIdOf<T>);
    fn congestion_deadline(&mut self, over: &LinkIdOf<T>, limit: Option<usize>);
    fn pmtu_concluded(&mut self, over: &LinkIdOf<T>);
    fn congestion_changed(&mut self, over: &LinkIdOf<T>);
}

/// Recreate the current link's recovery state in place and refresh its timers.
/// Packet numbering and send journals belong to the logical path.
pub fn restart_link_recovery<T, P>(
    phases: &mut impl RestartLinkRecovery<T, P>,
    over: &LinkIdOf<T>,
    initial_rtt: Option<Duration>,
) where
    T: Choices,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    let Some(link) = phases.link(over) else {
        return;
    };
    let peer = phases.peer();
    let restarted = phases.with_state(over, |state| {
        reset_recovery_state::<T, P>(state, &link, initial_rtt);
    });
    if restarted.is_none() {
        return;
    }
    phases.loss_time(over, peer);
    phases.probe_timeout(over, peer);
    phases.pmtu_deadline(over);
    phases.congestion_deadline(over, peer.max_udp_payload);
    phases.pmtu_concluded(over);
    phases.congestion_changed(over);
}

pub(in crate::v1) fn reset_recovery_state<T, P>(
    state: View<'_, RecoveryState<T, P>, EmptyPos>,
    link: &T::Link,
    initial_rtt: Option<Duration>,
) where
    T: Choices,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    let ::nitori_driver::nitori_hetero::list_pat![
        factory, rtt, congestion, pmtu, flight, detections, pto, ecn
    ] = state;
    let (new_rtt, new_congestion, new_pmtu) = factory.0.create(link, initial_rtt);
    rtt.0 = new_rtt;
    congestion.0 = new_congestion;
    pmtu.policy = new_pmtu;
    *flight = LinkPathCongestionState::new();
    for (_, detection) in detections.0.iter_mut() {
        *detection = LossDetectionState::new();
    }
    *pto = ProbeTimeout::new();
    *ecn = LinkPathEcnState::new();
}
