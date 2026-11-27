//! Rebuild the client link's recovery state after it accepts a Retry.

use core::time::Duration;

use frunk_core::{HList, hlist_pat};
use nitori_driver::need::{
    At, Cap, Members, Mut, OneAtATime, OwnKey, Plus, PlusView, Pos, Ref, Under,
};
use sakuya_recovery_v1::{
    factory::{LendCongestion, RecoveryFactory},
    loss_detection::LossDetectionState,
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    role::LinkPathRole,
    share::LogicalPathKeys,
    v1::{
        Choices,
        component_events::{CongestionChanged, PmtuConcluded},
        confirmation::HandshakeConfirmation,
        ecn::LinkPathEcnState,
        link::LinkClone,
        loss_detection::{driver::RecoveryLossDetection, timer::LossTimeChanged},
        pto::{ProbeTimeout, driver::ProbeTimeoutInputsChanged},
        spaces::driver::PacketNumbers,
    },
};

use super::{
    CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
    pacing_driver::CongestionDeadlineChanged,
    pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
    timeout_driver::RecoveryPeerLimits,
};

type Entries<T> = At<
    HandshakeConfirmation,
    Under<
        HandshakeConfirmation,
        HList![
            OwnKey<LinkIdOf<T>>,
            Ref<LinkClone<<T as ConnectionChoices>::Link>>
        ],
    >,
>;
type RecoveryKey<T> = At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>;
type RecoveryState<T, P> = HList![
    Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
    Mut<RecoveryRtt<RttOf<T, P>>>,
    Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
    Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
    Mut<LinkPathCongestionState<InstantOf<T>>>,
    Mut<RecoveryLossDetection<T, P>>,
    Mut<ProbeTimeout<InstantOf<T>>>,
    Mut<LinkPathEcnState<InstantOf<T>>>,
];
type RecoverySteps<T, P> = HList![
    RecoveryKey<T>, RecoveryState<T, P>, Cap<LossTimeChanged>, Cap<ProbeTimeoutInputsChanged>,
    Cap<PmtuDeadlineChanged>, Cap<CongestionDeadlineChanged>, Cap<PmtuConcluded>, Cap<CongestionChanged>,
];
type Recoveries<T, P> =
    Under<PacketNumbers, OneAtATime<At<RecoveryRtt<RttOf<T, P>>, Plus<RecoverySteps<T, P>>>>>;
type Restart<T, P> = HList![Entries<T>, Ref<RecoveryPeerLimits>, Recoveries<T, P>];

/// The matching link entry, recovery state and its deadline updates.
pub type RestartLinkRecovery<T, P> = Plus<Restart<T, P>>;

/// Recreate the current link's recovery state in place and refresh its timers.
/// Packet numbering and send journals belong to the logical path.
pub fn restart_link_recovery<T, P, I: Pos>(
    mut needs: PlusView<'_, Restart<T, P>, I>,
    over: &LinkIdOf<T>,
    initial_rtt: Option<Duration>,
) where
    T: Choices,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    let link = {
        let entries = needs.take::<Entries<T>, _>();
        let Some((_, hlist_pat![_, link])) =
            entries.iter().find(|(_, hlist_pat![id, _])| id == over)
        else {
            return;
        };
        link.0.clone()
    };
    let peer = *needs.take::<Ref<RecoveryPeerLimits>, _>();
    needs
        .take::<Recoveries<T, P>, _>()
        .for_each_mut(|_, mut needs| {
            if &needs.take::<RecoveryKey<T>, _>() != over {
                return;
            }
            {
                let hlist_pat![factory, rtt, congestion, pmtu, flight, detections, pto, ecn] =
                    needs.take::<RecoveryState<T, P>, _>();
                let (new_rtt, new_congestion, new_pmtu) = factory.0.create(&link, initial_rtt);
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
            needs.take::<Cap<LossTimeChanged>, _>().fire(peer);
            needs.take::<Cap<ProbeTimeoutInputsChanged>, _>().fire(peer);
            needs.take::<Cap<PmtuDeadlineChanged>, _>().fire(());
            needs
                .take::<Cap<CongestionDeadlineChanged>, _>()
                .fire(peer.max_udp_payload);
            needs.take::<Cap<PmtuConcluded>, _>().fire(());
            needs.take::<Cap<CongestionChanged>, _>().fire(());
        });
}
