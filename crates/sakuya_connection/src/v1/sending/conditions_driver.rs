//! Update the live path conditions before making a datagram plan.

use crate::{
    clock::InstantOf,
    send_strategy::{DatagramLimits, LinkPathRoleKind},
    v1::{
        Choices,
        amplification::AntiAmplification,
        confirmation::HandshakeConfirmation,
        link::LinkFacts,
        pmtu_probe::PendingPmtuProbe,
        recovery::{
            CongestionAllowance, LinkPathCongestionState, datagram_limits,
            max_datagram_size_in_use, refill, timeout_driver::RecoveryPeerLimits,
        },
    },
};
use sakuya_link::Link;
use sakuya_recovery_v1::{
    congestion::{CongestionContext, CongestionController},
    pacing::Pacer,
    pmtu::PmtuPolicy,
    rtt::RttEstimate,
};

pub struct DatagramConditions<L> {
    pub link: L,
    pub limits: DatagramLimits,
}

pub struct EvaluateDatagramNeeds<L> {
    pub link: L,
    pub ceiling: Option<usize>,
    pub peer: Option<usize>,
    pub credit: Option<u64>,
    pub role: LinkPathRoleKind,
    pub confirmed: HandshakeConfirmation,
}

impl<L: Link> EvaluateDatagramNeeds<L> {
    pub fn new(
        link: &L,
        facts: &LinkFacts,
        amplification: &AntiAmplification,
        peer: RecoveryPeerLimits,
        role: LinkPathRoleKind,
        confirmed: HandshakeConfirmation,
    ) -> Self {
        Self {
            link: link.clone(),
            ceiling: link.max_datagram_size().ok(),
            peer: peer.max_udp_payload,
            credit: amplification.credit(facts.validation),
            role,
            confirmed,
        }
    }
}

pub struct MeasuredDatagram {
    pub conclusion: usize,
    allowance: CongestionAllowance,
    pub probe: Option<usize>,
    pub congestion_changed: bool,
    pub pmtu_changed: bool,
}

/// Measure the selected link's PMTU and decide whether a probe is due.
fn measure_pmtu<T: Choices>(
    path: &EvaluateDatagramNeeds<T::Link>,
    policy: &mut impl PmtuPolicy<T::Link>,
    state: &LinkPathCongestionState<InstantOf<T>>,
) -> (usize, Option<usize>, bool) {
    let ceiling = datagram_limits(path.ceiling, path.peer, None, None).probe_ceiling();
    let pmtu_changed = policy.on_datagram_start(&path.link, ceiling);
    let probe = PendingPmtuProbe::wanted(
        path.role,
        path.confirmed,
        || {
            let size = policy.probe_size();
            debug_assert!(size.is_none_or(|size| ceiling.is_some_and(|limit| size <= limit)));
            size
        },
        state.pmtu_probe_awaited(),
    );
    let conclusion = policy.conclusion();
    (conclusion, probe, pmtu_changed)
}

fn measure_allowance<T: Choices>(
    path: &EvaluateDatagramNeeds<T::Link>,
    now: InstantOf<T>,
    (conclusion, probe, pmtu_changed): (usize, Option<usize>, bool),
    state: &mut LinkPathCongestionState<InstantOf<T>>,
    rtt: RttEstimate,
    access: &mut (impl CongestionController<InstantOf<T>> + Pacer<InstantOf<T>>),
) -> MeasuredDatagram {
    let size = max_datagram_size_in_use(conclusion, path.peer, path.ceiling);
    let context = CongestionContext {
        now,
        bytes_in_flight: state.bytes_in_flight(),
        rtt,
        rtt_sampled: false,
        max_datagram_size: size,
    };
    let mut congestion_changed = state.on_max_datagram_size(
        access,
        size,
        path.confirmed == HandshakeConfirmation::Confirmed,
        &context,
    );
    congestion_changed |= refill(access, now, &rtt, size);
    let allowance = CongestionAllowance {
        window_left: state.window_left(access),
        pacing_allowance: access.allowance(),
        pacing_release_pending: access.next_release().is_some(),
        probe_permits: state.probe_permits(),
    };
    MeasuredDatagram {
        conclusion,
        allowance,
        probe,
        congestion_changed,
        pmtu_changed,
    }
}

/// Publish the probe selected during measurement after the policy reactions.
pub fn evaluate_datagram<L: Link>(
    path: EvaluateDatagramNeeds<L>,
    measured: Option<MeasuredDatagram>,
    pending: &mut PendingPmtuProbe,
) -> DatagramConditions<L> {
    let wanted = measured.as_ref().and_then(|m| m.probe);
    if pending.size() != wanted {
        let _changed = pending.set(wanted);
    }
    let recovery = measured.map(|m| (m.conclusion, m.allowance)).or_else(|| {
        (path.role == LinkPathRoleKind::Candidate)
            .then_some((DatagramLimits::MINIMUM, CongestionAllowance::UNCONTROLLED))
    });
    DatagramConditions {
        link: path.link,
        limits: datagram_limits(path.ceiling, path.peer, path.credit, recovery),
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_send_condition_reads {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty, $facts:ident, $viable:ident)) => {
        $($callback)+! { $($state)* => [
            scoped [$facts] [$crate::v1::sending::conditions_driver::EvaluateDatagramNeeds<
                <$choices as $crate::clock::ConnectionChoices>::Link
            >] on [$crate::kind::LinkPath<$choices,$parts>] {
                |root,at,_context| {
                    let root = root.into_parts();
                    use ::nitori_driver::driver::child_key_step;
                    type Root = $crate::kind::Connection<$choices,$parts>;
                    type Path = $crate::kind::LogicalPath<$choices,$parts>;
                    type Link = $crate::kind::LinkPath<$choices,$parts>;
                    let path = child_key_step::<Root,Path,_>(at.route())?;
                    let over = child_key_step::<Path,Link,_>(path.below)?.key;
                    let ::nitori_driver::nitori_hetero::list_pat![_, entries, paths] = root.children();
                    let path = paths.get(paths.find(path.key)?)?;
                    let ::nitori_driver::nitori_hetero::list_pat![links] = path.children();
                    let path = links.get(links.find(over)?)?;
                    let entry = entries.get(entries.find(over)?)?;
                    Some($crate::v1::sending::conditions_driver::EvaluateDatagramNeeds::new(
                        &entry.data.link_clone.0, &entry.data.link_facts, &entry.data.anti_amplification,
                        root.data.recovery_peer_limits, path.data.role.kind(), root.data.handshake_confirmation,
                    ))
                }
            }
            scoped [$viable] [bool] on [$crate::kind::LinkPath<$choices,$parts>] {
                |root,_at,_context| {

                    use $crate::role::LinkPathRole;
                    let ::nitori_driver::nitori_hetero::list_pat![_, entries, paths] = root.children();
                    Some(paths.iter().any(|(_,path)| {
                        let ::nitori_driver::nitori_hetero::list_pat![links] = path.children();
                        links.iter().any(|(over,link)| match link.data.role {
                            LinkPathRole::Candidate => true,
                            LinkPathRole::Active => {
                                let Some(entry) = entries.find(over).and_then(|i| entries.get(i)) else { return false };
                                let ::nitori_driver::nitori_hetero::list_pat![recovery] = link.children();
                                $crate::v1::sending::conditions_driver::supports_minimum::<$choices,_>(
                                    &entry.data.link_clone.0, recovery.as_ref().map(|r| &r.data.pmtu)
                                )
                            }
                            _ => false,
                        })
                    }))
                }
            }
        ] }
    };
}

pub fn supports_minimum<T: Choices, M: PmtuPolicy<T::Link>>(
    link: &T::Link,
    recovery: Option<&crate::v1::recovery::pmtu_driver::RecoveryPmtu<M, InstantOf<T>>>,
) -> bool {
    link.max_datagram_size()
        .ok()
        .is_none_or(|n| n >= DatagramLimits::MINIMUM)
        && recovery.is_none_or(|pmtu| pmtu.policy.conclusion() >= DatagramLimits::MINIMUM)
}

use crate::{
    clock::LinkIdOf,
    share::{LogicalPathKeys, PathKey},
    v1::{
        ecn::LinkPathEcnState,
        recovery::{
            CongestionPartOf, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
            congestion_driver::{RecoveryMember, lend_congestion},
            driver::{ConnectionRecoveryFactory, RecoveryRtt},
            pmtu_driver::RecoveryPmtu,
        },
    },
};
use sakuya_recovery_v1::{factory::LendCongestion, rtt::RttEstimator};

pub struct SendRecoveryState<'a, T: Choices, P: LogicalPathKeys> {
    pub rtt: &'a RecoveryRtt<RttOf<T, P>>,
    pub pmtu: &'a mut RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
    pub flight: &'a mut LinkPathCongestionState<InstantOf<T>>,
    pub ecn: &'a mut LinkPathEcnState<InstantOf<T>>,
}

pub struct SendRecoveryFields<'a, T: Choices, P: LogicalPathKeys> {
    pub factory: &'a mut ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>,
    pub path: PathKey<P>,
    pub over: LinkIdOf<T>,
    pub members: Vec<RecoveryMember<'a, T, P>>,
    pub state: SendRecoveryState<'a, T, P>,
}

impl<T: Choices, P: LogicalPathKeys> SendRecoveryFields<'_, T, P>
where
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    /// Apply the PMTU and congestion policies before reporting their changes.
    ///
    /// The caller reports congestion changes before PMTU changes.
    pub fn measure(
        mut self,
        path: &EvaluateDatagramNeeds<T::Link>,
        now: InstantOf<T>,
    ) -> MeasuredDatagram {
        // PMTU is consulted before borrowing the congestion controller.
        let pmtu = measure_pmtu::<T>(path, &mut self.state.pmtu.policy, self.state.flight);
        lend_congestion::<T, P, _>(
            self.factory,
            &self.path,
            &self.over,
            &mut self.members,
            |mut access| {
                measure_allowance::<T>(
                    path,
                    now,
                    pmtu,
                    self.state.flight,
                    self.state.rtt.0.estimate(),
                    &mut access,
                )
            },
        )
    }
    pub fn remove_retired<S>(
        mut self,
        removed: Vec<sakuya_recovery_v1::congestion::RemovedPacket<S>>,
        now: InstantOf<T>,
        peer: Option<usize>,
        ceiling: Option<usize>,
    ) where
        RecoveryFactoryOf<T, P>:
            for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, SentState = S>,
    {
        let state = self.state;
        for packet in &removed {
            state.flight.remove_in_flight(packet.bytes);
        }
        let context = CongestionContext {
            now,
            bytes_in_flight: state.flight.bytes_in_flight(),
            rtt: state.rtt.0.estimate(),
            rtt_sampled: false,
            max_datagram_size: max_datagram_size_in_use(
                state.pmtu.policy.conclusion(),
                peer,
                ceiling,
            ),
        };
        lend_congestion::<T, P, _>(
            self.factory,
            &self.path,
            &self.over,
            &mut self.members,
            |mut access| access.on_removed(removed.into_iter(), &context),
        );
    }
    pub fn settle_probes(self, probes: Vec<usize>, now: InstantOf<T>) -> bool {
        super::give_up_driver::settle_unsent_probes::<T, P>(
            self.state.flight,
            self.state.pmtu,
            probes,
            now,
        )
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_send_recovery_fields {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty, $plan:ident)) => {
        $($callback)+! { $($state)* => [
            scoped [$plan] [Option<$crate::v1::sending::conditions_driver::SendRecoveryFields<'a,$choices,$parts>>]
                on [$crate::kind::LinkPath<$choices,$parts>] {
                |root,at,_context| {
                    let root = root.into_parts();
                    use ::nitori_driver::driver::child_key_step;
                    type Root=$crate::kind::Connection<$choices,$parts>;
                    type Path=$crate::kind::LogicalPath<$choices,$parts>;
                    type Link=$crate::kind::LinkPath<$choices,$parts>;
                    let path=child_key_step::<Root,Path,_>(at.route())?;
                    let over=child_key_step::<Path,Link,_>(path.below)?.key;
                    let ::nitori_driver::nitori_hetero::list_pat![_,_,paths]=root.children.into_mut();
                    let mut members=Vec::new();
                    let mut selected=None;
                    for (key,path_node) in paths.iter_mut() {
                        let ::nitori_driver::nitori_hetero::list_pat![links]=path_node.children.into_mut();
                        for (id,link) in links.iter_mut() {
                            let ::nitori_driver::nitori_hetero::list_pat![recovery]=link.children.into_mut();
                            let Some(recovery)=recovery.as_mut() else { continue };
                            let r=recovery.data;
                            members.push(::nitori_driver::nitori_hetero::list![key.clone(),id.clone(),&mut r.congestion,&r.rtt]);
                            if key==path.key && id==over {
                                selected=Some($crate::v1::sending::conditions_driver::SendRecoveryState {
                                    flight:&mut r.link_path_congestion, pmtu:&mut r.pmtu, ecn:&mut r.ecn, rtt:&r.rtt,
                                });
                            }
                        }
                    }
                    // A candidate can send before it has a recovery child.
                    Some(selected.map(|state| $crate::v1::sending::conditions_driver::SendRecoveryFields {
                        factory:&mut root.data.recovery_factory, path:path.key.clone(), over:over.clone(),
                        members,state,
                    }))
                }
            }
        ] }
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_evaluate_datagram {
    ($phases:expr,$now:expr) => {{
        let phases = &mut *$phases;
        phases.path_facts(|path| path).and_then(|path| {
            let measured = phases
                .send_recovery(|recovery| recovery.map(|recovery| recovery.measure(&path, $now)))
                .expect("the live send path must lend its optional recovery fields");
            // A successful measurement just resolved the recovery in this batch.
            if let Some(m) = &measured {
                if m.congestion_changed {
                    phases
                        .congestion_deadline_changed(|mut r| r.fire(path.peer))
                        .flatten()
                        .expect("the live node must lend its congestion_deadline_changed reaction");
                    phases
                        .congestion_changed(|mut r| r.fire(()))
                        .flatten()
                        .expect("the live node must lend its congestion_changed reaction");
                }
                if m.pmtu_changed {
                    phases
                        .pmtu_deadline_changed(|mut r| r.fire(()))
                        .flatten()
                        .expect("the live node must lend its pmtu_deadline_changed reaction");
                    phases
                        .pmtu_concluded(|mut r| r.fire(()))
                        .flatten()
                        .expect("the live node must lend its pmtu_concluded reaction");
                }
            }
            phases.pending_pmtu(|pending| {
                $crate::v1::sending::conditions_driver::evaluate_datagram(path, measured, pending)
            })
        })
    }};
}
