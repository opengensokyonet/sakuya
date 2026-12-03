//! Update the live path conditions before making a datagram plan.

use crate::{
    clock::InstantOf,
    role::LinkPathRole,
    send_strategy::{DatagramLimits, LinkPathRoleKind},
    v1::{
        Choices,
        amplification::AntiAmplification,
        confirmation::HandshakeConfirmation,
        link::{LinkClone, LinkFacts},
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
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty, $facts:ident, $viable:ident)) => {
        $crate::__v1_bind_path_inputs! {
            $q, $choices, $parts;
            SendDatagramInputs on Link: [List![
                OwnKey<LinkIdOf<Choices>>, Ref<RecoveryPeerLimits>,
                Ref<LinkPathRole<InstantOf<Choices>>>, Ref<HandshakeConfirmation>,
                Under<HandshakeConfirmation, List![Ref<LinkClone<Transport>>, Ref<LinkFacts>, Ref<AntiAmplification>]>,
            ]];
            SendViabilityInputs on Link: [List![
                Under<HandshakeConfirmation, Ref<LinkPathRole<InstantOf<Choices>>>>,
                Under<HandshakeConfirmation, Ref<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>>,
                Under<HandshakeConfirmation, Ref<LinkClone<Transport>>>,
            ]];
        }

        $crate::__v1_send_loan! {
            @filter $q, $crate::kind::LinkPath<$choices, $parts>; $facts from SendDatagramInputs;
            ['a => $crate::v1::sending::conditions_driver::EvaluateDatagramNeeds<
                <$choices as $crate::clock::ConnectionChoices>::Link
            >]
            |::nitori_driver::nitori_hetero::list_pat![over, peer, role, confirmed, entries], run| {
                let ::nitori_driver::nitori_hetero::list_pat![link, facts, credit] = entries.get(&over)?;
                Some(run($crate::v1::sending::conditions_driver::EvaluateDatagramNeeds::new(
                    &link.0, facts, credit, *peer, role.kind(), *confirmed,
                )))
            }
        }

        $crate::__v1_send_loan! {
            $q, $crate::kind::LinkPath<$choices, $parts>; $viable from SendViabilityInputs;
            ['a => bool]
            |::nitori_driver::nitori_hetero::list_pat![links, recoveries, entries], run| {
                run($crate::v1::sending::conditions_driver::has_viable_path::<$choices, $parts>(
                    &links, &recoveries, &entries,
                ))
            }
        }

        $($callback)+! { $($state)* => [] }
    };
}

type SendPmtuRows<'a, T, P> =
    KeyedView<'a, SendPathKey<T, P>, &'a RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>;

/// Test whether any path can sustain sending, including candidates still validating.
pub fn has_viable_path<T: Choices, P: LogicalPathKeys>(
    links: &KeyedView<'_, SendPathKey<T, P>, &LinkPathRole<InstantOf<T>>>,
    recoveries: &SendPmtuRows<'_, T, P>,
    entries: &KeyedView<'_, LinkIdOf<T>, &LinkClone<T::Link>>,
) -> bool {
    links.iter().any(|(key, role)| match role {
        LinkPathRole::Candidate => true,
        LinkPathRole::Active => {
            let list_pat![_, over] = key;
            let Some(link) = entries.get(over) else {
                return false;
            };
            supports_minimum::<T, _>(&link.0, recoveries.get(key).copied())
        }
        _ => false,
    })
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
            congestion_driver::{CongestionPeer, SelectedCongestion},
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
    pub congestion: SelectedCongestion<'a, T, P>,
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
        self.congestion.lend(|mut access| {
            measure_allowance::<T>(
                path,
                now,
                pmtu,
                self.state.flight,
                self.state.rtt.0.estimate(),
                &mut access,
            )
        })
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
        self.congestion
            .lend(|mut access| access.on_removed(removed.into_iter(), &context));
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

use nitori_driver::{
    need::KeyedView,
    nitori_hetero::{List, list_pat},
};

type SendRecoveryMember<'a, T, P> = List![
    &'a mut crate::v1::recovery::driver::RecoveryCongestion<CongestionPartOf<T, P>>,
    &'a RecoveryRtt<RttOf<T, P>>,
    &'a mut RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
    &'a mut LinkPathCongestionState<InstantOf<T>>,
    &'a mut LinkPathEcnState<InstantOf<T>>,
];

type SendPathKey<T, P> = List![PathKey<P>, LinkIdOf<T>];

type SendRecoveryMembers<'view, 'member, T, P> =
    KeyedView<'view, SendPathKey<T, P>, SendRecoveryMember<'member, T, P>>;

/// Keep the current recovery mutable and supply all peers in tree order.
#[doc(hidden)]
pub fn with_send_recovery<T: Choices, P: LogicalPathKeys, R>(
    factory: &mut ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>,
    mut members: SendRecoveryMembers<'_, '_, T, P>,
    run: impl for<'a> FnOnce(Option<SendRecoveryFields<'a, T, P>>) -> R,
) -> R {
    let (mut own, other) = members.split_own();
    let state = own.iter_mut().next().map(|(_, member)| {
        let list_pat![current, rtt, pmtu, flight, ecn] = &mut **member;
        let peers = other
            .iter()
            .map(|(list_pat![path, link], member)| {
                let list_pat![part, rtt, _, _, _] = *member;
                CongestionPeer {
                    path: path.clone(),
                    link: link.clone(),
                    part,
                    rtt,
                }
            })
            .collect();
        SendRecoveryFields {
            congestion: SelectedCongestion {
                factory,
                current,
                peers,
            },
            state: SendRecoveryState {
                flight,
                pmtu,
                ecn,
                rtt,
            },
        }
    });
    // A candidate can send before it has a recovery child.
    run(state)
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_send_recovery_fields {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty, $plan:ident)) => {
        $crate::__v1_bind_path_inputs! {
            $q, $choices, $parts;
            SendRecoveryInputs on Link: [List![
                Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<Choices, Protocol>>>,
                Under<HandshakeConfirmation, List![
                    Mut<RecoveryCongestion<CongestionPartOf<Choices, Protocol>>>,
                    Ref<RecoveryRtt<RttOf<Choices, Protocol>>>,
                    Mut<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
                    Mut<LinkPathCongestionState<InstantOf<Choices>>>,
                    Mut<LinkPathEcnState<InstantOf<Choices>>>,
                ]>,
            ]];
        }
        $crate::__v1_send_loan! {
            $q, $crate::kind::LinkPath<$choices, $parts>; $plan from SendRecoveryInputs;
            ['a => Option<$crate::v1::sending::conditions_driver::SendRecoveryFields<'a, $choices, $parts>>]
            |::nitori_driver::nitori_hetero::list_pat![factory, members], run| {
                $crate::v1::sending::conditions_driver::with_send_recovery::<$choices, $parts, _>(factory, members, run)
            }
        }
        $($callback)+! { $($state)* => [] }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_evaluate_datagram {
    ($phases:expr,$now:expr) => {{
        let phases = &mut *$phases;
        let path = phases.path_facts(|path| path);
        let measured =
            phases.send_recovery(|recovery| recovery.map(|recovery| recovery.measure(&path, $now)));
        // A successful measurement just resolved the recovery in this batch.
        if let Some(m) = &measured {
            if m.congestion_changed {
                phases.notify_congestion_update(path.peer);
            }
            if m.pmtu_changed {
                phases.notify_pmtu_update();
            }
        }
        Some(phases.pending_pmtu(|pending| {
            $crate::v1::sending::conditions_driver::evaluate_datagram(path, measured, pending)
        }))
    }};
}
