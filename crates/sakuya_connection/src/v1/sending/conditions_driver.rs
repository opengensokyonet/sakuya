//! Update the live path conditions before making a datagram plan.

use crate::{
    clock::InstantOf,
    role::{ActiveLinkPath, derive_link_path_role, driver::LinkPathExpiry},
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
use core::time::Duration;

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
        let ceiling = link.max_datagram_size().ok();
        Self::with_ceiling(link, ceiling, facts, amplification, peer, role, confirmed)
    }

    /// As [`new`](Self::new), with the link's largest datagram already read:
    /// `ceiling`, `None` if the link cannot tell it.
    pub(super) fn with_ceiling(
        link: &L,
        ceiling: Option<usize>,
        facts: &LinkFacts,
        amplification: &AntiAmplification,
        peer: RecoveryPeerLimits,
        role: LinkPathRoleKind,
        confirmed: HandshakeConfirmation,
    ) -> Self {
        Self {
            link: link.clone(),
            ceiling,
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
    probe_timeout_backoff: u32,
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
    let allowance = CongestionAllowance::measured(state, access, probe_timeout_backoff);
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

/// A link path's columns in a send loan's look at the link paths of the
/// connection: its expiry, its path validation, and its recovery layer's PMTU
/// and RTT, if it has one.
pub(super) type ViableLinkPath<'a, T, P> = List![
    &'a LinkPathExpiry<InstantOf<T>>,
    Option<&'a PathValidationOf<T>>,
    Option<
        List![
            &'a RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
            &'a RecoveryRtt<RttOf<T, P>>
        ],
    >,
];

/// The link paths of the connection by their logical paths and links.
pub(super) type ViableLinkPaths<'a, T, P> =
    KeyedView<'a, SendPathKey<T, P>, ViableLinkPath<'a, T, P>>;

/// The send sides of the logical paths that have one.
pub(super) type SendSideLinks<'a, T, P> = KeyedView<
    'a,
    PathKey<P>,
    List![
        &'a ConnectionMigrationOf<T>,
        &'a ActiveLinkPath<LinkIdOf<T>>
    ],
>;

/// Whether an active link path can carry the minimum datagram over its
/// link. A candidate still being validated is not usable: when no such
/// active link path remains, the policy for loss of the last usable path
/// weighs the candidates, and only a usable active path ends its wait.
pub(super) fn has_usable_active_path<T: Choices, P: LogicalPathKeys>(
    links: &ViableLinkPaths<'_, T, P>,
    sides: &SendSideLinks<'_, T, P>,
    entries: &KeyedView<'_, LinkIdOf<T>, &LinkClone<T::Link>>,
) -> bool {
    links.iter().any(|(key, list_pat![_, _, recovery])| {
        let list_pat![on, over] = key;
        let is_active = sides
            .get(on)
            .is_some_and(|list_pat![_, active]| active.is_active(over));
        if !is_active {
            return false;
        }
        let Some(link) = entries.get(over) else {
            return false;
        };
        supports_minimum::<T, _>(&link.0, recovery.as_ref().map(|list_pat![pmtu, _]| *pmtu))
    })
}

/// The link paths besides the one over `removed` of `path`, as the policy
/// for loss of the last usable path is told of them at `now`. `sides` are
/// the send sides of the logical paths that have one. The first challenge
/// of a validation yet to time one is timed as the validation would time it
/// were it sent now, with the timer `granularity` and the peer's
/// `max_ack_delay`; `checked_add` is the connection clock's.
#[allow(
    clippy::too_many_arguments,
    reason = "the loan's columns and the clock's inputs"
)]
pub(super) fn remaining_link_paths<'a, T, P>(
    links: &'a ViableLinkPaths<'_, T, P>,
    sides: &'a SendSideLinks<'_, T, P>,
    path: &'a PathKey<P>,
    removed: &'a LinkIdOf<T>,
    granularity: Duration,
    max_ack_delay: Option<Duration>,
    now: InstantOf<T>,
    checked_add: impl Fn(InstantOf<T>, Duration) -> Option<InstantOf<T>> + 'a,
) -> impl Iterator<Item = RemainingLinkPath<'a, PathKey<P>, LinkIdOf<T>, InstantOf<T>>> + 'a
where
    T: Choices,
    P: LogicalPathKeys,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
{
    let remains = move |list_pat![on, over]: &SendPathKey<T, P>| !(on == path && over == removed);
    let rtt = |recovery: &Option<List![_, &RecoveryRtt<RttOf<T, P>>]>| {
        recovery.as_ref().map(|list_pat![_, rtt]| rtt.0.estimate())
    };
    links.iter().filter(move |(key, _)| remains(key)).map(
        move |(key, list_pat![expiry, validation, recovery])| {
            let list_pat![on, over] = key;
            let side = sides.get(on);
            let migration = side.map(|list_pat![migration, _]| &**migration);
            let active_link = side.and_then(|list_pat![_, active]| active.link());
            let role = derive_link_path_role(
                over,
                active_link,
                side.is_some(),
                recovery.is_some(),
                expiry.is_settling(),
                true,
                true,
            );
            let first_challenge = || {
                let active = links
                    .iter()
                    .filter(|(other, _)| {
                        let list_pat![other_on, other_over] = *other;
                        other_on == on && remains(other) && active_link == Some(other_over)
                    })
                    .filter_map(|(_, list_pat![_, _, recovery])| rtt(recovery))
                    .last();
                let rtts = ValidationRtts {
                    own: rtt(recovery),
                    active,
                };
                let timing = challenge_timing::<T>(migration?, 1, rtts, granularity, max_ack_delay);
                checked_add(now, timing.abandon_after)
            };
            let validation_gives_up_at = match validation.and_then(PathValidation::abandon_at) {
                Some(at) => Some(at),
                None if validation.is_some_and(PathValidation::is_validating) => first_challenge(),
                None => None,
            };
            RemainingLinkPath {
                path: on,
                link: over,
                role,
                path_abandoned: migration.is_none(),
                validation_gives_up_at,
            }
        },
    )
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
        migration::{MigrationPolicy, rules::ConnectionMigrationOf},
        path_availability::RemainingLinkPath,
        path_validation::{
            PathValidation, PathValidationOf,
            driver::{ValidationRtts, challenge_timing},
        },
        pto::ProbeTimeout,
        recovery::{
            CongestionPartOf, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
            congestion_driver::{CongestionPeer, SelectedCongestion},
            driver::{ConnectionRecoveryFactory, RecoveryLayerId, RecoveryRtt},
            pmtu_driver::RecoveryPmtu,
        },
        state_choices::MigrationPolicyOf,
    },
};
use sakuya_recovery_v1::{factory::LendCongestion, rtt::RttEstimator};

pub struct SendRecoveryState<'a, T: Choices, P: LogicalPathKeys> {
    pub rtt: &'a RecoveryRtt<RttOf<T, P>>,
    pub pmtu: &'a mut RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
    pub flight: &'a mut LinkPathCongestionState<InstantOf<T>>,
    pub ecn: &'a mut LinkPathEcnState<InstantOf<T>>,
    pub pto: &'a ProbeTimeout<InstantOf<T>>,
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
                self.state.pto.backoff(),
                &mut access,
            )
        })
    }
    /// Lend the same recovery again, for the next datagram of a fill loan.
    pub fn reborrow(&mut self) -> SendRecoveryFields<'_, T, P> {
        SendRecoveryFields {
            congestion: SelectedCongestion {
                factory: &mut *self.congestion.factory,
                current: &mut *self.congestion.current,
                peers: self
                    .congestion
                    .peers
                    .iter()
                    .map(|peer| CongestionPeer {
                        path: peer.path.clone(),
                        link: peer.link.clone(),
                        part: peer.part,
                        rtt: peer.rtt,
                    })
                    .collect(),
            },
            state: SendRecoveryState {
                rtt: self.state.rtt,
                pmtu: &mut *self.state.pmtu,
                flight: &mut *self.state.flight,
                ecn: &mut *self.state.ecn,
                pto: self.state.pto,
            },
        }
    }
    pub fn remove_retired<S>(
        mut self,
        removed: Vec<sakuya_recovery_v1::loss_detection::InFlightCharge<S>>,
        now: InstantOf<T>,
        peer: Option<usize>,
        ceiling: Option<usize>,
    ) where
        RecoveryFactoryOf<T, P>:
            for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, SentState = S>,
    {
        let state = self.state;
        for charge in &removed {
            state.flight.remove_charge(charge);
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
        self.congestion.lend(|mut access| {
            access.on_removed(removed.into_iter().map(super::removed_packet), &context)
        });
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
    need::{KeyedView, OwnSplit},
    nitori_hetero::{List, list, list_pat},
};

/// One recovery's columns in a send loan.
pub(crate) type SendRecoveryMember<'a, T, P> = List![
    &'a mut crate::v1::recovery::driver::RecoveryCongestion<CongestionPartOf<T, P>>,
    &'a RecoveryRtt<RttOf<T, P>>,
    &'a mut RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
    &'a mut LinkPathCongestionState<InstantOf<T>>,
    &'a mut LinkPathEcnState<InstantOf<T>>,
    &'a ProbeTimeout<InstantOf<T>>,
];

pub(super) type SendPathKey<T, P> = List![PathKey<P>, LinkIdOf<T>];

type SendRecoveryMembers<'view, 'member, T, P> =
    KeyedView<'view, SendPathKey<T, P>, SendRecoveryMember<'member, T, P>>;

/// Keep the current recovery mutable and supply all peers in tree order.
#[doc(hidden)]
pub fn with_send_recovery<T: Choices, P: LogicalPathKeys, R>(
    factory: &mut ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>,
    mut members: SendRecoveryMembers<'_, '_, T, P>,
    run: impl for<'a> FnOnce(Option<SendRecoveryFields<'a, T, P>>) -> R,
) -> R {
    let OwnSplit {
        mut own,
        others: other,
    } = members.split_own();
    let state = own.iter_mut().next().map(|(_, member)| {
        let list_pat![current, rtt, pmtu, flight, ecn, pto] = &mut *member;
        let peers = other.iter().map(|(list_pat![path, link], member)| {
            let list_pat![part, rtt, _, _, _, _] = member;
            CongestionPeer {
                path: path.clone(),
                link: link.clone(),
                part,
                rtt,
            }
        });
        select_send_recovery(
            factory,
            list![
                &mut **current,
                *rtt,
                &mut **pmtu,
                &mut **flight,
                &mut **ecn,
                *pto
            ],
            peers,
        )
    });
    // A candidate can send before it has a recovery child.
    run(state)
}

/// Lend the recovery layer `layer`, on whichever link path it is, with the
/// other recoveries as its peers in tree order; `None` once it is gone.
pub(in crate::v1) fn with_recovery_layer<T: Choices, P: LogicalPathKeys, R>(
    factory: &mut ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>,
    mut members: SendRecoveryMembers<'_, '_, T, P>,
    layer: RecoveryLayerId,
    run: impl for<'a> FnOnce(SendRecoveryFields<'a, T, P>) -> R,
) -> Option<R> {
    let mut own = None;
    let mut peers = Vec::new();
    for (list_pat![path, link], member) in members.iter_mut() {
        let list_pat![part, rtt, pmtu, flight, ecn, pto] = member;
        if part.1 == layer {
            own = Some(list![
                &mut **part,
                *rtt,
                &mut **pmtu,
                &mut **flight,
                &mut **ecn,
                *pto
            ]);
        } else {
            peers.push(CongestionPeer {
                path: path.clone(),
                link: link.clone(),
                part: &**part,
                rtt: *rtt,
            });
        }
    }
    Some(run(select_send_recovery(factory, own?, peers)))
}

/// The current recovery's fields, with the other recoveries as its peers
/// in tree order.
pub(crate) fn select_send_recovery<'a, T: Choices, P: LogicalPathKeys>(
    factory: &'a mut ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>,
    list_pat![current, rtt, pmtu, flight, ecn, pto]: SendRecoveryMember<'a, T, P>,
    peers: impl IntoIterator<Item = CongestionPeer<'a, T, P>>,
) -> SendRecoveryFields<'a, T, P> {
    SendRecoveryFields {
        congestion: SelectedCongestion {
            factory,
            current,
            peers: peers.into_iter().collect(),
        },
        state: SendRecoveryState {
            flight,
            pmtu,
            ecn,
            rtt,
            pto,
        },
    }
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
                // The measuring is part of the filling that plans next with
                // what it measured, so only the congestion timer is told.
                phases.notify_datagram_congestion_deadline();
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
