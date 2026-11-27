//! Update the live path conditions before making a datagram plan.

use frunk_core::{HList, hlist_pat};
use nitori_driver::need::{
    At, Cap, Members, Mut, OneAtATime, OwnKey, Plus, PlusView, Pos, Ref, Under, View,
};
use sakuya_link::Link;
use sakuya_recovery_v1::{
    congestion::CongestionContext, factory::LendCongestion, pacing::Pacer, pmtu::PmtuPolicy,
    rtt::RttEstimator,
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    role::LinkPathRole,
    send_strategy::{DatagramLimits, LinkPathRoleKind},
    share::LogicalPathKeys,
    v1::{
        Choices,
        amplification::AntiAmplification,
        component_events::{CongestionChanged, PmtuConcluded},
        confirmation::HandshakeConfirmation,
        link::{LinkClone, LinkFacts},
        pmtu_probe::PendingPmtuProbe,
        recovery::{
            CongestionAllowance, CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf,
            RecoveryFactoryOf, RttOf,
            congestion_driver::{CongestionNeeds, lend_congestion},
            datagram_limits,
            driver::RecoveryRtt,
            max_datagram_size_in_use,
            pacing_driver::CongestionDeadlineChanged,
            pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
            refill,
            timeout_driver::RecoveryPeerLimits,
        },
    },
};

type RootEntries<T> = At<
    HandshakeConfirmation,
    Under<
        HandshakeConfirmation,
        HList![
            OwnKey<LinkIdOf<T>>,
            Ref<LinkClone<<T as ConnectionChoices>::Link>>,
            Ref<LinkFacts>,
            Ref<AntiAmplification>
        ],
    >,
>;
type Role<T> = LinkPathRole<InstantOf<T>>;
type PathProbe<T, P> = Under<Role<T>, Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>>;
type ActiveRoutes<T, P> = Under<
    HandshakeConfirmation,
    At<Role<T>, HList![OwnKey<LinkIdOf<T>>, Ref<Role<T>>, PathProbe<T, P>]>,
>;
type PathViability<T, P> = At<
    HandshakeConfirmation,
    HList![
        Under<HandshakeConfirmation, HList![OwnKey<LinkIdOf<T>>, Ref<LinkClone<<T as ConnectionChoices>::Link>>]>,
        ActiveRoutes<T, P>,
    ],
>;
type Viability<T, P> = HList![PathViability<T, P>];
pub(super) type ViablePaths<T, P> = Plus<Viability<T, P>>;

pub(super) fn has_viable_path<T, P, I: Pos>(mut needs: PlusView<'_, Viability<T, P>, I>) -> bool
where
    T: Choices,
    P: LogicalPathKeys,
{
    let hlist_pat![entries, paths] = needs.take::<PathViability<T, P>, _>();
    paths
        .iter()
        .any(|(_, hlist_pat![over, role, probes])| match role {
            LinkPathRole::Candidate => true,
            LinkPathRole::Active => {
                let Some((_, hlist_pat![_, link])) =
                    entries.iter().find(|(_, hlist_pat![key, _])| key == over)
                else {
                    return false;
                };
                link.0
                    .max_datagram_size()
                    .ok()
                    .is_none_or(|n| n >= DatagramLimits::MINIMUM)
                    && probes
                        .iter()
                        .all(|(_, pmtu)| pmtu.policy.conclusion() >= DatagramLimits::MINIMUM)
            }
            _ => false,
        })
}

type PathFacts<T> = HList![
    OwnKey<LinkIdOf<T>>,
    Ref<LinkPathRole<InstantOf<T>>>,
    Ref<HandshakeConfirmation>,
    Ref<RecoveryPeerLimits>,
    RootEntries<T>,
];
type Pmtu<T, P> = Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>;
type Flight<T> = Mut<LinkPathCongestionState<InstantOf<T>>>;
type MeasurePmtu<T, P> = HList![Pmtu<T, P>, Ref<LinkPathCongestionState<InstantOf<T>>>];
type MeasureAllowance<T, P> =
    HList![CongestionNeeds<T, P>, Flight<T>, Ref<RecoveryRtt<RttOf<T, P>>>];
type RecoveryBranches<T, P> = HList![
    MeasurePmtu<T, P>, MeasureAllowance<T, P>, Cap<PmtuDeadlineChanged>, Cap<PmtuConcluded>,
    Cap<CongestionDeadlineChanged>, Cap<CongestionChanged>,
];
type Recovery<T, P> = Under<
    LinkPathRole<InstantOf<T>>,
    OneAtATime<At<RecoveryRtt<RttOf<T, P>>, Plus<RecoveryBranches<T, P>>>>,
>;

/// Link, peer and recovery state used to set limits for the next datagram.
pub type EvaluateDatagramNeeds<T, P> =
    Plus<HList![PathFacts<T>, Recovery<T, P>, Mut<PendingPmtuProbe>]>;

/// Live conditions for one plan and the link that supplied them.
pub struct DatagramConditions<L> {
    /// The clone of the link that will be used to send the batch.
    pub link: L,
    /// The packet filling limits, including any probe allowance.
    pub limits: DatagramLimits,
}

struct Path<T: Choices> {
    link: T::Link,
    ceiling: Option<usize>,
    peer: Option<usize>,
    credit: Option<u64>,
    role: LinkPathRoleKind,
    confirmed: HandshakeConfirmation,
}

/// Apply the PMTU and congestion policies before reading available room.
/// The result is absent if the link entry has ended.
pub fn evaluate_datagram<T, P, I: Pos>(
    mut needs: View<'_, EvaluateDatagramNeeds<T, P>, I>,
    now: InstantOf<T>,
) -> Option<DatagramConditions<T::Link>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    let path = {
        let hlist_pat![over, role, confirmed, peer, entries] = needs.take::<PathFacts<T>, _>();
        let (_, hlist_pat![_, link, facts, amplification]) = entries
            .iter()
            .find(|(_, hlist_pat![id, _, _, _])| id == &over)?;
        Path::<T> {
            link: link.0.clone(),
            ceiling: link.0.max_datagram_size().ok(),
            peer: peer.max_udp_payload,
            credit: amplification.credit(facts.validation),
            role: role.kind(),
            confirmed: *confirmed,
        }
    };
    let mut recovery = None;
    let mut wanted = None;
    needs.take::<Recovery<T, P>, _>().for_each_mut(|_, needs| {
        let (limits, probe) = evaluate_recovery::<T, P, _>(needs, &path, now);
        recovery = Some(limits);
        wanted = probe;
    });
    if recovery.is_none() && path.role == LinkPathRoleKind::Candidate {
        recovery = Some((DatagramLimits::MINIMUM, CongestionAllowance::UNCONTROLLED));
    }
    let pending = needs.take::<Mut<PendingPmtuProbe>, _>();
    if pending.size() != wanted {
        // The running sender gathers this value immediately after measuring.
        let _changed = pending.set(wanted);
    }
    Some(DatagramConditions {
        link: path.link,
        limits: datagram_limits(path.ceiling, path.peer, path.credit, recovery),
    })
}

fn evaluate_recovery<T, P, I: Pos>(
    mut needs: PlusView<'_, RecoveryBranches<T, P>, I>,
    path: &Path<T>,
    now: InstantOf<T>,
) -> ((usize, CongestionAllowance), Option<usize>)
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    let ceiling = datagram_limits(path.ceiling, path.peer, None, None).probe_ceiling();
    let (conclusion, wanted, pmtu_changed) = {
        let hlist_pat![pmtu, state] = needs.take::<MeasurePmtu<T, P>, _>();
        let changed = pmtu.policy.on_datagram_start(&path.link, ceiling);
        let wanted = PendingPmtuProbe::wanted(
            path.role,
            path.confirmed,
            || {
                let size = pmtu.policy.probe_size();
                debug_assert!(size.is_none_or(|size| ceiling.is_some_and(|limit| size <= limit)));
                size
            },
            state.pmtu_probe_awaited(),
        );
        (pmtu.policy.conclusion(), wanted, changed)
    };
    let size = max_datagram_size_in_use(conclusion, path.peer, path.ceiling);
    let (allowance, changed) = {
        let hlist_pat![
            hlist_pat![factory, path_key, link_key, mut peers],
            state,
            rtt
        ] = needs.take::<MeasureAllowance<T, P>, _>();
        let rtt = rtt.0.estimate();
        lend_congestion::<T, P, _>(factory, &path_key, &link_key, &mut peers, |mut access| {
            let context = CongestionContext {
                now,
                bytes_in_flight: state.bytes_in_flight(),
                rtt,
                rtt_sampled: false,
                max_datagram_size: size,
            };
            let mut changed = state.on_max_datagram_size(
                &mut access,
                size,
                path.confirmed == HandshakeConfirmation::Confirmed,
                &context,
            );
            changed |= refill(&mut access, now, &rtt, size);
            let allowance = CongestionAllowance {
                window_left: state.window_left(&access),
                pacing_allowance: access.allowance(),
                pacing_release_pending: access.next_release().is_some(),
                probe_permits: state.probe_permits(),
            };
            (allowance, changed)
        })
    };
    if changed {
        needs
            .take::<Cap<CongestionDeadlineChanged>, _>()
            .fire(path.peer);
        needs.take::<Cap<CongestionChanged>, _>().fire(());
    }
    if pmtu_changed {
        needs.take::<Cap<PmtuDeadlineChanged>, _>().fire(());
        needs.take::<Cap<PmtuConcluded>, _>().fire(());
    }
    ((conclusion, allowance), wanted)
}
