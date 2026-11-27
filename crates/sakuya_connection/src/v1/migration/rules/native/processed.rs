//! Apply movement and destination ID changes from an admitted packet.

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    need::{At, Cap, Members, Mut, OneAtATime, OwnKey, Plus, PlusView, Pos, Ref, Requests, Under},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind, pto::probe_timeout, rtt::RttEstimator,
};
use sakuya_wire_v1::role::Role;

use crate::{
    clock::CheckedAdd,
    kind::{LinkPath, LinkPathRequest, LogicalPath, LogicalPathRequest, RecoveryStart},
    role::LinkPathRoleChanged,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        common_choices::CommonSide,
        component_events::PathChallengePendingChanged,
        connection_ids::receive_driver::{RecordUsedId, record_used_id},
        path_validation::PathValidationOf,
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
        spaces::{DEFAULT_MAX_ACK_DELAY, driver::PacketNumbers},
    },
};

use super::super::{MigrationStep, Switch, SwitchEffects, SwitchLayer, hold_fallback};
use super::{
    AddressValidation, Choices, ConnectionId, ConnectionIdsOf, ConnectionMigrationOf, Entries,
    Gathered, InstantOf, LinkIdOf, LinkPathMigrationOf, LinkPathRole, LocalConnectionIdUsedByPeer,
    LocalOf, MigrationPolicy, MigrationPolicyOf, Paths, PeerOf, Root,
};

type Quick<T> = HList![Ref<ConnectionIdsOf<T>>, Paths<T>];
type PathRole<T> = LinkPathRole<InstantOf<T>>;
pub(super) type Gather<T, P> = HList![
    Paths<T>, Entries<T>, Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
    Under<PacketNumbers, At<RecoveryRtt<RttOf<T, P>>, HList![At<PathRole<T>, OwnKey<LinkIdOf<T>>>, Ref<RecoveryRtt<RttOf<T, P>>>]>>,
];
pub(super) type MutateMember<T> = HList![
    Mut<PathRole<T>>,
    Mut<LinkPathMigrationOf<T>>,
    Mut<LocalConnectionIdUsedByPeer>,
    Mut<PathValidationOf<T>>
];
pub(super) type MembersOfPath<T> = Under<
    PacketNumbers,
    OneAtATime<
        At<
            PathRole<T>,
            Plus<
                HList![
                    OwnKey<LinkIdOf<T>>,
                    MutateMember<T>,
                    Cap<LinkPathRoleChanged>,
                    Cap<PathChallengePendingChanged>
                ],
            >,
        >,
    >,
>;
pub(super) type ApplyRequests<T, P> = HList![
    OwnKey<PathKey<P>>,
    Requests<NodeRequest<Root<T, P>, LogicalPath<T, P>>>,
    Requests<NodeRequest<Root<T, P>, LinkPath<T, P>>>,
];
pub(super) type Migration<T, P> = HList![
    Quick<T>, Gather<T, P>, Mut<ConnectionMigrationOf<T>>, MembersOfPath<T>,
    RecordUsedId<T>, ApplyRequests<T, P>,
];

/// Reads, role changes and requests of logical path migration.
pub type ApplyProcessedPacket<T, P> = Plus<Migration<T, P>>;

/// Apply the new peer destination ID and any migration after a packet
/// was processed, returning whether the call must settle its requests.
pub fn apply_processed_packet<T, P, I: Pos>(
    mut needs: PlusView<'_, Migration<T, P>, I>,
    link: &LinkIdOf<T>,
    destination: ConnectionId,
    moves: bool,
    now: InstantOf<T>,
) -> bool
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
{
    let moves = moves && <T::Side as CommonSide>::ROLE == Role::Server;
    let (zero, quick, on_active) = {
        let hlist_pat![ids, paths] = needs.take::<Quick<T>, _>();
        let zero = ids.local() == ConnectionId::EMPTY;
        let Some((_, hlist_pat![_, role, _, used])) = paths
            .iter()
            .find(|(_, hlist_pat![over, _, _, _])| over == link)
        else {
            return false;
        };
        let same_id = zero || used.get() == Some(destination);
        let may_switch = matches!(role, LinkPathRole::Candidate | LinkPathRole::Settling(_));
        (
            zero,
            same_id && !(moves && may_switch),
            **role == LinkPathRole::Active,
        )
    };
    if moves && on_active {
        let migration = needs.take::<Mut<ConnectionMigrationOf<T>>, _>();
        if migration.failed_active().is_none() && migration.take_may_await() {
            needs
                .take::<MembersOfPath<T>, _>()
                .for_each_mut(|_, mut needs| {
                    let _ = needs.take::<MutateMember<T>, _>().tail.head.take_awaiting();
                });
        }
    }
    if quick {
        return false;
    }

    let (mut paths, granularity) =
        gather::<T, P, <<I::Inner as Pos>::Tail as Pos>::Head>(needs.take::<Gather<T, P>, _>());
    let Some(arrival) = paths.iter().position(|path| path.link == *link) else {
        return false;
    };
    let active = paths
        .iter()
        .position(|path| path.role == LinkPathRole::Active);
    if !zero && paths[arrival].used != Some(destination) {
        let previous = paths[arrival]
            .used
            .or_else(|| active.and_then(|index| paths[index].used));
        paths[arrival].used = Some(destination);
        needs
            .take::<MembersOfPath<T>, _>()
            .for_each_mut(|_, mut needs| {
                if &needs.take::<OwnKey<LinkIdOf<T>>, _>() == link {
                    let hlist_pat![_, _, used, _] = needs.take::<MutateMember<T>, _>();
                    used.set(destination);
                }
            });
        if previous != Some(destination) {
            record_used_id::<T, _>(needs.take::<RecordUsedId<T>, _>(), &destination, link);
        }
    }
    let active = active.filter(|index| *index != arrival);
    let switched_id = !zero && active.is_none_or(|index| paths[index].used != paths[arrival].used);
    let here = paths[arrival].state();
    let there = active.map(|index| paths[index].state());
    let (step, effects) = {
        let migration = needs.take::<Mut<ConnectionMigrationOf<T>>, _>();
        let step = migration.on_processed(
            &here,
            paths[arrival].awaits,
            there.as_ref(),
            moves,
            switched_id,
            now,
        );
        if matches!(step, MigrationStep::Await(_)) {
            migration.switch_awaits();
        }
        let effects = SwitchEffects {
            challenge: !here.validated(),
            active: active
                .map(|index| &paths[index].link)
                .filter(|active| active.local == link.local)
                .cloned(),
            fallback: migration.fallback().cloned(),
            granularity,
        };
        (step, effects)
    };
    let switch = match step {
        MigrationStep::Stay => return false,
        MigrationStep::Await(recovery) => {
            let mut recovery = Some(recovery);
            needs
                .take::<MembersOfPath<T>, _>()
                .for_each_mut(|_, mut needs| {
                    let over = needs.take::<OwnKey<LinkIdOf<T>>, _>();
                    let hlist_pat![_, migration, _, validation] =
                        needs.take::<MutateMember<T>, _>();
                    if &over == link
                        && let Some(recovery) = recovery.take()
                    {
                        migration.await_validation(recovery);
                    }
                    if effects.challenge
                        && (&over == link || effects.active.as_ref() == Some(&over))
                    {
                        let _ = validation.challenge_due();
                        needs.take::<Cap<PathChallengePendingChanged>, _>().fire(());
                    }
                });
            return false;
        }
        MigrationStep::Switch(switch) => switch,
    };
    switch_path::<T, P, I>(&mut needs, switch, effects, now)
}

pub(super) fn gather<T, P, I: Pos>(
    hlist_pat![paths, entries, peer, thresholds, recoveries]: nitori_driver::need::View<
        '_,
        Gather<T, P>,
        I,
    >,
) -> (Vec<Gathered<T>>, core::time::Duration)
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    let granularity = thresholds.0.granularity();
    let delay = peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY);
    let paths = paths
        .iter()
        .map(|(_, hlist_pat![link, role, migration, used])| {
            let validation = entries
                .iter()
                .find(|(_, hlist_pat![over, _])| over == link)
                .map_or(
                    AddressValidation::NotValidated,
                    |(_, hlist_pat![_, facts])| facts.validation,
                );
            let pto = recoveries
                .iter()
                .find(|(_, hlist_pat![over, _])| over == link)
                .map(|(_, hlist_pat![_, rtt])| {
                    probe_timeout(
                        &rtt.0.estimate(),
                        granularity,
                        PacketNumberSpaceKind::ApplicationData,
                        delay,
                        0,
                    )
                });
            Gathered::<T> {
                link: link.clone(),
                role: **role,
                since: migration.since(),
                awaits: migration.awaits_validation(),
                used: used.get(),
                validation,
                pto,
            }
        })
        .collect();
    (paths, granularity)
}

pub(super) fn switch_path<T, P, I: Pos>(
    needs: &mut PlusView<'_, Migration<T, P>, I>,
    switch: Switch<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
    effects: SwitchEffects<LinkIdOf<T>>,
    now: InstantOf<T>,
) -> bool
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    let Switch { to, from, layer } = switch;
    let mut until = None;
    needs
        .take::<MembersOfPath<T>, _>()
        .for_each_mut(|_, mut needs| {
            let over = needs.take::<OwnKey<LinkIdOf<T>>, _>();
            let role = if over == to {
                Some(LinkPathRole::Active)
            } else {
                from.as_ref()
                    .and_then(|(key, role)| (key == &over).then_some(*role))
            };
            let Some(role) = role else {
                return;
            };
            let hlist_pat![current, migration, _, validation] = needs.take::<MutateMember<T>, _>();
            *current = role;
            migration.entered_role(now);
            if over == to {
                until = validation
                    .abandon_at()
                    .and_then(|at| at.checked_add(effects.granularity));
            }
            if effects.challenge {
                let _ = validation.challenge_due();
            }
        });
    needs
        .take::<MembersOfPath<T>, _>()
        .for_each_mut(|_, mut needs| {
            let over = needs.take::<OwnKey<LinkIdOf<T>>, _>();
            if over == to || from.as_ref().is_some_and(|(key, _)| key == &over) {
                needs.take::<Cap<LinkPathRoleChanged>, _>().fire(());
                if effects.challenge {
                    needs.take::<Cap<PathChallengePendingChanged>, _>().fire(());
                }
            }
        });
    if let (Some((from, LinkPathRole::Settling(_))), Some(until)) = (&from, until)
        && effects.fallback.as_ref() == Some(from)
    {
        needs
            .take::<MembersOfPath<T>, _>()
            .for_each_mut(|_, mut needs| {
                if &needs.take::<OwnKey<LinkIdOf<T>>, _>() == from {
                    let hlist_pat![role, _, _, _] = needs.take::<MutateMember<T>, _>();
                    if hold_fallback(role, until).is_some() {
                        needs.take::<Cap<LinkPathRoleChanged>, _>().fire(());
                    }
                }
            });
    }

    let hlist_pat![path, requests, links] = needs.take::<ApplyRequests<T, P>, _>();
    match (layer, from) {
        (SwitchLayer::Keep, _) => false,
        (SwitchLayer::Move, Some((from, _))) => {
            let at = KeyAddress::<Root<T, P>, Root<T, P>>::child::<LogicalPath<T, P>, _>(path);
            requests.push(NodeRequest::new(
                at,
                LogicalPathRequest::MoveRecovery { from, to },
            ));
            true
        }
        (SwitchLayer::Move, None) => {
            unreachable!("a recovery layer moves from the former active link")
        }
        (SwitchLayer::New { initial_rtt }, _) => {
            let at = KeyAddress::<Root<T, P>, Root<T, P>>::below::<LogicalPath<T, P>, _, _>(
                path,
                KeyAddress::<LogicalPath<T, P>, LogicalPath<T, P>>::child::<LinkPath<T, P>, _>(to),
            );
            links.push(NodeRequest::new(
                at,
                LinkPathRequest::AddRecovery(RecoveryStart { initial_rtt }),
            ));
            true
        }
    }
}
