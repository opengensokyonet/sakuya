//! Apply movement and destination ID changes from an admitted packet.

use nitori_driver::{
    need::{LentClock, RequestBox},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind, pto::probe_timeout, rtt::RttEstimator,
};
use sakuya_wire_v1::role::Role;

use crate::{
    kind::{LinkPath, LinkPathRequest, LogicalPath, LogicalPathRequest, RecoveryStart},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        common_choices::CommonSide,
        path_validation::PathValidationOf,
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
        spaces::DEFAULT_MAX_ACK_DELAY,
    },
};

use super::super::{MigrationStep, Switch, SwitchEffects, SwitchLayer, hold_fallback};
use super::{
    Choices, ConnectionId, ConnectionIdsOf, ConnectionMigrationOf, Gathered, InstantOf, LinkIdOf,
    LinkPathMigrationOf, LinkPathRole, LocalConnectionIdUsedByPeer, LocalOf, MigrationPath,
    MigrationPolicy, MigrationPolicyOf, PeerOf, Root,
};

/// Short mutable loan of a link path that can change role.
#[doc(hidden)]
pub struct MigrationMember<'a, T: Choices> {
    pub role: &'a mut LinkPathRole<InstantOf<T>>,
    pub migration: &'a mut LinkPathMigrationOf<T>,
    pub used: &'a mut LocalConnectionIdUsedByPeer,
    pub validation: &'a mut PathValidationOf<T>,
    pub clock: &'a LentClock<T::Clock>,
}

/// Read the optional recovery of this particular link path.
#[doc(hidden)]
pub struct RecoveryPath<'a, T: Choices, P: LogicalPathKeys> {
    pub path: MigrationPath<'a, T>,
    pub rtt: Option<&'a RecoveryRtt<RttOf<T, P>>>,
}

/// The recovery inputs in the logical path's child storage order.
#[doc(hidden)]
pub struct RecoveryPaths<'a, T: Choices, P: LogicalPathKeys> {
    pub paths: Vec<RecoveryPath<'a, T, P>>,
    pub peer: &'a RecoveryPeerLimits,
    pub thresholds: &'a RecoveryThresholds,
}

/// The current logical path and its two driver request queues.
#[doc(hidden)]
pub struct MigrationRequests<'a, T: Choices, P: LogicalPathKeys + PartStarts<T, P> + 'static> {
    pub path: PathKey<P>,
    pub requests: RequestBox<'a, NodeRequest<Root<T, P>, LogicalPath<T, P>>>,
    pub links: RequestBox<'a, NodeRequest<Root<T, P>, LinkPath<T, P>>>,
}

/// Independent phases of migration, all belonging to the current driver batch.
pub trait ApplyProcessedPacket<T: Choices, P: LogicalPathKeys + PartStarts<T, P> + 'static> {
    fn arrival<R>(
        &mut self,
        link: &LinkIdOf<T>,
        read: impl FnOnce(
            &ConnectionIdsOf<T>,
            &LinkPathRole<InstantOf<T>>,
            &LocalConnectionIdUsedByPeer,
        ) -> R,
    ) -> Option<R>;
    fn with_recovery_paths<R>(&mut self, read: impl FnOnce(RecoveryPaths<'_, T, P>) -> R) -> R;
    fn with_migration<R>(
        &mut self,
        run: impl FnOnce(&mut ConnectionMigrationOf<T>, &LentClock<T::Clock>) -> R,
    ) -> R;
    /// The current logical path's link keys in child storage order.
    fn link_keys(&mut self) -> Vec<LinkIdOf<T>>;
    fn with_member<R>(
        &mut self,
        link: &LinkIdOf<T>,
        run: impl FnOnce(MigrationMember<'_, T>) -> R,
    ) -> Option<R>;
    fn role_changed(&mut self, link: &LinkIdOf<T>);
    fn challenge_changed(&mut self, link: &LinkIdOf<T>);
    /// Apply the ID to the issuer, fire the deadline point, then fire the local ID point if changed.
    fn record_used_id(&mut self, id: &ConnectionId, over: &LinkIdOf<T>);
    fn with_requests<R>(&mut self, run: impl FnOnce(MigrationRequests<'_, T, P>) -> R) -> R;
}

/// Apply the new peer destination ID and any migration after a packet
/// was processed, returning whether the call must settle its requests.
pub fn apply_processed_packet<T, P>(
    phases: &mut impl ApplyProcessedPacket<T, P>,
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
    let Some((zero, quick, on_active)) = phases.arrival(link, |ids, role, used| {
        let zero = ids.local() == ConnectionId::EMPTY;
        let same_id = zero || used.get() == Some(destination);
        let may_switch = matches!(role, LinkPathRole::Candidate | LinkPathRole::Settling(_));
        (
            zero,
            same_id && !(moves && may_switch),
            *role == LinkPathRole::Active,
        )
    }) else {
        return false;
    };
    if moves
        && on_active
        && phases.with_migration(|migration, _| {
            migration.failed_active().is_none() && migration.take_may_await()
        })
    {
        for key in phases.link_keys() {
            phases.with_member(&key, |path| {
                let _ = path.migration.take_awaiting();
            });
        }
    }
    if quick {
        return false;
    }

    let (mut paths, granularity) = phases.with_recovery_paths(gather::<T, P>);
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
        phases.with_member(link, |path| path.used.set(destination));
        if previous != Some(destination) {
            phases.record_used_id(&destination, link);
        }
    }
    let active = active.filter(|index| *index != arrival);
    let switched_id = !zero && active.is_none_or(|index| paths[index].used != paths[arrival].used);
    let here = paths[arrival].state();
    let there = active.map(|index| paths[index].state());
    let (step, effects) = phases.with_migration(|migration, clock| {
        let step = migration.on_processed(
            &here,
            paths[arrival].awaits,
            there.as_ref(),
            moves,
            switched_id,
            now,
            |at, by| clock.checked_add(at, by),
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
    });
    let switch = match step {
        MigrationStep::Stay => return false,
        MigrationStep::Await(recovery) => {
            let mut recovery = Some(recovery);
            for over in phases.link_keys() {
                let challenge = phases.with_member(&over, |path| {
                    if &over == link
                        && let Some(recovery) = recovery.take()
                    {
                        path.migration.await_validation(recovery);
                    }
                    let challenge = effects.challenge
                        && (&over == link || effects.active.as_ref() == Some(&over));
                    if challenge {
                        let _ = path.validation.challenge_due();
                    }
                    challenge
                });
                if challenge == Some(true) {
                    phases.challenge_changed(&over);
                }
            }
            return false;
        }
        MigrationStep::Switch(switch) => switch,
    };
    switch_path::<T, P>(phases, switch, effects, now)
}

pub(super) fn gather<T: Choices, P: LogicalPathKeys>(
    fields: RecoveryPaths<'_, T, P>,
) -> (Vec<Gathered<T>>, core::time::Duration) {
    let granularity = fields.thresholds.0.granularity();
    let delay = fields.peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY);
    let paths = fields
        .paths
        .into_iter()
        .map(|path| {
            let mut gathered = path.path.gathered();
            gathered.pto = path.rtt.map(|rtt| {
                probe_timeout(
                    &rtt.0.estimate(),
                    granularity,
                    PacketNumberSpaceKind::ApplicationData,
                    delay,
                    0,
                )
            });
            gathered
        })
        .collect();
    (paths, granularity)
}

pub(super) fn switch_path<T, P>(
    phases: &mut impl ApplyProcessedPacket<T, P>,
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
    let keys = phases.link_keys();
    for over in &keys {
        let role = if over == &to {
            Some(LinkPathRole::Active)
        } else {
            from.as_ref()
                .and_then(|(key, role)| (key == over).then_some(*role))
        };
        let Some(role) = role else { continue };
        phases.with_member(over, |path| {
            *path.role = role;
            path.migration.entered_role(now);
            if over == &to {
                until = path
                    .validation
                    .abandon_at()
                    .and_then(|at| path.clock.checked_add(at, effects.granularity));
            }
            if effects.challenge {
                let _ = path.validation.challenge_due();
            }
        });
    }
    for over in &keys {
        if over == &to || from.as_ref().is_some_and(|(key, _)| key == over) {
            phases.role_changed(over);
            if effects.challenge {
                phases.challenge_changed(over);
            }
        }
    }
    if let (Some((from, LinkPathRole::Settling(_))), Some(until)) = (&from, until)
        && effects.fallback.as_ref() == Some(from)
        && phases.with_member(from, |path| hold_fallback(path.role, until).is_some()) == Some(true)
    {
        phases.role_changed(from);
    }

    phases.with_requests(
        |MigrationRequests {
             path,
             requests,
             links,
         }| match (layer, from) {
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
                    KeyAddress::<LogicalPath<T, P>, LogicalPath<T, P>>::child::<LinkPath<T, P>, _>(
                        to,
                    ),
                );
                links.push(NodeRequest::new(
                    at,
                    LinkPathRequest::AddRecovery(RecoveryStart { initial_rtt }),
                ));
                true
            }
        },
    )
}
