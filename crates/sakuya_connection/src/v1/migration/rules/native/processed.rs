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
    role::driver::LinkPathExpiry,
    send_strategy::LinkPathRoleKind,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        common_choices::CommonSide,
        path_validation::{PathValidation, PathValidationOf},
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
        spaces::DEFAULT_MAX_ACK_DELAY,
    },
};

use super::super::super::{AwaitingKind, FormerValidation};
use super::super::{MigrationStep, Switch, SwitchEffects, SwitchLayer, hold_fallback};
use super::{
    Choices, ConnectionId, ConnectionMigrationOf, Gathered, InstantOf, LinkIdOf,
    LinkPathMigrationOf, LocalConnectionIdUsedByPeer, LocalHandshakeConnectionId, LocalOf,
    MigrationPath, MigrationPolicy, MigrationPolicyOf, PeerOf, Root,
};

/// Short mutable loan of a link path that can change role.
#[doc(hidden)]
pub struct MigrationMember<'a, T: Choices> {
    pub expiry: &'a mut LinkPathExpiry<InstantOf<T>>,
    pub migration: &'a mut LinkPathMigrationOf<T>,
    pub used: &'a mut LocalConnectionIdUsedByPeer,
    pub validation: Option<&'a mut PathValidationOf<T>>,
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
            &LocalHandshakeConnectionId,
            LinkPathRoleKind,
            &LocalConnectionIdUsedByPeer,
        ) -> R,
    ) -> Option<R>;
    fn with_recovery_paths<R>(&mut self, read: impl FnOnce(RecoveryPaths<'_, T, P>) -> R) -> R;
    /// Run `run` on the migration state, which an abandoned path no
    /// longer has: then `None`.
    fn with_migration<R>(
        &mut self,
        run: impl FnOnce(&mut ConnectionMigrationOf<T>, &LentClock<T::Clock>) -> R,
    ) -> Option<R>;
    fn set_active_link(&mut self, link: Option<LinkIdOf<T>>);
    /// The current logical path's link keys in child storage order.
    fn link_keys(&mut self) -> Vec<LinkIdOf<T>>;
    fn with_member<R>(
        &mut self,
        link: &LinkIdOf<T>,
        run: impl FnOnce(MigrationMember<'_, T>) -> R,
    ) -> Option<R>;
    /// Whether the link path over `link` can send: it is offered one of the
    /// peer's connection IDs.
    fn has_connection_id(&mut self, link: &LinkIdOf<T>) -> bool;
    /// The peer went between `link` and `other` with only its own address
    /// changed: the link path over `link` can send with the connection ID that
    /// the one over `other` uses.
    fn peer_address_changed(&mut self, link: &LinkIdOf<T>, other: &LinkIdOf<T>);
    fn role_changed(&mut self, link: &LinkIdOf<T>);
    fn expiry_changed(&mut self, link: &LinkIdOf<T>);
    fn challenge_changed(&mut self, link: &LinkIdOf<T>);
    /// Apply the ID to the issuer, fire the deadline point, then fire the local ID point if changed.
    fn record_used_id(&mut self, id: &ConnectionId, over: &LinkIdOf<T>);
    /// The recovery layer of the link path over `link` is about to move to
    /// another link path.
    fn recovery_layer_moves(&mut self, link: &LinkIdOf<T>);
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
    apply_ordered_packet::<T, P>(phases, link, destination, moves, false, now)
}

/// A new largest non-probing packet can move the peer even when a probe
/// has a higher number. Changing the local end requires a new largest
/// number across all packets (RFC 9000 §9.6.2).
pub(in crate::v1) fn apply_ordered_packet<T, P>(
    phases: &mut impl ApplyProcessedPacket<T, P>,
    link: &LinkIdOf<T>,
    destination: ConnectionId,
    new_largest: bool,
    reordered_move: bool,
    now: InstantOf<T>,
) -> bool
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
{
    // A client moves only on a path it follows the peer on, and there only
    // after validating the new address (`on_processed`).
    let moves = (new_largest || reordered_move)
        && (<T::Side as CommonSide>::ROLE == Role::Server
            || phases.with_migration(|migration, _| migration.follows_peer()) == Some(true));
    let Some((zero, quick, on_active)) = phases.arrival(link, |local, role, used| {
        let zero = local.get() == ConnectionId::EMPTY;
        let same_id = zero || used.get() == Some(destination);
        let may_switch = matches!(
            role,
            LinkPathRoleKind::Candidate | LinkPathRoleKind::Settling
        );
        (
            zero,
            same_id && !(moves && may_switch),
            role == LinkPathRoleKind::Active,
        )
    }) else {
        return false;
    };
    let mut ended_validation = false;
    // A return to a previously validated active address cancels the
    // waiting switches even if its challenge already failed. Keep waiting
    // if this address was never validated.
    if moves
        && on_active
        && phases.with_migration(|migration, _| migration.failed_active().is_some()) == Some(true)
        && phases.with_member(link, |path| path.migration.revalidates()) == Some(true)
        && phases
            .with_recovery_paths(gather::<T, P>)
            .0
            .iter()
            .any(|path| path.link == *link && path.state().validated())
    {
        let _ = phases.with_migration(|migration, _| {
            migration.set_failed_active(None);
            migration.set_active_validated(true);
        });
    }
    if moves
        && on_active
        && phases.with_migration(|migration, _| {
            migration.failed_active().is_none() && migration.take_may_await()
        }) == Some(true)
    {
        let validated = phases.with_migration(|migration, _| migration.is_active_path_validated())
            == Some(true);
        for key in phases.link_keys() {
            let unneeded = phases.with_member(&key, |path| {
                path.migration.clear_peer_awaiting();
                // challenged for the switch that is not made any more
                validated
                    && &key == link
                    && path.migration.revalidates()
                    && path
                        .validation
                        .is_some_and(PathValidation::drop_address_validation)
            });
            if unneeded == Some(true) {
                end_path_validation::<T, P>(phases, key);
                ended_validation = true;
            }
        }
    }
    if quick {
        return ended_validation;
    }

    let (mut paths, granularity) = phases.with_recovery_paths(gather::<T, P>);
    let Some(arrival) = paths.iter().position(|path| path.link == *link) else {
        return ended_validation;
    };
    let active = paths
        .iter()
        .position(|path| path.role == LinkPathRoleKind::Active);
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
    let moves =
        moves && (new_largest || active.is_none_or(|index| paths[index].link.local == link.local));
    let switched_id = !zero && active.is_none_or(|index| paths[index].used != paths[arrival].used);
    let used = paths[arrival].used;
    // where the peer sent to the same connection ID: the active link path,
    // or one it only probed before its address changed
    let kept = active
        .filter(|_| !switched_id)
        .into_iter()
        .chain((0..paths.len()).filter(|index| {
            ![Some(arrival), active].contains(&Some(*index))
                && used.is_some()
                && paths[*index].used == used
        }));
    for index in kept {
        if paths[index].link.local == link.local {
            phases.peer_address_changed(link, &paths[index].link);
        }
    }
    let here = paths[arrival].state();
    let there = active.map(|index| paths[index].state());
    let to_unvalidated = !here.validated() || validates_itself(phases, link);
    let left = there.as_ref().map(|active| FormerValidation {
        link: active.link.clone(),
        address_validated: active.validated(),
        validated: active.validated() && !validates_itself(phases, active.link),
    });
    let Some((step, mut effects, follows_arrival)) = phases.with_migration(|migration, clock| {
        let follows_arrival = moves && !on_active && migration.holds_back.as_ref() != Some(link);
        let before = migration.fallbacks_before();
        let step = migration.on_processed(
            &here,
            paths[arrival].is_awaiting(migration),
            there.as_ref(),
            moves,
            switched_id,
            now,
            |at, by| clock.checked_add(at, by),
        );
        if matches!(step, MigrationStep::Await(_)) {
            migration.switch_awaits();
        } else if matches!(step, MigrationStep::Switch(_)) {
            migration.advance_auto_activate_epoch();
            // the peer coming back to it starts over: its address is
            // challenged anew unless it was validated before
            migration.set_failed_active(None);
            if to_unvalidated {
                migration.keep_reverting(before, link, left);
            }
        }
        let effects = SwitchEffects {
            challenge: !here.validated(),
            active: active
                .map(|index| &paths[index].link)
                .filter(|active| active.local == link.local)
                .cloned(),
            fallbacks: migration.fallbacks().cloned().collect(),
            granularity,
        };
        (step, effects, follows_arrival)
    }) else {
        // `arrival` found the send side in this same loan.
        return ended_validation;
    };
    // A packet on a waiting candidate can make it current again even
    // when on_processed returns Stay. Await visits every member below.
    if follows_arrival && !matches!(step, MigrationStep::Await(_)) {
        for (index, path) in paths.iter().enumerate() {
            let superseded = index != arrival;
            if let AwaitingKind::PeerPacket { superseded: prior } = path.awaits
                && prior != superseded
            {
                phases.with_member(&path.link, |member| {
                    member.migration.set_peer_superseded(superseded);
                });
            }
        }
    }
    let switch = match step {
        MigrationStep::Stay => return ended_validation,
        MigrationStep::Await(recovery) => {
            let mut recovery = Some(recovery);
            let mut add_validation = Vec::new();
            for over in phases.link_keys() {
                let (challenge_changed, needs_node) = phases
                    .with_member(&over, |path| {
                        if &over == link
                            && let Some(recovery) = recovery.take()
                        {
                            path.migration.await_validation(recovery);
                        } else {
                            path.migration.set_peer_superseded(true);
                        }
                        let challenge = effects.challenge
                            && (&over == link || effects.active.as_ref() == Some(&over));
                        if challenge {
                            if &over != link {
                                path.migration
                                    .challenged_for_switch(is_validating(&path.validation));
                            }
                            if let Some(validation) = path.validation {
                                let _ = validation.challenge_due();
                                return (true, false);
                            }
                            return (false, true);
                        }
                        (false, false)
                    })
                    .unwrap_or((false, false));
                if challenge_changed {
                    phases.challenge_changed(&over);
                }
                if needs_node {
                    add_validation.push(over);
                }
            }
            let requested = !add_validation.is_empty();
            for over in add_validation {
                add_path_validation::<T, P>(phases, over);
            }
            return requested || ended_validation;
        }
        MigrationStep::Switch(switch) => {
            let address_pending = address_pending(phases, &switch.to);
            let _ = phases.with_migration(|migration, _| {
                migration.set_active_validated(!effects.challenge && !address_pending);
                if migration.is_active_path_validated() {
                    migration.drop_failed_fallback();
                    effects.fallbacks = migration.fallbacks().cloned().collect();
                }
            });
            switch
        }
    };
    let requested = switch_path::<T, P>(phases, switch, effects, now);
    end_unusable_fallback::<T, P>(phases) || requested
}

/// Whether the link path is validated for what it needs itself, its address
/// or its ability to carry 1200 bytes, and not only for a switch away from it.
///
/// A validation that gave up has a conclusion to apply, which this does not
/// see. None waits here: a validation gives up in its timer, which wakes the
/// receiving call, and that comes before any other timer. It applies the
/// conclusion before it takes a packet, or finds another conclusion.
pub(super) fn validates_itself<T, P>(
    phases: &mut impl ApplyProcessedPacket<T, P>,
    link: &LinkIdOf<T>,
) -> bool
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    phases.with_member(link, |path| {
        path.validation.is_some_and(|validation| {
            validation.is_validating()
                && !(validation.is_validating_address() && path.migration.revalidates())
        })
    }) == Some(true)
}

/// Whether the address of the link path is validated for the first time on
/// it. It may be known valid all the same, being valid from another logical
/// path.
pub(super) fn address_pending<T, P>(
    phases: &mut impl ApplyProcessedPacket<T, P>,
    link: &LinkIdOf<T>,
) -> bool
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    phases.with_member(link, |path| {
        !path.migration.revalidates()
            && path
                .validation
                .is_some_and(|validation| validation.is_validating_address())
    }) == Some(true)
}

fn is_validating<I>(validation: &Option<&mut PathValidation<I>>) -> bool
where
    I: Copy + Ord + core::ops::Sub<Output = core::time::Duration>,
{
    validation
        .as_deref()
        .is_some_and(PathValidation::is_validating)
}

/// End the link path whose own validation failed while it was a fallback,
/// once it is that no more. Whether there was one.
pub(super) fn end_unusable_fallback<T, P>(phases: &mut impl ApplyProcessedPacket<T, P>) -> bool
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    let Some(Some(link)) = phases.with_migration(|migration, _| migration.take_unusable_fallback())
    else {
        return false;
    };
    end_path::<T, P>(phases, link);
    true
}

pub(super) fn end_path<T, P>(phases: &mut impl ApplyProcessedPacket<T, P>, link: LinkIdOf<T>)
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    phases.with_requests(|MigrationRequests { path, requests, .. }| {
        let at = LogicalPath::<T, P>::at(path);
        requests.push(NodeRequest::new(at, LogicalPathRequest::EndLinkPath(link)));
    });
}

pub(super) fn end_path_validation<T, P>(
    phases: &mut impl ApplyProcessedPacket<T, P>,
    link: LinkIdOf<T>,
) where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    phases.with_requests(|MigrationRequests { path, links, .. }| {
        let at = LogicalPath::<T, P>::below(
            path,
            KeyAddress::<LogicalPath<T, P>, LogicalPath<T, P>>::child::<LinkPath<T, P>, _>(link),
        );
        links.push(NodeRequest::new(at, LinkPathRequest::EndPathValidation));
    });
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

fn add_path_validation<T, P>(phases: &mut impl ApplyProcessedPacket<T, P>, over: LinkIdOf<T>)
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    phases.with_requests(|MigrationRequests { path, links, .. }| {
        let at = LogicalPath::<T, P>::below(
            path,
            KeyAddress::<LogicalPath<T, P>, LogicalPath<T, P>>::child::<LinkPath<T, P>, _>(over),
        );
        links.push(NodeRequest::new(at, LinkPathRequest::AddPathValidation));
    });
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
    phases.set_active_link(Some(to.clone()));
    let mut until = None;
    let mut unneeded_validation = false;
    let keys = phases.link_keys();
    let mut expiry_changed = Vec::with_capacity(keys.len());
    let mut challenge_changed = Vec::with_capacity(2);
    let mut add_validation = Vec::with_capacity(2);
    for over in &keys {
        let (changed, notify_challenge, needs_node) = if over == &to {
            phases
                .with_member(over, |mut path| {
                    let changed = path.expiry.clear_settling().is_some();
                    path.migration.entered_role(now);
                    if !effects.challenge
                        && path.migration.revalidates()
                        && let Some(validation) = path.validation.as_deref_mut()
                    {
                        unneeded_validation = validation.drop_address_validation();
                    }
                    until = path
                        .validation
                        .as_deref()
                        .and_then(PathValidation::abandon_at)
                        .and_then(|at| path.clock.checked_add(at, effects.granularity));
                    let (notify, needs_node) = if effects.challenge {
                        match path.validation {
                            Some(validation) => {
                                let _ = validation.challenge_due();
                                (true, false)
                            }
                            None => (false, true),
                        }
                    } else {
                        (false, false)
                    };
                    (changed, notify, needs_node)
                })
                .unwrap_or((false, false, false))
        } else if let Some(former) = from.as_ref().filter(|former| &former.link == over) {
            debug_assert!(
                !effects.challenge || former.link.local == to.local,
                "re-challenging former active link requires the same local end"
            );
            phases
                .with_member(over, |path| {
                    let changed = match former.settling_until {
                        Some(at) => path.expiry.set_settling(at).is_some(),
                        None => path.expiry.clear_settling().is_some(),
                    };
                    path.migration.entered_role(now);
                    let (notify, needs_node) = if effects.challenge {
                        path.migration
                            .challenged_for_switch(is_validating(&path.validation));
                        match path.validation {
                            Some(validation) => {
                                let _ = validation.challenge_due();
                                (true, false)
                            }
                            None => (false, true),
                        }
                    } else {
                        (false, false)
                    };
                    (changed, notify, needs_node)
                })
                .unwrap_or((false, false, false))
        } else {
            (false, false, false)
        };
        expiry_changed.push(changed);
        if notify_challenge {
            challenge_changed.push(over.clone());
        }
        if needs_node {
            add_validation.push(over.clone());
        }
    }
    if let (Some(former), Some(until)) = (&from, until)
        && former.settling_until.is_some()
        && effects.fallbacks.contains(&former.link)
        && phases.with_member(&former.link, |path| {
            hold_fallback(path.expiry, until).is_some()
        }) == Some(true)
        && let Some(index) = keys.iter().position(|over| over == &former.link)
    {
        expiry_changed[index] = true;
    }
    for (over, changed) in keys.iter().zip(expiry_changed) {
        if changed {
            phases.expiry_changed(over);
        }
        if over == &to || from.as_ref().is_some_and(|former| &former.link == over) {
            phases.role_changed(over);
        }
    }
    for over in challenge_changed {
        phases.challenge_changed(&over);
    }

    if unneeded_validation {
        end_path_validation::<T, P>(phases, to.clone());
    }
    let validation_requested = unneeded_validation || !add_validation.is_empty();
    if let (SwitchLayer::Move, Some(former)) = (&layer, &from) {
        phases.recovery_layer_moves(&former.link);
    }
    let layer_requested = phases.with_requests(
        |MigrationRequests {
             path,
             requests,
             links,
         }| {
            for over in add_validation {
                let at = LogicalPath::<T, P>::below(
                    path.clone(),
                    KeyAddress::<LogicalPath<T, P>, LogicalPath<T, P>>::child::<LinkPath<T, P>, _>(
                        over,
                    ),
                );
                links.push(NodeRequest::new(at, LinkPathRequest::AddPathValidation));
            }
            match (layer, from) {
                (SwitchLayer::Keep, _) => false,
                (SwitchLayer::Move, Some(former)) => {
                    let at = LogicalPath::<T, P>::at(path);
                    requests.push(NodeRequest::new(
                        at,
                        LogicalPathRequest::MoveRecovery {
                            from: former.link,
                            to,
                        },
                    ));
                    true
                }
                (SwitchLayer::Move, None) => {
                    unreachable!("a recovery layer moves from the former active link")
                }
                (SwitchLayer::New { initial_rtt }, _) => {
                    let at = LogicalPath::<T, P>::below(
                        path,
                        KeyAddress::<LogicalPath<T, P>, LogicalPath<T, P>>::child::<
                            LinkPath<T, P>,
                            _,
                        >(to),
                    );
                    links.push(NodeRequest::new(
                        at,
                        LinkPathRequest::AddRecovery(RecoveryStart { initial_rtt }),
                    ));
                    true
                }
            }
        },
    );
    layer_requested || validation_requested
}
