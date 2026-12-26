//! Apply the conclusions of path validation on this logical path.

use core::time::Duration;
use sakuya_wire::version::Version;
use sakuya_wire_v1::{connection_id::ConnectionId, role::Role};

use nitori_driver::id::Numbered;

use crate::{
    send_strategy::LinkPathRoleKind,
    share::{InitialLogicalPathKey, LogicalPathKeys},
    start::PartStarts,
    v1::{
        common_choices::CommonSide,
        new_token::NewTokenIssuance,
        path_validation::{PathValidation, PathValidationConclusion, PathValidationOutcome},
        state_choices::StateSide,
    },
};

use super::super::super::{AwaitingKind, AwaitingValidation, FormerValidation, SwitchRecovery};
use super::super::{
    FailedValidation, Gathered, MigrationStep, PathValidationClose, Switch, SwitchEffects,
};
use super::processed::{
    ApplyProcessedPacket, MigrationMember, MigrationRequests, address_pending, end_path,
    end_path_validation, end_unusable_fallback, gather, switch_path, validates_itself,
};
use super::{Choices, InstantOf, LinkIdOf, LocalOf, MigrationPolicy, MigrationPolicyOf, PeerOf};

/// The migration phases and the independent token-issuance reaction.
pub trait ApplyValidation<T: Choices, P: LogicalPathKeys + PartStarts<T, P> + 'static>:
    ApplyProcessedPacket<T, P>
{
    fn active_version(&mut self) -> Version;
    fn with_tokens<R>(
        &mut self,
        run: impl FnOnce(&mut <T::Side as StateSide>::NewTokens) -> R,
    ) -> R;
    fn new_token_pending_changed(&mut self);
    /// Tell the link path over `link` that its validation failed with
    /// nothing to fall back to, on a logical path other than the initial
    /// one ([`AdditionalPathValidationFailed`]).
    ///
    /// [`AdditionalPathValidationFailed`]: crate::v1::path_validation::AdditionalPathValidationFailed
    fn additional_path_failed(&mut self, link: &LinkIdOf<T>, outcome: PathValidationOutcome);

    /// Visit the next member in storage order from `*cursor` onward that has
    /// a pending validation conclusion, updating `*cursor` to its storage index.
    fn next_concluding_member<R>(
        &mut self,
        cursor: &mut usize,
        visit: impl FnOnce(&LinkIdOf<T>, MigrationMember<'_, T>) -> R,
    ) -> Option<R> {
        let mut visit = Some(visit);
        for (index, over) in self.link_keys().into_iter().enumerate().skip(*cursor) {
            let result = self.with_member(&over, |path| {
                if path
                    .validation
                    .as_deref()
                    .is_some_and(PathValidation::has_conclusion)
                {
                    visit.take().map(|visit| visit(&over, path))
                } else {
                    None
                }
            });
            if let Some(Some(result)) = result {
                *cursor = index;
                return Some(result);
            }
        }
        None
    }
}

/// Apply outstanding validation conclusions in child storage order until
/// one requests a structural change or returns a close reason. The receiving
/// call settles after `Ok(true)` or `Err` before taking more conclusions.
/// `Ok(false)` means there are no conclusions left.
pub fn apply_validation<T, P>(
    phases: &mut impl ApplyValidation<T, P>,
    now: InstantOf<T>,
) -> Result<bool, PathValidationClose>
where
    T: Choices,
    P: InitialLogicalPathKey + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
    <T::Side as StateSide>::NewTokens: Numbered + NewTokenIssuance<PeerOf<T>>,
{
    apply_validation_at::<T, P>(phases, now).map_err(|failure| failure.reason)
}

/// Keep the identity of the failed link until the connection decides
/// whether to close or to release just that link path.
pub(crate) struct ValidationFailure<Id> {
    pub(crate) reason: PathValidationClose,
    pub(crate) over: Id,
    /// Whether the active link path's address failed validation, rather
    /// than its ability to carry 1200 bytes. On a logical path other than
    /// the initial one, the endpoint abandons the path for it.
    pub(crate) address: bool,
}

pub(crate) fn apply_validation_at<T, P>(
    phases: &mut impl ApplyValidation<T, P>,
    now: InstantOf<T>,
) -> Result<bool, ValidationFailure<LinkIdOf<T>>>
where
    T: Choices,
    P: InitialLogicalPathKey + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
    <T::Side as StateSide>::NewTokens: Numbered + NewTokenIssuance<PeerOf<T>>,
{
    let mut cursor = 0;
    let mut ended_validation = false;
    while let Some((over, conclusion, end_node)) = phases
        .next_concluding_member(&mut cursor, |over, path| {
            let validation = path.validation?;
            let conclusion = validation.take_conclusion()?;
            let end_node = !validation.is_validating() && !validation.has_conclusion();
            Some((over.clone(), conclusion, end_node))
        })
        .flatten()
    {
        let result = apply_conclusion::<T, P>(phases, &over, now, conclusion);
        if matches!(conclusion, PathValidationConclusion::Validated { .. }) {
            let version = phases.active_version();
            if phases.with_tokens(|tokens| tokens.issue_for(&over.peer, version).is_some()) {
                phases.new_token_pending_changed();
            }
        }
        if end_node {
            end_path_validation::<T, P>(phases, over);
            ended_validation = true;
        }
        let released = end_unusable_fallback::<T, P>(phases);
        if result? || released {
            return Ok(true);
        }
    }
    Ok(ended_validation)
}

fn apply_conclusion<T, P>(
    phases: &mut impl ApplyProcessedPacket<T, P>,
    over: &LinkIdOf<T>,
    now: InstantOf<T>,
    conclusion: PathValidationConclusion,
) -> Result<bool, ValidationFailure<LinkIdOf<T>>>
where
    T: Choices,
    P: InitialLogicalPathKey + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
{
    let (paths, _) = phases.with_recovery_paths(gather::<T, P>);
    let Some(here) = paths.iter().find(|path| &path.link == over) else {
        return Ok(false);
    };
    let active = paths
        .iter()
        .find(|path| path.role == LinkPathRoleKind::Active);
    let was_active = here.role == LinkPathRoleKind::Active;
    match conclusion {
        PathValidationConclusion::Validated {
            initial_rtt,
            supports_minimum,
        } => {
            let awaiting = phases
                .with_member(over, |path| path.migration.take_awaiting())
                .flatten();
            if was_active {
                let _ = phases.with_migration(|migration, _| {
                    let was_validated = migration.is_active_path_validated();
                    migration.set_active_validated(true);
                    if !was_validated {
                        migration.advance_auto_activate_epoch();
                    }
                    if migration.failed_active() == Some(over) {
                        migration.set_failed_active(None);
                    }
                    migration.drop_failed_fallback();
                });
                set_standby::<T, P>(phases, None);
                if !supports_minimum {
                    return Ok(false);
                }
            }
            let superseded = matches!(
                awaiting,
                Some(
                    AwaitingValidation::PeerPacket {
                        superseded: true,
                        ..
                    } | AwaitingValidation::Standby
                )
            );
            let active = active
                .filter(|path| &path.link != over)
                .map(Gathered::state);
            let auto_activate = matches!(awaiting, Some(AwaitingValidation::AutoActivate { .. }));
            let left = active.as_ref().map(|active| FormerValidation {
                link: active.link.clone(),
                address_validated: active.validated(),
                validated: active.validated() && !validates_itself(phases, active.link),
            });
            // An abandoned path has no migration state, and switches no more.
            let Some(Some((switch, effects))) = phases.with_migration(|migration, clock| {
                let awaiting = match awaiting {
                    Some(AwaitingValidation::PeerPacket {
                        recovery,
                        superseded,
                    }) => (!superseded || active.is_none() || migration.failed_active().is_some())
                        .then_some(recovery),
                    Some(AwaitingValidation::AutoActivate { epoch }) => epoch
                        .is_some_and(|epoch| migration.allows_auto_activate(epoch))
                        .then_some(SwitchRecovery::New),
                    Some(AwaitingValidation::Standby) | None => None,
                };
                let before = migration.fallbacks_before();
                if !was_active {
                    migration.left_link_path_validated(over, supports_minimum);
                }
                let MigrationStep::Switch(switch) = migration.on_validated(
                    &here.state(),
                    awaiting,
                    active.as_ref(),
                    initial_rtt,
                    now,
                    |at, by| clock.checked_add(at, by),
                ) else {
                    return None;
                };
                migration.advance_auto_activate_epoch();
                migration.set_active_validated(true);
                let failed = migration.failed_active().cloned();
                migration.set_failed_active(None);
                if !supports_minimum {
                    let left = left.filter(|left| failed.as_ref() != Some(&left.link));
                    migration.keep_reverting(before, over, left);
                    migration.drop_failed_fallback();
                }
                let effects = SwitchEffects {
                    challenge: false,
                    active: None,
                    fallbacks: migration.fallbacks().cloned().collect(),
                    granularity: Duration::ZERO,
                };
                Some((switch, effects))
            }) else {
                if !was_active && revert_from_failed::<T, P>(phases, now) {
                    return Ok(true);
                }
                if superseded {
                    set_standby::<T, P>(phases, Some(over));
                }
                // An auto-activating candidate that can no longer switch (for
                // instance because a newer migration superseded it, or the
                // logical path was abandoned) has no remaining role; end it so
                // its connection ID and preferred-address attempt slot are
                // released.
                if !was_active && auto_activate {
                    end_path::<T, P>(phases, over.clone());
                    return Ok(true);
                }
                return Ok(false);
            };
            set_standby::<T, P>(phases, None);
            Ok(switch_path::<T, P>(phases, switch, effects, now))
        }
        PathValidationConclusion::MinimumSupported => {
            let _ = phases.with_migration(|migration, _| {
                if was_active {
                    migration.drop_fallbacks();
                    migration.set_active_validated(true);
                } else {
                    migration.left_link_path_validated(over, true);
                }
            });
            Ok(false)
        }
        PathValidationConclusion::Failed | PathValidationConclusion::MinimumUnsupported => {
            let address = matches!(conclusion, PathValidationConclusion::Failed);
            // A logical path other than the initial one is not the
            // connection: its failed validation costs that path, not the
            // connection, which the connection's path policy and the
            // path's abandonment settle (RFC 10069 §3.1).
            let additional = on_additional_path::<T, P>(phases);
            let revert_to = was_active
                .then(|| link_to_revert_to(phases, over))
                .flatten();
            // Whether it was validated before the validation that failed.
            let revalidated = phases.with_member(over, |path| path.migration.revalidates());
            let Some(Some((failed, nothing_left))) = phases.with_migration(|migration, clock| {
                let others_await = paths
                    .iter()
                    .any(|path| path.is_awaiting(migration) && &path.link != over);
                let fallback = revert_to
                    .as_ref()
                    .and_then(|link| paths.iter().find(|path| &path.link == link))
                    .map(Gathered::state);
                if address
                    && !was_active
                    && revalidated == Some(true)
                    && active.is_some()
                    && !migration.is_active_path_validated()
                    && migration.keep_failed_fallback(over)
                {
                    return None;
                }
                if address && was_active && fallback.is_none() && others_await {
                    migration.set_failed_active(Some(over.clone()));
                    migration.set_active_validated(false);
                    return None;
                }
                let failed = migration.on_validation_failed(
                    &here.state(),
                    fallback.as_ref(),
                    now,
                    |at, by| clock.checked_add(at, by),
                );
                // The failed active link path, when this was the last one
                // the connection waited on.
                let nothing_left = if matches!(failed, FailedValidation::End(_)) && !others_await {
                    migration
                        .failed_active()
                        .cloned()
                        .filter(|failed| Some(failed) == active.map(|path| &path.link))
                } else {
                    None
                };
                if nothing_left.is_some() {
                    migration.set_failed_active(None);
                }
                Some((failed, nothing_left))
            }) else {
                return Ok(false);
            };
            match failed {
                FailedValidation::End(link) => {
                    phases.with_member(&link, |path| {
                        let _ = path.migration.take_awaiting();
                    });
                    end_path::<T, P>(phases, link);
                    match nothing_left {
                        None => Ok(true),
                        // Only an address that failed marks the active
                        // link path as failed.
                        Some(over) if additional => Err(ValidationFailure {
                            reason: PathValidationClose::NoViablePath,
                            over,
                            address: true,
                        }),
                        Some(over) => Err(ValidationFailure {
                            reason: PathValidationClose::Silently,
                            over,
                            address: true,
                        }),
                    }
                }
                FailedValidation::Revert { switch, end } => {
                    revert::<T, P>(phases, switch, end, now);
                    Ok(true)
                }
                FailedValidation::NoFallback => Err(ValidationFailure {
                    reason: if address && !additional {
                        PathValidationClose::Silently
                    } else {
                        PathValidationClose::NoViablePath
                    },
                    over: over.clone(),
                    address,
                }),
            }
        }
    }
}

/// Switch back from the link path over `end`, whose validation failed.
fn revert<T, P>(
    phases: &mut impl ApplyProcessedPacket<T, P>,
    switch: Switch<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
    end: LinkIdOf<T>,
    now: InstantOf<T>,
) where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    let effects = SwitchEffects {
        challenge: false,
        active: None,
        fallbacks: Vec::new(),
        granularity: Duration::ZERO,
    };
    if address_pending(phases, &switch.to) {
        let _ = phases.with_migration(|migration, _| migration.set_active_validated(false));
    }
    switch_path::<T, P>(phases, switch, effects, now);
    end_path::<T, P>(phases, end);
}

/// Revert from the active link path whose address failed validation with
/// nothing to revert to, while a switch waited for another's, now that the
/// address of one left before it is validated (RFC 9000 §9.3.2). The switch
/// still waits. Whether it reverted.
fn revert_from_failed<T, P>(phases: &mut impl ApplyProcessedPacket<T, P>, now: InstantOf<T>) -> bool
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
{
    let failed = phases.with_migration(|migration, _| migration.failed_active().cloned());
    let Some(failed) = failed.flatten() else {
        return false;
    };
    let active = phases.arrival(&failed, |_, role, _| role == LinkPathRoleKind::Active);
    if active != Some(true) {
        return false;
    }
    let Some(to) = link_to_revert_to(phases, &failed) else {
        return false;
    };
    let (paths, _) = phases.with_recovery_paths(gather::<T, P>);
    let failed = paths.iter().find(|path| path.link == failed);
    let (Some(failed), Some(to)) = (failed, paths.iter().find(|path| path.link == to)) else {
        return false;
    };
    let step = phases.with_migration(|migration, clock| {
        migration.set_failed_active(None);
        migration.on_validation_failed(&failed.state(), Some(&to.state()), now, |at, by| {
            clock.checked_add(at, by)
        })
    });
    let Some(FailedValidation::Revert { switch, end }) = step else {
        return false;
    };
    revert::<T, P>(phases, switch, end, now);
    true
}

/// The address of `link`, if any, is the last one validated, though the peer
/// moved on from it before that: it alone stands by.
fn set_standby<T, P>(phases: &mut impl ApplyProcessedPacket<T, P>, link: Option<&LinkIdOf<T>>)
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    for over in phases.link_keys() {
        phases.with_member(&over, |path| {
            if Some(&over) == link {
                path.migration.stand_by();
            } else {
                path.migration.clear_standby();
            }
        });
    }
}

/// The fallback to revert to from the active link path over `failed`: the
/// first that can send, or the first when neither can. With no fallback it is
/// the link path standing by, if there is one.
///
/// RFC 9000 §9.3.2 reverts to the address validated last. A link path left
/// without a connection ID, the peer having retired its own while others took
/// the new ones, cannot send there, unless it is [offered that of the failed
/// one](offer_connection_id_of). Made active it would get one only if the
/// peer issued more unasked: it does for the RETIRE_CONNECTION_ID frames that
/// the active link path sends (§5.1.1). When the other has ended, its own
/// challenge having failed, there is no choice left.
///
/// The recovery layer that moved away from the other by way of the first
/// does not move back to it past the first: the other starts a new one.
fn link_to_revert_to<T, P>(
    phases: &mut impl ApplyProcessedPacket<T, P>,
    failed: &LinkIdOf<T>,
) -> Option<LinkIdOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    let mut fallbacks: Vec<_> =
        phases.with_migration(|migration, _| migration.fallbacks().cloned().collect())?;
    if fallbacks.is_empty() {
        let (paths, _) = phases.with_recovery_paths(gather::<T, P>);
        fallbacks.extend(
            paths
                .into_iter()
                .filter(|path| path.link != *failed && path.awaits == AwaitingKind::Standby)
                .map(|path| path.link),
        );
    }
    let sending = fallbacks
        .iter()
        .position(|link| {
            phases.has_connection_id(link) || offer_connection_id_of(phases, failed, link)
        })
        .unwrap_or(0);
    fallbacks.into_iter().nth(sending)
}

/// Let the link path over `link`, which has no connection ID to send with,
/// use that of the one over `failed`, if the peer went from the one to the
/// other with only its address changed: it sends to the same connection ID
/// over both, and the same one of its own may be used for both (RFC 9000
/// §9.5). Whether the link path can send now.
///
/// Only where this side follows the peer's address, as
/// [`apply_processed_packet`](super::processed::apply_processed_packet) does: a
/// client that sends to another one by its own choice may not do so.
fn offer_connection_id_of<T, P>(
    phases: &mut impl ApplyProcessedPacket<T, P>,
    failed: &LinkIdOf<T>,
    link: &LinkIdOf<T>,
) -> bool
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    if <T::Side as CommonSide>::ROLE != Role::Server
        && phases.with_migration(|migration, _| migration.follows_peer()) != Some(true)
    {
        return false;
    }
    // with a zero-length connection ID the peer has no other to send to
    let mut sent_to = |link| {
        phases.arrival(link, |local, _, used| {
            if local.get() == ConnectionId::EMPTY {
                Some(ConnectionId::EMPTY)
            } else {
                used.get()
            }
        })
    };
    let same = sent_to(failed).flatten();
    if link.local != failed.local || same.is_none() || sent_to(link).flatten() != same {
        return false;
    }
    phases.peer_address_changed(link, failed);
    phases.has_connection_id(link)
}

/// Whether the logical path being edited is not the connection's initial
/// one, whose address the handshake validated.
fn on_additional_path<T, P>(phases: &mut impl ApplyProcessedPacket<T, P>) -> bool
where
    T: Choices,
    P: InitialLogicalPathKey + PartStarts<T, P> + 'static,
{
    phases.with_requests(|MigrationRequests { path, .. }| path != P::initial_key())
}
