//! Apply the conclusions of path validation on this logical path.

use core::time::Duration;
use sakuya_wire::version::Version;

use nitori_driver::{id::Numbered, request::NodeRequest, structure::KeyAddress};

use crate::{
    kind::{LinkPath, LinkPathRequest, LogicalPath, LogicalPathRequest},
    send_strategy::LinkPathRoleKind,
    share::{InitialLogicalPathKey, LogicalPathKeys},
    start::PartStarts,
    v1::{
        new_token::NewTokenIssuance,
        path_validation::{PathValidation, PathValidationConclusion, PathValidationOutcome},
        state_choices::StateSide,
    },
};

use super::super::super::{AwaitingValidation, SwitchRecovery};
use super::super::{FailedValidation, Gathered, MigrationStep, PathValidationClose, SwitchEffects};
use super::processed::{
    ApplyProcessedPacket, MigrationMember, MigrationRequests, gather, switch_path,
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
        if result? {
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
                });
                if !supports_minimum {
                    return Ok(false);
                }
            }
            let active = active
                .filter(|path| &path.link != over)
                .map(Gathered::state);
            let auto_activate = matches!(awaiting, Some(AwaitingValidation::AutoActivate { .. }));
            // An abandoned path has no migration state, and switches no more.
            let Some(Some((switch, effects))) = phases.with_migration(|migration, clock| {
                let awaiting = match awaiting {
                    Some(AwaitingValidation::PeerPacket(recovery)) => Some(recovery),
                    Some(AwaitingValidation::AutoActivate { epoch }) => epoch
                        .is_some_and(|epoch| migration.allows_auto_activate(epoch))
                        .then_some(SwitchRecovery::New),
                    None => None,
                };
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
                if !supports_minimum
                    && let Some(former) = &switch.from
                    && active.as_ref().is_some_and(|active| active.validated())
                    && failed.as_ref() != Some(&former.link)
                {
                    migration.keep_fallback(former.link.clone());
                }
                let effects = SwitchEffects {
                    challenge: false,
                    active: None,
                    fallback: migration.fallback().cloned(),
                    granularity: Duration::ZERO,
                };
                Some((switch, effects))
            }) else {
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
            Ok(switch_path::<T, P>(phases, switch, effects, now))
        }
        PathValidationConclusion::MinimumSupported => {
            if was_active {
                let _ = phases.with_migration(|migration, _| {
                    migration.drop_fallback();
                    migration.set_active_validated(true);
                });
            }
            Ok(false)
        }
        PathValidationConclusion::Failed | PathValidationConclusion::MinimumUnsupported => {
            let address = matches!(conclusion, PathValidationConclusion::Failed);
            // A logical path other than the initial one is not the
            // connection: its failed validation costs that path, not the
            // connection, which the connection's path policy and the
            // path's abandonment settle (RFC 10069 §3.1).
            let additional = on_additional_path::<T, P>(phases);
            let Some(Some((failed, nothing_left))) = phases.with_migration(|migration, clock| {
                let others_await = paths
                    .iter()
                    .any(|path| path.is_awaiting(migration) && &path.link != over);
                let fallback = migration
                    .fallback()
                    .and_then(|link| paths.iter().find(|path| &path.link == link))
                    .map(Gathered::state);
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
                    let effects = SwitchEffects {
                        challenge: false,
                        active: None,
                        fallback: None,
                        granularity: Duration::ZERO,
                    };
                    switch_path::<T, P>(phases, switch, effects, now);
                    end_path::<T, P>(phases, end);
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

/// Whether the logical path being edited is not the connection's initial
/// one, whose address the handshake validated.
fn on_additional_path<T, P>(phases: &mut impl ApplyProcessedPacket<T, P>) -> bool
where
    T: Choices,
    P: InitialLogicalPathKey + PartStarts<T, P> + 'static,
{
    phases.with_requests(|MigrationRequests { path, .. }| path != P::initial_key())
}

fn end_path<T, P>(phases: &mut impl ApplyProcessedPacket<T, P>, link: LinkIdOf<T>)
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    phases.with_requests(|MigrationRequests { path, requests, .. }| {
        let at = LogicalPath::<T, P>::at(path);
        requests.push(NodeRequest::new(at, LogicalPathRequest::EndLinkPath(link)));
    });
}

fn end_path_validation<T, P>(phases: &mut impl ApplyProcessedPacket<T, P>, link: LinkIdOf<T>)
where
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
