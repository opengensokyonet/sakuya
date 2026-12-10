//! Apply the conclusions of path validation on this logical path.

use core::time::Duration;

use nitori_driver::{id::Numbered, request::NodeRequest, structure::KeyAddress};

use crate::{
    kind::{LogicalPath, LogicalPathRequest},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        new_token::NewTokenIssuance, path_validation::PathValidationConclusion,
        state_choices::StateSide,
    },
};

use super::super::{FailedValidation, Gathered, MigrationStep, PathValidationClose, SwitchEffects};
use super::processed::{
    ApplyProcessedPacket, MigrationMember, MigrationRequests, gather, switch_path,
};
use super::{
    Choices, InstantOf, LinkIdOf, LinkPathRole, LocalOf, MigrationPolicy, MigrationPolicyOf,
    PeerOf, Root,
};

/// The migration phases and the independent token-issuance reaction.
pub trait ApplyValidation<T: Choices, P: LogicalPathKeys + PartStarts<T, P> + 'static>:
    ApplyProcessedPacket<T, P>
{
    fn with_tokens<R>(
        &mut self,
        run: impl FnOnce(&mut <T::Side as StateSide>::NewTokens) -> R,
    ) -> R;
    fn new_token_pending_changed(&mut self);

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
                if path.validation.has_conclusion() {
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
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
    <T::Side as StateSide>::NewTokens: Numbered + NewTokenIssuance<PeerOf<T>>,
{
    let mut cursor = 0;
    while let Some((over, conclusion)) = phases
        .next_concluding_member(&mut cursor, |over, path| {
            path.validation
                .take_conclusion()
                .map(|conclusion| (over.clone(), conclusion))
        })
        .flatten()
    {
        let result = apply_conclusion::<T, P>(phases, &over, now, conclusion);
        if matches!(conclusion, PathValidationConclusion::Validated { .. })
            && phases.with_tokens(|tokens| tokens.issue_for(&over.peer).is_some())
        {
            phases.new_token_pending_changed();
        }
        if result? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn apply_conclusion<T, P>(
    phases: &mut impl ApplyProcessedPacket<T, P>,
    over: &LinkIdOf<T>,
    now: InstantOf<T>,
    conclusion: PathValidationConclusion,
) -> Result<bool, PathValidationClose>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
{
    let (paths, _) = phases.with_recovery_paths(gather::<T, P>);
    let Some(here) = paths.iter().find(|path| &path.link == over) else {
        return Ok(false);
    };
    let active = paths.iter().find(|path| path.role == LinkPathRole::Active);
    let was_active = here.role == LinkPathRole::Active;
    match conclusion {
        PathValidationConclusion::Validated {
            initial_rtt,
            supports_minimum,
        } => {
            let awaiting = phases
                .with_member(over, |path| path.migration.take_awaiting())
                .flatten();
            if was_active && !supports_minimum {
                return Ok(false);
            }
            let active = active
                .filter(|path| &path.link != over)
                .map(Gathered::state);
            let Some((switch, effects)) = phases.with_migration(|migration, clock| {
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
                let failed = migration.failed_active().cloned();
                migration.set_failed_active(None);
                if !supports_minimum
                    && let Some((from, _)) = &switch.from
                    && active.as_ref().is_some_and(|active| active.validated())
                    && failed.as_ref() != Some(from)
                {
                    migration.keep_fallback(from.clone());
                }
                let effects = SwitchEffects {
                    challenge: false,
                    active: None,
                    fallback: migration.fallback().cloned(),
                    granularity: Duration::ZERO,
                };
                Some((switch, effects))
            }) else {
                return Ok(false);
            };
            Ok(switch_path::<T, P>(phases, switch, effects, now))
        }
        PathValidationConclusion::MinimumSupported => {
            if was_active {
                phases.with_migration(|migration, _| migration.drop_fallback());
            }
            Ok(false)
        }
        PathValidationConclusion::Failed | PathValidationConclusion::MinimumUnsupported => {
            let address = matches!(conclusion, PathValidationConclusion::Failed);
            let others_await = paths.iter().any(|path| path.awaits && &path.link != over);
            let Some((failed, nothing_left)) = phases.with_migration(|migration, clock| {
                let fallback = migration
                    .fallback()
                    .and_then(|link| paths.iter().find(|path| &path.link == link))
                    .map(Gathered::state);
                if address && was_active && fallback.is_none() && others_await {
                    migration.set_failed_active(Some(over.clone()));
                    return None;
                }
                let failed = migration.on_validation_failed(
                    &here.state(),
                    fallback.as_ref(),
                    now,
                    |at, by| clock.checked_add(at, by),
                );
                let nothing_left = matches!(failed, FailedValidation::End(_))
                    && migration.failed_active().is_some()
                    && migration.failed_active() == active.map(|path| &path.link)
                    && !others_await;
                if nothing_left {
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
                    if nothing_left {
                        Err(PathValidationClose::Silently)
                    } else {
                        Ok(true)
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
                FailedValidation::NoFallback if address => Err(PathValidationClose::Silently),
                FailedValidation::NoFallback => Err(PathValidationClose::NoViablePath),
            }
        }
    }
}

fn end_path<T, P>(phases: &mut impl ApplyProcessedPacket<T, P>, link: LinkIdOf<T>)
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    phases.with_requests(|MigrationRequests { path, requests, .. }| {
        let at = KeyAddress::<Root<T, P>, Root<T, P>>::child::<LogicalPath<T, P>, _>(path);
        requests.push(NodeRequest::new(at, LogicalPathRequest::EndLinkPath(link)));
    });
}
