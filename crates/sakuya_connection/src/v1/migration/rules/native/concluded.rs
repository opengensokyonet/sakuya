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
use super::processed::{ApplyProcessedPacket, MigrationRequests, gather, switch_path};
use super::{
    Choices, InstantOf, LinkIdOf, LinkPathRole, LocalOf, MigrationPolicy, MigrationPolicyOf,
    PeerOf, Root,
};

/// The migration phases and the independent token-issuance reaction.
pub trait ApplyValidation<T: Choices, P: LogicalPathKeys + PartStarts<T, P> + 'static>:
    ApplyProcessedPacket<T, P>
{
    fn tokens(&mut self) -> &mut <T::Side as StateSide>::NewTokens;
    fn new_token_pending_changed(&mut self);
}

/// Drain the outstanding validation conclusions. A successful result says
/// whether the receiving call has structural requests to settle.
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
    let mut conclusions = Vec::new();
    for over in phases.link_keys() {
        if let Some(path) = phases.member(&over) {
            while let Some(conclusion) = path.validation.take_conclusion() {
                conclusions.push((over.clone(), conclusion));
            }
        }
    }

    let mut requested = false;
    let mut close = None;
    for (over, conclusion) in conclusions {
        let result = apply_conclusion::<T, P>(phases, &over, now, conclusion);
        match result {
            Ok(changed) => requested |= changed,
            Err(reason) => close = close.or(Some(reason)),
        }
        if matches!(conclusion, PathValidationConclusion::Validated { .. })
            && phases.tokens().issue_for(&over.peer).is_some()
        {
            phases.new_token_pending_changed();
        }
    }
    close.map_or(Ok(requested), Err)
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
    let (paths, _) = gather::<T, P>(phases.recovery_paths());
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
                .member(over)
                .and_then(|path| path.migration.take_awaiting());
            if was_active && !supports_minimum {
                return Ok(false);
            }
            let active = active
                .filter(|path| &path.link != over)
                .map(Gathered::state);
            let migration = phases.migration();
            let MigrationStep::Switch(switch) =
                migration.on_validated(&here.state(), awaiting, active.as_ref(), initial_rtt, now)
            else {
                return Ok(false);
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
            Ok(switch_path::<T, P>(phases, switch, effects, now))
        }
        PathValidationConclusion::MinimumSupported => {
            if was_active {
                phases.migration().drop_fallback();
            }
            Ok(false)
        }
        PathValidationConclusion::Failed | PathValidationConclusion::MinimumUnsupported => {
            let address = matches!(conclusion, PathValidationConclusion::Failed);
            let others_await = paths.iter().any(|path| path.awaits && &path.link != over);
            let migration = phases.migration();
            let fallback = migration
                .fallback()
                .and_then(|link| paths.iter().find(|path| &path.link == link))
                .map(Gathered::state);
            if address && was_active && fallback.is_none() && others_await {
                migration.set_failed_active(Some(over.clone()));
                return Ok(false);
            }
            let failed = migration.on_validation_failed(&here.state(), fallback.as_ref(), now);
            match failed {
                FailedValidation::End(link) => {
                    let nothing_left = migration.failed_active().is_some()
                        && migration.failed_active() == active.map(|path| &path.link)
                        && !others_await;
                    if nothing_left {
                        migration.set_failed_active(None);
                    }
                    if let Some(path) = phases.member(&link) {
                        let _ = path.migration.take_awaiting();
                    }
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
    let MigrationRequests { path, requests, .. } = phases.requests();
    let at = KeyAddress::<Root<T, P>, Root<T, P>>::child::<LogicalPath<T, P>, _>(path);
    requests.push(NodeRequest::new(at, LogicalPathRequest::EndLinkPath(link)));
}
