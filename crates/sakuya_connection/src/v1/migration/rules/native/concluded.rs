//! Apply the conclusions of path validation on this logical path.

use core::time::Duration;

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    id::Numbered,
    need::{Cap, Mut, OwnKey, Plus, PlusView, Pos},
    request::NodeRequest,
    structure::KeyAddress,
};

use crate::{
    kind::{LogicalPath, LogicalPathRequest},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        common_choices::V1Choices, component_events::NewTokenPendingChanged,
        new_token::NewTokenIssuance, path_validation::PathValidationConclusion,
        state_choices::StateSide,
    },
};

use super::super::{FailedValidation, Gathered, MigrationStep, PathValidationClose, SwitchEffects};
use super::processed::{
    ApplyProcessedPacket, ApplyRequests, Gather, MembersOfPath, Migration, MutateMember, gather,
    switch_path,
};
use super::{
    Choices, ConnectionMigrationOf, InstantOf, LinkIdOf, LinkPathRole, LocalOf, MigrationPolicy,
    MigrationPolicyOf, PeerOf, Root,
};

type Tokens<T> = Mut<<<T as V1Choices>::Side as StateSide>::NewTokens>;
type ValidationSteps<T, P> =
    HList![ApplyProcessedPacket<T, P>, Tokens<T>, Cap<NewTokenPendingChanged>];

/// State used to apply validation results and issue the peer a token.
pub type ApplyValidation<T, P> = Plus<ValidationSteps<T, P>>;

/// Drain the outstanding validation conclusions. A successful result says
/// whether the receiving call has structural requests to settle.
pub fn apply_validation<T, P, I: Pos>(
    mut needs: PlusView<'_, ValidationSteps<T, P>, I>,
    now: InstantOf<T>,
) -> Result<bool, PathValidationClose>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
    <T::Side as StateSide>::NewTokens: Numbered + NewTokenIssuance<PeerOf<T>>,
{
    let mut conclusions = Vec::new();
    needs
        .take::<ApplyProcessedPacket<T, P>, _>()
        .take::<MembersOfPath<T>, _>()
        .for_each_mut(|_, mut needs| {
            let over = needs.take::<OwnKey<LinkIdOf<T>>, _>();
            let hlist_pat![_, _, _, validation] = needs.take::<MutateMember<T>, _>();
            while let Some(conclusion) = validation.take_conclusion() {
                conclusions.push((over.clone(), conclusion));
            }
        });

    let mut requested = false;
    let mut close = None;
    for (over, conclusion) in conclusions {
        let result = apply_conclusion::<T, P, _>(
            needs.take::<ApplyProcessedPacket<T, P>, _>(),
            &over,
            now,
            conclusion,
        );
        match result {
            Ok(changed) => requested |= changed,
            Err(reason) => close = close.or(Some(reason)),
        }
        if matches!(conclusion, PathValidationConclusion::Validated { .. })
            && needs.take::<Tokens<T>, _>().issue_for(&over.peer).is_some()
        {
            needs.take::<Cap<NewTokenPendingChanged>, _>().fire(());
        }
    }
    close.map_or(Ok(requested), Err)
}

fn apply_conclusion<T, P, I: Pos>(
    mut needs: PlusView<'_, Migration<T, P>, I>,
    over: &LinkIdOf<T>,
    now: InstantOf<T>,
    conclusion: PathValidationConclusion,
) -> Result<bool, PathValidationClose>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
{
    let (paths, _) =
        gather::<T, P, <<I::Inner as Pos>::Tail as Pos>::Head>(needs.take::<Gather<T, P>, _>());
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
            let mut awaiting = None;
            needs
                .take::<MembersOfPath<T>, _>()
                .for_each_mut(|_, mut needs| {
                    if &needs.take::<OwnKey<LinkIdOf<T>>, _>() == over {
                        let hlist_pat![_, path, _, _] = needs.take::<MutateMember<T>, _>();
                        awaiting = path.take_awaiting();
                    }
                });
            if was_active && !supports_minimum {
                return Ok(false);
            }
            let active = active
                .filter(|path| &path.link != over)
                .map(Gathered::state);
            let migration = needs.take::<Mut<ConnectionMigrationOf<T>>, _>();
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
            Ok(switch_path::<T, P, I>(&mut needs, switch, effects, now))
        }
        PathValidationConclusion::MinimumSupported => {
            if was_active {
                needs
                    .take::<Mut<ConnectionMigrationOf<T>>, _>()
                    .drop_fallback();
            }
            Ok(false)
        }
        PathValidationConclusion::Failed | PathValidationConclusion::MinimumUnsupported => {
            let address = matches!(conclusion, PathValidationConclusion::Failed);
            let others_await = paths.iter().any(|path| path.awaits && &path.link != over);
            let migration = needs.take::<Mut<ConnectionMigrationOf<T>>, _>();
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
                    needs
                        .take::<MembersOfPath<T>, _>()
                        .for_each_mut(|_, mut needs| {
                            if needs.take::<OwnKey<LinkIdOf<T>>, _>() == link {
                                let hlist_pat![_, path, _, _] = needs.take::<MutateMember<T>, _>();
                                let _ = path.take_awaiting();
                            }
                        });
                    end_path::<T, P, I>(&mut needs, link);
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
                    switch_path::<T, P, I>(&mut needs, switch, effects, now);
                    end_path::<T, P, I>(&mut needs, end);
                    Ok(true)
                }
                FailedValidation::NoFallback if address => Err(PathValidationClose::Silently),
                FailedValidation::NoFallback => Err(PathValidationClose::NoViablePath),
            }
        }
    }
}

fn end_path<T, P, I: Pos>(needs: &mut PlusView<'_, Migration<T, P>, I>, link: LinkIdOf<T>)
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    let hlist_pat![path, requests, _] = needs.take::<ApplyRequests<T, P>, _>();
    let at = KeyAddress::<Root<T, P>, Root<T, P>>::child::<LogicalPath<T, P>, _>(path);
    requests.push(NodeRequest::new(at, LogicalPathRequest::EndLinkPath(link)));
}
