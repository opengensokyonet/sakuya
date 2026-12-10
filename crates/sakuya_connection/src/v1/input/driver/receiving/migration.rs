//! Reborrow each link during migration and validation.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    need::{
        At, Clock, Defer, EachChild, Fire, LentClock, Members, Mut, OwnKey, Pos, Ref, Requests,
        SequentialNeeds, Under, View,
    },
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
};
use sakuya_wire_v1::connection_id::ConnectionId;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind,
    role::{LinkPathRole, LinkPathRoleChanged},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices,
        component_events::{
            LocalConnectionIdsChanged, NewTokenPendingChanged, PathChallengePendingChanged,
        },
        confirmation::HandshakeConfirmation,
        connection_ids::{
            ConnectionIdsOf, LocalConnectionIdIssuer, LocalConnectionIdUsedByPeer,
            receive_driver::LocalIdFields, timer::ConnectionIdDeadlinesChanged,
        },
        link::LinkFacts,
        migration::rules::{
            ConnectionMigrationOf, LinkPathMigrationOf,
            native::{
                ApplyProcessedPacket, ApplyValidation, MigrationMember, MigrationPath,
                MigrationRequests, RecoveryPath, RecoveryPaths,
            },
        },
        path_validation::PathValidationOf,
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
        spaces::driver::PacketNumbers,
        state_choices::{StateMakerChoices, StateSide},
    },
};

/// Reborrows link paths and connection migration state across a migration or validation batch.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker names the components and choices of the declared loan"
)]
pub struct V1ReceiveMigration<T, P, Tokens>(PhantomData<fn() -> (T, P, Tokens)>);

/// The lent short-loan state for one v1 migration or validation batch.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the loan retains the migration phase sequence"
)]
pub struct DeclaredMigration<'t, I: Pos, T, P, Tokens>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Tokens: 'static,
{
    steps: View<'t, <V1ReceiveMigration<T, P, Tokens> as Capability>::Needs, I>,
}

crate::v1::input::driver::__v1_branch_tree! {
    cap [V1ReceiveMigration<T, P, Tokens>] [T, P, Tokens];
    loan [pub(self)] DeclaredMigration [T, P, Tokens];
    where [
        T: Choices<Clock: 'static>,
        P: LogicalPathKeys + PartStarts<T, P> + 'static,
        Tokens: 'static,
    ];
    branches {
        arrival_fields => [List![
            Ref<ConnectionIdsOf<T>>,
            Under<PacketNumbers, List![
                OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>, Ref<LocalConnectionIdUsedByPeer>,
            ]>,
        ]];
        paths => [List![
            Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
            Under<PacketNumbers, List![
                OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>,
                Ref<LinkPathMigrationOf<T>>, Ref<LocalConnectionIdUsedByPeer>,
            ]>,
            Under<HandshakeConfirmation, List![OwnKey<LinkIdOf<T>>, Ref<LinkFacts>]>,
            Under<PacketNumbers, List![
                Ref<RecoveryRtt<RttOf<T, P>>>, At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>,
            ]>,
        ]];
        state => [List![Mut<ConnectionMigrationOf<T>>, Clock<<T as ConnectionChoices>::Clock>]];
        links => [Under<PacketNumbers, List![OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>]>];
        member => [List![
            Under<PacketNumbers, List![
                OwnKey<LinkIdOf<T>>, Mut<LinkPathRole<InstantOf<T>>>,
                Mut<LinkPathMigrationOf<T>>, Mut<LocalConnectionIdUsedByPeer>, Mut<PathValidationOf<T>>,
            ]>,
            Clock<<T as ConnectionChoices>::Clock>,
        ]];
        role_notices => [EachChild<PacketNumbers, LinkPathRole<InstantOf<T>>,
            SequentialNeeds<List![OwnKey<LinkIdOf<T>>, Fire<LinkPathRoleChanged>]>,
        >];
        challenge_notices => [EachChild<PacketNumbers, LinkPathRole<InstantOf<T>>,
            SequentialNeeds<List![OwnKey<LinkIdOf<T>>, Fire<PathChallengePendingChanged>]>,
        >];
        used_id => [List![
            Mut<ConnectionIdsOf<T>>,
            Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
        ]];
        id_deadlines => [Defer<ConnectionIdDeadlinesChanged>];
        local_ids => [Fire<LocalConnectionIdsChanged>];
        requests => [List![
            OwnKey<PathKey<P>>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::LinkPath<T, P>>>,
        ]];
        tokens => [Mut<Tokens>];
        token_notice => [At<HandshakeConfirmation, Fire<NewTokenPendingChanged>>];
    }
}

impl<I: Pos, T, P, Tokens> ApplyProcessedPacket<T, P> for DeclaredMigration<'_, I, T, P, Tokens>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Tokens: 'static,
{
    fn arrival<R>(
        &mut self,
        over: &LinkIdOf<T>,
        read: impl FnOnce(
            &ConnectionIdsOf<T>,
            &LinkPathRole<InstantOf<T>>,
            &LocalConnectionIdUsedByPeer,
        ) -> R,
    ) -> Option<R> {
        self.arrival_fields(|list_pat![ids, paths]| {
            let (_, list_pat![_, role, used]) =
                paths.iter().find(|(_, fields)| &fields.0 == over)?;
            Some(read(ids, role, used))
        })
    }

    fn with_recovery_paths<R>(&mut self, read: impl FnOnce(RecoveryPaths<'_, T, P>) -> R) -> R {
        self.paths(|list_pat![peer, thresholds, links, entries, recoveries]| {
            let paths = links
                .iter()
                .map(|(_, list_pat![link, role, migration, used])| {
                    let rtt = recoveries
                        .iter()
                        .find_map(|(_, list_pat![rtt, key])| (link == key).then_some(*rtt));
                    let entry = entries
                        .iter()
                        .find_map(|(_, list_pat![key, facts])| (link == key).then_some(*facts));
                    RecoveryPath {
                        path: MigrationPath {
                            link,
                            role,
                            migration,
                            used,
                            entry,
                        },
                        rtt,
                    }
                })
                .collect();
            read(RecoveryPaths {
                paths,
                peer,
                thresholds,
            })
        })
    }

    fn with_migration<R>(
        &mut self,
        run: impl FnOnce(&mut ConnectionMigrationOf<T>, &LentClock<T::Clock>) -> R,
    ) -> R {
        self.state(|list_pat![migration, clock]| run(migration, clock))
    }

    fn link_keys(&mut self) -> Vec<LinkIdOf<T>> {
        self.links(|links| {
            links
                .iter()
                .map(|(_, list_pat![key, _])| key.clone())
                .collect()
        })
    }

    fn with_member<R>(
        &mut self,
        over: &LinkIdOf<T>,
        run: impl FnOnce(MigrationMember<'_, T>) -> R,
    ) -> Option<R> {
        self.member(|list_pat![mut links, clock]| {
            let (_, list_pat![_, role, migration, used, validation]) =
                links.iter_mut().find(|(_, fields)| &fields.0 == over)?;
            Some(run(MigrationMember {
                role,
                migration,
                used,
                validation,
                clock,
            }))
        })
    }

    fn role_changed(&mut self, over: &LinkIdOf<T>) {
        self.role_notices(|mut links| {
            let mut found = false;
            links.for_each_mut(|_, steps| {
                let (key, steps) = steps.next(|key| key);
                if &key == over {
                    found = true;
                    steps.next(|mut firing| firing.fire(()));
                }
            });
            assert!(
                found,
                "the link path whose role changed must remain live through its reaction"
            );
        });
    }

    fn challenge_changed(&mut self, over: &LinkIdOf<T>) {
        self.challenge_notices(|mut links| {
            links.for_each_mut(|_, steps| {
                let (key, steps) = steps.next(|key| key);
                if &key == over {
                    steps.next(|mut firing| firing.fire(()));
                }
            });
        });
    }

    fn record_used_id(&mut self, id: &ConnectionId, over: &LinkIdOf<T>) {
        let changed = self.used_id(|list_pat![ids, issuer]| {
            LocalIdFields::<T> { ids, issuer }.record_used_id(id, over)
        });
        self.id_deadlines(|firing| firing.defer());
        if changed {
            self.local_ids(|mut firing| firing.fire(()));
        }
    }

    fn with_requests<R>(&mut self, run: impl FnOnce(MigrationRequests<'_, T, P>) -> R) -> R {
        self.requests(|list_pat![path, requests, links]| {
            run(MigrationRequests {
                path,
                requests,
                links,
            })
        })
    }
}

impl<I: Pos, T, P, Tokens> ApplyValidation<T, P> for DeclaredMigration<'_, I, T, P, Tokens>
where
    T: Choices<Clock: 'static>,
    T::Side: StateSide<NewTokens = Tokens>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Tokens: 'static,
{
    fn with_tokens<R>(&mut self, run: impl FnOnce(&mut Tokens) -> R) -> R {
        self.tokens(run)
    }

    fn new_token_pending_changed(&mut self) {
        self.token_notice(|mut firing| firing.fire(()));
    }

    fn next_concluding_member<R>(
        &mut self,
        cursor: &mut usize,
        visit: impl FnOnce(&LinkIdOf<T>, MigrationMember<'_, T>) -> R,
    ) -> Option<R> {
        self.member(|list_pat![mut links, clock]| {
            for (index, (_, list_pat![key, role, migration, used, validation])) in
                links.iter_mut().enumerate().skip(*cursor)
            {
                if validation.has_conclusion() {
                    *cursor = index;
                    return Some(visit(
                        key,
                        MigrationMember {
                            role,
                            migration,
                            used,
                            validation,
                            clock,
                        },
                    ));
                }
            }
            None
        })
    }
}
