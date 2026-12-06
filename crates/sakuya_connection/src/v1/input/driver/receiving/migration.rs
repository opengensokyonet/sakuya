//! Reborrow each link during migration and validation.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_declared_migration {
    ($name:ident; tokens [$($tokens:tt)+];) => {
        $crate::__v1_declared_migration! {
            @gen [[] [] [] []];
            $name; tokens [$($tokens)+];
        }
    };
    (
        @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        $name:ident; tokens [$($tokens:tt)+];
    ) => {
        use $crate::composition::__private::nitori_driver::need::Members as _;
        $crate::__v1_receive_branches! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            $name, DeclaredMigration;
            @scope [Choices];
            arrival_fields => [List![
                Ref<ConnectionIdsOf<Choices>>,
                Under<PacketNumbers, List![
                    OwnKey<LinkIdOf<Choices>>, Ref<LinkPathRole<InstantOf<Choices>>>, Ref<LocalConnectionIdUsedByPeer>,
                ]>,
            ]];
            paths => [List![
                Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
                Under<PacketNumbers, List![
                    OwnKey<LinkIdOf<Choices>>, Ref<LinkPathRole<InstantOf<Choices>>>,
                    Ref<LinkPathMigrationOf<Choices>>, Ref<LocalConnectionIdUsedByPeer>,
                ]>,
                Under<HandshakeConfirmation, List![OwnKey<LinkIdOf<Choices>>, Ref<LinkFacts>]>,
                Under<PacketNumbers, List![
                    Ref<RecoveryRtt<RttOf<Choices, Protocol>>>, At<LinkPathRole<InstantOf<Choices>>, OwnKey<LinkIdOf<Choices>>>,
                ]>,
            ]];
            state => [List![Mut<ConnectionMigrationOf<Choices>>, Clock<<Choices as ConnectionChoices>::Clock>]];
            links => [Under<PacketNumbers, List![OwnKey<LinkIdOf<Choices>>, Ref<LinkPathRole<InstantOf<Choices>>>]>];
            member => [List![
                Under<PacketNumbers, List![
                    OwnKey<LinkIdOf<Choices>>, Mut<LinkPathRole<InstantOf<Choices>>>,
                    Mut<LinkPathMigrationOf<Choices>>, Mut<LocalConnectionIdUsedByPeer>, Mut<PathValidationOf<Choices>>,
                ]>,
                Clock<<Choices as ConnectionChoices>::Clock>,
            ]];
            role_notices => [EachChild<PacketNumbers, LinkPathRole<InstantOf<Choices>>,
                SequentialNeeds<List![OwnKey<LinkIdOf<Choices>>, Fire<LinkPathRoleChanged>]>,
            >];
            challenge_notices => [EachChild<PacketNumbers, LinkPathRole<InstantOf<Choices>>,
                SequentialNeeds<List![OwnKey<LinkIdOf<Choices>>, Fire<PathChallengePendingChanged>]>,
            >];
            used_id => [List![
                Mut<ConnectionIdsOf<Choices>>,
                Mut<LocalConnectionIdIssuer<<Choices as StateMakerChoices>::ConnectionIdIssuer>>,
            ]];
            id_deadlines => [Fire<ConnectionIdDeadlinesChanged>];
            local_ids => [Fire<LocalConnectionIdsChanged>];
            requests => [List![
                OwnKey<PathKey<Protocol>>,
                Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::LogicalPath<Choices, Protocol>>>,
                Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::LinkPath<Choices, Protocol>>>,
            ]];
            tokens => [Mut<$($tokens)+>];
            token_notice => [At<HandshakeConfirmation, Fire<NewTokenPendingChanged>>];
        }

        impl<I: Pos $($g_decl_lead)*> $crate::v1::migration::rules::native::ApplyProcessedPacket<Choices, Protocol>
            for DeclaredMigration<'_, I $($g_args_lead)*>
        {
            fn arrival<R>(
                &mut self, over: &LinkIdOf<Choices>,
                read: impl FnOnce(
                    &ConnectionIdsOf<Choices>, &LinkPathRole<InstantOf<Choices>>, &LocalConnectionIdUsedByPeer,
                ) -> R,
            ) -> Option<R> {
                self.arrival_fields(|list_pat![ids, paths]| {
                    let (_, list_pat![_, role, used]) = paths.iter()
                        .find(|(_, fields)| &fields.0 == over)?;
                    Some(read(ids, role, used))
                })
            }

            fn with_recovery_paths<R>(
                &mut self,
                read: impl FnOnce($crate::v1::migration::rules::native::RecoveryPaths<'_, Choices, Protocol>) -> R,
            ) -> R {
                use $crate::v1::migration::rules::native::{MigrationPath, RecoveryPath, RecoveryPaths};
                self.paths(|list_pat![peer, thresholds, links, entries, recoveries]| {
                    let paths = links.iter().map(|(_, list_pat![link, role, migration, used])| {
                        let rtt = recoveries.iter().find_map(|(_, list_pat![rtt, key])| (link == key).then_some(*rtt));
                        let entry = entries.iter().find_map(|(_, list_pat![key, facts])| (link == key).then_some(*facts));
                        RecoveryPath { path: MigrationPath { link, role, migration, used, entry }, rtt }
                    }).collect();
                    read(RecoveryPaths { paths, peer, thresholds })
                })
            }

            fn with_migration<R>(
                &mut self, run: impl FnOnce(
                    &mut ConnectionMigrationOf<Choices>,
                    &$crate::composition::__private::nitori_driver::need::LentClock<<Choices as ConnectionChoices>::Clock>,
                ) -> R,
            ) -> R { self.state(|list_pat![migration, clock]| run(migration, clock)) }

            fn link_keys(&mut self) -> Vec<LinkIdOf<Choices>> {
                self.links(|links| links.iter().map(|(_, list_pat![key, _])| key.clone()).collect())
            }

            fn with_member<R>(
                &mut self, over: &LinkIdOf<Choices>,
                run: impl FnOnce($crate::v1::migration::rules::native::MigrationMember<'_, Choices>) -> R,
            ) -> Option<R> {
                use $crate::v1::migration::rules::native::MigrationMember;
                self.member(|list_pat![mut links, clock]| {
                    let (_, list_pat![_, role, migration, used, validation]) = links.iter_mut()
                        .find(|(_, fields)| &fields.0 == over)?;
                    Some(run(MigrationMember { role, migration, used, validation, clock }))
                })
            }

            fn role_changed(&mut self, over: &LinkIdOf<Choices>) {
                self.role_notices(|mut links| {
                    let mut found = false;
                    links.for_each_mut(|_, steps| {
                        let (key, steps) = steps.next(|key| key);
                        if &key == over {
                            found = true;
                            steps.next(|mut firing| firing.fire(()));
                        }
                    });
                    assert!(found, "the link path whose role changed must remain live through its reaction");
                });
            }

            fn challenge_changed(&mut self, over: &LinkIdOf<Choices>) {
                self.challenge_notices(|mut links| links.for_each_mut(|_, steps| {
                    let (key, steps) = steps.next(|key| key);
                    if &key == over {
                        steps.next(|mut firing| firing.fire(()));
                    }
                }));
            }

            fn record_used_id(&mut self, id: &::sakuya_wire_v1::connection_id::ConnectionId, over: &LinkIdOf<Choices>) {
                use $crate::v1::connection_ids::receive_driver::LocalIdFields;
                let changed = self.used_id(|list_pat![ids, issuer]| {
                    LocalIdFields::<Choices> { ids, issuer }.record_used_id(id, over)
                });
                self.id_deadlines(|mut firing| firing.fire(()));
                if changed {
                    self.local_ids(|mut firing| firing.fire(()));
                }
            }

            fn with_requests<R>(
                &mut self,
                run: impl FnOnce($crate::v1::migration::rules::native::MigrationRequests<'_, Choices, Protocol>) -> R,
            ) -> R {
                self.requests(|list_pat![path, requests, links]| {
                    run($crate::v1::migration::rules::native::MigrationRequests { path, requests, links })
                })
            }
        }

        impl<I: Pos $($g_decl_lead)*> $crate::v1::migration::rules::native::ApplyValidation<Choices, Protocol>
            for DeclaredMigration<'_, I $($g_args_lead)*>
        {
            fn with_tokens<R>(&mut self, run: impl FnOnce(&mut $($tokens)+) -> R) -> R {
                self.tokens(run)
            }

            fn new_token_pending_changed(&mut self) {
                self.token_notice(|mut firing| firing.fire(()));
            }
        }
    };
}
