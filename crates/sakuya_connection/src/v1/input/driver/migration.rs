//! Project migration fields from the logical path of a received packet.

/// Bind the migration consumed after packet processing and path validation.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_receive_migration {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            CheckReceiveAddress on Path: [List![
                Mut<ConnectionMigrationOf<Choices>>,
                Under<KeyPhaseNumbers, List![
                    OwnKey<LinkIdOf<Choices>>, Ref<LinkPathRole<InstantOf<Choices>>>,
                    Mut<LinkPathMigrationOf<Choices>>,
                ]>,
            ]];
            AdmitReceiveLink on Path: [List![
                OwnKey<PathKey<Protocol>>, Ref<ConnectionIdsOf<Choices>>, Ref<LocalTransportParameters<V1>>,
                Mut<ConnectionMigrationOf<Choices>>, Requests<NodeRequest<Root, Root>>, Requests<NodeRequest<Root, Path>>,
                Under<KeyPhaseNumbers, List![
                    Ref<LinkPathRole<InstantOf<Choices>>>, Ref<LinkPathMigrationOf<Choices>>,
                    Ref<LocalConnectionIdUsedByPeer>,
                ]>,
                Under<HandshakeConfirmation, Ref<LinkFacts>>,
            ]];
            MigrationArrival on Path: [List![
                Ref<ConnectionIdsOf<Choices>>,
                Under<KeyPhaseNumbers, List![Ref<LinkPathRole<InstantOf<Choices>>>, Ref<LocalConnectionIdUsedByPeer>]>,
            ]];
            MigrationRecoveryPaths on Path: [List![
                Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
                Under<KeyPhaseNumbers, List![
                    Ref<LinkPathRole<InstantOf<Choices>>>, Ref<LinkPathMigrationOf<Choices>>, Ref<LocalConnectionIdUsedByPeer>,
                ]>,
                Under<HandshakeConfirmation, Ref<LinkFacts>>,
                Under<KeyPhaseNumbers, List![
                    Ref<RecoveryRtt<RttOf<Choices, Protocol>>>, OwnAddress<KeyAddress<Root, Recovery>>,
                ]>,
            ]];
            MigrationState on Path: [Mut<ConnectionMigrationOf<Choices>>];
            MigrationLinks on Path: [Under<KeyPhaseNumbers, Ref<LinkPathRole<InstantOf<Choices>>>>];
            MigrationMemberInputs on Path: [Under<KeyPhaseNumbers, List![
                Mut<LinkPathRole<InstantOf<Choices>>>, Mut<LinkPathMigrationOf<Choices>>,
                Mut<LocalConnectionIdUsedByPeer>, Mut<PathValidationOf<Choices>>,
            ]>];
            MigrationChallenge on Path: [Under<KeyPhaseNumbers, Mut<DriverLinkPathPlannerOf<Choices, Protocol>>>];
            MigrationQueue on Path: [List![
                Requests<NodeRequest<Root, Path>>, Requests<NodeRequest<Root, Link>>,
            ]];
            MigrationTokens on Path: [Mut<<SideChoice as StateSide>::NewTokens>];
        }

        /// Migration runs at the current logical path, with access to matching link entries.
        pub struct ReceiveMigration;

        /// Fields for migration are borrowed from the same batch as the packet.
        pub struct ReceiveMigrationLoan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            path: $crate::share::PathKey<$parts>,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for ReceiveMigration
        {
            const DEPTH: usize = {
                let role = <FireLinkPathRoleChanged as ::nitori_driver::driver::PlanDepth<
                    $q, $crate::kind::LinkPath<$choices, $parts>,
                >>::DEPTH;
                let ids = <ReceiveConnectionIds as ::nitori_driver::driver::PlanDepth<
                    $q, $crate::kind::LogicalPath<$choices, $parts>,
                >>::DEPTH;
                let tokens = <FireNewTokenPendingChanged as ::nitori_driver::driver::PlanDepth<
                    $q, $crate::kind::Connection<$choices, $parts>,
                >>::DEPTH;
                let deps = if role > ids { role } else { ids };
                if deps > tokens { deps + 1 } else { tokens + 1 }
            };
        }

        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for ReceiveMigration
        {
            type View<'a> = ReceiveMigrationLoan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>, $crate::kind::LogicalPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                run: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::driver::child_key_step;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                ::nitori_driver::structure::resolve_node(&root, at.route())?;
                let path = child_key_step::<Root, Path, _>(at.route())?.key.clone();
                Some(run(ReceiveMigrationLoan { root, path, context }))
            }
        }

        impl ReceiveMigrationLoan<'_> {
            fn lend<Plan, R>(&mut self, f: impl for<'a> FnOnce(Plan::View<'a>) -> R) -> R
            where
                Plan: ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LogicalPath<$choices, $parts>>,
            {
                use ::nitori_driver::{driver::expect_live_plan, structure::KeyAddress};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let at = KeyAddress::<Root, Root>::child::<Path, _>(self.path.clone());
                let result = Plan::lend(self.root.reborrow(), &at, self.context, f);
                expect_live_plan::<Path, Plan, _>(result, "migration loan")
            }


            fn migration_link_at(
                &self, over: &$crate::clock::LinkIdOf<$choices>,
            ) -> ::nitori_driver::structure::KeyAddress<
                $crate::kind::Connection<$choices, $parts>, $crate::kind::LinkPath<$choices, $parts>,
            > {
                use ::nitori_driver::structure::KeyAddress;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                KeyAddress::<Root, Root>::below::<Path, _, _>(
                    self.path.clone(), KeyAddress::<Path, Path>::child::<Link, _>(over.clone()),
                )
            }
        }

        impl $crate::v1::migration::rules::native::ApplyProcessedPacket<$choices, $parts>
            for ReceiveMigrationLoan<'_>
        {
            fn arrival<R>(
                &mut self, over: &$crate::clock::LinkIdOf<$choices>,
                read: impl FnOnce(
                    &$crate::v1::connection_ids::ConnectionIdsOf<$choices>,
                    &$crate::role::LinkPathRole<$crate::clock::InstantOf<$choices>>,
                    &$crate::v1::connection_ids::LocalConnectionIdUsedByPeer,
                ) -> R,
            ) -> Option<R> {
                use ::nitori_driver::nitori_hetero::list_pat;
                self.lend::<MigrationArrival, _>(|list_pat![ids, paths]| {
                    let list_pat![role, used] = paths.get(over)?;
                    Some(read(ids, role, used))
                })
            }

            fn with_recovery_paths<R>(
                &mut self,
                read: impl FnOnce($crate::v1::migration::rules::native::RecoveryPaths<'_, $choices, $parts>) -> R,
            ) -> R {
                use ::nitori_driver::{driver::child_key_step, nitori_hetero::list_pat};
                use $crate::v1::migration::rules::native::{MigrationPath, RecoveryPath, RecoveryPaths};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                self.lend::<MigrationRecoveryPaths, _>(|list_pat![peer, thresholds, links, entries, recoveries]| {
                    let paths = links.iter().map(|(link, list_pat![role, migration, used])| {
                        let rtt = recoveries.iter().find_map(|(_, list_pat![rtt, address])| {
                            let path = child_key_step::<Root, Path, _>(address.route())?;
                            let over = child_key_step::<Path, Link, _>(path.below)?;
                            (over.key == link).then_some(*rtt)
                        });
                        RecoveryPath {
                            path: MigrationPath {
                                link, role, migration, used, entry: entries.get(link).copied(),
                            },
                            rtt,
                        }
                    }).collect();
                    read(RecoveryPaths { paths, peer, thresholds })
                })
            }

            fn with_migration<R>(
                &mut self,
                run: impl FnOnce(&mut $crate::v1::migration::rules::ConnectionMigrationOf<$choices>) -> R,
            ) -> R {
                self.lend::<MigrationState, _>(run)
            }

            fn link_keys(&mut self) -> Vec<$crate::clock::LinkIdOf<$choices>> {
                self.lend::<MigrationLinks, _>(|links| links.keys().cloned().collect())
            }

            fn with_member<R>(
                &mut self, over: &$crate::clock::LinkIdOf<$choices>,
                run: impl FnOnce($crate::v1::migration::rules::native::MigrationMember<'_, $choices>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::nitori_hetero::list_pat;
                use $crate::v1::migration::rules::native::MigrationMember;
                self.lend::<MigrationMemberInputs, _>(|mut links| {
                    let list_pat![role, migration, used, validation] = links.get_mut(over)?;
                    Some(run(MigrationMember { role, migration, used, validation }))
                })
            }

            fn role_changed(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                use ::nitori_driver::driver::ScopedOperation;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                // The role was just changed on this link path in the same batch.
                let at = self.migration_link_at(over);
                <FireLinkPathRoleChanged as ScopedOperation<$q, Link>>::lend(
                    self.root.reborrow(), &at, self.context, |mut firing| firing.fire(()),
                ).flatten().expect("the changed link path must lend its role reaction");
            }

            fn challenge_changed(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                use ::nitori_driver::driver::ShortReaction;
                self.lend::<MigrationChallenge, _>(|mut links| {
                    if let Some(planner) = links.get_mut(over) {
                        ShortReaction::<PathChallengePendingChangedReaction>::HANDLE.fire(
                            PathChallengePendingChangedLoan::from_fields(planner), (),
                        );
                    }
                });
            }

            fn record_used_id(
                &mut self, id: &::sakuya_wire_v1::connection_id::ConnectionId,
                over: &$crate::clock::LinkIdOf<$choices>,
            ) {
                use ::nitori_driver::{driver::ScopedOperation, structure::KeyAddress};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let at = KeyAddress::<Root, Root>::child::<Path, _>(self.path.clone());
                <ReceiveConnectionIds as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &at, self.context, |mut ids| ids.record_used_id(id, over),
                );
            }

            fn with_requests<R>(
                &mut self,
                run: impl FnOnce($crate::v1::migration::rules::native::MigrationRequests<'_, $choices, $parts>) -> R,
            ) -> R {
                let path = self.path.clone();
                self.lend::<MigrationQueue, _>(|::nitori_driver::nitori_hetero::list_pat![requests, links]| {
                    run($crate::v1::migration::rules::native::MigrationRequests { path, requests, links })
                })
            }
        }

        impl $crate::v1::migration::rules::native::ApplyValidation<$choices, $parts>
            for ReceiveMigrationLoan<'_>
        {
            fn with_tokens<R>(
                &mut self,
                run: impl FnOnce(&mut <<$choices as $crate::v1::common_choices::V1Choices>::Side as $crate::v1::state_choices::StateSide>::NewTokens) -> R,
            ) -> R {
                self.lend::<MigrationTokens, _>(run)
            }

            fn new_token_pending_changed(&mut self) {
                use ::nitori_driver::{driver::ScopedOperation, structure::KeyAddress};
                type Root = $crate::kind::Connection<$choices, $parts>;
                // The effective token change and its reaction share the live root.
                <FireNewTokenPendingChanged as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(), &KeyAddress::here(), self.context, |mut firing| firing.fire(()),
                ).flatten().expect("the root must lend its new-token reaction");
            }
        }
    };
}
