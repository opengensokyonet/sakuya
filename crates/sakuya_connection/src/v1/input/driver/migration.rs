//! Project migration fields from the logical path of a received packet.

/// Bind the migration consumed after packet processing and path validation.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_receive_migration {
    ($q:ty, $choices:ty, $parts:ty) => {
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
                use ::nitori_driver::driver::OperationView;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let at = self.migration_link_at(over);
                let view = <$q as OperationView<Link>>::view(self.root.reborrow(), &at, self.context)?;
                Some(read(view.parent.connection_ids, view.role, view.local_connection_id_used_by_peer))
            }

            fn recovery_paths(&mut self) -> $crate::v1::migration::rules::native::RecoveryPaths<'_, $choices, $parts> {
                use ::nitori_driver::{driver::child_storage_ref, nitori_hetero::list_pat};
                use $crate::v1::migration::rules::native::{MigrationPath, RecoveryPath, RecoveryPaths};
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                let list_pat![_, entries, paths] = self.root.children();
                let path = paths.find(&self.path)
                    .and_then(|handle| paths.get(handle))
                    .expect("the receive call runs at a live logical path");
                let links = child_storage_ref::<Path, Link, _, _>(path);
                let paths = links.iter().map(|(over, link)| {
                    let entry = entries.find(over).and_then(|handle| entries.get(handle));
                    let recovery = child_storage_ref::<Link, Recovery, _, _>(link).as_ref();
                    RecoveryPath {
                        path: MigrationPath {
                            link: over,
                            role: &link.data.role,
                            migration: &link.data.migration,
                            used: &link.data.local_connection_id_used_by_peer,
                            entry: entry.map(|entry| &entry.data.link_facts),
                        },
                        rtt: recovery.map(|recovery| &recovery.data.rtt),
                    }
                }).collect();
                RecoveryPaths {
                    paths,
                    peer: &self.root.data().recovery_peer_limits,
                    thresholds: &self.root.data().recovery_thresholds,
                }
            }

            fn migration(&mut self) -> &mut $crate::v1::migration::rules::ConnectionMigrationOf<$choices> {
                use ::nitori_driver::driver::child_storage;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let paths = child_storage::<Root, Path, _, _>(self.root.reborrow().into_parts());
                let path = paths.find(&self.path)
                    .and_then(|handle| paths.get_mut(handle))
                    .expect("the receive call runs at a live logical path");
                &mut path.data.migration
            }

            fn link_keys(&mut self) -> Vec<$crate::clock::LinkIdOf<$choices>> {
                use ::nitori_driver::driver::child_storage_ref;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let paths = child_storage_ref::<Root, Path, _, _>(&self.root);
                let path = paths.find(&self.path)
                    .and_then(|handle| paths.get(handle))
                    .expect("the receive call runs at a live logical path");
                child_storage_ref::<Path, Link, _, _>(path).iter()
                    .map(|(key, _)| key.clone()).collect()
            }

            fn member(
                &mut self, over: &$crate::clock::LinkIdOf<$choices>,
            ) -> Option<$crate::v1::migration::rules::native::MigrationMember<'_, $choices>> {
                use ::nitori_driver::driver::OperationView;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let at = self.migration_link_at(over);
                let view = <$q as OperationView<Link>>::view(self.root.reborrow(), &at, self.context)?;
                Some($crate::v1::migration::rules::native::MigrationMember {
                    role: view.role,
                    migration: view.migration,
                    used: view.local_connection_id_used_by_peer,
                    validation: view.path_validation,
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
                use ::nitori_driver::driver::{OperationView, ShortReaction};
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let at = self.migration_link_at(over);
                if let Some(view) = <$q as OperationView<Link>>::view(self.root.reborrow(), &at, self.context) {
                    ShortReaction::<PathChallengePendingChangedReaction>::HANDLE.fire(
                        PathChallengePendingChangedLoan::from_fields(view.planner), (),
                    );
                }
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

            fn requests(&mut self) -> $crate::v1::migration::rules::native::MigrationRequests<'_, $choices, $parts> {
                use ::nitori_driver::driver::{kind_operation_context, operation_context};
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let context = operation_context::<$q>(self.context);
                $crate::v1::migration::rules::native::MigrationRequests {
                    path: self.path.clone(),
                    requests: kind_operation_context::<$q, Path, _>(&context).requests,
                    links: kind_operation_context::<$q, Link, _>(&context).requests,
                }
            }
        }

        impl $crate::v1::migration::rules::native::ApplyValidation<$choices, $parts>
            for ReceiveMigrationLoan<'_>
        {
            fn tokens(&mut self) -> &mut <<$choices as $crate::v1::common_choices::V1Choices>::Side as $crate::v1::state_choices::StateSide>::NewTokens {
                &mut self.root.data_mut().new_tokens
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
