//! Reactions to a root close, in the order of the protocol shares.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_closing_reactions {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, $row:ty, $view:ty $(, [$($observer:ident)::+])?)
    ) => {
        $($callback)+! {
            $($state)* => [
                call [$crate::v1::operations::UpdateHandleCloseReason<$choices, $parts>] [CloseHandleLoan]
                    needs [<$crate::v1::operations::UpdateHandleCloseReason<$choices, $parts> as
                        ::nitori_driver::react::Reaction<$crate::v1::component_events::CloseReasonWritten>>::Needs]
                    on [$crate::kind::Connection<$choices, $parts>] from [$view] {
                        borrow CloseHandleValues {
                            mut handle_state: <$row as $crate::v1::ConnectionRootSlots>::handle_state,
                            ref close_reason: <$row as $crate::v1::ConnectionRootSlots>::close_reason,
                        }
                    }
                call [$crate::v1::operations::CancelHandshake] [CancelHandshakeLoan]
                    needs [<$crate::v1::operations::CancelHandshake as
                        ::nitori_driver::react::Reaction<$crate::v1::component_events::CloseReasonWritten>>::Needs]
                    on [$crate::kind::Connection<$choices, $parts>] from [$view] {
                        borrow CancelHandshakeValues {
                            ref handshake_cancellation: <$row as $crate::v1::ConnectionRootSlots>::handshake_cancellation,
                        }
                    }
                call [$crate::v1::operations::ReleaseExporter<$crate::v1::operations::ExporterOf<$choices>>] [ReleaseExporterLoan]
                    needs [<$crate::v1::operations::ReleaseExporter<$crate::v1::operations::ExporterOf<$choices>> as
                        ::nitori_driver::react::Reaction<$crate::v1::component_events::CloseReasonWritten>>::Needs]
                    on [$crate::kind::Connection<$choices, $parts>] from [$view] {
                        borrow ReleaseExporterValues {
                            mut connection_exporter: <$row as $crate::v1::ConnectionRootSlots>::connection_exporter,
                        }
                    }
                call [$crate::v1::operations::ReportCloseReason<$choices, $parts>] [ReportCloseLoan]
                    needs [<$crate::v1::operations::ReportCloseReason<$choices, $parts> as
                        ::nitori_driver::react::Reaction<$crate::v1::component_events::CloseReasonWritten>>::Needs]
                    on [$crate::kind::Connection<$choices, $parts>] from [$view] {
                        borrow ReportCloseValues {
                            mut events: <$row as $crate::v1::ConnectionRootSlots>::events,
                            ref close_reason: <$row as $crate::v1::ConnectionRootSlots>::close_reason,
                            ref clock: ::nitori_driver::need::LentClock<
                                <$choices as $crate::clock::ConnectionChoices>::Clock,
                            >,
                        }
                    }
                scoped [WakeClosingPaths] [::nitori_driver::need::View<'a,
                    $crate::v1::operations::PreferredAddressWake<$choices>,
                    ::nitori_driver::need::EmptyPos,
                >] on [$crate::kind::Connection<$choices, $parts>] {
                    |root, _at, _context| {
                        use ::nitori_driver::driver::child_storage;
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        Some(child_storage::<Root, Path, _, _>(root.into_parts()).iter_mut()
                            .map(|(_, path)| &mut path.data.preferred_address_migration)
                            .collect())
                    }
                }
                scoped [RefreshClosingStrategy] [$crate::v1::operations::RefreshStrategyLoan<'a, $choices, $parts>]
                    on [$crate::kind::Connection<$choices, $parts>] {
                    |root, _at, _context| {
                        let root = root.into_parts();
                        let ::nitori_driver::nitori_hetero::list_pat![_, _, paths] = root.children.into_mut();
                        let planners = paths.iter_mut().flat_map(|(_, path)| {
                            let ::nitori_driver::nitori_hetero::list_pat![links] = path.children.into_mut();
                            links.iter_mut().map(|(_, link)| &mut link.data.planner)
                        }).collect();
                        let state = root.data;
                        Some($crate::v1::operations::RefreshStrategyLoan {
                            state: ::nitori_driver::nitori_hetero::list![
                                &mut state.send_strategy, &state.initial_keys, &state.handshake_keys,
                                &state.own_zero_rtt_keys, &state.keys, &state.handshake_confirmation,
                                &state.close_reason,
                            ],
                            planners,
                        })
                    }
                }
                reaction [FireSendKeysChanged] [SendKeysFiring] point [$crate::v1::send_planning::SendKeysChanged]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped shares {
                        [$crate::__v1_closing_reactions]($choices, $parts, send_keys_changed)
                    }
                reaction [FireClosing] [ClosingFiring] point [$crate::v1::component_events::CloseReasonWritten]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped shares {
                        [$crate::__v1_closing_reactions]($choices, $parts)
                        $(, [$($observer)::+](close_reason_written))?
                    }
            ]
        }
    };
    (reactions [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty, send_keys_changed)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::v1::operations::RefreshSendStrategy<$choices, $parts>] with [RefreshClosingStrategy]
            ]
        }
    };
    (reactions [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::v1::operations::UpdateHandleCloseReason<$choices, $parts>] with [$crate::v1::operations::UpdateHandleCloseReason<$choices, $parts>]
                [$crate::v1::operations::CancelHandshake] with [$crate::v1::operations::CancelHandshake]
                [$crate::v1::operations::ReleaseExporter<$crate::v1::operations::ExporterOf<$choices>>] with [$crate::v1::operations::ReleaseExporter<$crate::v1::operations::ExporterOf<$choices>>]
                [$crate::v1::operations::ReportCloseReason<$choices, $parts>] with [$crate::v1::operations::ReportCloseReason<$choices, $parts>]
                [$crate::v1::operations::WakePreferredAddressMigration<$choices>] with [WakeClosingPaths]
                [$crate::v1::operations::RefreshSendStrategy<$choices, $parts>] with [RefreshClosingStrategy]
            ]
        }
    };
}

/// Binds the descendant projections used by root close reactions.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_closing_reactions {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_closing_reactions!(@bind $q, $choices, $parts,
            WakeClosingPaths, $crate::v1::operations::PreferredAddressWake<$choices>
        );
        $crate::__v1_bind_closing_reactions!(@bind $q, $choices, $parts,
            RefreshClosingStrategy, $crate::v1::operations::RefreshStrategyNeeds<$choices, $parts>
        );
    };
    (@bind $q:ty, $choices:ty, $parts:ty, $plan:ty, $needs:ty) => {
        $crate::__v1_bind_reaction_plan!($q, $crate::kind::Connection<$choices, $parts>, $plan, $needs);
    };
}

/// Bind a declared projection as the inputs of a reaction.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_reaction_plan {
    ($q:ty, $kind:ty, $plan:ty, $needs:ty) => {
        impl ::nitori_driver::call::BindLoan<$q, $kind, $needs> for $plan {
            fn bind<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $kind,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(
                    ::nitori_driver::need::View<'a, $needs, ::nitori_driver::need::EmptyPos>,
                ) -> R,
            ) -> Option<R> {
                <Self as ::nitori_driver::driver::ScopedOperation<$q, $kind>>::lend(
                    root, at, context, f,
                )
            }
        }
    };
}

/// Register the root steps of confirming the handshake and the reactions that follow.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_confirmation_operations {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $discard:ty $(, [$($observer:ident)::+])?)
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped [MarkHandshakeConfirmed] [&'a mut $crate::v1::confirmation::HandshakeConfirmation]
                    on [$crate::kind::Connection<$choices, $parts>] {
                        |root, at, context| {
                            use ::nitori_driver::driver::OperationView;
                            type Root = $crate::kind::Connection<$choices, $parts>;
                            Some(<$q as OperationView<Root>>::view(root, at, context)?.handshake_confirmation)
                        }
                    }
                reaction [FireHandshakeConfirmed] [HandshakeConfirmedFiring]
                    point [$crate::v1::component_events::HandshakeConfirmed]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped shares {
                        [$crate::__v1_confirmation_operations]($q, $choices, $parts, $discard)
                        $(, [$($observer)::+](handshake_confirmed))?
                    }
                scoped confirm_handshake [ConfirmHandshake] [ConfirmHandshakeLoan<'a>]
                    on [$crate::kind::Connection<$choices, $parts>] {
                        phases {
                            mark => [MarkHandshakeConfirmed],
                            notify => [FireHandshakeConfirmed],
                        }
                    }
            ]
        }
    };
    (reactions [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty, $discard:ty)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::v1::operations::DiscardHandshake<$choices, $parts, $q>] with [$discard]
                [$crate::v1::operations::RefreshSendStrategy<$choices, $parts>] with [RefreshClosingStrategy]
                [$crate::v1::operations::WakePreferredAddressMigration<$choices>] with [WakeClosingPaths]
            ]
        }
    };
}

/// Declares the validation notice and the role's ordered updates.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_link_path_reactions {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $row:ty, $path_row:ty, $view:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                call [$crate::v1::operations::UpdateLinkPathExpiry<
                    $choices, <$path_row as $crate::v1::LogicalPathSlots>::packet_numbers
                >] [LinkPathExpiryLoan]
                    needs [<$crate::v1::operations::UpdateLinkPathExpiry<
                        $choices, <$path_row as $crate::v1::LogicalPathSlots>::packet_numbers
                    > as ::nitori_driver::react::Reaction<$crate::role::LinkPathRoleChanged>>::Needs]
                    on [$crate::kind::LinkPath<$choices, $parts>] from [$view] {
                        borrow LinkPathExpiryValues {
                            mut expiry: <$row as $crate::v1::LinkPathSlots>::expiry,
                            ref role: <$row as $crate::v1::LinkPathSlots>::role,
                            mut parent.parent.timers: ::nitori_driver_timer::TimerTable<
                                <$choices as $crate::clock::ConnectionChoices>::Clock,
                                $crate::kind::ConnectionPriority,
                            >,
                            copy wakers.expiry as expiry_waker: ::nitori_driver::need::ComponentWaker,
                        }
                    }
                reaction [FireSendIntentsUnfulfilled] [SendIntentsUnfulfilledFiring]
                    point [$crate::v1::operations::SendIntentsUnfulfilled<$choices, $parts>]
                    on [$crate::kind::LinkPath<$choices, $parts>] from_scoped {
                    }
                scoped [UpdatePlannerRolePlan] [PlannerRoleLoan<'a>]
                    on [$crate::kind::LinkPath<$choices, $parts>] {
                        phases { unfulfilled => [FireSendIntentsUnfulfilled], }
                    }
                reaction [FireLinkPathRoleChanged] [LinkPathRoleChangedLoan]
                    point [$crate::role::LinkPathRoleChanged]
                    on [$crate::kind::LinkPath<$choices, $parts>] from_scoped shares {
                        [$crate::__v1_link_path_reactions]($q, $choices, $parts, $path_row)
                    }
                reaction [PathValidationConcludedReaction] [PathValidationConcludedLoan]
                    point [$crate::v1::component_events::PathValidationConcluded]
                    on [$crate::kind::LinkPath<$choices, $parts>] from [$view] {
                        [$crate::v1::operations::WakeValidation<$choices>]
                        wake WakeValidationValues output [scalar] {
                            mut parent.path_input: <$path_row as $crate::v1::LogicalPathSlots>::path_input,
                        }
                    }
            ]
        }
    };
    (
        reactions [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $path_row:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                [$crate::v1::operations::UpdateLinkPathExpiry<
                    $choices, <$path_row as $crate::v1::LogicalPathSlots>::packet_numbers
                >] with [$crate::v1::operations::UpdateLinkPathExpiry<
                    $choices, <$path_row as $crate::v1::LogicalPathSlots>::packet_numbers
                >]
                [$crate::v1::operations::UpdatePlannerRole<$choices, $parts, $q>] with [UpdatePlannerRolePlan]
            ]
        }
    };
}

/// Binds the role and planner fields, with the follow-up reaction in the same batch.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_planner_role {
    ($q:ty, $choices:ty, $parts:ty) => {
        impl $crate::v1::recovery::projection::ComponentProjection<
            $crate::v1::operations::UpdatePlannerRole<$choices, $parts, $q>
        > for $q {
            type Loan<'a> = PlannerRoleLoan<'a>;
        }

        $crate::__v1_bind_reaction_plan!(
            $q, $crate::kind::LinkPath<$choices, $parts>, UpdatePlannerRolePlan,
            $crate::v1::recovery::projection::ComponentInputs<
                $q, $crate::v1::operations::UpdatePlannerRole<$choices, $parts, $q>,
            >
        );

        impl $crate::v1::sending::planned_batch::PlannerRolePhases<$choices, $parts>
            for PlannerRoleLoan<'_>
        {
            fn fields(
                &mut self,
            ) -> ::nitori_driver::nitori_hetero::List![
                &mut $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>,
                &$crate::role::LinkPathRole<$crate::clock::InstantOf<$choices>>,
                &mut $crate::v1::send_planning::SendStrategyCore<
                    $crate::v1::send_planning::SendStrategyOf<$choices, $parts>,
                >
            ] {
                use ::nitori_driver::driver::OperationView;
                type Kind = $crate::kind::LinkPath<$choices, $parts>;
                let view = <$q as OperationView<Kind>>::view(self.root.reborrow(), &self.at, self.context)
                    .expect("the changed link path is live");
                ::nitori_driver::nitori_hetero::list![
                    view.planner, &*view.role, view.parent.parent.send_strategy,
                ]
            }

            fn unfulfilled(&mut self, intents: &[<
                $crate::v1::send::SendTypes<$choices, $parts> as $crate::send_strategy::SendStrategyTypes
            >::SendIntents]) {
                self.unfulfilled(|mut firing| firing.fire(intents))
                    .flatten()
                    .expect("the changed link path can report its unfulfilled intents");
            }
        }
    };
}

/// Declares root-wide or logical-path-local wake reactions.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_planner_notices {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [WakeRootPlanners] [::std::vec::Vec<&'a mut
                    $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>
                >] on [$crate::kind::Connection<$choices, $parts>] {
                    |root, _at, _context| {
                        use ::nitori_driver::driver::child_storage;
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        type Over = $crate::kind::LinkPath<$choices, $parts>;
                        Some(child_storage::<Root, Path, _, _>(root.into_parts()).iter_mut().flat_map(
                            |(_, path)| child_storage::<Path, Over, _, _>(path).iter_mut()
                                .map(|(_, link)| &mut link.data.planner),
                        ).collect())
                    }
                }
                scoped [WakePathPlanners] [::std::vec::Vec<&'a mut
                    $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>
                >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                    |root, at, _context| {
                        use ::nitori_driver::{driver::{child_key_step, child_storage}};
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        type Over = $crate::kind::LinkPath<$choices, $parts>;
                        let key = child_key_step::<Root, Path, _>(at.route())?.key;
                        let paths = child_storage::<Root, Path, _, _>(root.into_parts());
                        let path = paths.get_key_mut(key)?;
                        Some(child_storage::<Path, Over, _, _>(path).iter_mut()
                            .map(|(_, link)| &mut link.data.planner).collect())
                    }
                }
                reaction [FireHandshakeDonePendingChanged] [HandshakeDonePendingFiring]
                    point [$crate::v1::component_events::HandshakeDonePendingChanged]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanners<$choices, $parts>] with [WakeRootPlanners]
                    }
                reaction [FireNewTokenPendingChanged] [NewTokenPendingFiring]
                    point [$crate::v1::component_events::NewTokenPendingChanged]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanners<$choices, $parts>] with [WakeRootPlanners]
                    }
                reaction [FireSendIntentsChanged] [SendIntentsFiring]
                    point [$crate::v1::component_events::SendIntentsChanged]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanners<$choices, $parts>] with [WakeRootPlanners]
                    }
                reaction [FireAckPendingChanged] [AckPendingFiring]
                    point [$crate::v1::component_events::AckPendingChanged]
                    on [$crate::kind::LogicalPath<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanners<$choices, $parts>] with [WakePathPlanners]
                    }
                reaction [FireDestinationConnectionIdsChanged] [DestinationIdsFiring]
                    point [$crate::v1::component_events::DestinationConnectionIdsChanged]
                    on [$crate::kind::LogicalPath<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanners<$choices, $parts>] with [WakePathPlanners]
                    }
                reaction [FireLocalConnectionIdsChanged] [LocalIdsFiring]
                    point [$crate::v1::component_events::LocalConnectionIdsChanged]
                    on [$crate::kind::LogicalPath<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanners<$choices, $parts>] with [WakePathPlanners]
                    }
            ]
        }
    };
}

/// Connects the root and logical-path projections to their wake reactions.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_planner_notices {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_reaction_plan!(
            $q, $crate::kind::Connection<$choices, $parts>, WakeRootPlanners,
            $crate::v1::operations::PlannerFields<$choices, $parts>
        );
        $crate::__v1_bind_reaction_plan!(
            $q, $crate::kind::LogicalPath<$choices, $parts>, WakePathPlanners,
            $crate::v1::operations::PlannerFields<$choices, $parts>
        );
    };
}

/// Declares the v1-only contribution to CRYPTO output changes.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_root_crypto_contents {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [BorrowRootCryptoContents] [RootCryptoContents<'a>]
                    on [$crate::kind::Connection<$choices, $parts>] {
                        |root, _at, _context| { Some(RootCryptoContents { root }) }
                    }
                reaction [FireCryptoOutputChanged] [CryptoOutputFiring]
                    point [$crate::v1::component_events::CryptoOutputChanged]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::ObserveDescendantContents<
                            $choices, $parts, $q,
                        >] with [BorrowRootCryptoContents]
                    }
            ]
        }
    };
}

/// Selects the pending-content columns for a v1-only composition.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_root_crypto_contents {
    ($q:ty, $choices:ty, $parts:ty) => {
        /// The root key and planner fields used to announce fresh CRYPTO.
        pub struct RootCryptoContents<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
        }

        impl $crate::v1::recovery::projection::ComponentProjection<
            $crate::v1::operations::ObserveDescendantContents<
                $choices, $parts, $q,
            >,
        > for $q {
            type Loan<'a> = RootCryptoContents<'a>;
        }

        impl $crate::v1::sending::planned_batch::DescendantContentPhases<$choices, $parts, $q>
            for RootCryptoContents<'_>
        {
            fn for_each_planner(
                &mut self,
                mut visit: impl FnMut(
                    &mut $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>,
                    $crate::v1::send::pending_driver::GatherV1Content<'_, $choices>,
                ),
            ) {
                use ::nitori_driver::{nitori_hetero::{list, list_pat}};
                let root = self.root.reborrow().into_parts();
                let list_pat![_, _, paths] = root.children.into_mut();
                let root = root.data;
                for (_, path) in paths.iter_mut() {
                    let data = &path.data;
                    let list_pat![links] = path.children.into_mut();
                    for (_, link) in links.iter_mut() {
                        let over = link.data;
                        visit(&mut over.planner, list![
                            &data.ack_obligations, &data.receive_journals,
                            &root.crypto_sender, &root.side_state, &root.new_tokens,
                            &data.connection_ids, &over.pending_probe_pings, &over.pending_path_response,
                            &over.pending_pmtu_probe, &over.path_validation, &over.close_packet,
                        ]);
                    }
                }
            }
        }

        $crate::__v1_bind_reaction_plan!(
            $q, $crate::kind::Connection<$choices, $parts>, BorrowRootCryptoContents,
            $crate::v1::recovery::projection::ComponentInputs<
                $q, $crate::v1::operations::ObserveDescendantContents<
                    $choices, $parts, $q,
                >,
            >
        );
    };
}

/// Declares the root publisher's notification from an ending established layer.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_established_notices {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [WakeEstablishedPlanners] [Vec<&'a mut
                    $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>
                >] on [$crate::kind::Established<$choices, $parts>] {
                    |root, _at, _context| {
                        use ::nitori_driver::driver::child_storage;
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        type Link = $crate::kind::LinkPath<$choices, $parts>;
                        Some(child_storage::<Root, Path, _, _>(root.into_parts()).iter_mut()
                            .flat_map(|(_, path)| child_storage::<Path, Link, _, _>(path).iter_mut()
                                .map(|(_, link)| &mut link.data.planner))
                            .collect())
                    }
                }
                reaction [FireEstablishedSendIntentsChanged] [EstablishedSendIntentsFiring]
                    point [$crate::v1::component_events::SendIntentsChanged]
                    on [$crate::kind::Established<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanners<$choices, $parts>] with [WakeEstablishedPlanners]
                    }
            ]
        }
    };
}

/// Binds the ordered planners at a layer's end.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_established_notices {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_reaction_plan!(
            $q, $crate::kind::Established<$choices, $parts>, WakeEstablishedPlanners,
            $crate::v1::operations::PlannerFields<$choices, $parts>
        );
    };
}
