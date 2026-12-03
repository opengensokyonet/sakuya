//! Ordered packet-space retirement and the recovery changes it publishes.

/// Declares independent refreshes using the same fields as recovery start.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_recovery_refresh_reactions {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $view:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireProbeTimeoutInputsChanged] [ProbeTimeoutInputsFiring]
                    point [$crate::v1::recovery::projection::ProbeTimeoutInputsChanged]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::recovery::projection::RefreshProbeTimeout<$choices, $parts>] with [RefreshProbeTimer]
                    }
                reaction [FireLossTimeChanged] [LossTimeFiring]
                    point [$crate::v1::operations::LossTimeChanged]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::RefreshLossTimer<$choices, $parts>] with [RefreshLossDeadline]
                    }
                reaction [FireCongestionDeadlineChanged] [CongestionDeadlineFiring]
                    point [$crate::v1::recovery::projection::CongestionDeadlineChanged]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::recovery::projection::RefreshCongestionTimer<
                            $choices, $parts, $crate::v1::recovery::projection::CongestionDeadlineChanged,
                        >] with [StartPacingDeadline]
                    }
                reaction [FireCongestionChanged] [CongestionChangedFiring]
                    point [$crate::v1::component_events::CongestionChanged]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanner<$choices, $parts>] with [WakeRecoveryPlanner]
                    }
                reaction [FirePmtuDeadlineChanged] [PmtuDeadlineFiring]
                    point [$crate::v1::recovery::projection::PmtuDeadlineChanged]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::recovery::projection::StartPmtuTimer<
                            $choices, $parts, $crate::v1::recovery::projection::PmtuDeadlineChanged,
                        >] with [StartPmtuDeadline]
                    }
                reaction [FirePmtuConcluded] [PmtuConcludedFiring]
                    point [$crate::v1::component_events::PmtuConcluded]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanner<$choices, $parts>] with [WakeRecoveryPlanner]
                    }
            ]
        }
    };
}

/// Binds the concrete timer fields for starting recovery and refreshing its deadlines.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_recovery_refresh_reactions {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_recovery_timers!($q, $choices, $parts);
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            WakeRecoveryPlanner on Recovery: [List![Mut<DriverLinkPathPlannerOf<Choices, Protocol>>]];
        }
        struct RefreshProbeTimer;
        struct RefreshLossDeadline;

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::Recovery<$choices, $parts>>
            for RefreshLossDeadline
        {
            const DEPTH: usize = 0;
        }

        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::Recovery<$choices, $parts>>
            for RefreshLossDeadline
        {
            type View<'a> = ::nitori_driver::need::View<
                'a, $crate::v1::operations::RefreshLossNeeds<$choices, $parts>, ::nitori_driver::need::EmptyPos,
            >;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    $crate::kind::Connection<$choices, $parts>, $crate::kind::Recovery<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                run: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::{list, list_pat}};
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                <LossTimerInputs as ScopedOperation<$q, Recovery>>::lend(
                    root, at, context, |list_pat![timer, table, waker, clock, losses]| {
                        run(list![timer, list![table, waker, clock, losses]])
                    },
                )
            }
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::Recovery<$choices, $parts>>
            for RefreshProbeTimer
        {
            const DEPTH: usize = 1 + <StartProbeTimer as ::nitori_driver::driver::PlanDepth<
                $q, $crate::kind::Recovery<$choices, $parts>,
            >>::DEPTH;
        }

        impl ::nitori_driver::call::BindLoan<
            $q,
            $crate::kind::Recovery<$choices, $parts>,
            $crate::__v1_bind_recovery_refresh_reactions!(@probe $choices, $parts),
        > for RefreshProbeTimer {
            fn bind<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>, $crate::kind::Recovery<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(::nitori_driver::need::View<'a,
                    $crate::__v1_bind_recovery_refresh_reactions!(@probe $choices, $parts),
                    ::nitori_driver::need::EmptyPos,
                >) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::list_pat};
                type Kind = $crate::kind::Recovery<$choices, $parts>;
                <StartProbeTimer as ScopedOperation<$q, Kind>>::lend(
                    root, at, context, |list_pat![settings, _]| f(settings),
                )
            }
        }

        $crate::__v1_bind_reaction_plan!(
            $q, $crate::kind::Recovery<$choices, $parts>, StartProbeTimer,
            ::nitori_driver::nitori_hetero::List![
                $crate::__v1_bind_recovery_refresh_reactions!(@probe $choices, $parts),
                ::nitori_driver::need::Ref<$crate::v1::recovery::projection::RecoveryPeerLimits>,
            ]
        );
        $crate::__v1_bind_reaction_plan!(
            $q, $crate::kind::Recovery<$choices, $parts>, StartPmtuDeadline,
            ::nitori_driver::nitori_hetero::List![
                ::nitori_driver::need::Mut<
                    $crate::__v1_bind_recovery_refresh_reactions!(@pmtu $choices, $parts)
                >,
                ::nitori_driver::nitori_hetero::List![
                    ::nitori_driver::need::Mut<::nitori_driver_timer::TimerTable<
                        <$choices as $crate::clock::ConnectionChoices>::Clock,
                        $crate::kind::ConnectionPriority,
                    >>,
                    ::nitori_driver::need::WakerOf<
                        $crate::__v1_bind_recovery_refresh_reactions!(@pmtu $choices, $parts)
                    >,
                ],
            ]
        );
        $crate::__v1_bind_reaction_plan!(
            $q, $crate::kind::Recovery<$choices, $parts>, StartPacingDeadline,
            ::nitori_driver::nitori_hetero::List![
                ::nitori_driver::need::Mut<$crate::v1::recovery::projection::CongestionTimer<
                    $crate::clock::InstantOf<$choices>,
                >>,
                $crate::v1::recovery::projection::Update<$choices, $parts>,
            ]
        );
        $crate::__v1_bind_reaction_plan!(
            $q, $crate::kind::Recovery<$choices, $parts>, RefreshLossDeadline,
            $crate::v1::operations::RefreshLossNeeds<$choices, $parts>
        );
    };
    (@probe $choices:ty, $parts:ty) => {
        ::nitori_driver::nitori_hetero::List![
            ::nitori_driver::need::Mut<$crate::v1::pto::ProbeTimeout<$crate::clock::InstantOf<$choices>>>,
            $crate::v1::recovery::projection::ProbeTimerNeeds<$choices>,
            $crate::v1::recovery::projection::DeadlineReads<$choices, $parts>,
        ]
    };
    (@pmtu $choices:ty, $parts:ty) => {
        $crate::v1::recovery::projection::RecoveryPmtu<
            $crate::v1::recovery::PmtuOf<$choices, $parts>,
            $crate::clock::InstantOf<$choices>,
        >
    };
}

/// Declares key-discard notifications and retirement on their descendant nodes.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_space_retirement_operations {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $row:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireInitialKeysDiscarded] [InitialKeysDiscardedFiring]
                    point [$crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Initial>]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::spaces::RetireDiscardedInitialSpace<$choices, $parts, $q>] with [RetireDiscardedSpacePlan]
                        [$crate::v1::input::driver::WakeHeldInputs<$choices, $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Initial>>] with [WakeHeldInputsPlan]
                    }
                reaction [FireHandshakeKeysDiscarded] [HandshakeKeysDiscardedFiring]
                    point [$crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Handshake>]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::spaces::RetireDiscardedHandshakeSpace<$choices, $parts, $q>] with [RetireDiscardedSpacePlan]
                        [$crate::v1::input::driver::WakeHeldInputs<$choices, $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Handshake>>] with [WakeHeldInputsPlan]
                    }
                reaction [FireRetirePathSpace] [RetirePathSpaceFiring]
                    point [$crate::v1::spaces::RetirePathSpace]
                    on [$crate::kind::LogicalPath<$choices, $parts>] from_scoped {
                        [$crate::v1::spaces::RemovePathSpace<$choices, $parts, $q>] with [RetirePathSpacePlan]
                    }
                reaction [FireLossTimeExpired] [LossTimeExpiredFiring]
                    point [$crate::v1::recovery::projection::LossTimeExpired<$crate::clock::InstantOf<$choices>>]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::recovery::projection::RecoverAfterLossExpiry<
                            $choices, $parts,
                            $crate::v1::recovery::SentStateOf<$choices, $parts>,
                            $crate::v1::recovery::LossStateOf<$choices, $parts>, $q,
                        >] with [RecoveryTimeoutOperation]
                    }
                reaction [FireProbeTimeoutExpired] [ProbeTimeoutExpiredFiring]
                    point [$crate::v1::recovery::projection::ProbeTimeoutExpired<$crate::clock::InstantOf<$choices>>]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::recovery::projection::RecoverAfterProbeExpiry<
                            $choices, $parts,
                            $crate::v1::recovery::SentStateOf<$choices, $parts>,
                            $crate::v1::recovery::LossStateOf<$choices, $parts>, $q,
                        >] with [RecoveryTimeoutOperation]
                    }
                reaction [FireRetireRecoverySpace] [RetireRecoverySpaceFiring]
                    point [$crate::v1::recovery::projection::RetireRecoverySpace]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::recovery::projection::RemoveRetiredRecoverySpace<
                            $choices,
                            $parts,
                            $crate::v1::recovery::SentStateOf<$choices, $parts>,
                            $crate::v1::recovery::LossStateOf<$choices, $parts>,
                            $q,
                        >] with [RecoveryRetirementOperation]
                    }
            ]
        }
    };
}

/// Binds retirement's root and logical-path phases to the composition.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_space_retirement {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_held_input_notices!($q, $choices, $parts);
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            ReadDiscardedSpacePeer on Root: [List![
                Ref<InitialKeys<<Choices as StateMakerChoices>::Crypto>>, Ref<HandshakeKeys<<Choices as StateMakerChoices>::Crypto>>, Ref<RecoveryPeerLimits>,
            ]];
            RootLogicalPathAddresses on Root: [Under<HandshakeConfirmation, List![
                Ref<KeyPhaseNumbers>, OwnAddress<KeyAddress<Root, Path>>,
            ]>];
            PathRecoveryAddresses on Path: [Under<KeyPhaseNumbers, List![
                Ref<RecoveryRtt<RttOf<Choices, Protocol>>>, OwnAddress<KeyAddress<Root, Recovery>>,
            ]>];
            CheckRetiredPathSpace on Path: [Ref<PacketNumbers>];
            ClearRetiredPathSpace on Path: [List![
                Mut<PacketNumbers>, Mut<PathReceiveJournals<InstantOf<Choices>>>,
                Mut<PathSendJournalsOf<Choices, Protocol>>, Mut<PathAckObligationsOf<Choices>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<PathAckObligationsOf<Choices>>,
            ]];
        }
        #[doc(hidden)]
        pub struct RetireDiscardedSpacePlan;

        #[doc(hidden)]
        pub struct RetirePathSpacePlan;

        #[doc(hidden)]
        pub struct RetireDiscardedSpaceLoan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            at: ::nitori_driver::structure::KeyAddress<
                ::nitori_driver::call::RootOf<$q>,
                $crate::kind::Connection<$choices, $parts>,
            >,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        #[doc(hidden)]
        pub struct RetirePathSpaceLoan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            at: ::nitori_driver::structure::KeyAddress<
                ::nitori_driver::call::RootOf<$q>,
                $crate::kind::LogicalPath<$choices, $parts>,
            >,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        impl $crate::v1::spaces::SpaceRetirementPlans<$choices, $parts> for $q {
            type RootPlan = RetireDiscardedSpacePlan;
            type PathPlan = RetirePathSpacePlan;
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::Connection<$choices, $parts>>
            for RetireDiscardedSpacePlan
        {
            const DEPTH: usize = 1 + <FireRetirePathSpace as ::nitori_driver::driver::PlanDepth<
                $q,
                $crate::kind::LogicalPath<$choices, $parts>,
            >>::DEPTH;
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for RetirePathSpacePlan
        {
            const DEPTH: usize = {
                use ::nitori_driver::driver::PlanDepth;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let retire = <FireRetireRecoverySpace as PlanDepth<$q, Recovery>>::DEPTH;
                let refresh = <FireProbeTimeoutInputsChanged as PlanDepth<$q, Recovery>>::DEPTH;
                let ack = <FireAckPendingChanged as PlanDepth<$q, Path>>::DEPTH;
                let recovery = if retire > refresh { retire } else { refresh };
                1 + if recovery > ack { recovery } else { ack }
            };
        }

        $crate::__v1_bind_space_retirement! {
            @scope $q, $crate::kind::Connection<$choices, $parts>,
            RetireDiscardedSpacePlan, RetireDiscardedSpaceLoan
        }

        $crate::__v1_bind_space_retirement! {
            @scope $q, $crate::kind::LogicalPath<$choices, $parts>,
            RetirePathSpacePlan, RetirePathSpaceLoan
        }

        impl $crate::v1::spaces::RetireDiscardedSpacePhases for RetireDiscardedSpaceLoan<'_> {
            fn discarded_peer(
                &mut self,
                space: $crate::v1::spaces::RetiringSpace,
            ) -> Option<$crate::v1::recovery::projection::RecoveryPeerLimits> {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::list_pat};
                type Root = $crate::kind::Connection<$choices, $parts>;
                <ReadDiscardedSpacePeer as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(), &self.at, self.context,
                    |list_pat![initial, handshake, peer]| {
                        $crate::v1::spaces::discarded_space_peer::<$choices>(
                            initial, handshake, peer, space,
                        )
                    },
                ).flatten()
            }

            fn retire_paths(
                &mut self,
                space: $crate::v1::spaces::RetiringSpace,
                peer: $crate::v1::recovery::projection::RecoveryPeerLimits,
            ) {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::list_pat};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let paths: Vec<_> = <RootLogicalPathAddresses as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(), &self.at, self.context, |paths| {
                        paths.iter().map(|(_, list_pat![_, at])| at.clone()).collect()
                    },
                ).expect("the root stays live during space retirement");
                for path in paths {
                    // The path keys were collected in this same root batch.
                    <FireRetirePathSpace as ScopedOperation<$q, Path>>::lend(
                        self.root.reborrow(),
                        &path,
                        self.context,
                        |mut run| run.fire((space, peer)),
                    )
                    .flatten()
                    .expect("the live node must lend FireRetirePathSpace");
                }
            }
        }

        impl RetirePathSpaceLoan<'_> {
            fn visit_recoveries(
                &mut self,
                mut visit: impl FnMut(
                    ::nitori_driver::call::RootMut<'_, $q>,
                    &::nitori_driver::structure::KeyAddress<
                        ::nitori_driver::call::RootOf<$q>,
                        $crate::kind::Recovery<$choices, $parts>,
                    >,
                    &mut ::nitori_driver::call::ContextOf<$q>,
                ),
            ) {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::list_pat};
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let Some(recoveries) = <PathRecoveryAddresses as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &self.at, self.context, |rows| {
                        rows.iter().map(|(_, list_pat![_, at])| at.clone()).collect::<Vec<_>>()
                    },
                ) else {
                    return;
                };
                for recovery in recoveries {
                    visit(self.root.reborrow(), &recovery, self.context);
                }
            }
        }

        impl $crate::v1::spaces::RemovePathSpacePhases for RetirePathSpaceLoan<'_> {
            fn space_exists(&mut self, space: $crate::v1::spaces::RetiringSpace) -> bool {
                use ::nitori_driver::driver::ScopedOperation;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                <CheckRetiredPathSpace as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(),
                    &self.at,
                    self.context,
                    |numbers| numbers.0.get(space.kind()).is_some(),
                )
                .unwrap_or(false)
            }

            fn retire_recoveries(
                &mut self,
                space: $crate::v1::spaces::RetiringSpace,
                peer: $crate::v1::recovery::projection::RecoveryPeerLimits,
            ) {
                use ::nitori_driver::driver::ScopedOperation;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                self.visit_recoveries(|root, recovery, context| {
                    // The visitor selects live recoveries from this path.
                    <FireRetireRecoverySpace as ScopedOperation<$q, Recovery>>::lend(
                        root,
                        recovery,
                        context,
                        |mut run| run.fire((space, peer)),
                    )
                    .flatten()
                    .expect("the live node must lend FireRetireRecoverySpace");
                });
            }

            fn clear_space(&mut self, space: $crate::v1::spaces::RetiringSpace) {
                use ::nitori_driver::driver::ScopedOperation;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                // Phase execution keeps this logical path live.
                <ClearRetiredPathSpace as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(),
                    &self.at,
                    self.context,
                    |::nitori_driver::nitori_hetero::list_pat![numbers, received, sent, acks, timers, ack_waker]| {
                        $crate::v1::spaces::RetiredSpaceFields::<$choices, $parts> {
                            numbers, received, sent, acks, timers, ack_waker,
                        }.clear(space);
                    },
                )
                .expect("the live node must lend ClearRetiredPathSpace");
            }

            fn refresh_probe_timeouts(
                &mut self,
                peer: $crate::v1::recovery::projection::RecoveryPeerLimits,
            ) {
                use ::nitori_driver::driver::ScopedOperation;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                self.visit_recoveries(|root, recovery, context| {
                    // The visitor selects live recoveries from this path.
                    <FireProbeTimeoutInputsChanged as ScopedOperation<$q, Recovery>>::lend(
                        root,
                        recovery,
                        context,
                        |mut run| run.fire(peer),
                    )
                    .flatten()
                    .expect("the live node must lend FireProbeTimeoutInputsChanged");
                });
            }

            fn ack_pending_changed(&mut self) {
                use ::nitori_driver::driver::ScopedOperation;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                // Phase execution keeps this logical path live.
                <FireAckPendingChanged as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(),
                    &self.at,
                    self.context,
                    |mut run| run.fire(()),
                )
                .flatten()
                .expect("the live node must lend FireAckPendingChanged");
            }
        }
    };
    (@scope $q:ty, $kind:ty, $plan:ident, $loan:ident) => {
        impl ::nitori_driver::driver::ScopedOperation<$q, $kind> for $plan {
            type View<'a> = $loan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $kind,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                ::nitori_driver::structure::resolve_node(&root, at.route())?;
                Some(f($loan {
                    root,
                    at: at.clone(),
                    context,
                }))
            }
        }
    };
}
