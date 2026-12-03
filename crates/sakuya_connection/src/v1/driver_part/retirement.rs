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
                        [$crate::v1::recovery::projection::RefreshProbeTimeout<$choices, $parts, $q, <$choices as $crate::clock::ConnectionChoices>::Link>] with [RefreshProbeTimer]
                    }
                reaction [FireLossTimeChanged] [LossTimeFiring]
                    point [$crate::v1::operations::LossTimeChanged]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::RefreshLossTimer<$choices, $parts, $q>] with [RefreshLossDeadline]
                    }
                reaction [FireCongestionDeadlineChanged] [CongestionDeadlineFiring]
                    point [$crate::v1::recovery::projection::CongestionDeadlineChanged]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::recovery::projection::RefreshCongestionTimer<
                            $choices, $parts, $crate::v1::recovery::projection::CongestionDeadlineChanged, $q,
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

/// Declares the expiry reactions whose per-packet feedback still uses the composition bridge.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_space_retirement_operations {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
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
            ]
        }
    };
}

/// Binds the ordered packet number space retirement of the connection.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_space_retirement {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_recovery_removal! { $q, $choices, $parts;
            [
                Root: [
                    $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Initial> =>
                        $crate::v1::spaces::RetireDiscardedInitialSpace<Choices, Protocol>,
                    $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Initial> =>
                        $crate::v1::input::driver::WakeHeldInputs<Choices, $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Initial>>,
                    $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Handshake> =>
                        $crate::v1::spaces::RetireDiscardedHandshakeSpace<Choices, Protocol>,
                    $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Handshake> =>
                        $crate::v1::input::driver::WakeHeldInputs<Choices, $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Handshake>>,
                ],
                Path: [
                    RetirePathSpace =>
                        $crate::v1::spaces::RemovePathSpace<Choices, Protocol, Q>,
                    AckPendingChanged =>
                        $crate::v1::operations::WakeLinkPlanners<Choices, Protocol, AckPendingChanged, PacketNumbers>,
                ],
            ];
            [
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Root, $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Initial>,
                    List![
                        $crate::v1::spaces::RetireDiscardedInitialSpace<Choices, Protocol>,
                        $crate::v1::input::driver::WakeHeldInputs<Choices, $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Initial>>,
                    ],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Root, $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Handshake>,
                    List![
                        $crate::v1::spaces::RetireDiscardedHandshakeSpace<Choices, Protocol>,
                        $crate::v1::input::driver::WakeHeldInputs<Choices, $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Handshake>>,
                    ],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Path, RetirePathSpace,
                    List![$crate::v1::spaces::RemovePathSpace<Choices, Protocol, Q>],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Path, AckPendingChanged,
                    List![$crate::v1::operations::WakeLinkPlanners<Choices, Protocol, AckPendingChanged, PacketNumbers>],
                >;
            ];
            pub FireInitialKeysDiscarded on Root: [Fire<
                $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Initial>
            >];
            NotifyReceiveInitialDiscarded on Path: [At<HandshakeConfirmation, Fire<
                $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Initial>
            >>];
            NotifySendInitialDiscard on Link: [At<HandshakeConfirmation, Fire<
                $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Initial>
            >>];
            FireHandshakeKeysDiscarded on Root: [Fire<
                $crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::Handshake>
            >];
        }
    };
}

/// Includes the handlers for recovery retirement and its timer notifications.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_recovery_removal {
    ($q:ty, $choices:ty, $parts:ty; [$($other:tt)*]; [$($checks:tt)*]; $($plans:tt)*) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [V1Owner: [$($other)* Recovery: [
                RetireRecoverySpace =>
                    $crate::v1::recovery::projection::RemoveRetiredRecoverySpace<
                        Choices, Protocol,
                        $crate::v1::recovery::SentStateOf<Choices, Protocol>,
                        $crate::v1::recovery::LossStateOf<Choices, Protocol>,
                        Transport,
                    >,
                RemoveRejectedEarlyData =>
                    $crate::v1::recovery::projection::RemoveRejectedRecoveryPackets<
                        Choices, Protocol,
                        $crate::v1::recovery::SentStateOf<Choices, Protocol>,
                        $crate::v1::recovery::LossStateOf<Choices, Protocol>,
                        Transport,
                    >,
                LossTimeChanged =>
                    $crate::v1::operations::RefreshLossTimer<Choices, Protocol, Q>,
                CongestionDeadlineChanged =>
                    $crate::v1::recovery::projection::RefreshCongestionTimer<
                        Choices, Protocol, CongestionDeadlineChanged, Q,
                    >,
                CongestionChanged =>
                    $crate::v1::operations::WakeLinkPlanner<Choices, Protocol>,
                ProbeTimeoutInputsChanged =>
                    $crate::v1::recovery::projection::RefreshProbeTimeout<Choices, Protocol, Q, Transport>,
            ]]];
            checks [
                $($checks)*
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Recovery, RetireRecoverySpace,
                    List![$crate::v1::recovery::projection::RemoveRetiredRecoverySpace<
                        Choices, Protocol,
                        $crate::v1::recovery::SentStateOf<Choices, Protocol>,
                        $crate::v1::recovery::LossStateOf<Choices, Protocol>,
                        Transport,
                    >],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Recovery, RemoveRejectedEarlyData,
                    List![$crate::v1::recovery::projection::RemoveRejectedRecoveryPackets<
                        Choices, Protocol,
                        $crate::v1::recovery::SentStateOf<Choices, Protocol>,
                        $crate::v1::recovery::LossStateOf<Choices, Protocol>,
                        Transport,
                    >],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Recovery, LossTimeChanged,
                    List![$crate::v1::operations::RefreshLossTimer<Choices, Protocol, Q>],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Recovery, CongestionDeadlineChanged,
                    List![$crate::v1::recovery::projection::RefreshCongestionTimer<
                        Choices, Protocol, CongestionDeadlineChanged, Q,
                    >],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Recovery, CongestionChanged,
                    List![$crate::v1::operations::WakeLinkPlanner<Choices, Protocol>],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Recovery, ProbeTimeoutInputsChanged,
                    List![$crate::v1::recovery::projection::RefreshProbeTimeout<Choices, Protocol, Q, Transport>],
                >;
            ];
            $($plans)*
        }
    };
}
