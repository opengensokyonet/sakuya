//! Borrowing plans for recovery timer registration and wake callbacks.

/// Adds the v1 timer registrations to a composition's recovery-start runner.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_recovery_timers {
    (reactions [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! { $($state)* => [
            [$crate::v1::recovery::projection::StartProbeTimeout<$choices, $parts>] with [StartProbeTimer]
            [$crate::v1::recovery::projection::StartPmtuTimer<
                $choices, $parts, ::nitori_driver::react::NodeStarted<$crate::kind::Recovery<$choices, $parts>>,
            >] with [StartPmtuDeadline]
            [$crate::v1::recovery::projection::RefreshCongestionTimer<
                $choices, $parts, ::nitori_driver::react::NodeStarted<$crate::kind::Recovery<$choices, $parts>>, $q,
            >] with [StartPacingDeadline]
        ] }
    };
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty $(, [$($extra:ident)::+]($($args:tt)*))*)) => {
        $($callback)+! { $($state)* => [
            lifecycle started [StartRecovery] [StartRecoveryLoan]
                on [$crate::kind::Recovery<$choices,$parts>] from_scoped shares {
                    [$crate::__v1_recovery_timers]($q,$choices,$parts)
                    $(, [$($extra)::+]($($args)*))*
                }
        ] }
    };
}

/// Binds recovery timer refreshes and the PMTU wake callback.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_recovery_timers {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            ProbeDeadlineInputs on Recovery: [List![
                Mut<ProbeTimeout<InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<ProbeTimeout<InstantOf<Choices>>>, Clock<ClockOf<Q>>,
                Ref<RecoveryLossDetection<Choices, Protocol>>, Ref<RecoveryRtt<RttOf<Choices, Protocol>>>,
                Ref<RecoveryThresholds>, Ref<HandshakeConfirmation>, Ref<PacketNumbers>,
                Ref<HandshakeKeys<<Choices as StateMakerChoices>::Crypto>>, Ref<LinkPathRole<InstantOf<Choices>>>,
                At<LinkClone<Transport>, List![Ref<AntiAmplification>, Ref<LinkFacts>]>,
                Ref<RecoveryPeerLimits>,
            ]];
            RefreshProbeTimer on Recovery: [List![
                Mut<ProbeTimeout<InstantOf<Choices>>>,
                List![
                    Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                    WakerOf<ProbeTimeout<InstantOf<Choices>>>,
                    Clock<ClockOf<Q>>,
                ],
                List![
                    Clock<ClockOf<Q>>,
                    Ref<RecoveryLossDetection<Choices, Protocol>>, Ref<RecoveryRtt<RttOf<Choices, Protocol>>>,
                    Ref<RecoveryThresholds>, Ref<HandshakeConfirmation>, Ref<PacketNumbers>,
                    Ref<HandshakeKeys<<Choices as StateMakerChoices>::Crypto>>, Ref<LinkPathRole<InstantOf<Choices>>>,
                    At<LinkClone<Transport>, List![Ref<AntiAmplification>, Ref<LinkFacts>]>,
                ],
            ]];
            PmtuDeadlineInputs on Recovery: [List![
                Mut<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
            ]];
            PacingDeadlineInputs on Recovery: [List![
                Mut<CongestionTimer<InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<CongestionTimer<InstantOf<Choices>>>,
                Ref<ConnectionRecoveryFactory<RecoveryFactoryOf<Choices, Protocol>>>,
                Ref<RecoveryCongestion<CongestionPartOf<Choices, Protocol>>>, Clock<ClockOf<Q>>,
            ]];
        }

        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [V1Owner: [Recovery: [
                $crate::v1::component_events::PmtuConcluded =>
                    $crate::v1::operations::WakeLinkPlanner<Choices, Protocol>,
            ]]];
            RecoveryPmtuOperation on Recovery: [SequentialNeeds<List![
                List![
                    Mut<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
                    List![
                        Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                        WakerOf<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
                    ],
                    Clock<ClockOf<Q>>,
                ],
                Fire<$crate::v1::component_events::PmtuConcluded>,
            ]>];
        }

        const _: fn() = || {
            use ::nitori_driver::{
                driver::{check_reaction_point, check_reactions},
                nitori_hetero::List,
            };
            type Kind = $crate::kind::Recovery<$choices, $parts>;
            type Point = $crate::v1::component_events::PmtuConcluded;
            type Wake = $crate::v1::operations::WakeLinkPlanner<$choices, $parts>;
            check_reaction_point::<Point, FirePmtuConcluded>();
            check_reactions::<$q, Kind, Point, List![Wake]>();
        };

        const _: () = {
            use ::nitori_driver::nitori_hetero::{list, list_pat};

            $crate::__v1_bind_recovery_timers! {
                @adapt $q, $choices, $parts;
                StartProbeTimer, ProbeDeadlineInputs, [$crate::v1::recovery::projection::StartProbeTimeout<$choices, $parts>];
                list_pat![
                    timeout, timers, waker, clock, detection, rtt, thresholds, confirmation,
                    numbers, keys, role, list_pat![credit, facts], peer
                ] => list![
                    list![
                        timeout, list![timers, waker, clock],
                        list![clock, detection, rtt, thresholds, confirmation, numbers, keys, role, credit, facts]
                    ],
                    peer
                ]
            }
            $crate::__v1_bind_recovery_timers! {
                @adapt $q, $choices, $parts;
                StartPmtuDeadline, PmtuDeadlineInputs, [$crate::v1::recovery::projection::StartPmtuTimer<
                    $choices, $parts, ::nitori_driver::react::NodeStarted<$crate::kind::Recovery<$choices, $parts>>,
                >];
                list_pat![pmtu, timers, waker] => list![pmtu, list![timers, waker]]
            }
            $crate::__v1_bind_recovery_timers! {
                @adapt $q, $choices, $parts;
                StartPacingDeadline, PacingDeadlineInputs, [$crate::v1::recovery::projection::RefreshCongestionTimer<
                    $choices, $parts, ::nitori_driver::react::NodeStarted<$crate::kind::Recovery<$choices, $parts>>, $q,
                >];
                list_pat![timer, timers, waker, factory, congestion, clock] =>
                    list![timer, list![timers, waker, factory, congestion, clock]]
            }
        };

        struct StartProbeTimer;
        struct StartPmtuDeadline;
        struct StartPacingDeadline;
    };
    (@adapt $q:ty, $choices:ty, $parts:ty; $plan:ty, $fields:ty, [$reaction:ty];
        $columns:pat => $inputs:expr
    ) => {
        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::Recovery<$choices, $parts>> for $plan {
            const DEPTH: usize = 0;
        }

        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::Recovery<$choices, $parts>> for $plan {
            type View<'a> = ::nitori_driver::need::View<'a,
                <$reaction as
                    ::nitori_driver::react::Reaction<
                        ::nitori_driver::react::NodeStarted<$crate::kind::Recovery<$choices, $parts>>,
                    >>::Needs,
                ::nitori_driver::need::EmptyPos,
            >;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>, $crate::kind::Recovery<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                <$fields as ::nitori_driver::driver::ScopedOperation<
                    $q, $crate::kind::Recovery<$choices, $parts>,
                >>::lend(root, at, context, |$columns| f($inputs))
            }
        }
    };
}

/// Binds the short borrows used by PTO and pacing wake callbacks.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_recovery_wakes {
    ($q:ty, $choices:ty, $parts:ty,
        probe_expired [$expired:ty] $(,)?) => {
        $crate::__v1_bind_recovery_wakes!(@pto $q, $choices, $parts, StartProbeTimer, $expired);
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [V1Owner: [Recovery: [
                $crate::v1::component_events::CongestionChanged =>
                    $crate::v1::operations::WakeLinkPlanner<Choices, Protocol>,
            ]]];
            CongestionTimerOperation on Recovery: [SequentialNeeds<List![
                List![
                    Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                    WakerOf<CongestionTimer<InstantOf<Choices>>>,
                ],
                List![
                    Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<Choices, Protocol>>>,
                    OwnAddress<KeyAddress<Root, Recovery>>,
                    Under<HandshakeConfirmation, List![
                        OwnAddress<KeyAddress<Root, Recovery>>,
                        Mut<RecoveryCongestion<CongestionPartOf<Choices, Protocol>>>,
                        Ref<RecoveryRtt<RttOf<Choices, Protocol>>>,
                        Ref<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
                        Mut<CongestionTimer<InstantOf<Choices>>>,
                        WakerOf<CongestionTimer<InstantOf<Choices>>>,
                    ]>,
                    At<LinkClone<Transport>, Ref<LinkClone<Transport>>>,
                    Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                    Clock<ClockOf<Q>>,
                ],
                Fire<$crate::v1::component_events::CongestionChanged>,
            ]>];
        }

        const _: fn() = || {
            use ::nitori_driver::{
                driver::{check_reaction_point, check_reactions},
                nitori_hetero::List,
            };
            type Kind = $crate::kind::Recovery<$choices, $parts>;
            type Point = $crate::v1::component_events::CongestionChanged;
            type Wake = $crate::v1::operations::WakeLinkPlanner<$choices, $parts>;
            check_reaction_point::<Point, FireCongestionChanged>();
            check_reactions::<$q, Kind, Point, List![Wake]>();
        };
    };
    (@pto $q:ty, $choices:ty, $parts:ty, $fields:ty, $expired:ty) => {
        $crate::__v1_bind_live_root!(
            $q, $crate::kind::Recovery<$choices, $parts>, ProbeTimeoutOperation, ProbeWakeLoan
        );

        impl $crate::v1::recovery::projection::RecoveryProjection<
            $crate::kind::Recovery<$choices, $parts>,
            $crate::v1::recovery::projection::ProbeTimerWakePlan,
        > for $q {
            type Plan = ProbeTimeoutOperation;
        }

        impl $crate::v1::recovery::projection::ProbeWakePhases<$choices, $parts> for ProbeWakeLoan<'_> {
            fn timer<R>(
                &mut self,
                f: impl for<'a> FnOnce(::nitori_driver::need::View<
                    'a,
                    $crate::v1::recovery::projection::ProbeRefreshNeeds<$choices, $parts>,
                    ::nitori_driver::need::EmptyPos,
                >) -> R,
            ) -> R {
                self.lend::<$fields, _>(|::nitori_driver::nitori_hetero::list_pat![fields, _]| f(fields))
            }

            fn expiry(
                &mut self,
                expiry: $crate::v1::recovery::projection::ProbeExpiry<$crate::clock::InstantOf<$choices>>,
            ) {
                self.lend::<$expired, _>(|mut run| run.fire(expiry))
                    .expect("the live recovery must lend its probe-expiry reaction");
            }
        }
    };
}
