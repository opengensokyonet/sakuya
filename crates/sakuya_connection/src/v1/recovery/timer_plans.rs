//! Field projections for the three timer registrations when a recovery starts.

/// Adds the v1 timer registrations to a composition's recovery-start runner.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_recovery_timers {
    (reactions [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty)) => {
        $($callback)+! { $($state)* => [
            [$crate::v1::recovery::projection::RefreshProbeTimeout<$choices, $parts>] with [StartProbeTimer]
            [$crate::v1::recovery::projection::StartPmtuTimer<$choices, $parts>] with [StartPmtuDeadline]
            [$crate::v1::recovery::projection::RefreshCongestionTimer<$choices, $parts>] with [StartPacingDeadline]
        ] }
    };
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty $(, [$($extra:ident)::+]($($args:tt)*))*)) => {
        $($callback)+! { $($state)* => [
            lifecycle started [StartRecovery] [StartRecoveryLoan]
                on [$crate::kind::Recovery<$choices,$parts>] from_scoped shares {
                    [$crate::__v1_recovery_timers]($choices,$parts)
                    $(, [$($extra)::+]($($args)*))*
                }
        ] }
    };
}

/// Lends the fields shared by recovery startup and subsequent timer refreshes.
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
                Ref<HandshakeKeys<Crypto>>, Ref<LinkPathRole<InstantOf<Choices>>>,
                At<LinkClone<Transport>, List![Ref<AntiAmplification>, Ref<LinkFacts>]>,
                Ref<RecoveryPeerLimits>,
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
            PmtuWakeInputs on Recovery: [List![
                Mut<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
                Clock<ClockOf<Q>>, Mut<DriverLinkPathPlannerOf<Choices, Protocol>>,
            ]];
        }

        const _: () = {
            use ::nitori_driver::nitori_hetero::{list, list_pat};

            $crate::__v1_bind_recovery_timers! {
                @adapt $q, $choices, $parts;
                StartProbeTimer, ProbeDeadlineInputs, RefreshProbeTimeout;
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
                StartPmtuDeadline, PmtuDeadlineInputs, StartPmtuTimer;
                list_pat![pmtu, timers, waker] => list![pmtu, list![timers, waker]]
            }
            $crate::__v1_bind_recovery_timers! {
                @adapt $q, $choices, $parts;
                StartPacingDeadline, PacingDeadlineInputs, RefreshCongestionTimer;
                list_pat![timer, timers, waker, factory, congestion, clock] =>
                    list![timer, list![timers, waker, factory, congestion, clock]]
            }
        };

        struct StartProbeTimer;
        struct StartPmtuDeadline;
        struct StartPacingDeadline;
        struct RecoveryPmtuOperation;

        const _: () = {
            use ::nitori_driver::{
                call::{BindComponent, ContextOf, PartsOf, RootMut},
                component::{Component, ComponentView},
                driver::{ReactionLoan, ScopedOperation},
                need::EmptyPos,
                nitori_hetero::{list, list_pat},
                structure::KeyAddress,
            };
            use $crate::v1::recovery::{PmtuOf, projection::RecoveryPmtu};

            type Kind = $crate::kind::Recovery<$choices, $parts>;
            type Root = $crate::kind::Connection<$choices, $parts>;
            type Owner = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
            type State = RecoveryPmtu<PmtuOf<$choices, $parts>, $crate::clock::InstantOf<$choices>>;
            type Needs = <State as Component<Owner, PartsOf<$q>, Kind>>::Needs;

            impl BindComponent<$q, Kind, Owner, State> for RecoveryPmtuOperation {
                fn bind<R>(
                    root: RootMut<'_, $q>,
                    at: &KeyAddress<Root, Kind>,
                    context: &mut ContextOf<$q>,
                    f: impl for<'a> FnOnce(ComponentView<'a, State, Needs, EmptyPos>) -> R,
                ) -> Option<R> {
                    <PmtuWakeInputs as ScopedOperation<$q, Kind>>::lend(
                        root, at, context, |list_pat![state, timers, waker, clock, planner]| {
                            let concluded = ReactionLoan::from_fields(PmtuConcludedLoan::from_fields(planner));
                            f(ComponentView {
                                state,
                                needs: list![list![timers, waker], clock, concluded],
                            })
                        },
                    )
                }
            }
        };
    };
    (@adapt $q:ty, $choices:ty, $parts:ty; $plan:ty, $fields:ty, $reaction:ident;
        $columns:pat => $inputs:expr
    ) => {
        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::Recovery<$choices, $parts>> for $plan {
            const DEPTH: usize = 0;
        }

        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::Recovery<$choices, $parts>> for $plan {
            type View<'a> = ::nitori_driver::need::View<'a,
                <$crate::v1::recovery::projection::$reaction<$choices, $parts> as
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

/// Completes PTO and pacing wakes after returning the loan of the component.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_recovery_wakes {
    ($q:ty,$choices:ty,$parts:ty,$row:ty,
        probe_expired [$expired:ty], congestion_changed [$changed:ty]) => {
        $crate::__v1_bind_recovery_wakes!(@pto $q,$choices,$parts,$row, StartProbeTimer, $expired);
        $crate::__v1_bind_recovery_wakes!(@pacing $q,$choices,$parts,$row, PacingWakeFields, $changed);
    };
    (@pto $q:ty,$choices:ty,$parts:ty,$row:ty,$fields:ty,$expired:ty) => {
        struct ProbeTimeoutOperation;
        impl ::nitori_driver::call::BindComponent<$q,$crate::kind::Recovery<$choices,$parts>,
            $crate::part::DriverPart<$crate::v1::Part,$choices,$parts>,
            <$row as $crate::v1::RecoverySlots>::probe_timeout> for ProbeTimeoutOperation {
            fn bind<R>(mut root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<::nitori_driver::call::RootOf<$q>,$crate::kind::Recovery<$choices,$parts>>,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(::nitori_driver::component::ComponentView<'a,
                    <$row as $crate::v1::RecoverySlots>::probe_timeout,
                    $crate::v1::recovery::projection::ProbeWakeNeeds<$choices,$parts>,::nitori_driver::need::EmptyPos>)->R) -> Option<R> {
                use ::nitori_driver::{component::ComponentView, driver::ScopedOperation, nitori_hetero::{list,list_pat}};
                type Kind = $crate::kind::Recovery<$choices,$parts>;
                let mut rearm = None;
                let result = <$fields as ScopedOperation<$q,Kind>>::lend(root.reborrow(),at,context,|list_pat![list_pat![state,timer,inputs],_]| {
                    f(ComponentView { state, needs: list![timer,inputs,&mut rearm] })
                })?;
                if let Some(next) = rearm {
                    if let Some(expiry) = next.expired {
                        // The callback returned with this recovery still attached in the same batch.
                        <$expired as ScopedOperation<$q,Kind>>::lend(root.reborrow(),at,context,|mut run| run.fire(expiry))
                            .flatten().expect("the live recovery must lend its probe-expiry reaction");
                    }
                    <$fields as ScopedOperation<$q,Kind>>::lend(root,at,context,|list_pat![fields,_]| {
                        $crate::v1::recovery::projection::rearm_probe::<$choices,$parts>(fields,next.now,next.peer);
                    }).expect("the live recovery must lend its probe timer to rearm");
                }
                Some(result)
            }
        }
    };
    (@pacing $q:ty,$choices:ty,$parts:ty,$row:ty,$fields:ty,$changed:ty) => {
        struct CongestionTimerOperation;
        impl ::nitori_driver::call::BindComponent<$q,$crate::kind::Recovery<$choices,$parts>,
            $crate::part::DriverPart<$crate::v1::Part,$choices,$parts>,
            <$row as $crate::v1::RecoverySlots>::congestion_timer> for CongestionTimerOperation {
            fn bind<R>(mut root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<::nitori_driver::call::RootOf<$q>,$crate::kind::Recovery<$choices,$parts>>,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(::nitori_driver::component::ComponentView<'a,
                    <$row as $crate::v1::RecoverySlots>::congestion_timer,
                    $crate::v1::recovery::projection::PacingWakeNeeds<$choices,$parts>,::nitori_driver::need::EmptyPos>)->R) -> Option<R> {
                use ::nitori_driver::{component::ComponentView, driver::ScopedOperation, nitori_hetero::{list,list_pat}};
                type Kind = $crate::kind::Recovery<$choices,$parts>;
                let mut changed = false;
                let result = <$fields as ScopedOperation<$q,Kind>>::lend(root.reborrow(),at,context,|list_pat![state,timer,refill]| {
                    f(ComponentView { state, needs: list![timer,refill,&mut changed] })
                })?;
                if changed {
                    // The recovery remains attached while processing this component wake.
                    <$changed as ScopedOperation<$q,Kind>>::lend(root,at,context,|mut run| run.fire(()))
                        .flatten().expect("the live recovery must lend its congestion-change reaction");
                }
                Some(result)
            }
        }
    };
}
