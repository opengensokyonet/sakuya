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
            scoped [StartProbeTimer] [::nitori_driver::need::View<'a,
                <$crate::v1::recovery::projection::RefreshProbeTimeout<$choices,$parts> as
                 ::nitori_driver::react::Reaction<::nitori_driver::react::NodeStarted<$crate::kind::Recovery<$choices,$parts>>>>::Needs,
                ::nitori_driver::need::EmptyPos>] on [$crate::kind::Recovery<$choices,$parts>] {
                |root, at, context| {
                    let root = root.into_parts();
                    use ::nitori_driver::{driver::{child_key_step, root_context, waker_source}};
                    type Root = $crate::kind::Connection<$choices,$parts>;
                    type Path = $crate::kind::LogicalPath<$choices,$parts>;
                    type Link = $crate::kind::LinkPath<$choices,$parts>;
                    type Recovery = $crate::kind::Recovery<$choices,$parts>;
                    let path_step = child_key_step::<Root,Path,_>(at.route())?;
                    let link_step = child_key_step::<Path,Link,_>(path_step.below)?;
                    let recovery_step = child_key_step::<Link,Recovery,_>(link_step.below)?;
                    let ::nitori_driver::nitori_hetero::list_pat![_,entries,paths] = root.children.into_mut();
                    let path = paths.get_key_mut(path_step.key)?;
                    let ::nitori_driver::nitori_hetero::list_pat![links] = path.children.into_mut();
                    let link = links.get_key_mut(link_step.key)?;
                    let ::nitori_driver::nitori_hetero::list_pat![rec] = link.children.into_mut();
                    let rec = rec.get_mut(*recovery_step.key)?;
                    // A live recovery's parent link path has a corresponding link entry.
                    let entries = entries.into_read();
                    let entry = entries.find(link_step.key).and_then(|handle| entries.get(handle))
                        .expect("the parent of the live probe timer must have a link entry");
                    let waker = waker_source(&rec).component(&rec.data.probe_timeout);
                    let clock = root_context::<$q>(context).clock;
                    Some(::nitori_driver::nitori_hetero::list![
                        ::nitori_driver::nitori_hetero::list![
                            &mut rec.data.probe_timeout,
                            ::nitori_driver::nitori_hetero::list![&mut root.data.timers,waker,clock],
                            ::nitori_driver::nitori_hetero::list![
                                clock, &rec.data.loss_detection, &rec.data.rtt,
                                &root.data.recovery_thresholds, &root.data.handshake_confirmation,
                                &path.data.packet_numbers, &root.data.handshake_keys, &link.data.role,
                                &entry.data.anti_amplification, &entry.data.link_facts
                            ]
                        ],
                        &root.data.recovery_peer_limits
                    ])
                }
            }
            scoped [StartPmtuDeadline] [::nitori_driver::need::View<'a,
                <$crate::v1::recovery::projection::StartPmtuTimer<$choices,$parts> as
                 ::nitori_driver::react::Reaction<::nitori_driver::react::NodeStarted<$crate::kind::Recovery<$choices,$parts>>>>::Needs,
                ::nitori_driver::need::EmptyPos>] on [$crate::kind::Recovery<$choices,$parts>] {
                |root, at, context| {
                    use ::nitori_driver::driver::OperationView;
                    let v = <$q as OperationView<$crate::kind::Recovery<$choices,$parts>>>::view(root,at,context)?;
                    Some(::nitori_driver::nitori_hetero::list![
                        v.pmtu, ::nitori_driver::nitori_hetero::list![v.parent.parent.parent.timers,v.wakers.pmtu]
                    ])
                }
            }
            scoped [StartPacingDeadline] [::nitori_driver::need::View<'a,
                <$crate::v1::recovery::projection::RefreshCongestionTimer<$choices,$parts> as
                 ::nitori_driver::react::Reaction<::nitori_driver::react::NodeStarted<$crate::kind::Recovery<$choices,$parts>>>>::Needs,
                ::nitori_driver::need::EmptyPos>] on [$crate::kind::Recovery<$choices,$parts>] {
                |root, at, context| {
                    use ::nitori_driver::driver::OperationView;
                    let v = <$q as OperationView<$crate::kind::Recovery<$choices,$parts>>>::view(root,at,context)?;
                    Some(::nitori_driver::nitori_hetero::list![
                        v.congestion_timer,
                        ::nitori_driver::nitori_hetero::list![
                            v.parent.parent.parent.timers,v.wakers.congestion_timer,
                            &*v.parent.parent.parent.recovery_factory,&*v.congestion,v.clock
                        ]
                    ])
                }
            }
            lifecycle started [StartRecovery] [StartRecoveryLoan]
                on [$crate::kind::Recovery<$choices,$parts>] from_scoped shares {
                    [$crate::__v1_recovery_timers]($choices,$parts)
                    $(, [$($extra)::+]($($args)*))*
                }
        ] }
    };
}

/// Binds the three v1 projections to the recovery-start reactions' input types.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_recovery_timers {
    ($q:ty,$choices:ty,$parts:ty) => {
        $crate::__v1_bind_recovery_timers!(@one $q,$choices,$parts,StartProbeTimer,RefreshProbeTimeout);
        $crate::__v1_bind_recovery_timers!(@one $q,$choices,$parts,StartPmtuDeadline,StartPmtuTimer);
        $crate::__v1_bind_recovery_timers!(@one $q,$choices,$parts,StartPacingDeadline,RefreshCongestionTimer);
    };
    (@one $q:ty,$choices:ty,$parts:ty,$plan:ty,$reaction:ident) => {
        impl ::nitori_driver::call::BindLoan<$q,$crate::kind::Recovery<$choices,$parts>,
            <$crate::v1::recovery::projection::$reaction<$choices,$parts> as
            ::nitori_driver::react::Reaction<::nitori_driver::react::NodeStarted<$crate::kind::Recovery<$choices,$parts>>>>::Needs>
        for $plan {
            fn bind<R>(root: ::nitori_driver::call::RootMut<'_, $q>, at: &::nitori_driver::structure::KeyAddress<
                ::nitori_driver::call::RootOf<$q>,$crate::kind::Recovery<$choices,$parts>>,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(<Self as ::nitori_driver::driver::ScopedOperation<
                    $q,$crate::kind::Recovery<$choices,$parts>>>::View<'a>)->R
            ) -> Option<R> {
                <Self as ::nitori_driver::driver::ScopedOperation<$q,$crate::kind::Recovery<$choices,$parts>>>::lend(root,at,context,f)
            }
        }
    };
}

/// Binds a PMTU component to the timer and its configured conclusion reactions.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_pmtu_component {
    (operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $row:ty, |$view:ident| $fields:expr)
    ) => {
        $($callback)+! { $($state)* => [
            component [RecoveryPmtuOperation]
                owner [$crate::part::DriverPart<$crate::v1::Part,$choices,$parts>]
                state [<$row as $crate::v1::RecoverySlots>::pmtu]
                on [$crate::kind::Recovery<$choices,$parts>] {
                    |root,at,context| {
                        use ::nitori_driver::{
                            component::ComponentView, driver::{OperationView,ReactionLoan},
                        };
                        let $view = <$q as OperationView<$crate::kind::Recovery<$choices,$parts>>>::view(root,at,context)?;
                        let concluded = ReactionLoan::from_fields($fields);
                        Some(ComponentView {
                            state: $view.pmtu,
                            needs: ::nitori_driver::nitori_hetero::list![
                                ::nitori_driver::nitori_hetero::list![$view.parent.parent.parent.timers,$view.wakers.pmtu],
                                $view.clock, concluded
                            ],
                        })
                    }
                }
        ] }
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
