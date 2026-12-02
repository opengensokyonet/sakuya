//! The short recovery and congestion loans used at a timeout or space retirement.

/// Declares the field loans shared by the two recovery-timeout reactions and by
/// packet-space retirement. The current congestion part and all peer parts are
/// lent in the order of the logical-path and link-path stores.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_recovery_loss_fields {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! { $($state)* => [
            scoped [ApplyRecoveryTimeout] [::nitori_driver::need::View<'a,
                $crate::v1::recovery::projection::Apply<$choices, $parts>, ::nitori_driver::need::EmptyPos>]
                on [$crate::kind::Recovery<$choices, $parts>] {
                    |root, at, _context| {
                        $crate::__v1_recovery_loss_fields!(@project timeout, $q,$choices,$parts,root,at,_context)
                    }
                }
            scoped [RemoveRecoveryPackets] [::nitori_driver::need::View<'a,
                $crate::v1::recovery::projection::Remove<$choices, $parts>, ::nitori_driver::need::EmptyPos>]
                on [$crate::kind::Recovery<$choices, $parts>] {
                    |root, at, context| {
                        $crate::__v1_recovery_loss_fields!(@project retire, $q,$choices,$parts,root,at,context)
                    }
                }
            scoped [PacingWakeFields] [::nitori_driver::need::View<'a,
                $crate::v1::recovery::projection::PacingState<$choices,$parts>, ::nitori_driver::need::EmptyPos>]
                on [$crate::kind::Recovery<$choices,$parts>] {
                    |root, at, context| {
                        $crate::__v1_recovery_loss_fields!(@project pacing, $q,$choices,$parts,root,at,context)
                    }
                }
            scoped [RecoveryPersistentRtt] [&'a mut $crate::v1::recovery::projection::RecoveryRtt<
                $crate::v1::recovery::RttOf<$choices, $parts>>] on [$crate::kind::Recovery<$choices,$parts>] {
                    |root, at, context| {
                        use ::nitori_driver::driver::OperationView;
                        Some(<$q as OperationView<$crate::kind::Recovery<$choices,$parts>>>::view(root,at,context)?.rtt)
                    }
                }
        ] }
    };
    (@project $mode:ident, $q:ty, $choices:ty,$parts:ty,$root:ident,$at:ident,$context:ident) => {{
        let $root = $root.into_parts();
        use ::nitori_driver::driver::child_key_step;
        type Root = $crate::kind::Connection<$choices,$parts>;
        type Path = $crate::kind::LogicalPath<$choices,$parts>;
        type LinkPath = $crate::kind::LinkPath<$choices,$parts>;
        type Recovery = $crate::kind::Recovery<$choices,$parts>;
        let path_step = child_key_step::<Root,Path,_>($at.route())?;
        let link_step = child_key_step::<Path,LinkPath,_>(path_step.below)?;
        child_key_step::<LinkPath,Recovery,_>(link_step.below)?;
        let path_key = path_step.key;
        let link_key = link_step.key;
        let ::nitori_driver::nitori_hetero::list_pat![_,entries,paths] = $root.children.into_mut();
        let entries = entries.into_read();
        let entry = entries.get(entries.find(link_key)?)?;
        let mut members = Vec::new();
        let mut selected = None;
        for (path_id,path) in paths.iter_mut() {
            let ::nitori_driver::nitori_hetero::list_pat![links] = path.children.into_mut();
            for (link_id,link) in links.iter_mut() {
                let ::nitori_driver::nitori_hetero::list_pat![recovery] = link.children.into_mut();
                let Some(recovery) = recovery.as_mut() else { continue };
                let _source = $crate::__v1_recovery_loss_fields!(@source $mode, recovery);
                let data = recovery.data;
                members.push(::nitori_driver::nitori_hetero::list![
                    path_id.clone(),link_id.clone(),&mut data.congestion,&data.rtt
                ]);
                if path_id == path_key && link_id == link_key {
                    selected = Some($crate::__v1_recovery_loss_fields!(@select $mode, data, path, _source));
                }
            }
        }
        let congestion = ::nitori_driver::nitori_hetero::list![
            &mut $root.data.recovery_factory,path_key.clone(),link_key.clone(),members
        ];
        $crate::__v1_recovery_loss_fields!(@finish $mode, selected, congestion, $root, entry, $q, $context)
    }};
    (@source pacing,$r:ident) => { ::nitori_driver::driver::waker_source(&$r) };
    (@source $mode:ident,$r:ident) => { () };
    (@select pacing,$r:ident,$p:ident,$src:ident) => {
        ($src.component(&$r.congestion_timer),&mut $r.congestion_timer,&$r.rtt,&$r.pmtu)
    };
    (@select timeout,$r:ident,$p:ident,$src:ident) => {
        (&mut $r.loss_detection,&mut $r.link_path_congestion,&mut $r.pmtu,&$r.rtt,&$p.data.packet_numbers)
    };
    (@select retire,$r:ident,$p:ident,$src:ident) => {
        (&mut $r.loss_detection,&mut $r.link_path_congestion,&mut $r.probe_timeout,&mut $r.ecn,&$r.rtt,&$r.pmtu)
    };
    (@finish pacing,$s:ident,$c:ident,$root:ident,$entry:ident,$q:ty,$ctx:ident) => {{
        let (waker,timer,rtt,pmtu) = $s?;
        Some(::nitori_driver::nitori_hetero::list![
            timer,
            ::nitori_driver::nitori_hetero::list![&mut $root.data.timers,waker,::nitori_driver::driver::root_context::<$q>($ctx).clock],
            ::nitori_driver::nitori_hetero::list![$c,rtt,pmtu,&$entry.data.link_clone]
        ])
    }};
    (@finish timeout,$s:ident,$c:ident,$root:ident,$entry:ident,$q:ty,$ctx:ident) => {{
        let (loss,flight,pmtu,rtt,numbers) = $s?;
        Some(::nitori_driver::nitori_hetero::list![
            $c,loss,flight,pmtu,&$root.data.recovery_thresholds,rtt,numbers,&$entry.data.link_clone
        ])
    }};
    (@finish retire,$s:ident,$c:ident,$root:ident,$entry:ident,$q:ty,$ctx:ident) => {{
        let (loss,flight,pto,ecn,rtt,pmtu) = $s?;
        Some(::nitori_driver::nitori_hetero::list![
            loss,flight,pto,ecn,rtt,pmtu,$c,
            ::nitori_driver::driver::root_context::<$q>($ctx).clock,&$entry.data.link_clone
        ])
    }};
}

/// Combines the field loans with a composition's ordered reaction runners.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_recovery_loss_phases {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty,$parts:ty,
        loss_time [$loss:ty], probe_timeout [$pto:ty],
        probe [$probe:ty], timed_losses [$timed:ty], congestion_deadline [$deadline:ty],
        congestion_changed [$changed:ty], pmtu_deadline [$pmtu:ty], pmtu_concluded [$concluded:ty])
    ) => {
        $($callback)+! { $($state)* => [
            scoped [RecoveryTimeoutOperation] [RecoveryTimeoutLoan<'a>]
                on [$crate::kind::Recovery<$choices,$parts>] {
                    phases {
                        apply => [ApplyRecoveryTimeout], rtt => [RecoveryPersistentRtt],
                        probe => [$probe], timed_losses => [$timed], congestion_deadline => [$deadline],
                        congestion_changed => [$changed], pmtu_deadline => [$pmtu], pmtu_concluded => [$concluded],
                    }
                }
            scoped [RecoveryRetirementOperation] [RecoveryRetirementLoan<'a>]
                on [$crate::kind::Recovery<$choices,$parts>] {
                    phases {
                        remove => [RemoveRecoveryPackets], loss_time => [$loss],
                        congestion_deadline => [$deadline], congestion_changed => [$changed], probe_timeout => [$pto],
                    }
                }
        ] }
    };
}

/// Selects the composition's timeout and retirement phases for the v1 reactions.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_recovery_loss_phases {
    ($q:ty, $choices:ty, $parts:ty) => {
        impl
            $crate::v1::recovery::projection::RecoveryProjection<
                $crate::kind::Recovery<$choices, $parts>,
                $crate::v1::recovery::projection::RecoverTimedOutPath<
                    $choices,
                    $parts,
                    $crate::v1::recovery::SentStateOf<$choices, $parts>,
                    $crate::v1::recovery::LossStateOf<$choices, $parts>,
                    $q,
                >,
            > for $q
        {
            type Plan = RecoveryTimeoutOperation;
        }
        impl
            $crate::v1::recovery::projection::RecoveryProjection<
                $crate::kind::Recovery<$choices, $parts>,
                $crate::v1::recovery::projection::RemoveRecoverySpace<
                    $choices,
                    $parts,
                    $crate::v1::recovery::SentStateOf<$choices, $parts>,
                    $crate::v1::recovery::LossStateOf<$choices, $parts>,
                    $q,
                >,
            > for $q
        {
            type Plan = RecoveryRetirementOperation;
        }
        impl $crate::v1::recovery::projection::TimeoutPhases<$choices, $parts>
            for RecoveryTimeoutLoan<'_>
        {
            fn apply<R>(
                &mut self,
                f: impl for<'a> FnOnce(
                    ::nitori_driver::need::View<
                        'a,
                        $crate::v1::recovery::projection::Apply<$choices, $parts>,
                        ::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> Option<R> {
                self.apply(f)
            }
            fn rtt<R>(
                &mut self,
                f: impl FnOnce(
                    &mut $crate::v1::recovery::projection::RecoveryRtt<
                        $crate::v1::recovery::RttOf<$choices, $parts>,
                    >,
                ) -> R,
            ) -> Option<R> {
                self.rtt(f)
            }
            // The recovery is live and all these reactions run within its existing batch.
            fn probe(
                &mut self,
                plan: $crate::v1::recovery::projection::ProbePlan<
                    $crate::clock::InstantOf<$choices>,
                >,
            ) {
                self.probe(|mut run| run.fire(plan))
                    .flatten()
                    .expect("the live node must lend its probe reaction");
            }
            fn timed_losses(
                &mut self,
                losses: $crate::v1::recovery::projection::TimedLosses<
                    '_,
                    $crate::clock::InstantOf<$choices>,
                >,
            ) {
                self.timed_losses(|mut run| run.fire(losses))
                    .flatten()
                    .expect("the live node must lend its timed_losses reaction");
            }
            fn congestion_deadline(&mut self, limit: Option<usize>) {
                self.congestion_deadline(|mut run| run.fire(limit))
                    .flatten()
                    .expect("the live node must lend its congestion_deadline reaction");
            }
            fn congestion_changed(&mut self) {
                self.congestion_changed(|mut run| run.fire(()))
                    .flatten()
                    .expect("the live node must lend its congestion_changed reaction");
            }
            fn pmtu_deadline(&mut self) {
                self.pmtu_deadline(|mut run| run.fire(()))
                    .flatten()
                    .expect("the live node must lend its pmtu_deadline reaction");
            }
            fn pmtu_concluded(&mut self) {
                self.pmtu_concluded(|mut run| run.fire(()))
                    .flatten()
                    .expect("the live node must lend its pmtu_concluded reaction");
            }
        }

        impl $crate::v1::recovery::projection::RetirementPhases<$choices, $parts>
            for RecoveryRetirementLoan<'_>
        {
            fn remove<R>(
                &mut self,
                f: impl for<'a> FnOnce(
                    ::nitori_driver::need::View<
                        'a,
                        $crate::v1::recovery::projection::Remove<$choices, $parts>,
                        ::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> Option<R> {
                self.remove(f)
            }
            // The retirement phases run while the same recovery is still attached.
            fn loss_time(&mut self, peer: $crate::v1::recovery::projection::RecoveryPeerLimits) {
                self.loss_time(|mut run| run.fire(peer))
                    .flatten()
                    .expect("the live node must lend its loss_time reaction");
            }
            fn congestion_deadline(&mut self, limit: Option<usize>) {
                self.congestion_deadline(|mut run| run.fire(limit))
                    .flatten()
                    .expect("the live node must lend its congestion_deadline reaction");
            }
            fn congestion_changed(&mut self) {
                self.congestion_changed(|mut run| run.fire(()))
                    .flatten()
                    .expect("the live node must lend its congestion_changed reaction");
            }
            fn probe_timeout(
                &mut self,
                peer: $crate::v1::recovery::projection::RecoveryPeerLimits,
            ) {
                self.probe_timeout(|mut run| run.fire(peer))
                    .flatten()
                    .expect("the live node must lend its probe_timeout reaction");
            }
        }
    };
}
