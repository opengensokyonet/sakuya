//! Recovery notifications and the disjoint loans used to report lost content.

/// Declares the two recovery handlers that publish packet-content feedback.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_recovery_feedback_reactions {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, $q:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireProbeRequested] [ProbeRequestedFiring]
                    point [$crate::v1::recovery::projection::ProbeRequested<$crate::clock::InstantOf<$choices>>]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::recovery::projection::PrepareProbeDatagrams<$choices, $parts, $q>]
                            with [RecoveryFeedbackPlan]
                    }
                reaction [FireTimedPacketsLost] [TimedPacketsLostFiring]
                    point [$crate::v1::recovery::projection::TimedPacketsLost<$crate::clock::InstantOf<$choices>>]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::recovery::projection::ReturnTimedLosses<$choices, $parts, $q>]
                            with [RecoveryFeedbackPlan]
                    }
                reaction [FirePacketsLost] [PacketsLostFiring]
                    point [$crate::v1::component_events::PacketsLost]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {}
            ]
        }
    };
}

/// Lends a retained record alongside the disjoint fields its feedback can use.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_recovery_feedback {
    ($q:ty, $choices:ty, $parts:ty, $borrow:ident) => {
        $crate::__v1_bind_recovery_feedback! {
            @scope $q, $crate::kind::Recovery<$choices, $parts>,
            RecoveryFeedbackPlan, RecoveryFeedbackLoan
        }
        $crate::__v1_bind_recovery_feedback! {
            @scope $q, $crate::kind::LinkPath<$choices, $parts>,
            ReturnEndingLinkPlan, EndingLinkFeedbackLoan
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::Recovery<$choices, $parts>>
            for RecoveryFeedbackPlan
        {
            const DEPTH: usize = {
                use ::nitori_driver::driver::PlanDepth;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                let deadline = <FirePmtuDeadlineChanged as PlanDepth<$q, Recovery>>::DEPTH;
                let concluded = <FirePmtuConcluded as PlanDepth<$q, Recovery>>::DEPTH;
                let lost = <FirePacketsLost as PlanDepth<$q, Recovery>>::DEPTH;
                let pmtu = if deadline > concluded {
                    deadline
                } else {
                    concluded
                };
                1 + if pmtu > lost { pmtu } else { lost }
            };
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LinkPath<$choices, $parts>>
            for ReturnEndingLinkPlan
        {
            // The in-place reporter runs only ShortReaction with already
            // borrowed disjoint fields. It does not lend another scoped plan.
            const DEPTH: usize = 0;
        }

        impl
            $crate::v1::recovery::projection::RecoveryProjection<
                $crate::kind::Recovery<$choices, $parts>,
                $crate::v1::recovery::projection::PrepareProbeDatagrams<$choices, $parts, $q>,
            > for $q
        {
            type Plan = RecoveryFeedbackPlan;
        }

        impl
            $crate::v1::recovery::projection::RecoveryProjection<
                $crate::kind::Recovery<$choices, $parts>,
                $crate::v1::recovery::projection::ReturnTimedLosses<$choices, $parts, $q>,
            > for $q
        {
            type Plan = RecoveryFeedbackPlan;
        }

        impl
            $crate::v1::recovery::projection::RecoveryProjection<
                $crate::kind::LinkPath<$choices, $parts>,
                $crate::v1::recovery::projection::ReturnEndingLink<$choices, $parts, $q>,
            > for $q
        {
            type Plan = ReturnEndingLinkPlan;
        }

        impl RecoveryFeedbackLoan<'_> {
            fn borrow_records(
                &mut self,
            ) -> $crate::v1::recovery::projection::LossRecords<
                '_,
                $choices,
                $parts,
                impl $crate::v1::recovery::projection::PacketLossReport<$choices, $parts> + '_,
            > {
                use ::nitori_driver::driver::child_key_step;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let path = child_key_step::<Root, Path, _>(self.at.route())
                    .expect("a recovery has a logical path");
                $borrow(self.root.reborrow(), path.key, self.context)
            }
        }

        impl $crate::v1::recovery::projection::ProbeDatagramPhases<$choices, $parts>
            for RecoveryFeedbackLoan<'_>
        {
            fn records(
                &mut self,
            ) -> $crate::v1::recovery::projection::LossRecords<
                '_,
                $choices,
                $parts,
                impl $crate::v1::recovery::projection::PacketLossReport<$choices, $parts> + '_,
            > {
                self.borrow_records()
            }

            fn pings(&mut self) -> &mut $crate::v1::send::PendingProbePings {
                use ::nitori_driver::driver::OperationView;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                <$q as OperationView<Recovery>>::view(self.root.reborrow(), &self.at, self.context)
                    .expect("the selected recovery is present in the current batch")
                    .parent
                    .pending_probe_pings
            }

            fn pings_changed(&mut self) {
                use ::nitori_driver::{
                    driver::{OperationView, ShortReaction, child_key_step},
                    structure::KeyAddress,
                };
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let path = child_key_step::<Root, Path, _>(self.at.route())
                    .expect("a recovery has a logical path");
                let link = child_key_step::<Path, Link, _>(path.below)
                    .expect("a recovery has a link path");
                let at = KeyAddress::<Root, Root>::below::<Path, _, _>(
                    path.key.clone(),
                    KeyAddress::<Path, Path>::child::<Link, _>(link.key.clone()),
                );
                let view =
                    <$q as OperationView<Link>>::view(self.root.reborrow(), &at, self.context)
                        .expect("the recovery's link path is present in the current batch");
                ShortReaction::<ProbePingsChangedReaction>::HANDLE
                    .fire(ProbePingsChangedLoan::from_view(view), ());
            }
        }

        impl $crate::v1::recovery::projection::TimedLossPhases<$choices, $parts>
            for RecoveryFeedbackLoan<'_>
        {
            fn records(
                &mut self,
            ) -> $crate::v1::recovery::projection::LossRecords<
                '_,
                $choices,
                $parts,
                impl $crate::v1::recovery::projection::PacketLossReport<$choices, $parts> + '_,
            > {
                self.borrow_records()
            }

            fn ecn(
                &mut self,
            ) -> &mut $crate::v1::ecn::LinkPathEcnState<$crate::clock::InstantOf<$choices>> {
                use ::nitori_driver::driver::OperationView;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                <$q as OperationView<Recovery>>::view(self.root.reborrow(), &self.at, self.context)
                    .expect("the selected recovery is present in the current batch")
                    .ecn
            }

            fn pmtu(
                &mut self,
            ) -> &mut $crate::v1::recovery::projection::RecoveryPmtu<
                $crate::v1::recovery::PmtuOf<$choices, $parts>,
                $crate::clock::InstantOf<$choices>,
            > {
                use ::nitori_driver::driver::OperationView;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                <$q as OperationView<Recovery>>::view(self.root.reborrow(), &self.at, self.context)
                    .expect("the selected recovery is present in the current batch")
                    .pmtu
            }

            fn pmtu_deadline(&mut self) {
                self.fire::<FirePmtuDeadlineChanged>(|mut run| run.fire(()));
            }

            fn pmtu_concluded(&mut self) {
                self.fire::<FirePmtuConcluded>(|mut run| run.fire(()));
            }

            fn packets_lost(&mut self) {
                self.fire::<FirePacketsLost>(|mut run| run.fire(()));
            }
        }

        impl RecoveryFeedbackLoan<'_> {
            fn fire<F>(&mut self, fire: impl for<'a> FnOnce(F::View<'a>) -> Option<()>)
            where
                F: ::nitori_driver::driver::ScopedOperation<
                        $q,
                        $crate::kind::Recovery<$choices, $parts>,
                    >,
            {
                // The recovery selected for this feedback stays live until
                // the current batch finishes.
                F::lend(self.root.reborrow(), &self.at, self.context, fire)
                    .flatten()
                    .expect("the live recovery lends its feedback notification");
            }
        }

        impl $crate::v1::recovery::projection::EndingLinkPhases<$choices, $parts>
            for EndingLinkFeedbackLoan<'_>
        {
            fn ending(
                &mut self,
            ) -> Option<$crate::v1::recovery::projection::EndingRecords<$choices, $parts>> {
                use ::nitori_driver::driver::{child_key_step, root_context};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let path = child_key_step::<Root, Path, _>(self.at.route())?;
                let link = child_key_step::<Path, Link, _>(path.below)?;
                Some($crate::v1::recovery::projection::EndingRecords {
                    path: path.key.clone(),
                    over: link.key.clone(),
                    at: root_context::<$q>(self.context).clock.now(),
                })
            }

            fn journals<R>(
                &mut self,
                f: impl FnOnce(
                    &mut $crate::v1::recovery::projection::FeedbackJournals<$choices, $parts>,
                ) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{
                    driver::{OperationView, child_key_step},
                    structure::KeyAddress,
                };
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let path = child_key_step::<Root, Path, _>(self.at.route())?;
                let at = KeyAddress::<Root, Root>::child::<Path, _>(path.key.clone());
                let view =
                    <$q as OperationView<Path>>::view(self.root.reborrow(), &at, self.context)?;
                Some(f(view.send_journals))
            }

            fn report(
                &mut self,
                contents: $crate::v1::recovery::LostPacketContents<
                    '_,
                    $crate::clock::InstantOf<$choices>,
                    $crate::feedback::FeedbackSummaryOf<$choices, $parts>,
                >,
            ) -> Option<()> {
                use ::nitori_driver::driver::child_key_step;
                use $crate::v1::recovery::projection::PacketLossReport;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let path = child_key_step::<Root, Path, _>(self.at.route())?;
                $borrow(self.root.reborrow(), path.key, self.context)
                    .report
                    .report(contents);
                Some(())
            }

            fn ecn_owners(
                &mut self,
                mut visit: impl FnMut(
                    &$crate::v1::recovery::projection::RecoveryLossDetection<$choices, $parts>,
                    &mut $crate::v1::ecn::LinkPathEcnState<$crate::clock::InstantOf<$choices>>,
                ),
            ) {
                use ::nitori_driver::driver::{child_key_step, child_storage};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                let Some(path) = child_key_step::<Root, Path, _>(self.at.route()) else {
                    return;
                };
                let paths = child_storage::<Root, Path, _, _>(self.root.reborrow().into_parts());
                let Some(path) = paths
                    .find(path.key)
                    .and_then(|handle| paths.get_mut(handle))
                else {
                    return;
                };
                for (_, link) in child_storage::<Path, Link, _, _>(path).iter_mut() {
                    if let Some(recovery) = child_storage::<Link, Recovery, _, _>(link).as_mut() {
                        visit(&recovery.data.loss_detection, &mut recovery.data.ecn);
                    }
                }
            }
        }
    };
    (@scope $q:ty, $kind:ty, $plan:ident, $loan:ident) => {
        #[doc(hidden)]
        pub struct $plan;

        #[doc(hidden)]
        pub struct $loan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            at: ::nitori_driver::structure::KeyAddress<::nitori_driver::call::RootOf<$q>, $kind>,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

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
