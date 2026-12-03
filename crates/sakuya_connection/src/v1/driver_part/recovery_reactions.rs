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
            ]
        }
    };
}

/// Lends a retained record alongside the disjoint fields its feedback can use.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_recovery_feedback {
    ($q:ty, $choices:ty, $parts:ty, $borrow:ident) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [];
            checks [
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Recovery, $crate::v1::component_events::PacketsLost, List![],
                >;
            ];
            TimedLossEcnInputs on Recovery: [Mut<LinkPathEcnState<InstantOf<Choices>>>];
            TimedLossPmtuInputs on Recovery: [Mut<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>];
            NotifyPacketsLost on Recovery: [Fire<$crate::v1::component_events::PacketsLost>];
            EndingLinkFields on Link: [List![OwnAddress<KeyAddress<Root, Link>>, Clock<ClockOf<Q>>]];
            EndingLinkJournals on Link: [Mut<PathSendJournalsOf<Choices, Protocol>>];
            EndingLinkEcnOwners on Link: [Under<KeyPhaseNumbers, List![
                Ref<RecoveryLossDetection<Choices, Protocol>>, Mut<LinkPathEcnState<InstantOf<Choices>>>,
            ]>];
        }
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [V1Owner: [
                Link: [
                    $crate::v1::component_events::ProbePingsChanged =>
                        $crate::v1::operations::WakeLinkPlanner<Choices, Protocol>,
                ],
            ]];
            checks [
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Link, $crate::v1::component_events::ProbePingsChanged,
                    List![$crate::v1::operations::WakeLinkPlanner<Choices, Protocol>],
                >;
            ];
            CompleteProbePings on Recovery: [SequentialNeeds<List![
                Mut<PendingProbePings>,
                At<LinkPathRole<InstantOf<Choices>>, Fire<$crate::v1::component_events::ProbePingsChanged>>,
            ]>];
        }

        $crate::__v1_bind_loan_scope!(
            $q, $crate::kind::Connection<$choices, $parts>, $crate::kind::Recovery<$choices, $parts>;
            pub RecoveryFeedbackPlan, RecoveryFeedbackLoan;
            depth [{
                use ::nitori_driver::driver::PlanDepth;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                let deadline = <FirePmtuDeadlineChanged as PlanDepth<$q, Recovery>>::DEPTH;
                let concluded = <FirePmtuConcluded as PlanDepth<$q, Recovery>>::DEPTH;
                1 + if deadline > concluded { deadline } else { concluded }
            }]
        );

        // The in-place reporter runs only ShortReaction with already
        // borrowed disjoint fields. It does not lend another scoped plan.
        $crate::__v1_bind_loan_scope!(
            $q, $crate::kind::Connection<$choices, $parts>, $crate::kind::LinkPath<$choices, $parts>;
            pub ReturnEndingLinkPlan, EndingLinkFeedbackLoan; depth [0]
        );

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

        impl $crate::v1::recovery::projection::PacketLossLoans<$choices, $parts>
            for RecoveryFeedbackLoan<'_>
        {
            type Report<'a> = V1LossFeedback<'a>;

            fn with_loss_records<R>(
                &mut self,
                consume: impl for<'a> FnOnce(
                    &'a mut $crate::v1::recovery::projection::FeedbackJournals<$choices, $parts>,
                    Self::Report<'a>,
                ) -> R,
            ) -> R {
                use ::nitori_driver::driver::child_key_step;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let path = child_key_step::<Root, Path, _>(self.at.route())
                    .expect("a recovery has a logical path");
                $borrow(self.root.reborrow(), path.key, self.context, consume)
            }
        }

        impl $crate::v1::recovery::projection::ProbeDatagramPhases<$choices, $parts>
            for RecoveryFeedbackLoan<'_>
        {
            fn queue_probe_pings(
                &mut self,
                queue: impl FnOnce(&mut $crate::v1::send::PendingProbePings),
            ) {
                self.with_feedback_fields::<CompleteProbePings, _>(|steps| {
                    let (_, steps) = steps.next(queue);
                    steps.next(|mut firing| firing.fire(()));
                });
            }
        }

        impl $crate::v1::recovery::projection::TimedLossPhases<$choices, $parts>
            for RecoveryFeedbackLoan<'_>
        {
            fn with_ecn<R>(
                &mut self,
                apply: impl FnOnce(
                    &mut $crate::v1::ecn::LinkPathEcnState<$crate::clock::InstantOf<$choices>>,
                ) -> R,
            ) -> R {
                self.with_feedback_fields::<TimedLossEcnInputs, _>(apply)
            }

            fn with_pmtu<R>(
                &mut self,
                apply: impl FnOnce(&mut $crate::v1::recovery::projection::RecoveryPmtu<
                    $crate::v1::recovery::PmtuOf<$choices, $parts>,
                    $crate::clock::InstantOf<$choices>,
                >) -> R,
            ) -> R {
                self.with_feedback_fields::<TimedLossPmtuInputs, _>(apply)
            }

            fn pmtu_deadline(&mut self) {
                self.fire::<FirePmtuDeadlineChanged>(|mut run| run.fire(()));
            }

            fn pmtu_concluded(&mut self) {
                self.fire::<FirePmtuConcluded>(|mut run| run.fire(()));
            }

            fn packets_lost(&mut self) {
                self.with_feedback_fields::<NotifyPacketsLost, _>(|mut firing| firing.fire(()));
            }
        }

        impl RecoveryFeedbackLoan<'_> {
            fn with_feedback_fields<F, R>(
                &mut self,
                apply: impl for<'a> FnOnce(F::View<'a>) -> R,
            ) -> R
            where
                F: ::nitori_driver::driver::ScopedOperation<
                    $q, $crate::kind::Recovery<$choices, $parts>,
                >,
            {
                F::lend(self.root.reborrow(), &self.at, self.context, apply)
                    .expect("the selected recovery is present in the current batch")
            }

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

        impl EndingLinkFeedbackLoan<'_> {
            fn with_fields<F, R>(
                &mut self,
                apply: impl for<'a> FnOnce(F::View<'a>) -> R,
            ) -> Option<R>
            where
                F: ::nitori_driver::driver::ScopedOperation<
                    $q, $crate::kind::LinkPath<$choices, $parts>,
                >,
            {
                F::lend(self.root.reborrow(), &self.at, self.context, apply)
            }
        }

        impl $crate::v1::recovery::projection::EndingLinkPhases<$choices, $parts>
            for EndingLinkFeedbackLoan<'_>
        {
            fn ending(
                &mut self,
            ) -> Option<$crate::v1::recovery::projection::EndingRecords<$choices, $parts>> {
                use ::nitori_driver::{driver::child_key_step, nitori_hetero::list_pat};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                self.with_fields::<EndingLinkFields, _>(|list_pat![address, clock]| {
                    let path = child_key_step::<Root, Path, _>(address.route())?;
                    let link = child_key_step::<Path, Link, _>(path.below)?;
                    Some($crate::v1::recovery::projection::EndingRecords {
                        path: path.key.clone(),
                        over: link.key.clone(),
                        at: clock.now(),
                    })
                }).flatten()
            }

            fn journals<R>(
                &mut self,
                f: impl FnOnce(
                    &mut $crate::v1::recovery::projection::FeedbackJournals<$choices, $parts>,
                ) -> R,
            ) -> Option<R> {
                self.with_fields::<EndingLinkJournals, _>(f)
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
                $borrow(self.root.reborrow(), path.key, self.context, |_, mut report| {
                    report.report(contents);
                });
                Some(())
            }

            fn ecn_owners(
                &mut self,
                mut visit: impl FnMut(
                    &$crate::v1::recovery::projection::RecoveryLossDetection<$choices, $parts>,
                    &mut $crate::v1::ecn::LinkPathEcnState<$crate::clock::InstantOf<$choices>>,
                ),
            ) {
                use ::nitori_driver::nitori_hetero::list_pat;
                let _ = self.with_fields::<EndingLinkEcnOwners, _>(|mut owners| {
                    for (_, list_pat![loss, ecn]) in owners.iter_mut() {
                        visit(loss, ecn);
                    }
                });
            }
        }
    };
}

/// Check the notifications that run while a retained packet record is lent.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_check_in_place_loss_feedback {
    ($q:ty, $choices:ty, $parts:ty) => {
        const _: fn() = || {
            use ::nitori_driver::{driver::check_reactions, nitori_hetero::List};
            use $crate::{
                kind::{Connection, LogicalPath},
                v1::{
                    component_events::{AckPendingChanged, SendIntentsChanged},
                    confirmation::HandshakeConfirmation,
                    operations::WakeLinkPlanners,
                    driver_declarations::PacketNumbers,
                },
            };
            check_reactions::<
                $q,
                LogicalPath<$choices, $parts>,
                AckPendingChanged,
                List![WakeLinkPlanners<$choices, $parts, AckPendingChanged, PacketNumbers>],
            >();
            check_reactions::<
                $q,
                Connection<$choices, $parts>,
                SendIntentsChanged,
                List![WakeLinkPlanners<$choices, $parts, SendIntentsChanged, HandshakeConfirmation>],
            >();
        };
    };
}
