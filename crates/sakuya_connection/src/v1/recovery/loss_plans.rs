//! The short recovery and congestion loans used at a timeout.

/// Combines the field loans with a composition's ordered reaction runners.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_recovery_loss_phases {
    (operations [$($callback:tt)+] ($($state:tt)*) ($choices:ty,$parts:ty,
        probe [$probe:ty], timed_losses [$timed:ty],
        pmtu_deadline [$pmtu:ty], pmtu_concluded [$concluded:ty] $(,)?)
    ) => {
        $($callback)+! { $($state)* => [
            scoped [RecoveryTimeoutOperation] [RecoveryTimeoutLoan<'a>]
                on [$crate::kind::Recovery<$choices,$parts>] {
                    phases {
                        apply => [ApplyRecoveryTimeout], rtt => [RecoveryPersistentRtt],
                        probe => [$probe], timed_losses => [$timed],
                        congestion => [NotifyRecoveryTimeoutCongestion],
                        pmtu_deadline => [$pmtu], pmtu_concluded => [$concluded],
                    }
                }
        ] }
    };
}

/// Selects the composition's timeout phases for the v1 reactions.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_recovery_loss_phases {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [V1Owner: [
                Recovery: [
                    $crate::v1::recovery::projection::CongestionDeadlineChanged =>
                        $crate::v1::recovery::projection::RefreshCongestionTimer<Choices, Protocol,
                        $crate::v1::recovery::projection::CongestionDeadlineChanged, Q>,
                    $crate::v1::component_events::CongestionChanged =>
                        $crate::v1::operations::WakeLinkPlanner<Choices, Protocol>,
                ],
            ]];
            checks [
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Recovery, $crate::v1::recovery::projection::CongestionDeadlineChanged,
                    List![
                        $crate::v1::recovery::projection::RefreshCongestionTimer<Choices, Protocol,
                        $crate::v1::recovery::projection::CongestionDeadlineChanged, Q>,
                    ],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Recovery, $crate::v1::component_events::CongestionChanged,
                    List![$crate::v1::operations::WakeLinkPlanner<Choices, Protocol>],
                >;
            ];
            ApplyRecoveryTimeout on Recovery: [List![
                Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<Choices, Protocol>>>,
                OwnAddress<KeyAddress<Root, Recovery>>,
                Under<HandshakeConfirmation, List![
                    OwnAddress<KeyAddress<Root, Recovery>>,
                    Mut<RecoveryCongestion<CongestionPartOf<Choices, Protocol>>>,
                    Ref<RecoveryRtt<RttOf<Choices, Protocol>>>,
                    Mut<LinkPathCongestionState<InstantOf<Choices>>>,
                    Mut<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
                    Mut<RecoveryLossDetection<Choices, Protocol>>,
                ]>,
                Under<HandshakeConfirmation, Ref<LinkClone<Transport>>>,
                Ref<RecoveryThresholds>, Ref<PacketNumbers>,
            ]];
            RecoveryPersistentRtt on Recovery: [Mut<RecoveryRtt<RttOf<Choices, Protocol>>>];
            NotifyRecoveryTimeoutCongestion on Recovery: [SequentialNeeds<List![
                Fire<$crate::v1::recovery::projection::CongestionDeadlineChanged>,
                Fire<$crate::v1::component_events::CongestionChanged>,
            ]>];
        }

        $crate::__v1_bind_recovery_loss_phases! {
            @plans $q, $choices, $parts;
            RecoveryTimeoutOperation => [RecoverAfterLossExpiry, RecoverAfterProbeExpiry],
        }

        impl $crate::v1::recovery::projection::TimeoutPhases<$choices, $parts>
            for RecoveryTimeoutLoan<'_>
        {
            fn apply<R>(
                &mut self,
                f: impl for<'a> FnOnce($crate::v1::recovery::projection::Apply<'a, $choices, $parts>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::nitori_hetero::list_pat;
                use $crate::v1::recovery::projection::Apply;
                Some(self.apply(|list_pat![factory, at, mut members, entries, thresholds, numbers]| {
                    type Recovery = $crate::kind::Recovery<$choices, $parts>;
                    let selected = (|| $crate::__v1_bind_recovery_loss_phases! {
                        @selected $choices, $parts, factory, at, members, entries;
                        list_pat![_, current, rtt, state, pmtu, detection] => |congestion, link| {
                            f(Apply { congestion, detection, state, pmtu, thresholds, rtt, numbers, link })
                        }
                    })();
                    ::nitori_driver::driver::expect_live_plan::<Recovery, ApplyRecoveryTimeout, _>(selected, "scoped phase")
                }))
            }
            fn rtt<R>(
                &mut self,
                f: impl FnOnce(
                    &mut $crate::v1::recovery::projection::RecoveryRtt<
                        $crate::v1::recovery::RttOf<$choices, $parts>,
                    >,
                ) -> R,
            ) -> Option<R> {
                Some(self.rtt(f))
            }
            // The recovery is live and all these reactions run within its existing batch.
            fn probe(
                &mut self,
                plan: $crate::v1::recovery::projection::ProbePlan<
                    $crate::clock::InstantOf<$choices>,
                >,
            ) {
                self.probe(|mut run| run.fire(plan))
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
                    .expect("the live node must lend its timed_losses reaction");
            }
            fn congestion_updated(&mut self, limit: Option<usize>) {
                self.congestion(|steps| {
                    let (_, steps) = steps.next(|mut run| run.fire(limit));
                    steps.next(|mut run| run.fire(()));
                });
            }
            fn pmtu_deadline(&mut self) {
                self.pmtu_deadline(|mut run| run.fire(()))
                    .expect("the live node must lend its pmtu_deadline reaction");
            }
            fn pmtu_concluded(&mut self) {
                self.pmtu_concluded(|mut run| run.fire(()))
                    .expect("the live node must lend its pmtu_concluded reaction");
            }
        }
    };
    (@plans $q:ty, $choices:ty, $parts:ty; $($plan:ty => [$($reaction:ident),+]),+ $(,)?) => {
        $($(
            impl $crate::v1::recovery::projection::RecoveryProjection<
                $crate::kind::Recovery<$choices, $parts>,
                $crate::v1::recovery::projection::$reaction<
                    $choices,
                    $parts,
                    $crate::v1::recovery::SentStateOf<$choices, $parts>,
                    $crate::v1::recovery::LossStateOf<$choices, $parts>,
                    $q,
                >,
            > for $q {
                type Plan = $plan;
            }
        )+)+
    };
    (
        @selected $choices:ty, $parts:ty, $factory:ident, $at:ident, $members:ident, $entries:ident;
        list_pat![$address:pat, $current:ident, $rtt:ident, $($other:pat),+] =>
        |$congestion:ident, $link:ident| $run:block
    ) => {{
        use $crate::v1::recovery::projection::{CongestionPeer, SelectedCongestion};
        let (_, link_key) = $crate::__v1_bind_recovery_loss_phases!(@keys $choices, $parts, $at);
        let $link = *$entries.get(link_key)?;
        let (mut own, other) = $members.split_own();
        let (_, list_pat![$address, $current, $rtt, $($other),+]) = own.iter_mut().next()?;
        let peers = other.iter().map(|(_, list_pat![address, part, rtt, $($crate::__v1_bind_recovery_loss_phases!(@ignore $other)),+])| {
            let (path, link) = $crate::__v1_bind_recovery_loss_phases!(@keys $choices, $parts, address);
            CongestionPeer { path: path.clone(), link: link.clone(), part, rtt }
        }).collect();
        let $congestion = SelectedCongestion::<$choices, $parts> { factory: $factory, current: $current, peers };
        Some($run)
    }};
    (@ignore $field:pat) => { _ };
    (@keys $choices:ty, $parts:ty, $at:ident) => {{
        use ::nitori_driver::driver::child_key_step;
        type Root = $crate::kind::Connection<$choices, $parts>;
        type Path = $crate::kind::LogicalPath<$choices, $parts>;
        type Link = $crate::kind::LinkPath<$choices, $parts>;
        let path = child_key_step::<Root, Path, _>($at.route())
            .expect("a recovery belongs to a logical path");
        let link = child_key_step::<Path, Link, _>(path.below)
            .expect("a recovery belongs to a link path");
        (path.key, link.key)
    }};

}
