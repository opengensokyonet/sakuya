//! The short recovery and congestion loans used at a timeout or space retirement.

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
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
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
            RemoveRecoveryPackets on Recovery: [List![
                Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<Choices, Protocol>>>,
                OwnAddress<KeyAddress<Root, Recovery>>,
                Under<HandshakeConfirmation, List![
                    OwnAddress<KeyAddress<Root, Recovery>>,
                    Mut<RecoveryCongestion<CongestionPartOf<Choices, Protocol>>>,
                    Ref<RecoveryRtt<RttOf<Choices, Protocol>>>,
                    Mut<LinkPathCongestionState<InstantOf<Choices>>>,
                    Mut<RecoveryLossDetection<Choices, Protocol>>,
                    Mut<ProbeTimeout<InstantOf<Choices>>>,
                    Mut<LinkPathEcnState<InstantOf<Choices>>>,
                    Ref<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
                ]>,
                Under<HandshakeConfirmation, Ref<LinkClone<Transport>>>, Clock<ClockOf<Q>>,
            ]];
            PacingWakeInputs on Recovery: [List![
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
                Under<HandshakeConfirmation, Ref<LinkClone<Transport>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                Clock<ClockOf<Q>>,
            ]];
            RecoveryPersistentRtt on Recovery: [Mut<RecoveryRtt<RttOf<Choices, Protocol>>>];
        }

        struct PacingWakeFields;

        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::Recovery<$choices, $parts>>
            for PacingWakeFields
        {
            type View<'a> = ::nitori_driver::need::View<'a,
                $crate::v1::recovery::projection::PacingState<$choices, $parts>,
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
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::{list, list_pat}};
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                <PacingWakeInputs as ScopedOperation<$q, Recovery>>::lend(
                    root, at, context, |list_pat![factory, at, mut members, entries, table, clock]| {
                        $crate::__v1_bind_recovery_loss_phases! {
                            @selected $choices, $parts, factory, at, members, entries;
                            list_pat![_, current, rtt, pmtu, timer, waker] => |congestion, link| {
                                f(list![timer, list![table, *waker, clock], list![congestion, rtt, pmtu, link]])
                            }
                        }
                    },
                ).flatten()
            }
        }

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
            fn congestion_deadline(&mut self, limit: Option<usize>) {
                self.congestion_deadline(|mut run| run.fire(limit))
                    .expect("the live node must lend its congestion_deadline reaction");
            }
            fn congestion_changed(&mut self) {
                self.congestion_changed(|mut run| run.fire(()))
                    .expect("the live node must lend its congestion_changed reaction");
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

        impl $crate::v1::recovery::projection::RetirementPhases<$choices, $parts>
            for RecoveryRetirementLoan<'_>
        {
            fn remove<R>(
                &mut self,
                f: impl for<'a> FnOnce($crate::v1::recovery::projection::Remove<'a, $choices, $parts>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::nitori_hetero::list_pat;
                use $crate::v1::recovery::projection::Remove;
                Some(self.remove(|list_pat![factory, at, mut members, entries, clock]| {
                    type Recovery = $crate::kind::Recovery<$choices, $parts>;
                    let selected = (|| $crate::__v1_bind_recovery_loss_phases! {
                        @selected $choices, $parts, factory, at, members, entries;
                        list_pat![_, current, rtt, state, losses, pto, ecn, pmtu] => |congestion, link| {
                            f(Remove { losses, state, pto, ecn, rtt, pmtu, congestion, clock, link })
                        }
                    })();
                    ::nitori_driver::driver::expect_live_plan::<Recovery, RemoveRecoveryPackets, _>(selected, "scoped phase")
                }))
            }
            // The retirement phases run while the same recovery is still attached.
            fn loss_time(&mut self, peer: $crate::v1::recovery::projection::RecoveryPeerLimits) {
                self.loss_time(|mut run| run.fire(peer))
                    .expect("the live node must lend its loss_time reaction");
            }
            fn congestion_deadline(&mut self, limit: Option<usize>) {
                self.congestion_deadline(|mut run| run.fire(limit))
                    .expect("the live node must lend its congestion_deadline reaction");
            }
            fn congestion_changed(&mut self) {
                self.congestion_changed(|mut run| run.fire(()))
                    .expect("the live node must lend its congestion_changed reaction");
            }
            fn probe_timeout(
                &mut self,
                peer: $crate::v1::recovery::projection::RecoveryPeerLimits,
            ) {
                self.probe_timeout(|mut run| run.fire(peer))
                    .expect("the live node must lend its probe_timeout reaction");
            }
        }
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
