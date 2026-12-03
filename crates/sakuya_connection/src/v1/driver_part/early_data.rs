//! Ordered loans for rejecting 0-RTT.

/// Declare rejection at the connection, path and recovery levels.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_early_data_reactions {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireEarlyContentsLost] [EarlyContentsLostFiring]
                    point [$crate::v1::zero_rtt_rejection::EarlyPacketContentsLost<$choices, $parts>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::ReturnEarlyFrameLosses<$choices, $parts, $q>]
                            with [V1EarlyFeedbackDispatch]
                    }
                reaction [FireRejectPathEarlyData] [RejectPathEarlyDataFiring]
                    point [$crate::v1::zero_rtt_rejection::RejectPathEarlyData]
                    on [$crate::kind::LogicalPath<$choices, $parts>] from_scoped {
                        [$crate::v1::zero_rtt_rejection::RejectEarlyPackets<$choices, $parts, $q>]
                            with [RejectEarlyPacketsPlan]
                    }
                reaction [FireRemoveRejectedEarlyData] [RemoveRejectedEarlyDataFiring]
                    point [$crate::v1::recovery::projection::RemoveRejectedEarlyData]
                    on [$crate::kind::Recovery<$choices, $parts>] from_scoped {
                        [$crate::v1::recovery::projection::RemoveRejectedRecoveryPackets<
                            $choices, $parts,
                            $crate::v1::recovery::SentStateOf<$choices, $parts>,
                            $crate::v1::recovery::LossStateOf<$choices, $parts>,
                            $q,
                        >] with [RecoveryRetirementOperation]
                    }
                reaction [FireZeroRttRejected] [ZeroRttRejectedFiring]
                    point [$crate::v1::component_events::ZeroRttRejected]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::zero_rtt_rejection::RejectConnectionEarlyData<$choices, $parts, $q>]
                            with [RejectEarlyDataAtRoot]
                    }
            ]
        }
    };
}

/// Run logical paths and their live recoveries in storage order.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_early_data_reactions {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            TakeEarlyPacketRecords on Path: [List![
                Mut<ZeroRttRejection>, Mut<PathSendJournalsOf<Choices, Protocol>>, OwnKey<PathKey<Protocol>>,
                Under<KeyPhaseNumbers, Ref<LinkPathRole<InstantOf<Choices>>>>, Clock<ClockOf<Q>>,
            ]];
            ReadEarlyPeerLimits on Path: [Ref<RecoveryPeerLimits>];
        }
        $crate::__v1_bind_loan_scope!(
            $q, $crate::kind::Connection<$choices, $parts>, $crate::kind::LogicalPath<$choices, $parts>;
            pub RejectEarlyPacketsPlan, RejectEarlyPacketsLoan;
            depth [1 + <FireEarlyContentsLost as ::nitori_driver::driver::PlanDepth<
                $q, $crate::kind::LogicalPath<$choices, $parts>,
            >>::DEPTH]
        );

        /// The scoped plan to reject early data on the root.
        pub struct RejectEarlyDataAtRoot;
        /// The root fields used to reject early data on each logical path.
        pub struct RejectEarlyDataAtRootLoan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        impl $crate::v1::zero_rtt_rejection::RejectEarlyDataPlans<$choices, $parts> for $q {
            type RootPlan = RejectEarlyDataAtRoot;
            type PathPlan = RejectEarlyPacketsPlan;
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::Connection<$choices, $parts>>
            for RejectEarlyDataAtRoot
        {
            const DEPTH: usize = 1
                + <FireRejectPathEarlyData as ::nitori_driver::driver::PlanDepth<
                    $q,
                    $crate::kind::LogicalPath<$choices, $parts>,
                >>::DEPTH;
        }

        impl
            ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::Connection<$choices, $parts>>
            for RejectEarlyDataAtRoot
        {
            type View<'a> = RejectEarlyDataAtRootLoan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                _at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::Connection<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                Some(f(RejectEarlyDataAtRootLoan { root, context }))
            }
        }

        impl $crate::v1::zero_rtt_rejection::RejectConnectionEarlyDataPhases
            for RejectEarlyDataAtRootLoan<'_>
        {
            fn reject_paths(&mut self) {
                use ::nitori_driver::{
                    driver::ScopedOperation, nitori_hetero::list_pat, structure::KeyAddress,
                };
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let paths = <RootLogicalPathAddresses as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(), &KeyAddress::here(), self.context, |paths| {
                        paths.iter().map(|(_, list_pat![_, at])| at.clone()).collect::<Vec<_>>()
                    },
                ).expect("the root stays live during early data rejection");
                for at in paths {
                    // The path keys were collected in this same root batch.
                    <FireRejectPathEarlyData as ScopedOperation<$q, Path>>::lend(
                        self.root.reborrow(),
                        &at,
                        self.context,
                        |mut firing| firing.fire(()),
                    )
                    .flatten()
                    .expect("the live node must lend FireRejectPathEarlyData");
                }
            }
        }

        impl $crate::v1::zero_rtt_rejection::RejectEarlyPacketPhases<$choices, $parts>
            for RejectEarlyPacketsLoan<'_>
        {
            fn take_records(
                &mut self,
            ) -> Option<$crate::v1::zero_rtt_rejection::RejectedEarlyPackets<$choices, $parts>>
            {
                use ::nitori_driver::{driver::{ScopedOperation, expect_live_plan}, nitori_hetero::list_pat};
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let result = <TakeEarlyPacketRecords as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &self.at, self.context,
                    |list_pat![rejection, journals, path, links, clock]| {
                        $crate::v1::zero_rtt_rejection::take_rejected_early_packets::<$choices, $parts>(
                            rejection, journals, &path, links.keys(), || clock.now(),
                        )
                    },
                );
                expect_live_plan::<Path, TakeEarlyPacketRecords, _>(result, "early data rejection")
            }

            fn contents_lost(
                &mut self,
                payload: $crate::v1::recovery::LostPacketContents<
                    '_,
                    $crate::clock::InstantOf<$choices>,
                    $crate::feedback::FeedbackSummaryOf<$choices, $parts>,
                >,
            ) {
                use ::nitori_driver::driver::ScopedOperation;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                <FireEarlyContentsLost as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &self.at, self.context, |mut firing| firing.fire(payload),
                ).flatten().expect("the logical path must lend its early loss reaction");
            }

            fn peer_limits(&mut self) -> $crate::v1::recovery::RecoveryPeerLimits {
                use ::nitori_driver::driver::ScopedOperation;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                <ReadEarlyPeerLimits as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &self.at, self.context, |peer| *peer,
                ).expect("the path stays live during early data rejection")
            }

            fn remove_recoveries(&mut self, peer: $crate::v1::recovery::RecoveryPeerLimits) {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::list_pat};
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                let Some(recoveries) = <PathRecoveryAddresses as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &self.at, self.context, |rows| {
                        rows.iter().map(|(_, list_pat![_, at])| at.clone()).collect::<Vec<_>>()
                    },
                ) else {
                    return;
                };
                for at in recoveries {
                    // Each address names a recovery present in this path batch.
                    <FireRemoveRejectedEarlyData as ScopedOperation<$q, Recovery>>::lend(
                        self.root.reborrow(),
                        &at,
                        self.context,
                        |mut firing| firing.fire(peer),
                    )
                    .flatten()
                    .expect("the live node must lend FireRemoveRejectedEarlyData");
                }
            }
        }
    };
}
