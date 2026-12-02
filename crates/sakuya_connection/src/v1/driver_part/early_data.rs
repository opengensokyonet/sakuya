//! Ordered loans for rejecting 0-RTT.

/// Declare rejection at the connection, path and recovery levels.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_early_data_reactions {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $crate::__v1_rejected_early_packet_records! {
            operations [$crate::__v1_early_data_reactions]
            (@with_records [$($callback)+] ($($state)*) ($q, $choices, $parts))
            ($q, $choices, $parts, TakeEarlyPacketRecords)
        }
    };
    (
        @with_records [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)
        => [$($records:tt)*]
    ) => {
        $($callback)+! {
            $($state)* => [
                $($records)*
                scoped [RejectEarlyPacketsPlan] [RejectEarlyPacketsLoan<'a>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                        phases { take => [TakeEarlyPacketRecords], lost => [FireEarlyContentsLost], }
                    }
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
                        [$crate::v1::recovery::projection::RemoveRecoverySpace<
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
                    driver::{ScopedOperation, child_storage_ref},
                    structure::KeyAddress,
                };
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let paths = child_storage_ref::<Root, Path, _, _>(&self.root)
                    .iter()
                    .map(|(key, _)| KeyAddress::<Root, Root>::child::<Path, _>(key.clone()))
                    .collect::<Vec<_>>();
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
                // The root stays live. Its recorded early data can already be rejected.
                self.take(|records| records)
                    .expect("the root must lend its early-data state")
            }

            fn contents_lost(
                &mut self,
                payload: $crate::v1::recovery::LostPacketContents<
                    '_,
                    $crate::clock::InstantOf<$choices>,
                    $crate::feedback::FeedbackSummaryOf<$choices, $parts>,
                >,
            ) {
                // The rejected record belongs to this live logical path.
                self.lost(|mut firing| firing.fire(payload))
                    .flatten()
                    .expect("the logical path must lend its early loss reaction");
            }

            fn peer_limits(&mut self) -> $crate::v1::recovery::RecoveryPeerLimits {
                self.root.data().recovery_peer_limits
            }

            fn remove_recoveries(&mut self, peer: $crate::v1::recovery::RecoveryPeerLimits) {
                use ::nitori_driver::{
                    driver::{ScopedOperation, child_key_step, child_storage_ref},
                    structure::KeyAddress,
                };
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                let key = child_key_step::<Root, Path, _>(self.at.route())
                    .expect("the rejected packet belongs to a logical path")
                    .key;
                let paths = child_storage_ref::<Root, Path, _, _>(&self.root);
                let Some(path) = paths.find(key).and_then(|slot| paths.get(slot)) else {
                    return;
                };
                let recoveries = child_storage_ref::<Path, Link, _, _>(path)
                    .iter()
                    .filter_map(|(link, node)| {
                        child_storage_ref::<Link, Recovery, _, _>(node).as_ref()?;
                        Some(KeyAddress::<Root, Root>::below::<Path, _, _>(
                            key.clone(),
                            KeyAddress::<Path, Path>::below::<Link, _, _>(
                                link.clone(),
                                KeyAddress::<Link, Link>::child::<Recovery, _>(()),
                            ),
                        ))
                    })
                    .collect::<Vec<_>>();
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
