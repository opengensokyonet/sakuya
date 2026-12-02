//! Loan of the paths and recovery timers affected by one LinkEntry.

/// Declares amplification reactions in the order of the v1 shares.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_credit_reactions {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty, $probe:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [RefreshCreditTimers] [RefreshCreditTimersLoan<'a>]
                    on [$crate::kind::LinkEntry<$choices, $parts>] {
                        |root, at, context| { Some(RefreshCreditTimersLoan { root, at: at.clone(), context }) }
                    }
                scoped [WakeMatchedCreditPlanners] [Vec<&'a mut
                    $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>
                >] on [$crate::kind::LinkEntry<$choices, $parts>] {
                    |root, at, _context| {
                        use ::nitori_driver::{driver::{child_key_step, child_storage}};
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Entry = $crate::kind::LinkEntry<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        type Link = $crate::kind::LinkPath<$choices, $parts>;
                        let key = child_key_step::<Root, Entry, _>(at.route())?.key;
                        Some(child_storage::<Root, Path, _, _>(root.into_parts()).iter_mut().filter_map(
                            |(_, path)| {
                                let links = child_storage::<Path, Link, _, _>(path);
                                let link = links.get_key_mut(key)?;
                                Some(&mut link.data.planner)
                            },
                        ).collect())
                    }
                }
                reaction [FireAmplificationCreditChanged] [AmplificationCreditFiring]
                    point [$crate::v1::component_events::AmplificationCreditChanged]
                    on [$crate::kind::LinkEntry<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::RefreshCreditPto<$choices, $parts, $q>]
                            with [RefreshCreditTimers]
                        [$crate::v1::operations::WakeLinkEntryPlanners<$choices, $parts>]
                            with [WakeMatchedCreditPlanners]
                    }
            ]
        }
    };
}

/// Binds the affected recovery set by the link key, before waking its planners.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_credit_reactions {
    ($q:ty, $choices:ty, $parts:ty, $probe:ty) => {
        /// The changed link entry and its matching recoveries.
        pub struct RefreshCreditTimersLoan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            at: ::nitori_driver::structure::KeyAddress<
                $crate::kind::Connection<$choices, $parts>,
                $crate::kind::LinkEntry<$choices, $parts>,
            >,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        impl $crate::v1::operations::CreditPtoPlans<$choices, $parts> for $q {
            type Needs = ::nitori_driver::driver::ScopedNeed<
                $q, $crate::kind::LinkEntry<$choices, $parts>, RefreshCreditTimers,
            >;

            fn peer_limits<I: ::nitori_driver::need::Pos>(
                loan: &mut ::nitori_driver::need::View<'_, Self::Needs, I>,
            ) -> $crate::v1::recovery::RecoveryPeerLimits {
                loan.root.data().recovery_peer_limits
            }

            fn refresh_matching<I: ::nitori_driver::need::Pos>(
                loan: &mut ::nitori_driver::need::View<'_, Self::Needs, I>,
                peer: $crate::v1::recovery::RecoveryPeerLimits,
            ) {
                use ::nitori_driver::driver::child_key_step;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Entry = $crate::kind::LinkEntry<$choices, $parts>;
                let key = child_key_step::<Root, Entry, _>(loan.at.route())
                    .expect("the credit changed at a link entry").key;
                $crate::__v1_refresh_credit_recoveries!(
                    $q, $choices, $parts, $probe, loan.root, loan.context, key, peer
                ).expect("matching live recoveries have probe timer loans");
            }
        }

        $crate::__v1_bind_reaction_plan!(
            $q, $crate::kind::LinkEntry<$choices, $parts>, WakeMatchedCreditPlanners,
            $crate::v1::operations::PlannerFields<$choices, $parts>
        );
    };
}
