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
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            ReadCreditPeer on Entry: [Ref<RecoveryPeerLimits>];
            CreditRecoveryAddresses on Entry: [List![
                OwnKey<LinkIdOf<Choices>>,
                Under<HandshakeConfirmation, List![
                    Ref<RecoveryRtt<RttOf<Choices, Protocol>>>, OwnAddress<KeyAddress<Root, Recovery>>,
                ]>,
            ]];
            CreditPlannerInputs on Entry: [List![
                OwnKey<LinkIdOf<Choices>>,
                Under<HandshakeConfirmation, List![
                    OwnKey<LinkIdOf<Choices>>, Mut<DriverLinkPathPlannerOf<Choices, Protocol>>,
                ]>,
            ]];
        }
        struct WakeMatchedCreditPlanners;
        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LinkEntry<$choices, $parts>>
            for WakeMatchedCreditPlanners
        {
            type View<'a> = Vec<&'a mut $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    $crate::kind::Connection<$choices, $parts>, $crate::kind::LinkEntry<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                run: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::list_pat};
                type Entry = $crate::kind::LinkEntry<$choices, $parts>;
                let result = <CreditPlannerInputs as ScopedOperation<$q, Entry>>::lend(
                    root, at, context, |list_pat![key, mut rows]| {
                        run(rows.iter_mut().filter_map(|(_, list_pat![link, planner])| {
                            (*link == key).then_some(&mut **planner)
                        }).collect())
                    },
                );
                Some(result.expect("the credit reaction runs synchronously in the loan that keeps its link entry live"))
            }
        }
        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LinkEntry<$choices, $parts>>
            for WakeMatchedCreditPlanners
        {
            const DEPTH: usize = 0;
        }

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
                use ::nitori_driver::driver::ScopedOperation;
                type Entry = $crate::kind::LinkEntry<$choices, $parts>;
                <ReadCreditPeer as ScopedOperation<$q, Entry>>::lend(
                    loan.root.reborrow(), &loan.at, loan.context, |peer| *peer,
                ).expect("the credit reaction runs synchronously in the loan that keeps its link entry live")
            }

            fn refresh_matching<I: ::nitori_driver::need::Pos>(
                loan: &mut ::nitori_driver::need::View<'_, Self::Needs, I>,
                peer: $crate::v1::recovery::RecoveryPeerLimits,
            ) {
                use ::nitori_driver::{
                    driver::{ScopedOperation, child_key_step}, nitori_hetero::list_pat,
                };
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Entry = $crate::kind::LinkEntry<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                type Recovery = $crate::kind::Recovery<$choices, $parts>;
                let recoveries: Vec<_> = <CreditRecoveryAddresses as ScopedOperation<$q, Entry>>::lend(
                    loan.root.reborrow(), &loan.at, loan.context, |list_pat![key, rows]| {
                        rows.iter().filter_map(|(_, list_pat![_, address])| {
                            let path = child_key_step::<Root, Path, _>(address.route())?;
                            let link = child_key_step::<Path, Link, _>(path.below)?;
                            (link.key == &key).then(|| address.clone())
                        }).collect()
                    },
                ).expect("the credit reaction runs synchronously in the loan that keeps its link entry live");
                for at in recoveries {
                    <$probe as ScopedOperation<$q, Recovery>>::lend(
                        loan.root.reborrow(), &at, loan.context, |mut firing| firing.fire(peer),
                    ).flatten().expect("matching live recoveries have probe timer loans");
                }
            }
        }

        $crate::__v1_bind_reaction_plan!(
            $q, $crate::kind::LinkEntry<$choices, $parts>, WakeMatchedCreditPlanners,
            $crate::v1::operations::PlannerFields<$choices, $parts>
        );
    };
}
