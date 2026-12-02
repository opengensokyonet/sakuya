//! Run the ending stream set and its ordered notifications in one driver batch.

/// Bind the established stream set and run its SendIntentsChanged shares after the local loan.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_stream_set_end {
    ($q:ty, $choices:ty, $parts:ty, $plan:ident, $fire:ty) => {
        struct $plan;

        impl
            ::nitori_driver::call::BindComponent<
                $q,
                $crate::kind::Established<$choices, $parts>,
                $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>,
                $crate::v1::streams::native_set::DriverStreamSetOf<$choices, $parts>,
            > for $plan
        {
            fn bind<R>(
                mut root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    $crate::kind::Connection<$choices, $parts>,
                    $crate::kind::Established<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(
                    ::nitori_driver::component::ComponentView<
                        'a,
                        $crate::v1::streams::native_set::DriverStreamSetOf<$choices, $parts>,
                        $crate::v1::streams::native_set::EndStreamSetNeeds<
                            $crate::v1::CloseCauseOf<$choices, $parts>,
                            $crate::v1::send_planning::PublisherOf<$choices, $parts>,
                        >,
                        ::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> ::core::option::Option<R> {
                use ::nitori_driver::{
                    component::ComponentView,
                    driver::{OperationView, ScopedOperation},
                };
                type Established = $crate::kind::Established<$choices, $parts>;
                let mut changed = false;
                let result = {
                    let view =
                        <$q as OperationView<Established>>::view(root.reborrow(), at, context)?;
                    f(ComponentView {
                        state: view.stream_set,
                        needs: $crate::v1::streams::native_set::EndStreamSetFields {
                            record: &*view.parent.close_reason,
                            publisher: view.parent.send_strategy_publisher,
                            changed: &mut changed,
                        },
                    })
                };
                if changed {
                    // The ending established node remains attached until this callback returns.
                    <$fire as ScopedOperation<$q, Established>>::lend(
                        root,
                        at,
                        context,
                        |mut firing| firing.fire(()),
                    )
                    .flatten()
                    .expect("the ending stream set must lend its send-intent reaction");
                }
                Some(result)
            }
        }
    };
}

/// Declare the planner loan and the complete SendIntentsChanged runner on Established.
///
/// List the reaction providers in composition order. The v1 provider is
/// `[__v1_stream_set_end_reactions](Choices, Parts, PlannerPlan)`.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_stream_set_end_reactions {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $planners:ident, $fire:ident, $firing:ident,
            shares { $($shares:tt)* })
    ) => {
        impl ::nitori_driver::call::BindLoan<
            $q, $crate::kind::Established<$choices, $parts>,
            <$crate::v1::streams::native_set::WakeLinkPlanners<$choices, $parts> as
                ::nitori_driver::react::Reaction<$crate::v1::component_events::SendIntentsChanged>
            >::Needs,
        > for $planners {
            fn bind<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    $crate::kind::Connection<$choices, $parts>,
                    $crate::kind::Established<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(::std::vec::Vec<&'a mut
                    $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>
                >) -> R,
            ) -> ::core::option::Option<R> {
                <Self as ::nitori_driver::driver::ScopedOperation<
                    $q, $crate::kind::Established<$choices, $parts>,
                >>::lend(root, at, context, f)
            }
        }

        $($callback)+! {
            $($state)* => [
                scoped [$planners] [::std::vec::Vec<&'a mut
                    $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>
                >] on [$crate::kind::Established<$choices, $parts>] {
                    |root, _at, _context| {
                        use ::nitori_driver::driver::child_storage;
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        type Over = $crate::kind::LinkPath<$choices, $parts>;
                        Some(child_storage::<Root, Path, _, _>(root.into_parts()).iter_mut()
                            .flat_map(|(_, path)| child_storage::<Path, Over, _, _>(path).iter_mut()
                                .map(|(_, link)| &mut link.data.planner))
                            .collect())
                    }
                }
                reaction [$fire] [$firing] point [$crate::v1::component_events::SendIntentsChanged]
                    on [$crate::kind::Established<$choices, $parts>] from_scoped shares {
                        $($shares)*
                    }
            ]
        }
    };
    (reactions [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty, $planners:ty)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::v1::streams::native_set::WakeLinkPlanners<$choices, $parts>] with [$planners]
            ]
        }
    };
}
