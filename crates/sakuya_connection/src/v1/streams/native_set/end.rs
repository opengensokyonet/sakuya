//! Run the ending stream set and its ordered notifications in one driver batch.

/// Lends the ending stream set, then publishes any change after the local loan.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_stream_set_end {
    ($q:ty, $choices:ty, $parts:ty, $plan:ident, $fire:ty $(,)?) => {
        struct WakeEstablishedPlanners;

        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            EndStreamSetInputs on Established: [List![
                Mut<DriverStreamSetOf<Choices, Protocol>>,
                Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
                Mut<SendStrategyPublisher<PublisherOf<Choices, Protocol>>>,
            ]];
        }
        $crate::__v1_bind_stream_inputs! { $q, $choices, $parts;
            EndPlannerInputs on Layer: [Under<
                HandshakeConfirmation, Mut<DriverLinkPathPlannerOf<Choices, Protocol>>
            >];
        }

        $crate::__v1_bind_loan_scope!(
            $q, $crate::kind::Connection<$choices, $parts>, $crate::kind::Established<$choices, $parts>;
            pub $plan, StreamSetEndLoan;
            depth [1 + <$fire as ::nitori_driver::driver::PlanDepth<
                $q, $crate::kind::Established<$choices, $parts>,
            >>::DEPTH]
        );

        const _: () = {
            use ::nitori_driver::{
                call::{BindLoan, ContextOf, RootMut},
                driver::{PlanDepth, ScopedOperation},
                need::{Pos, View},
                nitori_hetero::list_pat,
                structure::KeyAddress,
            };
            use $crate::v1::{
                CloseCauseOf,
                close::CloseReasonRecord,
                operations::PlannerFields,
                send_planning::{DriverLinkPathPlannerOf, PublisherOf, SendStrategyPublisher},
                streams::native_set::{DriverStreamSetOf, EndStreamSetPlans},
            };
            type Q = $q;
            type Root = $crate::kind::Connection<$choices, $parts>;
            type Layer = $crate::kind::Established<$choices, $parts>;
            type Set = DriverStreamSetOf<$choices, $parts>;
            type Record = CloseReasonRecord<CloseCauseOf<$choices, $parts>>;
            type Publisher = SendStrategyPublisher<PublisherOf<$choices, $parts>>;

            impl PlanDepth<Q, Layer> for WakeEstablishedPlanners {
                const DEPTH: usize = 0;
            }

            impl BindLoan<Q, Layer, PlannerFields<$choices, $parts>> for WakeEstablishedPlanners {
                fn bind<R>(
                    root: RootMut<'_, Q>,
                    at: &KeyAddress<Root, Layer>,
                    context: &mut ContextOf<Q>,
                    f: impl for<'a> FnOnce(Vec<&'a mut DriverLinkPathPlannerOf<$choices, $parts>>) -> R,
                ) -> Option<R> {
                    EndPlannerInputs::bind(root, at, context, |mut planners| {
                        f(planners.iter_mut().map(|(_, planner)| &mut **planner).collect())
                    })
                }
            }

            impl EndStreamSetPlans<$choices, $parts, Set> for Q {
                type Needs = ::nitori_driver::driver::ScopedNeed<Q, Layer, $plan>;

                fn with_fields<I: Pos, R>(
                    loan: &mut View<'_, Self::Needs, I>,
                    run: impl FnOnce(&mut Set, &Record, &mut Publisher) -> R,
                ) -> R {
                    <EndStreamSetInputs as ScopedOperation<Q, Layer>>::lend(
                        loan.root.reborrow(), &loan.at, loan.context,
                        |list_pat![state, record, publisher]| run(state, record, publisher),
                    ).expect("the stream set ends before its established layer is removed")
                }

                fn notify<I: Pos>(loan: &mut View<'_, Self::Needs, I>) {
                    <$fire as ScopedOperation<Q, Layer>>::lend(
                        loan.root.reborrow(), &loan.at, loan.context, |mut firing| firing.fire(()),
                    )
                    .flatten()
                    .expect("the ending stream set can lend its send-intent reaction");
                }
            }
        };
    };
}
