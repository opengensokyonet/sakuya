//! Run the ending stream set and its ordered notifications in one driver batch.

/// Lends the ending stream set, then publishes any change after the local loan.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_stream_set_end {
    ($q:ty, $choices:ty, $parts:ty, $plan:ident, $fire:ty $(,)?) => {
        struct $plan;
        struct WakeEstablishedPlanners;

        $crate::__v1_bind_stream_inputs! { $q, $choices, $parts;
            EndStreamSetInputs on Layer: [List![
                Mut<DriverStreamSetOf<Choices, Protocol>>,
                Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
                Mut<SendStrategyPublisher<PublisherOf<Choices, Protocol>>>,
            ]];
            EndPlannerInputs on Layer: [Under<
                HandshakeConfirmation, Mut<DriverLinkPathPlannerOf<Choices, Protocol>>
            >];
        }

        const _: () = {
            use ::nitori_driver::{
                call::{BindComponent, BindLoan, ContextOf, RootMut},
                component::ComponentView,
                driver::{PlanDepth, ScopedOperation},
                need::{EmptyPos, Mut, Ref},
                nitori_hetero::{List, list_pat},
                structure::KeyAddress,
            };
            use $crate::v1::{
                CloseCauseOf,
                close::CloseReasonRecord,
                operations::PlannerFields,
                send_planning::{DriverLinkPathPlannerOf, PublisherOf, SendStrategyPublisher},
                streams::native_set::{DriverStreamSetOf, EndStreamSetFields, EndStreamSetNeeds},
            };
            type Q = $q;
            type Root = $crate::kind::Connection<$choices, $parts>;
            type Layer = $crate::kind::Established<$choices, $parts>;
            type Owner = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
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

            impl BindComponent<Q, Layer, Owner, Set> for $plan {
                fn bind<R>(
                    mut root: RootMut<'_, Q>,
                    at: &KeyAddress<Root, Layer>,
                    context: &mut ContextOf<Q>,
                    f: impl for<'a> FnOnce(
                        ComponentView<
                            'a,
                            Set,
                            EndStreamSetNeeds<CloseCauseOf<$choices, $parts>, PublisherOf<$choices, $parts>>,
                            EmptyPos,
                        >,
                    ) -> R,
                ) -> Option<R> {
                    let mut changed = false;
                    let result = <EndStreamSetInputs as BindLoan<
                        Q,
                        Layer,
                        List![Mut<Set>, Ref<Record>, Mut<Publisher>,],
                    >>::bind(
                        root.reborrow(),
                        at,
                        context,
                        |list_pat![state, record, publisher]| {
                            f(ComponentView {
                                state,
                                needs: EndStreamSetFields {
                                    record, publisher, changed: &mut changed,
                                },
                            })
                        },
                    )?;
                    if changed {
                        // The ending layer is still attached while its notifications run.
                        <$fire as ScopedOperation<Q, Layer>>::lend(
                            root, at, context, |mut firing| firing.fire(()),
                        )
                        .flatten()
                        .expect("the ending stream set can lend its send-intent reaction");
                    }
                    Some(result)
                }
            }
        };
    };
}
