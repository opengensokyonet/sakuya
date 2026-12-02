//! Keep layer identities in the connection handle when the driver rebuilds a layer.

use crate::{
    error::ConnectionErrorsOf,
    kind,
    layer::EstablishedEnd,
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{Choices, CloseCauseOf, DriverConnectionArgs, Part, close::CloseReasonRecord},
};

use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    need::{Mut, Pos, Ref, View},
};

use super::ConnectionHandleStateOf;

/// The established layer updates its identity and end in the root's handle state.
#[derive(nitori_driver::id::Numbered)]
pub struct EstablishedLifecycle;

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Established<T, P>> for EstablishedLifecycle
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![Mut<ConnectionHandleStateOf<T, P>>];

    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![handle]: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        handle.layer_built();
        Self
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Established<T, P>> for EstablishedLifecycle
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<ConnectionHandleStateOf<T, P>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    ];

    fn end<I: Pos>(
        ComponentView {
            needs: ::nitori_driver::nitori_hetero::list_pat![handle, record],
            ..
        }: ComponentView<'_, Self, Self::Needs, I>,
        cause: EndCause<'_, EstablishedEnd>,
    ) {
        if let Some(end) = record.established_end(cause) {
            handle.layer_ended(end);
        }
    }
}

/// Lends connection and established components that maintain the application handle.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_handle_lifecycle {
    ($q:ty, $choices:ty, $parts:ty) => {
        struct HandleStateOperation;
        struct EstablishedLifecycleOperation;
        $crate::__v1_bind_stream_inputs! { $q, $choices, $parts;
            EndHandleState on Root: [List![
                Mut<ConnectionHandleStateOf<Choices, Protocol>>,
                Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
            ]];
            EndEstablishedLifecycle on Layer: [List![
                Mut<EstablishedLifecycle>,
                Mut<ConnectionHandleStateOf<Choices, Protocol>>,
                Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
            ]];
        }
        const _: () = {
            use ::nitori_driver::{
                call::{BindComponent, BindLoan, ContextOf, RootMut},
                component::ComponentView,
                need::{EmptyPos, Mut, Ref},
                nitori_hetero::{List, list, list_pat},
                structure::KeyAddress,
            };
            use $crate::v1::{
                CloseCauseOf,
                application_handles::connection::ConnectionHandleStateOf,
                close::CloseReasonRecord,
                operations::EstablishedLifecycle,
            };
            type Q = $q;
            type Root = $crate::kind::Connection<$choices, $parts>;
            type Layer = $crate::kind::Established<$choices, $parts>;
            type Owner = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
            type Handle = ConnectionHandleStateOf<$choices, $parts>;
            type Record = CloseReasonRecord<CloseCauseOf<$choices, $parts>>;

            impl BindComponent<Q, Root, Owner, Handle> for HandleStateOperation {
                fn bind<R>(
                    root: RootMut<'_, Q>,
                    at: &KeyAddress<Root, Root>,
                    context: &mut ContextOf<Q>,
                    f: impl for<'a> FnOnce(ComponentView<'a, Handle, List![Ref<Record>], EmptyPos>) -> R,
                ) -> Option<R> {
                    <EndHandleState as BindLoan<Q, Root, List![Mut<Handle>, Ref<Record>]>>::bind(
                        root, at, context, |list_pat![state, record]| {
                            f(ComponentView { state, needs: list![record] })
                        },
                    )
                }
            }

            impl BindComponent<Q, Layer, Owner, EstablishedLifecycle> for EstablishedLifecycleOperation {
                fn bind<R>(
                    root: RootMut<'_, Q>,
                    at: &KeyAddress<Root, Layer>,
                    context: &mut ContextOf<Q>,
                    f: impl for<'a> FnOnce(ComponentView<
                        'a, EstablishedLifecycle, List![Mut<Handle>, Ref<Record>], EmptyPos,
                    >) -> R,
                ) -> Option<R> {
                    <EndEstablishedLifecycle as BindLoan<Q, Layer, List![
                        Mut<EstablishedLifecycle>, Mut<Handle>, Ref<Record>,
                    ]>>::bind(root, at, context, |list_pat![state, handle, record]| {
                        f(ComponentView { state, needs: list![handle, record] })
                    })
                }
            }
        };
    };
}
