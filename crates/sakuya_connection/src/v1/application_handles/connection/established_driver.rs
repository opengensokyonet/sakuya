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
    component::{ArgsOf, Build, Component, EndCause, PartList},
    need::{Mut, Pos, Ref, View},
};

use super::ConnectionHandleStateOf;

/// The established layer updates its identity and end in the root's handle state.
#[derive(nitori_driver::id::Numbered)]
pub struct EstablishedLifecycle;

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Established<T, P>>
    for EstablishedLifecycle
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Established<T, P>>
    for EstablishedLifecycle
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<ConnectionHandleStateOf<T, P>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    ];

    fn end<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![handle, record]: View<'_, Self::Needs, I>,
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
        $crate::__v1_bind_stream_inputs! { $q, $choices, $parts;
            HandleStateOperation on Root: [List![
                Mut<ConnectionHandleStateOf<Choices, Protocol>>,
                Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
            ]];
            EstablishedLifecycleOperation on Layer: [List![
                Mut<ConnectionHandleStateOf<Choices, Protocol>>,
                Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
            ]];
        }
    };
}
