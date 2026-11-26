//! Keep layer identities in the connection handle when the driver rebuilds a layer.

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    need::{Mut, Pos, Ref, View},
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};

use crate::{
    error::ConnectionErrorsOf,
    kind,
    layer::EstablishedEnd,
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{Choices, CloseCauseOf, DriverConnectionArgs, Part, close::CloseReasonRecord},
};

use super::ConnectionHandleStateOf;

/// The established layer updates its identity and end in the root's handle state.
#[derive(nitori_driver::id::Numbered)]
pub struct EstablishedLifecycle;

type Handle<T, P> = Mut<ConnectionHandleStateOf<T, P>>;

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Established<T, P>> for EstablishedLifecycle
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = HList![Handle<T, P>];

    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        hlist_pat![handle]: View<'_, Self::BuildNeeds, I>,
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
    type Needs = HList![Handle<T, P>, Ref<CloseReasonRecord<CloseCauseOf<T, P>>>];

    fn end<I: Pos>(
        hlist_pat![_, handle, record]: ComponentView<'_, Self, Self::Needs, I>,
        cause: EndCause<'_, EstablishedEnd>,
    ) {
        if let Some(end) = layer_end(record, cause) {
            handle.layer_ended(end);
        }
    }
}

fn layer_end<C>(
    record: &CloseReasonRecord<C>,
    cause: EndCause<'_, EstablishedEnd>,
) -> Option<LayerEnd<C>> {
    if let EndCause::Reason(EstablishedEnd::ZeroRttRejected) = cause {
        return Some(LayerEnd::ZeroRttRejected);
    }
    record
        .reason()
        .cloned()
        .or_else(|| {
            matches!(cause, EndCause::Dropped)
                .then_some(CloseReason::Aborted(AbortCause::DriverDropped))
        })
        .map(LayerEnd::ConnectionClosed)
}
