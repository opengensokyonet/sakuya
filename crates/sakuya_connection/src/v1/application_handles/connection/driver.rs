//! The handle state follows the connection driver's close record.

use core::marker::PhantomData;

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Mut, Pos, Ref, View},
    react::Reaction,
};

use crate::{
    error::ConnectionErrorsOf,
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, Part, close::CloseReasonRecord,
        component_events::CloseReasonWritten,
    },
};

use super::{ConnectionHandleState, ConnectionHandleStateOf};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionHandleState;
}

impl<C, F, X, A> Numbered for ConnectionHandleState<C, F, X, A> {
    type Number = <number::ConnectionHandleState as Numbered>::Number;
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for ConnectionHandleStateOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        Self::new()
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for ConnectionHandleStateOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = HList![Ref<CloseReasonRecord<CloseCauseOf<T, P>>>];

    fn end<I: Pos>(
        hlist_pat![state, record]: ComponentView<'_, Self, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        if let Some(reason) = record.reason() {
            state.connection_closed(reason.clone());
        }
    }
}

pub struct UpdateHandleCloseReason<T, P>(PhantomData<fn() -> (T, P)>);

impl<T: Choices, P: ConnectionErrorsOf + 'static> Reaction<CloseReasonWritten>
    for UpdateHandleCloseReason<T, P>
{
    type Needs = HList![
        Mut<ConnectionHandleStateOf<T, P>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    ];

    fn run<I: Pos>(hlist_pat![state, record]: View<'_, Self::Needs, I>, _: ()) {
        if let Some(reason) = record.reason() {
            state.connection_closed(reason.clone());
        }
    }
}
