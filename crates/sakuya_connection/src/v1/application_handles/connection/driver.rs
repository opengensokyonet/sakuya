//! The handle state follows the connection driver's close record.

use core::marker::PhantomData;
use std::sync::{Arc, Mutex};

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Mut, Pos, Ref, View},
    react::Reaction,
};
use nitori_hetero::list::List0;
use sakuya_stream_v1::connection::{AbortCause, CloseReason};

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

use super::{
    ConnectionHandleRemains, ConnectionHandleState, ConnectionHandleStateOf, HandshakeFactsOf,
    LayerSelectionOf, wake_all,
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionHandleState;
}

/// The records transferred out of the driver after the root ends.
pub struct RetainedHandleState<C, F, A>(Arc<Mutex<Option<ConnectionHandleRemains<C, F, A>>>>);

/// The records of the choices `T` and the list of parts `L` kept after the
/// root ends.
pub type RetainedHandleStateOf<T, L> =
    RetainedHandleState<CloseCauseOf<T, L>, HandshakeFactsOf<T>, LayerSelectionOf<T>>;

impl<C, F, A> RetainedHandleState<C, F, A> {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(None)))
    }

    fn store(&self, remains: ConnectionHandleRemains<C, F, A>) {
        *self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(remains);
    }

    /// Run `read` on the records kept, once they were: `None` before the
    /// tree ended.
    pub(crate) fn read<R>(
        &self,
        read: impl FnOnce(&ConnectionHandleRemains<C, F, A>) -> R,
    ) -> Option<R> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(read)
    }

    /// Read the first close reason after the root's end hooks have finished.
    #[doc(hidden)]
    pub fn closed(&self) -> Option<CloseReason<C>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .and_then(ConnectionHandleRemains::closed)
    }
}

impl<C, F, A> Clone for RetainedHandleState<C, F, A> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<C, F, X, A> ConnectionHandleState<C, F, X, A> {
    /// Keep the handle records available after the driver has ended.
    #[doc(hidden)]
    pub fn retain_after_end(&mut self) -> RetainedHandleState<C, F, A> {
        self.kept_on_end
            .get_or_insert_with(RetainedHandleState::new)
            .clone()
    }
}

/// Dropped with the tree without its end hook having run, which happens
/// only after a panic through an entry of the driver: the records go out
/// of the tree with the reason `Aborted(Panicked)` unless the connection
/// handle already had one, and every wait wakes.
impl<C, F, X, A> Drop for ConnectionHandleState<C, F, X, A> {
    fn drop(&mut self) {
        if let Some(keeps) = self.kept_on_end.take() {
            if self.kept.closed.is_none() {
                self.kept.closed = Some(CloseReason::Aborted(AbortCause::Panicked));
            }
            self.exporter = None;
            keeps.store(self.take_remains());
        }
        wake_all(&mut self.wakers);
    }
}

impl<C, F, X, A> Numbered for ConnectionHandleState<C, F, X, A> {
    type Number = <number::ConnectionHandleState as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionHandleStateOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionHandleStateOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<ConnectionHandleStateOf<T, P>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    ];

    fn end<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![state, record]: View<'_, Self::Needs, I>,
        cause: EndCause<'_, ()>,
    ) {
        let reason = record.reason().cloned().or_else(|| {
            matches!(cause, EndCause::Dropped)
                .then_some(CloseReason::Aborted(AbortCause::DriverDropped))
        });
        if let Some(keeps) = state.kept_on_end.take() {
            if state.kept.closed.is_none() {
                state.kept.closed = reason;
            }
            state.exporter = None;
            keeps.store(state.take_remains());
            wake_all(&mut state.wakers);
        } else if let Some(reason) = reason {
            state.connection_closed(reason);
        }
    }
}

/// Updates the connection handle after the first close reason is recorded.
pub struct UpdateHandleCloseReason<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices, P: ConnectionErrorsOf + 'static> Reaction<CloseReasonWritten>
    for UpdateHandleCloseReason<T, P>
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<ConnectionHandleStateOf<T, P>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![state, record]: View<'_, Self::Needs, I>,
        _: (),
    ) {
        if let Some(reason) = record.reason() {
            state.connection_closed(reason.clone());
        }
    }
}
