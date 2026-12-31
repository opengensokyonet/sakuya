//! The handle state follows the connection driver's close record, and
//! what version 1 keeps of it outside the connection's tree.

use core::marker::PhantomData;
use std::sync::Arc;

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    driver::{Driver, Lend},
    id::Numbered,
    need::{Mut, Pos, Ref, View},
    react::Reaction,
    structure::KeyAddress,
};
use nitori_hetero::list::List0;
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};

use crate::{
    connection_driver::{PartKeeps, RetainPart, Retained},
    error::ConnectionErrorsOf,
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, Part,
        application_handles::established_layer::unknown_end,
        close::{CloseReasonRecord, RetainedCloseReason},
        component_events::CloseReasonWritten,
    },
};

use super::{
    ConnectionHandleRemains, ConnectionHandleRemainsOf, ConnectionHandleState,
    ConnectionHandleStateOf, HandshakeFactsOf, LayerId, LayerSelectionOf,
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionHandleState;
}

/// What version 1 keeps outside the connection's tree (`RetainedHandleState`):
/// the cell of its handle's records ([`ConnectionHandleRemains`]), which the
/// handle's state writes from the start and which end with the tree. The
/// components of a layer dropped with the tree after a panic read their end
/// there too. A clone is the same.
pub struct RetainedHandleState<C, F, A> {
    records: Retained<ConnectionHandleRemains<C, F, A>>,
}

/// What version 1 of the choices `T` and the list of parts `L` keeps
/// outside the tree.
pub type RetainedHandleStateOf<T, L> =
    RetainedHandleState<CloseCauseOf<T, L>, HandshakeFactsOf<T>, LayerSelectionOf<T>>;

/// The records of a selected component's own activation. The tree can
/// remain in another thread's discard batch after these records are final.
#[doc(hidden)]
pub struct RetainedLayer<C, F, A> {
    handle: RetainedHandleState<C, F, A>,
    id: Option<LayerId>,
}

/// The retained layer records for choices `T` and protocol parts `P`.
pub type RetainedLayerOf<T, P> =
    RetainedLayer<CloseCauseOf<T, P>, HandshakeFactsOf<T>, LayerSelectionOf<T>>;

impl<C, F, A> RetainedLayer<C, F, A> {
    /// A close request alone does not end a live component.
    pub fn end(&self) -> Option<LayerEnd<C>> {
        self.handle.read(|kept| {
            if !kept.ended {
                return None;
            }
            // A layer that ended before its selection has no handle record.
            self.id
                .and_then(|id| kept.layer_end(id))
                .or_else(|| kept.closed().map(LayerEnd::ConnectionClosed))
        })
    }
}

impl<C, F, A> RetainedHandleState<C, F, A> {
    #[doc(hidden)]
    pub fn retain_layer(&self, id: Option<LayerId>) -> RetainedLayer<C, F, A> {
        RetainedLayer {
            handle: self.clone(),
            id,
        }
    }

    pub(super) fn new() -> Self {
        let records = Retained::new();
        records.keep(ConnectionHandleRemains::default());
        Self { records }
    }

    fn lend<R>(&self, op: impl FnOnce(&mut ConnectionHandleRemains<C, F, A>) -> R) -> R {
        self.records.lend(|kept| {
            // invariant: `new` filled the cell, and nothing empties it
            op(kept.expect("the connection handle's records are always kept"))
        })
    }

    pub(super) fn read<R>(&self, read: impl FnOnce(&ConnectionHandleRemains<C, F, A>) -> R) -> R {
        self.lend(|kept| read(kept))
    }

    /// Change what is kept, unless the connection ended.
    pub(super) fn change(&self, change: impl FnOnce(&mut ConnectionHandleRemains<C, F, A>)) {
        self.lend(|kept| {
            if !kept.ended {
                change(kept);
            }
        });
    }

    pub(super) fn end(&self, cause: AbortCause) {
        self.lend(|kept| kept.end(cause));
    }

    pub(crate) fn writers(&self) -> crate::shared::writer_wakes::Queue {
        self.read(|kept| kept.writers.clone())
    }

    pub(crate) fn close_record_slot(&self) -> Arc<RetainedCloseReason<C>> {
        self.read(|kept| Arc::clone(&kept.first_close))
    }

    /// The layer's recorded end, or the connection's first reason if the
    /// layer had not ended when the driver panicked.
    #[doc(hidden)]
    pub fn layer_end_after_panic(&self, id: Option<LayerId>) -> LayerEnd<C> {
        self.read(|kept| {
            id.and_then(|id| kept.layer_end(id)).unwrap_or_else(|| {
                LayerEnd::ConnectionClosed(
                    kept.first_reason()
                        .unwrap_or(CloseReason::Aborted(AbortCause::Panicked)),
                )
            })
        })
    }

    /// Read the first close reason once the root's end hooks have finished,
    /// or the driver gave its tree up.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn closed(&self) -> Option<CloseReason<C>> {
        self.read(|kept| kept.closed().filter(|_| kept.ended))
    }
}

impl<C, F, A> Clone for RetainedHandleState<C, F, A> {
    fn clone(&self) -> Self {
        Self {
            records: self.records.clone(),
        }
    }
}

impl<C, F, A> ConnectionHandleRemains<C, F, A> {
    /// The reason the connection closed for, read once the tree ended in
    /// what version 1 kept outside it, `kept`: should it be missing,
    /// `Aborted(Panicked)`.
    pub(crate) fn reason_once_ended(kept: Option<&Self>) -> CloseReason<C> {
        if let Some(reason) = kept.and_then(Self::closed) {
            return reason;
        }
        // invariant: before any entry finds the tree ended, its root's end
        // hook ended the records, or the driver did as it gave the tree up,
        // and then they have their reason
        debug_assert!(false, "the connection ended without its reason kept");
        CloseReason::Aborted(AbortCause::Panicked)
    }

    /// How the layer `id` ended, read once the tree ended in what version
    /// 1 kept outside it, `kept`: should it be missing, as the connection
    /// closed for `Aborted(Panicked)`.
    pub(crate) fn layer_end_once_ended(kept: Option<&Self>, id: LayerId) -> LayerEnd<C> {
        match kept {
            Some(kept) => kept.layer_end(id).unwrap_or_else(unknown_end),
            None => {
                // invariant: as for `reason_once_ended`
                debug_assert!(false, "the connection ended without its records kept");
                LayerEnd::ConnectionClosed(CloseReason::Aborted(AbortCause::Panicked))
            }
        }
    }
}

/// Version 1 keeps its connection handle's records outside the tree, as
/// the connection's base part.
impl<T, P> PartKeeps<T, P> for Part
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
{
    type Remains = ConnectionHandleRemainsOf<T, P>;
}

/// The cell is taken from the connection handle's state
/// ([`retain_handle_records`]).
impl<T, P, Q> RetainPart<T, P, Q> for Part
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    Q: Composition<Root = kind::Connection<T, P>>
        + Lend<kind::Connection<T, P>, RetainHandleNeeds<T, P>>,
{
    fn retain(driver: &mut Driver<Q>) -> Retained<ConnectionHandleRemainsOf<T, P>> {
        retain_handle_records(driver)
    }
}

/// What the connection's base part borrows of the connection node as the
/// connection's driver is made ([`retain_handle_records`]): the
/// connection handle's state and the close record.
#[doc(hidden)]
pub type RetainHandleNeeds<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<ConnectionHandleStateOf<T, P>>,
    Mut<CloseReasonRecord<CloseCauseOf<T, P>>>,
];

/// The cell of the connection handle's records, taken from the fresh
/// `driver` by the connection's base part, which keeps them
/// ([`RetainPart`]): the state writes it from the start, and the close
/// record shares its first reason with it as the reason is written.
#[doc(hidden)]
pub fn retain_handle_records<T, P, Q>(
    driver: &mut Driver<Q>,
) -> Retained<ConnectionHandleRemainsOf<T, P>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    Q: Composition<Root = kind::Connection<T, P>>
        + Lend<kind::Connection<T, P>, RetainHandleNeeds<T, P>>,
{
    let lent = driver.lend_authorized::<_, RetainHandleNeeds<T, P>, _>(
        &KeyAddress::here(),
        nitori_hetero::list![crate::SAKUYA_AUTH, crate::SAKUYA_AUTH],
        |::nitori_driver::nitori_hetero::list_pat![state, record]| {
            let kept = state.retain_after_end();
            record.retain_reason(kept.close_record_slot());
            kept.records
        },
    );
    match lent {
        Ok(Some(records)) => records,
        // A panic in `Driver::new` unwinds out of it, and no reaction
        // to the root's start ends a connection: a fresh driver has
        // its root.
        Ok(None) | Err(_) => unreachable!("a fresh connection driver has its root"),
    }
}

impl<C, F, X, A> ConnectionHandleState<C, F, X, A> {
    /// Keep the handle records available after the driver has ended.
    #[doc(hidden)]
    pub fn retain_after_end(&mut self) -> RetainedHandleState<C, F, A> {
        self.kept.clone()
    }
}

/// Dropped with the tree without its end hook having run, which happens
/// only after a panic through an entry of the driver: the records end with
/// the first close reason, or `Aborted(Panicked)` if none was recorded, and
/// every wait wakes.
impl<C, F, X, A> Drop for ConnectionHandleState<C, F, X, A> {
    fn drop(&mut self) {
        self.end(AbortCause::Panicked);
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
        // A connection ends where its reason is written, or once the record
        // that has one asks for it, unless its driver is dropped.
        debug_assert!(
            record.is_written() || matches!(cause, EndCause::Dropped),
            "the connection ended without a reason"
        );
        if let Some(reason) = record.reason() {
            note_close_reason::<T, P>(state, reason);
        }
        state.end(AbortCause::DriverDropped);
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
            note_close_reason::<T, P>(state, reason);
        }
    }
}

/// What the handle's state takes of the first close reason: kept outside
/// the tree, and the waits for the close woken. The connection handle's
/// close does it as it writes the reason, and the reaction to
/// [`CloseReasonWritten`] again, which changes nothing.
pub(crate) fn note_close_reason<T: Choices, P: ConnectionErrorsOf + 'static>(
    state: &mut ConnectionHandleStateOf<T, P>,
    reason: &CloseReason<CloseCauseOf<T, P>>,
) {
    // A raw nitori driver can retain the handle's state without
    // binding the close record to it (`retain_handle_records`).
    state.kept.close_record_slot().keep(reason);
    state.connection_closed(reason.clone());
}
