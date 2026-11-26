//! The driver call for the end of a logical link.

use std::sync::Arc;

use frunk_core::{HList, hlist_pat};
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, LoanHost, LoanNeeds},
    need::{At, Cap, Members, Mut, OwnKey, Plus, Pos, Ref, Requests, Under, View},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_link::Link;
use sakuya_stream_v1::connection::CloseReason;

use crate::{
    clock::{InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, ConnectionRequest, LogicalPathRequest},
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        close::{CloseReasonRecord, LocalCloseCause},
        component_events::CloseReasonWritten,
        confirmation::HandshakeConfirmation,
        link::LinkClone,
        spaces::driver::PacketNumbers,
    },
};

type Root<T, P> = kind::Connection<T, P>;
type Path<T, P> = kind::LogicalPath<T, P>;
type Links<T, P> = Under<
    HandshakeConfirmation,
    At<
        LinkPathRole<InstantOf<T>>,
        HList![
            At<PacketNumbers, OwnKey<PathKey<P>>>,
            OwnKey<LinkIdOf<T>>
        ],
    >,
>;
type Record<T, P> = Mut<CloseReasonRecord<CloseCauseOf<T, P>>>;
type RootRequests<T, P> = Requests<NodeRequest<Root<T, P>, Root<T, P>>>;
type PathRequests<T, P> = Requests<NodeRequest<Root<T, P>, Path<T, P>>>;
type EndNeeds<T, P> = Plus<
    HList![
        OwnKey<LinkIdOf<T>>,
        Links<T, P>,
        Record<T, P>,
        Cap<CloseReasonWritten>,
        RootRequests<T, P>,
        PathRequests<T, P>,
    ],
>;

impl<Q, T, P> CallKind<Q, kind::LinkEntry<T, P>> for WatchLinkEnd<T, P>
where
    Q: Composition<Priority = ConnectionPriority>,
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = HList![Ref<LinkClone<T::Link>>, EndNeeds<T, P>];
    type Op = Self;

    fn start(_: &mut Option<T::Link>) -> Self {
        Self::new()
    }
}

#[call]
pub async fn watch_link_end<T, P, W>(host: &mut impl LentAccess<Family = W>)
where
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
    W: CallFamily<
            K = kind::LinkEntry<T, P>,
            C = WatchLinkEnd<T, P>,
            Q: Composition<Priority = ConnectionPriority>,
        >,
{
    let ended = host.with(|mut view| {
        let hlist_pat![link, _] = view.needs();
        link.0.ended()
    });
    let reason = ended.await;
    while let Some(settle) = host.with(|mut view| {
        let hlist_pat![_, needs] = view.needs();
        end_next::<T, P, _>(needs, &reason).then(|| view.settle(ConnectionPriority::Normal))
    }) {
        settle.await;
    }
    // The entry itself ends with its last link path.
    core::future::pending::<()>().await;
}

fn end_next<T, P, I>(
    needs: &mut View<'_, EndNeeds<T, P>, I>,
    reason: &<T::Link as Link>::RecvError,
) -> bool
where
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
    I: Pos,
{
    let over = needs.take::<OwnKey<LinkIdOf<T>>, _>();
    let mut first = None;
    let mut other_live = false;
    for (_, hlist_pat![path, link]) in needs.take::<Links<T, P>, _>().iter_mut() {
        if *link == over {
            first.get_or_insert_with(|| path.clone());
        } else {
            other_live = true;
        }
    }
    let Some(path) = first else {
        return false;
    };
    if !other_live
        && needs
            .take::<Record<T, P>, _>()
            .record(CloseReason::Local(Arc::new(LocalCloseCause::LinkEnded(
                reason.clone(),
            ))))
            .is_some()
    {
        needs.take::<Cap<CloseReasonWritten>, _>().fire(());
        needs.take::<RootRequests<T, P>, _>().push(NodeRequest::new(
            KeyAddress::here(),
            ConnectionRequest::EndConnection,
        ));
    } else {
        let address = KeyAddress::<Root<T, P>, Root<T, P>>::child::<Path<T, P>, _>(path);
        needs.take::<PathRequests<T, P>, _>().push(NodeRequest::new(
            address,
            LogicalPathRequest::EndLinkPath(over),
        ));
    }
    true
}
