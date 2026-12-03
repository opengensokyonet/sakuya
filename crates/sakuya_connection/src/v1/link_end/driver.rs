//! The driver call for the end of a logical link.

use core::marker::PhantomData;
use std::sync::Arc;

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanHost, LoanNeeds, RootOf},
    driver::child_key_step,
    need::{
        At, Fire, Members, Mut, OwnAddress, OwnKey, Ref, RequestBox, Requests, SequentialNeeds,
        Under,
    },
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::{List, list_pat};
use sakuya_link::Link;
use sakuya_stream_v1::connection::CloseReason;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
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
    },
};

type Root<T, P> = kind::Connection<T, P>;
type Path<T, P> = kind::LogicalPath<T, P>;
type Entry<T, P> = kind::LinkEntry<T, P>;

/// The result of one round of requests for an ended link.
enum LinkEndAction {
    /// There is no path left over the link.
    Finished,
    /// A request to end one of its paths was queued.
    EndPath,
    /// The connection's first close reason was written.
    Close,
}

/// Fields used to choose the next request after a link ends.
struct LinkEndScan<'a, T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
{
    link: LinkIdOf<T>,
    first: Option<PathKey<P>>,
    other_live: bool,
    close_reason: &'a mut CloseReasonRecord<CloseCauseOf<T, P>>,
    path_requests: RequestBox<'a, NodeRequest<Root<T, P>, Path<T, P>>>,
}

impl<T, P> LinkEndScan<'_, T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
{
    /// Selects the first path over the ended link in tree order.
    fn from_paths<'a, 'p>(
        link: LinkIdOf<T>,
        paths: impl Iterator<
            Item = (
                &'p LinkIdOf<T>,
                &'p KeyAddress<Root<T, P>, kind::LinkPath<T, P>>,
            ),
        >,
        close_reason: &'a mut CloseReasonRecord<CloseCauseOf<T, P>>,
        path_requests: RequestBox<'a, NodeRequest<Root<T, P>, Path<T, P>>>,
    ) -> LinkEndScan<'a, T, P> {
        let mut first = None;
        let mut other_live = false;
        for (over, address) in paths {
            if over == &link {
                first.get_or_insert_with(|| {
                    child_key_step::<Root<T, P>, Path<T, P>, _>(address.route())
                        .expect("a link path is below a logical path")
                        .key
                        .clone()
                });
            } else {
                other_live = true;
            }
        }
        LinkEndScan {
            link,
            first,
            other_live,
            close_reason,
            path_requests,
        }
    }

    /// Writes a first close reason or queues the end of the first matching path.
    fn end_next(self, reason: &<T::Link as Link>::RecvError) -> LinkEndAction {
        let Some(path) = self.first else {
            return LinkEndAction::Finished;
        };
        if !self.other_live
            && self
                .close_reason
                .record(CloseReason::Local(Arc::new(LocalCloseCause::LinkEnded(
                    reason.clone(),
                ))))
                .is_some()
        {
            LinkEndAction::Close
        } else {
            let address = KeyAddress::<Root<T, P>, Root<T, P>>::child::<Path<T, P>, _>(path);
            self.path_requests.push(NodeRequest::new(
                address,
                LogicalPathRequest::EndLinkPath(self.link),
            ));
            LinkEndAction::EndPath
        }
    }
}

/// Follow the end of a logical link through short declared borrows.
#[doc(hidden)]
pub struct WatchLinkEndWithNeeds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<Q, T, P> CallKind<Q, Entry<T, P>> for WatchLinkEndWithNeeds<T, P>
where
    Q: Composition<Root = Root<T, P>, Priority = ConnectionPriority>,
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            Ref<LinkClone<<T as ConnectionChoices>::Link>>,
            List![
                OwnKey<LinkIdOf<T>>,
                Under<HandshakeConfirmation, List![
                    Ref<LinkPathRole<InstantOf<T>>>,
                    OwnKey<LinkIdOf<T>>,
                    OwnAddress<KeyAddress<RootOf<Q>, kind::LinkPath<T, P>>>,
                ]>,
                Mut<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Requests<NodeRequest<RootOf<Q>, kind::LogicalPath<T, P>>>,
            ],
            At<HandshakeConfirmation, Fire<CloseReasonWritten>>,
            Requests<NodeRequest<RootOf<Q>, RootOf<Q>>>,
        ],
    >;
    type Plan = Declared<Self>;
    type Op = FollowLinkEnd<T, P>;

    fn start(_: &mut Option<T::Link>) -> Self::Op {
        FollowLinkEnd::new()
    }
}

/// Wait for the link to end, then request the end of the paths that used it.
#[doc(hidden)]
#[call]
pub async fn follow_link_end<T, P, W>(host: &mut impl LentAccess<Family = W>)
where
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
    W: CallFamily<
            K = Entry<T, P>,
            C = WatchLinkEndWithNeeds<T, P>,
            Q: Composition<Root = Root<T, P>, Priority = ConnectionPriority>,
        >,
{
    let ended = host.with(|mut view| view.needs().reborrow().next(|link| link.0.ended()).0);
    let reason = ended.await;
    while let Some(settle) = host.with(|mut view| {
        let (action, next) = view.needs().reborrow().skip().next(
            |list_pat![link, paths, close_reason, path_requests]| {
                LinkEndScan::<T, P>::from_paths(
                    link,
                    paths
                        .iter()
                        .map(|(_, list_pat![_, over, address])| (over, address)),
                    close_reason,
                    path_requests,
                )
                .end_next(&reason)
            },
        );
        match action {
            LinkEndAction::Finished => None,
            LinkEndAction::EndPath => {
                drop(next);
                Some(view.settle(ConnectionPriority::Normal))
            }
            LinkEndAction::Close => {
                let ((), next) = next.next(|mut firing| firing.fire(()));
                next.next(|requests| {
                    requests.push(NodeRequest::new(
                        KeyAddress::here(),
                        ConnectionRequest::EndConnection,
                    ));
                });
                Some(view.settle(ConnectionPriority::Normal))
            }
        }
    }) {
        settle.await;
    }
    // The entry itself ends with its last link path.
    core::future::pending::<()>().await;
}
