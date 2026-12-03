//! The driver call for the end of a logical link.

use core::marker::PhantomData;
use std::sync::Arc;

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanHost, LoanNeeds, RootOf},
    driver::{ScopedNeed, ScopedOperation, child_key_step},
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

/// A composition's declared phases for following the end of a link.
#[doc(hidden)]
pub struct LinkEndPlan<T, P>(PhantomData<fn() -> (T, P)>);

/// The result of one round of requests for an ended link.
#[doc(hidden)]
pub enum LinkEndAction {
    /// There is no path left over the link.
    Finished,
    /// A request to end one of its paths was queued.
    EndPath,
    /// The connection's first close reason was written.
    Close,
}

/// Fields used to choose the next request after a link ends.
#[doc(hidden)]
pub struct LinkEndScan<'a, T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
{
    pub link: LinkIdOf<T>,
    pub first: Option<PathKey<P>>,
    pub other_live: bool,
    pub close_reason: &'a mut CloseReasonRecord<CloseCauseOf<T, P>>,
    pub path_requests: RequestBox<'a, NodeRequest<Root<T, P>, Path<T, P>>>,
}

impl<T, P> LinkEndScan<'_, T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
{
    /// Writes a first close reason or queues the end of the first matching path.
    pub fn end_next(self, reason: &<T::Link as Link>::RecvError) -> LinkEndAction {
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

/// The phases a link-end call may perform within its current batch.
#[doc(hidden)]
pub trait LinkEndInputs<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
{
    fn ended(&mut self) -> <T::Link as Link>::Ended;
    fn end_next(&mut self, reason: &<T::Link as Link>::RecvError) -> bool;
}

impl<Q, T, P> CallKind<Q, Entry<T, P>> for WatchLinkEnd<T, P>
where
    Q: Composition<Priority = ConnectionPriority>,
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
    LinkEndPlan<T, P>: ScopedOperation<Q, Entry<T, P>>,
    for<'a> <LinkEndPlan<T, P> as ScopedOperation<Q, Entry<T, P>>>::View<'a>: LinkEndInputs<T, P>,
{
    type Needs = ScopedNeed<Q, Entry<T, P>, LinkEndPlan<T, P>>;
    type Plan = Declared<LinkEndPlan<T, P>>;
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
            K = Entry<T, P>,
            C = WatchLinkEnd<T, P>,
            Q: Composition<Priority = ConnectionPriority>,
        >,
    LinkEndPlan<T, P>: ScopedOperation<<W as CallFamily>::Q, Entry<T, P>>,
    for<'a> <LinkEndPlan<T, P> as ScopedOperation<<W as CallFamily>::Q, Entry<T, P>>>::View<'a>:
        LinkEndInputs<T, P>,
{
    let ended = host.with(|mut view| view.needs().ended());
    let reason = ended.await;
    while let Some(settle) = host.with(|mut view| {
        view.needs()
            .end_next(&reason)
            .then(|| view.settle(ConnectionPriority::Normal))
    }) {
        settle.await;
    }
    // The entry itself ends with its last link path.
    core::future::pending::<()>().await;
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
                let mut first = None;
                let mut other_live = false;
                for (_, list_pat![_, over, address]) in paths.iter() {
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
                LinkEndScan::<T, P> {
                    link,
                    first,
                    other_live,
                    close_reason,
                    path_requests,
                }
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

/// Binds the link-end call to the composition's declared phases.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_link_end {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            ReadEndedLink on Entry: [Ref<LinkClone<Transport>>];
            ScanEndedLink on Entry: [List![
                OwnKey<LinkIdOf<Choices>>,
                Under<HandshakeConfirmation, List![
                    Ref<LinkPathRole<InstantOf<Choices>>>, OwnKey<LinkIdOf<Choices>>,
                    OwnAddress<KeyAddress<Root, Link>>,
                ]>,
                Mut<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
                Requests<NodeRequest<Root, Path>>,
            ]];
            QueueEndedLinkClose on Entry: [Requests<NodeRequest<Root, Root>>];
        }

        #[doc(hidden)]
        pub struct LinkEndLoan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            at: ::nitori_driver::structure::KeyAddress<
                $crate::kind::Connection<$choices, $parts>, $crate::kind::LinkEntry<$choices, $parts>,
            >,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        impl LinkEndLoan<'_> {
            fn lend<Plan, R>(&mut self, f: impl for<'a> FnOnce(Plan::View<'a>) -> R) -> R
            where
                Plan: ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LinkEntry<$choices, $parts>>,
            {
                let result = Plan::lend(self.root.reborrow(), &self.at, self.context, f);
                ::nitori_driver::driver::expect_live_plan::<
                    $crate::kind::LinkEntry<$choices, $parts>, Plan, _
                >(result, "link-end loan")
            }
        }

        impl $crate::v1::operations::LinkEndInputs<$choices, $parts> for LinkEndLoan<'_> {
            fn ended(&mut self) -> <<$choices as $crate::clock::ConnectionChoices>::Link as ::sakuya_link::Link>::Ended {
                // This call is driven by its live link entry.
                self.lend::<ReadEndedLink, _>(|link| ::sakuya_link::Link::ended(&link.0))
            }

            fn end_next(
                &mut self,
                reason: &<<$choices as $crate::clock::ConnectionChoices>::Link as ::sakuya_link::Link>::RecvError,
            ) -> bool {
                use ::nitori_driver::{
                    driver::{ScopedOperation, child_key_step}, nitori_hetero::list_pat,
                    structure::KeyAddress,
                };
                use $crate::v1::operations::{LinkEndAction, LinkEndScan};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let action = self.lend::<ScanEndedLink, _>(
                    |list_pat![link, paths, close_reason, path_requests]| {
                        let mut first = None;
                        let mut other_live = false;
                        for (_, list_pat![_, over, address]) in paths.iter() {
                            if over == &link {
                                first.get_or_insert_with(|| {
                                    child_key_step::<Root, Path, _>(address.route())
                                        .expect("a link path is below a logical path").key.clone()
                                });
                            } else {
                                other_live = true;
                            }
                        }
                        LinkEndScan::<$choices, $parts> {
                            link, first, other_live, close_reason, path_requests,
                        }.end_next(reason)
                    },
                );
                match action {
                    LinkEndAction::Finished => false,
                    LinkEndAction::EndPath => true,
                    LinkEndAction::Close => {
                        // The close reason was written while the connection root was live.
                        <FireClosing as ScopedOperation<$q, Root>>::lend(
                            self.root.reborrow(), &KeyAddress::here(), self.context, |mut firing| firing.fire(()),
                        ).expect("the root must lend the close-reason reaction");
                        self.lend::<QueueEndedLinkClose, _>(|requests| requests.push(
                            ::nitori_driver::request::NodeRequest::new(
                                ::nitori_driver::structure::KeyAddress::here(),
                                $crate::kind::ConnectionRequest::EndConnection,
                            ),
                        ));
                        true
                    }
                }
            }
        }

        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LinkEntry<$choices, $parts>>
            for $crate::v1::operations::LinkEndPlan<$choices, $parts>
        {
            type View<'a> = LinkEndLoan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::LinkEntry<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                ::nitori_driver::structure::resolve_node(&root, at.route())?;
                Some(f(LinkEndLoan { root, at: at.clone(), context }))
            }
        }
    };
}
