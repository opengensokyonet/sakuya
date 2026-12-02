//! The driver call for the end of a logical link.

use core::marker::PhantomData;
use std::sync::Arc;

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanHost, LoanNeeds},
    driver::{ScopedNeed, ScopedOperation},
    need::RequestBox,
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_link::Link;
use sakuya_stream_v1::connection::CloseReason;

use crate::{
    clock::LinkIdOf,
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, LogicalPathRequest},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        close::{CloseReasonRecord, LocalCloseCause},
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

/// Declares the link-end call's independent borrows.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_link_end_operations {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [ReadEndedLink] [&'a $crate::v1::link::LinkClone<
                    <$choices as $crate::clock::ConnectionChoices>::Link
                >] on [$crate::kind::LinkEntry<$choices, $parts>] {
                    |root, at, context| {
                        use ::nitori_driver::driver::OperationView;
                        type Entry = $crate::kind::LinkEntry<$choices, $parts>;
                        let view = <$q as OperationView<Entry>>::view(root, at, context)?;
                        Some(&*view.link_clone)
                    }
                }
                scoped [ScanEndedLink] [$crate::v1::operations::LinkEndScan<'a, $choices, $parts>]
                    on [$crate::kind::LinkEntry<$choices, $parts>] {
                    |root, at, context| {
                        let root = root.into_parts();
                        use ::nitori_driver::{
                            driver::{child_key_step, kind_operation_context, operation_context},

                            };
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        type Entry = $crate::kind::LinkEntry<$choices, $parts>;
                        let link = child_key_step::<Root, Entry, _>(at.route())?.key;
                        let ::nitori_driver::nitori_hetero::list_pat![_, _, paths] = root.children();
                        let mut first = None;
                        let mut other_live = false;
                        for (key, path) in paths.iter() {
                            let ::nitori_driver::nitori_hetero::list_pat![links] = path.children();
                            for (over, _) in links.iter() {
                                if over == link {
                                    first.get_or_insert_with(|| key.clone());
                                } else {
                                    other_live = true;
                                }
                            }
                        }
                        let context = operation_context::<$q>(context);
                        Some($crate::v1::operations::LinkEndScan {
                            link: link.clone(),
                            first,
                            other_live,
                            close_reason: &mut root.data.close_reason,
                            path_requests: kind_operation_context::<$q, Path, _>(&context).requests,
                        })
                    }
                }
                scoped [NotifyEndedLinkClose] [()] on [$crate::kind::LinkEntry<$choices, $parts>] {
                    |root, _at, context| {
                        use ::nitori_driver::{driver::ScopedOperation, structure::KeyAddress};
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        // The ending link entry has a live connection root throughout this batch.
                        Some(<FireClosing as ScopedOperation<$q, Root>>::lend(
                            root, &KeyAddress::here(), context, |mut firing| firing.fire(()),
                        ).flatten().expect("the root must lend the close-reason reaction"))
                    }
                }
                scoped [QueueEndedLinkClose] [::nitori_driver::need::RequestBox<'a,
                    ::nitori_driver::request::NodeRequest<
                        $crate::kind::Connection<$choices, $parts>,
                        $crate::kind::Connection<$choices, $parts>,
                    >
                >] on [$crate::kind::LinkEntry<$choices, $parts>] {
                    |_root, _at, context| {
                        Some(::nitori_driver::driver::root_context::<$q>(context).requests)
                    }
                }
                scoped [LinkEndBatch] [LinkEndLoan<'a>] on [$crate::kind::LinkEntry<$choices, $parts>] {
                    phases {
                        link => [ReadEndedLink],
                        scan => [ScanEndedLink],
                        notify => [NotifyEndedLinkClose],
                        root_requests => [QueueEndedLinkClose],
                    }
                }
            ]
        }
    };
}

/// Binds the link-end call to the composition's declared phases.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_link_end {
    ($q:ty, $choices:ty, $parts:ty) => {
        impl $crate::v1::operations::LinkEndInputs<$choices, $parts> for LinkEndLoan<'_> {
            fn ended(&mut self) -> <<$choices as $crate::clock::ConnectionChoices>::Link as ::sakuya_link::Link>::Ended {
                // This call is driven by its live link entry.
                self.link(|link| ::sakuya_link::Link::ended(&link.0))
                    .expect("the link-end call runs at a live link entry")
            }

            fn end_next(
                &mut self,
                reason: &<<$choices as $crate::clock::ConnectionChoices>::Link as ::sakuya_link::Link>::RecvError,
            ) -> bool {
                use $crate::v1::operations::LinkEndAction;
                match self.scan(|scan| scan.end_next(reason)) {
                    None | Some(LinkEndAction::Finished) => false,
                    Some(LinkEndAction::EndPath) => true,
                    Some(LinkEndAction::Close) => {
                        // The close reason was written while the connection root was live.
                        self.notify(|()| ()).expect("the root must lend its link-ending close notification");
                        self.root_requests(|requests| requests.push(
                            ::nitori_driver::request::NodeRequest::new(
                                ::nitori_driver::structure::KeyAddress::here(),
                                $crate::kind::ConnectionRequest::EndConnection,
                            ),
                        )).expect("the connection must lend its link-ending request box");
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
                <LinkEndBatch as ::nitori_driver::driver::ScopedOperation<
                    $q, $crate::kind::LinkEntry<$choices, $parts>,
                >>::lend(root, at, context, f)
            }
        }
    };
}
