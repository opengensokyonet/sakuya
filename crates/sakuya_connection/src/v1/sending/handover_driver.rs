//! Hand a batch to its link with no driver state borrowed across the send.

use core::{
    future::{Future, poll_fn},
    pin::pin,
    task::{Poll, Waker},
};

use nitori_call::{LentAccess, call};
use nitori_driver::call::{CallFamily, CallView, Composition, LoanHost, LoanNeeds};
use sakuya_link::Link;
use sakuya_wire_v1::connection_id::ConnectionId;

use super::{DatagramBatchOf, send_path::SendPathPhases};
use crate::{
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind::{ConnectionPriority, LinkPath},
    role::LinkPathRole,
    share::LogicalPathKeys,
    v1::Choices,
};

/// Register the sender for role changes while its link is holding a batch.
#[doc(hidden)]
pub trait WakePendingHandover {
    fn wake_handover_on_role_change(&mut self, waker: &Waker);
}

/// Prepare the link and batch in one operation, await its receipt, and
/// settle it using a fresh view of the same path.
#[call]
pub async fn handover_batch<W, T, P, S>(
    host: &mut impl LentAccess<Family = W>,
    batch: &mut DatagramBatchOf<T, P, S>,
    sealed_after_retry: Option<ConnectionId>,
) where
    W: CallFamily<K = LinkPath<T, P>>,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>,
    for<'a> CallView<
        'a,
        <W as CallFamily>::Q,
        <W as CallFamily>::K,
        <W as CallFamily>::C,
        <W as CallFamily>::KP,
    >: SendPathPhases<T, P, S> + WakePendingHandover,
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    S: 'static,
{
    let Some(link) = host.with(|mut driver| {
        driver.set_wake_priority(ConnectionPriority::Normal);
        driver.needs().prepare_handover(batch, sealed_after_retry)
    }) else {
        return;
    };
    let result = {
        // the link borrows the batch's bytes until the send is done with them
        let outgoing = batch.outgoing();
        let mut send = pin!(link.send(&outgoing));
        poll_fn(|cx| {
            let may_send = host.with(|mut driver| {
                driver
                    .needs()
                    .send_state()
                    .is_some_and(|state| !matches!(state.role, LinkPathRole::Draining(_)))
            });
            if !may_send {
                return Poll::Ready(None);
            }
            let sent = send.as_mut().poll(cx);
            if sent.is_pending() {
                host.with(|mut driver| {
                    driver.needs().wake_handover_on_role_change(cx.waker());
                });
            }
            sent.map(Some)
        })
        .await
    };
    // Cancellation drops the future and leaves the batch to the ending sender.
    let Some(result) = result else {
        return;
    };
    host.with(|mut driver| {
        driver
            .needs()
            .settle_handover(batch, sealed_after_retry, &link, result.ok());
    });
}

/// Implement the sender's prepare phase using its declared short loans.
/// Retry is checked before looking up the link and pruning its batch.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_prepare_handover {
    ($phases:expr, $batch:expr, $retry:expr, $choices:ty, $parts:ty, $sent:ty) => {{
        let phases = &mut *$phases;
        let batch = &mut *$batch;
        // A running send call retains its link path and root until this batch returns.
        let (link, discarded, now) = phases.handover_fields(|steps| {
            let (retry, steps) = steps.next(|ids| ids.retry_source());
            if retry != $retry {
                drop(batch.take_accepted(usize::MAX));
                return None;
            }
            let (link, steps) = steps.next(
                |$crate::composition::__private::nitori_driver::nitori_hetero::list_pat![
                    role, over, entries
                ]| {
                    if matches!(role, $crate::role::LinkPathRole::Draining(_)) {
                        return None;
                    }
                    // A live non-draining link path keeps its same-key link entry.
                    let entry = entries
                        .get(&over)
                        .expect("the live send path must have a handover link entry");
                    Some(entry.0.clone())
                },
            );
            let link = link?;
            let (discarded, steps) = steps.next(|keys| {
                $crate::v1::sending::give_up_driver::prune_datagrams::<
                    $choices,
                    $parts,
                    $sent,
                    $crate::composition::__private::nitori_driver::need::EmptyPos,
                >(keys, batch)
            });
            let mut discarded = discarded.peekable();
            let now = discarded
                .peek()
                .is_some()
                .then(|| steps.next(|clock| clock.now()).0);
            Some((link, discarded, now))
        })?;
        if let Some(now) = now {
            phases.give_up(
                discarded,
                now,
                $crate::composition::__private::sakuya_link::Link::max_datagram_size(&link).ok(),
            );
        }
        (!batch.is_empty()).then_some(link)
    }};
}

/// Settle a receipt against current Retry state before giving it to recovery.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_settle_handover {
    ($phases:expr, $batch:expr, $retry:expr, $link:expr, $accepted:expr) => {{
        let phases = &mut *$phases;
        let batch = &mut *$batch;
        // The originating call borrows again after the link returns.
        let now = phases.handover_fields(|steps| {
            let (retry, steps) = steps.next(|ids| ids.retry_source());
            let steps = steps.skip().skip();
            if retry != $retry {
                if $accepted.is_some() {
                    steps.skip().next(|first| {
                        *first = $crate::v1::sending::DatagramAcceptance::Accepted;
                    });
                }
                drop(batch.take_accepted(usize::MAX));
                None
            } else {
                Some(steps.next(|clock| clock.now()).0)
            }
        });
        if let Some(now) = now {
            let ceiling =
                $crate::composition::__private::sakuya_link::Link::max_datagram_size($link).ok();
            match $accepted {
                Some(receipt) => phases.accept_datagrams(batch, receipt, now, ceiling),
                None => {
                    if let Some(first) = batch.take_first() {
                        phases.give_up(::core::iter::once(first), now, ceiling);
                    }
                }
            }
        }
    }};
}
