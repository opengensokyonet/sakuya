//! Hand a batch to its link with no driver state borrowed across the send.

use core::{
    future::{Future, poll_fn},
    pin::pin,
    task::{Poll, Waker},
    time::Duration,
};

use nitori_call::{LentAccess, call};
use nitori_driver::call::{CallFamily, CallView, Composition, LoanHost, LoanNeeds};
use sakuya_link::Link;

use super::{DatagramBatchOf, send_path::SendPathPhases};
use crate::{
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind::{ConnectionPriority, LinkPath},
    send_strategy::LinkPathRoleKind,
    share::LogicalPathKeys,
    v1::{Choices, spaces::DEFAULT_MAX_ACK_DELAY},
};

/// Register the sender for role changes while its link is holding a batch.
#[doc(hidden)]
pub trait WakePendingHandover {
    fn wake_handover_on_role_change(&mut self, waker: &Waker);
}

/// What the link did with a batch handed to it.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handover {
    /// Nothing went to the link, or its answer no longer counts.
    Skipped,
    /// The link accepted datagrams from the front of the batch.
    Accepted,
    /// The link refused the first datagram, which was given up.
    Refused,
}

/// Prepare the link and batch in one operation, await its receipt, and
/// settle it using a fresh view of the same path.
#[call]
pub async fn handover_batch<W, T, P, S>(
    host: &mut impl LentAccess<Family = W>,
    batch: &mut DatagramBatchOf<T, P, S>,
    sealed_after_retry: bool,
) -> Handover
where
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
        return Handover::Skipped;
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
                    .is_some_and(|state| !matches!(state.role, LinkPathRoleKind::Draining))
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
        return Handover::Skipped;
    };
    let handover = match &result {
        Ok(_) => Handover::Accepted,
        Err(_) => Handover::Refused,
    };
    host.with(|mut driver| {
        driver
            .needs()
            .settle_handover(batch, sealed_after_retry, &link, result.ok());
    });
    handover
}

/// How long a link path sends nothing once its link has refused every
/// datagram of a filling.
const REFUSED_FILLING_PAUSE: Duration = DEFAULT_MAX_ACK_DELAY;

/// Wait out the pause after a refused filling. Everything the link path
/// sends waits, ACK frames included. Draining ends the wait early, and so
/// does a close since the filling, which was not `filled_closing` then: the
/// closing period can be shorter than the pause, and the close packet has yet
/// to be tried once.
#[call]
pub(crate) async fn pause_after_refusal<W, T, P, S>(
    host: &mut impl LentAccess<Family = W>,
    filled_closing: bool,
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
    let mut sleep = pin!(host.with(|mut driver| {
        driver.set_wake_priority(ConnectionPriority::Normal);
        driver.needs().sleep_for(REFUSED_FILLING_PAUSE)
    }));
    poll_fn(|cx| {
        let ends = host.with(|mut driver| {
            let needs = driver.needs();
            needs.wake_handover_on_role_change(cx.waker());
            needs.send_state().is_none_or(|state| match state.role {
                LinkPathRoleKind::Draining => true,
                LinkPathRoleKind::Closing => !filled_closing,
                LinkPathRoleKind::Candidate
                | LinkPathRoleKind::Active
                | LinkPathRoleKind::Settling => false,
            })
        });
        if ends {
            return Poll::Ready(());
        }
        sleep.as_mut().poll(cx)
    })
    .await;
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
            let (retry, steps) = steps.next(|journals| journals.was_retried());
            if retry != $retry {
                drop(batch.take_accepted(usize::MAX));
                return None;
            }
            let (link, steps) = steps.next(
                |$crate::composition::__private::nitori_driver::nitori_hetero::list_pat![
                    open, sending, entries, sides, over
                ]| {
                    if sending.is_empty() || (open.is_empty() && sides.is_empty()) {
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
        if batch.is_empty() {
            phases.end_handover();
            return None;
        }
        phases.hold_charges(batch, true);
        Some(link)
    }};
}

/// Settle a receipt against current Retry state before giving it to recovery.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_settle_handover {
    ($phases:expr, $batch:expr, $retry:expr, $link:expr, $accepted:expr) => {{
        let phases = &mut *$phases;
        let batch = &mut *$batch;
        phases.take_back_charges(batch);
        // The originating call borrows again after the link returns.
        let now = phases.handover_fields(|steps| {
            let (retry, steps) = steps.next(|journals| journals.was_retried());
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
            if batch.is_empty() {
                phases.end_handover();
            } else {
                // Keep early ACKs for the tail across partial receipts.
                phases.hold_charges(batch, false);
            }
        }
    }};
}
