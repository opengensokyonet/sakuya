//! Hand a batch to its link with no driver state borrowed across the send.

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, LoanHost, LoanNeeds},
    driver::{ScopedNeed, ScopedOperation},
};
use sakuya_link::Link;
use sakuya_wire_v1::connection_id::ConnectionId;

use super::{DatagramBatchOf, send_path::SendPathPhases};
use crate::{
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind::{ConnectionPriority, LinkPath},
    share::LogicalPathKeys,
    v1::Choices,
};

pub type SendLoopNeeds<T, P, Q, Plan> = ScopedNeed<Q, LinkPath<T, P>, Plan>;

/// Prepare the link and batch in one operation, await its receipt, and
/// settle it using a fresh view of the same path.
#[call]
pub async fn handover_batch<W, T, P, S, Plan>(
    host: &mut impl LentAccess<Family = W>,
    batch: &mut DatagramBatchOf<T, P, S>,
    sealed_after_retry: Option<ConnectionId>,
) where
    W: CallFamily<K = LinkPath<T, P>>,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>,
    <W as CallFamily>::C: CallKind<
            <W as CallFamily>::Q,
            <W as CallFamily>::K,
            Needs = SendLoopNeeds<T, P, <W as CallFamily>::Q, Plan>,
        >,
    Plan: ScopedOperation<<W as CallFamily>::Q, LinkPath<T, P>> + 'static,
    for<'a> <Plan as ScopedOperation<<W as CallFamily>::Q, LinkPath<T, P>>>::View<'a>:
        SendPathPhases<T, P, S>,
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
    let acceptance = link.send(batch.outgoing()).await.ok();
    host.with(|mut driver| {
        driver
            .needs()
            .settle_handover(batch, sealed_after_retry, &link, acceptance);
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
        let retry = phases.handover_retry(|retry| retry);
        if retry != $retry {
            drop(batch.take_accepted(usize::MAX));
            None
        } else {
            // A draining path intentionally provides no link for sending.
            let link = phases.handover_link(|link| link)?;
            let mut discarded = phases
                .handover_keys(|keys| {
                    $crate::v1::sending::give_up_driver::prune_datagrams::<
                        $choices,
                        $parts,
                        $sent,
                        ::nitori_driver::need::EmptyPos,
                    >(keys, batch)
                })
                .peekable();
            if discarded.peek().is_some() {
                let now = phases.handover_now(|now| now);
                phases.give_up(
                    discarded,
                    now,
                    ::sakuya_link::Link::max_datagram_size(&link).ok(),
                );
            }
            (!batch.is_empty()).then_some(link)
        }
    }};
}

/// Settle a receipt against current Retry state before giving it to recovery.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_settle_handover {
    ($phases:expr, $batch:expr, $retry:expr, $link:expr, $accepted:expr) => {{
        let phases = &mut *$phases;
        let batch = &mut *$batch;
        // This settlement runs only when the driver lends the originating call again.
        let retry = phases.handover_retry(|retry| retry);
        if retry != $retry {
            if $accepted.is_some() {
                phases.mark_accepted(|first| {
                    *first = $crate::v1::sending::DatagramAcceptance::Accepted
                });
            }
            drop(batch.take_accepted(usize::MAX));
        } else {
            let now = phases.handover_now(|now| now);
            let ceiling = ::sakuya_link::Link::max_datagram_size($link).ok();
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

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_handover_fields {
    (operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $retry:ident, $link:ident, $keys:ident, $now:ident, $first:ident)) => {
        $crate::__v1_bind_path_inputs! {
            $q, $choices, $parts;
            HandoverRetryInput on Link: [Ref<InitialDestinationConnectionIds>];
            HandoverLinkInputs on Link: [List![
                Ref<LinkPathRole<InstantOf<Choices>>>, OwnKey<LinkIdOf<Choices>>,
                Under<HandshakeConfirmation, Ref<LinkClone<Transport>>>,
            ]];
            $keys on Link: [List![
                Ref<InitialKeys<Crypto>>, Ref<HandshakeKeys<Crypto>>,
                Ref<OwnZeroRttKeysOf<Choices>>, Ref<OneRttKeys<Crypto, InstantOf<Choices>>>,
            ]];
            HandoverClockInput on Link: [Clock<ClockOf<Q>>];
            $first on Link: [Mut<DatagramAcceptance>];
        }
        $crate::__v1_send_loan! {
            $q, $crate::kind::LinkPath<$choices, $parts>; $retry from HandoverRetryInput;
            ['a => Option<::sakuya_wire_v1::connection_id::ConnectionId>]
            |ids, run| { run(ids.retry_source()) }
        }
        $crate::__v1_send_loan! {
            $q, $crate::kind::LinkPath<$choices, $parts>; $link from HandoverLinkInputs;
            ['a => Option<<$choices as $crate::clock::ConnectionChoices>::Link>]
            |::nitori_driver::nitori_hetero::list_pat![role, over, entries], run| {
                if matches!(role, $crate::role::LinkPathRole::Draining(_)) {
                    return run(None);
                }
                // Each live non-draining link path has a link entry with the same key.
                let entry = entries.get(&over).expect("the live send path must have a handover link entry");
                run(Some(entry.0.clone()))
            }
        }
        $crate::__v1_send_loan! {
            $q, $crate::kind::LinkPath<$choices, $parts>; $now from HandoverClockInput;
            ['a => $crate::clock::InstantOf<$choices>]
            |clock, run| { run(clock.now()) }
        }
        $($callback)+! { $($state)* => [] }
    };
}
