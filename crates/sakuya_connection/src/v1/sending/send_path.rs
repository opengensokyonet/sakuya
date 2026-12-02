//! Fill and send the native link path's batch, keeping it outside the tree.

use core::{
    future::poll_fn,
    num::NonZeroUsize,
    task::{Context, Poll},
};
use std::sync::Arc;

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanHost, LoanNeeds},
    driver::{ScopedNeed, ScopedOperation},
};
use sakuya_link::SendAcceptance;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::Alternative;
use sakuya_wire_v1::connection_id::ConnectionId;

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind::{ConnectionPriority, LinkPath},
    role::LinkPathRole,
    share::LogicalPathKeys,
    v1::{
        Choices, CloseCauseOf,
        aead_usage::AeadLimitReachedError,
        close::LocalCloseCause,
        error::{ConnectionError, V1ConnectionErrorOf},
        receive::v1_error,
    },
};

use super::{
    DatagramBatchOf, give_up_driver::PendingDatagram, handover_driver::HandoverBatchExt as _,
};

/// The current values that select the sender's next action.
#[doc(hidden)]
pub struct SendPathState<I> {
    pub retry: Option<ConnectionId>,
    pub role: LinkPathRole<I>,
    pub now: I,
}

/// The named phases consumed by the link path's sending call.
#[doc(hidden)]
pub trait SendPathPhases<T, P, S>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf,
    FeedbackSummaryOf<T, P>: 'static,
{
    fn sending_limits(&mut self) -> Option<NonZeroUsize>;
    fn send_state(&mut self) -> Option<SendPathState<InstantOf<T>>>;
    fn give_up(
        &mut self,
        datagrams: impl IntoIterator<Item = PendingDatagram<T, P, S>>,
        now: InstantOf<T>,
        link_ceiling: Option<usize>,
    );
    fn seal_close(&mut self, now: InstantOf<T>);
    fn fill_close_copies(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        cx: &mut Context<'_>,
    ) -> Poll<()>;
    fn prepare_keys(&mut self, now: InstantOf<T>) -> Result<(), AeadLimitReachedError>;
    fn fill_batch(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        cx: &mut Context<'_>,
    ) -> Result<Poll<()>, V1ConnectionErrorOf<P>>;
    fn record_close(&mut self, reason: CloseReason<CloseCauseOf<T, P>>) -> bool;
    fn notify_close(&mut self);
    fn end_data_sending(&mut self);
    fn prepare_handover(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        sealed_after_retry: Option<ConnectionId>,
    ) -> Option<T::Link>;
    fn settle_handover(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        sealed_after_retry: Option<ConnectionId>,
        link: &T::Link,
        acceptance: Option<SendAcceptance<InstantOf<T>>>,
    );
}

/// The sending phases selected by a native composition.
#[doc(hidden)]
pub trait SendPathPlans<T, P, S, Ls, Padding>: Composition<Priority = ConnectionPriority>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
{
    type Plan: for<'a> ScopedOperation<Self, LinkPath<T, P>, View<'a>: SendPathPhases<T, P, S>>
        + 'static;
}

/// The sending call's explicitly declared short-borrow phases.
pub type SendPathNeeds<T, P, Q, S, Ls, Padding> =
    ScopedNeed<Q, LinkPath<T, P>, <Q as SendPathPlans<T, P, S, Ls, Padding>>::Plan>;

/// Declare the read-only phases of the link path's sender.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_send_path_reads {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $limits:ident, $state_read:ident)
    ) => {
        $($callback)+! { $($state)* => [
            scoped [$limits] [::core::num::NonZeroUsize] on [$crate::kind::LinkPath<$choices, $parts>] {
                |root, at, context| {
                    let view = <$q as ::nitori_driver::driver::OperationView<
                        $crate::kind::LinkPath<$choices, $parts>
                    >>::view(root, at, context)?;
                    Some(view.parent.parent.link_path_sending_limits.max_datagrams_per_send)
                }
            }
            scoped [$state_read] [$crate::v1::sending::send_path::SendPathState<
                $crate::clock::InstantOf<$choices>
            >] on [$crate::kind::LinkPath<$choices, $parts>] {
                |root, at, context| {
                    let view = <$q as ::nitori_driver::driver::OperationView<
                        $crate::kind::LinkPath<$choices, $parts>
                    >>::view(root, at, context)?;
                    Some($crate::v1::sending::send_path::SendPathState {
                        retry: view.parent.parent.initial_destination_connection_ids.retry_source(),
                        role: *view.role,
                        now: view.clock.now(),
                    })
                }
            }
        ] }
    };
}

/// Send until this link path drains or ends. Holding the batch in the call
/// lets receive and timer actions change the tree during the link's send.
#[call]
pub async fn send_path<W, T, P, S, Ls, Padding, Ie>(host: &mut impl LentAccess<Family = W>)
where
    W: CallFamily<K = LinkPath<T, P>>,
    <W as CallFamily>::Q: SendPathPlans<T, P, S, Ls, Padding>,
    <W as CallFamily>::C: CallKind<
            <W as CallFamily>::Q,
            <W as CallFamily>::K,
            Needs = SendPathNeeds<T, P, <W as CallFamily>::Q, S, Ls, Padding>,
        >,
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    S: 'static,
{
    let Some(maximum) = host.with(|mut driver| {
        driver.set_wake_priority(ConnectionPriority::Normal);
        driver.needs().sending_limits()
    }) else {
        return;
    };
    let mut batch = DatagramBatchOf::<T, P, S>::new(maximum);
    let mut last_retry = None;
    let mut closing = false;
    loop {
        let ready = poll_fn(|cx| {
            host.with(|mut driver| {
                let needs = driver.needs();
                let Some(SendPathState { retry, role, now }) = needs.send_state() else {
                    return Poll::Ready(false);
                };
                if retry != last_retry {
                    // Retry has already removed the previous batch's records.
                    drop(batch.take_accepted(usize::MAX));
                    last_retry = retry;
                }
                match role {
                    LinkPathRole::Draining(_) => Poll::Ready(false),
                    LinkPathRole::Closing(_) => {
                        if !closing && !batch.is_empty() {
                            needs.give_up(batch.take_accepted(usize::MAX), now, None);
                        }
                        closing = true;
                        needs.seal_close(now);
                        needs.fill_close_copies(&mut batch, cx).map(|()| true)
                    }
                    _ => {
                        let key_update = needs
                            .prepare_keys(now)
                            .map_err(|source| ConnectionError::AeadLimitReached { source });
                        let filled = key_update.and_then(|()| needs.fill_batch(&mut batch, cx));
                        let error = match filled {
                            Ok(filled) => return filled.map(|()| true),
                            Err(error) => v1_error::<P, Ie>(error),
                        };
                        let written = needs.record_close(CloseReason::Local(Arc::new(
                            LocalCloseCause::Connection(error),
                        )));
                        if written {
                            needs.notify_close();
                        }
                        needs.end_data_sending();
                        if batch.is_empty() {
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        } else {
                            Poll::Ready(true)
                        }
                    }
                }
            })
        })
        .await;
        if !ready {
            return;
        }

        host.handover_batch::<S, <<W as CallFamily>::Q as SendPathPlans<T, P, S, Ls, Padding>>::Plan>(
            &mut batch, last_retry,
        )
        .await;
    }
}

/// Send packets planned for one link path.
#[allow(clippy::type_complexity)]
pub struct SendLinkPath<T, P, S, Ls, Padding, Ie>(
    core::marker::PhantomData<fn() -> (T, P, S, Ls, Padding, Ie)>,
);

impl<Q, T, P, S, Ls, Padding, Ie> CallKind<Q, LinkPath<T, P>>
    for SendLinkPath<T, P, S, Ls, Padding, Ie>
where
    Q: SendPathPlans<T, P, S, Ls, Padding>,
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    S: 'static,
    Ls: 'static,
    Padding: 'static,
    Ie: 'static,
{
    type Needs = SendPathNeeds<T, P, Q, S, Ls, Padding>;
    type Plan = Declared<Q::Plan>;
    type Op = SendPath<T, P, S, Ls, Padding, Ie>;

    fn start(_: &mut crate::kind::LinkPathStart<T::Link, InstantOf<T>>) -> Self::Op {
        SendPath::new()
    }
}

/// Declares the sender's independent phases on a single link-path batch.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_send_path_operations {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty;
            give_up [$give_up:ty], close_copies [$close_copies:ty], keys [$keys:ty],
            fill [$fill:ty], prepare_handover [$prepare:ty], settle_handover [$settle:ty])
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped [WriteSendCloseReason] [&'a mut $crate::v1::close::CloseReasonRecord<
                    $crate::v1::CloseCauseOf<$choices, $parts>
                >] on [$crate::kind::LinkPath<$choices, $parts>] {
                    |root, at, context| {
                        use ::nitori_driver::driver::OperationView;
                        type LinkPath = $crate::kind::LinkPath<$choices, $parts>;
                        Some(<$q as OperationView<LinkPath>>::view(root, at, context)?.parent.parent.close_reason)
                    }
                }
                scoped [NotifySendCloseReason] [()] on [$crate::kind::LinkPath<$choices, $parts>] {
                    |root, _at, context| {
                        use ::nitori_driver::{driver::ScopedOperation, structure::KeyAddress};
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        <FireClosing as ScopedOperation<$q, Root>>::lend(
                            root, &KeyAddress::here(), context, |mut firing| firing.fire(()),
                        ).flatten()
                    }
                }
                scoped [ApplySendClose] [()] on [$crate::kind::LinkPath<$choices, $parts>] {
                    |root, _at, context| {
                        use ::nitori_driver::{driver::ScopedOperation, structure::KeyAddress};
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        <ClosingBatch as ScopedOperation<$q, Root>>::lend(
                            root, &KeyAddress::here(), context,
                            |loan| $crate::v1::close::roles_driver::begin_closing::<$choices, $parts>(loan),
                        )
                    }
                }
                scoped [RunLinkPathSend] [LinkPathSendLoan<'a>]
                    on [$crate::kind::LinkPath<$choices, $parts>] {
                        phases {
                            limits => [ReadLinkPathSendLimits],
                            state => [ReadLinkPathSendState],
                            return_datagrams => [$give_up],
                            seal_packet => [SealClosingLink],
                            close_copies => [$close_copies],
                            prepare_key_generation => [$keys],
                            fill_datagrams => [$fill],
                            write_reason => [WriteSendCloseReason],
                            notify_reason => [NotifySendCloseReason],
                            apply_close => [ApplySendClose],
                            before_handover => [$prepare],
                            after_handover => [$settle],
                        }
                    }
            ]
        }
    };
}

/// Binds the send call to its composition's declared phases.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_send_path {
    (
        $q:ty, $choices:ty, $parts:ty, $sent:ty, $lost:ty, $padding:ty;
        give_up $give_up:path, close_copies $close_copies:path, keys $keys:path,
        fill $fill:path, prepare_handover $prepare:path, settle_handover $settle:path
    ) => {
        impl $crate::v1::sending::send_path::SendPathPlans<$choices, $parts, $sent, $lost, $padding>
            for $q
        {
            type Plan = RunLinkPathSend;
        }

        // LoanHost only enters the call on a live path. Its phases use the same
        // batch, so queued tree updates cannot remove the path between phases.
        impl $crate::v1::sending::send_path::SendPathPhases<$choices, $parts, $sent>
            for LinkPathSendLoan<'_>
        {
            fn sending_limits(&mut self) -> Option<::core::num::NonZeroUsize> {
                self.limits(|limits| limits)
            }

            fn send_state(
                &mut self,
            ) -> Option<
                $crate::v1::sending::send_path::SendPathState<$crate::clock::InstantOf<$choices>>,
            > {
                self.state(|state| state)
            }

            fn give_up(
                &mut self,
                datagrams: impl IntoIterator<
                    Item = $crate::v1::sending::give_up_driver::PendingDatagram<
                        $choices,
                        $parts,
                        $sent,
                    >,
                >,
                now: $crate::clock::InstantOf<$choices>,
                link_ceiling: Option<usize>,
            ) {
                self.return_datagrams(|loan| $give_up(loan, datagrams, now, link_ceiling))
                    .expect("the send call has a link path");
            }

            fn seal_close(&mut self, now: $crate::clock::InstantOf<$choices>) {
                self.seal_packet(|mut loan| {
                    $crate::v1::close_packet::seal_driver::seal_close::<$choices, $parts>(
                        &mut loan, now,
                    )
                });
            }

            fn fill_close_copies(
                &mut self,
                batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
                cx: &mut ::core::task::Context<'_>,
            ) -> ::core::task::Poll<()> {
                self.close_copies(|loan| $close_copies(loan, batch, cx))
                    .expect("the send call has a link path")
            }

            fn prepare_keys(
                &mut self,
                now: $crate::clock::InstantOf<$choices>,
            ) -> Result<(), $crate::v1::aead_usage::AeadLimitReachedError> {
                self.prepare_key_generation(|loan| $keys(loan, now))
                    .expect("the send call has a link path")
            }

            fn fill_batch(
                &mut self,
                batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
                cx: &mut ::core::task::Context<'_>,
            ) -> Result<::core::task::Poll<()>, $crate::v1::error::V1ConnectionErrorOf<$parts>>
            {
                self.fill_datagrams(|loan| $fill(loan, batch, cx))
                    .expect("the send call has a link path")
            }

            fn record_close(
                &mut self,
                reason: ::sakuya_stream_v1::connection::CloseReason<
                    $crate::v1::CloseCauseOf<$choices, $parts>,
                >,
            ) -> bool {
                self.write_reason(|reason_record| reason_record.record(reason).is_some())
                    .unwrap_or(false)
            }

            fn notify_close(&mut self) {
                self.notify_reason(|()| ())
                    .expect("the first close has a root notification");
            }

            fn end_data_sending(&mut self) {
                self.apply_close(|()| ())
                    .expect("the sending path has a connection");
            }

            fn prepare_handover(
                &mut self,
                batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
                retry: Option<::sakuya_wire_v1::connection_id::ConnectionId>,
            ) -> Option<<$choices as $crate::clock::ConnectionChoices>::Link> {
                // The live link path lends the phase. It may have nothing to send.
                self.before_handover(|loan| $prepare(loan, batch, retry))
                    .expect("the send path must lend its handover preparation")
            }

            fn settle_handover(
                &mut self,
                batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
                retry: Option<::sakuya_wire_v1::connection_id::ConnectionId>,
                link: &<$choices as $crate::clock::ConnectionChoices>::Link,
                acceptance: Option<
                    ::sakuya_link::SendAcceptance<$crate::clock::InstantOf<$choices>>,
                >,
            ) {
                // A resumed call has a fresh batch at the still-live link path.
                self.after_handover(|loan| $settle(loan, batch, retry, link, acceptance))
                    .expect("the send path must lend its handover settlement");
            }
        }
    };
}

/// Declares the work loans shared by fill, handover and settlement.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_send_work {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [LinkPathSendWork] [LinkPathSendWorkLoan<'a>]
                    on [$crate::kind::LinkPath<$choices, $parts>] {
                        phases {
                            handover_retry => [ReadHandoverRetry],
                            handover_link => [ReadHandoverLink],
                            handover_keys => [ReadHandoverKeys],
                            handover_now => [ReadHandoverClock],
                            mark_accepted => [MarkDatagramAccepted],
                            send_state => [ReadLinkPathSendState],
                            path_facts => [ReadDatagramFacts],
                            viability => [ReadSendViability],
                            pending_pmtu => [BorrowPendingPmtu],
                            header_sizes => [ReadPacketOverheads],
                            planner => [BorrowSendPlanner],
                            plan_fields => [BorrowPlanAndFill],
                            publisher => [BorrowSendPublisher],
                            datagram_identity => [BorrowDatagramIdentity],
                            probe_pings => [BorrowSendProbePings],
                            validation => [BorrowSendValidation],
                            initial_discard => [BorrowInitialDiscard],
                            give_up_fields => [GiveUpV1Datagrams],
                            send_recovery => [BorrowSendRecovery],
                            accept_fields => [BorrowAcceptDatagrams],
                            key_changes => [NotifySendGeneration],
                            reports => [BorrowSendEvents],
                            amplify => [BorrowCloseCopies],
                            amplification_credit_changed => [NotifySendCredit],
                            connection_id_deadlines_changed => [NotifySendIdDeadlines],
                            destination_connection_ids_changed => [NotifySendDestinationIds],
                            local_connection_ids_changed => [NotifySendLocalIds],
                            ack_pending_changed => [NotifySendAckPending],
                            handshake_done_pending_changed => [NotifySendHandshakeDone],
                            new_token_pending_changed => [NotifySendNewToken],
                            notify_send_intents => [NotifySendIntents],
                            initial_keys_discarded => [NotifySendInitialDiscard],
                            crypto_output_changed => [NotifySendCrypto],
                            send_keys_changed => [NotifySendKeys],
                            pmtu_deadline_changed => [NotifySendPmtuDeadline],
                            pmtu_concluded => [NotifySendPmtuConcluded],
                            congestion_deadline_changed => [NotifySendCongestionDeadline],
                            congestion_changed => [NotifySendCongestion],
                            probe_timeout_inputs_changed => [NotifySendProbeTimeout],
                            idle_deadline_changed => [FireIdleDeadlineChanged],
                            validation_timing_changed => [FireValidationTimingChanged],
                            probe_pings_changed => [NotifySendProbePings],
                            path_response_pending_changed => [NotifySendPathResponse],
                            path_challenge_pending_changed => [NotifySendPathChallenge],
                        }
                    }
                scoped [BorrowSendEvents] [&'a mut $crate::v1::events::ConnectionEventSink<
                    $crate::v1::EventsOf<$choices, $parts>,
                >] on [$crate::kind::LinkPath<$choices, $parts>] {
                    |root, _at, _context| { let root = root.into_parts(); Some(&mut root.data.events) }
                }
            ]
        }
    };
}

/// Execute the phases shared by the native link sender.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_send_work {
    ($q:ty, $choices:ty, $parts:ty, $sent:ty, $lost:ty, $padding:ty) => {
        $crate::__v1_bind_planned_batch!(
            LinkPathSendWorkLoan<'_>,
            $q,
            $choices,
            $parts,
            $sent,
            $padding
        );
        $crate::__v1_bind_send_path! {
            $q, $choices, $parts, $sent, $lost, $padding;
            give_up return_unsent_datagrams, close_copies fill_link_close_copies,
            keys prepare_link_send_keys, fill fill_link_datagrams,
            prepare_handover prepare_link_handover, settle_handover settle_link_handover
        }

        impl LinkPathSendWorkLoan<'_> {
            fn give_up(
                &mut self,
                datagrams: impl IntoIterator<
                    Item = $crate::v1::sending::give_up_driver::PendingDatagram<
                        $choices,
                        $parts,
                        $sent,
                    >,
                >,
                now: $crate::clock::InstantOf<$choices>,
                ceiling: Option<usize>,
            ) {
                $crate::__v1_give_up_datagrams!(
                    self,
                    datagrams,
                    now,
                    ceiling,
                    $choices,
                    $parts,
                    InPlaceV1Feedback,
                    $sent
                );
            }

            fn accept_datagrams(
                &mut self,
                batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
                receipt: ::sakuya_link::SendAcceptance<$crate::clock::InstantOf<$choices>>,
                now: $crate::clock::InstantOf<$choices>,
                ceiling: Option<usize>,
            ) {
                $crate::__v1_accept_datagrams!(
                    self, batch, receipt, now, ceiling, $choices, $parts, $sent, $lost
                );
            }
        }

        fn return_unsent_datagrams(
            mut work: LinkPathSendWorkLoan<'_>,
            datagrams: impl IntoIterator<
                Item = $crate::v1::sending::give_up_driver::PendingDatagram<
                    $choices,
                    $parts,
                    $sent,
                >,
            >,
            now: $crate::clock::InstantOf<$choices>,
            ceiling: Option<usize>,
        ) {
            work.give_up(datagrams, now, ceiling);
        }

        fn fill_link_close_copies(
            mut work: LinkPathSendWorkLoan<'_>,
            batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
            cx: &mut ::core::task::Context<'_>,
        ) -> ::core::task::Poll<()> {
            let Some(filled) = work.amplify(|fields| {
                $crate::v1::sending::close_copies_driver::poll_close_copies(fields, batch, cx)
            }) else {
                return ::core::task::Poll::Pending;
            };
            if filled.credit_changed {
                // This phase just borrowed the same link entry to update its credit.
                work.amplification_credit_changed(|mut firing| firing.fire(()))
                    .flatten()
                    .expect("the send link entry must lend its credit-change reaction");
            }
            filled.ready
        }

        fn prepare_link_send_keys(
            mut work: LinkPathSendWorkLoan<'_>,
            now: $crate::clock::InstantOf<$choices>,
        ) -> Result<(), $crate::v1::aead_usage::AeadLimitReachedError> {
            use ::nitori_driver::{driver::child_key_step, nitori_hetero::list_pat};
            use $crate::v1::sending::key_update_driver::{
                SendKeyUpdateFields, report_send_key_update,
            };
            type Root = $crate::kind::Connection<$choices, $parts>;
            type Path = $crate::kind::LogicalPath<$choices, $parts>;
            let Some(key) = child_key_step::<Root, Path, _>(work.at.route()).map(|step| step.key)
            else {
                return Ok(());
            };
            let prepared = {
                let root = work.root.reborrow().into_parts();
                let list_pat![_, _, paths] = root.children.into_mut();
                let mut rtts = Vec::new();
                let mut selected = None;
                for (path_key, path) in paths.iter_mut() {
                    if path_key == key {
                        selected = Some(path.data);
                    }
                    let list_pat![links] = path.children.into_read();
                    rtts.extend(links.iter().filter_map(|(_, link)| {
                        let list_pat![recovery] = link.children();
                        recovery.as_ref().map(|recovery| &recovery.data.rtt)
                    }));
                }
                let Some(path) = selected else {
                    return Ok(());
                };
                let root = root.data;
                SendKeyUpdateFields::<$choices, $parts> {
                    keys: &mut root.keys,
                    usage: &mut root.aead_usage,
                    phases: &mut path.key_phase_numbers,
                    journals: &path.send_journals,
                    confirmed: &root.handshake_confirmation,
                    thresholds: &root.recovery_thresholds,
                    peer: &root.recovery_peer_limits,
                }
                .prepare(
                    now,
                    rtts.into_iter().map(
                        $crate::v1::close::roles_driver::close_rtt_estimate::<
                            $crate::clock::InstantOf<$choices>,
                            $crate::v1::recovery::RttOf<$choices, $parts>,
                        >,
                    ),
                )?
            };
            if let Some(updated) = prepared {
                // The key update and notification share the live send batch.
                work.key_changes(|mut firing| firing.fire(updated.peer_delay))
                    .flatten()
                    .expect("the send path must lend its key-change reaction");
                work.reports(|events| {
                    report_send_key_update::<$choices, $parts>(events, now, updated.generation);
                })
                .expect("the updated send path must lend its event sink");
            }
            Ok(())
        }

        fn fill_link_datagrams(
            mut work: LinkPathSendWorkLoan<'_>,
            batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
            cx: &mut ::core::task::Context<'_>,
        ) -> Result<::core::task::Poll<()>, $crate::v1::error::V1ConnectionErrorOf<$parts>> {
            $crate::v1::sending::planned_batch::poll_planned_batch(&mut work, batch, cx)
        }

        fn prepare_link_handover(
            mut work: LinkPathSendWorkLoan<'_>,
            batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
            retry: Option<::sakuya_wire_v1::connection_id::ConnectionId>,
        ) -> Option<<$choices as $crate::clock::ConnectionChoices>::Link> {
            $crate::__v1_prepare_handover!(&mut work, batch, retry, $choices, $parts, $sent)
        }

        fn settle_link_handover(
            mut work: LinkPathSendWorkLoan<'_>,
            batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
            retry: Option<::sakuya_wire_v1::connection_id::ConnectionId>,
            link: &<$choices as $crate::clock::ConnectionChoices>::Link,
            receipt: Option<::sakuya_link::SendAcceptance<$crate::clock::InstantOf<$choices>>>,
        ) {
            $crate::__v1_settle_handover!(&mut work, batch, retry, link, receipt);
        }
    };
}

/// Lends the existing direct reactions from a link sender's current batch.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_send_local_notices {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped [NotifySendProbePings] [::nitori_driver::driver::ReactionLoan<'a, ProbePingsChangedReaction>]
                    on [$crate::kind::LinkPath<$choices, $parts>] {
                        |root, at, context| {
                            let view = <$q as ::nitori_driver::driver::OperationView<
                                $crate::kind::LinkPath<$choices, $parts>,
                            >>::view(root, at, context)?;
                            Some(::nitori_driver::driver::ReactionLoan::from_fields(
                                ProbePingsChangedLoan::from_fields(view.planner),
                            ))
                        }
                    }
                scoped [NotifySendPathResponse] [::nitori_driver::driver::ReactionLoan<'a, PathResponsePendingChangedReaction>]
                    on [$crate::kind::LinkPath<$choices, $parts>] {
                        |root, at, context| {
                            let view = <$q as ::nitori_driver::driver::OperationView<
                                $crate::kind::LinkPath<$choices, $parts>,
                            >>::view(root, at, context)?;
                            Some(::nitori_driver::driver::ReactionLoan::from_fields(
                                PathResponsePendingChangedLoan::from_fields(view.planner),
                            ))
                        }
                    }
                scoped [NotifySendPathChallenge] [::nitori_driver::driver::ReactionLoan<'a, PathChallengePendingChangedReaction>]
                    on [$crate::kind::LinkPath<$choices, $parts>] {
                        |root, at, context| {
                            let view = <$q as ::nitori_driver::driver::OperationView<
                                $crate::kind::LinkPath<$choices, $parts>,
                            >>::view(root, at, context)?;
                            Some(::nitori_driver::driver::ReactionLoan::from_fields(
                                PathChallengePendingChangedLoan::from_fields(view.planner),
                            ))
                        }
                    }
                scoped [NotifySendIdDeadlines] [::nitori_driver::driver::ReactionLoan<'a, ConnectionIdDeadlinesReaction>]
                    on [$crate::kind::LinkPath<$choices, $parts>] {
                        |root, at, context| {
                            use ::nitori_driver::{driver::{OperationView, child_key_step}, structure::KeyAddress};
                            type Root = $crate::kind::Connection<$choices, $parts>;
                            type Path = $crate::kind::LogicalPath<$choices, $parts>;
                            let path = child_key_step::<Root, Path, _>(at.route())?;
                            let at = KeyAddress::<Root, Root>::child::<Path, _>(path.key.clone());
                            let view = <$q as OperationView<Path>>::view(root, &at, context)?;
                            Some(::nitori_driver::driver::ReactionLoan::from_fields(
                                ConnectionIdDeadlinesLoan::from_view(view),
                            ))
                        }
                    }
            ]
        }
    };
}

/// Selects a nearby node only for the duration of each notification.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_send_notices {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_send_notices!(@one $q, $choices, $parts; Connection;
            NotifySendGeneration => FireOneRttGenerationChanged,
            NotifySendHandshakeDone => FireHandshakeDonePendingChanged,
            NotifySendNewToken => FireNewTokenPendingChanged,
            NotifySendIntents => FireSendIntentsChanged,
            NotifySendInitialDiscard => FireInitialKeysDiscarded,
            NotifySendCrypto => FireCryptoOutputChanged,
            NotifySendKeys => FireSendKeysChanged,
        );
        $crate::__v1_bind_send_notices!(@one $q, $choices, $parts; LogicalPath;
            NotifySendDestinationIds => FireDestinationConnectionIdsChanged,
            NotifySendLocalIds => FireLocalConnectionIdsChanged,
            NotifySendAckPending => FireAckPendingChanged,
        );
        $crate::__v1_bind_send_notices!(@one $q, $choices, $parts; LinkEntry;
            NotifySendCredit => FireAmplificationCreditChanged,
        );
        $crate::__v1_bind_send_notices!(@one $q, $choices, $parts; Recovery;
            NotifySendPmtuDeadline => FirePmtuDeadlineChanged,
            NotifySendPmtuConcluded => FirePmtuConcluded,
            NotifySendCongestionDeadline => FireCongestionDeadlineChanged,
            NotifySendCongestion => FireCongestionChanged,
        );
        $crate::__v1_send_reaction_at!(
            optional NotifySendProbeTimeout, $q, $choices, $parts, Recovery, FireProbeTimeoutInputsChanged
        );
    };
    (@one $q:ty, $choices:ty, $parts:ty; $kind:ident; $($plan:ident => $runner:ty,)*) => {
        $($crate::__v1_send_reaction_at!($plan, $q, $choices, $parts, $kind, $runner);)*
    };
}
