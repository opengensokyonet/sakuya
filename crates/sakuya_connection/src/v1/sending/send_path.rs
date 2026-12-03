//! Fill and send the native link path's batch, keeping it outside the tree.

use core::{
    future::poll_fn,
    num::NonZeroUsize,
    task::{Context, Poll},
};
use std::sync::Arc;

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, CallView, Composition, Declared, LoanHost, LoanNeeds},
    capability::Capability,
    driver::{ScopedNeed, ScopedOperation},
    need::Cap,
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

mod declared;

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
                poll_datagrams::<T, P, S, Ie>(
                    driver.needs(),
                    &mut batch,
                    &mut last_retry,
                    &mut closing,
                    cx,
                )
            })
        })
        .await;
        if !ready {
            return;
        }

        host.handover_batch::<S>(&mut batch, last_retry).await;
    }
}

fn poll_datagrams<T, P, S, Ie>(
    needs: &mut impl SendPathPhases<T, P, S>,
    batch: &mut DatagramBatchOf<T, P, S>,
    last_retry: &mut Option<ConnectionId>,
    closing: &mut bool,
    cx: &mut Context<'_>,
) -> Poll<bool>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf,
    FeedbackSummaryOf<T, P>: 'static,
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let Some(SendPathState { retry, role, now }) = needs.send_state() else {
        return Poll::Ready(false);
    };
    if retry != *last_retry {
        // Retry has already removed the previous batch's records.
        drop(batch.take_accepted(usize::MAX));
        *last_retry = retry;
    }
    match role {
        LinkPathRole::Draining(_) => Poll::Ready(false),
        LinkPathRole::Closing(_) => {
            if !*closing && !batch.is_empty() {
                needs.give_up(batch.take_accepted(usize::MAX), now, None);
            }
            *closing = true;
            needs.seal_close(now);
            needs.fill_close_copies(batch, cx).map(|()| true)
        }
        _ => {
            let key_update = needs
                .prepare_keys(now)
                .map_err(|source| ConnectionError::AeadLimitReached { source });
            let filled = key_update.and_then(|()| needs.fill_batch(batch, cx));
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
}

#[doc(hidden)]
#[call]
pub async fn send_path_with_needs<W, T, P, S, Ie, Needs>(host: &mut impl LentAccess<Family = W>)
where
    W: CallFamily<K = LinkPath<T, P>, C = SendLinkPathWithNeeds<T, P, S, Ie, Needs>>,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>,
    for<'a> CallView<
        'a,
        <W as CallFamily>::Q,
        <W as CallFamily>::K,
        <W as CallFamily>::C,
        <W as CallFamily>::KP,
    >: SendPathPhases<T, P, S>,
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    S: 'static,
    Ie: 'static,
    Needs: Capability,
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
                poll_datagrams::<T, P, S, Ie>(
                    driver.needs(),
                    &mut batch,
                    &mut last_retry,
                    &mut closing,
                    cx,
                )
            })
        })
        .await;
        if !ready {
            return;
        }

        host.handover_batch::<S>(&mut batch, last_retry).await;
    }
}

/// Send a link's planned batches using the composition's declared capability.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub struct SendLinkPathWithNeeds<T, P, S, Ie, Needs>(
    core::marker::PhantomData<fn() -> (T, P, S, Ie, Needs)>,
);

#[nitori_driver::export_needs(export)]
impl<Q, T, P, S, Ie, A> CallKind<Q, LinkPath<T, P>> for SendLinkPathWithNeeds<T, P, S, Ie, A>
where
    Q: Composition<Priority = ConnectionPriority>,
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    S: 'static,
    Ie: 'static,
    A: Capability,
{
    type Needs = Cap<A>;
    type Plan = Declared<Self>;
    type Op = SendPathWithNeeds<T, P, S, Ie, A>;

    fn start(_: &mut crate::kind::LinkPathBuildStartOf<T, P>) -> Self::Op {
        SendPathWithNeeds::new()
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

    fn start(_: &mut crate::kind::LinkPathBuildStartOf<T, P>) -> Self::Op {
        SendPath::new()
    }
}

/// Bind the send call to the short loans used by its branches.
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

        // The call selects a live link. Queued tree requests run after this batch.
        impl $crate::v1::sending::send_path::SendPathPhases<$choices, $parts, $sent>
            for LinkPathSendLoan<'_>
        {
            fn sending_limits(&mut self) -> Option<::core::num::NonZeroUsize> {
                Some(self.lend::<LinkSendInputs, _>(|steps| {
                    steps.next(|limits| limits.max_datagrams_per_send).0
                }))
            }

            fn send_state(
                &mut self,
            ) -> Option<
                $crate::v1::sending::send_path::SendPathState<$crate::clock::InstantOf<$choices>>,
            > {
                Some(self.read_send_state())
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
                $give_up(self, datagrams, now, link_ceiling);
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
                $close_copies(self, batch, cx)
            }

            fn prepare_keys(
                &mut self,
                now: $crate::clock::InstantOf<$choices>,
            ) -> Result<(), $crate::v1::aead_usage::AeadLimitReachedError> {
                $keys(self, now)
            }

            fn fill_batch(
                &mut self,
                batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
                cx: &mut ::core::task::Context<'_>,
            ) -> Result<::core::task::Poll<()>, $crate::v1::error::V1ConnectionErrorOf<$parts>>
            {
                $fill(self, batch, cx)
            }

            fn record_close(
                &mut self,
                reason: ::sakuya_stream_v1::connection::CloseReason<
                    $crate::v1::CloseCauseOf<$choices, $parts>,
                >,
            ) -> bool {
                self.lend::<LinkSendInputs, _>(|steps| {
                    steps
                        .skip()
                        .skip()
                        .next(|record| record.record(reason).is_some())
                        .0
                })
            }

            fn notify_close(&mut self) {
                self.lend::<NotifySendClosing, _>(|mut firing| firing.fire(()));
            }

            fn end_data_sending(&mut self) {
                use ::nitori_driver::{
                    driver::{ScopedOperation, expect_live_plan},
                    structure::KeyAddress,
                };
                type Root = $crate::kind::Connection<$choices, $parts>;
                let result = <ClosingBatch as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(),
                    &KeyAddress::here(),
                    self.context,
                    |closing| {
                        $crate::v1::close::roles_driver::begin_closing::<$choices, $parts>(closing)
                    },
                );
                expect_live_plan::<Root, ClosingBatch, _>(result, "send batch");
            }

            fn prepare_handover(
                &mut self,
                batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
                retry: Option<::sakuya_wire_v1::connection_id::ConnectionId>,
            ) -> Option<<$choices as $crate::clock::ConnectionChoices>::Link> {
                // The live link path lends the phase. It may have nothing to send.
                $prepare(self, batch, retry)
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
                $settle(self, batch, retry, link, acceptance);
            }
        }
    };
}

/// Bind the fields and notifications used by the native link sender.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_send_work {
    ($q:ty, $choices:ty, $parts:ty, $sent:ty, $lost:ty, $padding:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            LinkSendInputs on Link: [SequentialNeeds<List![
                Ref<LinkPathSendingLimits>,
                List![
                    Ref<InitialDestinationConnectionIds>, Ref<LinkPathRole<InstantOf<Choices>>>, Clock<ClockOf<Q>>,
                ],
                Mut<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
            ]>];
            BorrowDatagramIdentity on Link: [List![
                Mut<ConnectionIdsOf<Choices>>, Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<Choices>>>,
            ]];
            BorrowSendProbePings on Link: [Mut<PendingProbePings>];
            BorrowSendValidation on Link: [Mut<PathValidationOf<Choices>>];
            BorrowInitialDiscard on Link: [List![
                Mut<InitialKeys<<Choices as StateMakerChoices>::Crypto>>, Mut<CryptoSender<CryptoSendBufferOf<Choices>>>,
                Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>,
            ]];
            BorrowSendEvents on Link: [Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>];
        }
        $crate::__v1_handover_fields!($q, $choices, $parts);
        $crate::__v1_bind_send_work! { @batch $q, $choices, $parts;
            groups [LinkSendInputs, HandoverInputs, PrepareSendingKey];
            seal_packet => [SealClosingLink],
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
            reports => [BorrowSendEvents],
            amplify => [BorrowCloseCopies],
            amplification_credit_changed => [NotifySendCredit],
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
            idle_deadline_changed => [NotifySendIdleDeadline],
            validation_timing_changed => [FireValidationTimingChanged],
            probe_pings_changed => [NotifySendProbePings],
            path_response_pending_changed => [NotifySendPathResponse],
            path_challenge_pending_changed => [NotifySendPathChallenge],
        }
        $crate::__v1_bind_planned_batch!(
            LinkPathSendLoan<'_>,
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

        impl LinkPathSendLoan<'_> {
            fn handover_fields<R>(
                &mut self,
                run: impl for<'a> FnOnce(<HandoverInputs as ::nitori_driver::driver::ScopedOperation<
                    $q, $crate::kind::LinkPath<$choices, $parts>,
                >>::View<'a>) -> R,
            ) -> R {
                self.lend::<HandoverInputs, _>(run)
            }

            fn read_send_state(
                &mut self,
            ) -> $crate::v1::sending::send_path::SendPathState<$crate::clock::InstantOf<$choices>> {
                self.lend::<LinkSendInputs, _>(|steps| {
                    steps.skip().next(|::nitori_driver::nitori_hetero::list_pat![ids, role, clock]| {
                        $crate::v1::sending::send_path::SendPathState {
                            retry: ids.retry_source(), role: *role, now: clock.now(),
                        }
                    }).0
                })
            }

            fn send_state<R>(
                &mut self,
                run: impl FnOnce($crate::v1::sending::send_path::SendPathState<$crate::clock::InstantOf<$choices>>) -> R,
            ) -> R {
                run(self.read_send_state())
            }

            pub(super) fn notify_congestion_update(&mut self, peer: Option<usize>) {
                self.congestion_deadline_changed(|mut firing| firing.fire(peer))
                    .expect("the live node must lend its congestion_deadline_changed reaction");
                self.congestion_changed(|mut firing| firing.fire(()));
            }

            pub(super) fn notify_pmtu_update(&mut self) {
                self.pmtu_deadline_changed(|mut firing| firing.fire(()))
                    .expect("the live node must lend its pmtu_deadline_changed reaction");
                self.pmtu_concluded(|mut firing| firing.fire(()));
            }

            pub(super) fn notify_probe_timeout(
                &mut self,
                peer: $crate::v1::recovery::RecoveryPeerLimits,
            ) {
                self.probe_timeout_inputs_changed(|reaction| {
                    if let Some(mut reaction) = reaction {
                        reaction
                            .fire(peer)
                            .expect("the live recovery must lend its probe-input reaction");
                    }
                });
            }

            fn notify_datagram_credit(&mut self) {
                self.amplification_credit_changed(|mut r| r.fire(()))
                    .expect("the live node must lend its amplification_credit_changed reaction");
            }

            fn notify_datagram_congestion_deadline(&mut self, peer: Option<usize>) {
                self.congestion_deadline_changed(|mut r| r.fire(peer));
            }

            fn notify_datagram_crypto(&mut self) {
                self.crypto_output_changed(|mut r| r.fire(()))
                    .expect("the live node must lend its crypto_output_changed reaction");
            }

            fn connection_id_deadlines_changed(&mut self) {
                use ::nitori_driver::{
                    driver::{ScopedOperation, child_key_step, expect_live_plan},
                    need::EmptyPos, react::Reaction, structure::KeyAddress,
                };
                use $crate::v1::operations::{ConnectionIdDeadlinesChanged, RefreshConnectionIdTimer};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                // The sending batch selected a live link, so its parent is still live.
                let path = child_key_step::<Root, Path, _>(self.at.route())
                    .expect("the sending link is under a logical path");
                let at = KeyAddress::child::<Path, _>(path.key.clone());
                let result = <ConnectionIdDeadlineFields as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &at, self.context, |needs| {
                        <RefreshConnectionIdTimer<$choices, ConnectionIdDeadlinesChanged, $q> as Reaction<
                            ConnectionIdDeadlinesChanged,
                        >>::run::<EmptyPos>(needs, ());
                    },
                );
                expect_live_plan::<Path, ConnectionIdDeadlineFields, _>(result, "send batch");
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
                ceiling: Option<usize>,
            ) {
                $crate::__v1_give_up_datagrams!(
                    self,
                    datagrams,
                    now,
                    ceiling,
                    $choices,
                    $parts,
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
            work: &mut LinkPathSendLoan<'_>,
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
            work: &mut LinkPathSendLoan<'_>,
            batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
            cx: &mut ::core::task::Context<'_>,
        ) -> ::core::task::Poll<()> {
            let filled = work.amplify(|fields| {
                $crate::v1::sending::close_copies_driver::poll_close_copies(fields, batch, cx)
            });
            if filled.credit_changed {
                // This phase just borrowed the same link entry to update its credit.
                work.amplification_credit_changed(|mut firing| firing.fire(()))
                    .expect("the send link entry must lend its credit-change reaction");
            }
            filled.ready
        }

        fn prepare_link_send_keys(
            work: &mut LinkPathSendLoan<'_>,
            now: $crate::clock::InstantOf<$choices>,
        ) -> Result<(), $crate::v1::aead_usage::AeadLimitReachedError> {
            use ::nitori_driver::nitori_hetero::list_pat;
            use $crate::v1::{
                close::roles_driver::close_rtt_estimate,
                sending::key_update_driver::{SendKeyUpdateFields, report_send_key_update},
            };
            let generation = work.lend::<PrepareSendingKey, _>(|steps| -> Result<_, $crate::v1::aead_usage::AeadLimitReachedError> {
                let (prepared, steps) = steps.next(|list_pat![keys, usage, phases, journals, confirmed, thresholds, peer, rtts]| {
                    SendKeyUpdateFields::<$choices, $parts> {
                        keys, usage, phases, journals, confirmed, thresholds, peer,
                    }
                    .prepare(now, rtts.iter().map(|(_, rtt)| close_rtt_estimate::<
                        $crate::clock::InstantOf<$choices>, _
                    >(rtt)))
                });
                let Some(updated) = prepared? else {
                    return Ok(None);
                };
                steps.next(|mut firing| firing.fire(updated.peer_delay));
                Ok(Some(updated.generation))
            })?;
            if let Some(generation) = generation {
                work.reports(|events| {
                    report_send_key_update::<$choices, $parts>(events, now, generation);
                });
            }
            Ok(())
        }

        fn fill_link_datagrams(
            work: &mut LinkPathSendLoan<'_>,
            batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
            cx: &mut ::core::task::Context<'_>,
        ) -> Result<::core::task::Poll<()>, $crate::v1::error::V1ConnectionErrorOf<$parts>> {
            $crate::v1::sending::planned_batch::poll_planned_batch(work, batch, cx)
        }

        fn prepare_link_handover(
            work: &mut LinkPathSendLoan<'_>,
            batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
            retry: Option<::sakuya_wire_v1::connection_id::ConnectionId>,
        ) -> Option<<$choices as $crate::clock::ConnectionChoices>::Link> {
            $crate::__v1_prepare_handover!(work, batch, retry, $choices, $parts, $sent)
        }

        fn settle_link_handover(
            work: &mut LinkPathSendLoan<'_>,
            batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
            retry: Option<::sakuya_wire_v1::connection_id::ConnectionId>,
            link: &<$choices as $crate::clock::ConnectionChoices>::Link,
            receipt: Option<::sakuya_link::SendAcceptance<$crate::clock::InstantOf<$choices>>>,
        ) {
            $crate::__v1_settle_handover!(work, batch, retry, link, receipt);
        }
    };
    (@batch $q:ty, $choices:ty, $parts:ty; groups [$($group:ty),+];
        $($name:ident => [$loan:ty]),+ $(,)?) => {
        #[doc(hidden)]
        pub struct RunLinkPathSend;

        #[doc(hidden)]
        pub struct LinkPathSendLoan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            at: ::nitori_driver::structure::KeyAddress<
                $crate::kind::Connection<$choices, $parts>, $crate::kind::LinkPath<$choices, $parts>,
            >,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        const _: () = {
            use ::nitori_driver::{
                call::{ContextOf, RootMut},
                driver::{PlanDepth, ScopedOperation, expect_live_plan},
                structure::{KeyAddress, resolve_node},
            };
            type Root = $crate::kind::Connection<$choices, $parts>;
            type Link = $crate::kind::LinkPath<$choices, $parts>;

            impl ScopedOperation<$q, Link> for RunLinkPathSend {
                type View<'a> = LinkPathSendLoan<'a>;

                fn lend<R>(
                    root: RootMut<'_, $q>,
                    at: &KeyAddress<Root, Link>,
                    context: &mut ContextOf<$q>,
                    f: impl for<'a> FnOnce(Self::View<'a>) -> R,
                ) -> Option<R> {
                    resolve_node(&root, at.route())?;
                    Some(f(LinkPathSendLoan { root, at: at.clone(), context }))
                }
            }

            impl PlanDepth<$q, Link> for RunLinkPathSend {
                const DEPTH: usize = {
                    let deepest = 0;
                    $(
                        let depth = <$group as PlanDepth<$q, Link>>::DEPTH;
                        let deepest = if depth > deepest { depth } else { deepest };
                    )+
                    $(
                        let depth = <$loan as PlanDepth<$q, Link>>::DEPTH;
                        let deepest = if depth > deepest { depth } else { deepest };
                    )+
                    deepest + 1
                };
            }
            let _ = <RunLinkPathSend as PlanDepth<$q, Link>>::DEPTH;

            impl LinkPathSendLoan<'_> {
                fn lend<Phase: ScopedOperation<$q, Link>, R>(
                    &mut self,
                    run: impl for<'a> FnOnce(Phase::View<'a>) -> R,
                ) -> R {
                    let result = Phase::lend(self.root.reborrow(), &self.at, self.context, run);
                    expect_live_plan::<Link, Phase, _>(result, "send batch")
                }

                $(
                    pub(super) fn $name<R>(
                        &mut self,
                        run: impl for<'a> FnOnce(<$loan as ScopedOperation<$q, Link>>::View<'a>) -> R,
                    ) -> R {
                        self.lend::<$loan, _>(run)
                    }
                )+
            }
        };
    };
}

/// Selects a nearby node only for the duration of each notification.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_send_notices {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_send_notices!(@one $q, $choices, $parts; Connection;
            NotifySendCrypto => FireCryptoOutputChanged,
        );
        $crate::__v1_bind_send_notices!(@one $q, $choices, $parts; LinkEntry;
            NotifySendCredit => FireAmplificationCreditChanged,
        );
        $crate::__v1_bind_send_notices!(@one $q, $choices, $parts; Recovery;
            NotifySendPmtuDeadline => FirePmtuDeadlineChanged,
            NotifySendCongestionDeadline => FireCongestionDeadlineChanged,
        );
        $crate::__v1_bind_send_notices! { @fire $q, $choices, $parts;
            NotifySendProbePings: [Fire<ProbePingsChanged>];
            NotifySendPathResponse: [Fire<PathResponsePendingChanged>];
            NotifySendPathChallenge: [Fire<PathChallengePendingChanged>];
            NotifySendPmtuConcluded: [At<RecoveryRtt<RttOf<Choices, Protocol>>, Fire<PmtuConcluded>>];
            NotifySendCongestion: [At<RecoveryRtt<RttOf<Choices, Protocol>>, Fire<CongestionChanged>>];
            PrepareSendingKey: [SequentialNeeds<List![
                List![
                    Mut<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>, Mut<AeadUsage>, Mut<KeyPhaseNumbers>,
                    Ref<PathSendJournalsOf<Choices, Protocol>>, Ref<HandshakeConfirmation>, Ref<RecoveryThresholds>,
                    Ref<RecoveryPeerLimits>, Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<Choices, Protocol>>>>,
                ],
                Fire<OneRttGenerationChanged>,
            ]>];
            NotifySendIdleDeadline: [Fire<IdleDeadlineChanged>];
        }
        $crate::__v1_send_reaction_at!(
            optional NotifySendProbeTimeout, $q, $choices, $parts, Recovery, FireProbeTimeoutInputsChanged
        );
    };
    (@fire $q:ty, $choices:ty, $parts:ty; $($plan:ident: [$($needs:tt)*];)+) => {
        $(struct $plan;)+
        const _: () = {
            use ::nitori_driver::{
                call::{BindLoan, ClockOf, ContextOf, RootMut},
                driver::{ScopedOperation, child_key_step},
                need::{At, Clock, Fire, Mut, Ref, SequentialNeeds, Under, View, WakerOf},
                nitori_hetero::List,
                structure::KeyAddress,
            };
            use $crate::{
                clock::{ConnectionChoices, InstantOf, LinkIdOf},
                kind::ConnectionPriority,
                share::PathKey,
                v1::{
                    component_events::{
                        CongestionChanged, PathChallengePendingChanged, PathResponsePendingChanged,
                        PmtuConcluded, ProbePingsChanged,
                    },
                    aead_usage::AeadUsage,
                    confirmation::HandshakeConfirmation,
                    key_phase::KeyPhaseNumbers,
                    idle::{IdleDeadlineChanged, IdleTimeout, RefreshIdleTimeout},
                    keys::OneRttKeys,
                    operations::{
                        OneRttGenerationChanged, RecoveryRtt, RecoveryThresholds, UpdateKeyRetirement,
                        WakeLinkPlanner, __nitori_Reaction_RefreshIdleTimeout,
                        __nitori_Reaction_UpdateKeyRetirement, __nitori_Reaction_WakeLinkPlanner,
                    },
                    recovery::{RecoveryPeerLimits, RttOf, projection::FeedbackJournals as PathSendJournalsOf},
                    send_planning::DriverLinkPathPlannerOf,
                    state_choices::StateMakerChoices,
                },
            };
            type Q = $q;
            type Choices = $choices;
            type Protocol = $parts;
            type Root = $crate::kind::Connection<Choices, Protocol>;
            type Path = $crate::kind::LogicalPath<Choices, Protocol>;
            type Link = $crate::kind::LinkPath<Choices, Protocol>;
            type Recovery = $crate::kind::Recovery<Choices, Protocol>;
            type Owner = $crate::part::DriverPart<$crate::v1::Part, Choices, Protocol>;
            type Timer = nitori_driver_timer::Part<Q>;

            $crate::__v1_bind_send_notices! { @check Q, Link; [
                ProbePingsChanged, PathResponsePendingChanged, PathChallengePendingChanged,
            ] => WakeLinkPlanner<Choices, Protocol> }
            $crate::__v1_bind_send_notices! { @check Q, Recovery; [
                PmtuConcluded, CongestionChanged,
            ] => WakeLinkPlanner<Choices, Protocol> }
            $crate::__v1_bind_send_notices! { @check Q, Link; [
                OneRttGenerationChanged,
            ] => UpdateKeyRetirement<Choices, Protocol, Q> }
            $crate::__v1_bind_send_notices! { @check Q, Link; [
                IdleDeadlineChanged,
            ] => RefreshIdleTimeout<Choices> }

            $(
                ::nitori_driver::__migration_lend! {
                    tree {
                        [$plan] on [Link] needs [$($needs)*];
                        layout {
                            impl for Q: Root, ClockOf<Q>, $crate::kind::ConnectionPriority;
                            parts [Owner, Timer];
                            views {
                                RootView for Root;
                                PathView for Path under Root key PathKey<Protocol>;
                                LinkView for Link under Path key LinkIdOf<Choices>;
                                RecoveryView for Recovery under Link;
                            }
                            locators {
                                [RecoveryRtt<RttOf<Choices, Protocol>>] on [Recovery] => |_, from| {
                                    let path = child_key_step::<Root, Path, _>(from)
                                        .expect("the sending link is under a logical path");
                                    let link = child_key_step::<Path, Link, _>(path.below)
                                        .expect("the send notification is anchored on a link path");
                                    KeyAddress::below::<Path, _, _>(
                                        path.key.clone(),
                                        KeyAddress::below::<Link, _, _>(
                                            link.key.clone(), KeyAddress::child::<Recovery, _>(()),
                                        ),
                                    )
                                };
                            }
                        }
                        fields [Owner: [
                            Root: [
                                handshake_confirmation: HandshakeConfirmation,
                                idle_timeout: IdleTimeout<InstantOf<Choices>>,
                                keys: OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>,
                                recovery_thresholds: RecoveryThresholds,
                                recovery_peer_limits: RecoveryPeerLimits,
                                aead_usage: AeadUsage,
                            ],
                            Path: [
                                key_phase_numbers: KeyPhaseNumbers,
                                send_journals: PathSendJournalsOf<Choices, Protocol>,
                            ],
                            Link: [planner: DriverLinkPathPlannerOf<Choices, Protocol>],
                            Recovery: [rtt: RecoveryRtt<RttOf<Choices, Protocol>>],
                        ], Timer: [Root: [
                            timers: nitori_driver_timer::TimerTable<<Choices as ConnectionChoices>::Clock, ConnectionPriority>,
                        ]]];
                        reactions [Owner: [
                            Root: [
                                IdleDeadlineChanged => RefreshIdleTimeout<Choices>,
                                OneRttGenerationChanged => UpdateKeyRetirement<Choices, Protocol, Q>,
                            ],
                            Link: [
                                ProbePingsChanged => WakeLinkPlanner<Choices, Protocol>,
                                PathResponsePendingChanged => WakeLinkPlanner<Choices, Protocol>,
                                PathChallengePendingChanged => WakeLinkPlanner<Choices, Protocol>,
                            ],
                            Recovery: [
                                PmtuConcluded => WakeLinkPlanner<Choices, Protocol>,
                                CongestionChanged => WakeLinkPlanner<Choices, Protocol>,
                            ],
                        ]];
                    }
                }

                impl ScopedOperation<Q, Link> for $plan {
                    type View<'a> = View<'a, $($needs)*, <Self as BindLoan<Q, Link, $($needs)*>>::Position>;

                    fn lend<R>(
                        root: RootMut<'_, Q>,
                        at: &KeyAddress<Root, Link>,
                        context: &mut ContextOf<Q>,
                        run: impl for<'a> FnOnce(Self::View<'a>) -> R,
                    ) -> Option<R> {
                        <Self as BindLoan<Q, Link, $($needs)*>>::bind(root, at, context, run)
                    }
                }
            )+
        };
    };
    (@one $q:ty, $choices:ty, $parts:ty; $kind:ident; $($plan:ident => $runner:ty,)*) => {
        $($crate::__v1_send_reaction_at!($plan, $q, $choices, $parts, $kind, $runner);)*
    };
    (@check $q:ty, $kind:ty; [$($point:ty,)+] => $reaction:ty) => {
        $(const _: fn() = ::nitori_driver::driver::check_reactions::<
            $q, $kind, $point, ::nitori_driver::nitori_hetero::List![$reaction],
        >;)+
    };
}
