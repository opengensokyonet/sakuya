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
    DatagramBatchOf,
    give_up_driver::PendingDatagram,
    handover_driver::{HandoverBatchExt as _, WakePendingHandover},
};

mod declared;
#[nitori_driver::reexport_declarations(Capability)]
pub use declared::V1SendPathCapability;
pub use declared::{DeclaredSendPathLoan, SendExtraWriter, V1DriverContentLoan, V1FrameWriteLoan};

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
    >: SendPathPhases<T, P, S> + WakePendingHandover,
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
