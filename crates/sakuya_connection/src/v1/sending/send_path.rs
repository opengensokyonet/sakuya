//! Fill and send the native link path's batch, keeping it outside the tree.

use core::{
    cell::Cell,
    future::poll_fn,
    num::NonZeroUsize,
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::sync::Arc;

use crate::v1::packet_service::PacketMode;
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{
        CallFamily, CallKind, CallService, CallView, CallWork, Composition, Declared, LoanExchange,
        LoanHost, LoanNeeds, NoService, ServiceWork,
    },
    capability::Capability,
    need::{Cap, Pos, View},
};
use sakuya_link::SendAcceptance;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::Alternative;

use crate::{
    clock::{ConnectionChoices, InstantOf, MonotonicClock},
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind::{ConnectionPriority, LinkPath},
    send_strategy::LinkPathRoleKind,
    share::LogicalPathKeys,
    v1::{
        Choices, CloseCauseOf,
        aead_usage::AeadLimitReachedError,
        close::LocalCloseCause,
        error::{ConnectionError, V1ConnectionErrorOf},
        path_availability::NoViablePathDecision,
        receive::v1_error,
    },
};

use super::{
    DatagramBatchOf,
    give_up_driver::PendingDatagram,
    handover_driver::{
        Handover, HandoverBatchExt as _, PauseAfterRefusalExt as _, WakePendingHandover,
    },
};

mod attached;
#[doc(hidden)]
pub use attached::ApplicationFrameWriter;
mod declared;
#[nitori_driver::reexport_declarations(Capability)]
pub use declared::V1SendPathCapability;
pub use declared::{
    BaseFrameWriterBranch, DeclaredSendPathLoan, ExtraMembers, SendExtraWriter,
    V1DriverContentLoan, V1FrameWriteLoan,
};

/// The current values that select the sender's next action.
#[doc(hidden)]
pub struct SendPathState<I> {
    /// Whether Retry has cleared the send records of this logical path.
    pub retried: bool,
    pub role: LinkPathRoleKind,
    pub now: I,
    /// Whether the path still has its send side: once it is abandoned, the
    /// link path sends nothing more, close packets included.
    pub has_send_side: bool,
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
    /// Take what the datagrams of `batch` count in flight back from the
    /// recovery layers, which kept it while the batch waited.
    fn take_back_charges(&mut self, batch: &mut DatagramBatchOf<T, P, S>);
    /// Release this sender's registration after its last datagram is settled.
    fn end_handover(&mut self);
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
    /// Fill the batch; a written frame that ends the path's sending sets
    /// `ended`, after which the batch takes no further datagram.
    fn fill_batch(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        ended: &Cell<bool>,
        cx: &mut Context<'_>,
    ) -> Result<Poll<()>, V1ConnectionErrorOf<P>>;
    /// Ask the policy when the link path cannot carry the minimum
    /// datagram; waiting arms the timer. While it waits the connection
    /// counts as having a viable path, so the next fill goes on with the
    /// path's content capacity 0: only a PMTU probe's datagram is filled.
    fn wait_below_minimum(
        &mut self,
        cause: impl FnOnce() -> CloseCauseOf<T, P>,
    ) -> NoViablePathDecision<InstantOf<T>>;
    /// End a fill that returned without ending its filling, because the
    /// link path cannot carry the minimum datagram and the connection waits
    /// for a path: the planner keeps the waker.
    fn end_filling_below_minimum(&mut self, cx: &mut Context<'_>);
    fn record_close(&mut self, reason: CloseReason<CloseCauseOf<T, P>>) -> bool;
    fn notify_close(&mut self);
    fn end_data_sending(&mut self);
    /// End the connection at once, without a closing or draining period.
    fn end_connection(&mut self);
    fn prepare_handover(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        sealed_after_retry: bool,
    ) -> Option<T::Link>;
    fn settle_handover(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        sealed_after_retry: bool,
        link: &T::Link,
        acceptance: Option<SendAcceptance<InstantOf<T>>>,
    );
    /// A timer of the connection's clock that ends `wait` from now.
    fn sleep_for(
        &mut self,
        wait: Duration,
    ) -> <<T as ConnectionChoices>::Clock as MonotonicClock>::Sleep;
}

/// Supply application state only while synchronously filling a batch.
#[doc(hidden)]
pub trait FillWith<T, P, S, A>: SendPathPhases<T, P, S>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf,
    FeedbackSummaryOf<T, P>: 'static,
{
    fn fill_with(
        &mut self,
        application: &mut A,
        batch: &mut DatagramBatchOf<T, P, S>,
        ended: &Cell<bool>,
        cx: &mut Context<'_>,
    ) -> Result<Poll<()>, V1ConnectionErrorOf<P>>;
}

impl<T, P, S, R> FillWith<T, P, S, ()> for R
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf,
    FeedbackSummaryOf<T, P>: 'static,
    R: SendPathPhases<T, P, S>,
{
    fn fill_with(
        &mut self,
        _: &mut (),
        batch: &mut DatagramBatchOf<T, P, S>,
        ended: &Cell<bool>,
        cx: &mut Context<'_>,
    ) -> Result<Poll<()>, V1ConnectionErrorOf<P>> {
        self.fill_batch(batch, ended, cx)
    }
}

fn poll_datagrams<T, P, S, Ie, A>(
    needs: &mut impl FillWith<T, P, S, A>,
    application: &mut A,
    fill: &mut FillState<T, P, S>,
    cx: &mut Context<'_>,
) -> Poll<bool>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf,
    FeedbackSummaryOf<T, P>: 'static,
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let FillState {
        batch,
        sealed_after_retry,
        closing,
        ended,
    } = fill;
    let Some(SendPathState {
        retried,
        role,
        now,
        has_send_side,
    }) = needs.send_state()
    else {
        return Poll::Ready(false);
    };
    if !batch.is_empty() {
        needs.take_back_charges(batch);
    }
    if *ended {
        // The path's own datagram carried its PATH_ABANDON, and nothing is
        // sealed on the path after it (RFC 10069 §3.4). The datagrams sealed
        // up to and including that one still go to the link, whether or not
        // the send side has ended since; a closing connection sends nothing
        // more on the path.
        if !batch.is_empty()
            && !matches!(role, LinkPathRoleKind::Closing | LinkPathRoleKind::Draining)
        {
            return Poll::Ready(true);
        }
        if !*closing && !batch.is_empty() {
            needs.give_up(batch.take_accepted(usize::MAX), now, None);
        }
        return Poll::Ready(false);
    }
    if !has_send_side {
        // The batch's datagrams carry the abandoned path's connection IDs.
        // Close copies have nothing to hand back; packets go back as unsent.
        if !*closing && !batch.is_empty() {
            needs.give_up(batch.take_accepted(usize::MAX), now, None);
        }
        return Poll::Ready(false);
    }
    if retried != *sealed_after_retry {
        // Retry has already removed the previous batch's records.
        drop(batch.take_accepted(usize::MAX));
        *sealed_after_retry = retried;
    }
    match role {
        LinkPathRoleKind::Draining => Poll::Ready(false),
        LinkPathRoleKind::Closing => {
            if !*closing && !batch.is_empty() {
                needs.give_up(batch.take_accepted(usize::MAX), now, None);
                needs.end_handover();
            }
            *closing = true;
            needs.seal_close(now);
            needs.fill_close_copies(batch, cx).map(|()| true)
        }
        _ => {
            let key_update = needs
                .prepare_keys(now)
                .map_err(|source| ConnectionError::AeadLimitReached { source });
            let filled = key_update
                .and_then(|()| needs.fill_with(application, batch, Cell::from_mut(ended), cx));
            let error = match filled {
                Ok(filled) => return filled.map(|()| true),
                Err(ConnectionError::NoViablePath) => {
                    let cause = || {
                        LocalCloseCause::Connection(v1_error::<P, Ie>(
                            ConnectionError::NoViablePath,
                        ))
                    };
                    match needs.wait_below_minimum(cause) {
                        // The connection now waits for a path, so the
                        // fill goes on: with its content capacity 0 the
                        // link path fills only what a PMTU probe sends,
                        // and the policy sees the limit's changes.
                        NoViablePathDecision::WaitUntil(_) => {
                            match needs.fill_with(application, batch, Cell::from_mut(ended), cx) {
                                Ok(filled) => return filled.map(|()| true),
                                // Not reached while the connection waits;
                                // stop the poll as the wait does.
                                Err(ConnectionError::NoViablePath) => {
                                    needs.end_filling_below_minimum(cx);
                                    return if batch.is_empty() {
                                        Poll::Pending
                                    } else {
                                        Poll::Ready(true)
                                    };
                                }
                                Err(error) => v1_error::<P, Ie>(error),
                            }
                        }
                        // Nothing more goes out, NO_VIABLE_PATH included.
                        NoViablePathDecision::CloseSilently => {
                            if needs.record_close(CloseReason::Local(Arc::new(cause()))) {
                                needs.notify_close();
                            }
                            needs.end_connection();
                            if !batch.is_empty() {
                                needs.give_up(batch.take_accepted(usize::MAX), now, None);
                                needs.end_handover();
                            }
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        NoViablePathDecision::Close => {
                            v1_error::<P, Ie>(ConnectionError::NoViablePath)
                        }
                    }
                }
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

/// The composition can expose one synchronous batch fill to the current
/// driver owner. A service that does not expose it uses the local fill.
#[doc(hidden)]
pub trait SendService<Q, T, P, S, C, I: Pos>: CallService<Q>
where
    Q: Composition,
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf,
    FeedbackSummaryOf<T, P>: 'static,
    C: Capability,
{
    fn send<'s, 'v: 's>(
        view: &'s mut View<'v, Cap<C>, I>,
        exchange: &'s mut SendExchange<T, P, S>,
    ) -> Option<ServiceWork<'s, 'v, Q>>;
}

impl<Q, T, P, S, C, I: Pos> SendService<Q, T, P, S, C, I> for NoService
where
    Q: Composition,
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf,
    FeedbackSummaryOf<T, P>: 'static,
    C: Capability,
{
    fn send<'s, 'v: 's>(
        _: &'s mut View<'v, Cap<C>, I>,
        _: &'s mut SendExchange<T, P, S>,
    ) -> Option<ServiceWork<'s, 'v, Q>> {
        None
    }
}

// Moves only between fills, never while the link borrows its outgoing bytes.
struct FillState<T, P, S>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf,
    FeedbackSummaryOf<T, P>: 'static,
{
    batch: DatagramBatchOf<T, P, S>,
    sealed_after_retry: bool,
    closing: bool,
    // Whether a written frame ended the path's sending.
    ended: bool,
}

impl<T, P, S> FillState<T, P, S>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf,
    FeedbackSummaryOf<T, P>: 'static,
{
    fn new(maximum: NonZeroUsize) -> Self {
        Self {
            batch: DatagramBatchOf::<T, P, S>::new(maximum),
            sealed_after_retry: false,
            closing: false,
            ended: false,
        }
    }
}

/// A single fill request. The call takes it back in the same loan, even if
/// the service declines it. No packet writer or link send is lent out.
#[doc(hidden)]
pub struct SendExchange<T, P, S>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf,
    FeedbackSummaryOf<T, P>: 'static,
{
    fill: FillState<T, P, S>,
    waker: Waker,
    // None asks for a fill. Some(Pending) records a real wait for a wake.
    answer: Option<Poll<bool>>,
}

impl<T, P, S> SendExchange<T, P, S>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf,
    FeedbackSummaryOf<T, P>: 'static,
{
    /// Fill at most once with the call's waker, recording even a pending result.
    pub fn process<Ie>(&mut self, phases: &mut impl SendPathPhases<T, P, S>)
    where
        P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    {
        self.process_with::<Ie, ()>(phases, &mut ());
    }

    /// Lend the selected components to the whole fill, including a second
    /// attempt below the minimum path capacity. The answer owns no borrow.
    pub fn process_with<Ie, A>(
        &mut self,
        phases: &mut impl FillWith<T, P, S, A>,
        application: &mut A,
    ) where
        P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    {
        if self.answer.is_none() {
            let mut cx = Context::from_waker(&self.waker);
            self.answer = Some(poll_datagrams::<T, P, S, Ie, A>(
                phases,
                application,
                &mut self.fill,
                &mut cx,
            ));
        }
    }
}

type ServiceOf<W> = <<W as CallFamily>::Q as Composition>::Service;

#[doc(hidden)]
#[call]
pub async fn send_path_with_needs<W, T, P, S, Ie, Needs>(host: &mut impl LentAccess<Family = W>)
where
    W: CallFamily<K = LinkPath<T, P>, C = SendLinkPathWithNeeds<T, P, S, Ie, Needs>>,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>,
    ServiceOf<W>: PacketMode,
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
    let mut fill = FillState::<T, P, S>::new(maximum);
    // How many datagrams of one filling the link has yet to answer for. Each
    // refusal makes room that the next filling uses, so the batch may never
    // empty: a link that refuses everything shows only in this count.
    let mut unanswered = 0;
    loop {
        let ready = poll_fn(|cx| {
            host.with(|mut driver| {
                if <ServiceOf<W> as PacketMode>::EXTERNAL {
                    let slot = driver.exchange();
                    let Some(exchange) = slot.take() else {
                        // The empty placeholder owns no storage. The driver
                        // polls us again before releasing this very loan.
                        *slot = Some(SendExchange {
                            fill: core::mem::replace(&mut fill, FillState::new(maximum)),
                            waker: cx.waker().clone(),
                            answer: None,
                        });
                        return Poll::Pending;
                    };
                    fill = exchange.fill;
                    if let Some(answer) = exchange.answer {
                        return answer;
                    }
                    // No service work, or no answer: fill locally once.
                }
                poll_datagrams::<T, P, S, Ie, ()>(driver.needs(), &mut (), &mut fill, cx)
            })
        })
        .await;
        if !ready {
            host.with(|mut driver| driver.needs().end_handover());
            return;
        }

        if unanswered == 0 {
            unanswered = fill.batch.len();
        }
        let handover = host
            .handover_batch::<S>(&mut fill.batch, fill.sealed_after_retry)
            .await;
        // Datagrams taken out before the handover are not answered for.
        unanswered = match handover {
            Handover::Skipped => unanswered.min(fill.batch.len()),
            Handover::Accepted => 0,
            Handover::Refused => (unanswered - 1).min(fill.batch.len()),
        };
        if handover == Handover::Refused && unanswered == 0 {
            host.pause_after_refusal::<S>(fill.closing).await;
        }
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
    Q::Service: PacketMode,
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
    type Exchange = SendExchange<T, P, S>;
    type Work = Self;

    fn start(_: &mut crate::kind::LinkPathBuildStartOf<T, P>) -> Self::Op {
        SendPathWithNeeds::new()
    }
}

// Select the service only at the position actually lent by this call's plan.
impl<Q, T, P, S, Ie, A, I: Pos> CallWork<Q, LinkPath<T, P>, Self, I>
    for SendLinkPathWithNeeds<T, P, S, Ie, A>
where
    Q: Composition<Priority = ConnectionPriority>,
    Q::Service: PacketMode + SendService<Q, T, P, S, A, I>,
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    S: 'static,
    Ie: 'static,
    A: Capability,
{
    fn work<'s, 'v: 's>(
        view: &'s mut CallView<'v, Q, LinkPath<T, P>, Self, I>,
        exchange: &'s mut Option<<Self as CallKind<Q, LinkPath<T, P>>>::Exchange>,
    ) -> Option<ServiceWork<'s, 'v, Q>> {
        let exchange = exchange.as_mut()?;
        <Q::Service as SendService<Q, T, P, S, A, I>>::send(view, exchange)
    }
}
