//! Wait for the next input owned by a logical path's receiving call.

use core::{
    future::poll_fn,
    task::{Poll, Waker},
};

use nitori_call::{LentAccess, call};
use nitori_driver::call::{CallFamily, CallView, Composition, LoanHost, LoanNeeds};
use sakuya_datagram_routing_v1::claim::{
    candidate::{DatagramClaimAccess, DatagramClaimAttempt, DatagramClaimOutcome},
    delivery::DatagramDelivery,
    route_match::DatagramRouteMatchInfo,
};
use sakuya_link::Link;
use sakuya_wire_v1::connection_id::ConnectionIdLength;

use crate::{
    clock::ConnectionChoices,
    error::ConnectionErrorsOf,
    kind::{ConnectionPriority, LogicalPath},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{Choices, MakerChoices, input::short_dcid_len, receive::ReceivedPacket},
};

use super::super::CandidateOf;
use super::{DatagramOf, HeldInput, LogicalPathDatagramReceiver, NextInput, PathInput};

/// A candidate held by the selected receiver.
#[doc(hidden)]
pub type ReceiveCandidate<T> = CandidateOf<
    <T as ConnectionChoices>::Link,
    <<T as MakerChoices>::Receiver as LogicalPathDatagramReceiver<
        <T as ConnectionChoices>::Link,
    >>::Handoff,
    <<T as MakerChoices>::Receiver as LogicalPathDatagramReceiver<
        <T as ConnectionChoices>::Link,
    >>::ClaimLock,
>;

/// The datagram crossing the receive call's claim boundary.
#[doc(hidden)]
pub type ReceiveDatagram<T> = DatagramOf<<T as ConnectionChoices>::Link>;

/// The protected packet held by the receive call.
#[doc(hidden)]
pub type ReceivePacket<T> = ReceivedPacket<
    <<T as ConnectionChoices>::Link as Link>::Payload,
    <T as ConnectionChoices>::Link,
>;

/// The next input no other path can take, or a datagram paused on a request.
#[allow(clippy::large_enum_variant)] // the owned payload stays on the receiving call's stack
pub enum NextOwnedInput<L: Link> {
    /// The receiving call can resume after its structural requests.
    Stopped,
    /// A path validation concluded while the receiving call was waiting.
    Validation,
    /// A packet in the held queue whose receive keys may now be available.
    Packet(ReceivedPacket<L::Payload, L>),
    /// One datagram and the short-header destination CID length for its route.
    Datagram(DatagramOf<L>, ConnectionIdLength),
}

enum Wake<R, C> {
    Reset,
    Handled(R),
    Candidate(C),
}

/// The short, independent stages for taking ownership of a routed datagram.
#[doc(hidden)]
pub trait ReceiveQueuePhases<T: Choices> {
    fn reset_received(&mut self, waker: &Waker) -> bool;
    fn drain_for_reset(&mut self);
    fn validation_ready(&mut self, waker: &Waker) -> bool;
    fn poll_input(
        &mut self,
        cx: &mut core::task::Context<'_>,
    ) -> Poll<NextInput<T::Link, T::Receiver>>;
    fn judge<'a>(
        &mut self,
        access: DatagramClaimAccess<'a, DatagramOf<T::Link>>,
        route: &DatagramRouteMatchInfo<<T::Link as Link>::Local>,
    ) -> DatagramClaimOutcome<'a, (), (), DatagramOf<T::Link>>;
    fn hold_candidate(&mut self, input: ReceiveCandidate<T>);
}

/// Consume a validation notification or record the call's current waker.
#[doc(hidden)]
pub fn check_queued_validation<T: Choices>(queue: &mut PathInput<T>, waker: &Waker) -> bool {
    if core::mem::take(&mut queue.validation_changed) {
        return true;
    }
    match &mut queue.waiting_for_validation {
        Some(slot) => slot.clone_from(waker),
        slot @ None => *slot = Some(waker.clone()),
    }
    false
}

/// Take the next owned input at receive priority, claiming a competing
/// datagram only when its route and current packet protection allow it.
#[call]
pub async fn receive_next_owned<W, T, P>(
    host: &mut impl LentAccess<Family = W>,
) -> NextOwnedInput<T::Link>
where
    W: CallFamily<K = LogicalPath<T, P>>,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>,
    for<'a> CallView<
        'a,
        <W as CallFamily>::Q,
        <W as CallFamily>::K,
        <W as CallFamily>::C,
        <W as CallFamily>::KP,
    >: ReceiveQueuePhases<T>,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    <T::Link as Link>::Payload: AsRef<[u8]>,
{
    host.receive_owned_with(|_, input| input).await
}

/// Use an input under the loan that made it available, when it is already owned.
#[call]
pub(super) async fn receive_owned_with<W, T, P, R, H>(
    host: &mut impl LentAccess<Family = W>,
    mut handle: H,
) -> R
where
    H: for<'a> FnMut(
        &mut CallView<
            'a,
            <W as CallFamily>::Q,
            <W as CallFamily>::K,
            <W as CallFamily>::C,
            <W as CallFamily>::KP,
        >,
        NextOwnedInput<T::Link>,
    ) -> R,
    W: CallFamily<K = LogicalPath<T, P>>,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>,
    for<'a> CallView<
        'a,
        <W as CallFamily>::Q,
        <W as CallFamily>::K,
        <W as CallFamily>::C,
        <W as CallFamily>::KP,
    >: ReceiveQueuePhases<T>,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    <T::Link as Link>::Payload: AsRef<[u8]>,
{
    host.with(|mut driver| driver.set_wake_priority(ConnectionPriority::Receive));
    loop {
        let wake = poll_fn(|cx| {
            host.with(|mut driver| {
                let phases = driver.needs();
                if phases.reset_received(cx.waker()) {
                    phases.drain_for_reset();
                    return Poll::Ready(Wake::Reset);
                }
                if phases.validation_ready(cx.waker()) {
                    return Poll::Ready(Wake::Handled(handle(phases, NextOwnedInput::Validation)));
                }
                let input = match core::task::ready!(phases.poll_input(cx)) {
                    NextInput::Stopped => NextOwnedInput::Stopped,
                    NextInput::Held(HeldInput::Packet(packet)) => NextOwnedInput::Packet(packet),
                    NextInput::First(datagram, dcid_len) => {
                        NextOwnedInput::Datagram(datagram, dcid_len)
                    }
                    NextInput::Delivery(DatagramDelivery::Exclusive(delivery)) => {
                        let (datagram, route) = delivery.consume();
                        NextOwnedInput::Datagram(datagram.into_inner(), short_dcid_len(&route))
                    }
                    NextInput::Held(HeldInput::Candidate(candidate))
                    | NextInput::Delivery(DatagramDelivery::Competing(candidate)) => {
                        return Poll::Ready(Wake::Candidate(candidate));
                    }
                };
                Poll::Ready(Wake::Handled(handle(phases, input)))
            })
        })
        .await;
        let candidate = match wake {
            Wake::Reset => {
                host.with(|mut driver| driver.settle(ConnectionPriority::Receive))
                    .await;
                continue;
            }
            Wake::Handled(result) => return result,
            Wake::Candidate(candidate) => candidate,
        };
        let result = candidate
            .try_exclusive(|access, route| {
                host.with(|mut driver| driver.needs().judge(access, route))
            })
            .await;
        match result {
            DatagramClaimAttempt::Claimed(delivery, ())
            | DatagramClaimAttempt::Exclusive(delivery) => {
                let (datagram, route) = delivery.consume();
                let input = NextOwnedInput::Datagram(datagram.into_inner(), short_dcid_len(&route));
                return host.with(|mut driver| handle(driver.needs(), input));
            }
            DatagramClaimAttempt::Unclaimed(candidate) => host.with(|mut driver| {
                driver.needs().hold_candidate(candidate);
            }),
            DatagramClaimAttempt::Abandoned(()) | DatagramClaimAttempt::ClaimedElsewhere => {}
        }
    }
}

/// Keep a rejected contender until its first packet's keys are available.
#[doc(hidden)]
pub fn hold_receive_candidate<T: Choices>(
    queue: &mut PathInput<T>,
    candidate: ReceiveCandidate<T>,
) {
    queue.hold(HeldInput::Candidate(candidate));
}
