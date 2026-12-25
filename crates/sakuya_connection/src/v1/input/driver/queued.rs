//! Wait for the next input owned by a logical path's receiving call.

use core::{
    future::poll_fn,
    task::{Poll, Waker},
};

use nitori_call::{LentAccess, call};
use nitori_driver::call::{CallFamily, CallView, Composition, LoanHost, LoanNeeds};
use sakuya_datagram_routing_v1::claim::finish::UnclaimedHandoff;
use sakuya_link::Link;
use sakuya_wire_v1::{
    connection_id::StatelessResetToken,
    header::{V1, VersionRecognizer},
};

use crate::{
    clock::{ConnectionChoices, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{ConnectionPriority, LogicalPath},
    protocol::{ProtocolList, VersionOf, VersionRecognizerOf},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{Choices, MakerChoices, Part, input::LogicalPathInput, receive::ReceivedPacket},
};

use super::super::{BoxedDeliveryOf, DatagramOf, StoppedDatagram};
use super::{HandoffOf, HeldInput, LogicalPathDatagramReceiver, NextInput};

/// A datagram the selected receiver holds, moved out of its receive area
/// with its candidate, until the 1-RTT receive keys come.
#[doc(hidden)]
pub type ReceiveBoxedDelivery<T> = BoxedDeliveryOf<
    <T as ConnectionChoices>::Link,
    <<T as MakerChoices>::Receiver as LogicalPathDatagramReceiver<
        <T as ConnectionChoices>::Link,
    >>::Handoff,
>;

/// The datagram crossing the receive call's claim boundary.
#[doc(hidden)]
pub type ReceiveDatagram<T> = DatagramOf<<T as ConnectionChoices>::Link>;

/// The protected packet held by the receive call, which owns its bytes.
#[doc(hidden)]
pub type ReceivePacket<T, P = ::nitori_driver::nitori_hetero::List![Part]> =
    ReceivedPacket<Box<[u8]>, <T as ConnectionChoices>::Link, VersionOf<P>>;

/// The next input of a logical path of the choices `T`.
#[doc(hidden)]
pub type ReceiveOwnedInput<T, P = ::nitori_driver::nitori_hetero::List![Part]> =
    NextOwnedInput<<T as ConnectionChoices>::Link, HandoffOf<T>, VersionRecognizerOf<P>>;

/// The next input no other path can take, or a datagram paused on a request.
///
/// `H` is the handoff of the routing domain.
#[allow(clippy::large_enum_variant)] // the datagram stays on the receiving call's stack
pub enum NextOwnedInput<L: Link, H: UnclaimedHandoff<DatagramOf<L>>, R: VersionRecognizer = V1> {
    /// A path validation concluded while the receiving call was waiting.
    Validation,
    /// A packet in the held queue whose receive keys may now be available.
    Packet(ReceivedPacket<Box<[u8]>, L, R::Version>),
    /// One datagram to receive, claimed or of the first flight, with the
    /// short-header destination CID length for its route.
    Datagram(StoppedDatagram<L, H, R>),
}

enum Wake<R> {
    Reset,
    Handled(R),
}

/// The short, independent stages for taking ownership of a routed datagram.
#[doc(hidden)]
pub trait ReceiveQueuePhases<
    T: Choices,
    P: ProtocolList = ::nitori_driver::nitori_hetero::List![Part],
>
{
    fn reset_received(&mut self, waker: &Waker) -> bool;
    fn drain_for_reset(&mut self);
    fn validation_ready(&mut self, waker: &Waker) -> bool;
    fn poll_input(
        &mut self,
        cx: &mut core::task::Context<'_>,
    ) -> Poll<NextInput<T::Link, T::Receiver, VersionOf<P>>>;
    /// Judges the oldest record taken out of the receive area: the
    /// datagram, when it is claimed.
    fn take_delivery(&mut self) -> Option<ReceiveOwnedInput<T, P>>;
    /// Checks a datagram that arrived over `over` and ends in `tail`, whose
    /// first packet did not open, for a stateless reset: the target of a
    /// token found, of this connection or another of the peer's, is told.
    fn check_stateless_reset(&mut self, over: &LinkIdOf<T>, tail: &StatelessResetToken);
    /// Judges a datagram held for the 1-RTT receive keys and released: the
    /// datagram, when it is claimed.
    fn take_held_candidate(
        &mut self,
        held: ReceiveBoxedDelivery<T>,
    ) -> Option<ReceiveOwnedInput<T, P>>;
}

/// Consume a validation notification or record the call's current waker.
#[doc(hidden)]
pub fn check_queued_validation<T: Choices, V>(
    queue: &mut LogicalPathInput<T::Link, T::Receiver, V>,
    waker: &Waker,
) -> bool {
    if core::mem::take(&mut queue.validation_changed) {
        return true;
    }
    match &mut queue.waiting_for_validation {
        Some(slot) => slot.clone_from(waker),
        slot @ None => *slot = Some(waker.clone()),
    }
    false
}

/// Take the next owned input at receive priority: a datagram delivered or
/// released is taken when the logical path claims it, and the next input is
/// looked for otherwise.
#[call]
pub async fn receive_next_owned<W, T, P>(
    host: &mut impl LentAccess<Family = W>,
) -> ReceiveOwnedInput<T, P>
where
    W: CallFamily<K = LogicalPath<T, P>>,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>,
    for<'a> CallView<
        'a,
        <W as CallFamily>::Q,
        <W as CallFamily>::K,
        <W as CallFamily>::C,
        <W as CallFamily>::KP,
    >: ReceiveQueuePhases<T, P>,
    T: Choices<Clock: 'static>,
    P: ProtocolList + LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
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
        ReceiveOwnedInput<T, P>,
    ) -> R,
    W: CallFamily<K = LogicalPath<T, P>>,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>,
    for<'a> CallView<
        'a,
        <W as CallFamily>::Q,
        <W as CallFamily>::K,
        <W as CallFamily>::C,
        <W as CallFamily>::KP,
    >: ReceiveQueuePhases<T, P>,
    T: Choices<Clock: 'static>,
    P: ProtocolList + LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    host.with(|mut driver| driver.set_wake_priority(ConnectionPriority::Receive));
    loop {
        let wake = poll_fn(|cx| {
            host.with(|mut driver| {
                let phases = driver.needs();
                loop {
                    if phases.reset_received(cx.waker()) {
                        phases.drain_for_reset();
                        return Poll::Ready(Wake::Reset);
                    }
                    if phases.validation_ready(cx.waker()) {
                        return Poll::Ready(Wake::Handled(handle(
                            phases,
                            NextOwnedInput::Validation,
                        )));
                    }
                    let input = match core::task::ready!(phases.poll_input(cx)) {
                        NextInput::Held(HeldInput::Packet(packet)) => {
                            NextOwnedInput::Packet(packet)
                        }
                        NextInput::First(datagram, dcid_len) => {
                            NextOwnedInput::Datagram(StoppedDatagram::first_for(
                                datagram,
                                dcid_len,
                                VersionRecognizerOf::<P>::default(),
                            ))
                        }
                        NextInput::Delivery => match phases.take_delivery() {
                            Some(input) => input,
                            None => continue,
                        },
                        NextInput::Held(HeldInput::Candidate(held)) => {
                            match phases.take_held_candidate(held) {
                                Some(input) => input,
                                None => continue,
                            }
                        }
                    };
                    return Poll::Ready(Wake::Handled(handle(phases, input)));
                }
            })
        })
        .await;
        match wake {
            Wake::Reset => {
                host.with(|mut driver| driver.settle(ConnectionPriority::Receive))
                    .await;
            }
            Wake::Handled(result) => return result,
        }
    }
}
