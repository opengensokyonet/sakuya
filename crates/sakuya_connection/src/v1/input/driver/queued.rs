//! Wait for the next input owned by a logical path's receiving call.

use core::{future::poll_fn, task::Poll};

use frunk_core::HList;
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, LoanHost, LoanNeeds},
    need::{EmptyPos, Mut, Need, Plus},
};
use sakuya_datagram_routing_v1::claim::{
    candidate::DatagramClaimAttempt, delivery::DatagramDelivery,
};
use sakuya_link::Link;
use sakuya_wire_v1::connection_id::ConnectionIdLength;

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    kind::{ConnectionPriority, LogicalPath},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{Choices, EventsOf, events::PacketEvents, input::short_dcid_len, receive::ReceivedPacket},
};

use super::{
    DatagramOf, HeldInput, JudgeCandidateNeeds, LogicalPathDatagramReceiver, NextInput, PathInput,
    PollPathInput, ReceiveStatelessReset, judge_candidate, poll_path_input,
    receive_stateless_reset,
};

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

#[allow(clippy::large_enum_variant)] // the input is kept on this call's stack
enum Wake<L: Link, R: LogicalPathDatagramReceiver<L>> {
    Reset,
    Validation,
    Input(NextInput<L, R>),
}

type Input<T, P> = Plus<HList![PollPathInput<T, P>, JudgeCandidateNeeds<T>, Mut<PathInput<T>>]>;

/// The reset check and keys needed to claim an input, followed by the
/// receiving operation's other needs.
pub type ReceiveLoopNeeds<T, P, Rest> =
    Plus<HList![ReceiveStatelessReset<T, P>, Input<T, P>, Rest]>;

/// Take the next owned input at receive priority, claiming a competing
/// datagram only when its route and current packet protection allow it.
#[call]
pub async fn receive_next_owned<W, T, P, Rest>(
    host: &mut impl LentAccess<Family = W>,
) -> NextOwnedInput<T::Link>
where
    W: CallFamily<K = LogicalPath<T, P>>,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>,
    <W as CallFamily>::C:
        CallKind<<W as CallFamily>::Q, <W as CallFamily>::K, Needs = ReceiveLoopNeeds<T, P, Rest>>,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    <T::Link as Link>::Payload: AsRef<[u8]>,
    Rest: Need,
{
    receive_next_owned_in::<T, P, Rest, _>(host).await
}

async fn receive_next_owned_in<T, P, Rest, A>(host: &mut A) -> NextOwnedInput<T::Link>
where
    A: LentAccess,
    A::Family: CallFamily<K = LogicalPath<T, P>>,
    <A::Family as CallFamily>::Q: Composition<Priority = ConnectionPriority>,
    <A::Family as CallFamily>::C: CallKind<
            <A::Family as CallFamily>::Q,
            <A::Family as CallFamily>::K,
            Needs = ReceiveLoopNeeds<T, P, Rest>,
        >,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    <T::Link as Link>::Payload: AsRef<[u8]>,
    Rest: Need,
{
    host.with(|mut driver| driver.set_wake_priority(ConnectionPriority::Receive));
    loop {
        let next = poll_fn(|cx| {
            host.with(|mut driver| {
                if receive_stateless_reset::<T, P, _>(
                    driver.needs().take::<ReceiveStatelessReset<T, P>, _>(),
                    cx.waker(),
                ) {
                    return Poll::Ready(Wake::Reset);
                }
                let mut input = driver.needs().take::<Input<T, P>, _>();
                let queue = input.take::<Mut<PathInput<T>>, _>();
                if core::mem::take(&mut queue.validation_changed) {
                    return Poll::Ready(Wake::Validation);
                }
                match &mut queue.waiting_for_validation {
                    Some(waker) => waker.clone_from(cx.waker()),
                    slot @ None => *slot = Some(cx.waker().clone()),
                }
                poll_path_input::<T, P, EmptyPos>(input.take::<PollPathInput<T, P>, _>(), cx)
                    .map(Wake::Input)
            })
        })
        .await;
        let next = match next {
            Wake::Reset => {
                host.with(|mut driver| driver.settle(ConnectionPriority::Receive))
                    .await;
                continue;
            }
            Wake::Validation => return NextOwnedInput::Validation,
            Wake::Input(next) => next,
        };
        let candidate = match next {
            NextInput::Stopped => return NextOwnedInput::Stopped,
            NextInput::Held(HeldInput::Packet(packet)) => return NextOwnedInput::Packet(packet),
            NextInput::First(datagram, dcid_len) => {
                return NextOwnedInput::Datagram(datagram, dcid_len);
            }
            NextInput::Delivery(DatagramDelivery::Exclusive(delivery)) => {
                let (datagram, route) = delivery.consume();
                return NextOwnedInput::Datagram(datagram.into_inner(), short_dcid_len(&route));
            }
            NextInput::Held(HeldInput::Candidate(candidate))
            | NextInput::Delivery(DatagramDelivery::Competing(candidate)) => candidate,
        };
        let result = candidate
            .try_exclusive(|access, route| {
                host.with(|mut driver| {
                    judge_candidate::<T, EmptyPos>(
                        driver
                            .needs()
                            .take::<Input<T, P>, _>()
                            .take::<JudgeCandidateNeeds<T>, _>(),
                        access,
                        route,
                    )
                })
            })
            .await;
        match result {
            DatagramClaimAttempt::Claimed(delivery, ())
            | DatagramClaimAttempt::Exclusive(delivery) => {
                let (datagram, route) = delivery.consume();
                return NextOwnedInput::Datagram(datagram.into_inner(), short_dcid_len(&route));
            }
            DatagramClaimAttempt::Unclaimed(candidate) => host.with(|mut driver| {
                driver
                    .needs()
                    .take::<Input<T, P>, _>()
                    .take::<Mut<PathInput<T>>, _>()
                    .hold(HeldInput::Candidate(candidate));
            }),
            DatagramClaimAttempt::Abandoned(()) | DatagramClaimAttempt::ClaimedElsewhere => {}
        }
    }
}
