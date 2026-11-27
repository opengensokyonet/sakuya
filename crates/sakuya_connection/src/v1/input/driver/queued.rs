//! Wait for the next input owned by a logical path's receiving call.

use core::future::poll_fn;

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
    kind::{ConnectionPriority, LogicalPath},
    share::LogicalPathKeys,
    v1::{Choices, EventsOf, events::PacketEvents, input::short_dcid_len, receive::ReceivedPacket},
};

use super::{
    DatagramOf, HeldInput, JudgeCandidateNeeds, NextInput, PathInput, PollPathInput,
    judge_candidate, poll_path_input,
};

/// The next input no other path can take, or a datagram paused on a request.
#[allow(clippy::large_enum_variant)] // the owned payload stays on the receiving call's stack
pub enum NextOwnedInput<L: Link> {
    /// The receiving call can resume after its structural requests.
    Stopped,
    /// A packet in the held queue whose receive keys may now be available.
    Packet(ReceivedPacket<L::Payload, L>),
    /// One datagram and the short-header destination CID length for its route.
    Datagram(DatagramOf<L>, ConnectionIdLength),
}

type Input<T, P> = Plus<HList![PollPathInput<T, P>, JudgeCandidateNeeds<T>, Mut<PathInput<T>>]>;

/// The queue and keys needed to claim an input, followed by the receiving
/// operation's other needs.
pub type ReceiveLoopNeeds<T, P, Rest> = Plus<HList![Input<T, P>, Rest]>;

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
    T: Choices,
    P: LogicalPathKeys + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    <T::Link as Link>::Payload: AsRef<[u8]>,
    Rest: Need,
{
    host.with(|mut driver| driver.set_wake_priority(ConnectionPriority::Receive));
    loop {
        let next = poll_fn(|cx| {
            host.with(|mut driver| {
                poll_path_input::<T, P, EmptyPos>(
                    driver
                        .needs()
                        .take::<Input<T, P>, _>()
                        .take::<PollPathInput<T, P>, _>(),
                    cx,
                )
            })
        })
        .await;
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
