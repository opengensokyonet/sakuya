//! Wait for the next input owned by a logical path's receiving call.

use core::{
    future::poll_fn,
    task::{Poll, Waker},
};

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, LoanHost, LoanNeeds},
    driver::{ScopedNeed, ScopedOperation},
};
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
#[cfg(feature = "test-util")]
use super::PathInput;
use super::{DatagramOf, HeldInput, LogicalPathDatagramReceiver, NextInput};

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
#[cfg(feature = "test-util")]
pub type ReceiveDatagram<T> = DatagramOf<<T as ConnectionChoices>::Link>;

/// The protected packet held by the receive call.
#[doc(hidden)]
#[cfg(feature = "test-util")]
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

#[allow(clippy::large_enum_variant)] // the input is kept on this call's stack
enum Wake<L: Link, R: LogicalPathDatagramReceiver<L>> {
    Reset,
    Validation,
    Input(NextInput<L, R>),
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
#[cfg(feature = "test-util")]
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
pub async fn receive_next_owned<W, T, P, Plan>(
    host: &mut impl LentAccess<Family = W>,
) -> NextOwnedInput<T::Link>
where
    W: CallFamily<K = LogicalPath<T, P>>,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>,
    <W as CallFamily>::C: CallKind<
            <W as CallFamily>::Q,
            <W as CallFamily>::K,
            Needs = ScopedNeed<<W as CallFamily>::Q, LogicalPath<T, P>, Plan>,
        >,
    Plan: for<'a> ScopedOperation<
            <W as CallFamily>::Q,
            LogicalPath<T, P>,
            View<'a>: ReceiveQueuePhases<T>,
        > + 'static,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    <T::Link as Link>::Payload: AsRef<[u8]>,
{
    host.with(|mut driver| driver.set_wake_priority(ConnectionPriority::Receive));
    loop {
        let next = poll_fn(|cx| {
            host.with(|mut driver| {
                let phases = driver.needs();
                if phases.reset_received(cx.waker()) {
                    phases.drain_for_reset();
                    return Poll::Ready(Wake::Reset);
                }
                if phases.validation_ready(cx.waker()) {
                    return Poll::Ready(Wake::Validation);
                }
                phases.poll_input(cx).map(Wake::Input)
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
                host.with(|mut driver| driver.needs().judge(access, route))
            })
            .await;
        match result {
            DatagramClaimAttempt::Claimed(delivery, ())
            | DatagramClaimAttempt::Exclusive(delivery) => {
                let (datagram, route) = delivery.consume();
                return NextOwnedInput::Datagram(datagram.into_inner(), short_dcid_len(&route));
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
#[cfg(feature = "test-util")]
pub fn hold_receive_candidate<T: Choices>(
    queue: &mut PathInput<T>,
    candidate: ReceiveCandidate<T>,
) {
    queue.hold(HeldInput::Candidate(candidate));
}

/// The independent loans used by the logical path's receive queue.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_receive_queue {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        /// The children of the receive call's selected logical path.
        pub struct ReceiveLinkRoles<'a> {
            links: ::nitori_driver::structure::ChildRef<
                'a,
                ::nitori_driver::structure::SlotVec<$crate::clock::LinkIdOf<$choices>>,
                $crate::kind::LinkPath<$choices, $parts>,
                ::nitori_driver::call::PartsOf<$q>,
            >,
        }

        impl ReceiveLinkRoles<'_> {
            /// Read the current role of the matching link, if its path is built.
            pub fn matching(
                &self,
                over: &$crate::clock::LinkIdOf<$choices>,
            ) -> Option<$crate::role::LinkPathRole<$crate::clock::InstantOf<$choices>>> {

                Some(self.links.get(self.links.find(over)?)?.data.role)
            }
        }

        $($callback)+! { $($state)* => [
            scoped [ReadReceiveReset] [$crate::v1::input::driver::ResetSignal<'a>]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, _context| {
                    let root = root.into_parts();
                    use ::nitori_driver::driver::child_key_step;
                    type Root = $crate::kind::Connection<$choices, $parts>;
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let key = child_key_step::<Root, Path, _>(at.route())?.key;
                    let ::nitori_driver::nitori_hetero::list_pat![_, _, paths] = root.children.into_read();
                    let path = paths.get(paths.find(key)?)?;
                    Some($crate::v1::input::driver::ResetSignal { signal: &path.data.reset_signal })
                }
            }
            scoped [HasReceiveResetPaths] [bool] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, _at, _context| {
                    use ::nitori_driver::driver::child_storage_ref;
                    type Root = $crate::kind::Connection<$choices, $parts>;
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    type Link = $crate::kind::LinkPath<$choices, $parts>;
                    Some(child_storage_ref::<Root, Path, _, _>(&root).iter().any(|(_, path)| {
                        child_storage_ref::<Path, Link, _, _>(path)
                            .iter().any(|(_, link)| {
                                !matches!(link.data.role, $crate::role::LinkPathRole::Draining(_))
                            })
                    }))
                }
            }
            scoped [BorrowReceiveQueue] [&'a mut $crate::v1::input::driver::PathInput<$choices>]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(view.path_input)
                }
            }
            scoped [PollReceiveQueue] [::nitori_driver::need::View<'a,
                $crate::v1::input::driver::PollPathInput<$choices, $parts>,
                ::nitori_driver::need::EmptyPos,
            >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(::nitori_driver::nitori_hetero::list![
                        view.path_input,
                        &*view.parent.initial_keys,
                        &*view.parent.handshake_keys,
                        &*view.parent.keys,
                        &*view.parent.own_zero_rtt_keys,
                        view.parent.events,
                    ])
                }
            }
            scoped [JudgeReceiveQueueCandidate] [::nitori_driver::need::View<'a,
                $crate::v1::input::driver::JudgeCandidateNeeds<$choices>,
                ::nitori_driver::need::EmptyPos,
            >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(::nitori_driver::nitori_hetero::list![
                        &*view.parent.peer_handshake_connection_id,
                        &*view.parent.keys,
                        &*view.key_phase_numbers,
                        &*view.receive_journals,
                    ])
                }
            }
            scoped [ReadReceiveLinkRole] [ReceiveLinkRoles<'a>]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, _context| {
                    let root = root.into_parts();
                    use ::nitori_driver::driver::{child_key_step, child_storage_ref};
                    type Root = $crate::kind::Connection<$choices, $parts>;
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    type Link = $crate::kind::LinkPath<$choices, $parts>;
                    let key = child_key_step::<Root, Path, _>(at.route())?.key;
                    let ::nitori_driver::nitori_hetero::list_pat![_, _, paths] = root.children.into_read();
                    let path = paths.get(paths.find(key)?)?;
                    Some(ReceiveLinkRoles {
                        links: child_storage_ref::<Path, Link, _, _>(path),
                    })
                }
            }
        ] }
    };
}

/// Select the connection's closing phases from a declared logical-path batch.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_receive_close_phase {
    ($q:ty, $choices:ty, $parts:ty, $closing:ty) => {
        $crate::__v1_receive_close_phase!(@forward $q, $choices, $parts, ReceiveClosing, $closing);
    };
    (@forward $q:ty, $choices:ty, $parts:ty, $phase:ident, $root_phase:ty) => {
        /// A connection operation available from the receive call.
        pub struct $phase;

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for $phase
        {
            const DEPTH: usize = <$root_phase as ::nitori_driver::driver::PlanDepth<
                $q,
                $crate::kind::Connection<$choices, $parts>,
            >>::DEPTH
                + 1;
        }

        impl
            ::nitori_driver::driver::ScopedOperation<
                $q,
                $crate::kind::LogicalPath<$choices, $parts>,
            > for $phase
        {
            type View<'a> = <$root_phase as ::nitori_driver::driver::ScopedOperation<
                $q,
                $crate::kind::Connection<$choices, $parts>,
            >>::View<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                _: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::LogicalPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                <$root_phase as ::nitori_driver::driver::ScopedOperation<
                    $q,
                    $crate::kind::Connection<$choices, $parts>,
                >>::lend(
                    root,
                    &::nitori_driver::structure::KeyAddress::here(),
                    context,
                    f,
                )
            }
        }
    };
}

/// Implement the queue and outcome steps on a composition's declared receive loan.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_receive_queue {
    ($loan:ty, $choices:ty, $parts:ty) => {
        impl $crate::v1::input::driver::ReceiveQueuePhases<$choices> for $loan {
            fn reset_received(&mut self, waker: &::core::task::Waker) -> bool {
                self.reset_signal(|reset| reset.received(waker))
                    .expect("the receive call runs at a live logical path")
                    && self.reset_has_paths(|live| live).expect("the receive call has a connection")
            }

            fn drain_for_reset(&mut self) {
                self.closing(|mut closing| {
                    use $crate::v1::close::roles_driver::CloseDisposition;
                    if closing.write_reason(::sakuya_stream_v1::connection::CloseReason::StatelessReset) {
                        closing.notify_close();
                    }
                    closing.begin_draining();
                }).expect("the receive call has a connection");
            }

            fn validation_ready(&mut self, waker: &::core::task::Waker) -> bool {
                self.queue(|queue| $crate::v1::input::driver::check_queued_validation::<$choices>(queue, waker))
                    .expect("the receive call runs at a live logical path")
            }

            fn poll_input(&mut self, cx: &mut ::core::task::Context<'_>) -> ::core::task::Poll<
                $crate::v1::input::driver::NextInput<
                    <$choices as $crate::clock::ConnectionChoices>::Link,
                    <$choices as $crate::v1::MakerChoices>::Receiver,
                >,
            > {
                self.poll_queue(|queue| $crate::v1::input::driver::poll_path_input::<
                    $choices, $parts, ::nitori_driver::need::EmptyPos,
                >(queue, cx)).expect("the receive call runs at a live logical path")
            }

            fn judge<'a>(
                &mut self,
                access: ::sakuya_datagram_routing_v1::claim::candidate::DatagramClaimAccess<'a,
                    $crate::v1::input::driver::ReceiveDatagram<$choices>,
                >,
                route: &::sakuya_datagram_routing_v1::claim::route_match::DatagramRouteMatchInfo<
                    <<$choices as $crate::clock::ConnectionChoices>::Link as ::sakuya_link::Link>::Local,
                >,
            ) -> ::sakuya_datagram_routing_v1::claim::candidate::DatagramClaimOutcome<'a, (), (),
                $crate::v1::input::driver::ReceiveDatagram<$choices>,
            > {
                self.judge_candidate(|inputs| $crate::v1::input::driver::judge_candidate::<
                    $choices, ::nitori_driver::need::EmptyPos,
                >(inputs, access, route)).expect("the receive call runs at a live logical path")
            }

            fn hold_candidate(&mut self, candidate: $crate::v1::input::driver::ReceiveCandidate<$choices>) {
                self.queue(|queue| $crate::v1::input::driver::hold_receive_candidate::<$choices>(queue, candidate))
                    .expect("the receive call runs at a live logical path");
            }
        }

        impl $crate::v1::input::driver::ReceiveOutcomePhases<$choices, $parts> for $loan {
            fn receive_is_closing(&mut self) -> bool {
                self.close_written(|written| written).expect("the receive call has a connection")
            }

            fn report_drop(
                &mut self,
                at: $crate::clock::InstantOf<$choices>,
                level: ::sakuya_wire_v1::encryption_level::EncryptionLevel,
                reason: &$crate::v1::receive::DropReason,
            ) {
                self.events(|sink| $crate::v1::input::driver::report_receive_drop::<$choices, $parts>(
                    sink, at, level, reason,
                )).expect("the receive call has a connection");
            }

            fn hold_packet(&mut self, packet: $crate::v1::input::driver::ReceivePacket<$choices>) {
                self.queue(|queue| $crate::v1::input::driver::hold_packet(queue, packet))
                    .expect("the receive call runs at a live logical path");
            }

            fn write_receive_close(
                &mut self,
                reason: ::sakuya_stream_v1::connection::CloseReason<$crate::v1::CloseCauseOf<$choices, $parts>>,
            ) -> bool {
                self.closing(|mut closing| {
                    use $crate::v1::close::roles_driver::CloseDisposition;
                    closing.write_reason(reason)
                }).expect("the receive call has a connection")
            }

            fn notify_receive_close(&mut self) {
                self.closing(|mut closing| {
                    use $crate::v1::close::roles_driver::CloseDisposition;
                    closing.notify_close();
                }).expect("the receive call has a connection");
            }

            fn begin_receive_close(&mut self) {
                self.closing(|mut closing| {
                    use $crate::v1::close::roles_driver::CloseDisposition;
                    closing.begin_closing();
                }).expect("the receive call has a connection");
            }

            fn stop_input(&mut self) {
                self.queue($crate::v1::input::driver::stop_receive_input::<$choices>)
                    .expect("the receive call runs at a live logical path");
            }
        }
    };
}
