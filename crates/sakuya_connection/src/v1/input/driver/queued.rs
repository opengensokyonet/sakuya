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
    ($loan:ty, $q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            ReceiveResetInputs on Path: [SequentialNeeds<List![
                Ref<PathResetSignal>,
                Under<HandshakeConfirmation, Ref<LinkPathRole<InstantOf<Choices>>>>,
            ]>];
            ReceiveQueueInputs on Path: [SequentialNeeds<List![
                Mut<LogicalPathInput<<Choices as ConnectionChoices>::Link, <Choices as MakerChoices>::Receiver>>,
                List![
                    Mut<LogicalPathInput<<Choices as ConnectionChoices>::Link, <Choices as MakerChoices>::Receiver>>, Ref<InitialKeys<<Choices as StateMakerChoices>::Crypto>>, Ref<HandshakeKeys<<Choices as StateMakerChoices>::Crypto>>,
                    Ref<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>, Ref<OwnZeroRttKeysOf<Choices>>,
                    Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>,
                ],
                List![
                    Ref<PeerHandshakeConnectionId>, Ref<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>,
                    Ref<KeyPhaseNumbers>, Ref<PathReceiveJournals<InstantOf<Choices>>>,
                ],
            ]>];
            ReadReceiveLinkRole on Path: [Under<KeyPhaseNumbers, Ref<LinkPathRole<InstantOf<Choices>>>>];
            ReceiveObservationInputs on Path: [SequentialNeeds<List![
                Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
                Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>,
                Clock<ClockOf<Q>>,
                Mut<IdleTimeout<InstantOf<Choices>>>,
            ]>];
            ReadReceivePathKey on Path: [OwnKey<PathKey<Protocol>>];
        }
        impl $loan {
            fn queue<R>(
                &mut self,
                run: impl FnOnce(&mut $crate::v1::input::driver::PathInput<$choices>) -> R,
            ) -> R {
                self.lend::<ReceiveQueueInputs, _>(|steps| steps.next(run).0)
            }

            fn close_written<R>(
                &mut self,
                run: impl FnOnce(&$crate::v1::close::CloseReasonRecord<$crate::v1::CloseCauseOf<$choices, $parts>>) -> R,
            ) -> R {
                self.lend::<ReceiveObservationInputs, _>(|steps| steps.next(run).0)
            }

            fn events<R>(
                &mut self,
                run: impl FnOnce(&mut $crate::v1::events::ConnectionEventSink<$crate::v1::EventsOf<$choices, $parts>>) -> R,
            ) -> R {
                self.lend::<ReceiveObservationInputs, _>(|steps| steps.skip().next(run).0)
            }
        }

        impl $crate::v1::input::driver::ReceiveQueuePhases<$choices> for $loan {
            fn reset_received(&mut self, waker: &::core::task::Waker) -> bool {
                self.lend::<ReceiveResetInputs, _>(|steps| {
                    let (received, steps) = steps.next(|signal| {
                        $crate::v1::input::driver::ResetSignal { signal }.received(waker)
                    });
                    received && steps.next(|links| {
                        links.iter().any(|(_, role)| !matches!(**role, $crate::role::LinkPathRole::Draining(_)))
                    }).0
                })
            }

            fn drain_for_reset(&mut self) {
                self.closing(|mut closing| {
                    use $crate::v1::close::roles_driver::CloseDisposition;
                    if closing.write_reason(::sakuya_stream_v1::connection::CloseReason::StatelessReset) {
                        closing.notify_close();
                    }
                    closing.begin_draining();
                });
            }

            fn validation_ready(&mut self, waker: &::core::task::Waker) -> bool {
                self.queue(|queue| $crate::v1::input::driver::check_queued_validation::<$choices>(queue, waker))
            }

            fn poll_input(&mut self, cx: &mut ::core::task::Context<'_>) -> ::core::task::Poll<
                $crate::v1::input::driver::NextInput<
                    <$choices as $crate::clock::ConnectionChoices>::Link,
                    <$choices as $crate::v1::MakerChoices>::Receiver,
                >,
            > {
                self.lend::<ReceiveQueueInputs, _>(|steps| steps.skip().next(|queue| {
                    $crate::v1::input::driver::poll_path_input::<
                        $choices, $parts, ::nitori_driver::need::EmptyPos,
                    >(queue, cx)
                }).0)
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
                self.lend::<ReceiveQueueInputs, _>(|steps| steps.skip().skip().next(|inputs| {
                    $crate::v1::input::driver::judge_candidate::<
                        $choices, ::nitori_driver::need::EmptyPos,
                    >(inputs, access, route)
                }).0)
            }

            fn hold_candidate(&mut self, candidate: $crate::v1::input::driver::ReceiveCandidate<$choices>) {
                self.queue(|queue| $crate::v1::input::driver::hold_receive_candidate::<$choices>(queue, candidate));
            }
        }

        impl $crate::v1::input::driver::ReceiveOutcomePhases<$choices, $parts> for $loan {
            fn receive_is_closing(&mut self) -> bool {
                self.close_written(|record| record.is_written())
            }

            fn report_drop(
                &mut self,
                at: $crate::clock::InstantOf<$choices>,
                level: ::sakuya_wire_v1::encryption_level::EncryptionLevel,
                reason: &$crate::v1::receive::DropReason,
            ) {
                self.events(|sink| $crate::v1::input::driver::report_receive_drop::<$choices, $parts>(
                    sink, at, level, reason,
                ));
            }

            fn hold_packet(&mut self, packet: $crate::v1::input::driver::ReceivePacket<$choices>) {
                self.queue(|queue| $crate::v1::input::driver::hold_packet(queue, packet));
            }

            fn write_receive_close(
                &mut self,
                reason: ::sakuya_stream_v1::connection::CloseReason<$crate::v1::CloseCauseOf<$choices, $parts>>,
            ) -> bool {
                self.closing(|mut closing| {
                    use $crate::v1::close::roles_driver::CloseDisposition;
                    closing.write_reason(reason)
                })
            }

            fn notify_receive_close(&mut self) {
                self.closing(|mut closing| {
                    use $crate::v1::close::roles_driver::CloseDisposition;
                    closing.notify_close();
                });
            }

            fn begin_receive_close(&mut self) {
                self.closing(|mut closing| {
                    use $crate::v1::close::roles_driver::CloseDisposition;
                    closing.begin_closing();
                });
            }

            fn stop_input(&mut self) {
                self.queue($crate::v1::input::driver::stop_receive_input::<$choices>);
            }
        }
    };
}
