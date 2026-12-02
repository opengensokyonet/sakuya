//! Borrow a logical path's input queue and wake it when receive keys change.

use core::marker::PhantomData;

use nitori_driver::{
    need::{Mut, Need, Pos, View},
    react::Reaction,
};

use crate::v1::{
    Choices, MakerChoices,
    component_events::{
        KeysDiscarded, KeysInstalled, PathValidationConcluded,
        level::{Handshake, Initial, OneRtt, ZeroRtt},
    },
};

pub use super::next_input::NextInput;
use super::{DatagramOf, HeldInput, LogicalPathDatagramReceiver, LogicalPathInput};

#[cfg(feature = "test-util")]
use super::{ReceivableLevels, first_packet_opens, report_first_flight};
#[cfg(feature = "test-util")]
use crate::{
    clock::{ConnectionChoices, InstantOf},
    v1::{
        EventsOf, OwnZeroRttKeysOf,
        common_choices::CommonSide,
        connection_ids::PeerHandshakeConnectionId,
        events::{ConnectionEventSink, PacketEvents},
        key_phase::KeyPhaseNumbers,
        keys::{HandshakeKeys, InitialKeys, OneRttKeys},
        long_header_claim::long_header_belongs,
        receive::{
            LevelReceiveKeys, ReceivedPacket, select_one_rtt_receive_keys, select_receive_keys,
        },
        spaces::receive_journals_driver::PathReceiveJournals,
        state_choices::StateMakerChoices,
    },
};
#[cfg(feature = "test-util")]
use core::task::{Context, Poll};
#[cfg(feature = "test-util")]
use nitori_driver::need::Ref;
#[cfg(feature = "test-util")]
use sakuya_datagram_routing_v1::{
    claim::{
        candidate::{DatagramClaimAccess, DatagramClaimOutcome},
        route_match::DatagramRouteMatchInfo,
    },
    route::interpretation::FirstPacketInterpretation,
};
#[cfg(feature = "test-util")]
use sakuya_link::Link;
#[cfg(feature = "test-util")]
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;

/// A native logical path’s owned receive inputs.
#[doc(hidden)]
pub type PathInput<T> =
    LogicalPathInput<<T as crate::clock::ConnectionChoices>::Link, <T as MakerChoices>::Receiver>;

pub struct WakeValidation<T>(PhantomData<fn() -> T>);

impl<T: Choices> Reaction<PathValidationConcluded> for WakeValidation<T> {
    type Needs = Mut<PathInput<T>>;

    fn run<I: Pos>(input: View<'_, Self::Needs, I>, _: ()) {
        if !input.validation_changed {
            input.validation_changed = true;
            if let Some(waker) = input.waiting_for_validation.take() {
                waker.wake();
            }
        }
    }
}

/// The input queue, the current packet keys and the first-flight event sink.
#[cfg(feature = "test-util")]
pub type PollPathInput<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<PathInput<T>>,
    Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
    Ref<OwnZeroRttKeysOf<T>>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>,
];

/// Keep a packet whose receive keys are still pending.
#[cfg(feature = "test-util")]
pub fn hold_packet<Lk: Link, R: LogicalPathDatagramReceiver<Lk>>(
    input: &mut LogicalPathInput<Lk, R>,
    packet: ReceivedPacket<Lk::Payload, Lk>,
) {
    input.hold(HeldInput::Packet(packet));
}

/// Poll the input queue in order. An input held for keys can wake this poll
/// once the handshake installs or refuses the keys it was waiting for.
#[cfg(feature = "test-util")]
pub fn poll_path_input<T, P, I>(
    ::nitori_driver::nitori_hetero::list_pat![input, initial, handshake, one_rtt, early, events]: View<'_, PollPathInput<T, P>, I>,
    cx: &mut Context<'_>,
) -> Poll<NextInput<<T as ConnectionChoices>::Link, T::Receiver>>
where
    T: Choices,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    I: Pos,
{
    report_first_flight::<_, P, _>(events, core::mem::take(&mut input.first_read));
    let levels = ReceivableLevels::by_level(|level| {
        !matches!(
            select_receive_keys::<T>(level, || initial, || handshake, || one_rtt, || early),
            LevelReceiveKeys::NotYet
        )
    });
    let next = input.poll_next(levels, cx);
    if next.is_pending() && !input.held.is_empty() {
        match &mut input.waiting_for_keys {
            Some(waker) => waker.clone_from(cx.waker()),
            slot @ None => *slot = Some(cx.waker().clone()),
        }
    } else {
        input.waiting_for_keys = None;
    }
    next
}

/// The current peer identity and receive state used to judge a candidate.
#[cfg(feature = "test-util")]
pub type JudgeCandidateNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Ref<PeerHandshakeConnectionId>,
    Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
    Ref<KeyPhaseNumbers>,
    Ref<PathReceiveJournals<InstantOf<T>>>,
];

/// Claim a matching long header or a short header whose first packet opens.
/// Keep a short header eligible to be reconsidered if its keys have not come.
#[cfg(feature = "test-util")]
pub fn judge_candidate<'a, T, I>(
    ::nitori_driver::nitori_hetero::list_pat![peer, keys, phases, journals]: View<
        '_,
        JudgeCandidateNeeds<T>,
        I,
    >,
    access: DatagramClaimAccess<'a, DatagramOf<T::Link>>,
    route: &DatagramRouteMatchInfo<<T::Link as Link>::Local>,
) -> DatagramClaimOutcome<'a, (), (), DatagramOf<T::Link>>
where
    T: Choices,
    <T::Link as Link>::Payload: AsRef<[u8]>,
    I: Pos,
{
    let FirstPacketInterpretation::Short { dcid_len } = route.interpretation() else {
        return if long_header_belongs(
            access.bytes(),
            peer.get().as_ref(),
            <T::Side as CommonSide>::ROLE,
        ) {
            DatagramClaimOutcome::Claimed(access.into_exclusive(), ())
        } else {
            DatagramClaimOutcome::Abandoned(())
        };
    };
    let keys = match select_one_rtt_receive_keys(keys) {
        LevelReceiveKeys::Ready(keys) => keys,
        LevelReceiveKeys::NotYet => return DatagramClaimOutcome::Unclaimed(access),
        LevelReceiveKeys::Gone => return DatagramClaimOutcome::Abandoned(()),
    };
    let largest = journals
        .0
        .get(PacketNumberSpaceKind::ApplicationData)
        .and_then(|journal| journal.largest())
        .map(|(number, _)| number);
    let lowest = phases.lowest_received(keys.current().generation());
    if first_packet_opens(keys, lowest, access.bytes(), dcid_len, largest) {
        DatagramClaimOutcome::Claimed(access.into_exclusive(), ())
    } else {
        DatagramClaimOutcome::Abandoned(())
    }
}

/// Resume logical paths that have input waiting for keys.
pub struct WakeHeldInputs<T>(PhantomData<fn() -> T>);

/// The input queues of the connection's logical paths, in storage order.
#[doc(hidden)]
pub struct WakeHeldInputsNeed<T>(PhantomData<fn() -> T>);

impl<T: Choices> Need for WakeHeldInputsNeed<T> {
    type View<'a, P: Pos> = Vec<&'a mut PathInput<T>>;
}

macro_rules! wake_for {
    ($point:ty) => {
        impl<T: Choices> Reaction<$point> for WakeHeldInputs<T> {
            type Needs = WakeHeldInputsNeed<T>;

            fn run<I: Pos>(inputs: View<'_, Self::Needs, I>, _: ()) {
                for input in inputs {
                    if let Some(waiting) = input.waiting_for_keys.take() {
                        waiting.wake();
                    }
                }
            }
        }
    };
}

wake_for!(KeysInstalled<Initial>);
wake_for!(KeysInstalled<Handshake>);
wake_for!(KeysInstalled<ZeroRtt>);
wake_for!(KeysInstalled<OneRtt>);
wake_for!(KeysDiscarded<Initial>);
wake_for!(KeysDiscarded<Handshake>);
wake_for!(KeysDiscarded<ZeroRtt>);

/// Registers the wake-up reaction for each key installation and 0-RTT discard.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_wake_held_inputs {
    (operations [$($callback:tt)+] ($($state:tt)*) ($composition:ty, $choices:ty, $parts:ty)) => {
        impl ::nitori_driver::call::BindLoan<
            $composition,
            $crate::kind::Connection<$choices, $parts>,
            $crate::v1::input::driver::WakeHeldInputsNeed<$choices>,
        > for WakeHeldInputsPlan {
            fn bind<R>(
                root: ::nitori_driver::call::RootMut<'_, $composition>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$composition>,
                    $crate::kind::Connection<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$composition>,
                f: impl for<'a> FnOnce(::nitori_driver::need::View<
                    'a, $crate::v1::input::driver::WakeHeldInputsNeed<$choices>,
                    ::nitori_driver::need::EmptyPos,
                >) -> R,
            ) -> Option<R> {
                <Self as ::nitori_driver::driver::ScopedOperation<
                    $composition, $crate::kind::Connection<$choices, $parts>,
                >>::lend(root, at, context, f)
            }
        }

        $($callback)+! {
            $($state)* => [
                scoped [WakeHeldInputsPlan] [::nitori_driver::need::View<'a,
                    $crate::v1::input::driver::WakeHeldInputsNeed<$choices>,
                    ::nitori_driver::need::EmptyPos,
                >] on [$crate::kind::Connection<$choices, $parts>] {
                    |root, _at, _context| {
                        use ::nitori_driver::driver::child_storage;
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        Some(child_storage::<Root, Path, _, _>(root.into_parts()).iter_mut()
                            .map(|(_, path)| &mut path.data.path_input).collect())
                    }
                }
                reaction [FireInitialKeysInstalled] [InitialKeysInstalledFiring]
                    point [$crate::v1::component_events::KeysInstalled<$crate::v1::component_events::level::Initial>]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                    [$crate::v1::input::driver::WakeHeldInputs<$choices>] with [WakeHeldInputsPlan]
                }
                reaction [FireHandshakeKeysInstalled] [HandshakeKeysInstalledFiring]
                    point [$crate::v1::component_events::KeysInstalled<$crate::v1::component_events::level::Handshake>]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                    [$crate::v1::input::driver::WakeHeldInputs<$choices>] with [WakeHeldInputsPlan]
                }
                reaction [FireZeroRttKeysInstalled] [ZeroRttKeysInstalledFiring]
                    point [$crate::v1::component_events::KeysInstalled<$crate::v1::component_events::level::ZeroRtt>]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                    [$crate::v1::input::driver::WakeHeldInputs<$choices>] with [WakeHeldInputsPlan]
                }
                reaction [FireOneRttKeysInstalled] [OneRttKeysInstalledFiring]
                    point [$crate::v1::component_events::KeysInstalled<$crate::v1::component_events::level::OneRtt>]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                    [$crate::v1::input::driver::WakeHeldInputs<$choices>] with [WakeHeldInputsPlan]
                }
                reaction [FireZeroRttKeysDiscarded] [ZeroRttKeysDiscardedFiring]
                    point [$crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::ZeroRtt>]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                    [$crate::v1::input::driver::WakeHeldInputs<$choices>] with [WakeHeldInputsPlan]
                }
            ]
        }
    };
}

/// Record an arriving datagram when its link path is closing.
#[doc(hidden)]
pub fn count_closing_arrival<I>(
    role: &crate::role::LinkPathRole<I>,
    close: &mut crate::v1::close_packet::ClosePacket,
) -> bool {
    matches!(role, crate::role::LinkPathRole::Closing(_)) && close.datagram_received().is_some()
}

mod migration;
mod queued;
/// Stop accepting input after this path reported a fatal receive error.
#[doc(hidden)]
#[cfg(feature = "test-util")]
pub fn stop_receive_input<T: Choices>(queue: &mut PathInput<T>) {
    queue.use_up();
}

pub use queued::{NextOwnedInput, ReceiveNextOwnedExt, ReceiveQueuePhases};

#[cfg(feature = "test-util")]
pub use queued::{
    ReceiveCandidate, ReceiveDatagram, ReceivePacket, check_queued_validation,
    hold_receive_candidate, receive_next_owned,
};

#[cfg(feature = "test-util")]
mod reset;
#[cfg(feature = "test-util")]
pub use reset::ResetSignal;

mod unprotected;
#[cfg(feature = "test-util")]
pub use unprotected::{
    InstallRetry, RetryJournals, RetrySideState, ValidateUnprotected, install_retry,
    take_retry_records,
};
pub use unprotected::{ReceiveRetryPhases, receive_unprotected};

mod outcome;
#[cfg(feature = "test-util")]
pub use outcome::report_receive_drop;
pub use outcome::{ReceiveOutcomePhases, ReceiveProgress, finish_receive};

mod receiving;
pub use receiving::{ReceiveLogicalPath, validate_received_link};
#[cfg(feature = "test-util")]
pub use receiving::{
    ReceivePathExt, ReceivePathNeeds, ReceivePathPhases, ReceivePathPlans, count_received_on_link,
    receive_can_validate_link, receive_path,
};
