//! Borrow a logical path's input queue and wake it when receive keys change.

use core::marker::PhantomData;

use nitori_driver::{
    need::{Members, Mut, Pos, Under, View},
    react::{Point, Reaction},
};

use crate::{
    clock::ConnectionChoices,
    v1::{
        Choices, MakerChoices, component_events::PathValidationConcluded,
        confirmation::HandshakeConfirmation,
    },
};

pub use super::next_input::NextInput;
use super::{DatagramOf, HeldInput, LogicalPathDatagramReceiver, LogicalPathInput};

#[cfg(feature = "test-util")]
use super::{ReceivableLevels, first_packet_opens, report_first_flight};
#[cfg(feature = "test-util")]
use crate::{
    clock::InstantOf,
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

#[nitori_driver::export_needs(export)]
impl<T: Choices> Reaction<PathValidationConcluded> for WakeValidation<T> {
    type Needs =
        Mut<LogicalPathInput<<T as ConnectionChoices>::Link, <T as MakerChoices>::Receiver>>;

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
pub struct WakeHeldInputs<T, E>(PhantomData<fn() -> (T, E)>);

#[nitori_driver::export_needs(export)]
impl<T, E> Reaction<E> for WakeHeldInputs<T, E>
where
    T: Choices,
    E: for<'a> Point<Payload<'a> = ()>,
{
    type Needs = Under<
        HandshakeConfirmation,
        Mut<LogicalPathInput<<T as ConnectionChoices>::Link, <T as MakerChoices>::Receiver>>,
    >;

    fn run<I: Pos>(mut inputs: View<'_, Self::Needs, I>, _: ()) {
        for (_, input) in inputs.iter_mut() {
            if let Some(waiting) = input.waiting_for_keys.take() {
                waiting.wake();
            }
        }
    }
}

/// Bind the key notices whose only subscriber wakes held inputs.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_held_input_notices {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_held_input_notices! { @bind $q, $choices, $parts;
            receive [$crate::v1::component_events::KeysInstalled<$crate::v1::component_events::level::Initial>];
            [$crate::v1::component_events::KeysInstalled<$crate::v1::component_events::level::Handshake>] => FireHandshakeKeysInstalled,
            [$crate::v1::component_events::KeysInstalled<$crate::v1::component_events::level::ZeroRtt>] => FireZeroRttKeysInstalled,
            [$crate::v1::component_events::KeysInstalled<$crate::v1::component_events::level::OneRtt>] => FireOneRttKeysInstalled,
            [$crate::v1::component_events::KeysDiscarded<$crate::v1::component_events::level::ZeroRtt>] => FireZeroRttKeysDiscarded,
        }
    };
    (@bind $q:ty, $choices:ty, $parts:ty; receive [$($initial:tt)+]; $([$($point:tt)+] => $plan:ident,)*) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [V1Owner: [Root: [
                $($initial)+ => $crate::v1::input::driver::WakeHeldInputs<Choices, $($initial)+>,
                $($($point)+ => $crate::v1::input::driver::WakeHeldInputs<Choices, $($point)+>,)*
            ]]];
            NotifyReceiveInitialInstalled on Path: [At<HandshakeConfirmation, Fire<$($initial)+>>];
            $($plan on Root: [Fire<$($point)+>];)*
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
#[doc(hidden)]
pub use receiving::{
    __nitori_CallKind_ReceiveLogicalPathWithNeeds, __nitori_Capability_ReceiveEarlyRetirement,
    __nitori_Capability_ReceiveRetryRecovery, ReceiveEarlyRetirement, ReceiveLogicalPathWithNeeds,
    ReceiveRetryRecovery,
};
pub use receiving::{ReceiveLogicalPath, validate_received_link};
#[cfg(feature = "test-util")]
pub use receiving::{
    ReceivePathExt, ReceivePathNeeds, ReceivePathPhases, ReceivePathPlans, count_received_on_link,
    receive_can_validate_link, receive_path,
};
