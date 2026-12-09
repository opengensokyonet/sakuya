//! Borrow a logical path's input queue and wake it when receive keys change.

use core::{
    marker::PhantomData,
    task::{Context, Poll},
};

use nitori_driver::{
    need::{Members, Mut, Pos, Ref, Under, View},
    react::{Point, Reaction},
};
use sakuya_datagram_routing_v1::{
    claim::route_match::DatagramRouteMatchInfo,
    route::{association::MatchAssociation, interpretation::FirstPacketInterpretation},
};
use sakuya_link::Link;

pub use super::next_input::NextInput;
use super::{
    BoxedDeliveryOf, HeldInput, LogicalPathDatagramReceiver, LogicalPathInput, ReceivableLevels,
    claim_copied, report_first_flight,
};
use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    v1::{
        Choices, EventsOf, MakerChoices, OwnZeroRttKeysOf,
        common_choices::CommonSide,
        component_events::PathValidationConcluded,
        confirmation::HandshakeConfirmation,
        connection_ids::PeerHandshakeConnectionId,
        events::{ConnectionEventSink, PacketEvents},
        keys::{HandshakeKeys, InitialKeys, OneRttKeys},
        long_header_claim::long_header_belongs,
        receive::{
            LevelReceiveKeys, ReceivedPacket, select_one_rtt_receive_keys, select_receive_keys,
        },
        state_choices::StateMakerChoices,
    },
};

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
#[doc(hidden)]
pub type PollPathInput<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<PathInput<T>>,
    Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
    Ref<OwnZeroRttKeysOf<T>>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>,
];

/// Keep a packet whose receive keys are still pending.
#[doc(hidden)]
pub fn hold_packet<Lk: Link, R: LogicalPathDatagramReceiver<Lk>>(
    input: &mut LogicalPathInput<Lk, R>,
    packet: ReceivedPacket<Box<[u8]>, Lk>,
) {
    input.hold(HeldInput::Packet(packet));
}

/// Poll the input queue in order. An input held for keys can wake this poll
/// once the handshake installs or refuses the keys it was waiting for.
#[doc(hidden)]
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

/// What a logical path decides about a datagram delivered, by its first
/// packet.
enum Judgment {
    /// Wanted: the logical path claims it and processes its own copy.
    Claim,
    /// A 1-RTT packet before the 1-RTT receive keys: not judged yet.
    Hold,
    /// Not wanted.
    Discard,
}

/// Judges the datagram `bytes`, routed as `route` says, as the module
/// documentation says: a short header is claimed once the 1-RTT receive
/// keys are there, held before, and not wanted once none can come. A long
/// header found by the first Destination Connection ID a client chose,
/// which another attempt can send under too, is claimed when it belongs to
/// the connection by its Source Connection ID; any other long header is
/// claimed, the connection processing its own copy, whose packets from
/// another Source Connection ID its receiving drops.
///
/// A datagram is held only for the 1-RTT receive keys that will come. Once
/// the connection wrote a reason to close, or when the link path the
/// datagram arrived on is closing or draining (`closing`, asked only for a
/// short header without the 1-RTT receive keys), a short header is claimed
/// all the same: the receiving of each packet counts its bytes toward the
/// anti-amplification limit (RFC 9000 §8.1), answers it with a close where
/// the connection is closing (RFC 9000 §10.2.1), and drops what it cannot
/// open.
fn judge<T: Choices>(
    bytes: &[u8],
    route: &DatagramRouteMatchInfo<<T::Link as Link>::Local>,
    peer: &PeerHandshakeConnectionId,
    keys: &OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>,
    closing: impl FnOnce() -> bool,
) -> Judgment {
    if let FirstPacketInterpretation::Short { .. } = route.interpretation() {
        let will_come = match select_one_rtt_receive_keys(keys) {
            LevelReceiveKeys::Ready(_) => return Judgment::Claim,
            LevelReceiveKeys::NotYet => true,
            LevelReceiveKeys::Gone => false,
        };
        return if closing() {
            Judgment::Claim
        } else if will_come {
            Judgment::Hold
        } else {
            Judgment::Discard
        };
    }
    let MatchAssociation::InitialDcid(_) = route.association() else {
        return Judgment::Claim;
    };
    if long_header_belongs(bytes, peer.get().as_ref(), <T::Side as CommonSide>::ROLE) {
        Judgment::Claim
    } else {
        Judgment::Discard
    }
}

/// Judges the oldest record of `input`'s receive area in place: a datagram
/// claimed is taken out as the next input; one to hold is moved out with
/// its candidate, as far as the limits of what is held allow; the record
/// is removed either way. `None` when nothing is taken, the receive area
/// is empty or the logical path has no receiver.
///
/// `peer`, `keys` and `closing` are the state the datagram is judged by:
/// the connection ID the peer chose for the handshake, the 1-RTT keys, and
/// whether the connection wrote a reason to close or the link path of the
/// arrival link given is closing or draining, in which case the datagram is
/// not held.
///
/// The candidate removed with the record is dropped once the receive area
/// is let go of, since dropping it may hand the datagram off.
#[doc(hidden)]
pub fn take_delivery<T: Choices>(
    input: &mut PathInput<T>,
    peer: &PeerHandshakeConnectionId,
    keys: &OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>,
    closing: impl FnOnce(&LinkIdOf<T>) -> bool,
) -> Option<NextOwnedInput<T::Link>> {
    let room = input.room();
    let mut area = input.receiver.as_mut()?.lock();
    let delivery = area.front()?;
    let over = delivery.arrival().link().id();
    let closing = || closing(over);
    let (taken, removed) = match judge::<T>(
        delivery.bytes(),
        delivery.route_match(),
        peer,
        keys,
        closing,
    ) {
        Judgment::Claim => {
            let (datagram, dcid_len) = claim_copied(delivery);
            let input = NextOwnedInput::Datagram(datagram, dcid_len);
            (Some(input), area.discard_front())
        }
        // the allocation is made only for what will be held
        Judgment::Hold if room.is_some_and(|room| delivery.bytes().len() <= room) => {
            // invariant: the record judged is still the oldest one
            let held = area.box_front().expect("the record judged is there");
            drop(area);
            input.hold(HeldInput::Candidate(held));
            return None;
        }
        Judgment::Hold | Judgment::Discard => (None, area.discard_front()),
    };
    drop(area);
    drop(removed);
    taken
}

/// Judges `held`, a datagram held for the 1-RTT receive keys and now
/// released, as a delivered one, by the state [`take_delivery`] judges
/// by: claimed, it is the next input; still waiting, it is held again in
/// `input`; not wanted, it is dropped with its candidate.
#[doc(hidden)]
pub fn take_held_candidate<T: Choices>(
    input: &mut PathInput<T>,
    peer: &PeerHandshakeConnectionId,
    keys: &OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>,
    closing: impl FnOnce(&LinkIdOf<T>) -> bool,
    mut held: BoxedDeliveryOf<T::Link, HandoffOf<T>>,
) -> Option<NextOwnedInput<T::Link>> {
    let over = held.arrival().link().id().clone();
    let closing = || closing(&over);
    match judge::<T>(held.bytes(), held.route_match(), peer, keys, closing) {
        Judgment::Claim => {
            let (datagram, dcid_len) = claim_copied(held.delivery());
            Some(NextOwnedInput::Datagram(datagram, dcid_len))
        }
        Judgment::Hold => {
            input.hold(HeldInput::Candidate(held));
            None
        }
        Judgment::Discard => None,
    }
}

/// The handoff of the routing domain of the choices `T`.
type HandoffOf<T> = <<T as MakerChoices>::Receiver as LogicalPathDatagramReceiver<
    <T as ConnectionChoices>::Link,
>>::Handoff;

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

/// Record an arriving datagram when its link path is closing.
#[doc(hidden)]
pub fn count_closing_arrival<I>(
    role: &crate::role::LinkPathRole<I>,
    close: &mut crate::v1::close_packet::ClosePacket,
) -> bool {
    matches!(role, crate::role::LinkPathRole::Closing(_)) && close.datagram_received().is_some()
}

mod queued;
/// Stop accepting input after this path reported a fatal receive error.
#[doc(hidden)]
pub fn stop_receive_input<T: Choices>(queue: &mut PathInput<T>) {
    queue.use_up();
}

pub use queued::{NextOwnedInput, ReceiveNextOwnedExt, ReceiveQueuePhases};

#[cfg(feature = "test-util")]
pub use queued::receive_next_owned;
#[doc(hidden)]
pub use queued::{ReceiveBoxedDelivery, ReceiveDatagram, ReceivePacket, check_queued_validation};

mod reset;
#[doc(hidden)]
pub use reset::ResetSignal;

mod unprotected;
#[cfg(feature = "test-util")]
pub use unprotected::{InstallRetry, RetryJournals};
pub use unprotected::{ReceiveRetryPhases, receive_unprotected};
#[doc(hidden)]
pub use unprotected::{RetrySideState, ValidateUnprotected, install_retry, take_retry_records};

mod outcome;
#[doc(hidden)]
pub use outcome::report_receive_drop;
pub use outcome::{ReceiveOutcomePhases, ReceiveProgress, finish_receive};

mod receiving;
pub(in crate::v1) use receiving::__v1_branch_tree;
pub use receiving::validate_received_link;
#[doc(hidden)]
pub use receiving::{
    __nitori_CallKind_ReceiveLogicalPathWithNeeds, __nitori_Capability_ReceiveEarlyRetirement,
    __nitori_Capability_ReceiveRetryRecovery, __nitori_Capability_V1ReceiveCapability,
    __nitori_Capability_V1ReceiveMigration, DeclaredMigration, DeclaredReceive,
    ReceiveEarlyRetirement, ReceiveLogicalPathWithNeeds, ReceivePathPhases, ReceiveRetryRecovery,
    V1ReceiveCapability, V1ReceiveMigration, count_received_on_link, receive_can_validate_link,
};
#[cfg(feature = "test-util")]
pub use receiving::{ReceivePathExt, receive_path};
