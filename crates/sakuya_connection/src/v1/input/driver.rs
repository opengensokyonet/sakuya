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
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, StatelessResetToken},
    encryption_level::EncryptionLevel,
    header::VersionRecognizer,
};

pub use super::next_input::NextInput;
use super::{
    BoxedDeliveryOf, HeldInput, LogicalPathDatagramReceiver, LogicalPathInput, ReceivableLevels,
    StoppedDatagram, report_first_flight,
};
use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    protocol::{InitialKeysOf, ProtocolList, VersionOf, VersionRecognizerOf},
    v1::{
        Choices, EventsOf, MakerChoices, OwnZeroRttKeysOf, Part,
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        component_events::PathValidationConcluded,
        connection_ids::PeerHandshakeConnectionId,
        events::{ConnectionEventSink, PacketEvents},
        first_flight::AttemptIdentity,
        keys::{HandshakeKeys, InitialKeySlot, OneRttKeysOf},
        long_header_claim::long_header_belongs_for,
        receive::{
            LevelReceiveKeys, ReceivedPacket, select_one_rtt_receive_keys, select_receive_keys,
        },
        state_choices::StateMakerChoices,
    },
};

/// A native logical path’s owned receive inputs.
#[doc(hidden)]
pub type PathInput<T, P = ::nitori_driver::nitori_hetero::List![Part]> = LogicalPathInput<
    <T as crate::clock::ConnectionChoices>::Link,
    <T as MakerChoices>::Receiver,
    VersionOf<P>,
>;

pub struct WakeValidation<T, P = ::nitori_driver::nitori_hetero::List![Part]>(
    PhantomData<fn() -> (T, P)>,
);

#[nitori_driver::export_needs(export)]
impl<T: Choices, P: ProtocolList + 'static> Reaction<PathValidationConcluded>
    for WakeValidation<T, P>
{
    type Needs = Mut<
        LogicalPathInput<
            <T as ConnectionChoices>::Link,
            <T as MakerChoices>::Receiver,
            VersionOf<P>,
        >,
    >;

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
    Mut<PathInput<T, P>>,
    Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
    Ref<OneRttKeysOf<T, P>>,
    Ref<OwnZeroRttKeysOf<T, P>>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>,
];

/// Keep a packet whose receive keys are still pending.
#[doc(hidden)]
pub fn hold_packet<Lk: Link, R: LogicalPathDatagramReceiver<Lk>, V>(
    input: &mut LogicalPathInput<Lk, R, V>,
    packet: ReceivedPacket<Box<[u8]>, Lk, V>,
) {
    input.hold(HeldInput::Packet(packet));
}

/// Poll the input queue in order. An input held for keys can wake this poll
/// once the handshake installs or refuses the keys it was waiting for.
#[doc(hidden)]
pub fn poll_path_input<T, P, I>(
    ::nitori_driver::nitori_hetero::list_pat![input, initial, handshake, one_rtt, early, events]: View<'_, PollPathInput<T, P>, I>,
    cx: &mut Context<'_>,
) -> Poll<NextInput<<T as ConnectionChoices>::Link, T::Receiver, VersionOf<P>>>
where
    T: Choices,
    P: ProtocolList,
    VersionOf<P>: VersionProtection<T::Crypto>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    I: Pos,
{
    report_first_flight::<_, P, _>(events, core::mem::take(&mut input.first_read));
    let levels = ReceivableLevels::by_level(|level| {
        !matches!(
            select_receive_keys::<T, P>(
                level,
                match level {
                    EncryptionLevel::Initial | EncryptionLevel::ZeroRtt => {
                        Some(initial.original_version())
                    }
                    EncryptionLevel::Handshake => Some(initial.active_version()),
                    EncryptionLevel::OneRtt => None,
                },
                || &initial.0,
                || handshake,
                || one_rtt,
                || early
            ),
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
    /// Wanted: the logical path claims it and processes it in place.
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
/// the connection by its Source Connection ID, `peer` being the peer's as
/// far as is known; any other long header is claimed, the connection
/// processing its own copy, whose packets from another Source Connection ID
/// its receiving drops.
///
/// A datagram is held only for the 1-RTT receive keys that will come. Once
/// the connection wrote a reason to close, or when the link path the
/// datagram arrived on is closing or draining (`closing`, asked only for a
/// short header without the 1-RTT receive keys), a short header is claimed
/// all the same: the receiving of each packet counts its bytes toward the
/// anti-amplification limit (RFC 9000 §8.1), answers it with a close where
/// the connection is closing (RFC 9000 §10.2.1), and drops what it cannot
/// open.
fn judge<T: Choices, P: ProtocolList>(
    bytes: &[u8],
    route: &DatagramRouteMatchInfo<<T::Link as Link>::Local>,
    peer: Option<ConnectionId>,
    keys: &OneRttKeysOf<T, P>,
    closing: impl FnOnce() -> bool,
) -> Judgment
where
    VersionOf<P>: VersionProtection<T::Crypto>,
{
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
    let recognizer = VersionRecognizerOf::<P>::default();
    if long_header_belongs_for(
        bytes,
        peer.as_ref(),
        <T::Side as CommonSide>::ROLE,
        &recognizer,
    ) {
        Judgment::Claim
    } else {
        Judgment::Discard
    }
}

/// Whether the 1-RTT receive keys are there, so that [`take_delivery`]
/// judges a datagram without asking whether its link path is closing.
pub(super) fn has_one_rtt_receive_keys<T: Choices, P: ProtocolList>(
    keys: &OneRttKeysOf<T, P>,
) -> bool
where
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    matches!(
        select_one_rtt_receive_keys(keys),
        LevelReceiveKeys::Ready(_)
    )
}

/// The Source Connection ID a long header of the peer that arrived over
/// `over` carries, as far as is known: the peer's handshake connection ID, or
/// until a packet opened the one of `attempt`, over its link only. An Initial
/// packet from elsewhere is another attempt, which may be the client's after
/// its address changed; this connection has no link path to receive it on.
fn peer_source<T: ConnectionChoices>(
    peer: &PeerHandshakeConnectionId,
    attempt: Option<&AttemptIdentity<T::Link>>,
    over: &LinkIdOf<T>,
) -> Option<ConnectionId> {
    peer.get().or_else(|| {
        let attempt = attempt?;
        (attempt.link == *over).then_some(attempt.source)
    })
}

/// Judges the oldest record `input` took out of its receive area, in
/// place: a datagram claimed is the next input, received in its record,
/// which stays until it is received; one to hold is moved out with its
/// candidate, as far as the limits of what is held allow, and its record
/// removed; one not wanted is removed. `None` when nothing is taken or no
/// record taken out is left.
///
/// `peer`, `keys` and `closing` are the state the datagram is judged by:
/// the peer's handshake ID state, in place of which `input` tells the attempt
/// the connection was made for until a packet opened, the 1-RTT keys, and
/// whether the connection wrote a reason to close or the link path of the
/// arrival link given is closing or draining, in which case the datagram is
/// not held.
///
/// A datagram not claimed that routing did not check for a stateless reset
/// comes back in `unchecked`, by the link it arrived over and its last bytes,
/// for the caller to check: its first packet cannot be opened now.
///
/// The records were taken out of the receive area before, so none of this
/// holds the area, and what a removed record kept is dropped at once, though
/// dropping its candidate may hand the datagram off, and dropping the last
/// use of its link may wake a task.
#[doc(hidden)]
pub fn take_delivery<T: Choices, P: ProtocolList>(
    input: &mut PathInput<T, P>,
    peer: &PeerHandshakeConnectionId,
    keys: &OneRttKeysOf<T, P>,
    closing: impl FnOnce(&LinkIdOf<T>) -> bool,
    unchecked: &mut Option<(LinkIdOf<T>, StatelessResetToken)>,
) -> Option<ReceiveOwnedInput<T, P>>
where
    VersionOf<P>: VersionProtection<T::Crypto>,
    VersionRecognizerOf<P>: VersionRecognizer<Version = VersionOf<P>>,
{
    let room = input.room();
    let taken = input.taken.as_mut()?;
    let delivery = taken.front()?;
    let over = delivery.arrival().link().id();
    let peer = peer_source::<T>(peer, input.attempt.as_ref(), over);
    let closing = || closing(over);
    let judgment = judge::<T, P>(
        delivery.bytes(),
        delivery.route_match(),
        peer,
        keys,
        closing,
    );
    if !matches!(judgment, Judgment::Claim) {
        *unchecked = super::unchecked_tail(delivery.route_match(), delivery.bytes())
            .map(|tail| (over.clone(), tail));
    }
    match judgment {
        Judgment::Claim => Some(NextOwnedInput::Datagram(StoppedDatagram::in_record_for(
            delivery,
            VersionRecognizerOf::<P>::default(),
        ))),
        // the allocation is made only for what will be held
        Judgment::Hold if room.is_some_and(|room| delivery.bytes().len() <= room) => {
            // invariant: the record judged is still the oldest one
            let held = taken.box_front().expect("the record judged is there");
            input.hold(HeldInput::Candidate(held));
            None
        }
        Judgment::Hold | Judgment::Discard => {
            drop(taken.discard_front());
            None
        }
    }
}

/// Judges `held`, a datagram held for the 1-RTT receive keys and now
/// released, as a delivered one, by the state [`take_delivery`] judges
/// by: claimed, it is the next input; still waiting, it is held again in
/// `input`; not wanted, it is dropped with its candidate.
#[doc(hidden)]
pub fn take_held_candidate<T: Choices, P: ProtocolList>(
    input: &mut PathInput<T, P>,
    peer: &PeerHandshakeConnectionId,
    keys: &OneRttKeysOf<T, P>,
    closing: impl FnOnce(&LinkIdOf<T>) -> bool,
    held: BoxedDeliveryOf<T::Link, HandoffOf<T>>,
) -> Option<ReceiveOwnedInput<T, P>>
where
    VersionOf<P>: VersionProtection<T::Crypto>,
    VersionRecognizerOf<P>: VersionRecognizer<Version = VersionOf<P>>,
{
    let over = held.arrival().link().id().clone();
    let closing = || closing(&over);
    let peer = peer_source::<T>(peer, input.attempt.as_ref(), &over);
    match judge::<T, P>(held.bytes(), held.route_match(), peer, keys, closing) {
        Judgment::Claim => Some(NextOwnedInput::Datagram(StoppedDatagram::held_for(
            held,
            VersionRecognizerOf::<P>::default(),
        ))),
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

type WakeHeldInputsMarker<T, E, P> = fn() -> (T, E, P);

/// Resume logical paths that have input waiting for keys.
pub struct WakeHeldInputs<T, E, P = ::nitori_driver::nitori_hetero::List![Part]>(
    PhantomData<WakeHeldInputsMarker<T, E, P>>,
);

#[nitori_driver::export_needs(export)]
impl<T, E, P> Reaction<E> for WakeHeldInputs<T, E, P>
where
    T: Choices,
    P: ProtocolList + 'static,
    E: for<'a> Point<Payload<'a> = ()>,
{
    #[rustfmt::skip]
    type Needs = Under<
        DatagramAcceptance,
        Mut<LogicalPathInput<<T as ConnectionChoices>::Link, <T as MakerChoices>::Receiver, VersionOf<P>>>,
    >;

    fn run<I: Pos>(mut inputs: View<'_, Self::Needs, I>, _: ()) {
        let waiting: smallvec::SmallVec<[_; 1]> = inputs
            .iter_mut()
            .filter_map(|(_, input)| input.waiting_for_keys.take())
            .collect();
        crate::shared::writer_wakes::wake_each(waiting);
    }
}

/// Record an arriving datagram when its link path is closing.
#[doc(hidden)]
pub fn count_closing_arrival(
    closing: bool,
    close: &mut crate::v1::close_packet::ClosePacket,
) -> bool {
    closing && close.datagram_received().is_some()
}

mod queued;
/// Stop accepting input after this path reported a fatal receive error.
#[doc(hidden)]
pub fn stop_receive_input<T: Choices, V>(queue: &mut LogicalPathInput<T::Link, T::Receiver, V>) {
    queue.use_up();
}

pub use queued::{NextOwnedInput, ReceiveNextOwnedExt, ReceiveOwnedInput, ReceiveQueuePhases};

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
pub use unprotected::{
    RetrySideState, ValidateUnprotected, install_retry, report_retry, take_retry_records,
};

mod outcome;
#[doc(hidden)]
pub use outcome::report_receive_drop;
pub use outcome::{ReceiveOutcomePhases, ReceiveProgress, finish_receive};

mod receiving;
pub(in crate::v1) use receiving::__v1_branch_tree;
#[doc(hidden)]
#[nitori_driver::reexport_declarations(CallKind)]
pub use receiving::ReceiveLogicalPathWithNeeds;
pub use receiving::validate_received_link;
#[doc(hidden)]
pub use receiving::{
    CandidateRequestOutcome, DeclaredMigration, DeclaredReceive, ReceiveExchange,
    ReceivePathPhases, ReceiveService, count_received_on_link, receive_can_validate_link,
};
#[doc(hidden)]
#[nitori_driver::reexport_declarations(Capability)]
pub use receiving::{
    ReceiveEarlyRetirement, ReceiveRetryRecovery, V1ReceiveCapability, V1ReceiveMigration,
};
#[cfg(feature = "test-util")]
pub use receiving::{ReceivePathExt, receive_path};
