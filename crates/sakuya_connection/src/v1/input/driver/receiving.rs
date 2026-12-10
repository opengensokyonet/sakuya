//! Receive owned datagrams on a logical path, settling changes between packets.

mod branches;
pub(in crate::v1) use branches::__v1_branch_tree;
mod declared;
pub use declared::{__nitori_Capability_V1ReceiveCapability, DeclaredReceive, V1ReceiveCapability};
mod migration;
pub use migration::{
    __nitori_Capability_V1ReceiveMigration, DeclaredMigration, V1ReceiveMigration,
};
mod packet;
mod queue;
mod recovery;
pub use recovery::{
    __nitori_Capability_ReceiveEarlyRetirement, __nitori_Capability_ReceiveRetryRecovery,
    ReceiveEarlyRetirement, ReceiveRetryRecovery,
};

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, CallView, Composition, Declared, LoanHost, LoanNeeds},
    capability::Capability,
    need::Cap,
};
use nitori_hetero::sum::Alternative;
use sakuya_link::Link;
use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_stream_v1::connection::{AbortCause, CloseReason};
use sakuya_wire_v1::{
    connection_id::ConnectionId, encryption_level::EncryptionLevel, frame::FrameType,
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    dispatch::FrameFieldsErrors,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    kind::{ConnectionPriority, LogicalPath},
    role::LinkPathRole,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, EventsOf,
        common_choices::CommonSide,
        error::{ConnectionError, V1ConnectionErrorOf},
        events::PacketEvents,
        migration::rules::PathValidationClose,
        receive::{
            DropReason, OpenedPacket, PacketOutcome, ReceivedPacket,
            process_driver::{
                ReceivePacketPhases, process_opened, receive_packet, receive_packet_in_role,
            },
            v1_error,
        },
    },
};

use super::super::{DatagramCut, StoppedDatagram, destination_of};
use super::{
    HandoffOf, NextOwnedInput, PathInput, ReceiveProgress, ReceiveQueuePhases, ReceiveRetryPhases,
    finish_receive, outcome::close_for_receive, queued::ReceiveOwnedWithExt, receive_unprotected,
};

type LinkOf<T> = <T as ConnectionChoices>::Link;
/// The datagram a logical path of the choices `T` is receiving.
type DatagramOf<T> = StoppedDatagram<LinkOf<T>, HandoffOf<T>>;
/// The records a logical path of the choices `T` took out of its receive
/// area.
type TakenOf<T> = super::super::TakenOf<LinkOf<T>, HandoffOf<T>>;
type Arrival<T> = (LinkIdOf<T>, ConnectionId, EncryptionLevel, InstantOf<T>);
type Outcome<T, P> = Result<PacketOutcome<LinkOf<T>>, ConnectionErrorOf<P>>;

/// The phases used by the routed receive call in a single driver batch.
#[doc(hidden)]
pub trait ReceivePathPhases<T, P>:
    ReceiveQueuePhases<T> + ReceivePacketPhases<T, P> + ReceiveRetryPhases<T, P>
where
    T: Choices,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
{
    fn receive_now(&mut self) -> InstantOf<T>;
    fn receive_queue<R>(&mut self, run: impl FnOnce(&mut PathInput<T>) -> R) -> R;
    fn count_arrival(&mut self, over: &LinkIdOf<T>, size: usize) -> bool;
    fn apply_processed(
        &mut self,
        over: &LinkIdOf<T>,
        destination: ConnectionId,
        may_move_peer: bool,
        at: InstantOf<T>,
    ) -> bool;
    /// Apply conclusions until the queue is empty, a structural request
    /// needs settling, or a close reason must be saved for the end.
    fn apply_validation(&mut self, at: InstantOf<T>) -> Result<bool, PathValidationClose>;
    fn request_link_path(
        &mut self,
        link: T::Link,
        destination: ConnectionId,
        at: InstantOf<T>,
    ) -> bool;
    fn validate_after_handshake(&mut self, over: &LinkIdOf<T>);
    fn note_closing_datagram(&mut self, over: &LinkIdOf<T>);
}

enum Next {
    Wire,
    SettleThenValidate,
    Settle,
    Done,
    Stop,
}

/// Receive until the logical path ends. A datagram waiting for structural
/// changes stays owned by this call across the scheduler boundary.
#[call]
pub async fn receive_path<W, T, P, Ie, Ik>(host: &mut impl LentAccess<Family = W>)
where
    W: CallFamily<K = LogicalPath<T, P>>,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>,
    for<'a> CallView<
        'a,
        <W as CallFamily>::Q,
        <W as CallFamily>::K,
        <W as CallFamily>::C,
        <W as CallFamily>::KP,
    >: ReceivePathPhases<T, P>,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    loop {
        let mut datagram = None;
        let Some((at, mut next)) = host
            .receive_owned_with(|phases, input| {
                let incoming = match input {
                    NextOwnedInput::Validation => {
                        let at = phases.receive_now();
                        return Some((at, apply_current_validation::<T, P, Ie>(phases, at, true)));
                    }
                    NextOwnedInput::Packet(packet) => {
                        let arrival = arrival_of_packet::<T>(&packet);
                        let outcome = receive_packet::<T, P, Ie, Ik, _>(phases, packet, |_| true);
                        return Some((
                            arrival.3,
                            apply_packet::<T, P, Ie>(phases, outcome, &arrival, None),
                        ));
                    }
                    NextOwnedInput::Datagram(datagram) => datagram,
                    NextOwnedInput::Stopped => {
                        let mut stopped = phases.receive_queue(|queue| queue.stopped.take())?;
                        // A role seen before the datagram stopped may have changed since.
                        stopped.seen_open = false;
                        stopped
                    }
                };
                let at = incoming.arrival.at();
                let next = receive_datagram::<T, P, Ie, Ik>(phases, datagram.insert(incoming));
                Some((at, next))
            })
            .await
        else {
            continue;
        };
        loop {
            if matches!(next, Next::SettleThenValidate | Next::Settle | Next::Stop) {
                host.with(|mut driver| driver.settle(ConnectionPriority::Receive))
                    .await;
                if let Some(datagram) = datagram.as_mut() {
                    datagram.seen_open = false;
                }
            }
            next = match next {
                Next::SettleThenValidate => host.with(|mut driver| {
                    apply_current_validation::<T, P, Ie>(driver.needs(), at, true)
                }),
                Next::Wire | Next::Settle => {
                    let Some(datagram) = datagram.as_mut() else {
                        break;
                    };
                    host.with(|mut driver| {
                        receive_datagram::<T, P, Ie, Ik>(driver.needs(), datagram)
                    })
                }
                Next::Done | Next::Stop => break,
            };
        }
        // A datagram left before its end, for a close the validation
        // conclusions wrote, lets its record go here.
        if datagram.as_ref().is_some_and(StoppedDatagram::holds_record) {
            let removed = host.with(|mut driver| {
                driver.needs().receive_queue(|queue| {
                    datagram
                        .as_mut()
                        .and_then(|datagram| datagram.release(queue.taken.as_mut()))
                })
            });
            drop(removed);
        }
    }
}

/// Receives the packets of `datagram` until it is done with or its
/// receiving stops for a change of structure.
///
/// A datagram in a record is cut from the records the logical path took
/// out of its receive area, which this call holds meanwhile; once it is
/// done with, or its last packet waits for a link path, copied, its record
/// is removed and its block freed once the block's last record is gone.
fn receive_datagram<T, P, Ie, Ik>(
    phases: &mut impl ReceivePathPhases<T, P>,
    datagram: &mut DatagramOf<T>,
) -> Next
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    // nothing else reads the records taken out while a datagram is received
    let mut taken = phases.receive_queue(|queue| queue.taken.take());
    let next = loop {
        let next = receive_datagram_packet::<T, P, Ie, Ik>(phases, datagram, taken.as_mut());
        if !matches!(next, Next::Wire) {
            break next;
        }
    };
    debug_assert!(
        datagram.opened.is_none() || datagram.cursor.is_done(datagram.size),
        "a packet that waits for its link path is the last of its datagram"
    );
    let removed = if matches!(next, Next::Done | Next::Stop) || datagram.opened.is_some() {
        datagram.release(taken.as_mut())
    } else {
        None
    };
    phases.receive_queue(|queue| queue.taken = taken);
    // the candidate was claimed: dropping it hands nothing off
    drop(removed);
    next
}

fn receive_datagram_packet<T, P, Ie, Ik>(
    phases: &mut impl ReceivePathPhases<T, P>,
    datagram: &mut DatagramOf<T>,
    taken: Option<&mut TakenOf<T>>,
) -> Next
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let over = datagram.arrival.link().id().clone();
    if !datagram.counted {
        datagram.counted = phases.count_arrival(&over, datagram.size);
    }
    if let Some(opened) = datagram.opened.take() {
        let arrival = arrival_of_opened::<T>(&opened);
        let path = phases.path_key();
        let outcome = process_opened::<T, P, Ie, Ik, _>(phases, &opened, &path, false, |_| true);
        return apply_packet::<T, P, Ie>(phases, outcome, &arrival, Some(datagram));
    }
    let at = datagram.arrival.at();
    match datagram.next_packet(taken, <T::Side as CommonSide>::ROLE) {
        DatagramCut::Protected(packet) => {
            let arrival = arrival_of_packet::<T>(&packet);
            let role = phases.link_role(&over);
            let seen_open = role.is_some_and(|role| !matches!(role, LinkPathRole::Closing(_)));
            let outcome = receive_packet_in_role::<T, P, Ie, Ik, _>(phases, packet, role, |_| true);
            datagram.seen_open = seen_open;
            apply_packet::<T, P, Ie>(phases, outcome, &arrival, Some(datagram))
        }
        DatagramCut::Unprotected(packet) => {
            if receive_unprotected::<T, P, _>(phases, packet, &over, at).is_break() {
                Next::Stop
            } else {
                Next::Wire
            }
        }
        DatagramCut::Skipped => Next::Wire,
        DatagramCut::End => {
            phases.validate_after_handshake(&over);
            // A close packet is sealed only on a link path that was already
            // closing when this lend began, so a path seen open has nothing
            // to count.
            if !datagram.seen_open {
                phases.note_closing_datagram(&over);
            }
            Next::Done
        }
    }
}

fn arrival_of_packet<T: Choices>(packet: &ReceivedPacket<impl Sized, LinkOf<T>>) -> Arrival<T> {
    let arrival = packet.arrival();
    (
        arrival.link().id().clone(),
        destination_of(packet.packet()),
        packet.packet().level(),
        arrival.at(),
    )
}

fn arrival_of_opened<T: Choices>(packet: &OpenedPacket<impl Sized, T::Link>) -> Arrival<T> {
    let arrival = packet.arrival();
    (
        arrival.link().id().clone(),
        packet.destination(),
        packet.level(),
        arrival.at(),
    )
}

fn apply_packet<T, P, Ie>(
    phases: &mut impl ReceivePathPhases<T, P>,
    outcome: Outcome<T, P>,
    arrival: &Arrival<T>,
    datagram: Option<&mut DatagramOf<T>>,
) -> Next
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let (over, destination, level, at) = arrival;
    match finish_receive::<T, P>(phases, outcome, *level, *at, datagram.is_some()) {
        ReceiveProgress::Next => Next::Wire,
        ReceiveProgress::Stop => Next::Stop,
        ReceiveProgress::Processed { may_move_peer } => {
            if phases.apply_processed(over, *destination, may_move_peer, *at) {
                Next::SettleThenValidate
            } else {
                apply_current_validation::<T, P, Ie>(phases, *at, false)
            }
        }
        ReceiveProgress::AwaitingLinkPath(opened) => {
            let datagram =
                datagram.expect("only a packet in an owned datagram can start a link path");
            match request_candidate::<T, P>(phases, &opened) {
                Ok(()) => {
                    datagram.opened = Some(opened);
                    Next::Settle
                }
                Err(reason) => {
                    finish_receive::<T, P>(
                        phases,
                        Ok(PacketOutcome::Dropped(reason)),
                        *level,
                        *at,
                        false,
                    );
                    Next::Done
                }
            }
        }
    }
}

fn apply_current_validation<T, P, Ie>(
    phases: &mut impl ReceivePathPhases<T, P>,
    at: InstantOf<T>,
    resume: bool,
) -> Next
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let pending = phases.receive_queue(|queue| {
        core::mem::take(&mut queue.validation_changed) || queue.validation_close.is_some()
    });
    // An owned validation wake has already consumed its notification. A
    // structural request can also interrupt the drain before it is empty.
    if !resume && !pending {
        return Next::Wire;
    }
    match phases.apply_validation(at) {
        Ok(true) => return Next::SettleThenValidate,
        Ok(false) => {}
        Err(close) => {
            phases.receive_queue(|queue| {
                queue.validation_close.get_or_insert(close);
            });
            // A closing conclusion can also request a link path to end.
            return Next::SettleThenValidate;
        }
    }
    let Some(close) = phases.receive_queue(|queue| queue.validation_close.take()) else {
        return Next::Wire;
    };
    match close {
        PathValidationClose::Silently => close_for_receive::<T, P>(
            phases,
            CloseReason::Aborted(AbortCause::PathValidationFailed),
        ),
        PathValidationClose::NoViablePath => {
            finish_receive::<T, P>(
                phases,
                Err(v1_error::<P, Ie>(ConnectionError::NoViablePath)),
                EncryptionLevel::OneRtt,
                at,
                false,
            );
        }
    }
    Next::Stop
}

fn request_candidate<T, P>(
    phases: &mut impl ReceivePathPhases<T, P>,
    packet: &OpenedPacket<impl Sized, T::Link>,
) -> Result<(), DropReason>
where
    T: Choices,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
{
    let arrival = packet.arrival();
    if !phases.allows_address(arrival.link().id(), packet.number().get()) {
        return Err(DropReason::OldLocalAddress);
    }
    if !phases.request_link_path(arrival.link().clone(), packet.destination(), arrival.at()) {
        return Err(DropReason::LinkPathNotAdmitted);
    }
    Ok(())
}

/// Receive on a logical path using the composition's declared capability.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub struct ReceiveLogicalPathWithNeeds<T, P, Ie, Ik, C>(
    core::marker::PhantomData<fn() -> (T, P, Ie, Ik, C)>,
);

#[nitori_driver::export_needs(export)]
impl<T, P, Q, Ie: 'static, Ik: 'static, C> CallKind<Q, LogicalPath<T, P>>
    for ReceiveLogicalPathWithNeeds<T, P, Ie, Ik, C>
where
    Q: Composition<Priority = ConnectionPriority>,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    C: Capability,
{
    type Needs = Cap<C>;
    type Plan = Declared<Self>;
    type Op = ReceivePath<T, P, Ie, Ik>;

    fn start(_: &mut ()) -> Self::Op {
        ReceivePath::new()
    }
}

/// Account for datagram bytes while borrowing only the matched link entry.
#[doc(hidden)]
pub fn count_received_on_link(
    credit: &mut crate::v1::amplification::AntiAmplification,
    facts: &crate::v1::link::LinkFacts,
    size: usize,
) -> bool {
    use crate::v1::amplification::AddressValidation;
    credit.received(size);
    facts.validation == AddressValidation::NotValidated
}

/// Lift the address limit on the matched link once.
#[doc(hidden)]
pub fn validate_received_link(
    credit: &mut crate::v1::amplification::AntiAmplification,
    facts: &mut crate::v1::link::LinkFacts,
) -> bool {
    use crate::v1::amplification::AddressValidation;
    if facts.validation != AddressValidation::NotValidated {
        return false;
    }
    facts.validation = AddressValidation::Validated;
    credit.validated();
    true
}

/// A server discards Initial keys when it receives a Handshake packet.
#[doc(hidden)]
pub fn receive_can_validate_link<T: Choices>(
    initial: &crate::v1::keys::InitialKeys<
        <T as crate::v1::state_choices::StateMakerChoices>::Crypto,
    >,
) -> bool {
    <T::Side as CommonSide>::ROLE == sakuya_wire_v1::role::Role::Server
        && matches!(initial, crate::v1::keys::InitialKeys::Discarded)
}
