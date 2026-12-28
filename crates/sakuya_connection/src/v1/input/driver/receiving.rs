//! Receive owned datagrams on a logical path, settling changes between packets.

mod branches;
pub(in crate::v1) use branches::__v1_branch_tree;
mod declared;
pub use declared::DeclaredReceive;
#[nitori_driver::reexport_declarations(Capability)]
pub use declared::V1ReceiveCapability;
mod migration;
pub use migration::DeclaredMigration;
#[nitori_driver::reexport_declarations(Capability)]
pub use migration::V1ReceiveMigration;
mod packet;
mod queue;
mod recovery;
#[nitori_driver::reexport_declarations(Capability)]
pub use recovery::{ReceiveEarlyRetirement, ReceiveRetryRecovery};

use crate::protocol::StreamResetsOf;
use crate::v1::packet_service::PacketMode;
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{
        CallFamily, CallKind, CallService, CallView, CallWork, Composition, Declared, LoanExchange,
        LoanHost, LoanNeeds, NoService, ServiceWork,
    },
    capability::Capability,
    need::{Cap, Pos, View},
};
use nitori_hetero::sum::Alternative;
use sakuya_link::Link;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_stream_v1::connection::{AbortCause, CloseReason};
use sakuya_wire_v1::{
    connection_id::ConnectionId, encryption_level::EncryptionLevel, frame::FrameType,
    header::VersionRecognizer,
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    dispatch::FrameFieldsErrors,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    kind::{ConnectionPriority, LogicalPath},
    protocol::{InitialKeysOf, OneRttKeyOf, ProtocolList, VersionOf, VersionRecognizerOf},
    send_strategy::LinkPathRoleKind,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, EventsOf,
        common_choices::CommonSide,
        error::{ConnectionError, V1ConnectionErrorOf},
        events::PacketEvents,
        keys::{InitialKeySlot, OneRttProtection},
        migration::rules::PathValidationClose,
        receive::{
            DropReason, OpenedPacket, PacketOutcome, ReceivedPacket,
            process_driver::{
                DispatchWith, ReceivePacketPhases, process_opened_with,
                receive_packet_in_role_with, receive_packet_with,
            },
            v1_error,
        },
    },
};

use super::super::{DatagramCut, StoppedDatagram, destination_of};
use super::{
    HandoffOf, NextOwnedInput, PathInput, ReceiveOwnedInput, ReceiveProgress, ReceiveQueuePhases,
    ReceiveRetryPhases, finish_receive, outcome::close_for_receive, queued::ReceiveOwnedWithExt,
    receive_unprotected,
};

type LinkOf<T> = <T as ConnectionChoices>::Link;
/// The datagram a logical path of the choices `T` is receiving.
type DatagramOf<T, P> = StoppedDatagram<LinkOf<T>, HandoffOf<T>, VersionRecognizerOf<P>>;
/// The records a logical path of the choices `T` took out of its receive
/// area.
type TakenOf<T> = super::super::TakenOf<LinkOf<T>, HandoffOf<T>>;
type Arrival<T> = (LinkIdOf<T>, ConnectionId, EncryptionLevel, InstantOf<T>);
type Outcome<T, P> = Result<PacketOutcome<LinkOf<T>, VersionOf<P>>, ConnectionErrorOf<P>>;

/// The phases used by the routed receive call in a single driver batch.
#[doc(hidden)]
pub trait ReceivePathPhases<T, P>:
    ReceiveQueuePhases<T, P> + ReceivePacketPhases<T, P> + ReceiveRetryPhases<T, P>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
{
    fn quic_bit_reception(&mut self) -> sakuya_wire_v1::header::QuicBitReception;
    fn receive_now(&mut self) -> InstantOf<T>;
    fn receive_queue<R>(&mut self, run: impl FnOnce(&mut PathInput<T, P>) -> R) -> R;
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
        arrival: &sakuya_link::ArrivalFacts<T::Link>,
        destination: ConnectionId,
        at: InstantOf<T>,
    ) -> CandidateRequestOutcome;
    fn validate_after_handshake(&mut self, over: &LinkIdOf<T>);
    fn note_closing_datagram(&mut self, over: &LinkIdOf<T>);
}

/// What came of asking for a link path over a link the logical path has
/// none on.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateRequestOutcome {
    /// The link path is requested; it is built when the call settles.
    Requested,
    /// Connection migration did not admit it.
    Refused,
    /// The path is abandoned: it has no send side, and so no migration to
    /// admit a link path. Its packet goes to the receiver without one.
    Abandoned,
}

enum Next {
    Wire,
    SettleThenValidate,
    Settle,
    Done,
    Stop,
}

/// A composition's synchronous receive work. With no service, run the
/// same operation directly on the current call's view.
#[doc(hidden)]
pub trait ReceiveService<Q, T, P, C, I: Pos>: CallService<Q>
where
    Q: Composition,
    T: Choices,
    P: ProtocolList,
    C: Capability,
{
    /// Lend one request for the remainder of this synchronous operation.
    /// Returning no work leaves the request for the receiving call.
    fn receive<'s, 'v: 's>(
        view: &'s mut View<'v, Cap<C>, I>,
        exchange: &'s mut ReceiveExchange<T, P>,
    ) -> Option<ServiceWork<'s, 'v, Q>>;
}

impl<Q, T, P, C, I: Pos> ReceiveService<Q, T, P, C, I> for NoService
where
    Q: Composition,
    T: Choices,
    P: ProtocolList,
    C: Capability,
{
    fn receive<'s, 'v: 's>(
        _: &'s mut View<'v, Cap<C>, I>,
        _: &'s mut ReceiveExchange<T, P>,
    ) -> Option<ServiceWork<'s, 'v, Q>> {
        None
    }
}

/// The input and its eventual disposition belong to this loan. Only the
/// call can take the reply or carry a stopped datagram across a settle.
///
/// A datagram is received where it lies and stays there once it is answered:
/// it is large, and most are done with in one step.
#[doc(hidden)]
pub struct ReceiveExchange<T: Choices, P: ProtocolList> {
    at: InstantOf<T>,
    input: ReceiveOwnedInput<T, P>,
    step: ReceiveStep,
}

enum ReceiveStep {
    Submitted,
    // Only present while process has exclusive access to the input.
    Processing,
    Answered(Next),
}

impl<T: Choices, P: ProtocolList> ReceiveExchange<T, P> {
    fn request(at: InstantOf<T>, input: ReceiveOwnedInput<T, P>) -> Self {
        Self {
            at,
            input,
            step: ReceiveStep::Submitted,
        }
    }

    fn pending(&self) -> bool {
        matches!(self.step, ReceiveStep::Submitted)
    }
}

impl<T, P> ReceiveExchange<T, P>
where
    T: Choices<Clock: 'static>,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + StreamResetsOf
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    VersionRecognizerOf<P>: VersionRecognizer<Version = VersionOf<P>> + Copy,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    /// Answer at most once. A datagram is processed up to its next real
    /// scheduling boundary, including every immediately available packet.
    pub fn process<Ie, Ik>(&mut self, phases: &mut impl ReceivePathPhases<T, P>)
    where
        P::Kind: Alternative<FrameType, Ik>,
        <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    {
        self.process_with::<Ie, Ik, ()>(phases, &mut ());
    }

    /// Dispatch frames using the application supplied for this loan. Neither
    /// its state nor a borrow of it is carried over a structural change.
    pub fn process_with<Ie, Ik, A>(
        &mut self,
        phases: &mut (impl ReceivePathPhases<T, P> + DispatchWith<T, P, A>),
        application: &mut A,
    ) where
        P::Kind: Alternative<FrameType, Ik>,
        <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    {
        if !self.pending() {
            return;
        }
        self.step = ReceiveStep::Processing;
        let next = match &mut self.input {
            NextOwnedInput::Validation => {
                apply_current_validation::<T, P, Ie>(phases, self.at, true)
            }
            NextOwnedInput::Datagram(datagram) => {
                receive_datagram::<T, P, Ie, Ik, A>(phases, application, datagram)
            }
            // A held packet has no cursor left. Apply the final receive
            // policy here too, including packets supplied by a prereader.
            NextOwnedInput::Packet(packet)
                if packet.packet().bytes()[0] & 0x40 == 0
                    && (!packet.arrival().allows_any_first_byte()
                        || !phases.quic_bit_reception().accepts(false)) =>
            {
                Next::Done
            }
            input @ NextOwnedInput::Packet(_) => {
                let NextOwnedInput::Packet(packet) =
                    core::mem::replace(input, NextOwnedInput::Validation)
                else {
                    unreachable!("matched under this exclusive borrow")
                };
                let arrival = arrival_of_packet::<T, VersionOf<P>>(&packet);
                let outcome =
                    receive_packet_with::<T, P, Ie, Ik, _, A>(phases, application, packet, |_| {
                        true
                    });
                apply_packet::<T, P, Ie>(phases, outcome, &arrival, None)
            }
        };
        self.step = ReceiveStep::Answered(next);
    }
}

// No wake or settle. An occupied exchange slot resumes the same pinned
// call in this loan even if the responder did not answer.
async fn wait_for_response() {
    let mut first = true;
    core::future::poll_fn(|_| {
        if core::mem::take(&mut first) {
            core::task::Poll::Pending
        } else {
            core::task::Poll::Ready(())
        }
    })
    .await;
}

/// Receive until the logical path ends. A datagram waiting for structural
/// changes stays owned by this call across the scheduler boundary.
#[call]
pub async fn receive_path<W, T, P, Ie, Ik, C>(host: &mut impl LentAccess<Family = W>)
where
    W: CallFamily<K = LogicalPath<T, P>, C = ReceiveLogicalPathWithNeeds<T, P, Ie, Ik, C>>,
    Ie: 'static,
    Ik: 'static,
    C: Capability,
    <<W as CallFamily>::Q as Composition>::Service: PacketMode,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>,
    for<'a> CallView<
        'a,
        <W as CallFamily>::Q,
        <W as CallFamily>::K,
        <W as CallFamily>::C,
        <W as CallFamily>::KP,
    >: ReceivePathPhases<T, P>,
    T: Choices<Clock: 'static>,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + StreamResetsOf
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    VersionRecognizerOf<P>: VersionRecognizer<Version = VersionOf<P>> + Copy,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    // A preread error belongs to the selected history. Report it
    // before waiting for another packet, even with an empty queue.
    let failed = host.with(|mut driver| {
        let phases = driver.needs();
        let Some(source) = phases.receive_queue(|queue| queue.first_crypto_error.take()) else {
            return false;
        };
        let at = phases.receive_now();
        finish_receive::<T, P>(
            phases,
            Err(v1_error::<P, Ie>(ConnectionError::Crypto { source })),
            EncryptionLevel::Initial,
            at,
            false,
        );
        true
    });
    if failed {
        host.with(|mut driver| driver.settle(ConnectionPriority::Receive))
            .await;
    }
    loop {
        // The datagram that stopped for the validation conclusions, while they
        // are applied in its place.
        let mut stopped: Option<DatagramOf<T, P>> = None;
        // The loan writes the input here rather than return it: it is large,
        // and each layer of the loan it is returned through copies it.
        let mut owned: Option<ReceiveExchange<T, P>> = None;
        host.receive_owned_with(|phases, input| {
            let at = match &input {
                NextOwnedInput::Validation => phases.receive_now(),
                NextOwnedInput::Packet(packet) => packet.arrival().at(),
                NextOwnedInput::Datagram(datagram) => datagram.arrival.at(),
            };
            let exchange = owned.insert(ReceiveExchange::request(at, input));
            // With no service to ask, the loan that found the input also
            // receives it.
            if !<<<W as CallFamily>::Q as Composition>::Service as PacketMode>::EXTERNAL {
                exchange.process::<Ie, Ik>(phases);
            }
        })
        .await;
        let exchange = loop {
            if <<<W as CallFamily>::Q as Composition>::Service as PacketMode>::EXTERNAL {
                host.with(|mut driver| *driver.exchange() = owned.take());
                wait_for_response().await;
                // The service only borrows the entry, never the slot.
                owned = host.with(|mut driver| driver.exchange().take());
            }
            let exchange = owned.as_mut().expect("the call owns its exchange");
            if exchange.pending() {
                // Also handles a declined request or a responder that returned
                // without processing the input. Never ask twice for it.
                host.with(|mut driver| exchange.process::<Ie, Ik>(driver.needs()));
            }
            let ReceiveStep::Answered(next) = &exchange.step else {
                unreachable!("the call completed any work left by the responder")
            };
            if matches!(next, Next::SettleThenValidate | Next::Settle | Next::Stop) {
                host.with(|mut driver| driver.settle(ConnectionPriority::Receive))
                    .await;
                if let NextOwnedInput::Datagram(datagram) = &mut exchange.input {
                    datagram.seen_open = false;
                }
                if let Some(datagram) = stopped.as_mut() {
                    datagram.seen_open = false;
                }
            }
            match next {
                Next::SettleThenValidate => {
                    if let NextOwnedInput::Datagram(datagram) =
                        core::mem::replace(&mut exchange.input, NextOwnedInput::Validation)
                    {
                        stopped = Some(datagram);
                    }
                }
                Next::Wire | Next::Settle => {
                    if let Some(datagram) = stopped.take() {
                        exchange.input = NextOwnedInput::Datagram(datagram);
                    } else if !matches!(exchange.input, NextOwnedInput::Datagram(_)) {
                        break exchange;
                    }
                }
                Next::Done | Next::Stop => break exchange,
            }
            exchange.step = ReceiveStep::Submitted;
        };
        // A datagram left before its end, for a close the validation
        // conclusions wrote, lets its record go here.
        let datagram = match &mut exchange.input {
            NextOwnedInput::Datagram(datagram) => Some(datagram),
            NextOwnedInput::Validation | NextOwnedInput::Packet(_) => stopped.as_mut(),
        };
        if let Some(datagram) = datagram.filter(|datagram| datagram.holds_record()) {
            let removed = host.with(|mut driver| {
                driver
                    .needs()
                    .receive_queue(|queue| datagram.release(queue.taken.as_mut()))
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
fn receive_datagram<T, P, Ie, Ik, A>(
    phases: &mut (impl ReceivePathPhases<T, P> + DispatchWith<T, P, A>),
    application: &mut A,
    datagram: &mut DatagramOf<T, P>,
) -> Next
where
    T: Choices<Clock: 'static>,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + StreamResetsOf
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    VersionRecognizerOf<P>: VersionRecognizer<Version = VersionOf<P>> + Copy,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    // nothing else reads the records taken out while a datagram is received
    let mut taken = phases.receive_queue(|queue| queue.taken.take());
    let next = loop {
        let next = receive_datagram_packet::<T, P, Ie, Ik, A>(
            phases,
            application,
            datagram,
            taken.as_mut(),
        );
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
    // the candidate was claimed: dropping it hands nothing off; the arrival
    // facts may hold the last use of their link, whose end only wakes a task
    drop(removed);
    next
}

fn receive_datagram_packet<T, P, Ie, Ik, A>(
    phases: &mut (impl ReceivePathPhases<T, P> + DispatchWith<T, P, A>),
    application: &mut A,
    datagram: &mut DatagramOf<T, P>,
    taken: Option<&mut TakenOf<T>>,
) -> Next
where
    T: Choices<Clock: 'static>,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + StreamResetsOf
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    VersionRecognizerOf<P>: VersionRecognizer<Version = VersionOf<P>> + Copy,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let over = datagram.arrival.link().id().clone();
    if !datagram.counted {
        datagram.counted = phases.count_arrival(&over, datagram.size);
    }
    if let Some(opened) = datagram.opened.take() {
        let arrival = arrival_of_opened::<T, VersionOf<P>>(&opened);
        // Settling the link request let other paths run. The connection
        // may have closed, even though this packet opened while it was live.
        let outcome = match phases.link_role(&over) {
            Some(LinkPathRoleKind::Draining) => Ok(PacketOutcome::Dropped(DropReason::Draining)),
            // Closing removes candidates. An abandoned path on an open
            // connection can still receive without a link path.
            None if phases.close_written() => Ok(PacketOutcome::Dropped(DropReason::NoLinkPath)),
            role => {
                let path = phases.path_key();
                process_opened_with::<T, P, Ie, Ik, _, A>(
                    phases,
                    application,
                    &opened,
                    &path,
                    matches!(role, Some(LinkPathRoleKind::Closing)),
                    |_| true,
                )
            }
        };
        return apply_packet::<T, P, Ie>(phases, outcome, &arrival, Some(datagram));
    }
    let at = datagram.arrival.at();
    // Only the first packet decides whether the datagram is checked for a
    // stateless reset (RFC 9000 §10.3.1). A short header routing could read is
    // always cut into a protected packet.
    let unchecked = datagram.unchecked_tail.take();
    datagram.cursor.set_quic_bit_reception(
        (datagram.arrival.allows_any_first_byte() && phases.quic_bit_reception().accepts(false))
            .into(),
    );
    match datagram.next_packet(taken, <T::Side as CommonSide>::ROLE) {
        DatagramCut::Protected(packet) => {
            let arrival = arrival_of_packet::<T, VersionOf<P>>(&packet);
            let role = phases.link_role(&over);
            let seen_open = role.is_some_and(|role| !matches!(role, LinkPathRoleKind::Closing));
            let outcome = receive_packet_in_role_with::<T, P, Ie, Ik, _, A>(
                phases,
                application,
                packet,
                role,
                |_| true,
            );
            datagram.seen_open = seen_open;
            if let Some(tail) = unchecked
                && !matches!(
                    outcome,
                    Ok(PacketOutcome::Processed { .. }
                        | PacketOutcome::Closing
                        | PacketOutcome::AwaitingLinkPath(_))
                )
            {
                phases.check_stateless_reset(&over, &tail);
            }
            apply_packet::<T, P, Ie>(phases, outcome, &arrival, Some(datagram))
        }
        DatagramCut::Unprotected(packet) => {
            if receive_unprotected::<T, P, _>(phases, packet, &over, at).is_break() {
                Next::Stop
            } else {
                Next::Wire
            }
        }
        DatagramCut::Skipped => {
            if let Some(tail) = unchecked {
                phases.check_stateless_reset(&over, &tail);
            }
            Next::Wire
        }
        DatagramCut::End => {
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

fn arrival_of_packet<T: Choices, V>(
    packet: &ReceivedPacket<impl Sized, LinkOf<T>, V>,
) -> Arrival<T> {
    let arrival = packet.arrival();
    (
        arrival.link().id().clone(),
        destination_of(packet.packet()),
        packet.packet().level(),
        arrival.at(),
    )
}

fn arrival_of_opened<T: Choices, V>(packet: &OpenedPacket<impl Sized, T::Link, V>) -> Arrival<T> {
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
    datagram: Option<&mut DatagramOf<T, P>>,
) -> Next
where
    T: Choices<Clock: 'static>,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + StreamResetsOf
        + 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let (over, destination, level, at) = arrival;
    match finish_receive::<T, P>(phases, outcome, *level, *at, datagram.is_some()) {
        ReceiveProgress::Next => Next::Wire,
        ReceiveProgress::Stop => Next::Stop,
        ReceiveProgress::Processed { may_move_peer } => {
            // Only the link carrying a successfully processed Handshake
            // packet gains this proof of address ownership (RFC 9000 §8.1).
            // The connection's Initial keys stay discarded on later paths.
            if *level == EncryptionLevel::Handshake {
                phases.validate_after_handshake(over);
            }
            // A packet that closed the connection moves it no more.
            if !phases.close_written()
                && phases.apply_processed(over, *destination, may_move_peer, *at)
            {
                Next::SettleThenValidate
            } else {
                apply_current_validation::<T, P, Ie>(phases, *at, false)
            }
        }
        ReceiveProgress::AwaitingLinkPath(opened) => {
            let datagram =
                datagram.expect("only a packet in an owned datagram can start a link path");
            match request_candidate::<T, P, VersionOf<P>>(phases, &opened) {
                Ok(requested) => {
                    datagram.opened = Some(opened);
                    // Without a request there is nothing to settle: the next
                    // turn processes the packet over the link as it is.
                    if requested { Next::Settle } else { Next::Wire }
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
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + StreamResetsOf
        + 'static,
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
    // Closing ends the path validations and recovery layers, possibly not
    // before this lend is over. A conclusion still there must not move the
    // connection, whose close is sent on the link paths it had (RFC 9000
    // §10.2).
    if phases.close_written() {
        phases.receive_queue(|queue| queue.validation_close = None);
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

/// Whether a link path was requested for the packet's link; without one,
/// on an abandoned path, the packet is processed over the link as it is.
fn request_candidate<T, P, V>(
    phases: &mut impl ReceivePathPhases<T, P>,
    packet: &OpenedPacket<impl Sized, T::Link, V>,
) -> Result<bool, DropReason>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
{
    let arrival = packet.arrival();
    if !phases.allows_address(arrival.link().id(), packet.number().get()) {
        return Err(DropReason::OldLocalAddress);
    }
    match phases.request_link_path(arrival, packet.destination(), arrival.at()) {
        CandidateRequestOutcome::Requested => Ok(true),
        CandidateRequestOutcome::Refused => Err(DropReason::LinkPathNotAdmitted),
        CandidateRequestOutcome::Abandoned => Ok(false),
    }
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
    Q::Service: PacketMode,
    T: Choices<Clock: 'static>,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + StreamResetsOf
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    VersionRecognizerOf<P>: VersionRecognizer<Version = VersionOf<P>> + Copy,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    C: Capability,
{
    type Needs = Cap<C>;
    type Plan = Declared<Self>;
    type Op = ReceivePath<T, P, Ie, Ik, C>;
    type Exchange = ReceiveExchange<T, P>;
    type Work = Self;

    fn start(_: &mut crate::start::InitialPathStartOf<T, P>) -> Self::Op {
        ReceivePath::new()
    }
}

// Select the service only at the position actually lent by this call's plan.
impl<T, P, Q, Ie: 'static, Ik: 'static, C, I: Pos> CallWork<Q, LogicalPath<T, P>, Self, I>
    for ReceiveLogicalPathWithNeeds<T, P, Ie, Ik, C>
where
    Q: Composition<Priority = ConnectionPriority>,
    Q::Service: PacketMode + ReceiveService<Q, T, P, C, I>,
    T: Choices<Clock: 'static>,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + StreamResetsOf
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    VersionRecognizerOf<P>: VersionRecognizer<Version = VersionOf<P>> + Copy,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    C: Capability,
{
    fn work<'s, 'v: 's>(
        view: &'s mut CallView<'v, Q, LogicalPath<T, P>, Self, I>,
        exchange: &'s mut Option<<Self as CallKind<Q, LogicalPath<T, P>>>::Exchange>,
    ) -> Option<ServiceWork<'s, 'v, Q>> {
        let request = exchange.as_mut()?;
        if !request.pending() {
            return None;
        }
        <Q::Service as ReceiveService<Q, T, P, C, I>>::receive(view, request)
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
pub fn receive_can_validate_link<T: Choices, P: ProtocolList>(
    initial: &InitialKeySlot<
        InitialKeysOf<<T as crate::v1::state_choices::StateMakerChoices>::Crypto, P>,
    >,
) -> bool
where
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    <T::Side as CommonSide>::ROLE == sakuya_wire_v1::role::Role::Server
        && initial.send_keys().is_none()
        && !initial.has_receive_keys()
}
