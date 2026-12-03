//! Receive owned datagrams on a logical path, settling changes between packets.

mod branches;
mod declared;
mod migration;
mod packet;
mod queue;
mod recovery;
pub use recovery::{
    __nitori_Capability_ReceiveEarlyRetirement, __nitori_Capability_ReceiveRetryRecovery,
    ReceiveEarlyRetirement, ReceiveRetryRecovery,
};

use bytes::Bytes;

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, CallView, Composition, Declared, LoanHost, LoanNeeds},
    capability::Capability,
    driver::{ScopedNeed, ScopedOperation},
    need::Cap,
};
use nitori_hetero::sum::Alternative;
use nitori_io::SplitTo;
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
            process_driver::{ReceivePacketPhases, process_opened, receive_packet},
            v1_error,
        },
    },
};

use super::super::{DatagramPacket, StoppedDatagram, destination_of};
use super::{
    NextOwnedInput, PathInput, ReceiveNextOwnedExt, ReceiveProgress, ReceiveQueuePhases,
    ReceiveRetryPhases, finish_receive, outcome::close_for_receive, receive_unprotected,
};

type LinkOf<T> = <T as ConnectionChoices>::Link;
type Payload<T> = <LinkOf<T> as Link>::Payload;
type Packet<T> = ReceivedPacket<Payload<T>, LinkOf<T>>;
type Arrival<T> = (LinkIdOf<T>, ConnectionId, EncryptionLevel, InstantOf<T>);
type Outcome<T, P> = Result<PacketOutcome<Payload<T>, LinkOf<T>>, ConnectionErrorOf<P>>;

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

/// A composition's explicitly declared receive phases.
#[doc(hidden)]
pub trait ReceivePathPlans<T, P, D>: Composition<Priority = ConnectionPriority>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + FrameFieldsErrors<P> + StreamResetsOf + 'static,
{
    type Plan: for<'a> ScopedOperation<Self, LogicalPath<T, P>, View<'a>: ReceivePathPhases<T, P>>
        + 'static;
}

/// The short loans a logical path's receive operation can take.
pub type ReceivePathNeeds<T, P, Q, D> =
    ScopedNeed<Q, LogicalPath<T, P>, <Q as ReceivePathPlans<T, P, D>>::Plan>;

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
pub async fn receive_path<W, T, P, Ie, Ik, D>(host: &mut impl LentAccess<Family = W>)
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
    Payload<T>: SplitTo + AsRef<[u8]> + AsMut<[u8]> + Into<Bytes>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    loop {
        let (mut datagram, at, mut next) = match host.receive_next_owned().await {
            NextOwnedInput::Validation => {
                let (at, next) = host.with(|mut driver| {
                    let phases = driver.needs();
                    let at = phases.receive_now();
                    (at, apply_current_validation::<T, P, Ie>(phases, at))
                });
                (None, at, next)
            }
            NextOwnedInput::Packet(packet) => {
                let arrival = arrival_of_packet::<T>(&packet);
                let next = host.with(|mut driver| {
                    let phases = driver.needs();
                    let outcome = receive_packet::<T, P, Ie, Ik>(phases, packet, |_| true);
                    apply_packet::<T, P, Ie>(phases, outcome, &arrival, None)
                });
                (None, arrival.3, next)
            }
            NextOwnedInput::Datagram(datagram, dcid_len) => {
                let at = datagram.arrival().at();
                (
                    Some(StoppedDatagram::new(datagram, dcid_len)),
                    at,
                    Next::Wire,
                )
            }
            NextOwnedInput::Stopped => {
                let saved = host
                    .with(|mut driver| driver.needs().receive_queue(|queue| queue.stopped.take()));
                let Some(saved) = saved else {
                    continue;
                };
                let at = saved.arrival.at();
                (Some(saved), at, Next::Wire)
            }
        };
        loop {
            if matches!(next, Next::SettleThenValidate | Next::Settle | Next::Stop) {
                host.with(|mut driver| driver.settle(ConnectionPriority::Receive))
                    .await;
            }
            next = match next {
                Next::SettleThenValidate => {
                    host.with(|mut driver| apply_current_validation::<T, P, Ie>(driver.needs(), at))
                }
                Next::Wire | Next::Settle => {
                    let Some(datagram) = datagram.as_mut() else {
                        break;
                    };
                    host.with(|mut driver| {
                        receive_datagram_packet::<T, P, Ie, Ik>(driver.needs(), datagram)
                    })
                }
                Next::Done | Next::Stop => break,
            };
        }
    }
}

fn receive_datagram_packet<T, P, Ie, Ik>(
    phases: &mut impl ReceivePathPhases<T, P>,
    datagram: &mut StoppedDatagram<T::Link>,
) -> Next
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    Payload<T>: SplitTo + AsRef<[u8]> + AsMut<[u8]> + Into<Bytes>,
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
        let outcome = process_opened::<T, P, Ie, Ik>(phases, &opened, &path, false, |_| true);
        return apply_packet::<T, P, Ie>(phases, outcome, &arrival, Some(datagram));
    }
    match datagram.next_packet(<T::Side as CommonSide>::ROLE) {
        Some(DatagramPacket::Protected(packet)) => {
            let arrival = arrival_of_packet::<T>(&packet);
            let outcome = receive_packet::<T, P, Ie, Ik>(phases, packet, |_| true);
            apply_packet::<T, P, Ie>(phases, outcome, &arrival, Some(datagram))
        }
        Some(DatagramPacket::Unprotected(packet)) => {
            if receive_unprotected::<T, P, _>(phases, packet, &over, datagram.arrival.at())
                .is_break()
            {
                Next::Stop
            } else {
                Next::Wire
            }
        }
        None => {
            phases.validate_after_handshake(&over);
            phases.note_closing_datagram(&over);
            Next::Done
        }
    }
}

fn arrival_of_packet<T: Choices>(packet: &Packet<T>) -> Arrival<T> {
    let arrival = packet.arrival();
    (
        arrival.link().id().clone(),
        destination_of(packet.packet()),
        packet.packet().level(),
        arrival.at(),
    )
}

fn arrival_of_opened<T: Choices>(packet: &OpenedPacket<T::Link>) -> Arrival<T> {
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
    datagram: Option<&mut StoppedDatagram<T::Link>>,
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
                apply_current_validation::<T, P, Ie>(phases, *at)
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
) -> Next
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    phases.receive_queue(|queue| queue.validation_changed = false);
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
    packet: &OpenedPacket<T::Link>,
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

/// Receive the datagrams routed to a logical path.
#[allow(clippy::type_complexity)]
pub struct ReceiveLogicalPath<T, P, Ie, Ik, D>(
    core::marker::PhantomData<fn() -> (T, P, Ie, Ik, D)>,
);

impl<T, P, Q, Ie: 'static, Ik: 'static, D: 'static> CallKind<Q, LogicalPath<T, P>>
    for ReceiveLogicalPath<T, P, Ie, Ik, D>
where
    Q: ReceivePathPlans<T, P, D>,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    Payload<T>: SplitTo + AsRef<[u8]> + AsMut<[u8]> + Into<Bytes>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    type Needs = ReceivePathNeeds<T, P, Q, D>;
    type Plan = Declared<Q::Plan>;
    type Op = ReceivePath<T, P, Ie, Ik, D>;

    fn start(_: &mut ()) -> Self::Op {
        ReceivePath::new()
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
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    Payload<T>: SplitTo + AsRef<[u8]> + AsMut<[u8]> + Into<Bytes>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    C: Capability,
{
    type Needs = Cap<C>;
    type Plan = Declared<Self>;
    type Op = ReceivePath<T, P, Ie, Ik, C>;

    fn start(_: &mut ()) -> Self::Op {
        ReceivePath::new()
    }
}

/// Account for datagram bytes while borrowing only the matched link entry.
#[doc(hidden)]
#[cfg(feature = "test-util")]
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
#[cfg(feature = "test-util")]
pub fn receive_can_validate_link<T: Choices>(
    initial: &crate::v1::keys::InitialKeys<
        <T as crate::v1::state_choices::StateMakerChoices>::Crypto,
    >,
) -> bool {
    <T::Side as CommonSide>::ROLE == sakuya_wire_v1::role::Role::Server
        && matches!(initial, crate::v1::keys::InitialKeys::Discarded)
}

/// Match the datagram's runtime link key and notify the entry after releasing its fields.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_receive_link_accounting {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            CountArrivalInputs on Path: [Under<HandshakeConfirmation, List![Mut<AntiAmplification>, Ref<LinkFacts>]>];
            ValidateArrivalInputs on Path: [Under<HandshakeConfirmation, List![Mut<AntiAmplification>, Mut<LinkFacts>]>];
            ReceiveInitialKeys on Path: [Ref<InitialKeys<<Choices as StateMakerChoices>::Crypto>>];
        }
        struct AccountReceivedLink;

        #[doc(hidden)]
        pub struct ReceiveLinkAccounting<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            path: ::nitori_driver::structure::KeyAddress<
                $crate::kind::Connection<$choices, $parts>, $crate::kind::LogicalPath<$choices, $parts>,
            >,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for AccountReceivedLink
        {
            type View<'a> = ReceiveLinkAccounting<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    $crate::kind::Connection<$choices, $parts>, $crate::kind::LogicalPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                Some(f(ReceiveLinkAccounting { root, path: at.clone(), context }))
            }
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for AccountReceivedLink
        {
            const DEPTH: usize = 0;
        }

        impl ReceiveLinkAccounting<'_> {
            /// Count an arriving datagram if its entry is live.
            pub fn count(&mut self, over: &$crate::clock::LinkIdOf<$choices>, size: usize) -> bool {
                use ::nitori_driver::{driver::{ScopedOperation, expect_live_plan}, nitori_hetero::list_pat};
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let result = <CountArrivalInputs as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &self.path, self.context, |mut entries| {
                        let list_pat![credit, facts] = entries.get_mut(over)?;
                        Some($crate::v1::input::driver::count_received_on_link(credit, facts, size))
                    },
                );
                let result = expect_live_plan::<Path, CountArrivalInputs, _>(result, "receive batch");
                if result == Some(true) {
                    self.credit_changed(over);
                }
                result.is_some()
            }

            /// Lift the receive limit after Handshake on a live server entry.
            pub fn validate_after_handshake(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                use ::nitori_driver::{driver::{ScopedOperation, expect_live_plan}, nitori_hetero::list_pat};
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let can_validate = <ReceiveInitialKeys as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &self.path, self.context,
                    $crate::v1::input::driver::receive_can_validate_link::<$choices>,
                );
                if !expect_live_plan::<Path, ReceiveInitialKeys, _>(can_validate, "receive batch") {
                    return;
                }
                let changed = <ValidateArrivalInputs as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &self.path, self.context, |mut entries| {
                        entries.get_mut(over).is_some_and(|list_pat![credit, facts]| {
                            $crate::v1::input::driver::validate_received_link(credit, facts)
                        })
                    },
                );
                if expect_live_plan::<Path, ValidateArrivalInputs, _>(changed, "receive batch") {
                    self.credit_changed(over);
                }
            }

            fn credit_changed(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                use ::nitori_driver::{driver::ScopedOperation, structure::KeyAddress};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Entry = $crate::kind::LinkEntry<$choices, $parts>;
                let at = KeyAddress::<Root, Root>::child::<Entry, _>(over.clone());
                <FireAmplificationCreditChanged as ScopedOperation<$q, Entry>>::lend(
                    self.root.reborrow(), &at, self.context, |mut changed| changed.fire(()),
                ).flatten().expect("the live arriving link entry must lend its credit reaction");
            }
        }
    };
}

/// Use the root's key and Retry reactions from a logical path.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_receive_root_reactions {
    (
        $q:ty, $choices:ty, $parts:ty;
        generation_changed [$generation:ty]
    ) => {
        $crate::__v1_receive_close_phase!(@forward $q, $choices, $parts,
            NotifyReceiveGeneration, $generation
        );
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            NotifyReceiveRetry on Path: [At<HandshakeConfirmation, Fire<RetryReceived>>];
        }
        $crate::__v1_receive_close_phase!(@forward $q, $choices, $parts,
            NotifyReceiveCryptoOutput, FireCryptoOutputChanged
        );
    };
}

/// Select the receive plan for the composition and bind each of its phases.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_receive_path {
    (
        $q:ty, $choices:ty, $parts:ty, $disable_active_migration:ty, $plan:ident, $loan:ident;
        frames [$frames:ty]
    ) => {
        // Packets can skip phases, and successive frames can borrow the same fields again.
        $crate::__v1_bind_receive_path! { @batch $q, $choices, $parts; $plan, $loan;
            groups [ReceiveResetInputs, ReceiveQueueInputs, ReceiveObservationInputs, ReceiveJournalInputs];
            closing => [ReceiveClosing],
            link_role_read => [ReadReceiveLinkRole],
            path_key_read => [ReadReceivePathKey],
            open_packet => [BorrowIncomingPacketOpening],
            retire_early => [BeginReceiveEarlyRetirement],
            learn_peer => [BorrowIncomingPeerId],
            destinations_changed => [FireDestinationConnectionIdsChanged],
            check_address => [CheckReceiveAddress],
            receive_generation => [BorrowReceiveGeneration],
            generation_changed => [NotifyReceiveGeneration],
            generation_events => [BorrowReceiveGenerationEvents],
            frames => [$frames],
            ack_changed => [FireAckPendingChanged],
            idle_changed => [NotifyReceiveIdle],
            discard_initial => [DiscardReceivedInitial],
            initial_discarded => [NotifyReceiveInitialDiscarded],
            crypto_output_changed => [NotifyReceiveCryptoOutput],
            account_link => [AccountReceivedLink],
            closing_datagram => [ClosingPathPlan],
            migration => [ReceiveMigration],
            admission => [AdmitReceiveLink],
            validate_unprotected_fields => [ValidateReceiveUnprotected],
            retry_journals => [BorrowRetryJournals],
            retry_feedback => [V1FeedbackDispatch],
            retry_decision => [DecideReceiveRetry],
            retry_install => [InstallReceiveRetry],
            retry_recovery => [ReceiveRetryRecovery],
            initial_installed => [NotifyReceiveInitialInstalled],
            announce_retry => [NotifyReceiveRetry],
            send_keys_changed => [NotifyReceiveSendKeys],
        }
        $crate::__v1_receive_link_accounting!($q, $choices, $parts);
        $crate::__v1_bind_receive_queue!($loan<'_>, $q, $choices, $parts);
        $crate::__v1_bind_receive_packet!($loan<'_>, $q, $choices, $parts);
        $crate::__v1_bind_receive_retry!($loan<'_>, $q, $choices, $parts);

        impl $crate::v1::input::driver::ReceivePathPlans<$choices, $parts, $disable_active_migration>
            for $q
        {
            type Plan = $plan;
        }

        impl $crate::v1::input::driver::ReceivePathPhases<$choices, $parts> for $loan<'_> {
            fn receive_now(&mut self) -> $crate::clock::InstantOf<$choices> {
                self.lend::<ReceiveObservationInputs, _>(|steps| steps.skip().skip().next(|clock| clock.now()).0)
            }

            fn receive_queue<R>(
                &mut self,
                use_queue: impl FnOnce(&mut $crate::v1::input::driver::PathInput<$choices>) -> R,
            ) -> R {
                self.queue(use_queue)
            }

            fn count_arrival(&mut self, over: &$crate::clock::LinkIdOf<$choices>, size: usize) -> bool {
                self.account_link(|mut entry| entry.count(over, size))
            }

            fn apply_processed(
                &mut self,
                over: &$crate::clock::LinkIdOf<$choices>,
                destination: ::sakuya_wire_v1::connection_id::ConnectionId,
                may_move_peer: bool,
                at: $crate::clock::InstantOf<$choices>,
            ) -> bool {
                self.migration(|mut fields| $crate::v1::migration::rules::native::apply_processed_packet::<
                    $choices, $parts,
                >(&mut fields, over, destination, may_move_peer, at))
            }

            fn apply_validation(
                &mut self,
                at: $crate::clock::InstantOf<$choices>,
            ) -> Result<bool, $crate::v1::migration::rules::PathValidationClose> {
                self.migration(|mut fields| $crate::v1::migration::rules::native::apply_validation::<
                    $choices, $parts,
                >(&mut fields, at))
            }

            fn request_link_path(
                &mut self,
                link: <$choices as $crate::clock::ConnectionChoices>::Link,
                destination: ::sakuya_wire_v1::connection_id::ConnectionId,
                at: $crate::clock::InstantOf<$choices>,
            ) -> bool {
                use ::nitori_driver::nitori_hetero::list_pat;
                use $crate::v1::migration::rules::native::{AdmitLinkPath, MigrationPath, RequestLinkPath, request_link_path};
                self.admission(|list_pat![path, ids, parameters, migration, root_requests, path_requests, links, entries]| {
                    let paths = links.iter().map(|(link, list_pat![role, migration, used])| MigrationPath {
                        link, role, migration, used, entry: entries.get(link).copied(),
                    }).collect();
                    request_link_path::<$choices, $parts, $disable_active_migration>(
                        RequestLinkPath {
                            admission: AdmitLinkPath { paths, ids, parameters, migration },
                            path, root_requests, path_requests,
                        },
                        link, destination, at,
                    )
                })
            }

            fn validate_after_handshake(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                self.account_link(|mut entry| entry.validate_after_handshake(over));
            }

            fn note_closing_datagram(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                self.closing_datagram(|mut paths| paths.for_each_mut(|key, path| {
                    if key == over {
                        let (changed, path) = path.next(|::nitori_driver::nitori_hetero::list_pat![role, packet]| {
                            $crate::v1::input::driver::count_closing_arrival(role, packet)
                        });
                        if changed {
                            path.next(|mut firing| firing.fire(()));
                        }
                    }
                }));
            }
        }
    };
    (@batch $q:ty, $choices:ty, $parts:ty; $plan:ident, $loan:ident;
        groups [$($group:ty),+];
        $($name:ident => [$phase:ty]),+ $(,)?
    ) => {
        $crate::__v1_bind_frame_dispatch!(@scope $q, $choices, $parts; [] $plan, $loan);

        impl $loan<'_> {
            fn lend<Phase, R>(
                &mut self,
                run: impl for<'a> FnOnce(Phase::View<'a>) -> R,
            ) -> R
            where
                Phase: ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LogicalPath<$choices, $parts>>,
            {
                use ::nitori_driver::driver::expect_live_plan;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let result = Phase::lend(self.root.reborrow(), &self.path, self.context, run);
                expect_live_plan::<Path, Phase, _>(result, "receive batch")
            }

            $(
                #[doc = concat!("Runs the `", stringify!($name), "` phase with a short loan.")]
                pub fn $name<R>(
                    &mut self,
                    run: impl for<'a> FnOnce(<$phase as ::nitori_driver::driver::ScopedOperation<
                        $q, $crate::kind::LogicalPath<$choices, $parts>,
                    >>::View<'a>) -> R,
                ) -> R {
                    self.lend::<$phase, _>(run)
                }
            )+
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for $plan
        {
            const DEPTH: usize = {
                use ::nitori_driver::driver::PlanDepth;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let deepest = 0;
                $(
                    let depth = <$group as PlanDepth<$q, Path>>::DEPTH;
                    let deepest = if depth > deepest { depth } else { deepest };
                )+
                $(
                    let depth = <$phase as PlanDepth<$q, Path>>::DEPTH;
                    let deepest = if depth > deepest { depth } else { deepest };
                )+
                deepest + 1
            };
        }

        const _: usize = <$plan as ::nitori_driver::driver::PlanDepth<
            $q, $crate::kind::LogicalPath<$choices, $parts>,
        >>::DEPTH;
    };
}
