//! Apply an opened packet on a logical path, in wire order.

use bytes::Bytes;
use nitori_hetero::sum::Alternative;
use sakuya_link::Link;
use sakuya_recovery_v1::receive_journals::Admission;
use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{FrameType, set::FrameSet},
    role::Role,
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    dispatch::{DispatchFacts, FrameFieldsErrors, PacketFacts},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    role::LinkPathRole,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices, EventsOf,
        aead_usage::AeadLimitReachedError,
        common_choices::CommonSide,
        error::{ConnectionError, V1ConnectionErrorOf},
        events::{ConnectionEvents, PacketEvents},
    },
};

use super::{
    DropReason, OpenedPacket, Opening, PacketOutcome, ReceivedPacket,
    dispatch_driver::dispatch_frames,
    opened_driver::{ReceiveKeyPhases, accept_key_generation, check_header},
    record_driver::RecordedPacket,
    v1_error,
};

/// The short borrows used to open, admit, dispatch and record a packet.
#[doc(hidden)]
pub trait ReceivePacketPhases<T, P>: ReceiveKeyPhases<T, P>
where
    T: Choices,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
{
    fn link_role(&mut self, over: &LinkIdOf<T>) -> Option<LinkPathRole<InstantOf<T>>>;
    fn path_key(&mut self) -> PathKey<P>;
    fn open(
        &mut self,
        packet: ReceivedPacket<<T::Link as Link>::Payload, T::Link>,
        role: Option<LinkPathRole<InstantOf<T>>>,
    ) -> Result<Opening<<T::Link as Link>::Payload, T::Link>, AeadLimitReachedError>;
    fn admit(&mut self, packet: &OpenedPacket<T::Link>) -> Result<Admission, DropReason>;
    fn start_zero_rtt_retirement(&mut self);
    fn learn_peer_id(&mut self, packet: &OpenedPacket<T::Link>) -> bool;
    fn destination_ids_changed(&mut self);
    fn allows_address(&mut self, over: &LinkIdOf<T>, number: u64) -> bool;
    fn report_opened(&mut self, packet: &OpenedPacket<T::Link>);
    fn close_written(&mut self) -> bool;
    fn dispatch_frame(
        &mut self,
        over: &LinkIdOf<T>,
        frame: <P as FrameSet>::Run<Bytes>,
        facts: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
        closing: bool,
    ) -> Result<(), ConnectionErrorOf<P>>;
    fn record_opened(
        &mut self,
        packet: &OpenedPacket<T::Link>,
        admission: Admission,
        facts: &PacketFacts,
    ) -> RecordedPacket;
    fn ack_pending_changed(&mut self);
    fn packet_processed(&mut self, at: InstantOf<T>);
    fn idle_deadline_changed(&mut self, over: &LinkIdOf<T>);
    fn discard_initial_after_handshake(&mut self, at: InstantOf<T>);
}

type PacketResult<T, P> = Result<
    PacketOutcome<
        <<T as crate::clock::ConnectionChoices>::Link as Link>::Payload,
        <T as crate::clock::ConnectionChoices>::Link,
    >,
    ConnectionErrorOf<P>,
>;

/// Check the current link role, open the packet, and process it. A server
/// with an authenticated 1-RTT packet on a new logical link returns the
/// opened packet for the receiving call to build that link path.
pub fn receive_packet<T, P, Ie, Ik>(
    phases: &mut impl ReceivePacketPhases<T, P>,
    packet: ReceivedPacket<<T::Link as Link>::Payload, T::Link>,
    permits_address: impl FnOnce(&OpenedPacket<T::Link>) -> bool,
) -> PacketResult<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let role = phases.link_role(packet.arrival().link().id());
    let opened = match phases
        .open(packet, role)
        .map_err(|source| v1_error::<P, Ie>(ConnectionError::AeadLimitReached { source }))?
    {
        Opening::Opened(opened) => opened,
        Opening::Done(outcome) => return Ok(outcome),
    };
    let Some(role) = role else {
        return Ok(match phases.admit(&opened) {
            Ok(_) => PacketOutcome::AwaitingLinkPath(opened),
            Err(reason) => PacketOutcome::Dropped(reason),
        });
    };
    let path = phases.path_key();
    process_opened::<T, P, Ie, Ik>(
        phases,
        &opened,
        &path,
        matches!(role, LinkPathRole::Closing(_)),
        permits_address,
    )
}

/// Handle the packet on an existing link path. The caller checks that
/// migration still permits its source after packet-number admission.
pub fn process_opened<T, P, Ie, Ik>(
    phases: &mut impl ReceivePacketPhases<T, P>,
    opened: &OpenedPacket<T::Link>,
    path: &PathKey<P>,
    closing_link: bool,
    permits_address: impl FnOnce(&OpenedPacket<T::Link>) -> bool,
) -> PacketResult<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    if opened.one_rtt.is_some() {
        phases.start_zero_rtt_retirement();
    }
    if phases.learn_peer_id(opened) {
        phases.destination_ids_changed();
    }
    let over = opened.arrival().link().id();
    if closing_link {
        if <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED
            && phases.admit(opened).is_ok()
        {
            phases.report_opened(opened);
        }
        dispatch_frames::<T, P, Ie, Ik>(opened, path, true, |frame, facts| {
            let closing = phases.close_written();
            phases.dispatch_frame(over, frame, facts, closing)
        })?;
        return Ok(PacketOutcome::Closing);
    }
    check_header::<T, P, Ie>(opened)?;
    let admission = match phases.admit(opened) {
        Ok(admission) => admission,
        Err(reason) => return Ok(PacketOutcome::Dropped(reason)),
    };
    if !phases.allows_address(over, opened.number().get()) || !permits_address(opened) {
        return Ok(PacketOutcome::Dropped(DropReason::OldLocalAddress));
    }
    phases.report_opened(opened);
    accept_key_generation::<T, P, Ie>(phases, opened)?;
    let facts = dispatch_frames::<T, P, Ie, Ik>(opened, path, false, |frame, facts| {
        let closing = phases.close_written();
        phases.dispatch_frame(over, frame, facts, closing)
    })?
    .expect("a packet on a live path has frame facts");

    let recorded = phases.record_opened(opened, admission, &facts);
    if recorded.ack_pending_changed {
        phases.ack_pending_changed();
    }
    let at = opened.arrival().at();
    phases.packet_processed(at);
    phases.idle_deadline_changed(over);
    if <T::Side as CommonSide>::ROLE == Role::Server && opened.level == EncryptionLevel::Handshake {
        phases.discard_initial_after_handshake(at);
    }
    Ok(PacketOutcome::Processed {
        highest_numbered: recorded.highest_numbered,
        non_probing: facts.is_non_probing(),
    })
}

/// Fields that a packet may borrow separately from its reactions.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_receive_packet_fields {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $root_row:ty, $path_row:ty)
    ) => {
        $($callback)+! { $($state)* => [
            scoped [BorrowIncomingPacketOpening] [::nitori_driver::need::View<'a,
                $crate::v1::receive::packet_driver::OpenPacketNeeds<$choices>, ::nitori_driver::need::EmptyPos,
            >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(::nitori_driver::nitori_hetero::list![
                        &*view.parent.initial_keys,
                        &*view.parent.handshake_keys,
                        &*view.parent.keys,
                        &*view.parent.own_zero_rtt_keys,
                        &*view.receive_journals,
                        &*view.key_phase_numbers,
                        &*view.parent.peer_handshake_connection_id,
                        view.parent.aead_usage,
                    ])
                }
            }
            scoped [ReadIncomingPacketJournal] [&'a <$path_row as $crate::v1::LogicalPathSlots>::receive_journals]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(&*view.receive_journals)
                }
            }
            scoped [BorrowIncomingPeerId] [::nitori_driver::need::View<'a,
                $crate::v1::receive::packet_driver::NotePeerConnectionId<$choices>, ::nitori_driver::need::EmptyPos,
            >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(::nitori_driver::nitori_hetero::list![
                        view.parent.peer_handshake_connection_id, view.connection_ids,
                    ])
                }
            }
            scoped [BorrowReceiveEvents] [&'a mut <$root_row as $crate::v1::ConnectionRootSlots>::events]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(view.parent.events)
                }
            }
            scoped [BorrowPacketKeyPhases] [&'a mut <$path_row as $crate::v1::LogicalPathSlots>::key_phase_numbers]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(view.key_phase_numbers)
                }
            }
            scoped [BorrowReceiveGeneration] [::nitori_driver::need::View<'a,
                $crate::v1::receive::opened_driver::PromoteReceiveKey<$choices>, ::nitori_driver::need::EmptyPos,
            >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(::nitori_driver::nitori_hetero::list![view.parent.keys, &*view.parent.recovery_peer_limits])
                }
            }
            scoped [BorrowReceiveGenerationEvents] [::nitori_driver::need::View<'a,
                $crate::v1::receive::opened_driver::ReportReceiveKey<$choices, $parts>,
                ::nitori_driver::need::EmptyPos,
            >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(::nitori_driver::nitori_hetero::list![view.parent.aead_usage, view.parent.events])
                }
            }
            scoped [RecordIncomingPacket] [::nitori_driver::need::View<'a,
                $crate::v1::receive::record_driver::JournalNeeds<$choices>, ::nitori_driver::need::EmptyPos,
            >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(::nitori_driver::nitori_hetero::list![
                        view.receive_journals,
                        &*view.parent.ack_range_limit,
                        view.ack_obligations,
                        ::nitori_driver::nitori_hetero::list![view.parent.timers, view.wakers.ack_obligations],
                    ])
                }
            }
            scoped [BorrowReceiveIdle] [&'a mut <$root_row as $crate::v1::ConnectionRootSlots>::idle_timeout]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(view.parent.idle_timeout)
                }
            }
            scoped [ReadReceivePathKey] [$crate::share::PathKey<$parts>]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |_root, at, _context| {
                    use ::nitori_driver::driver::child_key_step;
                    type Root = $crate::kind::Connection<$choices, $parts>;
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    Some(child_key_step::<Root, Path, _>(at.route())?.key.clone())
                }
            }
            scoped [ReadReceiveClosed] [bool] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(view.parent.close_reason.is_written())
                }
            }
            scoped [ReadReceiveClock] [$crate::clock::InstantOf<$choices>]
                on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(view.clock.now())
                }
            }
        ] }
    };
}

/// Bind the packet steps to the fields and reactions of the declared receive plan.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_receive_packet {
    ($loan:ty, $q:ty, $choices:ty, $parts:ty) => {
        impl $crate::v1::receive::opened_driver::ReceiveKeyPhases<$choices, $parts> for $loan {
            fn phase_numbers<R>(
                &mut self,
                run: impl FnOnce(&mut $crate::v1::key_phase::KeyPhaseNumbers) -> R,
            ) -> R {
                self.key_phases(run).expect("the receive call runs at a live logical path")
            }

            fn promote_receive_key<R>(
                &mut self,
                promote: impl FnOnce(
                    &mut $crate::v1::receive::opened_driver::ReceiveKeys<$choices>,
                    Option<::core::time::Duration>,
                ) -> R,
            ) -> R {
                self.receive_generation(|::nitori_driver::nitori_hetero::list_pat![keys, peer]| {
                    promote(keys, peer.max_ack_delay)
                }).expect("the receive call runs at a live logical path")
            }

            // The receive call holds the connection through the key update and its notification.
            fn receive_key_changed(&mut self, delay: Option<::core::time::Duration>) {
                self.generation_changed(|mut firing| firing.fire(delay))
                    .flatten().expect("the live node must lend its generation_changed reaction");
            }

            fn report_receive_key(
                &mut self,
                report: impl FnOnce(
                    &mut $crate::v1::aead_usage::AeadUsage,
                    &mut $crate::v1::events::ConnectionEventSink<$crate::v1::EventsOf<$choices, $parts>>,
                ),
            ) {
                self.generation_events(|::nitori_driver::nitori_hetero::list_pat![usage, events]| {
                    report(usage, events)
                }).expect("the receive call has a connection");
            }
        }

        impl $crate::v1::receive::process_driver::ReceivePacketPhases<$choices, $parts> for $loan {
            fn link_role(
                &mut self,
                over: &$crate::clock::LinkIdOf<$choices>,
            ) -> Option<$crate::role::LinkPathRole<$crate::clock::InstantOf<$choices>>> {
                self.link_role_read(|links| links.matching(over)).flatten()
            }

            fn path_key(&mut self) -> $crate::share::PathKey<$parts> {
                self.path_key_read(|key| key).expect("the receive call runs at a live logical path")
            }

            fn open(
                &mut self,
                packet: $crate::v1::input::driver::ReceivePacket<$choices>,
                role: Option<$crate::role::LinkPathRole<$crate::clock::InstantOf<$choices>>>,
            ) -> Result<
                $crate::v1::receive::Opening<
                    <<$choices as $crate::clock::ConnectionChoices>::Link as ::sakuya_link::Link>::Payload,
                    <$choices as $crate::clock::ConnectionChoices>::Link,
                >,
                $crate::v1::aead_usage::AeadLimitReachedError,
            > {
                self.open_packet(|inputs| $crate::v1::receive::packet_driver::open_packet::<
                    $choices, _, ::nitori_driver::need::EmptyPos,
                >(inputs, packet, role)).expect("the receive call runs at a live logical path")
            }

            fn admit(
                &mut self,
                packet: &$crate::v1::receive::OpenedPacket<<$choices as $crate::clock::ConnectionChoices>::Link>,
            ) -> Result<::sakuya_recovery_v1::receive_journals::Admission, $crate::v1::receive::DropReason> {
                self.read_journal(|journal| $crate::v1::receive::record_driver::admit_packet(journal, packet))
                    .expect("the receive call runs at a live logical path")
            }

            fn start_zero_rtt_retirement(&mut self) {
                self.retire_early(|fields| $crate::v1::keys::begin_zero_rtt_retirement::<
                    $choices, $parts, ::nitori_driver::need::EmptyPos,
                >(fields));
            }

            fn learn_peer_id(
                &mut self,
                packet: &$crate::v1::receive::OpenedPacket<<$choices as $crate::clock::ConnectionChoices>::Link>,
            ) -> bool {
                self.learn_peer(|fields| $crate::v1::receive::packet_driver::note_peer_connection_id::<
                    $choices, ::nitori_driver::need::EmptyPos,
                >(fields, packet)).expect("the receive call runs at a live logical path")
            }

            // The receive call just updated the IDs on its live logical path.
            fn destination_ids_changed(&mut self) {
                self.destinations_changed(|mut firing| firing.fire(()))
                    .flatten().expect("the live node must lend its destinations_changed reaction");
            }

            fn allows_address(&mut self, over: &$crate::clock::LinkIdOf<$choices>, number: u64) -> bool {
                self.check_address(|mut fields| $crate::v1::migration::rules::native::check_address::<$choices>(
                    fields.migration, &mut fields.paths, over, number,
                )).expect("the receive call runs at a live logical path")
            }

            fn report_opened(
                &mut self,
                packet: &$crate::v1::receive::OpenedPacket<<$choices as $crate::clock::ConnectionChoices>::Link>,
            ) {
                self.events(|events| $crate::v1::receive::opened_driver::report_packet::<$choices, $parts>(
                    events, packet,
                )).expect("the receive call has a connection");
            }

            fn close_written(&mut self) -> bool {
                self.close_written(|value| value).expect("the receive call has a connection")
            }

            fn dispatch_frame(
                &mut self,
                _: &$crate::clock::LinkIdOf<$choices>,
                frame: <$parts as ::sakuya_wire_v1::frame::set::FrameSet>::Run<::bytes::Bytes>,
                facts: &$crate::dispatch::DispatchFacts<
                    $crate::clock::InstantOf<$choices>,
                    $crate::share::LinkPathIdentifierOf<$choices, $parts>,
                >,
                closing: bool,
            ) -> Result<(), $crate::error::ConnectionErrorOf<$parts>> {
                self.frames(|mut loan| {
                    <$q as $crate::v1::receive::dispatch_driver::ReceiveFramePlans<$choices, $parts>>::dispatch::<
                        ::nitori_driver::need::EmptyPos,
                    >(&mut loan, frame, facts, closing)
                }).expect("the receive call runs at a live logical path")
            }

            fn record_opened(
                &mut self,
                packet: &$crate::v1::receive::OpenedPacket<<$choices as $crate::clock::ConnectionChoices>::Link>,
                admission: ::sakuya_recovery_v1::receive_journals::Admission,
                facts: &$crate::dispatch::PacketFacts,
            ) -> $crate::v1::receive::record_driver::RecordedPacket {
                self.record_packet(|inputs| $crate::v1::receive::record_driver::record_packet::<
                    $choices, ::nitori_driver::need::EmptyPos,
                >(inputs, packet, admission, facts)).expect("the receive call runs at a live logical path")
            }

            fn ack_pending_changed(&mut self) {
                // The receiving path and its ancestors remain live for this batch.
                self.ack_changed(|mut firing| firing.fire(()))
                    .flatten().expect("the receive call must lend its ack_changed reaction");
            }

            fn packet_processed(&mut self, at: $crate::clock::InstantOf<$choices>) {
                self.borrow_idle(|idle| idle.packet_processed(at)).expect("the receive call has a connection");
            }

            fn idle_deadline_changed(&mut self, _over: &$crate::clock::LinkIdOf<$choices>) {
                // An admitted datagram can outlive its arrival link path. Idle
                // belongs to the connection and uses the live logical path.
                self.idle_changed(|mut firing| firing.fire(()))
                    .flatten().expect("the receiving logical path must lend its idle deadline reaction");
            }

            fn discard_initial_after_handshake(&mut self, at: $crate::clock::InstantOf<$choices>) {
                let discarded = self.discard_initial(|::nitori_driver::nitori_hetero::list_pat![keys, crypto, events]| {
                    $crate::v1::keys::discard_initial_fields::<$choices, $parts>(keys, crypto, events, at)
                }).expect("the receive call must lend its Initial discard state");
                if let Some(output_changed) = discarded {
                    // The receiving path and its ancestors remain live for this batch.
                    self.initial_discarded(|mut firing| firing.fire(()))
                        .flatten().expect("the receive call must lend its initial_discarded reaction");
                    if output_changed {
                        // The receiving path and its ancestors remain live for this batch.
                        self.crypto_output_changed(|mut firing| firing.fire(()))
                            .flatten().expect("the receive call must lend its crypto_output_changed reaction");
                    }
                }
            }
        }
    };
}

/// Borrow the root's 0-RTT retirement state and Initial discard fields.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_receive_key_fields {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $root_row:ty)
    ) => {
        $($callback)+! { $($state)* => [
            scoped [BeginReceiveEarlyRetirement] [::nitori_driver::need::View<'a,
                $crate::v1::keys::BeginZeroRttRetirement<$choices, $parts>,
                ::nitori_driver::need::EmptyPos,
            >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, _at, context| {
                    let root = root.into_parts();
                    use ::nitori_driver::driver::{child_storage_ref, root_context, waker_source};
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    type Link = $crate::kind::LinkPath<$choices, $parts>;
                    type Loss = $crate::kind::Recovery<$choices, $parts>;

                    let source = waker_source(&root);
                    let ::nitori_driver::nitori_hetero::list_pat![_, _, paths] = root.children.into_read();
                    let rtts = paths.iter().flat_map(|(_, path)| {
                        child_storage_ref::<Path, Link, _, _>(path).iter().flat_map(|(_, link)| {
                            child_storage_ref::<Link, Loss, _, _>(link).as_ref().into_iter()
                                .map(|recovery| &recovery.data.rtt)
                        })
                    }).collect();
                    let data = root.data;
                    let waker = source.component(&data.own_zero_rtt_keys);
                    Some(::nitori_driver::nitori_hetero::list![
                        &mut data.own_zero_rtt_keys,
                        &data.recovery_thresholds,
                        &data.recovery_peer_limits,
                        &data.idle_timeout,
                        rtts,
                        &mut data.timers,
                        waker,
                        root_context::<$q>(context).clock,
                    ])
                }
            }
            scoped [DiscardReceivedInitial] [::nitori_driver::nitori_hetero::List![
                &'a mut <$root_row as $crate::v1::ConnectionRootSlots>::initial_keys,
                &'a mut <$root_row as $crate::v1::ConnectionRootSlots>::crypto_sender,
                &'a mut <$root_row as $crate::v1::ConnectionRootSlots>::events,
            ]] on [$crate::kind::LogicalPath<$choices, $parts>] {
                |root, at, context| {
                    type Path = $crate::kind::LogicalPath<$choices, $parts>;
                    let view = <$q as ::nitori_driver::driver::OperationView<Path>>::view(root, at, context)?;
                    Some(::nitori_driver::nitori_hetero::list![
                        view.parent.initial_keys, view.parent.crypto_sender, view.parent.events,
                    ])
                }
            }
        ] }
    };
}

/// Borrow the packet's link path again for its activity notification.
/// Declares the receive-side idle reaction on a logical path.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_receive_idle_notification {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, $root_row:ty, $path_view:ty)
    ) => {
        $($callback)+! { $($state)* => [
            call [$crate::v1::idle::RefreshIdleTimeout<$choices>] [ReceiveIdleLoan]
                needs [<$crate::v1::idle::RefreshIdleTimeout<$choices> as
                    ::nitori_driver::react::Reaction<$crate::v1::idle::IdleDeadlineChanged>>::Needs]
                on [$crate::kind::LogicalPath<$choices, $parts>] from [$path_view] {
                    borrow ReceiveIdleValues {
                        mut parent.idle_timeout as idle: <$root_row as $crate::v1::ConnectionRootSlots>::idle_timeout,
                        mut parent.timers as timers: ::nitori_driver_timer::TimerTable<
                            <$choices as $crate::clock::ConnectionChoices>::Clock,
                            $crate::kind::ConnectionPriority,
                        >,
                        copy parent.wakers.idle_timeout as idle_waker: ::nitori_driver::need::ComponentWaker,
                        ref clock: ::nitori_driver::need::LentClock<<$choices as $crate::clock::ConnectionChoices>::Clock>,
                    }
                }
            reaction [NotifyReceiveIdle] [ReceiveIdleNotify]
                point [$crate::v1::idle::IdleDeadlineChanged]
                on [$crate::kind::LogicalPath<$choices, $parts>] from_scoped shares {
                    [$crate::__v1_idle_operations]($choices)
                }
        ] }
    };
}
