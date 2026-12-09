//! Apply an opened packet on a logical path, in wire order.

use nitori_hetero::sum::Alternative;
use sakuya_link::Link as _;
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
    fn open<B: AsMut<[u8]> + AsRef<[u8]>>(
        &mut self,
        packet: ReceivedPacket<B, T::Link>,
        role: Option<LinkPathRole<InstantOf<T>>>,
    ) -> Result<Opening<B, T::Link>, AeadLimitReachedError>;
    fn admit<B>(&mut self, packet: &OpenedPacket<B, T::Link>) -> Result<Admission, DropReason>;
    fn start_zero_rtt_retirement(&mut self);
    fn learn_peer_id<B>(&mut self, packet: &OpenedPacket<B, T::Link>) -> bool;
    fn destination_ids_changed(&mut self);
    fn allows_address(&mut self, over: &LinkIdOf<T>, number: u64) -> bool;
    fn report_opened<B: AsRef<[u8]>>(&mut self, packet: &OpenedPacket<B, T::Link>);
    fn close_written(&mut self) -> bool;
    fn dispatch_frame(
        &mut self,
        over: &LinkIdOf<T>,
        frame: <P as FrameSet>::Run<&[u8]>,
        facts: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
        closing: bool,
    ) -> Result<(), ConnectionErrorOf<P>>;
    fn record_opened<B>(
        &mut self,
        packet: &OpenedPacket<B, T::Link>,
        admission: Admission,
        facts: &PacketFacts,
    ) -> RecordedPacket;
    fn ack_pending_changed(&mut self);
    /// Restart the idle timer; returns whether it must be rearmed.
    fn packet_processed(&mut self, at: InstantOf<T>) -> bool;
    fn idle_deadline_changed(&mut self, over: &LinkIdOf<T>);
    fn discard_initial_after_handshake(&mut self, at: InstantOf<T>);
}

type PacketResult<T, P> =
    Result<PacketOutcome<<T as crate::clock::ConnectionChoices>::Link>, ConnectionErrorOf<P>>;

/// Check the current link role, open the packet, and process it. A server
/// with an authenticated 1-RTT packet on a new logical link returns the
/// opened packet for the receiving call to build that link path.
pub fn receive_packet<T, P, Ie, Ik, B>(
    phases: &mut impl ReceivePacketPhases<T, P>,
    packet: ReceivedPacket<B, T::Link>,
    permits_address: impl FnOnce(&OpenedPacket<B, T::Link>) -> bool,
) -> PacketResult<T, P>
where
    T: Choices<Clock: 'static>,
    B: AsMut<[u8]> + AsRef<[u8]>,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let role = phases.link_role(packet.arrival().link().id());
    receive_packet_in_role::<T, P, Ie, Ik, B>(phases, packet, role, permits_address)
}

/// [`receive_packet`] with the link role the caller has just read.
pub fn receive_packet_in_role<T, P, Ie, Ik, B>(
    phases: &mut impl ReceivePacketPhases<T, P>,
    packet: ReceivedPacket<B, T::Link>,
    role: Option<LinkPathRole<InstantOf<T>>>,
    permits_address: impl FnOnce(&OpenedPacket<B, T::Link>) -> bool,
) -> PacketResult<T, P>
where
    T: Choices<Clock: 'static>,
    B: AsMut<[u8]> + AsRef<[u8]>,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let opened = match phases
        .open(packet, role)
        .map_err(|source| v1_error::<P, Ie>(ConnectionError::AeadLimitReached { source }))?
    {
        Opening::Opened(opened) => opened,
        Opening::Done(outcome) => return Ok(outcome),
    };
    let Some(role) = role else {
        return Ok(match phases.admit(&opened) {
            // the packet waits for a link path: it is the rare path, and
            // its bytes go into an allocation of their own size
            Ok(_) => PacketOutcome::AwaitingLinkPath(opened.copied()),
            Err(reason) => PacketOutcome::Dropped(reason),
        });
    };
    let path = phases.path_key();
    process_opened::<T, P, Ie, Ik, B>(
        phases,
        &opened,
        &path,
        matches!(role, LinkPathRole::Closing(_)),
        permits_address,
    )
}

/// Handle the packet on an existing link path. The caller checks that
/// migration still permits its source after packet-number admission.
pub fn process_opened<T, P, Ie, Ik, B>(
    phases: &mut impl ReceivePacketPhases<T, P>,
    opened: &OpenedPacket<B, T::Link>,
    path: &PathKey<P>,
    closing_link: bool,
    permits_address: impl FnOnce(&OpenedPacket<B, T::Link>) -> bool,
) -> PacketResult<T, P>
where
    T: Choices<Clock: 'static>,
    B: AsRef<[u8]>,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    if opened.one_rtt.is_some() {
        phases.start_zero_rtt_retirement();
    }
    if opened.initial_scid.is_some() && phases.learn_peer_id(opened) {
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
    if <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED {
        phases.report_opened(opened);
    }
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
    if phases.packet_processed(at) {
        phases.idle_deadline_changed(over);
    }
    if <T::Side as CommonSide>::ROLE == Role::Server && opened.level == EncryptionLevel::Handshake {
        phases.discard_initial_after_handshake(at);
    }
    Ok(PacketOutcome::Processed {
        highest_numbered: recorded.highest_numbered,
        non_probing: facts.is_non_probing(),
    })
}
