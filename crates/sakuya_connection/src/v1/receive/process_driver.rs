//! Apply an opened packet on a logical path, in wire order.

use crate::protocol::{OneRttKeyOf, ProtocolList, StreamResetsOf, VersionOf};
use nitori_driver::need::Pos;
use nitori_hetero::sum::Alternative;
use sakuya_link::Link as _;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::receive_journals::Admission;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{FrameType, set::FrameSet},
    role::Role,
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    dispatch::{DispatchFacts, FrameFieldsErrors, PacketFacts},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    send_strategy::LinkPathRoleKind,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices, EventsOf,
        aead_usage::AeadLimitReachedError,
        common_choices::CommonSide,
        driver_declarations::DispatchFrameCapability,
        error::{ConnectionError, V1ConnectionErrorOf},
        events::{ConnectionEvents, PacketEvents},
        keys::OneRttProtection,
    },
};

use super::{
    DropReason, OpenedPacket, Opening, PacketOutcome, ReceivedPacket,
    dispatch_driver::dispatch_frames,
    fails_authentication,
    opened_driver::{ReceiveKeyPhases, accept_key_generation, check_header},
    record_driver::RecordedPacket,
    v1_error,
};

/// The short borrows used to open, admit, dispatch and record a packet.
#[doc(hidden)]
pub trait ReceivePacketPhases<T, P>: ReceiveKeyPhases<T, P>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
{
    fn link_role(&mut self, over: &LinkIdOf<T>) -> Option<LinkPathRoleKind>;
    fn path_key(&mut self) -> PathKey<P>;
    fn open<B: AsMut<[u8]> + AsRef<[u8]>>(
        &mut self,
        packet: ReceivedPacket<B, T::Link, VersionOf<P>>,
        role: Option<LinkPathRoleKind>,
    ) -> Result<Opening<B, T::Link, VersionOf<P>>, AeadLimitReachedError>;
    fn admit<B>(
        &mut self,
        packet: &OpenedPacket<B, T::Link, VersionOf<P>>,
    ) -> Result<Admission, DropReason>;
    fn note_server_initial_opened(&mut self, version: VersionOf<P>);
    fn start_zero_rtt_retirement(&mut self);
    fn learn_peer_id<B>(&mut self, packet: &OpenedPacket<B, T::Link, VersionOf<P>>) -> bool;
    fn destination_ids_changed(&mut self);
    fn allows_address(&mut self, over: &LinkIdOf<T>, number: u64) -> bool;
    fn report_opened<B: AsRef<[u8]>>(&mut self, packet: &OpenedPacket<B, T::Link, VersionOf<P>>);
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
        packet: &OpenedPacket<B, T::Link, VersionOf<P>>,
        admission: Admission,
        facts: &PacketFacts,
    ) -> RecordedPacket;
    fn ack_pending_changed(&mut self);
    /// Restart the idle timer; returns whether it must be rearmed.
    fn packet_processed(&mut self, at: InstantOf<T>) -> bool;
    fn idle_deadline_changed(&mut self, over: &LinkIdOf<T>);
    fn discard_initial_after_handshake(&mut self, at: InstantOf<T>);
}

/// The composition's frame capability with a synchronous application borrow.
#[doc(hidden)]
pub trait DispatchFramesWith<T: Choices, P, X>: DispatchFrameCapability<T, P>
where
    P: FrameSet + FrameFieldsErrors<P> + LogicalPathKeys + ConnectionErrorsOf,
{
    fn dispatch_with<I: Pos>(
        loan: &mut Self::Object<'_, I>,
        application: &mut X,
        frame: <P as FrameSet>::Run<&[u8]>,
        facts: (
            &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
            bool,
        ),
    ) -> Result<(), ConnectionErrorOf<P>>;
}

/// Borrow application state only while dispatching the current decoded frame.
#[doc(hidden)]
pub trait DispatchWith<T, P, A>: ReceivePacketPhases<T, P>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
{
    fn dispatch_with(
        &mut self,
        application: &mut A,
        over: &LinkIdOf<T>,
        frame: <P as FrameSet>::Run<&[u8]>,
        facts: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
        closing: bool,
    ) -> Result<(), ConnectionErrorOf<P>>;
}

impl<T, P, R> DispatchWith<T, P, ()> for R
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    R: ReceivePacketPhases<T, P> + ?Sized,
{
    fn dispatch_with(
        &mut self,
        _: &mut (),
        over: &LinkIdOf<T>,
        frame: <P as FrameSet>::Run<&[u8]>,
        facts: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
        closing: bool,
    ) -> Result<(), ConnectionErrorOf<P>> {
        self.dispatch_frame(over, frame, facts, closing)
    }
}

type PacketResult<T, P> = Result<
    PacketOutcome<<T as crate::clock::ConnectionChoices>::Link, VersionOf<P>>,
    ConnectionErrorOf<P>,
>;

/// Check the current link role, open the packet, and process it. A server
/// with an authenticated 1-RTT packet on a new logical link returns the
/// opened packet for the receiving call to build that link path.
pub fn receive_packet<T, P, Ie, Ik, B>(
    phases: &mut impl ReceivePacketPhases<T, P>,
    packet: ReceivedPacket<B, T::Link, VersionOf<P>>,
    permits_address: impl FnOnce(&OpenedPacket<B, T::Link, VersionOf<P>>) -> bool,
) -> PacketResult<T, P>
where
    T: Choices<Clock: 'static>,
    B: AsMut<[u8]> + AsRef<[u8]>,
    P: ProtocolList + LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    receive_packet_with::<T, P, Ie, Ik, B, ()>(phases, &mut (), packet, permits_address)
}

pub(crate) fn receive_packet_with<T, P, Ie, Ik, B, A>(
    phases: &mut impl DispatchWith<T, P, A>,
    application: &mut A,
    packet: ReceivedPacket<B, T::Link, VersionOf<P>>,
    permits_address: impl FnOnce(&OpenedPacket<B, T::Link, VersionOf<P>>) -> bool,
) -> PacketResult<T, P>
where
    T: Choices<Clock: 'static>,
    B: AsMut<[u8]> + AsRef<[u8]>,
    P: ProtocolList + LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let role = phases.link_role(packet.arrival().link().id());
    receive_packet_in_role_with::<T, P, Ie, Ik, B, A>(
        phases,
        application,
        packet,
        role,
        permits_address,
    )
}

/// [`receive_packet`] with the link role the caller has just read.
pub fn receive_packet_in_role<T, P, Ie, Ik, B>(
    phases: &mut impl ReceivePacketPhases<T, P>,
    packet: ReceivedPacket<B, T::Link, VersionOf<P>>,
    role: Option<LinkPathRoleKind>,
    permits_address: impl FnOnce(&OpenedPacket<B, T::Link, VersionOf<P>>) -> bool,
) -> PacketResult<T, P>
where
    T: Choices<Clock: 'static>,
    B: AsMut<[u8]> + AsRef<[u8]>,
    P: ProtocolList + LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    receive_packet_in_role_with::<T, P, Ie, Ik, B, ()>(
        phases,
        &mut (),
        packet,
        role,
        permits_address,
    )
}

pub(crate) fn receive_packet_in_role_with<T, P, Ie, Ik, B, A>(
    phases: &mut impl DispatchWith<T, P, A>,
    application: &mut A,
    packet: ReceivedPacket<B, T::Link, VersionOf<P>>,
    role: Option<LinkPathRoleKind>,
    permits_address: impl FnOnce(&OpenedPacket<B, T::Link, VersionOf<P>>) -> bool,
) -> PacketResult<T, P>
where
    T: Choices<Clock: 'static>,
    B: AsMut<[u8]> + AsRef<[u8]>,
    P: ProtocolList + LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    let level = packet.packet().level();
    let opened = match phases
        .open(packet, role)
        .map_err(|source| v1_error::<P, Ie>(ConnectionError::AeadLimitReached { source }))?
    {
        Opening::Opened(opened) => opened,
        Opening::Done(outcome) => {
            if level == EncryptionLevel::OneRtt
                && let PacketOutcome::Dropped(reason) = &outcome
                && fails_authentication(reason)
                && let Some(current) =
                    phases.promote_receive_key(|keys, _| keys.current_generation())
            {
                phases.phase_numbers(|phases| phases.authentication_failed(current));
            }
            return Ok(outcome);
        }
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
    process_opened_with::<T, P, Ie, Ik, B, A>(
        phases,
        application,
        &opened,
        &path,
        matches!(role, LinkPathRoleKind::Closing),
        permits_address,
    )
}

/// Handle the packet on an existing link path. The caller checks that
/// migration still permits its source after packet-number admission.
pub fn process_opened<T, P, Ie, Ik, B>(
    phases: &mut impl ReceivePacketPhases<T, P>,
    opened: &OpenedPacket<B, T::Link, VersionOf<P>>,
    path: &PathKey<P>,
    closing_link: bool,
    permits_address: impl FnOnce(&OpenedPacket<B, T::Link, VersionOf<P>>) -> bool,
) -> PacketResult<T, P>
where
    T: Choices<Clock: 'static>,
    B: AsRef<[u8]>,
    P: ProtocolList + LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    P::Kind: Alternative<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
{
    process_opened_with::<T, P, Ie, Ik, B, ()>(
        phases,
        &mut (),
        opened,
        path,
        closing_link,
        permits_address,
    )
}

pub(crate) fn process_opened_with<T, P, Ie, Ik, B, A>(
    phases: &mut impl DispatchWith<T, P, A>,
    application: &mut A,
    opened: &OpenedPacket<B, T::Link, VersionOf<P>>,
    path: &PathKey<P>,
    closing_link: bool,
    permits_address: impl FnOnce(&OpenedPacket<B, T::Link, VersionOf<P>>) -> bool,
) -> PacketResult<T, P>
where
    T: Choices<Clock: 'static>,
    B: AsRef<[u8]>,
    P: ProtocolList + LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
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
        dispatch_frames::<T, P, Ie, Ik, VersionOf<P>>(opened, path, true, |frame, facts| {
            let closing = phases.close_written();
            phases.dispatch_with(application, over, frame, facts, closing)
        })?;
        return Ok(PacketOutcome::Closing);
    }
    check_header::<T, P, Ie, _>(opened)?;
    let admission = match phases.admit(opened) {
        Ok(admission) => admission,
        Err(reason) => return Ok(PacketOutcome::Dropped(reason)),
    };
    if <T::Side as CommonSide>::ROLE == Role::Client
        && let Some(version) = opened.initial_version
    {
        phases.note_server_initial_opened(version);
    }
    if !phases.allows_address(over, opened.number().get()) || !permits_address(opened) {
        return Ok(PacketOutcome::Dropped(DropReason::OldLocalAddress));
    }
    if <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED {
        phases.report_opened(opened);
    }
    accept_key_generation::<T, P, Ie>(phases, opened)?;
    let facts =
        dispatch_frames::<T, P, Ie, Ik, VersionOf<P>>(opened, path, false, |frame, facts| {
            let closing = phases.close_written();
            phases.dispatch_with(application, over, frame, facts, closing)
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
