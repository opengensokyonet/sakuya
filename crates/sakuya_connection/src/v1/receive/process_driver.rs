//! Apply an opened packet on a logical path, in wire order.

use bytes::Bytes;
use frunk_core::{HList, coproduct::CoproductSelector};
use nitori_driver::{
    call::Composition,
    capability::{DispatchSum, PieceList, PiecesOf},
    need::{EmptyPos, Members, Mut, OwnKey, Plus, PlusView, Pos, Ref, Under},
};
use sakuya_link::Link;
use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_wire::parts::CoprodInjector;
use sakuya_wire_v1::frame::{FrameType, set::FrameSet};

use crate::{
    clock::{InstantOf, LinkIdOf},
    dispatch::{DispatchFacts, FrameFieldsErrors, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    part::ProtocolContributions,
    role::LinkPathRole,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices, EventsOf, MigrationPolicyOf, OwnZeroRttKeysOf,
        error::{ConnectionError, V1ConnectionErrorOf},
        events::{ConnectionEventSink, ConnectionEvents, PacketEvents},
        keys::{BeginZeroRttRetirement, RetireEarlyKeys, begin_zero_rtt_retirement},
        migration::{
            MigrationPolicy,
            driver::{CheckAddress, check_address},
        },
        spaces::driver::PacketNumbers,
    },
};

use super::{
    DropReason, OpenedPacket, Opening, PacketOutcome, ReceivedPacket,
    dispatch_driver::{DispatchFramesNeeds, dispatch_frames},
    opened_driver::{AcceptKeyGeneration, accept_key_generation, check_header, report_packet},
    packet_driver::{NotePeerConnectionId, OpenPacketNeeds, note_peer_connection_id, open_packet},
    record_driver::{AdmitPacketNeeds, RecordPacketNeeds, admit_packet, record_packet},
    v1_error,
};

type Report<T, P> = Mut<ConnectionEventSink<EventsOf<T, P>>>;
type Steps<T, P, Q> = HList![
    BeginZeroRttRetirement<T, P>, CheckAddress<T>, NotePeerConnectionId<T>, AdmitPacketNeeds<T>, Report<T, P>,
    AcceptKeyGeneration<T, P>, DispatchFramesNeeds<T, P, Q>, RecordPacketNeeds<T, P>,
];

/// Successive borrows for processing one opened packet on a logical path.
pub type ProcessOpened<T, P, Q> = Plus<Steps<T, P, Q>>;

type LinkRoles<T> =
    Under<PacketNumbers, HList![OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>]>;
type ReceivePacket<T, P, Q> = HList![
    LinkRoles<T>, OpenPacketNeeds<T>, AdmitPacketNeeds<T>, OwnKey<PathKey<P>>, ProcessOpened<T, P, Q>,
];

/// Successive borrows for a packet received on this logical path.
pub type ReceivePacketNeeds<T, P, Q> = Plus<ReceivePacket<T, P, Q>>;

/// Check the current link role, open the packet, and process it. A server
/// with an authenticated 1-RTT packet on a new logical link returns the
/// opened packet for the receiving call to build that link path.
pub fn receive_packet<T, P, Q, Payload, Ie, Ik, I: Pos>(
    mut needs: PlusView<'_, ReceivePacket<T, P, Q>, I>,
    packet: ReceivedPacket<Payload, T::Link>,
    permits_address: impl FnOnce(&OpenedPacket<T::Link>) -> bool,
) -> Result<PacketOutcome<Payload, T::Link>, ConnectionErrorOf<P>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    OwnZeroRttKeysOf<T>: RetireEarlyKeys<InstantOf<T>>,
    Payload: AsMut<[u8]> + Into<Bytes>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    Q: Composition + PieceList<FrameReceivers>,
    P::Kind: CoproductSelector<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, Ie>,
    for<'a, 'b> PiecesOf<'a, Q, FrameReceivers>: ProtocolContributions<
            P,
            Protocol: DispatchSum<
                FrameReceivers,
                <P as FrameSet>::Run<Bytes>,
                (
                    &'b DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
                    bool,
                ),
                Result<(), ConnectionErrorOf<P>>,
            >,
        >,
{
    let role = {
        let link = packet.arrival().link().id();
        let roles = needs.take::<LinkRoles<T>, _>();
        roles
            .iter()
            .find_map(|(_, frunk_core::hlist_pat![over, role])| (link == over).then_some(**role))
    };
    let opened =
        match open_packet::<T, _, EmptyPos>(needs.take::<OpenPacketNeeds<T>, _>(), packet, role)
            .map_err(|source| v1_error::<P, Ie>(ConnectionError::AeadLimitReached { source }))?
        {
            Opening::Opened(opened) => opened,
            Opening::Done(outcome) => return Ok(outcome),
        };
    let Some(role) = role else {
        return Ok(
            match admit_packet(needs.take::<AdmitPacketNeeds<T>, _>(), &opened) {
                Ok(_) => PacketOutcome::AwaitingLinkPath(opened),
                Err(reason) => PacketOutcome::Dropped(reason),
            },
        );
    };
    let path = needs.take::<OwnKey<PathKey<P>>, _>();
    process_opened::<T, P, Q, Payload, Ie, Ik, _>(
        needs.take::<ProcessOpened<T, P, Q>, _>(),
        &opened,
        &path,
        matches!(role, LinkPathRole::Closing(_)),
        permits_address,
    )
}

/// Handle the packet on an existing link path. The caller checks that
/// migration still permits its source after packet-number admission.
pub fn process_opened<T, P, Q, Payload, Ie, Ik, I: Pos>(
    mut needs: PlusView<'_, Steps<T, P, Q>, I>,
    opened: &OpenedPacket<T::Link>,
    path: &PathKey<P>,
    closing_link: bool,
    permits_address: impl FnOnce(&OpenedPacket<T::Link>) -> bool,
) -> Result<PacketOutcome<Payload, T::Link>, ConnectionErrorOf<P>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + FrameFieldsErrors<P> + StreamResetsOf + 'static,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    OwnZeroRttKeysOf<T>: RetireEarlyKeys<InstantOf<T>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    Q: Composition + PieceList<FrameReceivers>,
    P::Kind: CoproductSelector<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, Ie>,
    for<'a, 'b> PiecesOf<'a, Q, FrameReceivers>: ProtocolContributions<
            P,
            Protocol: DispatchSum<
                FrameReceivers,
                <P as FrameSet>::Run<Bytes>,
                (
                    &'b DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
                    bool,
                ),
                Result<(), ConnectionErrorOf<P>>,
            >,
        >,
{
    if opened.one_rtt.is_some() {
        begin_zero_rtt_retirement::<T, P, <I::Inner as Pos>::Head>(
            needs.take::<BeginZeroRttRetirement<T, P>, _>(),
        );
    }
    note_peer_connection_id::<T, _>(needs.take::<NotePeerConnectionId<T>, _>(), opened);
    if closing_link {
        if <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED
            && admit_packet(needs.take::<AdmitPacketNeeds<T>, _>(), opened).is_ok()
        {
            report_packet::<T, P>(needs.take::<Report<T, P>, _>(), opened);
        }
        dispatch_frames::<T, P, Q, Ie, Ik, _>(
            needs.take::<DispatchFramesNeeds<T, P, Q>, _>(),
            opened,
            path,
            true,
        )?;
        return Ok(PacketOutcome::Closing);
    }
    check_header::<T, P, Ie>(opened)?;
    let admission = match admit_packet(needs.take::<AdmitPacketNeeds<T>, _>(), opened) {
        Ok(admission) => admission,
        Err(reason) => return Ok(PacketOutcome::Dropped(reason)),
    };
    if !check_address::<T, <<I::Inner as Pos>::Tail as Pos>::Head>(
        needs.take::<CheckAddress<T>, _>(),
        opened.arrival().link().id(),
        opened.number().get(),
    ) || !permits_address(opened)
    {
        return Ok(PacketOutcome::Dropped(DropReason::OldLocalAddress));
    }
    report_packet::<T, P>(needs.take::<Report<T, P>, _>(), opened);
    accept_key_generation::<T, P, Ie, _>(needs.take::<AcceptKeyGeneration<T, P>, _>(), opened)?;
    let facts = dispatch_frames::<T, P, Q, Ie, Ik, _>(
        needs.take::<DispatchFramesNeeds<T, P, Q>, _>(),
        opened,
        path,
        false,
    )?
    .expect("a packet on a live path has frame facts");
    let highest_numbered = record_packet::<T, P, _>(
        needs.take::<RecordPacketNeeds<T, P>, _>(),
        opened,
        admission,
        &facts,
    );
    Ok(PacketOutcome::Processed {
        highest_numbered,
        non_probing: facts.is_non_probing(),
    })
}
