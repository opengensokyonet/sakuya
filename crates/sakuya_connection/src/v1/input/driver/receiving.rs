//! Receive owned datagrams on a logical path, settling changes between packets.

use bytes::Bytes;
use frunk_core::{HList, coproduct::CoproductSelector};
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, LoanHost, LoanNeeds},
    capability::{ContributionNeeds, DispatchSum},
    id::Numbered,
    need::{Clock, Mut, OwnKey, Plus, PlusView, Pos},
};
use nitori_io::SplitTo;
use sakuya_link::Link;
use sakuya_recovery_v1::{factory::LendCongestion, packet_number_space::PacketNumberSpaceKind};
use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_stream_v1::connection::{AbortCause, CloseReason};
use sakuya_wire::parts::{CoprodInjector, Selector};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    encryption_level::EncryptionLevel,
    frame::{FrameType, set::FrameSet},
    transport_parameters::disable_active_migration::DisableActiveMigration,
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    dispatch::{DispatchFacts, FrameFieldsErrors, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    feedback::{FeedbackRunOf, FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback},
    kind::{ConnectionPriority, LogicalPath},
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, EventsOf, OwnZeroRttKeysOf, Part, Side,
        amplification::driver::{
            CountReceivedDatagram, ValidateAfterHandshake, count_received_datagram,
            validate_after_handshake,
        },
        common_choices::CommonSide,
        error::{ConnectionError, V1ConnectionErrorOf},
        events::PacketEvents,
        keys::RetireEarlyKeys,
        migration::{
            MigrationPolicy,
            driver::{CheckAddress, check_address},
            rules::{
                PathValidationClose,
                native::{
                    ApplyProcessedPacket, ApplyValidation, RequestLinkPath, apply_processed_packet,
                    apply_validation, request_link_path,
                },
            },
        },
        new_token::NewTokenIssuance,
        parameters::PartSlots,
        receive::{
            DropReason, OpenedPacket, PacketOutcome, ReceivedPacket,
            process_driver::{ProcessOpened, ReceivePacketNeeds, process_opened, receive_packet},
            v1_error,
        },
        recovery::{CongestionPartOf, OthersOf, RecoveryFactoryOf},
        state_choices::{MigrationPolicyOf, StateSide},
    },
};

use super::super::{DatagramPacket, StoppedDatagram, destination_of};
use super::{
    FinishReceive, NextOwnedInput, NoteClosingDatagram, PathInput, ReceiveLoopNeeds,
    ReceiveNextOwnedExt, ReceiveProgress, ReceiveUnprotected, finish_receive,
    note_closing_datagram, outcome::close_for_receive, receive_unprotected,
};

type LinkOf<T> = <T as ConnectionChoices>::Link;
type Payload<T> = <LinkOf<T> as Link>::Payload;
type Packet<T> = ReceivedPacket<Payload<T>, LinkOf<T>>;
type Arrival<T> = (LinkIdOf<T>, ConnectionId, EncryptionLevel, InstantOf<T>);
type CountArrival<T> = HList![CountReceivedDatagram<T>];
type RequestCandidate<T, P> = HList![CheckAddress<T>, RequestLinkPath<T, P>];
type Outcome<T, P> = Result<PacketOutcome<Payload<T>, LinkOf<T>>, ConnectionErrorOf<P>>;
type ValidationOutcome<T, P> =
    HList![ApplyValidation<T, P>, FinishReceive<T, P>, Mut<PathInput<T>>];
type ReceiveClock<T> = Clock<<T as ConnectionChoices>::Clock>;
type Operations<T, P, Q> = HList![
    ReceivePacketNeeds<T, P, Q>, ProcessOpened<T, P, Q>, FinishReceive<T, P>,
    Plus<RequestCandidate<T, P>>, ReceiveUnprotected<T, P, Q>, Plus<CountArrival<T>>,
    ApplyProcessedPacket<T, P>, Plus<ValidationOutcome<T, P>>, ValidateAfterHandshake<T>,
    NoteClosingDatagram<T>, Mut<PathInput<T>>, OwnKey<PathKey<P>>, ReceiveClock<T>,
];

/// Incoming queues and the work that follows taking an owned packet.
pub type ReceivePathNeeds<T, P, Q> = ReceiveLoopNeeds<T, P, Plus<Operations<T, P, Q>>>;

enum Next {
    Wire,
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
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>
        + ContributionNeeds<FrameReceivers>
        + ContributionNeeds<FrameFeedback>,
    <W as CallFamily>::C: CallKind<
            <W as CallFamily>::Q,
            <W as CallFamily>::K,
            Needs = ReceivePathNeeds<T, P, <W as CallFamily>::Q>,
        >,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + StreamResetsOf
        + FeedbackSummariesOf
        + 'static,
    Payload<T>: SplitTo + AsRef<[u8]> + AsMut<[u8]> + Into<Bytes>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    OwnZeroRttKeysOf<T>: RetireEarlyKeys<InstantOf<T>>,
    <T::Side as Side>::Own: Numbered,
    <T::Side as StateSide>::NewTokens: Numbered + NewTokenIssuance<<T::Link as Link>::Peer>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    P::Kind: CoproductSelector<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, Ie>,
    PartSlots<Part>: Selector<Option<DisableActiveMigration>, D>,
    <W as CallFamily>::Q: for<'b> DispatchSum<
            FrameReceivers,
            <P as FrameSet>::Run<Bytes>,
            (
                &'b DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
                bool,
            ),
            Result<(), ConnectionErrorOf<P>>,
        >,
    <W as CallFamily>::Q: for<'s> DispatchSum<
            FrameFeedback,
            FeedbackRunOf<'s, FeedbackSummaryOf<T, P>>,
            (InstantOf<T>, PacketNumberSpaceKind),
            (),
        >,
{
    loop {
        let mut datagram = match host
            .receive_next_owned::<Plus<Operations<T, P, W::Q>>>()
            .await
        {
            NextOwnedInput::Validation => {
                let next = host.with(|mut driver| {
                    let mut needs = driver.needs().take::<Plus<Operations<T, P, W::Q>>, _>();
                    let now = needs.take::<ReceiveClock<T>, _>().now();
                    apply_current_validation::<T, P, Ie, _>(
                        needs.take::<Plus<ValidationOutcome<T, P>>, _>(),
                        now,
                    )
                });
                if matches!(next, Next::Settle | Next::Stop) {
                    host.with(|mut driver| driver.settle(ConnectionPriority::Receive))
                        .await;
                }
                continue;
            }
            NextOwnedInput::Packet(packet) => {
                let next = host.with(|mut driver| {
                    let mut needs = driver.needs().take::<Plus<Operations<T, P, W::Q>>, _>();
                    let arrival = arrival_of_packet::<T>(&packet);
                    let outcome = receive_packet::<T, P, W::Q, _, Ie, Ik, _>(
                        needs.take::<ReceivePacketNeeds<T, P, W::Q>, _>(),
                        packet,
                        |_| true,
                    );
                    apply_packet::<T, P, W::Q, Ie, D, _>(&mut needs, outcome, &arrival, None)
                });
                if matches!(next, Next::Settle | Next::Stop) {
                    host.with(|mut driver| driver.settle(ConnectionPriority::Receive))
                        .await;
                }
                continue;
            }
            NextOwnedInput::Datagram(datagram, dcid_len) => {
                StoppedDatagram::new(datagram, dcid_len)
            }
            NextOwnedInput::Stopped => {
                let saved = host.with(|mut driver| {
                    driver
                        .needs()
                        .take::<Plus<Operations<T, P, W::Q>>, _>()
                        .take::<Mut<PathInput<T>>, _>()
                        .stopped
                        .take()
                });
                let Some(saved) = saved else {
                    continue;
                };
                saved
            }
        };
        loop {
            let next = host.with(|mut driver| {
                let mut needs = driver.needs().take::<Plus<Operations<T, P, W::Q>>, _>();
                let over = datagram.arrival.link().id().clone();
                if !datagram.counted {
                    datagram.counted = count_arrival::<T, _>(
                        needs.take::<Plus<CountArrival<T>>, _>(),
                        &over,
                        datagram.size,
                    );
                }
                if let Some(opened) = datagram.opened.take() {
                    let arrival = arrival_of_opened::<T>(&opened);
                    let path = needs.take::<OwnKey<PathKey<P>>, _>();
                    let outcome = process_opened::<T, P, W::Q, Payload<T>, Ie, Ik, _>(
                        needs.take::<ProcessOpened<T, P, W::Q>, _>(),
                        &opened,
                        &path,
                        false,
                        |_| true,
                    );
                    return apply_packet::<T, P, W::Q, Ie, D, _>(
                        &mut needs,
                        outcome,
                        &arrival,
                        Some(&mut datagram),
                    );
                }
                match datagram.next_packet(<T::Side as CommonSide>::ROLE) {
                    Some(DatagramPacket::Protected(packet)) => {
                        let arrival = arrival_of_packet::<T>(&packet);
                        let outcome = receive_packet::<T, P, W::Q, _, Ie, Ik, _>(
                            needs.take::<ReceivePacketNeeds<T, P, W::Q>, _>(),
                            packet,
                            |_| true,
                        );
                        apply_packet::<T, P, W::Q, Ie, D, _>(
                            &mut needs,
                            outcome,
                            &arrival,
                            Some(&mut datagram),
                        )
                    }
                    Some(DatagramPacket::Unprotected(packet)) => {
                        if receive_unprotected::<T, P, W::Q, _, _>(
                            needs.take::<ReceiveUnprotected<T, P, W::Q>, _>(),
                            packet,
                            &over,
                            datagram.arrival.at(),
                        )
                        .is_break()
                        {
                            Next::Stop
                        } else {
                            Next::Wire
                        }
                    }
                    None => {
                        validate_after_handshake::<T, _>(
                            needs.take::<ValidateAfterHandshake<T>, _>(),
                            &over,
                        );
                        note_closing_datagram::<T, _>(
                            needs.take::<NoteClosingDatagram<T>, _>(),
                            &over,
                        );
                        Next::Done
                    }
                }
            });
            if matches!(next, Next::Settle | Next::Stop) {
                host.with(|mut driver| driver.settle(ConnectionPriority::Receive))
                    .await;
            }
            if matches!(next, Next::Done | Next::Stop) {
                break;
            }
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

fn apply_packet<T, P, Q, Ie, D, I: Pos>(
    needs: &mut PlusView<'_, Operations<T, P, Q>, I>,
    outcome: Outcome<T, P>,
    arrival: &Arrival<T>,
    datagram: Option<&mut StoppedDatagram<T::Link>>,
) -> Next
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + StreamResetsOf
        + FeedbackSummariesOf
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    Q: ContributionNeeds<FrameReceivers> + ContributionNeeds<FrameFeedback> + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    <T::Side as Side>::Own: Numbered,
    <T::Side as StateSide>::NewTokens: Numbered + NewTokenIssuance<<T::Link as Link>::Peer>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    <P as ConnectionErrorsOf>::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, Ie>,
    PartSlots<Part>: Selector<Option<DisableActiveMigration>, D>,
{
    let (over, destination, level, at) = arrival;
    match finish_receive::<T, P, _>(
        needs.take::<FinishReceive<T, P>, _>(),
        outcome,
        *level,
        *at,
        datagram.is_some(),
    ) {
        ReceiveProgress::Next => Next::Wire,
        ReceiveProgress::Stop => Next::Stop,
        ReceiveProgress::Processed { may_move_peer } => {
            let requested = apply_processed_packet::<T, P, _>(
                needs.take::<ApplyProcessedPacket<T, P>, _>(),
                over,
                *destination,
                may_move_peer,
                *at,
            );
            match apply_current_validation::<T, P, Ie, _>(
                needs.take::<Plus<ValidationOutcome<T, P>>, _>(),
                *at,
            ) {
                Next::Wire if requested => Next::Settle,
                next => next,
            }
        }
        ReceiveProgress::AwaitingLinkPath(opened) => {
            let datagram =
                datagram.expect("only a packet in an owned datagram can start a link path");
            match request_candidate::<T, P, D, _>(
                needs.take::<Plus<RequestCandidate<T, P>>, _>(),
                &opened,
            ) {
                Ok(()) => {
                    datagram.opened = Some(opened);
                    Next::Settle
                }
                Err(reason) => {
                    finish_receive::<T, P, _>(
                        needs.take::<FinishReceive<T, P>, _>(),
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

fn apply_current_validation<T, P, Ie, I: Pos>(
    mut needs: PlusView<'_, ValidationOutcome<T, P>, I>,
    at: InstantOf<T>,
) -> Next
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    <T::Side as StateSide>::NewTokens: Numbered + NewTokenIssuance<<T::Link as Link>::Peer>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    <P as ConnectionErrorsOf>::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, Ie>,
{
    needs.take::<Mut<PathInput<T>>, _>().validation_changed = false;
    let close = match apply_validation::<T, P, _>(needs.take::<ApplyValidation<T, P>, _>(), at) {
        Ok(true) => return Next::Settle,
        Ok(false) => return Next::Wire,
        Err(close) => close,
    };
    let finish = needs.take::<FinishReceive<T, P>, _>();
    match close {
        PathValidationClose::Silently => close_for_receive::<T, P, _>(
            finish,
            CloseReason::Aborted(AbortCause::PathValidationFailed),
        ),
        PathValidationClose::NoViablePath => {
            finish_receive::<T, P, _>(
                finish,
                Err(v1_error::<P, Ie>(ConnectionError::NoViablePath)),
                EncryptionLevel::OneRtt,
                at,
                false,
            );
        }
    }
    Next::Stop
}

fn count_arrival<T: Choices, I: Pos>(
    mut needs: PlusView<'_, CountArrival<T>, I>,
    over: &LinkIdOf<T>,
    len: usize,
) -> bool {
    count_received_datagram::<T, <I::Inner as Pos>::Head>(
        needs.take::<CountReceivedDatagram<T>, _>(),
        over,
        len,
    )
}

fn request_candidate<T, P, D, I: Pos>(
    mut needs: PlusView<'_, RequestCandidate<T, P>, I>,
    packet: &OpenedPacket<T::Link>,
) -> Result<(), DropReason>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    PartSlots<Part>: Selector<Option<DisableActiveMigration>, D>,
{
    let arrival = packet.arrival();
    if !check_address::<T, <I::Inner as Pos>::Head>(
        needs.take::<CheckAddress<T>, _>(),
        arrival.link().id(),
        packet.number().get(),
    ) {
        return Err(DropReason::OldLocalAddress);
    }
    if !request_link_path::<T, P, D, _>(
        needs.take::<RequestLinkPath<T, P>, _>(),
        arrival.link().clone(),
        packet.destination(),
        arrival.at(),
    ) {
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
    Q: Composition<Priority = ConnectionPriority>
        + ContributionNeeds<FrameReceivers>
        + ContributionNeeds<FrameFeedback>,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + StreamResetsOf
        + FeedbackSummariesOf
        + 'static,
    Payload<T>: SplitTo + AsRef<[u8]> + AsMut<[u8]> + Into<Bytes>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    OwnZeroRttKeysOf<T>: RetireEarlyKeys<InstantOf<T>>,
    <T::Side as Side>::Own: Numbered,
    <T::Side as StateSide>::NewTokens: Numbered + NewTokenIssuance<<T::Link as Link>::Peer>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    P::Kind: CoproductSelector<FrameType, Ik>,
    <P as ConnectionErrorsOf>::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, Ie>,
    PartSlots<Part>: Selector<Option<DisableActiveMigration>, D>,
{
    type Needs = ReceivePathNeeds<T, P, Q>;
    type Op = ReceivePath<T, P, Ie, Ik, D>;

    fn start(_: &mut ()) -> Self::Op {
        ReceivePath::new()
    }
}
