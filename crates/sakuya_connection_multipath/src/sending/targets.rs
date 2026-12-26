//! The application ACK and connection ID frames of the paths, in their
//! multipath form, on the filled path's datagram.
//!
//! Once the handshake concludes with the multipath extension, the filled
//! path writes its own as PATH_ACK, PATH_NEW_CONNECTION_ID and
//! PATH_RETIRE_CONNECTION_ID frames in place of version 1's, which name
//! path zero (RFC 10069 §2.3, §3.2), path zero included.
//!
//! A path writes its own frames while its send side has an active link
//! path that supports the minimum datagram size (RFC 9000 §14.2).
//! Otherwise another path carries its ACKs, including for late packets
//! on an abandoned path (RFC 10069 §§3.4.3, 4.1). It also carries the
//! connection ID frames of a path that still has a send side (§§4.4–4.5),
//! including a prepared path the peer cannot use before it learns its IDs.
//! Planning, writing and settling use the state of the path the frame
//! names, never the carrier's.
//!
//! No frame names a path ID above the peer's limit: the peer would close
//! the connection (§4), and the frame waits for a MAX_PATH_ID covering
//! it. Nor does a path's connection ID frame follow its PATH_ABANDON
//! (§3.4): the path table knows of the abandonment as soon as the frame
//! is written or received, while the send side ends after the loan.
//!
//! Unlike version 1's writers, these report no frame write event to the
//! filling (`Ack`, `NewConnectionId`, `RetireConnectionId`), not even for
//! the filled path's own frames. A datagram carrying them therefore
//! defers no `SharedSendInputsChanged` and fires no
//! `LocalConnectionIdsChanged`. Both only wake planners, those of the
//! logical path's other link paths and, for the latter, the carriers of
//! a path unable to send its own frames (`WakeCarriers`). Writing a frame
//! only takes it from what is pending, and every planner gathers again
//! before it waits, so none of them needs the wake to send: at most a
//! spurious wake is saved. No timing depends on the events either: the
//! write rearms the path's ACK timer itself
//! (`LogicalPathColumns::write_ack`), the filling refreshes the
//! connection ID deadlines for every datagram, whatever it carries, and a
//! frame that is pending again after loss wakes every sender through
//! `PathControlPending` (`SettleTargetFeedback`).

use core::{marker::PhantomData, ops::Sub, time::Duration};
use nitori_driver::{
    need::{At, Defer, Members, Pos, Ref, Under, View},
    nitori_hetero::{List, list_pat},
    react::{Reaction, ReactionPoint},
};
use sakuya_connection::{
    clock::{InstantOf, LinkIdOf},
    connection_id::{
        Rfc9000ConnectionIdFrames,
        local::{NewConnectionIdIntent, NewConnectionIdSummary, PendingNewConnectionIds},
        sequence_map::PendingRetireConnectionIds,
    },
    feedback::InjectSummary,
    frame_source::FrameSource,
    kind::PathEntryKey,
    part::BasePartIndex,
    role::{ActiveLinkPath, has_usable_active_link},
    send_strategy::{DriverContent, LinkPathPreference},
    share::LogicalPathKeys,
    v1::{
        Choices, DestinationConnectionIdStrategyOf, LocalConnectionIdStrategyOf,
        close_request::DatagramAcceptance,
        connection_ids::PathDestinationConnectionIdsOf,
        feedback::AckSummary,
        send::{
            GatherPaths, OtherPaths, PathAckState, PathReading, RetireConnectionIdIntent,
            RetireConnectionIdSummary, Rfc9000ApplicationAck, SendIntents, SendPaths, SendingPath,
            pending_driver::withdraw_application_ack_and_id_intents,
        },
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_var_int::VarIntField;
use sakuya_wire::parts::{Alternative, Sum3};
use sakuya_wire_multipath::{frame::path_ack::PathAckFrame, path_id::PathId};
use sakuya_wire_v1::frame::write::{AckOnlyClass, InFlightClass};

use super::{Intents, PathControlPending};
use crate::frames::{
    MultipathApplicationAck, MultipathConnectionIdFrames, PathSummary,
    control::{
        PathAckIntent, PathConnectionIdFrameKind, PathConnectionIdIntent, PathConnectionIdTarget,
    },
    new_id_frame, retire_id_frame,
};
use crate::paths::{PathStatus, Paths, budget::PathLimitPolicy};

/// Gather the frames the other paths cannot carry themselves.
pub(super) fn gather_targets<T, P, J, Idx>(
    table: &Paths<impl PathLimitPolicy>,
    paths: &OtherPaths<'_, T, P>,
    out: &mut DriverContent<J>,
) where
    T: Choices,
    P: LogicalPathKeys<Key = PathId>,
    J: Alternative<Intents, Idx>,
    LocalConnectionIdStrategyOf<T>: PendingNewConnectionIds,
    DestinationConnectionIdStrategyOf<T>: PendingRetireConnectionIds,
{
    paths.each_other(|&path, other| {
        if other.ids.is_some() && other.has_active_link_path() {
            return;
        }
        // An abandoned path writes no more connection ID frames: its local
        // strategy stops issuing, and its destination strategy is gone.
        // Its send side ends only after the loan, while the table knows
        // at once, even when this loan wrote its PATH_ABANDON (§3.4).
        gather_path::<T, J, Idx>(
            table,
            path,
            &other,
            true,
            other.ids.is_some() && !table.ignores_ids(path),
            out,
        );
    });
}

/// Whether the link path of `path` gives way to the link paths of other
/// logical paths for the content of any active link path: either endpoint
/// marked the path as backup (RFC 10069 §3.3). A path no endpoint marked,
/// or one the table does not hold, is used as usual.
pub(super) fn preference_of(
    table: &Paths<impl PathLimitPolicy>,
    path: PathId,
) -> LinkPathPreference {
    match table.statuses(path) {
        Some(statuses)
            if statuses.local == Some(PathStatus::Backup)
                || statuses.peer == Some(PathStatus::Backup) =>
        {
            LinkPathPreference::Standby
        }
        _ => LinkPathPreference::Regular,
    }
}

/// Gather the filled path's own application ACK and connection ID frames
/// in their multipath form, in place of the frames version 1 gathered for
/// it: with the multipath extension, those name path zero (RFC 10069 §2.3,
/// §3.2). Once the handshake concludes, path zero uses the multipath form
/// too (§2.3, SHOULD; §3.2, SHOULD).
pub(super) fn gather_own<T, P, J, Idx>(
    table: &Paths<impl PathLimitPolicy>,
    paths: &GatherPaths<'_, T, P>,
    out: &mut DriverContent<J>,
) where
    T: Choices,
    P: LogicalPathKeys<Key = PathId>,
    J: Alternative<Intents, Idx> + Alternative<SendIntents, BasePartIndex>,
    LocalConnectionIdStrategyOf<T>: PendingNewConnectionIds,
    DestinationConnectionIdStrategyOf<T>: PendingRetireConnectionIds,
{
    withdraw_application_ack_and_id_intents::<J, BasePartIndex>(out);
    let path = *paths.own_key;
    gather_path::<T, J, Idx>(table, path, &paths.own, true, !table.ignores_ids(path), out);
}

// Gather the frames of `path`: its ACK frame when `ack`, its connection ID
// frames when `ids`. A frame of a path ID above the peer's limit waits for
// a MAX_PATH_ID covering it (RFC 10069 §4).
fn gather_path<T, J, Idx>(
    table: &Paths<impl PathLimitPolicy>,
    path: PathId,
    reading: &PathReading<'_, T>,
    ack: bool,
    ids: bool,
    out: &mut DriverContent<J>,
) where
    T: Choices,
    J: Alternative<Intents, Idx>,
    LocalConnectionIdStrategyOf<T>: PendingNewConnectionIds,
    DestinationConnectionIdStrategyOf<T>: PendingRetireConnectionIds,
{
    if !table.peer_allows(path) {
        return;
    }
    let mut push = |intent: Intents| out.intents.push(J::inject(intent));
    if ack && let Some(ack) = reading.wanted_ack() {
        push(Sum3::V1(PathAckIntent {
            path,
            len: PathAckFrame::new(VarIntField::shortest(path), ack.shortest).encoded_len(),
            piggyback: ack.piggyback,
        }));
    }
    if !ids {
        return;
    }
    if let Some(local) = reading.local_strategy() {
        for disclosure in reading.waiting_disclosures() {
            if let Some(pending) = local.peek_pending(disclosure.sequence()) {
                push(Sum3::V2(PathConnectionIdIntent {
                    kind: PathConnectionIdFrameKind::New,
                    target: PathConnectionIdTarget {
                        path,
                        sequence: disclosure.sequence(),
                    },
                    len: new_id_frame(path, &pending).encoded_len(),
                }));
            }
        }
    }
    if let Some(destination) = reading.destination() {
        for retirement in reading.waiting_retirements() {
            if let Some(pending) = destination.peek_pending(retirement.sequence()) {
                push(Sum3::V2(PathConnectionIdIntent {
                    kind: PathConnectionIdFrameKind::Retire,
                    target: PathConnectionIdTarget {
                        path,
                        sequence: retirement.sequence(),
                    },
                    len: retire_id_frame(path, &pending).encoded_len(),
                }));
            }
        }
    }
}

/// The item of a planned intent of the multipath part.
pub(super) fn intent_item(intent: &Intents) -> super::Items<'_> {
    match intent {
        Sum3::V0(control) => sakuya_wire::parts::Sum4::V0(control),
        Sum3::V1(ack) => sakuya_wire::parts::Sum4::V1(*ack),
        Sum3::V2(PathConnectionIdIntent {
            kind: PathConnectionIdFrameKind::New,
            target,
            ..
        }) => sakuya_wire::parts::Sum4::V2(*target),
        Sum3::V2(PathConnectionIdIntent {
            kind: PathConnectionIdFrameKind::Retire,
            target,
            ..
        }) => sakuya_wire::parts::Sum4::V3(*target),
        Sum3::Next(never) => match *never {},
    }
}

/// Write the PATH_ACK of `intent`'s path, the filled one (`sending`) or
/// another, while the path still wants one.
pub(super) fn write_ack<T, P, W, Position, Idx>(
    paths: &mut SendPaths<'_, T, P>,
    sending: SendingPath<'_, PathId>,
    intent: PathAckIntent,
    packet: sakuya_connection::frame_source::driver::PacketForFrameSource<'_, W, Position>,
) -> Supplied<W, sakuya_connection::write::ClassOfSource, Position>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys<Key = PathId>,
    InstantOf<T>: Copy + Ord + Sub<Output = Duration>,
    W: PacketWriting,
    Position: PacketPosition,
    SummaryOf<W>: InjectSummary<PathSummary<AckSummary<InstantOf<T>>>, Idx>,
{
    let now = paths.now;
    // The timer table is lent beside the columns.
    let SendPaths {
        own,
        others,
        timers,
        ..
    } = paths;
    let columns = if sending.is(&intent.path) {
        Some(own.reborrow())
    } else {
        others.path_mut(&intent.path)
    };
    let Some(mut columns) = columns else {
        return packet.unchanged();
    };
    if !columns.wants_application_ack() {
        return packet.unchanged();
    }
    columns.write_ack(timers, |state| {
        packet.supply::<_, Idx>(
            &mut WriteAck {
                path: intent.path,
                state,
                now,
            },
            (),
        )
    })
}

/// Write the PATH_NEW_CONNECTION_ID of `target`, while its path has a send
/// side and neither side has abandoned it in the `table`.
pub(super) fn write_new_id<T, P, W, Position, Idx>(
    table: &Paths<impl PathLimitPolicy>,
    paths: &mut SendPaths<'_, T, P>,
    sending: SendingPath<'_, PathId>,
    target: PathConnectionIdTarget,
    packet: sakuya_connection::frame_source::driver::PacketForFrameSource<'_, W, Position>,
) -> Supplied<W, sakuya_connection::write::ClassOfSource, Position>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId>,
    LocalConnectionIdStrategyOf<T>: PendingNewConnectionIds,
    W: PacketWriting,
    Position: PacketPosition,
    SummaryOf<W>: InjectSummary<PathSummary<NewConnectionIdSummary>, Idx>,
{
    if table.ignores_ids(target.path) {
        return packet.unchanged();
    }
    let Some(columns) = paths.path_mut(sending, &target.path) else {
        return packet.unchanged();
    };
    if columns.ids.is_none() {
        return packet.unchanged();
    }
    packet.supply::<_, Idx>(
        &mut WriteNewId {
            path: target.path,
            local: columns.local_ids.local_strategy_mut(),
        },
        target.sequence,
    )
}

/// Write the PATH_RETIRE_CONNECTION_ID of `target`, while its path has a
/// send side and neither side has abandoned it in the `table`.
pub(super) fn write_retire_id<T, P, W, Position, Idx>(
    table: &Paths<impl PathLimitPolicy>,
    paths: &mut SendPaths<'_, T, P>,
    sending: SendingPath<'_, PathId>,
    target: PathConnectionIdTarget,
    packet: sakuya_connection::frame_source::driver::PacketForFrameSource<'_, W, Position>,
) -> Supplied<W, sakuya_connection::write::ClassOfSource, Position>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId>,
    DestinationConnectionIdStrategyOf<T>: PendingRetireConnectionIds,
    W: PacketWriting,
    Position: PacketPosition,
    SummaryOf<W>: InjectSummary<PathSummary<RetireConnectionIdSummary>, Idx>,
{
    if table.ignores_ids(target.path) {
        return packet.unchanged();
    }
    let Some(ids) = paths.send_side_mut(sending, &target.path) else {
        return packet.unchanged();
    };
    packet.supply::<_, Idx>(
        &mut WriteRetireId {
            path: target.path,
            destination: ids.destination_mut(),
        },
        target.sequence,
    )
}

// The writers below only write: the part's feedback settles the summaries
// at the paths they name (crate::feedback), and the intents are gathered
// from those paths' state again for every datagram.

struct WriteAck<'w, 's, T: Choices> {
    path: PathId,
    state: &'w mut PathAckState<'s, T>,
    now: InstantOf<T>,
}

impl<T: Choices> FrameSource for WriteAck<'_, '_, T>
where
    InstantOf<T>: Copy + Ord + Sub<Output = Duration>,
{
    type Summary = PathSummary<AckSummary<InstantOf<T>>>;
    type Class = AckOnlyClass;
    type Item<'a> = ();

    fn supply<W, P, Idx>(
        &mut self,
        (): (),
        packet: OpenPacket<W, AckOnlyClass, P>,
    ) -> Supplied<W, AckOnlyClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        P: PacketPosition,
    {
        MultipathApplicationAck::<Rfc9000ApplicationAck>::supply(
            self.path, self.state, self.now, packet,
        )
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, _: Self::Summary) {}

    fn lost(&mut self, _: PacketNumberSpaceKind, _: &Self::Summary) {}
}

struct WriteNewId<'w, D> {
    path: PathId,
    local: &'w mut D,
}

impl<D: PendingNewConnectionIds> FrameSource for WriteNewId<'_, D> {
    type Summary = PathSummary<NewConnectionIdSummary>;
    type Class = InFlightClass;
    type Item<'a> = u64;

    fn supply<W, P, Idx>(
        &mut self,
        sequence: u64,
        packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        P: PacketPosition,
    {
        MultipathConnectionIdFrames::<Rfc9000ConnectionIdFrames>::supply_new(
            self.path,
            self.local,
            NewConnectionIdIntent::new(sequence),
            packet,
        )
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, _: Self::Summary) {}

    fn lost(&mut self, _: PacketNumberSpaceKind, _: &Self::Summary) {}
}

struct WriteRetireId<'w, D> {
    path: PathId,
    destination: &'w mut D,
}

impl<D: PendingRetireConnectionIds> FrameSource for WriteRetireId<'_, D> {
    type Summary = PathSummary<RetireConnectionIdSummary>;
    type Class = InFlightClass;
    type Item<'a> = u64;

    fn supply<W, P, Idx>(
        &mut self,
        sequence: u64,
        packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        P: PacketPosition,
    {
        MultipathConnectionIdFrames::<Rfc9000ConnectionIdFrames>::supply_retire(
            self.path,
            self.destination,
            RetireConnectionIdIntent::new(sequence),
            packet,
        )
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, _: Self::Summary) {}

    fn lost(&mut self, _: PacketNumberSpaceKind, _: &Self::Summary) {}
}

/// Wake the senders when a path whose own packets cannot carry its ACK or
/// connection ID frames has one to send: another path's sender carries it.
/// An active link path below the minimum still needs another sender.
#[doc(hidden)]
pub struct WakeCarriers<T, P, A>(PhantomData<CarrierWakeTypes<T, P, A>>);

type CarrierWakeTypes<T, P, A> = fn() -> (T, P, A);

#[nitori_driver::export_needs(export)]
impl<T, P, A, E> Reaction<E> for WakeCarriers<T, P, A>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    A: 'static,
    E: for<'a> ReactionPoint<Payload<'a> = ()>,
{
    type Needs = List![
        Under<
            PathEntryKey<P>,
            List![
                Ref<PathDestinationConnectionIdsOf<T>>,
                Ref<ActiveLinkPath<LinkIdOf<T>>>,
            ],
        >,
        At<DatagramAcceptance, Defer<PathControlPending>>,
    ];

    fn run<I: Pos>(list_pat![sides, pending]: View<'_, Self::Needs, I>, (): ()) {
        let can_send = sides
            .iter()
            .next()
            .is_some_and(|(_, list_pat![_, active])| has_usable_active_link(active));
        if !can_send {
            pending.defer();
        }
    }
}
